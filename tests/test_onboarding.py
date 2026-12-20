"""Model onboarding through the registry (registry/onboarding.py): the request, its run,
its gates."""
import pytest
from fastapi import HTTPException

from registry import api, importer, modelpages, onboarding
from registry.auth import User
from tests.test_bundles import OPA
from tests.test_flow import ALICE, BOB, DSN, SEC, SEED, world  # noqa: F401 (the fixture)

DEV = User("dev", set())                                   # signed in, no group
REV = "7ae557604adf67be50417f59c2c2f167def9a775"
SPEC = {"parameters": {"hf-repo": "Qwen/Qwen2.5-0.5B-Instruct", "hf-revision": REV, "baseline-class": "xs"}}


def test_a_request_is_a_repo_a_commit_and_workflow_parameters():
    assert onboarding.validate("qwen-small", SPEC) == []
    assert onboarding.validate("Qwen_Small", SPEC) == ["the id must be a DNS label of at most 40 characters"]
    assert onboarding.validate("q", {"parameters": {"hf-repo": "nope", "hf-revision": "main"}}) == [
        "parameters.hf-repo: the Hugging Face repository, org/name",
        "parameters.hf-revision: the repository's commit, 40 hex digits"]
    assert onboarding.validate("q", {"parameters": {**SPEC["parameters"], "Bad": "x", "n": 1}}) == [
        "parameters: 'Bad' is not a workflow parameter name", "parameters.n: must be a string of at most 4096 characters"]
    assert onboarding.validate("q", {**SPEC, "extra": 1}) == ["the spec has parameters and an optional note, nothing else"]


def test_remote_code_in_serving_config_needs_the_audited_exception():
    """Refused at filing, before an approver is asked (the pipeline's prepare refuses it too)."""
    def check(**params):
        return onboarding.validate("q", {"parameters": {**SPEC["parameters"], **params}})
    rc = "parameters.serving-config: trust-remote-code needs allow-remote-code=true (an audited exception)"
    assert check(**{"serving-config": '{"trust-remote-code": true}'}) == [rc]
    assert check(**{"serving-config": '{"trust-remote-code": "true"}', "allow-remote-code": "false"}) == [rc]
    assert check(**{"serving-config": '{"trust-remote-code": true}', "allow-remote-code": "true"}) == []
    assert check(**{"serving-config": '{"trust-remote-code": false, "enforce-eager": true}'}) == []
    assert check(**{"serving-config": "[1]"}) == ["parameters.serving-config: a JSON object of vLLM flag -> value"]
    assert check(**{"serving-config": "{nope"}) == ["parameters.serving-config: a JSON object of vLLM flag -> value"]


def test_the_workflow_comes_from_the_template_with_the_requests_parameters():
    m = onboarding.manifest("qwen-small", 7, SPEC, "model-onboarding", "dev@example.com")
    assert m["metadata"]["name"] == "onboard-qwen-small-7"
    assert m["metadata"]["labels"] == {"registry.mini-platform/onboarding": "qwen-small",
                                       "registry.mini-platform/requester": "dev.example.com"}
    assert m["spec"] == {"workflowTemplateRef": {"name": "model-onboarding"}, "arguments": {"parameters": [
        {"name": "baseline-class", "value": "xs"}, {"name": "hf-repo", "value": "Qwen/Qwen2.5-0.5B-Instruct"},
        {"name": "hf-revision", "value": REV}]}}
    assert "annotations" not in m["metadata"]                       # the template didn't say
    m = onboarding.manifest("qwen-small", 7, SPEC, "model-onboarding", "dev", "c0ffee")
    assert m["metadata"]["annotations"] == {onboarding.COMMIT_ANNOTATION: "c0ffee"}


def test_the_pipeline_commit_is_the_templates_annotation(tmp_path, monkeypatch):
    (tmp_path / "token").write_text("t")
    (tmp_path / "ca.crt").write_text("")
    answer = {}

    class Resp:
        def __init__(self, code, body=None):
            self.status_code, self.body = code, body

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(self.status_code)

        def json(self):
            return self.body

    def request(method, url, headers=None, **kw):
        assert (method, url) == ("GET", "https://k/apis/argoproj.io/v1alpha1/namespaces/model-onboarding/"
                                        "workflowtemplates/model-onboarding")
        return Resp(*answer["r"])

    monkeypatch.setattr(onboarding.requests, "request", request)
    kube = onboarding.Kube("model-onboarding", sa=tmp_path, api="https://k")
    answer["r"] = (200, {"metadata": {"annotations": {onboarding.COMMIT_ANNOTATION: "abc123"}}})
    assert kube.pipeline_commit() == "abc123"
    answer["r"] = (200, {"metadata": {}})
    assert kube.pipeline_commit() is None
    for code in (403, 404):                                          # no right to read it, or no template
        answer["r"] = (code, None)
        assert kube.pipeline_commit() is None
    answer["r"] = (500, None)
    with pytest.raises(RuntimeError):
        kube.pipeline_commit()


def test_the_form_gets_the_templates_parameters_and_unknown_names_are_refused():
    tpl = {"spec": {"arguments": {"parameters": [
        {"name": "hf-repo", "description": "The repository."},
        {"name": "gpu-profile", "value": "h100x1", "description": "GPU pool key."},
        {"name": "free-gpu", "value": "false"}]}}}
    known = onboarding.parameters(tpl)
    assert known == [{"name": "hf-repo", "default": None, "required": True, "description": "The repository."},
                     {"name": "gpu-profile", "default": "h100x1", "required": False, "description": "GPU pool key."},
                     {"name": "free-gpu", "default": "false", "required": False, "description": ""}]
    assert onboarding.unknown({"parameters": {"hf-repo": "a/b", "gpu-profle": "x"}}, known) == [
        "parameters.gpu-profle: the pipeline has no such parameter"]
    assert onboarding.unknown({"parameters": {"anything": "x"}}, None) == []      # not known yet: prepare checks


def wf(security=None, prod=None, phase="Running"):
    """A workflow as Argo reports it: a human-gate node per gate reached, with its wait
    and check nodes (phases: None = not reached)."""
    nodes = {}
    for gate, phases in (("security", security), ("prod", prod)):
        if phases is None:
            continue
        wait, check = phases
        g = f"g-{gate}"
        nodes[g] = {"id": g, "templateName": "human-gate", "inputs": {"parameters": [{"name": "gate", "value": gate}]}}
        nodes[f"{g}-w"] = {"id": f"{g}-w", "displayName": "wait", "boundaryID": g, "phase": wait}
        if check:
            nodes[f"{g}-c"] = {"id": f"{g}-c", "displayName": "check", "boundaryID": g, "phase": check}
    return {"status": {"phase": phase, "nodes": nodes}}


def test_a_runs_gates_are_read_from_its_nodes():
    assert onboarding.status(wf()) == {"phase": "Running", "message": "", "gates": {}}
    assert onboarding.status(wf(security=("Running", None)))["gates"] == {"security": "waiting"}
    assert onboarding.status(wf(security=("Succeeded", None)))["gates"] == {"security": "deciding"}
    st = onboarding.status(wf(security=("Succeeded", "Succeeded"), prod=("Succeeded", "Failed"), phase="Failed"))
    assert st == {"phase": "Failed", "message": "", "gates": {"security": "approved", "prod": "rejected"}}
    assert onboarding.waiting_node(wf(security=("Running", None)), "security") == "g-security-w"
    assert onboarding.waiting_node(wf(security=("Succeeded", None)), "security") is None


class FakeKube:
    ns = "model-onboarding"

    def __init__(self):
        self.workflows, self.decided, self.stopped = {}, [], []
        self.commit, self.params = "c0ffee", None

    def pipeline_commit(self):
        return self.commit

    def pipeline_parameters(self):
        return self.params

    def submit(self, body):
        self.workflows.setdefault(body["metadata"]["name"], {**body, **wf()})

    def get(self, name):
        return self.workflows.get(name)

    def stop(self, name):
        self.stopped.append(name)

    def decide(self, name, gate, decision, approver, comment):
        node = onboarding.waiting_node(self.workflows[name], gate)
        if not node:
            return False
        self.decided.append((name, gate, decision, approver, comment))
        self.workflows[name]["status"]["nodes"][node]["phase"] = "Succeeded"
        return True


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
class FakeS3:
    """get_object as boto3's: a missing key raises NoSuchKey; refuse: AccessDenied."""
    class NoSuchKey(Exception):
        pass

    def __init__(self, objects):
        self.objects, self.refuse = dict(objects), False

    def get_object(self, Bucket, Key):
        if self.refuse:
            raise PermissionError("AccessDenied")
        if f"{Bucket}/{Key}" not in self.objects:
            raise self.NoSuchKey(Key)
        return {"Body": __import__("io").BytesIO(self.objects[f"{Bucket}/{Key}"])}


def test_a_request_runs_the_pipeline_and_its_gates_are_decided_in_the_registry(world):  # noqa: F811
    db, store, reg, pub, roles = world["db"], world["store"], world["reg"], world["pub"], world["roles"]
    importer.run(db, store, world["signer"], world["renderer"], "platform-admins", SEED, "seed", opa=OPA)

    # anyone may ask (portal.rego says so: the mock answers what it would)
    roles["value"] = ["platform", "security"]
    with pytest.raises(HTTPException) as e:
        reg.submit(DEV, "onboarding", "qwen-small", "create", api.ChangeIn(spec={"parameters": {"hf-repo": "x"}}))
    assert e.value.status_code == 422
    # once the publisher has read the template, a parameter it doesn't have is refused at filing
    kube = FakeKube()
    kube.params = onboarding.parameters({"spec": {"arguments": {"parameters": [
        {"name": n} for n in ("hf-repo", "hf-revision", "baseline-class")]}}})
    onboarding.step(db, kube)
    assert [p["name"] for p in reg.pipeline()["parameters"]] == ["hf-repo", "hf-revision", "baseline-class"]
    with pytest.raises(HTTPException) as e:
        reg.submit(DEV, "onboarding", "qwen-small", "create",
                   api.ChangeIn(spec={"parameters": {**SPEC["parameters"], "gpu-profle": "x"}}))
    assert e.value.detail == {"errors": ["parameters.gpu-profle: the pipeline has no such parameter"]}
    ch = reg.submit(DEV, "onboarding", "qwen-small", "create", api.ChangeIn(spec=SPEC))
    assert ch["required_approvals"] == ["platform", "security"]
    reg.decide(ALICE, ch["id"], "approve", None)
    assert reg.decide(SEC, ch["id"], "approve", None)["state"] == "approved"
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})

    with pytest.raises(HTTPException) as e:                          # no run before the publisher submits it
        reg.run_of("qwen-small")
    assert e.value.status_code == 404
    assert onboarding.step(db, kube) == 1
    name = f"onboard-qwen-small-{ch['id']}"
    assert list(kube.workflows) == [name]
    assert onboarding.step(db, kube) == 0                            # submitted once
    assert reg.run_of("qwen-small")["requester"] == "dev"
    # the run records the pipeline commit it ran with; the template's current one is shown too
    assert reg.run_of("qwen-small")["pipeline_commit"] == "c0ffee"
    assert kube.workflows[name]["metadata"]["annotations"] == {onboarding.COMMIT_ANNOTATION: "c0ffee"}
    kube.commit = "beef"
    onboarding.step(db, kube)
    assert reg.pipeline()["commit"] == "beef" and reg.pipeline()["template"] == "model-onboarding"
    assert reg.run_of("qwen-small")["pipeline_commit"] == "c0ffee"   # a run keeps its own

    # an update is refused: a request is fixed once filed
    with pytest.raises(HTTPException) as e:
        reg.submit(ALICE, "onboarding", "qwen-small", "update", api.ChangeIn(spec={"note": "x"}))
    assert e.value.status_code == 422

    # the run reaches the security gate
    kube.workflows[name].update(wf(security=("Running", None)))
    onboarding.step(db, kube)
    assert reg.run_of("qwen-small")["gates"] == {"security": "waiting"}
    roles["value"] = {"security": ["security"], "prod": ["platform"]}
    for user, code in ((User("dev", {"security-reviewers"}), 403),   # four eyes: not the requester
                       (ALICE, 403)):                                 # not security
        with pytest.raises(HTTPException) as e:
            reg.decide_gate(user, "qwen-small", "security", "approve", None)
        assert e.value.status_code == code
    with pytest.raises(HTTPException) as e:                          # prod isn't waiting
        reg.decide_gate(BOB, "qwen-small", "prod", "approve", None)
    assert e.value.status_code == 409
    assert reg.decide_gate(SEC, "qwen-small", "security", "approve", "scan clean")["as"] == "security"
    with pytest.raises(HTTPException) as e:                          # decided once
        reg.decide_gate(SEC, "qwen-small", "security", "approve", None)
    assert e.value.status_code == 409
    onboarding.step(db, kube)
    assert kube.decided == [(name, "security", "approve", "sec", "scan clean")]
    run = reg.run_of("qwen-small")
    assert run["decisions"][0]["applied"] is True and run["gates"] == {"security": "deciding"}

    # the run succeeds with a release: its catalog change is filed once, in the requester's name
    filed = []
    release = {"catalog": "qwen-small", "deployment": "model-prod/q-1", "servedModel": f"Qwen/Qwen2.5-0.5B-Instruct@{REV}",
               "transaction": name}
    kube.workflows[name]["status"].update(phase="Succeeded", outputs={"parameters": [
        {"name": "catalog-change", "value": __import__("json").dumps(release)},
        {"name": "model-slug", "value": "qwen-qwen2-5-0-5b-instruct-7ae55760-8039b7"}]})   # a k8s name, not the page's

    def file_catalog(run, op, model, spec):
        filed.append((run["requester"], op, model, spec["auto"]))
        return 99
    onboarding.step(db, kube, file_catalog)
    onboarding.step(db, kube, file_catalog)
    assert filed == [("dev", "create", "qwen-small", False)]
    assert reg.run_of("qwen-small")["catalog_change_id"] == 99

    # filing it again: only once the change it filed is withdrawn or failed, and by its
    # requester or the platform team; the publisher then files it anew, once
    real = []

    def file_real(run, op, model, spec):
        ch = reg.submit(User(run["requester"], {"platform-admins"}), "model", model, op, api.ChangeIn(spec=spec))
        real.append(ch["id"])
        return ch["id"]
    roles["value"] = ["platform", "security"]                          # what a new model needs
    with db.tx() as c:
        c.execute("update onboarding_run set catalog_change_id = null where id = 'qwen-small'")
    onboarding.step(db, kube, file_real)
    run = reg.run_of("qwen-small")
    assert run["catalog_change_id"] == real[0] and run["catalog_change_state"] == "pending_approval"
    with pytest.raises(HTTPException) as e:
        reg.refile_release(DEV, "qwen-small", None)
    assert e.value.status_code == 409                                  # still open
    reg.withdraw(ALICE, real[0], "needs approvers nobody has")
    with pytest.raises(HTTPException) as e:
        reg.refile_release(User("eve", set()), "qwen-small", None)
    assert e.value.status_code == 403                                  # not the requester's, nor the platform team's
    assert reg.refile_release(DEV, "qwen-small", "again")["previous_change"] == real[0]
    onboarding.step(db, kube, file_real)
    onboarding.step(db, kube, file_real)
    assert len(real) == 2 and reg.run_of("qwen-small")["catalog_change_id"] == real[1]
    reg.withdraw(ALICE, real[1], None)                                 # withdrawn: stays so until asked again
    onboarding.step(db, kube, file_real)
    assert len(real) == 2

    # its model page: the pipeline's index.json for the run's model slug, by run or by model
    with pytest.raises(HTTPException) as e:
        reg.page_of_run("qwen-small")
    assert e.value.status_code == 404                                  # no page store configured
    with db.tx() as c:                                                 # the release, in the catalog (its change was withdrawn above)
        c.execute("insert into resource (kind, id, spec) values ('model', 'qwen-small', %s) on conflict do nothing",
                  (__import__("json").dumps(onboarding.catalog_spec(release, None)[1]),))
    s3 = FakeS3({"model-onboarding/model-pages/qwen--qwen2.5-0.5b-instruct-7ae557604adf/index.json":
                 b'{"model_id": "Qwen/Qwen2.5-0.5B-Instruct@7ae5576", "runs": [{"workflow": "w"}]}'})
    reg.model_pages = modelpages.ModelPages(s3, "model-onboarding")
    run = reg.run_of("qwen-small")
    assert run["model_slug"] == "qwen--qwen2.5-0.5b-instruct-7ae557604adf" and run["has_page"] is True
    with db.tx() as c:                                                 # a run from before slugs were kept, or a wrong one
        c.execute("update onboarding_run set model_slug = 'qwen-qwen2-5-0-5b-instruct-7ae55760-8039b7' where id = 'qwen-small'")
    onboarding.step(db, kube)
    assert reg.run_of("qwen-small")["model_slug"] == "qwen--qwen2.5-0.5b-instruct-7ae557604adf"
    page = reg.page_of_run("qwen-small")
    assert page["runs"] == [{"workflow": "w"}] and page["model_slug"] == run["model_slug"]
    assert reg.page_of_model("qwen-small")["onboarding"] == "qwen-small"
    with db.tx() as c:                                                 # onboarded before the registry: no run
        c.execute("update onboarding_run set release = null where id = 'qwen-small'")
    page = reg.page_of_model("qwen-small")
    assert page["onboarding"] is None and page["model_slug"] == "qwen--qwen2.5-0.5b-instruct-7ae557604adf"
    with db.tx() as c:
        c.execute("update onboarding_run set release = %s where id = 'qwen-small'", (__import__("json").dumps(release),))
    for missing in (lambda: reg.page_of_model("deepseek-v4-pro"), lambda: reg.page_of_run("nope")):
        with pytest.raises(HTTPException) as e:
            missing()
        assert e.value.status_code == 404
    s3.objects.clear()
    assert reg.page_of_run("qwen-small")["runs"] == [{"workflow": "w"}]   # kept a minute
    reg.model_pages = modelpages.ModelPages(s3, "model-onboarding")
    with pytest.raises(HTTPException) as e:
        reg.page_of_run("qwen-small")
    assert e.value.status_code == 404                                  # not published (yet)
    s3.refuse = True
    reg.model_pages = modelpages.ModelPages(s3, "model-onboarding")
    with pytest.raises(HTTPException) as e:
        reg.page_of_run("qwen-small")
    assert e.value.status_code == 503
    reg.model_pages = None

    # withdrawing the request stops its run
    roles["value"] = ["platform"]
    d = reg.submit(ALICE, "onboarding", "qwen-small", "delete", api.ChangeIn())
    assert reg.decide(BOB, d["id"], "approve", None)["state"] == "approved"
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})
    onboarding.step(db, kube)
    assert reg.run_of("qwen-small")["phase"] == "Succeeded" and kube.stopped == []   # a finished run stays as it ended

    # a request withdrawn while its run goes on: the run is stopped
    roles["value"] = ["platform", "security"]
    two = reg.submit(DEV, "onboarding", "qwen-two", "create", api.ChangeIn(spec=SPEC))
    reg.decide(ALICE, two["id"], "approve", None)
    reg.decide(SEC, two["id"], "approve", None)
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})
    onboarding.step(db, kube)
    roles["value"] = ["platform"]
    d = reg.submit(ALICE, "onboarding", "qwen-two", "delete", api.ChangeIn())
    reg.decide(BOB, d["id"], "approve", None)
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})
    onboarding.step(db, kube)
    assert kube.stopped == [f"onboard-qwen-two-{two['id']}"] and reg.run_of("qwen-two")["phase"] == "Withdrawn"


def test_a_gate_is_recorded_and_resumed_as_the_approval_sensor(tmp_path, monkeypatch):
    (tmp_path / "token").write_text("t")
    (tmp_path / "ca.crt").write_text("")
    calls = []
    waiting = wf(security=("Running", None))

    class Resp:
        def __init__(self, code, body=None):
            self.status_code, self.body = code, body

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(self.status_code)

        def json(self):
            return self.body

    def request(method, url, headers=None, json=None, **kw):
        calls.append((method, url.split("/namespaces/")[1], headers.get("Impersonate-User"), json))
        if method == "GET":
            return Resp(200, waiting)
        if method == "POST" and "configmaps" in url:
            return Resp(409)                                 # a record from an earlier try
        return Resp(200, {})

    monkeypatch.setattr(onboarding.requests, "request", request)
    kube = onboarding.Kube("model-onboarding", sa=tmp_path, api="https://k")
    assert kube.decide("onboard-q-7", "security", "reject", "sec", "licence")
    approver = "system:serviceaccount:model-onboarding:onboarding-approver"
    (get, post, put, patch) = calls
    assert get[:3] == ("GET", "model-onboarding/workflows/onboard-q-7", None)        # reading: its own identity
    assert post[:3] == ("POST", "model-onboarding/configmaps", approver)
    assert put[:3] == ("PUT", "model-onboarding/configmaps/approval-onboard-q-7-security", approver)
    assert {k: v for k, v in put[3]["data"].items() if k != "timestamp"} == {
        "decision": "rejected", "approver": "sec", "comment": "licence"}
    assert patch[:3] == ("PATCH", "model-onboarding/workflows/onboard-q-7", approver)
    assert patch[3]["status"]["nodes"]["g-security-w"]["phase"] == "Succeeded"

    # a gate no longer waiting: nothing is written
    calls.clear()
    waiting = wf(security=("Succeeded", "Succeeded"))
    assert kube.decide("onboard-q-7", "security", "approve", "sec", "") is False
    assert [c[0] for c in calls] == ["GET"]


def test_a_model_page_is_where_the_pipeline_puts_it():
    assert onboarding.page_slug(SPEC) == "qwen--qwen2.5-0.5b-instruct-7ae557604adf"
    assert onboarding.served_page_slug(f"Qwen/Qwen2.5-0.5B-Instruct@{REV}") == onboarding.page_slug(SPEC)
    assert onboarding.served_page_slug("deepseek-v4-pro") is None and onboarding.served_page_slug(None) is None
    assert onboarding.page_slug({"parameters": {"hf-repo": "Org/M_x"}}) is None


def test_a_release_becomes_a_catalog_change():
    out = {"status": {"phase": "Succeeded", "outputs": {"parameters": [{"name": "catalog-change", "value":
           '{"catalog": "qwen-small", "deployment": "model-prod/q-1", "servedModel": "Qwen/Q@abc", "transaction": "wf"}'}]}}}
    cc = onboarding.catalog_change(out)
    assert cc["deployment"] == "model-prod/q-1"
    assert onboarding.catalog_change({"status": {"outputs": {"parameters": [{"name": "catalog-change", "value": "{"}]}}}) is None
    # a new name: an on-prem KServe model, left out of auto
    assert onboarding.catalog_spec(cc, None) == ("create", {
        "placement": "onprem", "provider": "KServe", "price": {"input": 0, "output": 0}, "auto": False,
        "deployment": "model-prod/q-1", "servedModel": "Qwen/Q@abc"})
    # a model the catalog has: only the release fields; none if it points there already
    old = {"placement": "onprem", "provider": "KServe", "deployment": "model-prod/q-0", "servedModel": "Qwen/Q@old"}
    assert onboarding.catalog_spec(cc, old) == ("update", {"deployment": "model-prod/q-1", "servedModel": "Qwen/Q@abc"})
    assert onboarding.catalog_spec(cc, {**old, "deployment": "model-prod/q-1", "servedModel": "Qwen/Q@abc"}) is None


WF = "onboard-q-7"
RUN_WF = {"metadata": {"name": WF}, "status": {"nodes": {
    WF: {"id": WF, "name": WF, "type": "DAG", "phase": "Running"},
    f"{WF}-111": {"id": f"{WF}-111", "name": f"{WF}.prepare", "displayName": "prepare", "templateName": "prepare",
                  "type": "Pod", "phase": "Succeeded", "startedAt": "2026-12-20T10:00:00Z",
                  "finishedAt": "2026-12-20T10:01:00Z",
                  "outputs": {"artifacts": [{"name": "main-logs", "s3": {"key": "k"}}]}},
    f"{WF}-222": {"id": f"{WF}-222", "name": f"{WF}.scan-model", "displayName": "scan-model",
                  "templateName": "scan-model", "type": "Pod", "phase": "Running",
                  "startedAt": "2026-12-20T10:02:00Z"},
    f"{WF}-333": {"id": f"{WF}-333", "name": f"{WF}.gate.wait", "displayName": "wait", "templateName": "wait",
                  "type": "Suspend", "phase": "Pending"}}}}


def test_a_runs_steps_are_its_pods_and_gate_waits_in_order():
    s = onboarding.steps(RUN_WF)
    assert [(x["name"], x["type"], x["has_log"]) for x in s] == [
        ("prepare", "Pod", True), ("scan-model", "Pod", True), ("wait", "Suspend", False)]   # not started: last
    assert s[0]["finished_at"] == "2026-12-20T10:01:00Z" and s[1]["phase"] == "Running"
    assert onboarding.pod_name(WF, RUN_WF["status"]["nodes"][f"{WF}-111"]) == f"{WF}-prepare-111"
    assert onboarding.pod_name(WF, RUN_WF["status"]["nodes"][WF]) == WF


def test_a_steps_log_comes_from_the_archive_once_its_pod_is_done(monkeypatch):
    asked = []

    class R:
        def __init__(self, code, text):
            self.status_code, self.text, self.ok = code, text, code == 200

        def raise_for_status(self):
            if not self.ok:
                raise onboarding.requests.HTTPError(str(self.status_code))

    answers = {}

    def get(url, timeout, params=None):
        asked.append((url.removeprefix("http://argo:2746"), params))
        return answers[url.removeprefix("http://argo:2746").split("?")[0]]
    monkeypatch.setattr(onboarding.requests, "get", get)
    logs = onboarding.ArgoLogs("http://argo:2746/")
    answers[f"/artifact-files/model-onboarding/workflows/{WF}/{WF}-111/outputs/main-logs"] = R(200, "a\nb\n")
    assert logs.log("model-onboarding", RUN_WF, f"{WF}-111") == "a\nb\n"
    # a running step: the pod's log, one JSON object per line
    answers[f"/api/v1/workflows/model-onboarding/{WF}/log"] = R(
        200, '{"result":{"content":"scanning","podName":"p"}}\n{"result":{"content":"done"}}\nnot json\n')
    assert logs.log("model-onboarding", RUN_WF, f"{WF}-222") == "scanning\ndone\n"
    assert asked[-1][1] == {"podName": f"{WF}-scan-model-222", "logOptions.container": "main",
                            "logOptions.tailLines": onboarding.LOG_LINES}
    # the archive refusing (the Argo Server can't read its bucket): the pod, if it's still there
    answers[f"/artifact-files/model-onboarding/workflows/{WF}/{WF}-111/outputs/main-logs"] = R(500, "x")
    assert logs.log("model-onboarding", RUN_WF, f"{WF}-111") == "scanning\ndone\n"
    assert logs.log("model-onboarding", RUN_WF, f"{WF}-333") is None            # a gate wait has no log
    assert logs.log("model-onboarding", RUN_WF, "nope") is None
    assert onboarding.tail("\n".join(str(i) for i in range(3000))).splitlines()[0] == "1000"


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_a_runs_logs_are_its_requesters_and_the_reviewers(world):  # noqa: F811
    db, reg = world["db"], world["reg"]
    with db.tx() as c:
        c.execute("insert into onboarding_run (id, change_id, workflow, requester, phase) "
                  "values ('q', 1, %s, 'dev', 'Running')", (WF,))

    class Kube:
        ns = "model-onboarding"

        def get(self, name):
            return RUN_WF if name == WF else None

    class Logs:
        def log(self, ns, wf, node):
            return "the log\n" if node == f"{WF}-111" else None

    with pytest.raises(HTTPException) as e:                           # not configured
        reg.run_steps("q")
    assert e.value.status_code == 503
    reg.onboarding_kube, reg.argo_logs = Kube(), Logs()
    assert [s["name"] for s in reg.run_steps("q")] == ["prepare", "scan-model", "wait"]
    assert reg.run_log(DEV, "q", f"{WF}-111") == "the log\n"           # the requester
    assert reg.run_log(SEC, "q", f"{WF}-111") == "the log\n"           # security
    assert reg.run_log(ALICE, "q", f"{WF}-111") == "the log\n"         # the platform team
    with pytest.raises(HTTPException) as e:
        reg.run_log(User("eve", {"team-a"}), "q", f"{WF}-111")
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        reg.run_log(DEV, "q", f"{WF}-333")
    assert e.value.status_code == 404
