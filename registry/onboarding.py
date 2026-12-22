"""Model onboarding through the registry: a request record, the run it starts, its gates.

An `onboarding` record asks for one run of the model onboarding pipeline (model-onboarding-pipeline/ in
nolimitkun/mini-platform-deployment): its spec is the run's workflow parameters. Once the request
is approved (portal.rego: the platform team and security), the publisher submits a
Workflow from the `model-onboarding` WorkflowTemplate, follows it, and records each
human gate it reaches (`security`, `prod`) in onboarding_run.

A gate is decided in the registry (POST /onboarding/{id}/gates/{gate}): by a role
portal.rego's gate_approvers names for it, never by whoever asked for the run. The
publisher then does what the pipeline's approval sensor does, as that sensor's service
account (impersonated: the registry may act as onboarding-approver and nothing else):
it writes the ConfigMap approval-<workflow>-<gate> with the decision and resumes the
gate's wait node. The pipeline's own gate-check still reads that ConfigMap, and its
admission policy still refuses one written by anybody else.

Deleting the request stops its run (the pipeline's exit handler cleans up).

A run with a `catalog-name` ends with its release as the pipeline's `catalog-change`
output. The publisher files that as a catalog change, on the requester's behalf (so
they can't approve it): the model's `deployment` and `servedModel` for a model the
catalog has; for a new name, a KServe on-prem model at price 0 with `auto: false`,
so whether `auto` may pick it stays a separate decision. The catalog change is
approved like any other (the platform team and security).
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

import requests
from psycopg.types.json import Jsonb

log = logging.getLogger("onboarding")

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TEMPLATE = "model-onboarding"
# Set on the WorkflowTemplate by the platform's pin script (mini-platform-deployment
# scripts/pin-onboarding-pipeline.sh): the pipeline commit it was rendered from, as
# <owner>/<repo>@<sha> (a bare sha: a pin from before the pipeline moved into
# mini-platform-deployment, a commit of the old model-onboarding-pipeline repo).
COMMIT_ANNOTATION = "onboarding.mini-platform/pipeline-commit"
APPROVER = "onboarding-approver"
FINAL = {"Succeeded", "Failed", "Error", "Withdrawn"}

ID_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")        # leaves room in a workflow name
PARAM_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def validate(oid: str, spec: dict | None) -> list[str]:
    """The request's shape. What each parameter may be is the pipeline's to check (its
    prepare step validates every parameter and fails the run at once)."""
    errors = []
    if not ID_RE.match(oid):
        errors.append("the id must be a DNS label of at most 40 characters")
    if not isinstance(spec, dict) or set(spec) - {"parameters", "note"}:
        return errors + ["the spec has parameters and an optional note, nothing else"]
    params = spec.get("parameters")
    if not isinstance(params, dict):
        return errors + ["parameters: a mapping of the workflow's parameters to strings"]
    for k, v in params.items():
        if not PARAM_RE.match(str(k)):
            errors.append(f"parameters: {k!r} is not a workflow parameter name")
        elif not isinstance(v, str) or len(v) > 4096:
            errors.append(f"parameters.{k}: must be a string of at most 4096 characters")
    if not REPO_RE.match(str(params.get("hf-repo", ""))):
        errors.append("parameters.hf-repo: the Hugging Face repository, org/name")
    if not SHA_RE.match(str(params.get("hf-revision", ""))):
        errors.append("parameters.hf-revision: the repository's commit, 40 hex digits")
    if "serving-config" in params:
        try:
            fixed = json.loads(params["serving-config"])
        except (TypeError, ValueError):
            fixed = None
        if not isinstance(fixed, dict):
            errors.append("parameters.serving-config: a JSON object of vLLM flag -> value")
        elif (fixed.get("trust-remote-code") not in (None, False, "false")
              and params.get("allow-remote-code") != "true"):
            # the model's own code would run in every vLLM start: that is the audited
            # exception allow-remote-code, which the security approver sees on the request
            errors.append("parameters.serving-config: trust-remote-code needs "
                          "allow-remote-code=true (an audited exception)")
    if "note" in spec and not isinstance(spec["note"], str):
        errors.append("note: a string")
    return errors


LOG_LINES = 2000            # a step's log, as the portal shows it: its last lines


def steps(wf: dict) -> list[dict]:
    """A run's steps as the portal's timeline shows them: its pods and gate waits, in the
    order they started (id: the node, for its log)."""
    nodes = ((wf.get("status") or {}).get("nodes") or {}).values()
    out = [{"id": n["id"], "name": n.get("displayName") or n.get("name"), "template": n.get("templateName"),
            "type": n["type"], "phase": n.get("phase"), "started_at": n.get("startedAt"),
            "finished_at": n.get("finishedAt"), "message": n.get("message") or "", "has_log": n["type"] == "Pod"}
           for n in nodes if n.get("type") in ("Pod", "Suspend")]
    return sorted(out, key=lambda s: (s["started_at"] or "9", s["name"] or ""))


def pod_name(workflow: str, node: dict) -> str:
    """The pod a node ran in (Argo's v2 pod names: <workflow>-<template>-<the node id's hash>)."""
    if node.get("name") == workflow:
        return workflow
    prefix = f"{workflow}-{node.get('templateName') or ''}"[:253 - 11]
    return f"{prefix}-{node['id'].rsplit('-', 1)[-1]}"


class ArgoLogs:
    """A step's log from the Argo Server (auth mode server: no token): the live pod's, or
    once the pod is gone (podGC), the copy the workflow archived (archiveLogs)."""

    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def log(self, ns: str, wf: dict, node_id: str) -> str | None:
        """The node's last LOG_LINES lines; None if it isn't one of the workflow's pods."""
        node = ((wf.get("status") or {}).get("nodes") or {}).get(node_id)
        if not node or node.get("type") != "Pod":
            return None
        name = wf["metadata"]["name"]
        archived = any(a.get("name") == "main-logs" for a in (node.get("outputs") or {}).get("artifacts") or [])
        if archived and node.get("phase") in ("Succeeded", "Failed", "Error"):
            r = requests.get(f"{self.url}/artifact-files/{ns}/workflows/{name}/{node_id}/outputs/main-logs", timeout=20)
            if r.ok:
                return tail(r.text)
            log.warning("archived log of %s/%s: HTTP %s; trying the pod", name, node_id, r.status_code)
        r = requests.get(f"{self.url}/api/v1/workflows/{ns}/{name}/log", timeout=20, params={
            "podName": pod_name(name, node), "logOptions.container": "main", "logOptions.tailLines": LOG_LINES})
        r.raise_for_status()
        lines = []
        for raw in r.text.splitlines():                # one {"result": {"content": ...}} per line
            try:
                lines.append(json.loads(raw)["result"]["content"])
            except (ValueError, KeyError, TypeError):
                continue
        return tail("\n".join(lines))


def tail(text: str, n: int = LOG_LINES) -> str:
    lines = text.splitlines()
    return "\n".join(lines[-n:]) + ("\n" if lines else "")


def parameters(template: dict) -> list[dict]:
    """A WorkflowTemplate's parameters as the request form shows them: name, default (None:
    the request must give it), description."""
    return [{"name": p["name"], "default": p.get("value"), "required": "value" not in p,
             "description": p.get("description") or ""}
            for p in ((template.get("spec") or {}).get("arguments") or {}).get("parameters") or []]


def unknown(spec: dict, known: list[dict] | None) -> list[str]:
    """The request's parameters the template doesn't declare (none if it isn't known yet:
    the pipeline's prepare step still refuses them)."""
    if not known:
        return []
    names = {p["name"] for p in known}
    return [f"parameters.{k}: the pipeline has no such parameter" for k in sorted((spec or {}).get("parameters") or {})
            if k not in names]


def workflow_name(oid: str, change_id: int) -> str:
    return f"onboard-{oid}-{change_id}"


def label(value: str) -> str:
    """A label value (the requester's name), as Argo writes its creator label."""
    return re.sub(r"[^A-Za-z0-9_.-]", ".", value)[:63].strip("._-") or "unknown"


def manifest(oid: str, change_id: int, spec: dict, namespace: str, requester: str,
             commit: str | None = None) -> dict:
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Workflow",
        "metadata": {
            "name": workflow_name(oid, change_id),
            "namespace": namespace,
            "labels": {"registry.mini-platform/onboarding": oid,
                       "registry.mini-platform/requester": label(requester)},
            **({"annotations": {COMMIT_ANNOTATION: commit}} if commit else {}),
        },
        "spec": {
            "workflowTemplateRef": {"name": TEMPLATE},
            "arguments": {"parameters": [{"name": k, "value": v}
                                         for k, v in sorted(spec["parameters"].items())]},
        },
    }


def status(wf: dict) -> dict:
    """{phase, message, gates: {gate: waiting | approved | rejected}} of a Workflow. A gate
    is the pipeline's human-gate step: a wait node (suspend) then a check node."""
    st = wf.get("status") or {}
    nodes = st.get("nodes") or {}
    gates: dict[str, str] = {}
    for node in nodes.values():
        if node.get("templateName") != "human-gate":
            continue
        params = {p["name"]: p.get("value") for p in (node.get("inputs") or {}).get("parameters") or []}
        gate = params.get("gate")
        if not gate:
            continue
        inner = {n.get("displayName"): n for n in nodes.values() if n.get("boundaryID") == node["id"]}
        wait, check = inner.get("wait"), inner.get("check")
        if check and check.get("phase") == "Succeeded":
            gates[gate] = "approved"
        elif check and check.get("phase") in ("Failed", "Error"):
            gates[gate] = "rejected"
        elif wait and wait.get("phase") == "Running":
            gates[gate] = "waiting"
        elif wait:
            gates[gate] = "deciding"
    return {"phase": st.get("phase") or "Pending", "message": st.get("message") or "", "gates": gates}


def page_slug(spec: dict) -> str | None:
    """Where the pipeline's publish-model-page step puts a request's model page:
    model-pages/<slug>/, slug(f"{hf-repo}-{hf-revision[:12]}") as its publish_model_page.py
    makes it. Not the workflow's model-slug output, a Kubernetes name."""
    p = (spec or {}).get("parameters") or {}
    if not p.get("hf-repo") or not p.get("hf-revision"):
        return None
    return _slug(p["hf-repo"], p["hf-revision"])


def served_page_slug(served_model: str | None) -> str | None:
    """The model page of what a catalog model serves: its servedModel is the pipeline's
    model id, <hf-repo>@<hf-revision>, onboarded through the registry or before it."""
    repo, at, rev = (served_model or "").partition("@")
    return _slug(repo, rev) if repo and at and rev else None


def _slug(repo: str, revision: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "--", f"{repo}-{revision[:12]}").strip("-").lower()


def output(wf: dict, name: str) -> str | None:
    """One of the run's global outputs, if set."""
    for p in ((wf.get("status") or {}).get("outputs") or {}).get("parameters") or []:
        if p.get("name") == name and p.get("value"):
            return p["value"]
    return None


def catalog_change(wf: dict) -> dict | None:
    """The run's release for the catalog (its global output catalog-change), if any."""
    value = output(wf, "catalog-change")
    if value is None:
        return None
    try:
        cc = json.loads(value)
    except ValueError:
        return None
    return cc if isinstance(cc, dict) and cc.get("catalog") and cc.get("deployment") else None


def catalog_spec(cc: dict, existing: dict | None) -> tuple[str, dict] | None:
    """(op, spec) of the catalog change for a release, or None: nothing to change."""
    release = {"deployment": cc["deployment"], "servedModel": cc["servedModel"]}
    if existing is None:
        return "create", {"placement": "onprem", "provider": "KServe", "price": {"input": 0, "output": 0},
                          "auto": False, **release}
    if {k: existing.get(k) for k in release} == release:
        return None
    return "update", release


def waiting_node(wf: dict, gate: str) -> str | None:
    """The id of the gate's wait node while it waits."""
    nodes = (wf.get("status") or {}).get("nodes") or {}
    for node in nodes.values():
        if node.get("templateName") != "human-gate":
            continue
        params = {p["name"]: p.get("value") for p in (node.get("inputs") or {}).get("parameters") or []}
        if params.get("gate") != gate:
            continue
        for n in nodes.values():
            if n.get("boundaryID") == node["id"] and n.get("displayName") == "wait" and n.get("phase") == "Running":
                return n["id"]
    return None


class Kube:
    """The few Kubernetes calls a run needs, with the publisher's service account token."""

    def __init__(self, namespace: str, sa: Path = SA, api: str = "https://kubernetes.default.svc"):
        self.ns, self.sa, self.api = namespace, sa, api

    def _call(self, method: str, path: str, as_approver: bool = False, **kw) -> requests.Response:
        headers = {"Authorization": f"Bearer {(self.sa / 'token').read_text()}", **kw.pop("headers", {})}
        if as_approver:
            headers["Impersonate-User"] = f"system:serviceaccount:{self.ns}:{APPROVER}"
        return requests.request(method, f"{self.api}{path}", headers=headers, verify=str(self.sa / "ca.crt"),
                                timeout=15, **kw)

    def _wf(self, name: str = "") -> str:
        return f"/apis/argoproj.io/v1alpha1/namespaces/{self.ns}/workflows" + (f"/{name}" if name else "")

    def submit(self, body: dict) -> None:
        r = self._call("POST", self._wf(), json=body)
        if r.status_code != 409:                      # submitted before (a retry): the same run
            r.raise_for_status()

    def template(self) -> dict | None:
        """The WorkflowTemplate; None if it isn't there or can't be read."""
        r = self._call("GET", f"/apis/argoproj.io/v1alpha1/namespaces/{self.ns}/workflowtemplates/{TEMPLATE}")
        if r.status_code in (403, 404):
            log.warning("template %s: HTTP %s", TEMPLATE, r.status_code)
            return None
        r.raise_for_status()
        return r.json()

    def pipeline_commit(self) -> str | None:
        """The pipeline commit the template was rendered from; None if it doesn't say, or
        isn't there (or can't be read: a run is still submitted, without one)."""
        t = self.template()
        return (((t or {}).get("metadata") or {}).get("annotations") or {}).get(COMMIT_ANNOTATION)

    def pipeline_parameters(self) -> list[dict] | None:
        """The template's parameters (parameters(); None if it can't be read)."""
        t = self.template()
        return parameters(t) if t else None

    def get(self, name: str) -> dict | None:
        r = self._call("GET", self._wf(name))
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    def stop(self, name: str) -> None:
        r = self._call("PATCH", self._wf(name), json={"spec": {"shutdown": "Stop"}},
                       headers={"Content-Type": "application/merge-patch+json"})
        if r.status_code != 404:
            r.raise_for_status()

    def decide(self, name: str, gate: str, decision: str, approver: str, comment: str) -> bool:
        """As onboarding-approver: records the decision, then resumes the gate's wait node.
        False if the gate isn't waiting (any more): nothing is written."""
        wf = self.get(name)
        node = waiting_node(wf, gate) if wf else None
        if not node:
            return False
        cm_name = f"approval-{name}-{gate}"
        cm = {"apiVersion": "v1", "kind": "ConfigMap",
              "metadata": {"name": cm_name, "namespace": self.ns},
              "data": {"decision": "approved" if decision == "approve" else "rejected",
                       "approver": approver, "comment": comment or "",
                       "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}}
        cms = f"/api/v1/namespaces/{self.ns}/configmaps"
        r = self._call("POST", cms, as_approver=True, json=cm)
        if r.status_code == 409:
            r = self._call("PUT", f"{cms}/{cm_name}", as_approver=True, json=cm)
        r.raise_for_status()
        # resume: what `argo resume` does without a server, the wait node marked done
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = self._call("PATCH", self._wf(name), as_approver=True,
                       json={"status": {"nodes": {node: {"phase": "Succeeded", "finishedAt": now,
                                                         "message": f"decided in the project registry by {approver}"}}}},
                       headers={"Content-Type": "application/merge-patch+json"})
        r.raise_for_status()
        return True


def step(db, kube: Kube, file_catalog=None) -> int:
    """One round: submit approved requests, follow their runs, apply gate decisions, stop
    the runs of deleted requests, and file a successful run's catalog change
    (file_catalog(run, op, name, spec) -> change id). Returns how many things it did."""
    done = 0
    commit, params = kube.pipeline_commit(), kube.pipeline_parameters()
    with db.tx() as c:
        c.execute("""insert into onboarding_pipeline (template, commit, parameters) values (%s, %s, %s)
                     on conflict (template) do update set commit = excluded.commit, checked_at = now(),
                     parameters = coalesce(excluded.parameters, onboarding_pipeline.parameters)""",
                  (TEMPLATE, commit, Jsonb(params) if params is not None else None))
        requests_ = {r["id"]: r["spec"] for r in c.execute("select id, spec from resource where kind = 'onboarding'")}
        runs = {r["id"]: r for r in c.execute("select * from onboarding_run")}
        created = {r["object_id"]: r for r in c.execute(
            """select distinct on (object_id) object_id, id, created_by from change_request
               where kind = 'onboarding' and op = 'create' and state = 'active' order by object_id, id desc""")}
    for oid, spec in sorted(requests_.items()):
        if oid in runs or oid not in created:
            continue
        ch = created[oid]
        kube.submit(manifest(oid, ch["id"], spec, kube.ns, ch["created_by"], commit))
        with db.tx() as c:
            c.execute("""insert into onboarding_run (id, change_id, workflow, requester, phase, pipeline_commit)
                         values (%s, %s, %s, %s, 'Submitted', %s) on conflict (id) do nothing""",
                      (oid, ch["id"], workflow_name(oid, ch["id"]), ch["created_by"], commit))
        log.info("onboarding %s: submitted %s", oid, workflow_name(oid, ch["id"]))
        done += 1
    with db.tx() as c:
        runs = {r["id"]: r for r in c.execute("select * from onboarding_run where phase <> all(%s)", (sorted(FINAL),))}
        pending = list(c.execute("select * from onboarding_gate where applied_at is null order by id"))
    for g in pending:
        ok = kube.decide(g["workflow"], g["gate"], g["decision"], g["approver"], g["comment"] or "")
        with db.tx() as c:
            c.execute("update onboarding_gate set applied_at = now(), applied = %s where id = %s", (ok, g["id"]))
        log.info("onboarding gate %s of %s: %s by %s%s", g["gate"], g["workflow"], g["decision"], g["approver"],
                 "" if ok else " (not waiting any more: not applied)")
        done += 1
    for oid, run in runs.items():
        if oid not in requests_:
            kube.stop(run["workflow"])
            with db.tx() as c:
                c.execute("update onboarding_run set phase = 'Withdrawn', updated_at = now() where id = %s", (oid,))
            done += 1
            continue
        wf = kube.get(run["workflow"])
        st = status(wf) if wf else {"phase": "Error", "message": "the workflow is gone", "gates": {}}
        if (st["phase"], st["message"], st["gates"]) != (run["phase"], run["message"], run["gates"]):
            with db.tx() as c:
                c.execute("update onboarding_run set phase = %s, message = %s, gates = %s, updated_at = now() "
                          "where id = %s", (st["phase"], st["message"], Jsonb(st["gates"]), oid))
        cc = catalog_change(wf) if wf and st["phase"] == "Succeeded" else None
        if cc:                                          # kept: the workflow may be gone by a refiling
            with db.tx() as c:
                c.execute("update onboarding_run set release = %s where id = %s", (Jsonb(cc), oid))
    # Where each run's model page is, from its request; kept on the run, as the request
    # may be withdrawn while the run's page stays.
    with db.tx() as c:
        for r in c.execute("select id, model_slug from onboarding_run").fetchall():
            slug = page_slug(requests_[r["id"]]) if r["id"] in requests_ else None
            if slug and slug != r["model_slug"]:
                c.execute("update onboarding_run set model_slug = %s where id = %s", (slug, r["id"]))
    if file_catalog:
        with db.tx() as c:                              # a release to file: a run's first, or one asked for again
            todo = list(c.execute("select * from onboarding_run where phase = 'Succeeded' and catalog_change_id is null"))
        for run in todo:
            done += file_release(db, kube, run, file_catalog)
    return done


def file_release(db, kube, run: dict, file_catalog) -> int:
    """Files a successful run's release as a catalog change (catalog_spec), once: records the
    change's id (0: the catalog points at it already; -1: refused, catalog_error says why).
    Another change of that model open: next round."""
    oid, cc = run["id"], run.get("release")
    if cc is None:                                      # a run from before release was kept
        wf = kube.get(run["workflow"])
        cc = catalog_change(wf) if wf else None
        if cc is None:
            with db.tx() as c:
                c.execute("update onboarding_run set catalog_change_id = -1, catalog_error = %s where id = %s",
                          ("no release: the run has no catalog-change output, or its workflow is gone", oid))
            return 0
    with db.tx() as c:
        row = c.execute("select spec from resource where kind = 'model' and id = %s", (cc["catalog"],)).fetchone()
    todo = catalog_spec(cc, row["spec"] if row else None)
    try:
        cid = file_catalog(run, todo[0], cc["catalog"], todo[1]) if todo else 0
    except Exception as e:                              # the registry refused it (an HTTPException)
        code = getattr(e, "status_code", None)
        if code == 409:                                 # another change of that model is open: next round
            return 0
        if code is None:
            raise
        with db.tx() as c:                              # refused for good: say why, don't retry
            c.execute("update onboarding_run set catalog_change_id = -1, catalog_error = %s, release = %s "
                      "where id = %s", (str(getattr(e, "detail", e))[:2000], Jsonb(cc), oid))
        return 1
    with db.tx() as c:
        c.execute("update onboarding_run set catalog_change_id = %s, release = %s where id = %s", (cid, Jsonb(cc), oid))
    log.info("onboarding %s: release %s for catalog %s: %s", oid, cc["deployment"], cc["catalog"],
             f"change {cid}" if cid else "the catalog points at it already")
    return 1
