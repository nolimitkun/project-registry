"""Which releases serve (registry/serving.py): the record, its checks, carrying it out."""
from pathlib import Path

import pytest
import requests
from fastapi import HTTPException

from registry import api, bundles, importer, serving
from tests.test_bundles import OPA
from tests.test_flow import ALICE, BOB, DSN, SEED, world  # noqa: F401 (the fixture)

NS = "model-prod"
QWEN4, SMALL, CAT = "qwen4", "qwen-small", "unsloth-qwen3-6-27b-nvfp4-ccdaab7e-e8eb38"   # CAT: qwen3.6-27b's
ENV = {"SERVING_GPUS": '{"model-prod": 1}'}


class FakeKube:
    """LLMInferenceServices and handover records of the serving namespaces."""

    def __init__(self, releases: dict[str, tuple[int, int]], handover=()):
        self.rel = {n: {"replicas": r, "gpus": g, "part_of": "model-onboarding"} for n, (r, g) in releases.items()}
        self.borrowed, self.scaled, self.fail_on = list(handover), [], None

    def releases(self, ns):
        assert ns == NS
        return {n: dict(r) for n, r in self.rel.items()}

    def handover(self, ns):
        return list(self.borrowed)

    def scale(self, ns, name, replicas):
        if name == self.fail_on:
            raise requests.HTTPError(f"403 patching {name}")
        self.scaled.append((name, replicas))
        self.rel[name]["replicas"] = replicas


def test_the_record_is_a_mapping_of_releases_to_counts():
    assert serving.validate(NS, {"replicas": {QWEN4: 0, SMALL: 1}}) == []
    assert serving.validate(NS, {"replicas": {}}) == ["replicas: a mapping of at least one release to its replica count"]
    assert serving.validate(NS, {"replicas": {QWEN4: -1, SMALL: True}}) == [
        "replicas.qwen4: a count of 0 or more", "replicas.qwen-small: a count of 0 or more"]
    assert serving.validate(NS, {"replicas": {QWEN4: 1}, "x": 1}) == [
        'the spec is {"replicas": {release: count}}, nothing else']


def test_gpus_of_a_release_count_its_template_and_worker():
    svc = {"spec": {"template": {"containers": [{"resources": {"limits": {"nvidia.com/gpu": "1"}}}]},
                    "worker": {"containers": [{"resources": {"requests": {"nvidia.com/gpu": 2}}}]}}}
    assert serving.gpus_of(svc) == 3
    assert serving.gpus_of({"spec": {}}) == 0


def test_budgets_come_from_the_environment():
    assert serving.budgets(ENV) == {"model-prod": 1}
    assert serving.budgets({"SERVING_GPUS": "not json"}) == {}
    assert serving.budgets({}) == {}


def test_a_swap_fits_the_budget_and_two_on_one_gpu_does_not():
    kube = FakeKube({QWEN4: (1, 1), SMALL: (0, 1), "old": (0, 1)})
    assert serving.check(kube, NS, {"replicas": {QWEN4: 0, SMALL: 1}}, ENV) == ([], {QWEN4: 0, SMALL: 1, "old": 0})
    errors, _ = serving.check(kube, NS, {"replicas": {SMALL: 1}}, ENV)          # qwen4 keeps its live 1
    assert errors == ["model-prod has 1 GPU; after this change its releases would ask for 2: qwen-small (1 x 1), "
                      "qwen4 (1 x 1). Scale another release to 0 in the same change."]


def test_unknown_releases_namespaces_and_a_borrowed_gpu_are_refused():
    kube = FakeKube({QWEN4: (1, 1)})
    assert serving.check(kube, NS, {"replicas": {"nope": 0}}, ENV)[0] == ["replicas.nope: no release nope in model-prod"]
    assert serving.check(kube, "model-hprd", {"replicas": {QWEN4: 0}}, ENV)[0] == [
        "the registry may not scale releases in model-hprd (not in SERVING_GPUS)"]
    kube.borrowed = ["onboard-qwen-small-180"]
    assert serving.check(kube, NS, {"replicas": {QWEN4: 0}}, ENV)[0] == [
        "onboarding run onboard-qwen-small-180 is borrowing model-prod's GPU (free-gpu); it gives it back when it "
        "ends. File this change after that."]
    assert serving.check(kube, NS, None, ENV) == ([], {})                          # deleting the record


def test_the_evidence_sees_the_proposed_replicas():
    fallback = lambda d: "not found"                                                 # noqa: E731
    s = serving.served({QWEN4: 0, SMALL: 1}, NS, fallback)
    assert s("model-prod/qwen4") == "no replicas" and s("model-prod/qwen-small") is None
    assert s("model-hprd/qwen4") == "not found" and s("model-prod/other") == "not found"


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_a_serving_change_is_checked_approved_and_carried_out_once(world, monkeypatch):  # noqa: F811
    db, store, reg, pub, roles = world["db"], world["store"], world["reg"], world["pub"], world["roles"]
    monkeypatch.setenv("SERVING_GPUS", ENV["SERVING_GPUS"])
    rev = store.active("gateway-policy")                 # the real policy bundle, as test_flow's auto-pick test
    out = Path(world["renderer"].checkout(rev).parent) / "policy.tar.gz"
    bundles.build(world["renderer"].checkout(rev) / "policies" / "gateway", rev, world["signer"], out, opa=OPA)
    store.put_revision("gateway-policy", rev, out)
    importer.run(db, store, world["signer"], world["renderer"], "platform-admins", SEED, "seed", opa=OPA)
    kube = FakeKube({QWEN4: (1, 1), SMALL: (0, 1), CAT: (0, 0)})
    reg.serving_kube = kube
    reg.serving = lambda d: None
    roles["value"] = ["platform"]

    # without serving namespaces configured: nothing to scale
    reg.serving_kube = None
    with pytest.raises(HTTPException) as e:
        reg.submit(ALICE, "serving", NS, "create", api.ChangeIn(spec={"replicas": {QWEN4: 0, SMALL: 1}}))
    assert e.value.status_code == 503
    reg.serving_kube = kube

    # over the budget: refused with the reason
    with pytest.raises(HTTPException) as e:
        reg.submit(ALICE, "serving", NS, "create", api.ChangeIn(spec={"replicas": {SMALL: 1}}))
    assert e.value.status_code == 422 and "has 1 GPU" in e.value.detail["errors"][0]

    # switching off the release a catalog model that auto picks points at: refused, as a catalog change
    with pytest.raises(HTTPException) as e:
        reg.submit(ALICE, "serving", NS, "create", api.ChangeIn(spec={"replicas": {CAT: 0, QWEN4: 0, SMALL: 1}}))
    assert e.value.status_code == 422 and "auto would pick qwen3.6-27b for " in e.value.detail
    assert f"{NS}/{CAT}: no replicas" in e.value.detail

    # a swap: filed, approved by another platform member, published, then carried out once
    ch = reg.submit(ALICE, "serving", NS, "create", api.ChangeIn(spec={"replicas": {QWEN4: 0, SMALL: 1}}))
    assert ch["required_approvals"] == ["platform"]
    live = reg.serving_live(NS)
    assert live["budget"] == 1 and live["gpus_used"] == 1 and live["record"] is None
    assert reg.decide(BOB, ch["id"], "approve", None)["state"] == "approved"
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})
    assert serving.step(db, kube) == 1
    assert kube.scaled == [(QWEN4, 0), (SMALL, 1)]                  # the scale-down first
    assert serving.step(db, kube) == 0                              # once
    live = reg.serving_live(NS)
    assert live["record"] == {"replicas": {QWEN4: 0, SMALL: 1}}
    assert live["releases"][SMALL] == {"replicas": 1, "gpus": 1, "part_of": "model-onboarding", "record": 1}
    assert live["releases"][CAT]["record"] is None                  # unmanaged
    assert live["last_change"]["id"] == ch["id"] and live["last_change"]["error"] is None

    # a patch that fails after the scale-down: recorded with what was applied, not retried
    kube.fail_on = QWEN4
    ch2 = reg.submit(ALICE, "serving", NS, "update", api.ChangeIn(spec={"replicas": {QWEN4: 1, SMALL: 0}}))
    reg.decide(BOB, ch2["id"], "approve", None)
    rev = pub.publish_once()
    reg.status({"labels": {"id": "opa-1"}, "bundles": {"gateway-projects": {"active_revision": rev}}})
    assert serving.step(db, kube) == 1 and serving.step(db, kube) == 0
    last = reg.serving_live(NS)["last_change"]
    assert last["id"] == ch2["id"] and "403 patching qwen4" in last["error"] and last["applied"] == {SMALL: 0}

    # while an onboarding run borrows the GPU, no change is filed
    kube.borrowed = ["onboard-x-1"]
    with pytest.raises(HTTPException) as e:
        reg.submit(ALICE, "serving", NS, "update", api.ChangeIn(spec={"replicas": {QWEN4: 0}}))
    assert e.value.status_code == 422 and "borrowing" in e.value.detail["errors"][0]
