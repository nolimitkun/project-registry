"""Which model releases serve: a `serving` record per namespace, carried out by the registry.

A `serving` record, id = the namespace (model-prod), spec `{"replicas": {release: n}}`,
says how many replicas each listed KServe release (LLMInferenceService) runs. Releases
it doesn't list are left as they are (the portal shows them as unmanaged). One change
can swap the models on a GPU at once: one release to 0, another to 1.

Filing checks (check()):
- the namespace has a GPU budget (SERVING_GPUS, e.g. {"model-prod": 1}) and every listed
  release exists;
- the namespace's GPUs after the change, every release's replicas (the proposal's, or
  the live count for one it doesn't list) times the GPUs its template asks for, fit the
  budget;
- no onboarding run borrows the namespace's GPU now (a gpu-handover-<workflow> ConfigMap,
  written by the pipeline's free-gpu step): its restore-gpu step will put back its own
  counts, so a change made meanwhile would be undone;
- auto still picks only models with replicas (Registry.check, picks.impact with the
  proposal's replicas): switching off a release that a catalog model with `auto` points
  to is refused like a catalog change would be.

Approved by the platform team (portal.rego). Once active, the publisher patches each
listed release's spec.replicas, scale-downs first so a swap never asks for more GPUs
than there are, and records the outcome (serving_apply). It does this once per change
and never reconciles afterwards: the onboarding pipeline scales these releases too
(deploy-prod, free-gpu / restore-gpu), and the record is a decision, not a controller.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import requests
from psycopg.types.json import Jsonb

from .activation import SA

log = logging.getLogger("serving")

KSERVE = "/apis/serving.kserve.io/v1alpha2"
GPU = "nvidia.com/gpu"
HANDOVER_PREFIX = "gpu-handover-"


def budgets(env=os.environ) -> dict[str, int]:
    """SERVING_GPUS: the namespaces the registry may scale, and how many GPUs each has."""
    try:
        raw = json.loads(env.get("SERVING_GPUS") or "{}")
    except ValueError:
        log.error("SERVING_GPUS is not JSON: no namespace may be scaled")
        return {}
    return {str(k): int(v) for k, v in raw.items() if isinstance(v, int) and v >= 0}


def validate(ns: str, spec: dict | None) -> list[str]:
    """The record's shape; check() asks the cluster about the rest."""
    if not isinstance(spec, dict) or set(spec) != {"replicas"}:
        return ["the spec is {\"replicas\": {release: count}}, nothing else"]
    reps = spec["replicas"]
    if not isinstance(reps, dict) or not reps:
        return ["replicas: a mapping of at least one release to its replica count"]
    return [f"replicas.{k}: a count of 0 or more" for k, v in reps.items()
            if not isinstance(v, int) or isinstance(v, bool) or v < 0]


def gpus_of(svc: dict) -> int:
    """GPUs one replica of a release asks for: the sum over its template's containers
    (and its worker's, multi-node), at least 0."""
    spec = svc.get("spec") or {}
    total = 0
    for part in (spec.get("template") or {}, spec.get("worker") or {}):
        for c in part.get("containers") or []:
            res = c.get("resources") or {}
            total += int((res.get("limits") or {}).get(GPU) or (res.get("requests") or {}).get(GPU) or 0)
    return total


class Kube:
    """The serving namespaces' LLMInferenceServices, with the registry's service account."""

    def __init__(self, sa: Path = SA, api: str = "https://kubernetes.default.svc"):
        self.sa, self.api = sa, api

    def _call(self, method: str, path: str, **kw) -> requests.Response:
        headers = {"Authorization": f"Bearer {(self.sa / 'token').read_text()}", **kw.pop("headers", {})}
        return requests.request(method, f"{self.api}{path}", headers=headers, verify=str(self.sa / "ca.crt"),
                                timeout=15, **kw)

    def releases(self, ns: str) -> dict[str, dict]:
        """release -> {replicas, gpus, part_of}."""
        r = self._call("GET", f"{KSERVE}/namespaces/{ns}/llminferenceservices")
        r.raise_for_status()
        return {i["metadata"]["name"]: {"replicas": (i.get("spec") or {}).get("replicas", 1),
                                        "gpus": gpus_of(i),
                                        "part_of": ((i["metadata"].get("labels") or {})
                                                    .get("app.kubernetes.io/part-of"))}
                for i in r.json().get("items", [])}

    def handover(self, ns: str) -> list[str]:
        """The onboarding runs borrowing the namespace's GPU now (their handover records)."""
        r = self._call("GET", f"/api/v1/namespaces/{ns}/configmaps")
        r.raise_for_status()
        return sorted(i["metadata"]["name"].removeprefix(HANDOVER_PREFIX) for i in r.json().get("items", [])
                      if i["metadata"]["name"].startswith(HANDOVER_PREFIX))

    def scale(self, ns: str, name: str, replicas: int) -> None:
        r = self._call("PATCH", f"{KSERVE}/namespaces/{ns}/llminferenceservices/{name}",
                       json={"spec": {"replicas": replicas}},
                       headers={"Content-Type": "application/merge-patch+json"})
        r.raise_for_status()


def live(kube: Kube, ns: str, record: dict | None, env=os.environ) -> dict:
    """The namespace as the portal shows it: each release's live replicas, what the record
    asks of it (None: unmanaged), GPUs in use against the budget, and any run borrowing it."""
    rels = kube.releases(ns)
    wanted = (record or {}).get("replicas") or {}
    return {"namespace": ns, "budget": budgets(env).get(ns),
            "gpus_used": sum(r["replicas"] * r["gpus"] for r in rels.values()),
            "borrowed_by": kube.handover(ns),
            "releases": {n: {**r, "record": wanted.get(n)} for n, r in sorted(rels.items())}}


def check(kube: Kube, ns: str, after: dict | None, env=os.environ) -> tuple[list[str], dict[str, int]]:
    """Why the change can't be filed (errors), and every release's replicas after it."""
    if after is None:                                  # deleting the record: nothing is scaled
        return [], {}
    budget = budgets(env).get(ns)
    if budget is None:
        return [f"the registry may not scale releases in {ns} (not in SERVING_GPUS)"], {}
    rels = kube.releases(ns)
    wanted = after["replicas"]
    errors = [f"replicas.{n}: no release {n} in {ns}" for n in sorted(wanted) if n not in rels]
    if errors:
        return errors, {}
    result = {n: wanted.get(n, r["replicas"]) for n, r in rels.items()}
    used = sum(result[n] * r["gpus"] for n, r in rels.items())
    if used > budget:
        on = ", ".join(f"{n} ({result[n]} x {r['gpus']})" for n, r in sorted(rels.items())
                       if result[n] and r["gpus"])
        errors.append(f"{ns} has {budget} GPU{'s' if budget != 1 else ''}; after this change its releases "
                      f"would ask for {used}: {on}. Scale another release to 0 in the same change.")
    if borrowed := kube.handover(ns):
        errors.append(f"onboarding run {', '.join(borrowed)} is borrowing {ns}'s GPU (free-gpu); it gives "
                      f"it back when it ends. File this change after that.")
    return errors, result


def served(result: dict[str, int], ns: str, fallback):
    """picks.serving for the change's evidence: a listed release's proposed replicas,
    anything else as the cluster says."""
    def serving(deployment: str) -> str | None:
        dns, _, name = deployment.partition("/")
        if dns == ns and name in result:
            return "no replicas" if result[name] == 0 else None
        return fallback(deployment)
    return serving


def step(db, kube: Kube) -> int:
    """Carries out each active serving change once: scale-downs first, then scale-ups."""
    with db.tx() as c:
        todo = list(c.execute(
            """select id, object_id, after from change_request ch where kind = 'serving' and state = 'active'
               and after is not null and not exists (select 1 from serving_apply a where a.change_id = ch.id)
               order by id"""))
    done = 0
    for ch in todo:
        ns, wanted = ch["object_id"], ch["after"]["replicas"]
        error, applied = None, {}
        try:
            current = {n: r["replicas"] for n, r in kube.releases(ns).items()}
            order = sorted(wanted, key=lambda n: (wanted[n] > current.get(n, 0), n))   # downs first
            for name in order:
                if name not in current:
                    raise RuntimeError(f"release {name} is gone")
                if current[name] != wanted[name]:
                    kube.scale(ns, name, wanted[name])
                applied[name] = wanted[name]
        except (requests.RequestException, OSError, RuntimeError) as e:
            if not applied and not isinstance(e, RuntimeError):
                log.warning("serving change %s in %s: %s; next round", ch["id"], ns, e)
                continue                               # nothing changed yet: try again
            error = str(e)[:1000]
            log.error("serving change %s in %s: %s (applied: %s)", ch["id"], ns, error, applied)
        with db.tx() as c:
            c.execute("insert into serving_apply (change_id, applied, error) values (%s, %s, %s) "
                      "on conflict (change_id) do nothing", (ch["id"], Jsonb(applied), error))
        if not error:
            log.info("serving change %s in %s: %s", ch["id"], ns, applied)
        done += 1
    return done
