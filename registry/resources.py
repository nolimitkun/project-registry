"""A project's resources: the tools the platform sets up for it from its record.

    resources:
      langfuse: {}              a Langfuse project with the project's id, one API key pair
      bucket: {quota_gb: 10, grants: {models: write}}
                                MinIO bucket project-<id>, a read-write and a read-only account;
                                grants: what the read-write account may also do in the
                                platform's other buckets (read, write: never delete, readwrite)
      groups: {owners: [..], members: [..]}
                                Keycloak groups project-<id>-owners and project-<id>-members

The publisher keeps them current (publisher.py, output "resources" and "groups"):

1. state (project_resource): one row per project and kind. A kind the record drops, or
   the project's deletion, starts a grace period (GRACE); asking for it again within
   it keeps everything. Once it is over the kind is gone.
2. credentials (Vault, <mount>/<path>/<project>): the Langfuse key pair and the
   bucket's secret keys, made once and kept. They leave Vault when the kind is gone.
   The access keys are fixed (<bucket>-rw, <bucket>-ro), only the secret keys are.
3. the project-resources chart (policy/charts/project-resources), published to the
   registry's Helm repository with the projects as its values, as gatewaychart.py does
   for gateway-models. Argo CD installs it: a Secret per project (VSO, from step 2)
   and the Jobs that create the Langfuse projects, buckets and accounts, and take away
   the accounts and API keys of the kinds that are gone. A bucket and a Langfuse
   project's data are never deleted: a person does that.
4. groups (keycloak.py): exactly the users the record names; the groups go when gone.

Nothing here passes a credential through the API or the logs.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import secrets
import uuid

import yaml
from psycopg.types.json import Jsonb

log = logging.getLogger("resources")

KINDS = ("langfuse", "bucket", "groups")
GRACE = dt.timedelta(days=7)
CHART = "charts/project-resources"
POLICY_ANNOTATION = "project-registry/policy-revision"
VALUES_ANNOTATION = "project-registry/values-digest"


def bucket(project: str) -> str:
    return f"project-{project}"


def group_names(project: str) -> tuple[str, str]:
    return f"project-{project}-owners", f"project-{project}-members"


def wanted(records: dict) -> dict[str, dict]:
    """project -> its resources block, for the projects that have one."""
    return {pid: p["resources"] for pid, p in (records.get("project") or {}).items() if p.get("resources")}


# --- 1. state ---
def track(c, want: dict[str, dict], now: dt.datetime) -> list[dict]:
    """Brings project_resource to the records; returns its rows."""
    rows = {(r["project"], r["kind"]): r for r in c.execute("select * from project_resource")}
    asked = {(pid, k): spec or {} for pid, res in want.items() for k, spec in res.items() if k in KINDS}
    for key, spec in asked.items():
        r = rows.get(key)
        if r is None:
            c.execute("insert into project_resource (project, kind, spec) values (%s, %s, %s)", (*key, Jsonb(spec)))
            log.info("%s %s: new", *key)
            continue
        if r["spec"] != spec:                       # kept for its grace period, should the record drop it
            c.execute("update project_resource set spec = %s where project = %s and kind = %s", (Jsonb(spec), *key))
        elif r["removed_at"] or r["gone_at"]:
            c.execute("update project_resource set removed_at = null, gone_at = null where project = %s and kind = %s",
                      key)
            log.info("%s %s: asked for again%s", *key, "" if r["gone_at"] else " within its grace period")
    for key, r in rows.items():
        if key in asked or r["gone_at"]:
            continue
        if r["removed_at"] is None:
            c.execute("update project_resource set removed_at = %s where project = %s and kind = %s", (now, *key))
            log.info("%s %s: removed from the record, gone after %s", *key, now + GRACE)
        elif r["removed_at"] + GRACE <= now:
            c.execute("update project_resource set gone_at = %s where project = %s and kind = %s", (now, *key))
            log.info("%s %s: grace period over", *key)
    return list(c.execute("select * from project_resource order by project, kind"))


def live(rows: list[dict]) -> dict[str, set[str]]:
    """project -> its kinds not gone (asked for, or within their grace period)."""
    out: dict[str, set[str]] = {}
    for r in rows:
        if not r["gone_at"]:
            out.setdefault(r["project"], set()).add(r["kind"])
    return out


def gone(rows: list[dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in rows:
        if r["gone_at"]:
            out.setdefault(r["project"], set()).add(r["kind"])
    return out


# --- 2. credentials ---
def credentials(project: str, kinds: set[str], old: dict | None, token=lambda: secrets.token_urlsafe(32)) -> dict:
    """The Vault entry of a project with these kinds: old values kept, missing ones made."""
    old, out = old or {}, {}
    if "langfuse" in kinds:
        out["LANGFUSE_PUBLIC_KEY"] = old.get("LANGFUSE_PUBLIC_KEY") or f"pk-lf-{uuid.uuid4()}"
        out["LANGFUSE_SECRET_KEY"] = old.get("LANGFUSE_SECRET_KEY") or f"sk-lf-{uuid.uuid4()}"
    if "bucket" in kinds:
        b = bucket(project)
        out.update(S3_BUCKET=b, S3_ACCESS_KEY=f"{b}-rw", S3_RO_ACCESS_KEY=f"{b}-ro",
                   S3_SECRET_KEY=old.get("S3_SECRET_KEY") or token(),
                   S3_RO_SECRET_KEY=old.get("S3_RO_SECRET_KEY") or token())
    return out


def write_credentials(kv, mount: str, path: str, rows: list[dict]) -> dict:
    """Each project's Vault entry. Returns {"written": [...], "deleted": [...]} (projects)."""
    done = {"written": [], "deleted": []}
    have, lost = live(rows), gone(rows)
    for project in sorted(set(have) | set(lost)):
        kinds = have.get(project, set()) & {"langfuse", "bucket"}
        name = f"{path}/{project}"
        old = kv.kv_get(mount, name)
        if not kinds:
            if old is not None:
                kv.kv_delete(mount, name)
                done["deleted"].append(project)
            continue
        new = credentials(project, kinds, old)
        if new != old:
            kv.kv_put(mount, name, new)
            done["written"].append(project)
    return done


# --- 3. the chart ---
def chart_values(rows: list[dict], records: dict) -> dict:
    """The chart's projects: each live one's kinds, with the spec its record asks for, or,
    in the grace period, the last one it asked for (records: unused, kept for callers)."""
    have, lost = live(rows), gone(rows)
    last = {(r["project"], r["kind"]): r.get("spec") or {} for r in rows}
    projects, removed = [], []
    for project in sorted(have):
        kinds = have[project]
        if not kinds & {"langfuse", "bucket"}:
            continue
        spec = last.get((project, "bucket"), {})
        b = {"name": bucket(project), "quota_gb": spec.get("quota_gb", 10)}
        if spec.get("grants"):
            b["grants"] = dict(sorted(spec["grants"].items()))
        projects.append({"id": project, "langfuse": "langfuse" in kinds,
                         "bucket": b if "bucket" in kinds else None})
    for project in sorted(lost):
        kinds = lost[project]
        if kinds & {"langfuse", "bucket"}:
            removed.append({"id": project, "langfuse": "langfuse" in kinds,
                            "bucket": {"name": bucket(project)} if "bucket" in kinds else None})
    return {"projects": projects, "removed": removed}


def publish_chart(repo, renderer, policy_rev: str, values: dict) -> str | None:
    """The project-resources chart of the active policy commit with these values, unless the
    newest version is that already. Returns the new version, or None."""
    work = renderer.checkout(policy_rev)
    if not (work / CHART / "Chart.yaml").exists():
        log.info("policy %s has no %s: no project-resources chart", policy_rev[:12], CHART)
        return None
    digest = hashlib.sha256(yaml.safe_dump(values, sort_keys=True).encode()).hexdigest()[:16]
    annotations = (repo.newest() or {}).get("annotations") or {}
    if annotations.get(POLICY_ANNOTATION) == policy_rev and annotations.get(VALUES_ANNOTATION) == digest:
        return None
    version = repo.publish(work / CHART, values, policy_rev[:12],
                           {POLICY_ANNOTATION: policy_rev, VALUES_ANNOTATION: digest})
    log.info("published project-resources %s for policy %s", version, policy_rev[:12])
    return version


# --- 4. groups ---
def sync_groups(kc, rows: list[dict], records: dict) -> dict:
    """Keycloak groups: exactly the record's users in each live project's two groups (a
    project in its grace period keeps its members as they were), and the groups of a
    gone project deleted. Returns what it did and the user names Keycloak doesn't know."""
    out = {"added": [], "removed": [], "deleted": [], "unknown": []}
    have, lost = live(rows), gone(rows)
    for project in sorted(p for p, kinds in have.items() if "groups" in kinds):
        spec = (((records.get("project") or {}).get(project) or {}).get("resources") or {}).get("groups")
        if spec is None:
            continue                                # in its grace period: left as it is
        for name, users in zip(group_names(project), (spec.get("owners") or [], spec.get("members") or [])):
            gid = kc.ensure_group(name, project)
            current = kc.members(gid)
            for user in sorted(set(users) - set(current)):
                uid = kc.user_id(user)
                if uid is None:
                    out["unknown"].append(user)
                    continue
                kc.add(uid, gid)
                out["added"].append(f"{name}/{user}")
            for user in sorted(set(current) - set(users)):
                kc.remove(current[user], gid)
                out["removed"].append(f"{name}/{user}")
    for project in sorted(p for p, kinds in lost.items() if "groups" in kinds):
        for name in group_names(project):
            if kc.delete_group(name, project):
                out["deleted"].append(name)
    if out["unknown"]:
        log.warning("users Keycloak doesn't know, not added: %s", sorted(set(out["unknown"])))
    return out
