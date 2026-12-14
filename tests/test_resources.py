"""A project's resources (resources.py): grace periods, Vault credentials, the
project-resources chart and Keycloak groups."""
import datetime as dt
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from registry import db as dbm
from registry import keycloak, resources
from tests.test_bundles import FakeS3
from tests.test_flow import DSN

ROOT = Path(__file__).resolve().parent.parent
T0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def records(**projects):
    return {"project": {pid: {"project": pid, "owner": "t", "data_class": "internal", "resources": res}
                        for pid, res in projects.items()}}


def row(project, kind, removed=None, gone=None, spec=None):
    return {"project": project, "kind": kind, "removed_at": removed, "gone_at": gone, "spec": spec or {}}


@pytest.fixture
def db():
    if not DSN:
        pytest.skip("TEST_DATABASE_URL not set")
    d = dbm.DB(DSN)
    with d.tx() as c:
        c.execute("drop schema public cascade; create schema public")
    d.migrate()
    return d


def test_a_dropped_resource_has_a_grace_period_and_can_be_asked_for_again(db):
    def track(want, at):
        with db.tx() as c:
            return {(r["project"], r["kind"]): r for r in resources.track(c, resources.wanted(want), at)}

    rows = track(records(demo={"langfuse": {}, "bucket": {}}), T0)
    assert set(rows) == {("demo", "langfuse"), ("demo", "bucket")}
    rows = track(records(demo={"bucket": {}}), T0 + dt.timedelta(days=1))
    assert rows[("demo", "langfuse")]["removed_at"] and not rows[("demo", "langfuse")]["gone_at"]
    # asked for again within the grace period: as if never dropped
    rows = track(records(demo={"langfuse": {}, "bucket": {}}), T0 + dt.timedelta(days=2))
    assert rows[("demo", "langfuse")]["removed_at"] is None
    # the project deleted: everything waits out the grace period, then is gone
    rows = track({"project": {}}, T0 + dt.timedelta(days=3))
    assert all(r["removed_at"] and not r["gone_at"] for r in rows.values())
    rows = track({"project": {}}, T0 + dt.timedelta(days=9, hours=23))
    assert not any(r["gone_at"] for r in rows.values())
    rows = track({"project": {}}, T0 + dt.timedelta(days=10))
    assert all(r["gone_at"] for r in rows.values())
    # and asked for again later: made anew
    rows = track(records(demo={"bucket": {}}), T0 + dt.timedelta(days=20))
    assert rows[("demo", "bucket")]["gone_at"] is None and rows[("demo", "langfuse")]["gone_at"]


class FakeKV:
    def __init__(self):
        self.data, self.writes = {}, []

    def kv_get(self, mount, name):
        return self.data.get((mount, name))

    def kv_put(self, mount, name, data):
        self.data[(mount, name)] = dict(data)
        self.writes.append(name)

    def kv_delete(self, mount, name):
        self.data.pop((mount, name), None)


def test_credentials_are_made_once_kept_and_deleted_when_gone():
    kv = FakeKV()
    rows = [row("demo", "langfuse"), row("demo", "bucket"), row("demo", "groups")]
    assert resources.write_credentials(kv, "m", "project-resources", rows) == {"written": ["demo"], "deleted": []}
    first = kv.data[("m", "project-resources/demo")]
    assert first["LANGFUSE_PUBLIC_KEY"].startswith("pk-lf-") and first["LANGFUSE_SECRET_KEY"].startswith("sk-lf-")
    assert (first["S3_BUCKET"], first["S3_ACCESS_KEY"], first["S3_RO_ACCESS_KEY"]) == \
        ("project-demo", "project-demo-rw", "project-demo-ro")
    assert len(first["S3_SECRET_KEY"]) > 30 and first["S3_SECRET_KEY"] != first["S3_RO_SECRET_KEY"]
    # nothing changes: nothing written
    assert resources.write_credentials(kv, "m", "project-resources", rows) == {"written": [], "deleted": []}
    # Langfuse gone: its pair leaves, the bucket's keys stay as they were
    rows[0]["gone_at"] = T0
    resources.write_credentials(kv, "m", "project-resources", rows)
    now = kv.data[("m", "project-resources/demo")]
    assert "LANGFUSE_PUBLIC_KEY" not in now and now["S3_SECRET_KEY"] == first["S3_SECRET_KEY"]
    # only groups left: no entry
    rows[1]["gone_at"] = T0
    assert resources.write_credentials(kv, "m", "project-resources", rows)["deleted"] == ["demo"]
    assert ("m", "project-resources/demo") not in kv.data


def test_chart_values_list_live_projects_and_removed_ones():
    rows = [row("demo", "langfuse"), row("demo", "bucket", spec={"quota_gb": 5}), row("grp", "groups"),
            row("old", "bucket", T0, T0), row("old", "langfuse", T0, T0), row("half", "bucket", T0)]
    v = resources.chart_values(rows, records(demo={"langfuse": {}, "bucket": {"quota_gb": 5}}))
    assert v["projects"] == [
        {"id": "demo", "langfuse": True, "bucket": {"name": "project-demo", "quota_gb": 5}},
        {"id": "half", "langfuse": False, "bucket": {"name": "project-half", "quota_gb": 10}},   # in its grace period
    ]
    assert v["removed"] == [{"id": "old", "langfuse": True, "bucket": {"name": "project-old"}}]


def test_a_buckets_grants_go_to_the_chart():
    rows = [row("pipe", "bucket", spec={"grants": {"models": "write", "argo-artifacts": "readwrite"}})]
    v = resources.chart_values(rows, {"project": {}})
    assert v["projects"] == [{"id": "pipe", "langfuse": False, "bucket": {
        "name": "project-pipe", "quota_gb": 10, "grants": {"argo-artifacts": "readwrite", "models": "write"}}}]


@pytest.mark.skipif(not shutil.which("helm"), reason="helm not installed")
def test_the_chart_renders_the_secrets_and_jobs():
    rows = [row("demo", "langfuse"), row("demo", "bucket", spec={"grants": {"models": "write", "shared": "read"}}),
            row("old", "bucket", T0, T0)]
    values = resources.chart_values(rows, records(demo={"langfuse": {}, "bucket": {}}))
    values.update(vault={"vaultAuthRef": "a", "mount": "m"},
                  langfuse={"organizationId": "o", "database": {"host": "h", "name": "n", "username": "u",
                                                                 "credentialsSecret": "s"}, "saltSecret": {"name": "x"}},
                  minio={"url": "http://minio:9000", "rootSecret": {"name": "r"}})
    out = subprocess.run(["helm", "template", "t", str(ROOT / "policy" / resources.CHART), "-f", "-"],
                         input=yaml.safe_dump(values), capture_output=True, text=True, check=True).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    kinds = sorted((d["kind"], d["metadata"]["name"]) for d in docs)
    assert ("VaultStaticSecret", "demo-project-resources") in kinds
    assert ("Job", "project-resources-langfuse") in kinds and ("Job", "project-resources-minio") in kinds
    script = next(d for d in docs if d["metadata"]["name"] == "project-resources-minio" and d["kind"] == "ConfigMap")
    script = script["data"]["provision.sh"]
    assert "mc mb --ignore-existing root/project-demo" in script and "--size 10GiB" in script
    assert "mc admin user remove root project-old-rw" in script and "rb " not in script    # never a bucket
    # the read-write account's policy: its bucket, then each grant (write: never delete)
    assert ('policy project-demo-rw "$(statements project-demo "$ALL")" \\\n'
            '  "$(statements models "$PUT")" \\\n  "$(statements shared "$GET")"') in script
    assert 'policy project-demo-ro "$(statements project-demo "$GET")"' in script
    assert "DeleteObject" not in script.split("PUT=")[1].split("\n")[0]


class FakeKeycloak:
    def __init__(self, users, groups=None):
        self.users, self.groups, self.calls = users, groups or {}, []

    def ensure_group(self, name, project):
        g = self.groups.setdefault(name, {"mark": project, "members": set()})
        if g["mark"] != project:
            raise keycloak.Refused(f"group {name} isn't the registry's")
        return name

    def members(self, gid):
        return {u: u for u in self.groups[gid]["members"]}

    def user_id(self, username):
        return username if username in self.users else None

    def add(self, uid, gid):
        self.groups[gid]["members"].add(uid)

    def remove(self, uid, gid):
        self.groups[gid]["members"].discard(uid)

    def delete_group(self, name, project):
        return self.groups.pop(name, None) is not None


def test_groups_hold_exactly_the_records_users_and_go_when_gone():
    kc = FakeKeycloak({"ann", "ben", "cy"}, {"project-demo-members": {"mark": "demo", "members": {"stray"}}})
    rec = records(demo={"groups": {"owners": ["ann"], "members": ["ben", "nobody"]}})
    done = resources.sync_groups(kc, [row("demo", "groups")], rec)
    assert kc.groups["project-demo-owners"]["members"] == {"ann"}
    assert kc.groups["project-demo-members"]["members"] == {"ben"}
    assert done["unknown"] == ["nobody"] and done["removed"] == ["project-demo-members/stray"]
    # gone: both groups deleted
    resources.sync_groups(kc, [row("demo", "groups", T0, T0)], {"project": {}})
    assert not kc.groups


def test_a_group_the_registry_did_not_make_is_never_adopted():
    kc = FakeKeycloak({"ann"}, {"project-demo-owners": {"mark": None, "members": {"x"}}})
    with pytest.raises(keycloak.Refused):
        resources.sync_groups(kc, [row("demo", "groups")], records(demo={"groups": {"owners": ["ann"]}}))
    assert kc.groups["project-demo-owners"]["members"] == {"x"}


def test_keycloak_refuses_an_unmarked_group_over_http():
    class Resp:
        def __init__(self, status, body=None):
            self.status_code, self.body = status, body

        def json(self):
            return self.body

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(self.status_code)

    class Session:
        def __init__(self):
            self.calls = []

        def post(self, url, headers=None, data=None, timeout=None):
            return Resp(200, {"access_token": "t", "expires_in": 300})

        def request(self, method, url, json=None, params=None, headers=None, timeout=None):
            self.calls.append((method, url.split("/admin/realms/r", 1)[1], params))
            return Resp(200, [{"id": "g1", "name": "project-cost-owners", "attributes": {}}])

    s = Session()
    kc = keycloak.Keycloak("http://kc", "r", "c", "secret", session=s)
    with pytest.raises(keycloak.Refused):
        kc.ensure_group("project-cost-owners", "cost")
    assert [c[0] for c in s.calls] == ["GET"]               # looked, changed nothing


def test_the_chart_is_published_once_per_policy_and_values(tmp_path):
    class Checkouts:
        def checkout(self, rev):
            return ROOT / "policy"
    repo = __import__("registry.gatewaychart", fromlist=["HelmRepo"]).HelmRepo(FakeS3(), "b", "project-resources")
    v = {"projects": [{"id": "demo", "langfuse": True, "bucket": None}], "removed": []}
    assert resources.publish_chart(repo, Checkouts(), "a" * 40, v) == "1.0.1"
    assert resources.publish_chart(repo, Checkouts(), "a" * 40, v) is None
    assert resources.publish_chart(repo, Checkouts(), "a" * 40, {**v, "removed": [{"id": "x"}]}) == "1.0.2"
    assert repo.newest()["name"] == "project-resources"


def test_a_deleted_projects_bucket_keeps_its_quota_through_the_grace_period(db):
    with db.tx() as c:
        resources.track(c, resources.wanted(records(demo={"bucket": {"quota_gb": 5}})), T0)
        rows = resources.track(c, resources.wanted({"project": {}}), T0 + dt.timedelta(days=1))
    assert resources.chart_values(rows, {"project": {}})["projects"] == [
        {"id": "demo", "langfuse": False, "bucket": {"name": "project-demo", "quota_gb": 5}}]
    # a quota changed in the record is what it keeps
    with db.tx() as c:
        rows = resources.track(c, resources.wanted(records(demo={"bucket": {"quota_gb": 7}})), T0 + dt.timedelta(days=2))
        rows = resources.track(c, resources.wanted({"project": {}}), T0 + dt.timedelta(days=3))
    assert resources.chart_values(rows, {"project": {}})["projects"][0]["bucket"]["quota_gb"] == 7
