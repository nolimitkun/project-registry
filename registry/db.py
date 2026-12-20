"""Postgres schema and queries. Every write goes through a transaction that also
appends to audit_log, which is never updated or deleted from."""
from __future__ import annotations

import datetime as dt
import json
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SCHEMA = """
create table if not exists resource (
  kind text not null,
  id text not null,
  spec jsonb not null,
  revision bigint not null default 1,
  primary key (kind, id));
-- who may approve as a project's owner (a Keycloak group)
create table if not exists project_owner (project_id text primary key, owner_group text not null);
create table if not exists change_request (
  id bigserial primary key,
  kind text not null, object_id text not null,
  op text not null check (op in ('create', 'update', 'delete')),
  before jsonb, after jsonb,
  state text not null,
  required_approvals jsonb not null,
  replay_report jsonb, bundle_revision text, error text,
  created_by text not null, created_at timestamptz not null default now(),
  updated_at timestamptz not null default now());
create table if not exists approval (
  change_id bigint not null references change_request(id),
  approver text not null, role text not null, decision text not null check (decision in ('approve', 'reject')),
  comment text, at timestamptz not null default now(),
  primary key (change_id, approver));
create table if not exists outbox (seq bigserial primary key, change_id bigint not null references change_request(id),
                                   published_at timestamptz);
create table if not exists publication (
  revision text primary key, seq bigint not null, change_ids bigint[] not null,
  state text not null check (state in ('active', 'superseded', 'rolled_back')),
  policy_revision text not null,
  records jsonb not null,                  -- the records it was rendered from: a rollback restores them
  created_at timestamptz not null default now(), active_at timestamptz);
-- the gateway-policy bundle's publications: a Git commit each (policy.py)
create table if not exists policy_publication (
  revision text primary key, seq bigint not null, change_id bigint references change_request(id),
  state text not null check (state in ('active', 'superseded', 'rolled_back')),
  created_at timestamptz not null default now(), active_at timestamptz);
create table if not exists opa_status (instance_id text primary key, bundles jsonb not null, at timestamptz not null);
alter table opa_status add column if not exists pod text;
create table if not exists audit_log (
  seq bigserial primary key, at timestamptz not null default now(),
  actor text not null, action text not null, object text not null, before jsonb, after jsonb);
create sequence if not exists bundle_seq;
-- how each publisher output is doing (health.py), for /metrics
create table if not exists publisher_health (
  output text primary key, last_success timestamptz, last_failure timestamptz, last_error text);
-- each gateway key id's key (keys.py): when it was issued (or, for a key from before
-- this table, first seen), a rotation asked for and not done yet, and how long its
-- previous key still works after one (previous_until; null: there is none)
create table if not exists gateway_key (
  key_id text primary key, issued_at timestamptz not null default now(),
  rotate_requested_at timestamptz, rotate_requested_by text, grace_seconds integer,
  previous_until timestamptz);
-- the record kinds: a project's records, the catalog's (models, Google APIs, MCP
-- tools, and its settings), and the policy's settings (data classes, autonomy,
-- approvals), as a named constraint so a new kind is one migration
alter table resource drop constraint if exists resource_kind_check;
alter table resource add constraint resource_kind_check check (kind in (
  'project', 'agent', 'exception', 'model', 'google_api', 'tool', 'catalog', 'setting', 'onboarding',
  'serving'));
-- a model onboarding request's run (onboarding.py): its workflow, where it is, its gates
create table if not exists onboarding_run (
  id text primary key, change_id bigint not null, workflow text not null, requester text not null,
  phase text not null, message text not null default '', gates jsonb not null default '{}',
  updated_at timestamptz not null default now());
-- the catalog change a successful run filed (0: the catalog already pointed at its release;
-- -1: the registry refused it, catalog_error says why)
alter table onboarding_run add column if not exists catalog_change_id bigint;
alter table onboarding_run add column if not exists catalog_error text;
-- a successful run's release (its catalog-change output), kept so it can be filed again
alter table onboarding_run add column if not exists release jsonb;
-- where the run's model page is, model-pages/<slug>/ (onboarding.page_slug, modelpages.py)
alter table onboarding_run add column if not exists model_slug text;
-- the pipeline commit the run's template was rendered from (its pipeline-commit annotation)
alter table onboarding_run add column if not exists pipeline_commit text;
-- the pipeline commit the template runs now, as the publisher last read it
create table if not exists onboarding_pipeline (
  template text primary key, commit text, checked_at timestamptz not null default now());
-- a gate decided in the registry; the publisher applies it (applied: the gate still waited)
-- a project's resources (resources.py): one row per project and kind (langfuse, bucket,
-- groups). removed_at: the record no longer asks for it (its grace period runs);
-- gone_at: the grace period is over and its accounts, keys and groups were taken away.
create table if not exists project_resource (
  project text not null, kind text not null check (kind in ('langfuse', 'bucket', 'groups')),
  created_at timestamptz not null default now(), removed_at timestamptz, gone_at timestamptz,
  primary key (project, kind));
-- the kind's last spec the record asked for (a bucket's quota), kept through its grace period
alter table project_resource add column if not exists spec jsonb not null default '{}';
create table if not exists onboarding_gate (
  id bigserial primary key, onboarding_id text not null, workflow text not null, gate text not null,
  decision text not null check (decision in ('approve', 'reject')), approver text not null, comment text,
  decided_at timestamptz not null default now(), applied_at timestamptz, applied boolean,
  unique (workflow, gate));
-- a serving change carried out (serving.py): the replicas set, and why it stopped (error)
create table if not exists serving_apply (
  change_id bigint primary key references change_request(id), applied jsonb not null default '{}',
  error text, at timestamptz not null default now());
-- notifications sent to the webhook (notify.py): one row per event, so none is sent twice
create table if not exists notification_sent (
  key text primary key, sent_at timestamptz not null default now());
-- the template's parameters as the publisher last read them (the request form, unknown names)
alter table onboarding_pipeline add column if not exists parameters jsonb;
-- the states, as a named constraint so a new state is one migration
alter table change_request drop constraint if exists change_request_state_check;
alter table change_request add constraint change_request_state_check check (state in (
  'pending_approval', 'approved', 'publishing', 'active', 'rejected', 'withdrawn', 'failed', 'rolled_back',
  'skipped'));
"""


class DB:
    def __init__(self, dsn: str):
        self.dsn = dsn

    @contextmanager
    def tx(self):
        with psycopg.connect(self.dsn, row_factory=dict_row) as conn:
            with conn.transaction():
                yield conn

    def migrate(self) -> None:
        with self.tx() as c:
            c.execute(SCHEMA)


def audit(c, actor: str, action: str, obj: str, before=None, after=None) -> None:
    c.execute("insert into audit_log (actor, action, object, before, after) values (%s, %s, %s, %s, %s)",
              (actor, action, obj, Jsonb(before) if before is not None else None,
               Jsonb(after) if after is not None else None))


# A project's records, and the catalog's: each model, Google API and MCP tool, and the
# catalog's settings (one record, "settings": tasks, servingNamespaces, MCP targets).
PROJECT_KINDS = ("project", "agent", "exception")
CATALOG_KINDS = ("model", "google_api", "tool", "catalog")
# The policy's parameters reviewers decide (data_classes, autonomy, approvals): like the
# catalog, a change to one may change any project's decisions.
SETTING_KINDS = ("setting",)
# Requests the registry carries out rather than publishes: a model onboarding run
# (onboarding.py), the replicas of a serving namespace's releases (serving.py). Records
# like the rest (approval, audit), not part of any bundle.
REQUEST_KINDS = ("onboarding", "serving")
KINDS = PROJECT_KINDS + CATALOG_KINDS + SETTING_KINDS + REQUEST_KINDS


def resources(c) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {k: {} for k in KINDS}
    for row in c.execute("select kind, id, spec from resource order by kind, id"):
        out[row["kind"]][row["id"]] = row["spec"]
    return out


def apply_change(c, change: dict) -> None:
    kind, oid = change["kind"], change["object_id"]
    if change["op"] == "delete":
        c.execute("delete from resource where kind = %s and id = %s", (kind, oid))
    else:
        c.execute("""insert into resource (kind, id, spec) values (%s, %s, %s)
                     on conflict (kind, id) do update set spec = excluded.spec, revision = resource.revision + 1""",
                  (kind, oid, Jsonb(change["after"])))


def dumps(value) -> str:
    return json.dumps(value, default=str, sort_keys=True)


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def keys_issued(c, key_ids, rows: dict) -> None:
    """Keys the gateway's map has just got fresh: a new key id's, or a rotated one's (rows:
    gateway_key as the publisher read it, so a rotation asked for meanwhile stays asked)."""
    for k in key_ids:
        r = rows.get(k) or {}
        grace = (r.get("grace_seconds") or 0) if r.get("rotate_requested_at") else 0
        c.execute("""insert into gateway_key (key_id, previous_until) values (%(k)s,
                       case when %(g)s > 0 then now() + make_interval(secs => %(g)s) end)
                     on conflict (key_id) do update set issued_at = now(),
                       previous_until = excluded.previous_until,
                       rotate_requested_at = case when gateway_key.rotate_requested_at = %(asked)s
                                             then null else gateway_key.rotate_requested_at end,
                       rotate_requested_by = case when gateway_key.rotate_requested_at = %(asked)s
                                             then null else gateway_key.rotate_requested_by end""",
                  {"k": k, "g": grace, "asked": r.get("rotate_requested_at")})


def keys_reconciled(c, want, cut: dt.datetime) -> None:
    """After the maps are written: a key id from before this table is counted from now, a
    gone one's row goes, and a grace period over by `cut` (when the publisher read the
    table, so its previous key was left out of the maps) is no more."""
    c.execute("insert into gateway_key (key_id) select unnest(%s::text[]) on conflict do nothing", (sorted(want),))
    c.execute("delete from gateway_key where not (key_id = any(%s))", (sorted(want),))
    c.execute("update gateway_key set previous_until = null where previous_until <= %s", (cut,))
