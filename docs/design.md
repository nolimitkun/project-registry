# Design: project registry (phase 2)

> Moved here from nolimitkun/mini-platform-deployment (`docs/project-registry.md`) on
> 2026-11-14. Paths such as `minikube/...` and `scripts/...` are in that repo;
> `policies/` and the record schemas are in this repository's `policy/` (until 2026-11-15
> nolimitkun/gateway-policy).

Status: **proof of concept built and deployed on minikube** (2026-11-13): the
core below, in [nolimitkun/project-registry](https://github.com/nolimitkun/project-registry)
and the `project-registry` and `opa-policy` apps, with a portal page at
`registry.test/portal/`. OAuth clients for callers are not built yet.
[Proof of concept](#proof-of-concept) has what was built, what differs from this
design and what was measured.

Today a project is a file, `projects/<id>.yaml`, changed by pull request.
[multi-project-policy.md](../policy/docs/design.md) records that design and
how it was built. It works for about 200 projects. This document is the next
step, for 1,000 projects or more on several sites, edited through a portal.

## Goals

- **One source of truth.** A registry service holds every project: its
  models, exceptions, limits and budget. The portal reads and writes the
  registry.
- **Small, fast changes.** A change touches one project and is live within
  minutes.
- **Controls a bank needs:** approval by the right people, an audit trail,
  replay of past decisions before publishing, and signed bundles.
- **Decisions don't depend on the registry.** If the registry is down, no
  request decision changes.
- **One path for every change.** The registry's publisher builds and signs
  both bundles: the policy from Git once its policy change is approved, the
  project data once a project change is. A merge to `main` alone doesn't change
  what OPA loads. OPA Control Plane has no place in the gateway's chain, and
  builds only for the platform's other OPA fleets, from what the registry pins
  (see [Where OCP is](#where-ocp-is)).

**Out of scope:** the Rego policy, the record schemas and the gateway-models
chart stay in Git (this repository's [`policy/`](../policy/README.md)),
reviewed by the platform team in pull requests; the registry decides only when a
merged commit reaches OPA. The model and tool catalog was in Git too, and is now
records here like a project's (see [Where the records are](#where-the-records-are-and-their-copies)).

## Architecture

As built (the design's parts not built yet are under [Not built yet](#not-built-yet): OAuth
clients for callers, copies of the bundles to other sites):

```mermaid
flowchart LR
  people[People in the portal<br/>Keycloak login] --> api[Registry API]
  api --> pg[(Postgres<br/>records, settings, changes,<br/>approvals, audit, health)]
  api -->|diff| opap[OPA: required approvals,<br/>what a project can use]
  git[This repository's policy/<br/>Rego, schemas, renderers, chart] -->|new commit| pub
  pg -->|outbox + NOTIFY| pub[Publisher<br/>check, replay,<br/>build and sign]
  pub -->|policy changes, health| pg
  vt[Vault Transit<br/>signing key] -.-> pub
  pub -->|gateway-policy,<br/>gateway-projects| s3[(MinIO<br/>versioned bundles)]
  pub -->|gateway-models chart| helm[(Helm repo<br/>in MinIO)]
  pub -.->|refresh| argo[Argo CD]
  helm --> argo -->|model routes| gw
  pub -->|key maps| kv[Vault KV<br/>gateway API keys]
  kv -->|VSO| gw
  pub -->|agents| ar[agentregistry]
  s3 --> opa[OPA<br/>verifies signatures]
  opa -->|status: bundle revisions| api
  gw[agentgateway] -->|ext_authz| opa
  opa -->|allow + limits in<br/>dynamic metadata| gw
  gw -->|descriptors with<br/>limitOverride| rl[rate-limit service]
  api -->|/metrics: budgets, prices,<br/>output health| prom[(Prometheus)]
  prom -->|alerts, status page| api
  gw -->|access log, with project and key| loki[(Loki)]
  loki -->|hourly| usage[Usage job<br/>Parquet, DuckDB]
  usage -->|raw, fact, daily, dims| ub[(MinIO<br/>registry-usage)]
  ub -->|Usage page| api
```

## Decisions

### Limits travel with the decision

This is the decision the rest depends on.

- **OPA returns the limits.** Each project's limits and budget are fields in
  the `gateway-projects` data bundle. The allow decision returns them as gRPC
  `dynamic_metadata`.
- **The gateway applies them.** agentgateway reads that metadata in CEL as
  `extauthz.*`, and each rate-limit descriptor sets `limitOverride` from it,
  for example `{"unit": "minute", "requestsPerUnit": extauthz.rpm}`.
- **Per key too.** A project's `key_limits` gives single keys (its own or
  its agents') limits and a budget of their own, no higher than the project's.
  The decision carries them as `key_*`, unlimited for a key without; the
  gateway counts them under `(project, key_id, kind)` next to the project's
  `(project, kind)`, and either one used up answers 429.
- **The rate-limit service counts.** It honours an override for any
  descriptor in a known domain, with no entry for the project in its config.
  Its config shrinks to the domain and a default entry with a limit of 0, and
  stops changing with projects.

What this fixes:

- **A limit change is atomic.** It is one field in one project's data, so it
  goes live in the same bundle as the project's access.
- **No more paths out of step.** Today a project change reaches OPA, the
  rate-limit config and the alert rules separately. That gap, and a new
  project being let through without limits until the rate-limit sync, both
  go away.
- **No tiers.** An earlier draft had a fixed set of tiers. The spike showed
  the value itself can travel, so each project gets its own number.

**Every override expression needs a default of 0**, for example
`has(extauthz.rpm) ? extauthz.rpm : 0`. agentgateway skips a descriptor whose
expression fails to evaluate, which means no limit. With the default, a
project OPA allows but has no limits for is refused.

Metadata, not a request header. A client cannot forge `extauthz.*`, and a
header would also have to be stripped before the upstream call.

### Two signed bundles, no OCP

| Bundle | Roots | Built by | When |
|--------|-------|----------|------|
| `gateway-policy` | `gateway`, `system`, `portal` | the publisher, from a commit on `main` | when that commit's policy change is approved (a few times a week) |
| `gateway-projects` | `projects`, `exceptions`, `agents`, `registry` (the catalog) | the publisher | on every approved change |

- **Signing:** the publisher signs both. The key lives in Vault Transit and
  is never exported, and the publisher's Vault role can only sign with it.
  `opa build` hashes the files with a throwaway key, and the token is signed
  again through Transit (`registry/bundles.py`).
- **Verification:** OPA verifies each bundle with the public key in its
  `keys` config and refuses a bundle without a valid signature. A bundle that
  fails verification leaves the last good one active (`persist: true`).
- **Roots:** each bundle declares its roots in `.manifest`, and the roots are
  disjoint, as today (`policies/gateway-projects`).
- **Versions:** each bundle is written under its revision. A `latest` object
  points at the active revision, so a rollback is moving `latest` back.

### Callers authenticate with JWTs

- **One OAuth client per project or agent.** Each project gets a client in Keycloak
  (client credentials), and its tokens carry a `project` claim.
- **The gateway validates tokens** against Keycloak's JWKS. OPA reads the
  project from the claim instead of the API key's metadata.
- **The key path goes away.** Keys are created in Vault, synced by VSO and
  pushed to the gateway over xDS. That chain grows with every project and is
  removed.
- **The registry manages the clients.** It creates, rotates and revokes them
  through Keycloak's admin API. A client secret is shown once, in the portal.
- **Migration:** OPA accepts both the claim and the API key metadata while
  projects move over. API keys get an end date.

### One validation library

`gen-projects.py`'s loading, model resolution, agent checks and schema
validation become a library:

- the registry calls it when a change is submitted;
- the publisher calls it when it renders;
- CI keeps calling it on the YAML during migration.

The model choices a project sees are the intersection of the catalog in Git
and the model registry's versions in lifecycle `prod`, so a model the
onboarding pipeline promotes shows up without a catalog edit.

### Approval rules are policy

The registry sends a change's diff to OPA and asks
`data.portal.required_approvals`. The answer has three parts (`policy/policies/gateway/portal.rego`):

- **Triggers, in code:** what a change does (`project.limit_raised`,
  `project.data_class_changed`, `agent.autonomy_raised`, `model.price_changed`, ...).
- **Who approves each trigger, in data:** the `approvals` setting, a registry record
  reviewers change in the portal like any other.
- **Floors, in code, that no setting can lower:** a project's owner for its project,
  agents and exceptions; the platform team for a new project, the policy, the catalog
  and the settings; security for the policy and the settings. So nobody can weaken the
  approval of the settings through the settings.

Today's approvals setting, with the floors:

| The change | Approved by |
|------------|-------------|
| Add or remove models within the data class, lower a limit, edit a description | the project owner |
| Raise a limit or the budget | plus the cost owner (a key's own limits, which stay within the project's, need only the project owner) |
| Change `data_class` or widen the placement, add an exception, a wildcard in `mcp_tools`, create an agent beyond `read-only` or raise an agent's `autonomy` (or give it more tool risks) | plus security |
| Create a project | the platform team and security |
| Turn on a project's `deployments` (direct calls to every on-prem model deployment, past the catalog) | plus the platform team and security (floors) |
| A model or Google API: new, or any change but its price or `auto`; a tool made less risky, or a new one classed below `irreversible`; the MCP targets or serving namespaces | the platform team and security |
| A model's `auto` alone | the platform team (the change shows what `auto` would pick) |
| A model's price | the platform team and the cost owner |
| A policy commit, or a setting | the platform team and security (floors) |

Two rules hold for every change:

- **Four eyes:** nobody approves their own change.
- **No bypass:** platform admins can't skip approval either.

Who may propose a change at all is policy too, `data.portal.may_submit`
(with the requester's groups and the project's owner group as input):

- **A new project:** anyone signed in may request one. The platform team and
  security approve it.
- **Anything else:** the project's owner group, for the project and for its
  agents and exceptions, and the platform team. Everyone else gets 403.

### "Active" comes from OPA

- **OPA reports.** Every OPA runs the status plugin and reports the bundle
  revisions it has loaded to the registry's `/opa/status`, with its pod name
  as a label.
- **Active means every ready OPA.** A change is `active` once every ready pod
  behind the OPA Service (its EndpointSlices, which the registry may list) has
  reported a revision at or after the change's. A replaced pod stops counting
  at once. Without access to the Kubernetes API, the registry falls back to
  every OPA that reported in the last 5 minutes. With several sites, it would
  be every site's OPA.
- **Checked without a report.** OPA reports only when something changes, so
  the publisher's loop checks on every round too.
- **Late changes alert.** A change that isn't active within a set time raises
  an alert (not built yet).

### The registry is off the request path

- **Requests keep working.** OPA keeps deciding with its cached bundles. While
  the registry is down, nobody can change a project; nothing else stops.
- **Modest availability.** One Postgres primary with a standby and
  point-in-time recovery is enough.
- **Multiple sites.** The registry runs on one primary site. Bundles are
  copied to an object store on each site, and each site's OPA pulls only from
  its own.

## Data model (Postgres)

```
project(id, owner_group, data_class, placement, routing, limits jsonb,
        budget_usd_per_30_days, mcp_tools[],
        status[active|suspended|deleted], revision)
project_model(project_id, model)              -- explicitly granted models
exception(project_id, models[], why, owner, expires_at)
agent(project_id, name, autonomy, models, mcp_tools, ...)  -- as in agents/*.yaml today
oauth_client(project_id, client_id, created_at, rotated_at, revoked_at)
gateway_key(key_id, issued_at, rotate_requested_at, rotate_requested_by,
            grace_seconds, previous_until)   -- built: rotating a key in place
change_request(id, project_id, diff jsonb, state, required_approvals jsonb,
               replay_report jsonb, bundle_revision, created_by, created_at)
approval(change_id, approver, role, decision, comment, at)
audit_log(seq, at, actor, action, object, before jsonb, after jsonb)
outbox(seq, change_id, published_at)
```

- **The audit log is append-only.** It is exported to WORM storage and the
  SIEM.
- **Change states:** `pending_approval → approved → publishing → active`.
  A change can also end in `rejected`, `withdrawn` (by its author or the
  platform team, before it is published), `failed` or `rolled_back`.

## Publishing

The publisher:

1. **Takes approved changes** from the outbox. Changes are batched, at most
   one publish every 30 seconds.
2. **Renders** every project's `data.json` with the shared library. Only the
   changed projects differ, and the output has a stable hash.
3. **Replays** recent decision logs from Loki (`REPLAY_SINCE`: 24 hours by
   default, a week in the deployment, Loki's retention; at most `REPLAY_LIMIT`,
   2,000, decisions, the most recent first) against the new data bundle
   and the active policy bundle (`registry/replay.py`; `scripts/policy-replay.py`
   does the same from a checkout):
   - decisions change only for the changed projects: continue;
   - decisions change for any other project: stop and mark the change
     `failed`. This is the safety valve.
4. **Works out what `auto` picks** for each project and task, before and
   after (`registry/picks.py`), which the replay can't show: it compares
   allowed verdicts only. A pick left on a KServe model nobody serves (no
   replicas, or gone) stops the change, as at its submit, where the moves
   are filed as the approvers' evidence: one moved onto such a model, or one
   on a model whose `deployment` the change repoints (a release promoted
   under the catalog name moves no pick).
5. **Builds, signs and uploads** the bundle under its revision, then moves
   `latest`.
6. **Waits for OPA** to report the revision, then marks the change `active`.

**A policy change** goes through the same publisher. Its source is Git, not
the portal: the pull request is reviewed and tested there (CI: `opa test`,
the two-bundle load), and merging it changes nothing yet. Every `POLICY_POLL`
seconds (60 by default; the deployment sets 15) the publisher checks `main`. For a new commit it:

1. runs `opa test`, and builds and signs the bundle without activating it;
2. renders the records with that commit's `gen-projects.py`;
3. replays recent decisions under the active bundles and under the new pair.
   A policy change is expected to change decisions, so the replay is a
   report for the approvers, not a stop. Two mixed pairs are replayed too
   when the data format changes, because each OPA loads the two bundles on
   its own: the old policy with the new data, and the new policy with the
   old. If either decides a request differently from both full pairs, the
   commit is refused, and the change is staged (first a policy that reads
   both formats);
4. files a change request of kind `policy`, shown in the portal with the
   commit, a link to its diff and the replay.

`portal.rego` decides its approvals: the platform team and security. Once
approved, the publisher activates the records rendered at the commit, if
they differ, then the policy. If either bundle moved while the change waited,
it is checked again first: an unsafe result fails it, and an outcome the
approvers didn't see sends it back to them. A newer commit supersedes a
change still waiting, and a commit whose test fails is filed as `failed`.
A commit that changes nothing in `policy/` (the registry's own code only) is followed
with no change request: OPA gets the same bundle under the new commit, so the active
policy stays on the branch. A commit that changes only inert files in `policy/` (docs,
CI, tools no publish runs) and neither bundle is recorded as `skipped`, with no
approval; OPA keeps the active commit. Every other file is presumed to matter: the renderers, the schemas and the
gateway-models chart act through the active commit, so a change to them must become
active even when today's bundles come out the same.
Before merging, `scripts/policy-replay.py` gives the replay from a checkout.

**Order of operations:**

- **A new project:** create the OAuth client first, then publish the bundle
  that allows it.
- **A removed project:** publish the bundle with status `deleted`, wait until
  it is active, then revoke the client.
- **A rollback:** point `latest` at the previous revision, one action in the
  portal, recorded in the audit log.

## Budgets and reporting

- **Budget alerts:** the registry exports `project_budget_usd{project}` on
  `/metrics`, which Prometheus scrapes through the pod's annotations. One alert
  rule, `GatewayProjectBudgetForecast`, joins it `on(project)` with the last
  24 hours of spend, so the number of rules no longer grows with projects, and
  a budget changed in the registry is the one the alert uses. Built.
  A key with a budget of its own gets `key_budget_usd{project, key_id}` and
  `key_spend_30d_usd`, its last 30 days from the usage ledger (the gateway's
  metrics have no key label), and one rule, `GatewayKeyBudgetHigh`, compares
  them; it lags the ledger's hourly run. Built.
- **Price drift:** budgets are charged at agentgateway's built-in price table
  (`llm.cost.total`; no CRD takes our own prices), while `auto` and the portal
  use the catalog's. The registry exports `model_price_usd_per_million_tokens`,
  labelled like the gateway's token metrics (a KServe model under its served
  name), and `GatewayModelPriceDrift` fires when what the gateway charged for a
  model differs from its tokens at the catalog price, which also catches a new
  model the gateway's table doesn't know (charged $0). Built.
- **Usage page** in the portal: spend and usage per project, agent, key and
  model, each project's and each budgeted key's 30 days against its budget, and a project's dearest
  requests with their trace ids. Read from a ledger of the gateway's access log
  rather than Prometheus, whose 15 days, counter resets and project-only labels
  can't answer per key or per month: an hourly job (`registry/usage.py`) takes
  the lines from Loki into Parquet in MinIO and shapes them with DuckDB
  (deduplicated per request, models named as the catalog does, joined with
  that day's records); the API queries the daily files in process and shows
  each caller only its projects (all of them to the platform team and cost
  owners). Built. Not built: users rather than keys (needs OAuth clients),
  and Iceberg and a query engine for when one process per hour is too few.
- **The budget window** stays the rate-limit service's fixed 30-day window
  (`budget.usd_per_30_days`), now sent as an override with unit `month`.

## API

Built in the proof of concept. `{collection}` is `projects`, `agents`,
`exceptions`, the catalog's `models`, `google-apis`, `tools` and `catalog`, or
`settings`; every edit creates a change request, and the record changes only once it
is published.

```
GET    /{collection}                  GET    /{collection}/{id}
POST   /{collection}/{id}             create  (body: {"spec": {...}}; a project also
                                               needs "owner_group")
PATCH  /{collection}/{id}             update  (body: {"spec": <JSON merge patch>})
DELETE /{collection}/{id}             delete
GET    /changes/{id}                  the diff, approvals needed and given, replay
                                      report, state, bundle revision
GET    /changes/{id}/diff             a policy change's files with unified diffs (the portal shows them)
POST   /changes/{id}/approve|reject   (body: {"comment": ...})
POST   /changes/{id}/withdraw         its author or the platform team, before it is published
POST   /changes/preview               what a submit would file (checked as a submit is: who must
                                      approve, the change field by field), without filing it
GET    /me                            the caller's name and groups (the portal shows what fits them)
GET    /usage                         spend and usage of a date range (default the last 30 days), per
                                      project, agent, key and model, for the projects the caller may see
GET    /usage/requests                a project's requests of one day, the dearest first
GET    /portal/                       the portal; /portal/config.json is where the browser logs in
GET    /projects/{id}/effective       what it can use now, asked of the gateway's OPA (data.gateway.lib)
GET    /projects/{id}/keys            its keys and its agents': issued, a rotation asked for, previous key until
POST   /projects/{id}/keys/{key}/rotate           a fresh key for the key id (body: {"grace_hours": 0-168,
                                      default 24}); the platform team or its owners, no change request
POST   /projects/{id}/keys/{key}/revoke-previous  ends a rotated key's grace period now
GET    /status                        OPA's loaded bundles against the published ones, publisher outputs,
                                      the usage ledger, the gateway's and the registry's alerts
POST   /explain                       would the gateway allow this call (project, key, model/tool/API), and why not
GET    /audit                         the audit log (actor, action, q); approver groups only
GET    /changes                       state, kind, q (object or author), limit, offset; awaiting=me
GET    /publications                  published revisions, newest first
GET    /export                        every record (the format of the seed and the snapshots)
GET    /internal/bundles/{bundle}     the active bundle, for policy-replay.py (cluster-internal)
GET    /metrics                       project_budget_usd, key_budget_usd and key_spend_30d_usd, gateway_key_issued_timestamp_seconds, model_price_usd_per_million_tokens and each publisher output's health, for Prometheus (cluster-internal)
POST   /rollback/{revision}           platform team only
POST   /opa/status[/{partition}]      OPA's status reports (cluster-internal)
GET    /healthz
```

Designed, not built yet: `GET /projects?owner=me` and
`POST /projects/{id}/clients[/rotate|/revoke]`.

### Using it

**In a browser:** `http://registry.test/portal/`. Add `registry.test` to the
`.test` hosts in `/etc/hosts` (README, "Reaching the ingress"). Log in with a
Keycloak account of the realm. The portal shows:

- projects, what each can use now (as OPA decides it), and the changes to each;
- agents, exceptions and the catalog, read only;
- a status page: what each OPA pod loaded, the publisher's outputs, the usage
  ledger and the alerts;
- why a call is refused, under the policy loaded now;
- the audit log, filters and paging on the changes, CSV export;
- a form to propose a change (a JSON merge patch over the record) or to
  request a new project;
- every change request with its diff, its approvals and the replay report,
  with approve, reject and withdraw;
- policy changes: each new commit on `main` of `policies/gateway`, with its
  subject, a link to the diff on GitHub and its replay report;
- the published bundles of both kinds, with rollback for the platform team.

It logs in with the authorization code flow and PKCE through the public client
`project-registry`, and calls the API with that token.

**From the command line**, the same API. Through the ingress at
`http://registry.test`, or with a port-forward:

```bash
kubectl -n mini-platform port-forward svc/project-registry 8080:8080
kubectl -n mini-platform port-forward svc/keycloak 8090:80
```

Log in as a Keycloak user of the realm, through the registry's client:

```bash
TOKEN=$(curl -s -H 'Host: keycloak.test' \
  -d grant_type=password -d client_id=project-registry -d username=platform-user \
  --data-urlencode "password=$PASSWORD" \
  http://127.0.0.1:8090/realms/mini-platform/protocol/openid-connect/token | jq -r .access_token)
```

The `Host` header makes the token's issuer `http://keycloak.test/...`, which the
registry checks. The passwords are in Vault: `platform-admin` and `platform-user`
in `mini-platform/keycloak-sso`, `security-reviewer` and `cost-owner` in
`mini-platform/keycloak-registry-users`.

Lower a project's request limit, then let someone else approve it:

```bash
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"spec": {"limits": {"requests_per_minute": 30}}}' http://127.0.0.1:8080/projects/admin
curl -s -X POST -H "Authorization: Bearer $OWNER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"comment": "ok"}' http://127.0.0.1:8080/changes/<id>/approve
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/changes/<id>
```

The change is `active` within seconds of its last approval (about 6 s measured: the
approval wakes the publisher, and OPA checks for a new bundle every 2–5 s). Every
imported project's owner group is `project-owners` (`platform-user`), so a
change `platform-admin` proposes is approved by an owner who isn't its author;
`cost-owner` and `security-reviewer` hold the other two roles.

### Where the records are, and their copies

The projects, agents and exceptions, the catalog (models, Google APIs, MCP tools
and the catalog's settings), and the policy's settings (`data_classes`, `autonomy`,
`approvals`) live only in the registry's database. This repository's `policy/` has
their format and the renderers, not a copy: no `projects/*.yaml`, no
`catalog/*.yaml`, no `settings/*.yaml`, no generated `policies/gateway-projects/`
data, no export pull requests.

- **Copies:** the CronJob `project-registry-snapshot` (03:00 UTC) writes every
  record to `registry-snapshots/<time>.json` and `latest.json` in the bundle
  store, and every published data bundle revision is kept. Neither is a backup
  of the database (approvals, audit log, when each gateway key was issued: a
  restored registry counts every key from the restore, so `GatewayKeyOld` waits
  90 days from then). To take one now:
  `kubectl -n mini-platform create job --from=cronjob/project-registry-snapshot snapshot-now`.
- **An empty registry** (the import job, `registry/importer.py`) loads the
  latest snapshot, or on a new cluster the seed,
  `minikube/gitops/project-registry/files/seed.yaml`: the platform's own
  projects. The seed is read only then; it is not kept current.
- **What reads the records,** from the registry: the publisher writes the
  gateway's API keys to Vault (below), applies the registered agents to
  agentregistry after each publish and every hour; `scripts/policy-replay.py`
  gets the active data bundle from `/internal/bundles/gateway-projects`.
- **The gateway's API keys** (`registry/keys.py`). The publisher writes two maps
  in Vault's KV (`GATEWAY_KEYS_MOUNT`), one entry per key id the records list
  (`gen-projects.py --keys`), plus a rotated key's previous one in the gateway's
  map during its grace period (below): `agentgateway-api-keys`, the key and its
  `{project, key_id}` metadata as agentgateway reads them, and
  `agentgateway-client-keys`, the raw keys. Nothing else in Vault holds a gateway
  key: each client's copy (kagent's, an agent's, Open WebUI's, the onboarding
  pipeline's) is a VSO transformation of the clients' map in the deployment repo
  that picks a key id and names the field. A new key id gets a random key, a key
  id no record lists is dropped from both maps (revoked), an existing one keeps
  its key; the gateway's map is written first, so the gateway knows a key before a
  client holds it. It runs after each data bundle and every five minutes, which
  also mends a map edited by hand, and at once for a rotation asked for or a
  grace period that ends. Its Vault role may write those two paths and
  nothing else in the KV mount.
- **Rotating a key keeps its key id.** The project's owners or the platform
  team ask for it (portal, `POST /projects/{id}/keys/{key}/rotate`); it is not a
  change request, since nothing the policy decides changes. The publisher wakes
  and gives the key id a fresh key in both maps; the previous key stays in the
  gateway's map only, as `<key id>.previous` with the same `{project, key_id}`
  metadata, so OPA, the limits, usage and alerts see one key id throughout. It
  is dropped when the grace period ends (0 to 7 days, `revoke-previous` ends it
  early; 0 revokes it in the same write, for a key that leaked). The clients'
  copies take the new key on their next refresh (15 s); one that reads its key
  from an environment variable needs a restart within the grace period. The
  `gateway_key` table holds each request, each grace period and when each key
  was issued (a key from before the table: when the publisher first saw it),
  served as `gateway_key_issued_timestamp_seconds{project, key_id}` for the
  alert on keys not rotated for 90 days.

### The registry as the front door

Everything a team asks the platform for is a record here, approved, audited and
carried out the same way; the systems behind are set up from the approved records,
never edited by hand. Each kind follows one pattern: a schema, approval rules in
`portal.rego`, a publisher step that is idempotent and runs again on a timer (so it
mends a hand edit), a row in the publisher's health, and a portal tab.

- **MCP servers in agentregistry.** The catalog settings' `mcpServers` (name, then
  `title`, `description`, `url`); the publisher applies them with the agents
  (`sync_agentregistry`). A `catalog` change: the platform team and security.
- **Model onboarding** (`registry/onboarding.py`). An `onboarding` record is one run of
  the onboarding pipeline: its spec is the workflow's parameters (`hf-repo`,
  `hf-revision` required; the pipeline's prepare step checks every parameter). A
  `serving-config` that sets `trust-remote-code` is refused at filing unless the request
  also sets `allow-remote-code: "true"`, the audited exception, which the portal shows
  the approvers (as `allow-pickle`). This is the only way to start a run: the pipeline
  has no other entry, and the platform's bundle carries the local run profile, so a
  request names the model, its commit, `vllm-version` and `baseline-class`. Anyone
  signed in may ask; the platform team and security approve; it can't be edited,
  only withdrawn (deleted, which stops the run). Once its create change is active,
  the publisher submits a Workflow from the `model-onboarding` WorkflowTemplate in
  `ONBOARDING_NAMESPACE`, named `onboard-<id>-<change id>`, and follows it
  (`onboarding_run`: phase, and each gate waiting, deciding, approved or rejected).
  A gate is decided in the portal or by `POST /onboarding/{id}/gates/{gate}`
  (`decision`, `comment`): by a role `portal.gate_approvers` names (security: the
  security team; prod: the platform team), never by the requester. The publisher
  then acts as the pipeline's approval sensor: impersonating `onboarding-approver`,
  the one identity the pipeline's admission policy lets write `approval-*` records,
  it writes `approval-<workflow>-<gate>` and resumes the gate's wait node; the
  pipeline's gate-check reads the record as before. A run with a `catalog-name` ends
  with its release (the pipeline's `catalog-change` output), which the publisher files
  as a catalog change in the requester's name: the release fields of a model the
  catalog has, or a new KServe on-prem model at price 0 with `auto: false`, so whether
  `auto` may pick it stays a decision of its own. A new model at price 0 needs no cost
  owner (it can't raise any project's spend), so the release needs the platform team
  and security, whoever asked; a price set later is the cost owners' to decide. A
  release whose catalog change was withdrawn or failed stays so until its requester or
  the platform team asks for it again (`POST /onboarding/{id}/release`, "File it
  again" in the portal); the publisher then files it anew, with the approvals the
  policy asks for then. The run keeps its release, so this works after Argo has
  cleaned up the workflow. A run's model page, the pipeline's own record of every run
  of the model (each step's verdict, metrics, findings and evidence, the tuned config,
  lifecycle events), shows in the portal: the registry works out where the pipeline
  puts it from the request's repository and commit, as `publish_model_page.py` does
  (not the run's `model-slug` output, a Kubernetes name), and reads
  `model-pages/<slug>/index.json` from the pipeline's bucket; a catalog model's page
  is that of what it serves (its `servedModel`, `<repo>@<commit>`), so models onboarded
  with `submit.sh` before the registry ran onboardings have theirs too
  (`MODEL_PAGES_BUCKET`), read only (`GET /onboarding/{id}/page`, or by catalog model,
  `GET /models/{id}/page`). Each run records the pipeline commit it ran with: the
  publisher reads the template's `onboarding.mini-platform/pipeline-commit`
  annotation (`<owner>/<repo>@<sha>`; a bare sha is a pin from before the pipeline moved
  into mini-platform-deployment, in the old model-onboarding-pipeline repo), which the
  platform's pin script sets, and puts it on the Workflow and the
  run; `GET /onboarding/pipeline` and the Onboarding tab show the commit the template
  runs now. A restore from a snapshot brings
  the requests back but no runs: nothing is submitted again.

  The request form comes from the pinned template: the publisher stores the
  template's parameters (name, default, description, whether a value is required) with
  its commit, `GET /onboarding/pipeline` returns them, and the portal asks for the four
  fields every request states, then lists the rest with their defaults and descriptions
  (only changed values are sent). A parameter the template doesn't declare is refused at
  filing (422); before the publisher has read the template, the pipeline's prepare step
  still is the check. A run's steps (its pods and gate waits: name, phase, times,
  message) are `GET /onboarding/{id}/run/steps`, for anyone signed in; a step's log,
  its last 2,000 lines, is `GET /onboarding/{id}/run/steps/{node}/log`, for the
  requester, the platform team and security only (a log holds what the status doesn't:
  paths, scan findings, the judge's answers). The registry reads it from the Argo Server
  (`ARGO_SERVER_URL`, auth mode server, read-only): the pod's while it lives, and once
  `podGC` has removed it, the copy the workflow archived (`archiveLogs`), which the Argo
  Server reads with the template's artifact credentials.
- **Serving** (`registry/serving.py`). A `serving` record per serving namespace
  (`serving/model-prod`) says how many replicas the KServe releases it lists run:
  `{"replicas": {"<release>": n}}`. Releases it doesn't list are left alone (the
  portal shows them as unmanaged); one change can swap the models on a GPU, one release
  to 0 and another to 1. The platform team proposes and approves it. At filing the
  registry checks that the namespace is one it may scale (`SERVING_GPUS`, the
  namespace's GPUs, e.g. `{"model-prod": 1}`), that the releases exist, that every
  release's replicas after the change (the change's, or the live count for one it
  doesn't list) times the GPUs its template asks for fit those GPUs, that no
  onboarding run borrows the namespace's GPU now (a `gpu-handover-<workflow>`
  ConfigMap, written by the pipeline's free-gpu step, whose restore-gpu would undo the
  change), and, as for a catalog change, that `auto` keeps picking only served models
  (`picks.impact`, with the change's replicas for the releases it lists). Once active,
  the publisher patches each listed release's `spec.replicas`, scale-downs first so a
  swap never asks for more GPUs than there are, and records the outcome
  (`serving_apply`: what it set, and the error that stopped it). It does this once per
  change and never reconciles: the pipeline scales these releases too (deploy-prod,
  free-gpu, restore-gpu), and the record is a decision, not a controller. A patch that
  fails before anything changed is tried again next round; one that fails halfway is
  recorded and left for a new change. `GET /serving` lists the namespaces,
  `GET /serving/{ns}` their releases (live replicas, GPUs each, what the record asks),
  the GPUs in use, any run borrowing them and the last change; the portal's Serving tab
  is its editor, and a succeeded run's "Serve this release" opens it with that release
  at 1 (and others at 0 if the GPUs need it).
- **What waits for whom.** `GET /inbox` is computed, not stored: the pending changes
  the caller may approve (`yours`), the onboarding gates they may decide
  (`decide_gate`'s rules: a role `gate_approvers` names, not their own request), and
  their own runs that ended in the last week; `count` (the first two) is the portal's
  badge. With `NOTIFY_WEBHOOK_URL` set, the publisher also posts one message per event
  (`registry/notify.py`): a change filed and waiting, a gate waiting, a run ended, a
  serving change carried out or stopped. The body is Slack's incoming-webhook shape,
  `{"text": ...}`, with a link into the portal (`PORTAL_URL`). An event is recorded in
  `notification_sent` once the webhook took it, so a restart doesn't resend it and a
  webhook that is down gets it later, in order; events older than a day are never sent,
  so turning the webhook on doesn't replay the backlog.

### Project resources

A project record's `resources` asks the platform to set up its tools: a Langfuse
project (`langfuse: {}`), a MinIO bucket `project-<id>` with a read-write and a
read-only account (`bucket: {quota_gb}`), and Keycloak groups `project-<id>-owners`
and `project-<id>-members` with exactly the users it names (`groups`). Adding one, or
a bigger quota, needs the platform team (a floor in `portal.rego`); dropping one, or
changing who is in the groups, is the project owner's. A bucket's `grants` let its
read-write account into the platform's other buckets: `read`, `write` (get and put,
never delete, so what it writes stays, as the onboarding pipeline's published weights
in `models`) or `readwrite`. Adding or widening a grant needs the platform team too;
narrowing or dropping one is the owner's. The onboarding pipeline's own MinIO account
is such a bucket's account (project `model-onboarding`).

The publisher keeps them current (`registry/resources.py`, outputs `resources` and
`groups`), after every data bundle and every five minutes:

- `project_resource` holds each project's kinds. A kind the record drops, or the
  project's deletion, starts a 7-day grace period, and asking for it again within it
  changes nothing. After that it is gone: its accounts, API keys, credentials and
  groups are taken away. A bucket and a Langfuse project's data are never deleted by
  the registry: a person does that.
- Credentials live in Vault, `<mount>/project-resources/<project>`: the Langfuse key
  pair and the bucket's secret keys (its access keys are `<bucket>-rw` and
  `<bucket>-ro`), made once and kept. VSO delivers them as Secret
  `<project>-project-resources`.
- The `project-resources` chart (`policy/charts/project-resources`) is published
  next to `gateway-models`, with the projects as its values, and Argo CD installs it:
  the Secrets, and the Jobs that create the Langfuse projects, buckets and accounts.
- Groups go through the registry's own Keycloak client. It touches only groups it
  made (attribute `project-registry-project`), so a project can never take over a
  realm group such as `cost-owners`. A user Keycloak doesn't know is skipped and
  logged.

`GET /projects/{id}/resources` says where each kind stands; the portal shows it on
the project page and edits it in the project form.

### Rotating the signing key

OPA verifies each bundle with the one key its config names for it
(`signing.keyid`), whatever key id the signature itself carries. So the
builders and OPA move to a new key in a single change, and the active bundles
are signed again for the new key:

1. Create the new version in Vault: `vault write -f transit/keys/opa-bundles/rotate`.
   The publisher keeps signing with the pinned version (`keyVersion`), so
   nothing changes yet.
2. Publish the new version's public key in a field of its own, next to the old
   one, for example version 2:
   `vault kv patch mini-platform/opa-bundle-signing public_key_v2="$(vault read -format=json transit/keys/opa-bundles | jq -r '.data.keys["2"].public_key')"`.
   Nothing reads it yet: an OPA pod that restarts now still gets version 1's
   key from `public_key`.
3. In one commit, set `signing.keyVersion: 2` and `signing.keyid: opa-bundles-v2`
   in the `project-registry` values, and `signing.keyid: opa-bundles-v2` and
   `signing.publicKeyField: public_key_v2` in the `opa-policy` values, and merge it.
4. The rest is automatic:
   - **Publisher:** it sees that the active bundles are signed with another key
     and signs them again: the same commit, and the same records in a new data
     revision. No approval, since the content is unchanged.
   - **New OPA pods** start with the new key and become ready once the re-signed
     bundles are there.
   - **Old OPA pods** keep the bundles they have loaded and refuse the re-signed
     ones, so the rolling update has no gap.
   - **Publishing:** a change published while the rollout runs reaches the new
     pods only.
5. When the rollout is done, retire the old version:
   `vault write transit/keys/opa-bundles/config min_encryption_version=2 min_decryption_version=2`.
   `min_encryption_version` is what stops a signature with version 1 (Transit
   counts signing as encryption), `min_decryption_version` hides it from reads.
   Version 1 still exists until `transit/keys/opa-bundles/trim`, which
   deletes it for good. The old `public_key` field in KV can stay, since
   nothing reads it.

Done on the cluster on 2026-11-13, from version 1 to 2. A gateway call every
second throughout got 101 of 101 answers. The new OPA pod refused the v1
bundles until both builders had re-signed (about 50 seconds), then took over
from the old pod. That run also found and fixed a flaw in activation: a
change published right after an OPA rollout stayed `publishing`, because the
replaced pod's last report still counted.

## Where OCP is

Before phase 2, OCP built both of the gateway's bundles from Git and uploaded them to
MinIO. Phase 2 took it out of the gateway's chain (below), and it is back for the
platform's other OPA fleets, the first one being Kubernetes admission:

- **Not in the gateway's chain.** OCP 0.11 still can't sign a bundle, has no check
  before publishing, and builds bundles itself, so it can't pass on the registry's
  signed ones: OPA would have to stop verifying. The gateway's OPA scales on its own:
  its replicas each pull the signed bundles from MinIO.
- **The registry pins what OCP builds** (`registry/ocp.py`, the publisher's `ocp`
  output). OCP's git sources, one per fleet directory of `policy/` (`policies/admission`,
  and `policies/platform`, which a stack mounts into every bundle labelled `fleet:
  admission`), are set to the active policy commit, so a change to a fleet's policy is
  a policy change, approved like the gateway's; OCP never follows a branch. The facts
  the fleets check against (`data.registry`: the gateway's key ids, the catalog
  models' deployments, the serving namespaces) are pushed from the active records.
  The publisher pins after each change of either, every five minutes, and within
  30 s of finding a source reset: OCP's config has the fleet sources only as
  placeholders (a bundle can't require a source its config lacks), and reloads them
  on a restart, so until the registry pins again a fleet's bundle has the facts but
  no policy (the admission webhook ignores a failure, so this fails open).
- **What OCP adds:** composing a shared library with each fleet's policy (stacks, by
  label), rebuilding within about 30 s of a pin, more destinations (S3, GCS, Azure)
  and a bundle per fleet, with its build status in its API.
- **Unsigned:** a fleet's OPA trusts its bucket's write rights (only OCP's MinIO
  account may write it), not a signature.

### Why OCP left the gateway's chain

In phase 2:

| OCP did | Phase 2 | Why not OCP |
|----------------|---------|-------------|
| Builds bundles from Git | the publisher builds `gateway-policy` from an approved commit, and `gateway-projects` from Postgres | project data no longer comes from Git, and a commit needs an approval first |
| Uploads to the object store | the publisher uploads both | one upload needs no service |
| Pulls HTTP data sources on a timer | the publisher pushes on approved changes | a timer leaves no place for checks before publishing |

And phase 2 needs three things OCP 0.10 doesn't do:

1. **Signing.** OCP has no signing option in its config or its code.
2. **Checks before publishing.** Replay and approval have to pass before a
   bundle goes out. OCP publishes whatever it builds.
3. **Activation status.** This comes from OPA status reports, which don't
   involve OCP.

Retiring OCP also removes:

- its single replica and SQLite state;
- the manual override of `ocp.repo` and `ocp.reference` that deploying a
  branch to the cluster needed. To try a branch now, point the registry's
  `policy.ref` at it: its commits become policy changes like those of `main`.

Distributing bundles through an OCI registry later is `opa build` plus
`oras push`, so it doesn't need OCP either.

## Migration from `projects/*.yaml`

1. **Policy bundle out of OCP.** A build outside OCP signs and uploads
   `gateway-policy`, and OPA verifies signatures on that bundle. OCP keeps
   building `gateway-projects` only. (In the proof of concept, first a
   CronJob, now the registry's policy change requests.)
2. **Import.** Load `projects/*.yaml` into Postgres.
3. **Shadow run.** The publisher renders next to `gen-projects.py`, and every
   CI run compares the two; the output must match byte for byte. Cut over
   after a week without a difference.
4. **Cut over the data.** OPA pulls `gateway-projects` from the publisher's
   location and verifies its signature. OCP is removed.
   `projects/` becomes read-only, with a daily snapshot exported to Git for
   reading and disaster recovery.
5. **Limits to OPA.** Add the limits to OPA's metadata and `limitOverride` to
   the descriptors while the per-project rate-limit config is still there,
   compare the counts, then cut the config down to the default entry.
6. **JWTs.** New projects get only an OAuth client. Existing API keys get an
   end date.

**In the proof of concept**, steps 1 to 5 were done together, without the
week of shadow running:

- The import compared its render with Git once, byte for byte. It matched, so
  it published.
- The limits moved to OPA one deployment after the registry, so OPA already
  returned them when the gateway started reading them.
- `projects/` was then removed from Git: the registry is the records' only
  home, with daily snapshots in the bundle store, and a seed for a new
  cluster.
- Step 6 is the next round.

## Proof of concept

### What was built

- **The registry** (`registry/api.py`, FastAPI on its own PostgreSQL). Every
  edit is a change request.
  - It is validated by rendering the whole data bundle with it, using
    `scripts/gen-projects.py` from this repo at the commit of the active policy
    bundle. That makes it the one validation library, kept in Git.
  - Its approvals come from `data.portal.required_approvals`
    (`policies/gateway/portal.rego`, in the policy bundle) and are checked
    against the caller's Keycloak groups. Nobody approves their own change.
  - Every step goes to the append-only audit log.
- **The publisher** (`registry/publisher.py`) runs in one database transaction:
  1. take approved changes, batched at most every 30 seconds, and apply them;
  2. render the bundle;
  3. replay recent decisions;
  4. build, sign and upload the bundle, then activate it.

  A failure anywhere leaves the records, and what OPA loads, unchanged, and
  marks the changes `failed` with the reason. A change is `active` once every
  ready OPA pod has reported its revision (`registry/activation.py`, checked on
  every report and every round of the publisher).
- **Policy changes** (`registry/policy.py`, in the publisher): every 15 s
  (`POLICY_POLL`) it checks `main` (`policy.ref`). For a new commit it:
  1. runs `opa test`;
  2. builds and signs `gateway-policy`, but doesn't activate it;
  3. renders the records with that commit's `gen-projects.py`;
  4. replays recent decisions under the active bundles and the new ones;
  5. files a change request of kind `policy`.

  It is approved like any change; `portal.rego` asks for the platform team and
  security. Then the publisher activates the records rendered at that commit
  (if they differ), and then the policy. It is `active` once every ready OPA
  pod reports the commit. A rollback moves one bundle, so it is refused
  when the records would not render the same at the target commit (a data
  format change in between); a revert commit then republishes both. Each OPA
  loads the two bundles on its own, so a commit that changes the data format
  is replayed under both mixed pairs too (old policy with new data, new policy
  with old data); if either decides a request differently from both the old
  and the new pair, the commit is filed as `failed`. Such a change is staged:
  first a policy that reads both formats, then the format change. If either
  bundle is published while the change waits, it is checked again before it
  goes live: an unsafe result fails it, and an outcome the approvers didn't see
  sends it back to them.

  This replaces the first round's policy build, a CronJob that activated every
  commit on `main` within a minute, without an approval or a replay. The build
  runs in the cluster because GitHub Actions can't reach its Vault or MinIO.
  OPA Control Plane is removed too.
- **Signing**: one RSA key in Vault Transit, not exportable. The publisher's
  Vault role (`bundle-signer`) can only sign. `opa build` computes the file
  hashes with a throwaway key, and the token is then re-signed through Transit
  (`registry/bundles.py`). OPA verifies both bundles.
- **The import** (`registry/importer.py`, a PostSync hook): the first load of an
  empty registry, from its latest snapshot or the seed. The first import, from
  `projects/*.yaml` when they were still in Git, rendered byte for byte what
  Git had: 5 projects, 5 agents, 2 exceptions. The seed is those records.
- **Limits from OPA**: the allow decision carries `limits` as dynamic metadata.
  Every descriptor's `limitOverride` reads it, defaulting to 0. The rate-limit
  config is down to the domain and a default entry.
- **Who may propose** a change is policy too (`portal.may_submit`), and a change
  not yet published can be withdrawn by its author or the platform team.
- **The portal** (`registry/static/portal.html`, at `registry.test/portal/`):
  - Keycloak login with PKCE;
  - projects and their changes;
  - proposing a change or a new project;
  - change requests with their diff, approvals and replay report, and the
    buttons to act on them;
  - publications of both bundles, with rollback.
- **The budget metric** `project_budget_usd` and one budget alert rule for all
  projects; the catalog price metric `model_price_usd_per_million_tokens` and
  one price drift alert for all models.
- **Copies of the records**: a daily snapshot into the bundle store (the
  CronJob `project-registry-snapshot`). It replaced a daily export to Git as a
  pull request, and the GitHub token that came with it.
- **Key rotation**: a pinned Transit key version; the publisher re-signs the
  active bundles for a new key. Done on the cluster, version 1 to 2 (see
  "Rotating the signing key").

### Where it differs from this design

- **The replay compares the active and the candidate data bundle.** Both are
  evaluated against the logged inputs, under the active policy. Comparing with
  the logged verdicts, as first written, would blame a project change for
  every verdict a policy or catalog change had flipped since the requests were
  logged, and block every publish for the replay window.
- **Records are documents.** The registry stores each project, agent and
  exception as the JSON of its YAML file (`resource.spec`), not in the
  normalized tables of the data model above. Rendering through
  `gen-projects.py` needs exactly that format.
- **Owners are groups.** Each project has an owner group (`project_owner`). The
  import gives every project `project-owners`. Who may submit is policy
  (`portal.may_submit`), as is who approves.
- **Callers still use API keys.** The OAuth clients, and the check that a JWT
  call and an API key call get the same decision, are the next round.
- **Store layout.** No `latest` pointer: each build is kept under
  `<bundle>/revisions/<revision>/`, and activating one copies it to
  `<bundle>/bundle.tar.gz` (what OPA pulls) and records it in
  `<bundle>/active.json`.

### Checks (all on the cluster, through the gateway)

| Check | Result |
|-------|--------|
| `admin` 60 → 3 requests a minute, then 3 → 120 | 3/min: `admin` gets 429 at once, `open-webui` keeps 200; 120/min: 200 again. Active everywhere 9 s after the last approval. The rate-limit pod never restarted (0 restarts across 7 publishes) |
| Approvals | Lowering a limit: the owner only. Raising: the owner and the cost owner. Security can't approve a cost change (403), and nobody can approve their own (403) |
| Replay | 1,800–1,860 logged decisions replayed per publish; 0 changed for other projects |
| Bad signature | A `gateway-projects` bundle with `admin` edited to 1/min, uploaded straight to MinIO: OPA refuses it (`data.json: digest mismatch`) and keeps the signed one; `admin` keeps its real limit |
| Registry down | API and publisher at 0 pods: the gateway keeps serving models and chat, and OPA's status reports fail quietly |
| Policy build (first round) | A failing `opa test` publishes nothing (tested in the repo); on the cluster the first build replaced OCP's unsigned bundle, which OPA refused for its missing signature |
| Policy changes through the registry | On deploy the registry adopted the active policy commit, then filed the branch's head as a policy change: 1,326 decisions replayed, 0 changed. A newer commit superseded it (`withdrawn`, "superseded by …"). After the approval the change was active everywhere in 15 s, without republishing the unchanged records; the gateway kept answering 200. Rollback to the previous commit and forward again worked through the API; security may not roll back (403). A change approved under the new `portal.rego` needed the platform team and security |
| Key rotation (v1 → v2) | A gateway call every second throughout: 101 of 101 answered. The new OPA pod became ready once both builders had re-signed (about 50 s) |
| Submit rights, withdraw | Security and the cost owner can't propose changes to a project (403); a change nobody could approve was withdrawn by its author |
| Portal login | Authorization code with PKCE, run by script through the ingress: a token the registry accepts, CORS allowed for `registry.test`, refresh works; a wrong verifier is refused |
| Daily export | Run with the real token: clone, render, compare; "nothing to export" while Git matches the registry |

A change that alters another project's decisions can't be produced through
valid project data with the current Rego: every rule reads only the
requesting project's entries, and agents are checked against their project.
The valve is tested with real `opa eval` in the repo (`tests/test_replay.py`);
on the cluster, every publish so far changed nothing for other projects.

### Not built yet

- one OAuth client per project and the JWT path (decision "Callers authenticate
  with JWTs");
- a portal page richer than the PoC's (one page: lists, a JSON merge patch
  editor, approvals; a Backstage plugin later);
- copies of the bundles to other sites;
- the model choices as the intersection of the catalog and the model
  registry's `prod` versions.


## Spike: limits set by OPA

**Question:** can agentgateway take rate-limit values from the ext_authz
response? Decision 1 depends on it.

**Source checks** (agentgateway v1.7.0, envoyproxy/ratelimit 5ae0682e):

- **Order.** ext_authz runs before remote rate limiting. Gateway-level
  policies merge into the route phase, so they also run after ext_authz.
- **Metadata in CEL.** OPA's gRPC `dynamic_metadata` is readable in CEL as
  `extauthz.*`.
- **Overrides.** Descriptors take `limitOverride`, a CEL expression returning
  `{"unit", "requestsPerUnit"}`, and the installed CRD has the field.
- **The service.** `GetLimit` uses an override for any descriptor in a known
  domain.

**The test:** agentgateway 1.7.0, OPA 1.22.2-envoy, ratelimit and Redis, in
Docker, the same images as the cluster. The cluster was not touched.

| Case | Result |
|------|--------|
| Project a, OPA data rpm 2 | `200 200 429 429` |
| Project b, rpm 5 | five 200s, then 429 |
| Project c, allowed, no limit in the data | 429 from the first call (default 0) |
| Project z, denied by OPA | 403 |
| Client sends `x-rl-rpm: 1000` | no effect, still 429 |
| Change a to 10 and c to 3 through OPA's data API | live at once, no rate-limit restart |
| Rate-limit service stopped, `failClosed` | 500 (the cluster uses `FailOpen` on purpose) |

**Followed up in the proof of concept** (on the cluster, with the registry):

- **Tokens.** A limit of 30 tokens a minute: two 20-token calls went through
  and the third was refused. So the override still applies when the cost is
  counted on the response.
- **Budget.** A budget of 1 micro-USD refused the next call, DeepSeek or the
  free local model, because the project had already spent more than that in
  the 30-day window. Restoring it to $25 let calls through again.
- **Changing a limit mid-window.** The window's count carries over: the cache
  key doesn't include the limit. Lowering a limit below what was already
  counted refuses the next call at once, and raising it lets calls through at
  once.
