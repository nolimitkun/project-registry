# Who has to approve a change in the project registry (nolimitkun/project-registry,
# docs/design.md "Approval rules are policy"). The registry asks for
# data.portal.required_approvals with the change as input:
#
#   input.change   {kind: project | agent | exception | policy | model | google_api |
#                   tool | catalog | setting | onboarding | serving, object_id,
#                   op: create | update | delete, before, after}
#                   before / after: the record (projects/schema.json, agents/schema.json,
#                   or an exception entry); for a policy change (a commit
#                   of policies/gateway), {commit} and {commit, subject, author, ref}
#   input.requester  who submitted it
#
# The answer is a set of roles; one approval per role, none by the requester:
#   project_owner  the project's owner group     security    security-reviewers
#   cost_owner     cost-owners                    platform    platform-admins
# An empty answer would let a change through unapproved, so every change needs at
# least its project's owner (a policy change: the platform team), and the
# registry refuses an answer without roles. The answer for a policy change comes
# from the policy active now, not the one proposed.
package portal

import data.gateway.lib
import rego.v1

change := input.change

before := object.get(change, "before", {}) if change.before != null

else := {}

after := object.get(change, "after", {}) if change.after != null

else := {}

# Three parts. The code says what a change does (its triggers) and keeps the floors no
# setting can lower; the registry's approvals setting says who approves each trigger,
# and reviewers change it in the portal like any record.
required_approvals contains role if {
	some trigger in triggers
	some role in approvals[trigger]
}

required_approvals contains role if some role in floor

# --- the floors, in code: every change needs someone, and a setting can't lower the
# approvals of the policy or of the settings themselves ---
catalog_kinds := {"model", "google_api", "tool", "catalog"}

floor contains "project_owner" if change.kind in {"agent", "exception"}

floor contains "project_owner" if {
	change.kind == "project"
	change.op != "create"
}

floor contains "platform" if {
	change.kind == "project"
	change.op == "create"
}

floor contains "platform" if change.kind in (catalog_kinds | {"policy", "setting"})

floor contains "security" if change.kind in {"policy", "setting"}

# A model onboarding run (the registry submits the pipeline once this is approved): the
# platform team, and security for a new run; withdrawing one is the platform team's.
floor contains "platform" if change.kind == "onboarding"

floor contains "security" if {
	change.kind == "onboarding"
	change.op == "create"
}

# Which model releases a serving namespace runs (the registry scales them): the platform
# team. The registry checks the GPU budget and that auto keeps picking served models.
floor contains "platform" if change.kind == "serving"

# Direct calls to every on-prem model deployment, past the catalog (deployments: true,
# for the onboarding pipeline): the platform team and security, whatever the setting.
floor contains role if {
	change.kind == "project"
	change.op != "delete"
	object.get(after, "deployments", false) == true
	object.get(before, "deployments", false) != true
	some role in {"platform", "security"}
}

# --- who approves each trigger: the registry's approvals setting ---
approvals := lib.settings.approvals

# Every trigger below, by name: what settings/schema.json lists (scripts/validate.sh checks).
known_triggers := {
	"project.create", "project.limit_raised", "project.budget_raised", "project.data_class_changed",
	"project.placement_widened", "mcp_tools.wildcard_added", "exception.set",
	"agent.create_beyond_read_only", "agent.autonomy_raised", "catalog.route_changed",
	"model.price_changed", "tool.risk_lowered", "catalog.access_changed",
}

# A tool the platform sets up for the project (resources: a Langfuse project, a bucket,
# Keycloak groups), or a bigger bucket quota: the platform team, whatever the setting.
# Dropping one, or changing who is in the groups, is the project owner's.
floor contains "platform" if {
	change.kind == "project"
	change.op != "delete"
	some kind, _ in object.get(after, "resources", {})
	not kind in object.keys(object.get(before, "resources", {}))
}

floor contains "platform" if {
	change.kind == "project"
	change.op != "delete"
	quota(after) > quota(before)
	object.get(before, ["resources", "bucket"], null) != null
}

quota(p) := object.get(p, ["resources", "bucket", "quota_gb"], 10)

# A grant on another bucket, or a wider one: the platform team (the buckets are the
# platform's, and other projects' data may be in them).
floor contains "platform" if {
	change.kind == "project"
	change.op != "delete"
	some name, access in object.get(after, ["resources", "bucket", "grants"], {})
	grant_rank[access] > grant_rank[object.get(before, ["resources", "bucket", "grants", name], "none")]
}

grant_rank := {"none": 0, "read": 1, "write": 2, "readwrite": 3}

# --- the triggers: what a change does ---
triggers contains "project.create" if {
	change.kind == "project"
	change.op == "create"
}

# A limit or the budget goes up, or goes away (absent: no limit).
triggers contains "project.limit_raised" if {
	change.kind == "project"
	change.op == "update"
	some field in ["requests_per_minute", "tokens_per_minute"]
	raised(object.get(before, ["limits", field], null), object.get(after, ["limits", field], null))
}

triggers contains "project.budget_raised" if {
	change.kind == "project"
	change.op == "update"
	raised(object.get(before, ["budget", "usd_per_30_days"], null), object.get(after, ["budget", "usd_per_30_days"], null))
}

raised(old, new) if {
	old != null
	new == null
}

raised(old, new) if {
	old != null
	new != null
	new > old
}

# Any change of data class: more sensitive data, or a wider placement.
triggers contains "project.data_class_changed" if {
	change.kind == "project"
	change.op == "update"
	before.data_class != after.data_class
}

triggers contains "project.placement_widened" if {
	change.kind == "project"
	change.op == "update"
	some p in object.get(after, "placement", [])
	not p in object.get(before, "placement", [])
}

triggers contains "mcp_tools.wildcard_added" if {
	change.kind in {"project", "agent"}
	change.op != "delete"
	some t in object.get(after, "mcp_tools", [])
	contains(t, "*")
	not t in object.get(before, "mcp_tools", [])
}

# An exception: models beyond the data class.
triggers contains "exception.set" if {
	change.kind == "exception"
	change.op != "delete"
}

# More autonomy: a higher level, or one the autonomy setting lets call more risks (the
# setting may give a level any risks, so the order alone doesn't say what an agent gains).
autonomy_rank := {"read-only": 0, "supervised": 1, "autonomous": 2}

risks(autonomy) := {r | some r in lib.settings.autonomy[autonomy]}

more_autonomy(old, new) if autonomy_rank[new] > autonomy_rank[old]

more_autonomy(old, new) if count(risks(new) - risks(old)) > 0

triggers contains "agent.create_beyond_read_only" if {
	change.kind == "agent"
	change.op == "create"
	more_autonomy("read-only", after.autonomy)
}

triggers contains "agent.autonomy_raised" if {
	change.kind == "agent"
	change.op == "update"
	more_autonomy(object.get(before, "autonomy", "read-only"), after.autonomy)
}

# A model's or a Google API's placement, a new one, or a model's provider settings
# (where calls go). Not its price (model.price_changed) or whether auto may pick it
# (auto: false narrows what auto picks; the change's auto evidence shows the moves).
triggers contains "catalog.route_changed" if {
	change.kind in {"model", "google_api"}
	change.op != "delete"
	object.remove(before, ["price", "auto"]) != object.remove(after, ["price", "auto"])
}

# A price set or changed. Not a new model at price 0 (a release of the onboarding
# pipeline): it can't raise any project's spend, and setting a price later is a change
# of its own that the cost owners decide.
triggers contains "model.price_changed" if {
	change.kind == "model"
	change.op != "delete"
	object.get(before, "price", null) != after.price
	not free_new_model
}

free_new_model if {
	change.op == "create"
	every v in after.price { v == 0 }
}

# A tool less risky than before (or a new one other than irreversible).
risk_rank := {"read": 0, "write": 1, "irreversible": 2}

triggers contains "tool.risk_lowered" if {
	change.kind == "tool"
	change.op != "delete"
	risk_rank[after.risk] < risk_rank[object.get(before, "risk", "irreversible")]
}

# The catalog's settings: the MCP targets and the serving namespaces (a path under one
# skips the model allowlist for projects with deployments: true) widen access; the task
# classes only pick among models a project may use already.
triggers contains "catalog.access_changed" if {
	change.kind == "catalog"
	change.op != "delete"
	object.remove(before, ["tasks"]) != object.remove(after, ["tasks"])
}

# --- who may propose a change (approval, above, is a separate question) ---
# The registry asks data.portal.may_submit with input.change, input.requester,
# input.groups (the requester's Keycloak groups) and input.owner_group (the
# project's owner group; for a new project, the one it asks for). Anything but
# true refuses the change (403).
default may_submit := false

# Anyone signed in may ask for a new project: the platform team and security
# approve it.
may_submit if {
	change.kind == "project"
	change.op == "create"
}

# Anyone signed in may ask for a model to be onboarded, too: a new run needs the
# platform team and security, and its gates are decided by gate_approvers (below).
may_submit if {
	change.kind == "onboarding"
	change.op == "create"
}

# Otherwise the project's owners, for the project and its agents and exceptions
# (not the catalog or the settings: they have no owner group),
may_submit if {
	not change.kind in (catalog_kinds | {"setting", "serving"})
	input.owner_group
	input.owner_group in input.groups
}

# and the platform team, for any project. Proposing is not approving: their
# change still needs the approvals above, from someone else.
may_submit if "platform-admins" in input.groups

# --- who decides a model onboarding run's gates (the registry asks data.portal.gate_approvers
# with input.gate; never the run's requester, the registry checks that) ---
# security: the scan, licence and safety evaluations before HPRD; prod: the release.
gate_approvers := {
	"security": {"security"},
	"prod": {"platform"},
}
