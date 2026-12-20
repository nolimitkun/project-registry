"""Tells people what waits for them: one webhook message per event (NOTIFY_WEBHOOK_URL).

The portal's inbox (GET /inbox) is the list; this is the nudge. Each round of the
publisher loop looks for events from the last day and posts each new one once:

- a change filed and waiting for approval (who must approve it);
- an onboarding gate waiting (who decides it);
- an onboarding run that ended (its requester);
- a serving change carried out, or stopped by an error.

The message is Slack's incoming-webhook shape, {"text": ...}, with a link into the portal
(PORTAL_URL). An event is recorded in notification_sent once the webhook took it (2xx), so a
restart doesn't send it again and a webhook that is down gets it on a later round. Events
older than a day are never sent: turning the webhook on doesn't replay the backlog.
"""
from __future__ import annotations

import logging

import requests

log = logging.getLogger("notify")

WINDOW = "1 day"


def events(c, portal: str) -> list[tuple[str, str]]:
    """(key, text) for every event of the last day, oldest first."""
    link = lambda path: f"{portal.rstrip('/')}/#/{path}" if portal else f"#/{path}"   # noqa: E731
    out = []
    for r in c.execute(f"""select id, kind, object_id, op, created_by, required_approvals from change_request
                           where state = 'pending_approval' and created_at > now() - interval '{WINDOW}'
                           order by id"""):
        out.append((f"change:{r['id']}:filed",
                    f"Change #{r['id']} ({r['op']} {r['kind']}/{r['object_id']}, by {r['created_by']}) waits for "
                    f"approval by {', '.join(r['required_approvals']) or 'nobody'}: {link('changes/' + str(r['id']))}"))
    for r in c.execute(f"""select id, workflow, requester, phase, gates from onboarding_run
                           where updated_at > now() - interval '{WINDOW}' order by updated_at"""):
        for gate, st in sorted((r["gates"] or {}).items()):
            if st == "waiting":
                out.append((f"gate:{r['workflow']}:{gate}",
                            f"Onboarding {r['id']} ({r['workflow']}, asked by {r['requester']}) waits at its {gate} "
                            f"gate: {link('onboarding')}"))
        if r["phase"] in ("Succeeded", "Failed", "Error"):
            out.append((f"run:{r['workflow']}:ended",
                        f"Onboarding {r['id']} ({r['workflow']}) for {r['requester']} ended: {r['phase']}. "
                        f"{link('onboarding')}"))
    for r in c.execute(f"""select a.change_id, a.applied, a.error, ch.object_id from serving_apply a
                           join change_request ch on ch.id = a.change_id
                           where a.at > now() - interval '{WINDOW}' order by a.at"""):
        what = ", ".join(f"{k}={v}" for k, v in sorted((r["applied"] or {}).items())) or "nothing"
        out.append((f"serving:{r['change_id']}",
                    f"Serving change #{r['change_id']} in {r['object_id']} "
                    + (f"stopped: {r['error']} (applied: {what})" if r["error"] else f"carried out: {what}")
                    + f". {link('changes/' + str(r['change_id']))}"))
    return out


def step(db, url: str, portal: str = "", post=requests.post) -> int:
    """Posts each event not sent yet; the number sent."""
    with db.tx() as c:
        todo = events(c, portal)
        sent = {r["key"] for r in c.execute("select key from notification_sent where key = any(%s)",
                                             ([k for k, _ in todo],))}
    n = 0
    for key, text in todo:
        if key in sent:
            continue
        try:
            r = post(url, json={"text": text}, timeout=10)
            r.raise_for_status()
        except requests.RequestException as e:
            log.warning("webhook: %s (%s); again next round", e, key)
            break                                      # it's down: the rest waits too, in order
        with db.tx() as c:
            c.execute("insert into notification_sent (key) values (%s) on conflict do nothing", (key,))
        n += 1
    return n
