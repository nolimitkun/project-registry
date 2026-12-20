"""What waits for whom: the portal's inbox (Registry.inbox) and the webhook (registry/notify.py)."""
import pytest
import requests

from registry import importer, notify
from registry.auth import User
from tests.test_bundles import OPA
from tests.test_flow import ALICE, BOB, DSN, SEC, SEED, world  # noqa: F401 (the fixture)

DEV = User("dev", set())


class Hook:
    def __init__(self):
        self.got, self.down = [], False

    def __call__(self, url, json, timeout):
        assert url == "http://hook"
        if self.down:
            raise requests.ConnectionError("down")
        self.got.append(json["text"])

        class R:
            def raise_for_status(self):
                pass
        return R()


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_the_inbox_and_the_webhook_say_what_waits_for_whom(world, monkeypatch):  # noqa: F811
    db, store, reg, roles = world["db"], world["store"], world["reg"], world["roles"]
    importer.run(db, store, world["signer"], world["renderer"], "platform-admins", SEED, "seed", opa=OPA)
    with db.tx() as c:                       # a change only the platform team approves, filed by alice
        cid = c.execute("""insert into change_request (kind, object_id, op, state, required_approvals, created_by,
                                                       before, after)
                           values ('model', 'm1', 'create', 'pending_approval', '["platform"]', 'alice', null,
                                   '{"placement": "onprem"}') returning id""").fetchone()["id"]
        c.execute("""insert into onboarding_run (id, change_id, workflow, requester, phase, gates)
                     values ('q', 1, 'onboard-q-1', 'dev', 'Running', '{"security": "waiting"}'),
                            ('old', 2, 'onboard-old-2', 'dev', 'Succeeded', '{}')""")
    roles["value"] = {"security": ["security"], "prod": ["platform"]}   # gate_approvers, as the mock answers

    # alice filed it: nothing for her; bob may approve it; security decides the gate; dev sees their run ended
    assert reg.inbox(ALICE)["count"] == 0
    bob = reg.inbox(BOB)
    assert [c["id"] for c in bob["changes"]] == [cid] and bob["changes"][0]["yours"] == ["platform"]
    assert bob["gates"] == [] and bob["count"] == 1
    sec = reg.inbox(SEC)
    assert [(g["onboarding"], g["gate"], g["as"]) for g in sec["gates"]] == [("q", "security", "security")]
    dev = reg.inbox(DEV)
    assert dev["count"] == 0 and [r["onboarding"] for r in dev["runs_ended"]] == ["old"]
    assert reg.inbox(User("dev", {"security-reviewers"}))["gates"] == []          # four eyes: not their own run

    # the webhook: each event once, with a link into the portal
    hook = Hook()
    assert notify.step(db, "http://hook", "https://portal/", hook) == 3
    assert hook.got == [
        f"Change #{cid} (create model/m1, by alice) waits for approval by platform: https://portal/#/changes/{cid}",
        "Onboarding q (onboard-q-1, asked by dev) waits at its security gate: https://portal/#/onboarding",
        "Onboarding old (onboard-old-2) for dev ended: Succeeded. https://portal/#/onboarding"]
    assert notify.step(db, "http://hook", "https://portal/", hook) == 0

    # down: nothing is recorded, and it's sent on a later round
    with db.tx() as c:
        c.execute("update onboarding_run set gates = '{\"security\": \"approved\", \"prod\": \"waiting\"}', "
                  "updated_at = now() where id = 'q'")
    hook.down = True
    assert notify.step(db, "http://hook", "", hook) == 0
    hook.down = False
    assert notify.step(db, "http://hook", "", hook) == 1
    assert hook.got[-1] == "Onboarding q (onboard-q-1, asked by dev) waits at its prod gate: #/onboarding"

    # older than a day: never sent
    with db.tx() as c:
        c.execute("update change_request set created_at = now() - interval '2 days' where id = %s", (cid,))
        c.execute("delete from notification_sent where key = %s", (f"change:{cid}:filed",))
    assert notify.step(db, "http://hook", "", hook) == 0
