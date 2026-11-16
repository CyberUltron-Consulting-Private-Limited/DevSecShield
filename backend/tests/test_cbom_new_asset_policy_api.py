"""Scan new assets automatically (D-NEWASSET): ``GET`` / ``PUT /{team}/cbom/sources/new-asset-policy`` (the CBOM Sources
route rules: a non-member gets the existing 403, a change needs the creator or a team admin and is otherwise a 400, a
stale form a 409, validation errors a 400 that never echoes the input), team isolation of the policy, its signals and
its runs, and the run's ``trigger`` in the run list APIs (CBOM Scans table, Review & Run).

Same SQLite + real-router harness as test_cbom_sources_api.py.
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest
from sqlmodel import Session, select

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cbom_sources_api as _api_tests  # noqa: E402
import test_cbom_sources_as_results as _results_tests  # noqa: E402
from test_cbom_new_asset_runs import _cmdb, _csv, _mod, _now, _runs, _signals, _turn_on  # noqa: E402
from test_cbom_sources_api import enroll_node, linux_body  # noqa: E402

from backend.new_models import CbomCollectionAuditEvent, CbomCollectionRun, TeamMembership, User  # noqa: E402
from backend.utilities.auth import auth_utils  # noqa: E402

# the shared fixtures (SQLite world, real-JWT client, no Mongo), re-exported so pytest finds them here
world = _api_tests.world
api = _api_tests.api
no_mongo = _results_tests.no_mongo

POLICY = "/1/cbom/sources/new-asset-policy"


@pytest.fixture()
def na():
    return _mod("backend.utilities.cbom_sources.new_assets")


def _member(engine, email: str, team_id: int = 1, role: str = "member") -> dict:
    """Another user of the team, and the header that signs in as them."""
    with Session(engine) as s:
        user = User(email=email, password="x", first_name=email.split("@")[0], last_name="t", profile_photo=None,
                    session_active=True, default_team_id=team_id)
        s.add(user)
        s.commit()
        s.refresh(user)
        s.add(TeamMembership(team_id=team_id, user_id=user.id, role=role))
        s.commit()
        return {"id": user.id, "headers": {"Authorization": f"Bearer {auth_utils.create_access_token(email)}"}}


def test_only_the_creator_or_a_team_admin_can_edit_the_policy(api, world, monkeypatch, na):
    engine, ids = world
    dave = _member(engine, "dave@t1.test")
    # a member turns it on: the first save creates the team's policy, and that member owns it
    r = api("PUT", POLICY, "bob", json={"enabled": True, "kinds": ["cmdb_source"], "expected_version": 0})
    assert r.status_code == 200, r.text
    first = r.json()
    assert first["policy"]["owner_user_id"] == ids["bob"] and first["policy"]["row_version"] == 1
    assert first["viewer"] == {"can_edit": True, "is_admin": False}
    # another member may read it but not change it: 400 (never 403), and nothing changes
    seen = api("GET", POLICY, None, headers=dave["headers"]).json()
    assert seen["viewer"] == {"can_edit": False, "is_admin": False} and seen["policy"]["enabled"] is True
    r = api("PUT", POLICY, None, headers=dave["headers"], json={"enabled": False, "expected_version": 1})
    assert r.status_code == 400 and "team admin" in r.json()["detail"]
    assert api("GET", POLICY).json()["policy"]["enabled"] is True
    # an admin may change it; a form saved on an older version is a 409
    r = api("PUT", POLICY, json={"daily_run_cap": 5, "expected_version": 1})
    assert r.status_code == 200 and r.json()["policy"]["daily_run_cap"] == 5 and r.json()["policy"]["row_version"] == 2
    assert api("PUT", POLICY, "bob", json={"daily_run_cap": 6, "expected_version": 1}).status_code == 409
    # validation errors: a readable 400 that never echoes what was sent
    for body, words in (({"kinds": ["<script>alert(1)</script>"]}, "kinds"),
                        ({"enabled": True, "kinds": []}, "kind"),
                        ({"kinds": ["inventory_host"]}, "not available"),  # the fleet flags are off here
                        ({"coalesce_minutes": 4}, "Coalesce minutes"),
                        ({"coalesce_minutes": 1441}, "Coalesce minutes"),
                        ({"daily_run_cap": 0}, "Daily run cap"),
                        ({"daily_run_cap": 501}, "Daily run cap"),
                        ({"daily_credit_cap": 0.001}, "Daily credit cap"),
                        ({"daily_credit_cap": 100000.01}, "Daily credit cap"),
                        ({"kinds": ["cmdb_source"] * 11}, "Kinds"),
                        ({"surprise": "<b>x</b>"}, "Surprise")):
        r = api("PUT", POLICY, json=body)
        assert r.status_code == 400 and words in r.json()["detail"], (body, r.text)
        assert "<script>" not in r.text and "<b>" not in r.text
    # another team: the existing 403 for non-members, on both routes
    assert api("GET", POLICY, "carol").status_code == 403
    assert api("PUT", POLICY, "carol", json={"enabled": False}).status_code == 403
    # a CBOM API key, even with every scope, is not a session here (the routes are not in api_keys.ROUTE_SCOPES)
    from backend.routers import cbom_api_keys as key_router
    from backend.utilities.cbom_sources import api_keys as AK

    for module in (AK, key_router):
        monkeypatch.setattr(module, "get_db", lambda: engine)
    made = api("POST", "/1/cbom/api-keys", json={"name": "cmdb-sync", "scopes": sorted(AK.SCOPES)})
    assert made.status_code == 201, made.text
    key = {"Authorization": f"Bearer {made.json()['secret']}"}
    for method, body in (("GET", None), ("PUT", {"enabled": False})):
        r = api(method, POLICY, None, headers=key, json=body)
        assert r.status_code == 403 and "API key" in r.json()["detail"], (method, r.text)
    # the owner leaves the team: an admin's next save makes the admin the owner (audited), else every automatic run
    # would be skipped for good as owner_not_member
    with Session(engine) as s:
        s.delete(s.exec(select(TeamMembership).where(TeamMembership.user_id == ids["bob"])).one())
        s.commit()
    r = api("PUT", POLICY, json={"coalesce_minutes": 30, "expected_version": 2})
    assert r.status_code == 200 and r.json()["policy"]["owner_user_id"] == ids["alice"]
    with Session(engine) as s:
        audits = s.exec(select(CbomCollectionAuditEvent).where(
            CbomCollectionAuditEvent.object_type == "new_asset_policy").order_by(CbomCollectionAuditEvent.id)).all()
        assert [a.action for a in audits] == ["new_asset_policy.create", "new_asset_policy.update",
                                              "new_asset_policy.update"]
        assert "owner_user_id" in audits[-1].changed_fields and "coalesce_minutes" in audits[-1].changed_fields
        assert audits[0].actor_id == ids["bob"] and audits[-1].actor_id == ids["alice"]
    # two first saves that race: the unique team row turns the second into a 409, not a second policy
    other = _member(engine, "erin@t2.test", team_id=2)
    real = na._policy_row
    monkeypatch.setattr(na, "_policy_row", lambda session, team_id, **kw: None)  # both read "no policy yet"
    assert api("PUT", "/2/cbom/sources/new-asset-policy", None, headers=other["headers"], json={}).status_code == 200
    r = api("PUT", "/2/cbom/sources/new-asset-policy", "carol", json={})
    assert r.status_code == 409 and "changed elsewhere" in r.json()["detail"]
    monkeypatch.setattr(na, "_policy_row", real)
    assert api("GET", "/2/cbom/sources/new-asset-policy", "carol").json()["policy"]["owner_user_id"] == other["id"]


def test_switching_a_kind_off_skips_its_pending_signals_with_policy_off(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    view = _turn_on(api, ["cmdb_source", "host_agent"])
    _cmdb(api, node_id)
    assert api("GET", POLICY).json()["pending"] == 1
    r = api("PUT", POLICY, json={"kinds": ["host_agent"], "expected_version": view["policy"]["row_version"]})
    assert r.status_code == 200, r.text
    (sig,) = _signals(engine)
    assert (sig.status, sig.reason_code) == ("skipped", "policy_off")
    after = r.json()
    assert after["pending"] == 0 and after["recent"][0]["status"] == "skipped"
    assert after["recent"][0]["reason_code"] == "policy_off"
    assert na.fire_due(engine, _now()) == [] and _runs(engine) == []


def test_team_isolation_of_policy_signals_and_runs(api, world, na):
    engine, ids = world
    node1, _t1, _r1 = enroll_node(api)
    node2, _t2, _r2 = enroll_node(api, team=2, who="carol", name="t2-node")
    _turn_on(api, ["cmdb_source"])  # team 1 only
    # team 2 has no policy of its own: its import records nothing, for either team
    _cmdb(api, node2, _csv(("t2-01.bank2.local", "Ledger")), team=2, who="carol")
    assert _signals(engine, team_id=2) == [] and _signals(engine, team_id=1) == []
    two = api("GET", "/2/cbom/sources/new-asset-policy", "carol").json()
    assert two["policy"]["enabled"] is False and two["policy"]["id"] is None
    assert api("GET", "/2/cbom/sources/new-asset-policy", "alice").status_code == 403
    # team 2 turns on its own; team 1's stays as it was
    _turn_on(api, ["cmdb_source"], who="carol", team=2)
    assert api("GET", POLICY).json()["policy"]["owner_user_id"] == ids["alice"]
    _cmdb(api, node1, _csv(("t1-01.bank.local", "Cards")))
    _cmdb(api, node2, _csv(("t2-02.bank2.local", "Treasury")), team=2, who="carol")
    fired = na.fire_due(engine, _now())
    assert sorted((f["team_id"], f["status"]) for f in fired) == [(1, "queued"), (2, "queued")]
    (run1,) = _runs(engine, team_id=1)
    (run2,) = _runs(engine, team_id=2)
    assert (run1.owner_user_id, run2.owner_user_id) == (ids["alice"], ids["carol"])
    signal = _mod("backend.utilities.cbom_sources.new_assets_models").CbomNewAssetSignal
    with Session(engine) as s:
        for run in (run1, run2):
            rows = s.exec(select(signal).where(signal.run_id == run.id)).all()
            assert rows and {sig.team_id for sig in rows} == {run.team_id}
    one_runs = [r["id"] for r in api("GET", "/1/cbom/sources/runs").json()["runs"]]
    two_runs = [r["id"] for r in api("GET", "/2/cbom/sources/runs", "carol").json()["runs"]]
    assert one_runs == [run1.id] and two_runs == [run2.id]
    recent_one = api("GET", POLICY).json()["recent"]
    recent_two = api("GET", "/2/cbom/sources/new-asset-policy", "carol").json()["recent"]
    assert [r["run_id"] for r in recent_one] == [run1.id] and [r["run_id"] for r in recent_two] == [run2.id]
    assert api("GET", f"/2/cbom/sources/runs/{run1.id}", "carol").status_code == 404


def test_run_list_api_carries_the_trigger(api, world, no_mongo, na):
    from test_cbom_wp10_schedules import _due

    from backend.utilities.cbom_sources import schedules as SCHED

    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    manual_src = api("POST", "/1/cbom/sources/items", json=linux_body("by-hand", node_id=node_id,
                                                                     targets=["10.20.0.1"], window="any"))
    sched_src = api("POST", "/1/cbom/sources/items", json=linux_body("nightly", node_id=node_id,
                                                                    targets=["10.20.0.2"], window="any"))
    assert manual_src.status_code == 201 and sched_src.status_code == 201
    _turn_on(api, ["cmdb_source"])
    _cmdb(api, node_id)
    assert [f["status"] for f in na.fire_due(engine, _now())] == ["queued"]
    (auto,) = _runs(engine)
    manual = api("POST", "/1/cbom/sources/runs", json={"include": {"servers": True}, "client_request_id": "by-hand-0001",
                                                       "source_ids": [manual_src.json()["source"]["id"]]})
    assert manual.status_code == 201, manual.text
    sched = api("POST", "/1/cbom/sources/schedules", json={
        "name": "nightly", "frequency": "daily", "time_of_day": "02:00", "include": {"servers": True},
        "source_ids": [sched_src.json()["source"]["id"]]}).json()["schedule"]
    _due(engine, sched["id"], _now() - dt.timedelta(minutes=1))
    assert [f["status"] for f in SCHED.fire_due(engine, _now())] == ["queued"]
    with Session(engine) as s:
        scheduled = s.exec(select(CbomCollectionRun).where(CbomCollectionRun.schedule_id == sched["id"])).one()
    want = {auto.id: "new_asset", manual.json()["run"]["id"]: "manual", scheduled.id: "schedule"}
    rows = api("GET", "/1/cbom/scans").json()["runs_list_data"]
    assert {r["id"]: r["trigger"] for r in rows} == want
    listed = api("GET", "/1/cbom/sources/runs").json()["runs"]
    assert {r["id"]: r["trigger"] for r in listed} == want
    for run_id, trigger in want.items():
        assert api("GET", f"/1/cbom/sources/runs/{run_id}").json()["run"]["trigger"] == trigger
    # the start of a run says what started it (the scheduler's and the policy's are the system's)
    assert manual.json()["run"]["trigger"] == "manual"
