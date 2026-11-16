"""Scan new assets automatically (D-NEWASSET): the discovery hooks record one signal per new asset, and the CBOM
scheduler tick queues one collection run per source through ``runs.queue_run`` (trigger ``new_asset``, the policy
owner's run), with a per-source coalescing window, daily run and credit caps, exactly-once across processes, and every
skip recorded with its code and an ``auto_skipped`` event.

Same SQLite + real-router harness as test_cbom_sources_api.py; the two-process tests fork two OS processes against one
SQLite file, and ``CBOM_TEST_PG_URL`` runs the race and the migration on PostgreSQL too.
"""
from __future__ import annotations

import datetime as dt
import importlib
import importlib.util
import multiprocessing
import os
import sys
import zoneinfo
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlmodel import Session, select

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cbom_sources_api as _api_tests  # noqa: E402
from test_cbom_cb14_billing import reconciled  # noqa: E402
from test_cbom_fleet_policies import FLEET, _credential, _managed, _policy, _targets  # noqa: E402
from test_cbom_sources_api import enroll_node  # noqa: E402
from test_cbom_wp8b_agents import _enroll_agent, _pool  # noqa: E402

from backend.new_models import (  # noqa: E402
    CbomCollectionAuditEvent,
    CbomCollectionJob,
    CbomCollectionRun,
    CbomCollectionSource,
    CbomDriftEvent,
    IntegrationDelivery,
    Team,
)
from backend.utilities.cbom_sources.billing import CbomCreditEntry  # noqa: E402

# the shared fixtures (SQLite world, real-JWT client), re-exported so pytest finds them here
world = _api_tests.world
api = _api_tests.api

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "prod_database_migrations/migrations/versions/dnewasset001_new_asset_auto_runs.py"
POLICY = "/1/cbom/sources/new-asset-policy"
PG = os.environ.get("CBOM_TEST_PG_URL")
HOOK = {"enabled": True, "config": {"url": "https://hooks.example/zs"},
        "secrets": {"signing_secret": "Canary-Webhook-Secret-new-asset-7f3a"}}


def _mod(name: str):
    """A module this feature adds (``pytest.fail`` with its name before it exists, not an import error that would hide
    every other test of this file)."""
    try:
        return importlib.import_module(name)
    except ImportError as exc:
        pytest.fail(f"{name} is missing ({exc})")


@pytest.fixture()
def na():
    return _mod("backend.utilities.cbom_sources.new_assets")


def _signal_model():
    return _mod("backend.utilities.cbom_sources.new_assets_models").CbomNewAssetSignal


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _fleet_on(monkeypatch) -> None:
    for name in ("CBOM_FLEET_TRANSPORTS", "CBOM_SSH_CA"):
        monkeypatch.delenv(name, raising=False)
    for name in ("CBOM_FLEET_INVENTORY", "CBOM_FLEET_POLICIES", "CBOM_FLEET_MATERIALIZE"):
        monkeypatch.setenv(name, "1")


def _turn_on(api, kinds, who="alice", team=1, **fields):
    url = f"/{team}/cbom/sources/new-asset-policy"
    current = api("GET", url, who).json()["policy"]
    r = api("PUT", url, who, json={"enabled": True, "kinds": kinds, "expected_version": current["row_version"], **fields})
    assert r.status_code == 200, r.text
    return r.json()


def _csv(*rows: tuple[str, str]) -> str:
    """CMDB rows (host, application): rows of one application become one source."""
    return "Hostname,Owner,Application,Environment,OS\n" + "".join(
        f"{host},Team {app},{app},Staging,Linux\n" for host, app in rows)


def _cmdb(api, node_id, csv_text=None, team=1, who="alice"):
    csv_text = csv_text or _csv(("new-01.bank.local", "Cards"))
    preview = api("POST", f"/{team}/cbom/sources/cmdb/preview", who, json={"csv": csv_text, "node_id": node_id})
    assert preview.status_code == 200, preview.text
    r = api("POST", f"/{team}/cbom/sources/cmdb/apply", who,
            json={"csv": csv_text, "node_id": node_id, "digest": preview.json()["plan"]["digest"]})
    assert r.status_code == 200, r.text
    return r.json()["result"]


def _signals(engine, team_id=1):
    sig = _signal_model()
    with Session(engine) as s:
        return list(s.exec(select(sig).where(sig.team_id == team_id).order_by(sig.id)).all())


def _runs(engine, team_id=1):
    with Session(engine) as s:
        return list(s.exec(select(CbomCollectionRun).where(CbomCollectionRun.team_id == team_id)
                           .order_by(CbomCollectionRun.id)).all())


def _jobs(engine, run_id):
    with Session(engine) as s:
        return list(s.exec(select(CbomCollectionJob).where(CbomCollectionJob.run_id == run_id)).all())


def _balance(engine, team_id=1) -> float:
    with Session(engine) as s:
        return round(float(s.get(Team, team_id).credit_balance), 2)


def _ledger(engine):
    with Session(engine) as s:
        return list(s.exec(select(CbomCreditEntry).order_by(CbomCreditEntry.id)).all())


def _events(engine, kind):
    with Session(engine) as s:
        return list(s.exec(select(CbomDriftEvent).where(CbomDriftEvent.kind == kind).order_by(CbomDriftEvent.id)).all())


def _statuses(fired):
    return [(f["status"], f.get("code")) for f in fired]


def _settings(api, **fields):
    r = api("PATCH", "/1/cbom/sources/settings", json=fields)
    assert r.status_code == 200, r.text


def _finish_jobs(engine) -> None:
    with Session(engine) as s:
        for job in s.exec(select(CbomCollectionJob).where(CbomCollectionJob.status.in_(["pending", "claimed"]))).all():
            job.status, job.finished_at = "success", _now()
            s.add(job)
        s.commit()


def _aws_sync(engine, instance_ids):
    """An AWS inventory sync (fleet/sync.save_discovery) that lists these EC2 instances."""
    from backend.utilities.cbom_sources.fleet import aws_inventory
    from backend.utilities.cbom_sources.fleet import sync as SYNC
    from backend.utilities.cbom_sources.fleet.inventory_sources import normalize
    from backend.utilities.cbom_sources.fleet.models import CbomInventorySource

    with Session(engine) as s:
        src = s.exec(select(CbomInventorySource).where(CbomInventorySource.kind == "aws")).first()
        if src is None:
            src = CbomInventorySource(team_id=1, kind="aws", name="aws-lab", config={})
            s.add(src)
            s.commit()
            s.refresh(src)
        source_id = src.id
    found = aws_inventory.Discovery(account_id="1", coverage={"us-east-1": {"ec2": "ok"}})
    found.targets = [normalize({"external_id": f"arn:aws:ec2:us-east-1:1:instance/{i}", "address": f"10.9.{n}.1",
                                "attributes": {"service": "ec2"}}) for n, i in enumerate(instance_ids)]
    out = SYNC.save_discovery(engine, source_id, found, _now(), sync_id="s1")
    assert out["status"] in ("ok", "partial"), out
    return out


def _fire_in_child(url: str, now_iso: str, barrier, results) -> None:
    from sqlalchemy import create_engine as ce

    from backend.utilities.cbom_sources import new_assets as NA

    engine = ce(url, connect_args={"check_same_thread": False, "timeout": 15} if url.startswith("sqlite") else {})
    barrier.wait(timeout=30)
    out = NA.fire_due(engine, dt.datetime.fromisoformat(now_iso))
    results.put(sorted(f"{r['status']}:{r.get('code') or ''}" for r in out))


def _race(url: str, now: dt.datetime) -> list[list[str]]:
    ctx = multiprocessing.get_context("fork")
    barrier, results = ctx.Barrier(2), ctx.Queue()
    procs = [ctx.Process(target=_fire_in_child, args=(url, now.isoformat(), barrier, results)) for _ in range(2)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    return sorted(results.get(timeout=5) for _ in procs)


# ----------------------------------------------------------------------------------------------- off by default
def test_policy_is_off_by_default_and_nothing_is_recorded_or_queued(api, world, monkeypatch, na):
    engine, _ = world
    _fleet_on(monkeypatch)
    view = api("GET", POLICY).json()
    policy = view["policy"]
    assert (policy["id"], policy["enabled"], policy["kinds"], policy["owner_user_id"]) == (None, False, [], None)
    assert (policy["coalesce_minutes"], policy["daily_run_cap"], policy["daily_credit_cap"]) == (15, 20, 50.0)
    assert view["pending"] == 0 and view["recent"] == [] and view["viewer"] == {"can_edit": True, "is_admin": True}
    assert [k["key"] for k in view["kinds"]] == ["inventory_host", "cmdb_source", "host_agent"]
    node_id, _tok, _reg = enroll_node(api)
    _pool_row, token = _pool(api)
    # no policy: a CMDB import, an inventory import, an AWS inventory sync and an agent enrollment record nothing
    _cmdb(api, node_id)
    _targets(api, 2)
    _aws_sync(engine, ["i-1"])
    _enroll_agent(api, token, "k8s-worker-a")
    assert _signals(engine) == []
    assert na.fire_due(engine, _now()) == [] and _runs(engine) == []
    # a policy that is off (its kinds kept) records nothing either
    r = api("PUT", POLICY, json={"enabled": False, "kinds": ["inventory_host", "cmdb_source", "host_agent"]})
    assert r.status_code == 200, r.text
    _cmdb(api, node_id, _csv(("pay-01.bank.local", "Payments")))
    _targets(api, 3)
    _aws_sync(engine, ["i-1", "i-2"])
    _enroll_agent(api, token, "k8s-worker-b")
    assert _signals(engine) == []
    assert na.fire_due(engine, _now()) == [] and _runs(engine) == []
    # on, an AWS sync that lists a new instance records it (once: the next sync lists nothing new)
    _turn_on(api, ["inventory_host"])
    _aws_sync(engine, ["i-1", "i-2", "i-3"])
    _aws_sync(engine, ["i-1", "i-2", "i-3"])
    (sig,) = _signals(engine)
    assert sig.kind == "inventory_host" and sig.asset_key == f"inv:{sig.target_id}" and sig.source_id is None
    assert sig.status == "pending" and sig.asset_label == "10.9.2.1"


# ----------------------------------------------------------------------------------------------- exactly once
def test_one_new_asset_queues_exactly_one_run_across_two_processes(api, world, na):
    engine, ids = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], who="bob")  # a member turns it on: the runs are bob's
    _cmdb(api, node_id)
    (sig,) = _signals(engine)
    assert sig.kind == "cmdb_source" and sig.asset_key == f"src:{sig.source_id}" and sig.ready_at == sig.detected_at
    with Session(engine) as s:  # a hook that records the same asset again stores nothing
        assert na.note_sources(s, 1, [s.get(CbomCollectionSource, sig.source_id)], _now(), kind="cmdb_source") == 0
        s.commit()
    assert len(_signals(engine)) == 1
    before = _balance(engine)
    now = _now()
    assert _race(str(engine.url), now) == [[], ["queued:"]]  # one process queued it, the other did nothing
    (run,) = _runs(engine)
    assert run.trigger == "new_asset" and run.owner_user_id == ids["bob"] and run.schedule_id is None
    assert run.client_request_id.startswith("na-") and run.credits_charged_c == 20
    assert [(e.kind, e.idem_key) for e in _ledger(engine)] == [("charge", f"run:{run.id}:charge")]
    assert _balance(engine) == round(before - 0.2, 2)
    assert [j.source_id for j in _jobs(engine, run.id)] == [sig.source_id]
    (sig,) = _signals(engine)
    assert (sig.status, sig.run_id, sig.window_start is not None, sig.decided_at is not None) == ("queued", run.id,
                                                                                                    True, True)
    with Session(engine) as s:
        audits = {a.action: a for a in s.exec(select(CbomCollectionAuditEvent)).all()}
        assert audits["run.create"].actor_type == "system" and "trigger:new_asset" in audits["run.create"].changed_fields
        assert audits["run.auto_new_asset"].actor_type == "system" and audits["run.auto_new_asset"].object_id == run.id
    # the scheduler tick runs it: nothing more to do
    from backend.workers import cbom_scheduler

    assert cbom_scheduler.tick(engine, now + dt.timedelta(minutes=1))["new_assets"] == []
    assert len(_runs(engine)) == 1


@pytest.mark.skipif(not PG, reason="set CBOM_TEST_PG_URL to run against PostgreSQL")
def test_one_new_asset_queues_exactly_one_run_across_two_processes_on_postgres(na):
    """The same race on PostgreSQL (policy row FOR UPDATE SKIP LOCKED + compare-and-set + unique request id)."""
    from sqlmodel import SQLModel

    from backend.new_models import CbomScanNode, TeamMembership, User
    from backend.utilities.cbom_sources.new_assets_models import CbomNewAssetPolicy, CbomNewAssetSignal
    from backend.utilities.cbom_sources.settings import get_or_create_settings

    engine = sa.create_engine(PG)
    SQLModel.metadata.drop_all(engine)
    SQLModel.metadata.create_all(engine)
    now = _now()
    try:
        with Session(engine) as s:
            s.add(Team(id=1, name="T", credit_balance=10.0))
            s.commit()
            user = User(email="a@t.test", password="x", first_name="a", last_name="b", profile_photo=None,
                        default_team_id=1)
            s.add(user)
            s.commit()
            s.add(TeamMembership(team_id=1, user_id=user.id, role="admin"))
            node = CbomScanNode(team_id=1, owner_user_id=user.id, name="n", node_token_hash="h" * 64,
                                enrolled_at=now, last_heartbeat_at=now)
            s.add(node)
            s.commit()
            src = CbomCollectionSource(team_id=1, owner_user_id=user.id, kind="linux_servers", name="s",
                                       name_lower="s", node_id=node.id, config={"targets": ["10.0.0.1"], "window": "any"})
            s.add(src)
            s.add(CbomNewAssetPolicy(team_id=1, owner_user_id=user.id, enabled=True, kinds=["cmdb_source"]))
            s.commit()
            s.add(CbomNewAssetSignal(team_id=1, kind="cmdb_source", asset_key=f"src:{src.id}", asset_label="s",
                                     source_id=src.id, detected_at=now, ready_at=now))
            s.commit()
            get_or_create_settings(s, 1)
        assert _race(PG, now) == [[], ["queued:"]]
        with Session(engine) as s:
            (run,) = s.exec(select(CbomCollectionRun)).all()
            assert run.trigger == "new_asset"
            assert [e.idem_key for e in s.exec(select(CbomCreditEntry)).all()] == [f"run:{run.id}:charge"]
            assert s.get(Team, 1).credit_balance == pytest.approx(9.8)
    finally:
        SQLModel.metadata.drop_all(engine)
        engine.dispose()


# ----------------------------------------------------------------------------------------------- coalescing
def test_new_hosts_of_one_source_coalesce_into_one_run_per_window(api, world, monkeypatch, na):
    engine, _ = world
    _fleet_on(monkeypatch)
    node_id, _tok, _reg = enroll_node(api)
    cred = _credential(api)
    _policy(api, "prod", 10, {}, {"transport": "ssh", "credential_id": cred["id"], "node_id": node_id})
    _turn_on(api, ["inventory_host"])
    _targets(api, 2)  # two new hosts
    assert [s.asset_key.startswith("inv:") for s in _signals(engine)] == [True, True]
    t0 = _now()
    assert na.fire_due(engine, t0) == [] and _runs(engine) == []  # not in a managed source yet: they wait
    api("POST", f"{FLEET}/reconcile")  # the fleet worker puts both in one managed source
    (source,) = _managed(engine)
    assert _statuses(na.fire_due(engine, t0)) == [("queued", None)]
    (run,) = _runs(engine)
    assert run.trigger == "new_asset" and run.credits_charged_c == 2 * 20
    assert [j.source_id for j in _jobs(engine, run.id)] == [source.id]
    assert {(s.status, s.run_id, s.source_id) for s in _signals(engine)} == {("queued", run.id, source.id)}
    # the run ends; a third host arrives 5 minutes later and joins the same managed source: it waits for the window
    _finish_jobs(engine)
    _targets(api, 3)
    api("POST", f"{FLEET}/reconcile")
    assert na.fire_due(engine, t0 + dt.timedelta(minutes=5)) == []
    (third,) = [s for s in _signals(engine) if s.status == "pending"]
    assert third.source_id == source.id and third.ready_at == t0 + dt.timedelta(minutes=5)
    assert na.fire_due(engine, t0 + dt.timedelta(minutes=14, seconds=59)) == []
    assert _statuses(na.fire_due(engine, t0 + dt.timedelta(minutes=15))) == [("queued", None)]
    first, second = _runs(engine)
    assert second.trigger == "new_asset" and second.client_request_id != first.client_request_id


# ----------------------------------------------------------------------------------------------- daily caps
def _next_local_midnight(moment: dt.datetime, tz_name: str) -> dt.datetime:
    tz = zoneinfo.ZoneInfo(tz_name)
    local = moment.replace(tzinfo=dt.timezone.utc).astimezone(tz)
    midnight = dt.datetime.combine(local.date() + dt.timedelta(days=1), dt.time(0, 0), tzinfo=tz)
    return midnight.astimezone(dt.timezone.utc).replace(tzinfo=None)


def test_daily_run_cap_skips_with_reason_and_resets_next_day(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], daily_run_cap=1)
    _cmdb(api, node_id, _csv(("a-01.bank.local", "AppA")))
    t0 = _now()
    assert _statuses(na.fire_due(engine, t0)) == [("queued", None)]
    before, ledger = _balance(engine), len(_ledger(engine))
    _cmdb(api, node_id, _csv(("b-01.bank.local", "AppB")))
    assert _statuses(na.fire_due(engine, t0 + dt.timedelta(minutes=1))) == [("skipped", "daily_run_cap")]
    assert len(_runs(engine)) == 1 and _balance(engine) == before and len(_ledger(engine)) == ledger  # no charge
    skipped = [s for s in _signals(engine) if s.status == "skipped"]
    assert [s.reason_code for s in skipped] == ["daily_run_cap"] and "1 automatic run" in skipped[0].reason
    (event,) = _events(engine, "auto_skipped")
    assert event.run_id is None and event.detail["skip_code"] == "daily_run_cap"
    assert event.detail["new_asset_kind"] == "cmdb_source" and event.detail["assets"] == ["CMDB AppB staging"]
    # the next day in the team's time zone (Asia/Kolkata) the counters start again
    _cmdb(api, node_id, _csv(("c-01.bank.local", "AppC")))
    tomorrow = _next_local_midnight(t0, "Asia/Kolkata") + dt.timedelta(minutes=1)
    assert _statuses(na.fire_due(engine, tomorrow)) == [("queued", None)]
    assert len(_runs(engine)) == 2
    from backend.utilities.cbom_sources.new_assets_models import CbomNewAssetPolicy

    with Session(engine) as s:
        row = s.exec(select(CbomNewAssetPolicy)).one()
        local = tomorrow.replace(tzinfo=dt.timezone.utc).astimezone(zoneinfo.ZoneInfo("Asia/Kolkata")).date()
        assert (row.cap_day, row.day_runs, row.day_credits_c) == (local.isoformat(), 1, 20)


def test_daily_credit_cap_skips_before_charging(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], daily_credit_cap=0.3)
    _cmdb(api, node_id, _csv(("a-01.bank.local", "AppA"), ("a-02.bank.local", "AppA")))  # 2 hosts: 0.4 credits
    before = _balance(engine)
    assert _statuses(na.fire_due(engine, _now())) == [("skipped", "daily_credit_cap")]
    assert _runs(engine) == [] and _ledger(engine) == [] and _balance(engine) == before
    (sig,) = _signals(engine)
    assert sig.reason_code == "daily_credit_cap" and "0.4" in sig.reason and "0.3" in sig.reason
    (event,) = _events(engine, "auto_skipped")
    assert event.detail["skip_code"] == "daily_credit_cap"


def test_daily_caps_hold_across_two_processes(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], daily_run_cap=1)
    _cmdb(api, node_id, _csv(("a-01.bank.local", "AppA"), ("b-01.bank.local", "AppB")))  # two new sources
    assert len(_signals(engine)) == 2
    now = _now()
    _race(str(engine.url), now)
    na.fire_due(engine, now + dt.timedelta(minutes=1))  # whatever a lost race left pending
    assert len(_runs(engine)) == 1
    assert sorted((s.status, s.reason_code) for s in _signals(engine)) == [("queued", None), ("skipped", "daily_run_cap")]
    from backend.utilities.cbom_sources.new_assets_models import CbomNewAssetPolicy

    with Session(engine) as s:
        assert s.exec(select(CbomNewAssetPolicy)).one().day_runs == 1
    reconciled(engine)


# ----------------------------------------------------------------------------------------------- skips
def test_never_scan_fleet_host_is_skipped_with_reason(api, world, monkeypatch, na):
    engine, _ = world
    _fleet_on(monkeypatch)
    node_id, _tok, _reg = enroll_node(api)
    cred = _credential(api)
    _policy(api, "prod", 10, {}, {"transport": "ssh", "credential_id": cred["id"], "node_id": node_id})
    _settings(api, network_exclusions=[{"cidr": "10.2.0.1", "reason": "payments HSM"}])
    _turn_on(api, ["inventory_host"])
    _targets(api, 2)  # h0 = 10.2.0.1 is on the never-scan list, h1 is collected
    api("POST", f"{FLEET}/reconcile")
    fired = na.fire_due(engine, _now())
    assert sorted(_statuses(fired), key=str) == [("queued", None), ("skipped", "never_scan")]
    by_label = {s.asset_label: s for s in _signals(engine)}
    assert by_label["10.2.0.1"].status == "skipped" and "never-scan list" in by_label["10.2.0.1"].reason
    assert by_label["10.2.0.2"].status == "queued"
    (run,) = _runs(engine)
    assert run.credits_charged_c == 20  # only h1's managed source, one target
    (event,) = _events(engine, "auto_skipped")
    assert event.detail["skip_code"] == "never_scan" and event.detail["assets"] == ["10.2.0.1"]


def test_cmdb_source_with_no_target_left_after_never_scan_is_skipped(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    _settings(api, network_exclusions=[{"cidr": "10.40.0.0/24", "reason": "lab"}])
    _turn_on(api, ["cmdb_source"])
    _cmdb(api, node_id, "Hostname,IP Address,Owner,Application,Environment,OS\n,10.40.0.7,Lab,Lab,Staging,Linux\n")
    assert _statuses(na.fire_due(engine, _now())) == [("skipped", "never_scan")]
    (sig,) = _signals(engine)
    assert sig.reason == "0 targets left after the never-scan list"
    assert _runs(engine) == [] and _ledger(engine) == []


def test_insufficient_credits_records_a_skip_and_charges_nothing(api, world, na):
    engine, _ = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"])
    with Session(engine) as s:
        team = s.get(Team, 1)
        team.credit_balance = 0.05
        s.add(team)
        s.commit()
    _cmdb(api, node_id)
    assert _statuses(na.fire_due(engine, _now())) == [("skipped", "insufficient_credits")]
    assert _runs(engine) == [] and _ledger(engine) == [] and _balance(engine) == 0.05
    (sig,) = _signals(engine)
    assert sig.reason_code == "insufficient_credits" and sig.reason.startswith("Not enough credits: this run needs 0.2")
    (event,) = _events(engine, "auto_skipped")
    assert event.detail["skip_code"] == "insufficient_credits" and event.detail["reason"] == sig.reason
    with Session(engine) as s:
        audit = s.exec(select(CbomCollectionAuditEvent).where(
            CbomCollectionAuditEvent.action == "run.auto_skipped")).one()
        assert audit.actor_type == "system" and audit.object_type == "source" and audit.object_id == sig.source_id
    # the asset is decided: a later tick does not try again
    assert na.fire_due(engine, _now() + dt.timedelta(minutes=30)) == []


def test_network_range_needs_the_policy_soc_ack(api, world, na):
    engine, ids = world
    node_id, _tok, _reg = enroll_node(api)
    view = _turn_on(api, ["cmdb_source"])
    _cmdb(api, node_id, "cidr,owner,environment\n10.30.0.0/24,Network Team,prod\n")
    assert _statuses(na.fire_due(engine, _now())) == [("skipped", "soc_ack_missing")]
    assert _runs(engine) == [] and _ledger(engine) == []
    r = api("PUT", POLICY, json={"soc_ack": True, "expected_version": view["policy"]["row_version"]})
    assert r.status_code == 200 and r.json()["policy"]["soc_ack"] is True
    _cmdb(api, node_id, "cidr,owner,environment\n10.31.0.0/24,Network Team,prod\n")
    assert _statuses(na.fire_due(engine, _now())) == [("queued", None)]
    (run,) = _runs(engine)
    assert run.include["network"] is True and run.soc_ack_by == ids["alice"] and run.credits_charged_c == 100


def test_a_policy_owner_who_left_the_team_skips_with_owner_not_member(api, world, na):
    from backend.new_models import TeamMembership

    engine, ids = world
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], who="bob")
    _cmdb(api, node_id)
    with Session(engine) as s:
        s.delete(s.exec(select(TeamMembership).where(TeamMembership.user_id == ids["bob"])).one())
        s.commit()
    assert _statuses(na.fire_due(engine, _now())) == [("skipped", "owner_not_member")]
    assert _runs(engine) == [] and _ledger(engine) == []


# ----------------------------------------------------------------------------------------------- credits
def test_auto_run_is_charged_like_a_scheduled_run_and_refunded_on_failure(api, world, na):
    from test_cbom_wp10_schedules import _due

    from backend.utilities.cbom_sources import schedules as SCHED

    engine, _ = world
    node_id, token, _reg = enroll_node(api)
    _settings(api, scan_window=[[True] * 24 for _ in range(7)])  # the node may claim at any hour
    _turn_on(api, ["cmdb_source"])
    _cmdb(api, node_id, _csv(("a-01.bank.local", "AppA"), ("a-02.bank.local", "AppA")))
    (sig,) = _signals(engine)
    est = api("POST", "/1/cbom/sources/estimate", json={"include": {"servers": True}, "source_ids": [sig.source_id]})
    assert est.status_code == 200 and est.json()["total_credits"] == 0.4
    before = _balance(engine)
    assert _statuses(na.fire_due(engine, _now())) == [("queued", None)]
    (run,) = _runs(engine)
    assert run.credits_charged_c == 40 and _balance(engine) == round(before - 0.4, 2)
    assert [(e.kind, e.idem_key, e.amount_c) for e in _ledger(engine)] == [("charge", f"run:{run.id}:charge", 40)]
    # the node reports a failure: the whole charge comes back through the ledger
    hdr = {"X-ZS-Node-Token": token}
    claim = api("POST", "/cbom/node/jobs/claim", None, headers=hdr)
    assert claim.status_code == 200 and claim.json()["job"]["run_id"] == run.id, claim.text
    job = claim.json()["job"]
    done = api("POST", f"/cbom/node/jobs/{job['id']}/result", None, headers=hdr,
               json={"lease_id": job["lease_id"], "status": "failure", "error": "every target refused"})
    assert done.status_code == 200, done.text
    assert _balance(engine) == before
    assert ("refund", f"job:{job['id']}:refund", 40) in [(e.kind, e.idem_key, e.amount_c) for e in _ledger(engine)]
    reconciled(engine)
    # a schedule of the same source charges the same
    sched = api("POST", "/1/cbom/sources/schedules", json={"name": "nightly", "frequency": "daily",
                                                            "time_of_day": "02:00", "include": {"servers": True},
                                                            "source_ids": [sig.source_id]})
    assert sched.status_code == 201, sched.text
    _due(engine, sched.json()["schedule"]["id"], _now() - dt.timedelta(minutes=1))
    assert [f["status"] for f in SCHED.fire_due(engine, _now())] == ["queued"]
    auto, scheduled = _runs(engine)
    assert scheduled.trigger == "schedule" and scheduled.credits_charged_c == auto.credits_charged_c
    reconciled(engine)


# ----------------------------------------------------------------------------------------------- host agents
def test_a_newly_enrolled_host_agent_is_scanned_once(api, world, na):
    engine, ids = world
    _turn_on(api, ["host_agent"])
    _pool_row, token = _pool(api, who="bob")
    _client, data = _enroll_agent(api, token, "k8s-worker-a")
    (sig,) = _signals(engine)
    assert sig.kind == "host_agent" and sig.asset_label == "k8s-worker-a"
    assert _statuses(na.fire_due(engine, _now())) == [("queued", None)]
    (run,) = _runs(engine)
    assert run.trigger == "new_asset" and run.owner_user_id == ids["alice"] and run.credits_charged_c == 20
    # the pod enrolls again after a reset: its node keeps its host source, and nothing new is recorded
    assert api("POST", f"/1/cbom/sources/nodes/{data['node_id']}/reset").status_code == 200
    _enroll_agent(api, token, "k8s-worker-a")
    assert len(_signals(engine)) == 1
    assert na.fire_due(engine, _now() + dt.timedelta(minutes=20)) == [] and len(_runs(engine)) == 1


# ----------------------------------------------------------------------------------------------- events
def test_events_are_forwarded_as_run_auto_new_asset_and_run_auto_skipped(api, world, na):
    from backend.utilities.integrations import events as EV
    from backend.utilities.integrations import siem

    engine, _ = world
    assert api("PUT", "/1/integrations/webhook", json=HOOK).status_code == 200  # default events: every kind
    node_id, _tok, _reg = enroll_node(api)
    _turn_on(api, ["cmdb_source"], daily_run_cap=1)
    _cmdb(api, node_id, _csv(("a-01.bank.local", "AppA")))
    now = _now()
    na.fire_due(engine, now)
    _cmdb(api, node_id, _csv(("b-01.bank.local", "AppB")))
    na.fire_due(engine, now + dt.timedelta(minutes=1))
    (run,) = _runs(engine)
    assert EV.enqueue_drift(engine, now + dt.timedelta(minutes=2)) == 2
    with Session(engine) as s:
        payloads = {d.event_type: d.payload for d in s.exec(select(IntegrationDelivery)).all()}
    assert sorted(payloads) == ["run.auto_new_asset", "run.auto_skipped"]
    started, skipped = payloads["run.auto_new_asset"], payloads["run.auto_skipped"]
    for payload in (started, skipped):
        assert payload["run_id"] is None and set(payload["detail"]) <= set(EV._DETAIL_KEYS)
        assert payload["source"]["ref"].startswith("source:") and payload["severity"] == "Info"
    assert started["detail"]["run_id"] == run.id and started["detail"]["new_asset_kind"] == "cmdb_source"
    assert started["detail"]["assets"] == ["CMDB AppA staging"] and started["detail"]["window_start"].endswith("Z")
    assert skipped["detail"]["skip_code"] == "daily_run_cap" and skipped["detail"]["assets"] == ["CMDB AppB staging"]
    assert siem._title(started) == "Automatic run for new assets" and siem._title(skipped) == "Automatic run skipped"
    # never in the run's own Changes list (the run id is in the detail only)
    changes = api("GET", f"/1/cbom/sources/runs/{run.id}/changes").json()
    assert not [e for e in changes["events"] if e["kind"].startswith("auto_")]


# ----------------------------------------------------------------------------------------------- migration
def _migration():
    spec = importlib.util.spec_from_file_location("dnewasset001", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _round_trip(engine) -> None:
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    models = _mod("backend.utilities.cbom_sources.new_assets_models")
    mod = _migration()
    assert (mod.revision, mod.down_revision) == ("dnewasset001", "r6f3repo001")
    with engine.begin() as conn:
        for table in ("cbomnewassetsignal", "cbomnewassetpolicy", "cbomcollectionrun", "team"):
            conn.execute(sa.text(f"DROP TABLE IF EXISTS {table}"))
        conn.execute(sa.text("CREATE TABLE team (id integer PRIMARY KEY)"))
        conn.execute(sa.text("INSERT INTO team (id) VALUES (1)"))
        conn.execute(sa.text("CREATE TABLE cbomcollectionrun (id integer PRIMARY KEY, team_id integer NOT NULL "
                             "REFERENCES team (id), client_request_id varchar(64) NOT NULL, schedule_id integer, "
                             "CONSTRAINT uq_cbomcollectionrun_team_request UNIQUE (team_id, client_request_id))"))
        conn.execute(sa.text("INSERT INTO cbomcollectionrun VALUES (1, 1, 'manual-0001', NULL), (2, 1, 'sched-0001', 7)"))

    def columns(table):
        return {c["name"] for c in sa.inspect(engine).get_columns(table)}

    def run(step):
        with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
            getattr(_migration(), step)()

    try:
        run("upgrade")
        with engine.begin() as conn:
            assert conn.execute(sa.text("SELECT id, \"trigger\" FROM cbomcollectionrun ORDER BY id")).all() == [
                (1, "manual"), (2, "schedule")]
            conn.execute(sa.text("INSERT INTO cbomcollectionrun (id, team_id, client_request_id) VALUES (3, 1, 'x-0003')"))
            assert conn.execute(sa.text("SELECT \"trigger\" FROM cbomcollectionrun WHERE id = 3")).scalar() == "manual"
        assert columns("cbomnewassetpolicy") == set(models.CbomNewAssetPolicy.__table__.columns.keys())
        assert columns("cbomnewassetsignal") == set(models.CbomNewAssetSignal.__table__.columns.keys())
        indexes = {i["name"] for i in sa.inspect(engine).get_indexes("cbomnewassetsignal")}
        assert {"ix_cbomnewassetsignal_team_status", "ix_cbomnewassetsignal_source_id",
                "ix_cbomnewassetsignal_run_id"} <= indexes
        ins = sa.text("INSERT INTO cbomnewassetsignal (team_id, kind, asset_key, status, detected_at) "
                      "VALUES (1, 'cmdb_source', 'src:1', 'pending', '2026-11-16 10:00:00')")
        with engine.begin() as conn:
            conn.execute(ins)
            with pytest.raises(sa.exc.IntegrityError):  # one row per (team, kind, asset)
                with conn.begin_nested():
                    conn.execute(ins)
        run("downgrade")
        assert "trigger" not in columns("cbomcollectionrun")
        assert not {"cbomnewassetpolicy", "cbomnewassetsignal"} & set(sa.inspect(engine).get_table_names())
        with engine.begin() as conn:
            assert conn.execute(sa.text("SELECT count(*) FROM cbomcollectionrun")).scalar() == 3
            with pytest.raises(sa.exc.IntegrityError):  # the unique key survived the SQLite table copy
                conn.execute(sa.text("INSERT INTO cbomcollectionrun VALUES (4, 1, 'manual-0001', NULL)"))
        run("upgrade")  # and again
        assert "trigger" in columns("cbomcollectionrun")
    finally:
        with engine.begin() as conn:
            for table in ("cbomnewassetsignal", "cbomnewassetpolicy", "cbomcollectionrun", "team"):
                conn.execute(sa.text(f"DROP TABLE IF EXISTS {table}"))
        engine.dispose()


def test_the_migration_backfills_trigger_and_round_trips(tmp_path):
    _round_trip(sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}"))


@pytest.mark.skipif(not PG, reason="set CBOM_TEST_PG_URL to run against PostgreSQL")
def test_the_migration_backfills_trigger_and_round_trips_on_postgresql():
    engine = sa.create_engine(PG)
    with engine.begin() as conn:  # a schema of its own: never touches the tables other tests create
        conn.execute(sa.text("DROP SCHEMA IF EXISTS dnewasset CASCADE"))
        conn.execute(sa.text("CREATE SCHEMA dnewasset"))
    try:
        _round_trip(sa.create_engine(PG, connect_args={"options": "-csearch_path=dnewasset"}))
    finally:
        with engine.begin() as conn:
            conn.execute(sa.text("DROP SCHEMA IF EXISTS dnewasset CASCADE"))
        engine.dispose()


def test_the_alembic_env_sees_the_new_asset_tables():
    from test_cbom_f14_sshca_r7 import _env_tables

    assert {"cbomnewassetpolicy", "cbomnewassetsignal"} <= _env_tables()
