"""Scan new assets automatically (D-NEWASSET): a team policy that queues one collection run per source when a discovery
path finds a new asset, through the browser's own ``runs.queue_run``.

* Recorded where it is found, fired later.  A fleet inventory import or AWS inventory sync (a new target), a CMDB
  import (a new source) and an agent enrollment (the node's new host source) each write one ``cbomnewassetsignal`` row
  per new asset in their own transaction, and only while the team's policy has that kind on and the kind is available
  on this server (``INSERT ... ON CONFLICT DO NOTHING``: a re-import or a retried hook records an asset once).  They
  never queue a run: an import must not fail because of a run, a fleet host is collectable only once the fleet worker
  has put it in a managed source, and the coalescing window has to pass first.
* Fired on the CBOM scheduler tick (``fire_due``, every 30 s, in every replica), never in a job loop and never in the
  integration dispatcher.  A run collects the whole source of its new assets: a CMDB or host agent source is the new
  asset itself, a fleet host is collected with the managed batch source it was put in.  The run belongs to the
  policy's owner and is charged like Start a scan (the same plan and rates); network ranges need the SOC agreement the
  policy keeps.
* Coalescing: a source fires at the first tick after its last automatic run (the latest ``queued`` decision of its
  signals) is ``coalesce_minutes`` old; assets that arrive inside the window wait and one run covers them all.  A
  source with an open collect job waits, and so does a fleet host its policy has not put in a source yet.  A
  collection of the source that started after an asset was ready and did not fail has collected it: the asset is
  ``covered`` (no second charge).  An asset still waiting after 24 h is ``expired``.
* Exactly once across replicas: each source fires in its own transaction, which locks the team's policy row (``FOR
  UPDATE SKIP LOCKED`` on PostgreSQL), claims the source's signals with a compare-and-set, queues the run with a
  request id unique per (policy, source, window start) and moves the day's counters with a second compare-and-set.
  Losing any of them rolls the whole attempt back, the run and its charge included.
* Daily caps (runs and credits a day in the team's ``window_timezone``; credits counted when a run is charged at
  Start, so a refund does not give them back to the day) and every refusal of ``queue_run`` are terminal skips with a
  code (``SKIP_CODES``), an ``auto_skipped`` event and an audit row; a skip charges nothing.  A run writes an
  ``auto_new_asset`` event.  Neither event sets the run link column, so neither is listed in a run's Changes.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Iterable

from fastapi import HTTPException
from sqlalchemy import delete, func, update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.new_models import CbomCollectionJob, CbomCollectionSettings, CbomCollectionSource, TeamMembership
from backend.utilities.cbom_sources.common import audit, iso_z, log
from backend.utilities.cbom_sources.drift import _event, insert_events
from backend.utilities.cbom_sources.fleet.models import CbomInventoryTarget
from backend.utilities.cbom_sources.kinds import KINDS as SOURCE_KINDS
from backend.utilities.cbom_sources.new_assets_models import CbomNewAssetPolicy, CbomNewAssetSignal
from backend.utilities.cbom_sources.planning import ALREADY_QUEUED_PREFIX, NETWORK_STOPPED, NEVER_SCAN_EMPTY, credits, \
    plan_run
from backend.utilities.cbom_sources.runs import RunRefused, queue_run
from backend.utilities.cbom_sources.schedules import _tz
from backend.utilities.cbom_sources.schemas import Include, RunCreate
from backend.utilities.cbom_sources.settings import get_or_create_settings

KINDS: dict[str, str] = {
    "inventory_host": "New host in the fleet inventory",
    "cmdb_source": "New source from a CMDB import",
    "host_agent": "New host agent enrolled",
}
DEFAULT_WINDOW_MIN = 15
DEFAULT_RUN_CAP = 20
DEFAULT_CREDIT_CAP_C = 5000  # centi-credits: 50 credits a day
WINDOW_MIN, WINDOW_MAX = 5, 1440
RUN_CAP_MIN, RUN_CAP_MAX = 1, 500
CREDIT_CAP_MIN_C, CREDIT_CAP_MAX_C = 1, 10_000_000
MAX_PENDING = _dt.timedelta(hours=24)
RETENTION = _dt.timedelta(days=90)
MAX_SOURCES_PER_TEAM_TICK = 10
PRUNE_BATCH = 5000
RECENT = 10
EVENT_ASSETS = 20  # asset labels named in one event

# why an asset was not collected by an automatic run (cbomnewassetsignal.reason_code); a skip is final
SKIP_CODES: dict[str, str] = {
    "daily_run_cap": "The team's automatic runs today reached the daily limit",
    "daily_credit_cap": "This run's credits would pass the daily credit limit for automatic runs",
    "insufficient_credits": "Not enough credits: nothing was charged",
    "owner_not_member": "The policy's owner is no longer a member of the team",
    "never_scan": "On the never-scan list",
    "soc_ack_missing": "A network range needs the SOC agreement, and the policy has none",
    "network_stopped": "Network scanning is stopped (Stop all)",
    "not_collectable": "Its source cannot be collected now",
    "source_removed": "Its source was deleted before the automatic run",
    "asset_removed": "Removed from the fleet inventory before it was scanned",
    "expired": "Not scanned within 24 hours of being found: its source stayed busy or it was never put in one",
    "policy_off": "Automatic runs for this kind of new asset were switched off",
}
_WAIT_REFUSALS = frozenset({"already_queued", "estimate_changed", "queued_just_now"})  # retried on a later tick
_SKIP_FOR_REFUSAL = {"insufficient_credits": "insufficient_credits", "soc_ack_missing": "soc_ack_missing",
                     "network_stopped": "network_stopped"}  # any other refusal: not_collectable
_OPEN = ("pending", "claimed")
_NOT_COLLECTED = ("failure", "cancelled", "expired")
_FLEET_REF, _FLEET_NAME = "fleet:inventory", "Fleet inventory"  # events about fleet hosts not in a source yet
_EPOCH = _dt.datetime(1970, 1, 1)
_UTC = _dt.timezone.utc
Signal = CbomNewAssetSignal


class _Lost(Exception):
    """Another process decided first (a compare-and-set or the request id): roll back, nothing is done twice."""


# ----------------------------------------------------------------------------------------------- availability
def kind_availability() -> dict[str, dict[str, Any]]:
    """Whether each kind can be on in this deployment, and if not, why. A fleet host needs the fleet inventory, its
    policies and its managed sources (``fleet/flags.py``); the other kinds are always available."""
    from backend.utilities.cbom_sources.fleet import flags as FLAGS

    off = [FLAGS.ENV[name] for name, on in (("inventory", FLAGS.inventory_enabled()),
                                            ("policies", FLAGS.policies_enabled()),
                                            ("materialize", FLAGS.materialize_enabled())) if not on]
    fleet_reason = (f"Needs the fleet inventory, its policies and managed sources, which are off on this server "
                    f"({', '.join(off)})") if off else None
    return {"inventory_host": {"available": not off, "reason": fleet_reason},
            "cmdb_source": {"available": True, "reason": None},
            "host_agent": {"available": True, "reason": None}}


# ----------------------------------------------------------------------------------------------- hooks
def _policy_row(session: Session, team_id: int) -> CbomNewAssetPolicy | None:
    return session.exec(select(CbomNewAssetPolicy).where(CbomNewAssetPolicy.team_id == team_id)).first()


def _records(session: Session, team_id: int, kind: str) -> bool:
    row = _policy_row(session, team_id)
    return bool(row is not None and row.enabled and kind in (row.kinds or []) and kind_availability()[kind]["available"])


def _insert_signals(session: Session, rows: list[dict[str, Any]]) -> int:
    """INSERT ... ON CONFLICT (team_id, kind, asset_key) DO NOTHING (an asset already recorded stays as it is)."""
    if session.get_bind().dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    else:
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    total = 0
    for start in range(0, len(rows), 500):
        stmt = dialect_insert(Signal.__table__).values(rows[start:start + 500]).on_conflict_do_nothing(  # type: ignore[attr-defined]
            index_elements=["team_id", "kind", "asset_key"])
        total += int(session.exec(stmt).rowcount or 0)  # type: ignore[call-overload]
    return total


def _signal_row(team_id: int, kind: str, key: str, label: str | None, now: _dt.datetime, *,
                target_id: int | None = None, source_id: int | None = None) -> dict[str, Any]:
    """A new source is ready at once; a fleet host only once its policy has put it in a source (``_refresh``)."""
    return {"team_id": team_id, "kind": kind, "asset_key": key[:64], "asset_label": str(label)[:255] if label else None,
            "target_id": target_id, "source_id": source_id, "status": "pending", "reason_code": None, "reason": None,
            "run_id": None, "window_start": None, "detected_at": now,
            "ready_at": now if source_id is not None else None, "decided_at": None}


def note_inventory_targets(session: Session, team_id: int, created_targets: Iterable[tuple[int, str]],
                           now: _dt.datetime) -> int:
    """Fleet hook (an inventory import or PUT, an AWS inventory sync): the targets ``fleet/store.upsert`` created, as
    (target id, label). In the caller's transaction; the caller commits. Returns the signals recorded."""
    targets = list(created_targets)
    if not targets or not _records(session, team_id, "inventory_host"):
        return 0
    added = _insert_signals(session, [_signal_row(team_id, "inventory_host", f"inv:{tid}", label, now, target_id=tid)
                                      for tid, label in targets])
    log("new assets recorded", team=team_id, kind="inventory_host", assets=added)
    return added


def note_sources(session: Session, team_id: int, sources: Iterable[CbomCollectionSource], now: _dt.datetime, *,
                 kind: str) -> int:
    """CMDB import / agent enrollment hook: collection sources just created (each is collectable at once). In the
    caller's transaction; the caller commits. Returns the signals recorded."""
    created = list(sources)
    if not created or not _records(session, team_id, kind):
        return 0
    added = _insert_signals(session, [_signal_row(team_id, kind, f"src:{s.id}", s.name, now, source_id=s.id)
                                      for s in created])
    log("new assets recorded", team=team_id, kind=kind, assets=added)
    return added


# ----------------------------------------------------------------------------------------------- firing
def _local_day(now: _dt.datetime, tz_name: str | None) -> str:
    return now.replace(tzinfo=_UTC).astimezone(_tz(tz_name)).date().isoformat()


def _window_start(now: _dt.datetime, minutes: int) -> _dt.datetime:
    """``now`` (naive UTC) rounded down to a multiple of the window, counted from the Unix epoch."""
    total = int((now - _EPOCH).total_seconds() // 60)
    return _EPOCH + _dt.timedelta(minutes=total - total % max(int(minutes), 1))


def _lock_policy(session: Session, team_id: int) -> CbomNewAssetPolicy | None:
    query = select(CbomNewAssetPolicy).where(CbomNewAssetPolicy.team_id == team_id)
    if session.get_bind().dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    return session.exec(query).first()


def _is_member(session: Session, team_id: int, user_id: int) -> bool:
    return session.exec(select(TeamMembership).where(TeamMembership.team_id == team_id,
                                                     TeamMembership.user_id == user_id)).first() is not None


def _set(session: Session, ids: list[int], status_before: str, **values: Any) -> int:
    return int(session.exec(update(Signal).where(Signal.id.in_(ids), Signal.status == status_before)  # type: ignore[call-overload, union-attr]
                            .values(**values).execution_options(synchronize_session=False)).rowcount or 0)


def _record(session: Session, policy: CbomNewAssetPolicy, now: _dt.datetime, kind: str,
            source: CbomCollectionSource | None, signals: list[CbomNewAssetSignal], detail: dict[str, Any],
            key_parts: tuple[Any, ...], *, ref: tuple[str, str] | None = None) -> None:
    """The event, about ``source`` (or ``ref``: (source ref, name) when there is no source row)."""
    item = {**detail, "new_asset_kind": ",".join(sorted({s.kind for s in signals})),
            "assets": [s.asset_label or s.asset_key for s in signals][:EVENT_ASSETS]}
    source_ref, name = (f"source:{source.source_uid}", source.name) if source is not None else (
        ref or (_FLEET_REF, _FLEET_NAME))
    insert_events(session, [_event(policy.team_id, now, kind, item, scope="node", source_ref=source_ref,
                                   source_name=name, key_parts=key_parts)])


def _outcome(policy: CbomNewAssetPolicy, status: str, signals: list[CbomNewAssetSignal], *, source_id: int | None,
             code: str | None = None, reason: str | None = None, run_id: int | None = None) -> dict[str, Any]:
    log("new asset run", team=policy.team_id, source=source_id, status=status, code=code, run=run_id,
        assets=len(signals))
    return {"team_id": policy.team_id, "source_id": source_id, "status": status, "code": code, "reason": reason,
            "run_id": run_id, "assets": len(signals)}


def _skip(session: Session, policy: CbomNewAssetPolicy, items: list[tuple[CbomNewAssetSignal, str]], code: str,
          now: _dt.datetime, window_start: _dt.datetime, source: CbomCollectionSource | None, *,
          status_before: str = "pending", gone: int | None = None) -> dict[str, Any]:
    """A final skip of these signals with their reasons (compare-and-set on their status), its ``auto_skipped`` event
    and its audit row. ``source``: the source they belong to (None: fleet hosts not in a source yet, or ``gone``: the
    id of their source, deleted since)."""
    by_reason: dict[str, list[int]] = {}
    for sig, text in items:
        by_reason.setdefault(text[:400], []).append(int(sig.id))  # type: ignore[arg-type]
    for text, ids in by_reason.items():
        if _set(session, ids, status_before, status="skipped", reason_code=code, reason=text, decided_at=now) != len(ids):
            raise _Lost()
    signals = [sig for sig, _text in items]
    reason = next(iter(by_reason)) if len(by_reason) == 1 else SKIP_CODES[code]
    source_id = source.id if source is not None else gone
    ref = (f"deleted-source:{gone}", "Deleted source") if source is None and gone is not None else None
    # one event per decision: the first signal's id keeps a later skip of the same source, code and window its own
    _record(session, policy, now, "auto_skipped", source, signals, {"reason": reason, "skip_code": code},
            ("auto_skipped", source_id or "inventory", window_start.strftime("%Y%m%dT%H%M"), code,
             min(int(s.id) for s in signals)), ref=ref)  # type: ignore[arg-type]
    audit(session, team_id=policy.team_id, actor_type="system", actor_id=policy.owner_user_id, action="run.auto_skipped",
          object_type="source", object_id=source_id, changed_fields=[f"code:{code}", f"assets:{len(signals)}"])
    return _outcome(policy, "skipped", signals, source_id=source_id, code=code, reason=reason)


def _targets(session: Session, team_id: int, ids: list[int]) -> dict[int, CbomInventoryTarget]:
    out: dict[int, CbomInventoryTarget] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        for row in session.exec(select(CbomInventoryTarget).where(CbomInventoryTarget.team_id == team_id,
                                                                  CbomInventoryTarget.id.in_(chunk))).all():  # type: ignore[union-attr]
            out[int(row.id)] = row  # type: ignore[arg-type]
    return out


def _refresh(session: Session, policy: CbomNewAssetPolicy, now: _dt.datetime, window_start: _dt.datetime,
             source_id: int | None) -> list[dict[str, Any]]:
    """Bring the team's pending fleet hosts up to date with their inventory targets (``source_id``: only that
    source's), and expire what has waited too long. A host waits while its policy has not put it in a source (or the
    source is busy); it gets its source, and the first time it does its ``ready_at``."""
    query = select(Signal).where(Signal.team_id == policy.team_id, Signal.status == "pending")
    if source_id is not None:
        query = query.where(Signal.source_id == source_id)
    pending = list(session.exec(query.order_by(Signal.id)).all())  # type: ignore[arg-type]
    fleet = [s for s in pending if s.kind == "inventory_host"]
    targets = _targets(session, policy.team_id, sorted({int(s.target_id) for s in fleet if s.target_id is not None}))
    groups: dict[tuple[str, int | None], list[tuple[CbomNewAssetSignal, str]]] = {}
    for sig in fleet:
        target = targets.get(int(sig.target_id)) if sig.target_id is not None else None
        why = str((target.decision or {}).get("reason") or "") if target is not None else ""
        if target is None or target.deleted_at is not None or target.missing_since is not None:
            groups.setdefault(("asset_removed", sig.source_id), []).append((sig, SKIP_CODES["asset_removed"]))
        elif target.decision_action == "never_scan":
            groups.setdefault(("never_scan", sig.source_id), []).append((sig, why or SKIP_CODES["never_scan"]))
        elif target.decision_action == "unmanaged":
            groups.setdefault(("not_collectable", sig.source_id), []).append((sig, why or SKIP_CODES["not_collectable"]))
        elif target.decision_action == "collect" and target.managed_source_id is not None and target.pending_since is None:
            if sig.source_id != target.managed_source_id or sig.ready_at is None:
                sig.source_id, sig.ready_at = target.managed_source_id, sig.ready_at or now
                session.add(sig)
    decided = {int(sig.id) for items in groups.values() for sig, _text in items}  # type: ignore[arg-type]
    for sig in pending:
        if int(sig.id) not in decided and sig.detected_at is not None and now - sig.detected_at > MAX_PENDING:  # type: ignore[arg-type]
            groups.setdefault(("expired", sig.source_id), []).append((sig, SKIP_CODES["expired"]))
    if not groups:
        return []
    sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(
        CbomCollectionSource.team_id == policy.team_id,
        CbomCollectionSource.id.in_(sorted({sid for _code, sid in groups if sid is not None})))).all()}  # type: ignore[union-attr]
    return [_skip(session, policy, items, code, now, window_start, sources.get(sid) if sid is not None else None,
                  gone=sid if sid is not None and sid not in sources else None)
            for (code, sid), items in sorted(groups.items(), key=lambda g: (g[0][0], g[0][1] or 0))]


def _fire(session: Session, policy: CbomNewAssetPolicy, settings: CbomCollectionSettings, source_id: int,
          now: _dt.datetime, window_start: _dt.datetime) -> list[dict[str, Any]]:
    team_id = policy.team_id
    signals = list(session.exec(select(Signal).where(Signal.team_id == team_id, Signal.source_id == source_id,  # type: ignore[arg-type]
                                                     Signal.status == "pending", Signal.ready_at.is_not(None))  # type: ignore[union-attr]
                                .order_by(Signal.id)).all())
    if not signals:
        return []
    source = session.get(CbomCollectionSource, source_id)
    if source is None or source.team_id != team_id:
        return [_skip(session, policy, [(s, SKIP_CODES["source_removed"]) for s in signals], "source_removed", now,
                      window_start, None, gone=source_id)]
    collects = select(CbomCollectionJob).where(CbomCollectionJob.team_id == team_id,
                                               CbomCollectionJob.source_id == source_id,
                                               CbomCollectionJob.kind == "collect")
    if session.exec(collects.where(CbomCollectionJob.status.in_(_OPEN)).limit(1)).first() is not None:  # type: ignore[attr-defined]
        return []  # its collection is still running: wait for it
    out: list[dict[str, Any]] = []
    # a collection that started once an asset was ready, and did not fail, has collected it: no second run, no charge
    first_ready = min(s.ready_at for s in signals if s.ready_at is not None)
    done = session.exec(collects.where(CbomCollectionJob.created_at >= first_ready,  # type: ignore[operator]
                                       CbomCollectionJob.status.not_in(_NOT_COLLECTED + _OPEN))  # type: ignore[attr-defined]
                        .order_by(CbomCollectionJob.created_at, CbomCollectionJob.id)).all()
    covered: dict[int, list[CbomNewAssetSignal]] = {}
    for sig in signals:
        job = next((j for j in done if j.run_id is not None and j.created_at is not None and j.created_at >= sig.ready_at),
                   None)
        if job is not None:
            covered.setdefault(int(job.run_id), []).append(sig)  # type: ignore[arg-type]
    for run_id, sigs in covered.items():
        ids = [int(s.id) for s in sigs]  # type: ignore[arg-type]
        if _set(session, ids, "pending", status="covered", run_id=run_id, decided_at=now,
                reason=f"Collected by run #{run_id}") != len(ids):
            raise _Lost()
        out.append(_outcome(policy, "covered", sigs, source_id=source_id, run_id=run_id))
    done_ids = {int(s.id) for sigs in covered.values() for s in sigs}  # type: ignore[arg-type]
    signals = [s for s in signals if int(s.id) not in done_ids]  # type: ignore[arg-type]
    if not signals:
        return out
    # one automatic run of a source per window: what arrives inside it waits for the window's end
    last = session.exec(select(func.max(Signal.decided_at)).where(Signal.team_id == team_id, Signal.source_id == source_id,
                                                                 Signal.status == "queued")).one()
    if last is not None and now < last + _dt.timedelta(minutes=policy.coalesce_minutes):
        return out
    if not _is_member(session, team_id, policy.owner_user_id):
        return out + [_skip(session, policy, [(s, SKIP_CODES["owner_not_member"]) for s in signals], "owner_not_member",
                            now, window_start, source)]
    spec = SOURCE_KINDS.get(source.kind)
    include_key = ("cloud" if spec.group in ("cloud", "identity") else spec.group) if spec is not None else ""
    plan = plan_run(session, team_id, settings, now, include={include_key: True}, source_ids=[source_id]) \
        if include_key in Include.model_fields else None
    item = next((i for i in plan.items if i.source_id == source_id), None) if plan is not None else None
    if item is None or item.status != "queued":
        reason = (item.reason if item is not None else None) or SKIP_CODES["not_collectable"]
        if reason.startswith(ALREADY_QUEUED_PREFIX):
            return out  # queued by another run a moment ago: its end decides
        code = "network_stopped" if reason == NETWORK_STOPPED else "never_scan" if reason == NEVER_SCAN_EMPTY \
            else "not_collectable"
        return out + [_skip(session, policy, [(s, reason) for s in signals], code, now, window_start, source)]
    # the day's caps, in the team's time zone: counters of another day read as 0
    tz_name = settings.window_timezone
    today = _local_day(now, tz_name)
    read = (policy.cap_day, policy.day_runs, policy.day_credits_c)
    runs_today, credits_today = (policy.day_runs, policy.day_credits_c) if policy.cap_day == today else (0, 0)
    if runs_today + 1 > policy.daily_run_cap:
        cap = policy.daily_run_cap
        reason = f"The daily limit of {cap} automatic run{'s' if cap != 1 else ''} was reached on {today} ({tz_name})"
        return out + [_skip(session, policy, [(s, reason) for s in signals], "daily_run_cap", now, window_start, source)]
    if credits_today + item.credits_c > policy.daily_credit_cap_c:
        reason = (f"This run needs {credits(item.credits_c)} credits; automatic runs may use "
                  f"{credits(policy.daily_credit_cap_c)} credits a day and {credits(credits_today)} are used on {today} "
                  f"({tz_name})")
        return out + [_skip(session, policy, [(s, reason) for s in signals], "daily_credit_cap", now, window_start,
                            source)]
    ids = [int(s.id) for s in signals]  # type: ignore[arg-type]
    if _set(session, ids, "pending", status="queued", decided_at=now) != len(ids):
        raise _Lost()
    body = RunCreate(include=Include(**{include_key: True}), source_ids=[source_id],
                     client_request_id=f"na-{policy.id}-{source_id}-{window_start:%Y%m%dT%H%M}",
                     soc_ack=policy.soc_ack_at is not None, expected_credits=item.credits_c / 100)
    try:
        run, replayed = queue_run(session, team_id, policy.owner_user_id, body, settings, now, trigger="new_asset")
    except RunRefused as exc:
        if exc.code in _WAIT_REFUSALS:
            raise
        # refused before it wrote anything: the claimed signals are skipped instead, in this transaction
        code = _SKIP_FOR_REFUSAL.get(exc.code, "not_collectable")
        return out + [_skip(session, policy, [(s, str(exc.detail)) for s in signals], code, now, window_start, source,
                            status_before="queued")]
    if replayed:
        raise _Lost()
    day_cond = CbomNewAssetPolicy.cap_day.is_(None) if read[0] is None else CbomNewAssetPolicy.cap_day == read[0]  # type: ignore[union-attr]
    won = session.exec(update(CbomNewAssetPolicy).where(  # type: ignore[call-overload]
        CbomNewAssetPolicy.id == policy.id, day_cond, CbomNewAssetPolicy.day_runs == read[1],
        CbomNewAssetPolicy.day_credits_c == read[2])
        .values(cap_day=today, day_runs=runs_today + 1, day_credits_c=credits_today + run.credits_charged_c)
        .execution_options(synchronize_session=False)).rowcount
    if won != 1:
        raise _Lost()
    _set(session, ids, "queued", run_id=run.id, window_start=window_start)
    labels = [s.asset_label or s.asset_key for s in signals]
    reason = (f"Run #{run.id} collects {source.name} for {len(signals)} new asset{'s' if len(signals) != 1 else ''}: "
              f"{', '.join(labels[:5])}{' and more' if len(labels) > 5 else ''}")
    _record(session, policy, now, "auto_new_asset", source, signals,
            {"reason": reason[:400], "run_id": run.id, "window_start": iso_z(window_start)}, ("auto_new_asset", run.id))
    audit(session, team_id=team_id, actor_type="system", actor_id=policy.owner_user_id, action="run.auto_new_asset",
          object_type="run", object_id=run.id, changed_fields=[f"source:{source_id}", f"assets:{len(signals)}"])
    return out + [_outcome(policy, "queued", signals, source_id=source_id, run_id=run.id, reason=reason[:400])]


def _fire_source(engine, team_id: int, source_id: int | None, now: _dt.datetime) -> list[dict[str, Any]] | None:
    """One transaction for one source of the team (``source_id`` None: the team's fleet hosts only, see ``_refresh``).
    None: the policy is locked by another process, off or gone, or a race was lost (the team waits for a later
    tick)."""
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)  # first: creating the row commits
        policy = _lock_policy(session, team_id)
        if policy is None or not policy.enabled:
            session.rollback()
            return None
        window_start = _window_start(now, policy.coalesce_minutes)
        try:
            out = _refresh(session, policy, now, window_start, source_id)
            if source_id is not None:
                out += _fire(session, policy, settings, source_id, now, window_start)
        except _Lost:
            session.rollback()
            return None
        except RunRefused:  # queued or re-planned elsewhere a moment ago: this source waits for the next tick
            session.rollback()
            return []
        session.commit()
        return out


def _due_sources(engine, team_id: int, now: _dt.datetime) -> list[int]:
    """The sources whose ready signals may fire now (not busy, not inside the window), oldest first, at most
    ``MAX_SOURCES_PER_TEAM_TICK``: a busy or waiting source never holds back the others."""
    with Session(engine) as session:
        policy = _policy_row(session, team_id)
        if policy is None or not policy.enabled:
            return []
        pending = session.exec(select(Signal.source_id, func.min(Signal.detected_at), func.min(Signal.id)).where(
            Signal.team_id == team_id, Signal.status == "pending", Signal.source_id.is_not(None),  # type: ignore[union-attr]
            Signal.ready_at.is_not(None)).group_by(Signal.source_id)).all()  # type: ignore[union-attr]
        if not pending:
            return []
        busy = set(session.exec(select(CbomCollectionJob.source_id).where(
            CbomCollectionJob.team_id == team_id, CbomCollectionJob.kind == "collect",
            CbomCollectionJob.status.in_(_OPEN))).all())  # type: ignore[attr-defined]
        window = _dt.timedelta(minutes=policy.coalesce_minutes)
        recent = set(session.exec(select(Signal.source_id).where(
            Signal.team_id == team_id, Signal.status == "queued", Signal.decided_at > now - window)).all())  # type: ignore[operator]
    ready = sorted((first or now, first_id, sid) for sid, first, first_id in pending if sid not in busy and sid not in recent)
    return [int(sid) for _first, _id, sid in ready[:MAX_SOURCES_PER_TEAM_TICK]]


def fire_due(engine, now: _dt.datetime) -> list[dict[str, Any]]:
    """The CBOM scheduler tick: per team with pending signals and an enabled policy, bring its fleet hosts up to date,
    then fire up to ``MAX_SOURCES_PER_TEAM_TICK`` sources, each in its own transaction. Returns one entry per run
    queued, per group of signals covered and per skip recorded. One failure never stops the others."""
    if now.minute == 0 and now.second < 30:
        try:
            prune(engine, now)
        except Exception as exc:  # noqa: BLE001 - pruning never stops the runs
            log("new asset prune FAILED", error=type(exc).__name__)
    with Session(engine) as session:
        teams = list(session.exec(select(Signal.team_id).join(
            CbomNewAssetPolicy, CbomNewAssetPolicy.team_id == Signal.team_id).where(  # type: ignore[arg-type]
            Signal.status == "pending", CbomNewAssetPolicy.enabled == True).distinct()).all())  # noqa: E712
    out: list[dict[str, Any]] = []
    for team_id in sorted(teams):
        try:
            refreshed = _fire_source(engine, team_id, None, now)
            if refreshed is None:
                continue
            out += refreshed
            due = _due_sources(engine, team_id, now)
        except Exception as exc:  # noqa: BLE001 - one team must not stop the others (a lost race on SQLite is "locked")
            log("new asset refresh FAILED", team=team_id, error=type(exc).__name__)
            continue
        for source_id in due:
            try:
                result = _fire_source(engine, team_id, source_id, now)
            except Exception as exc:  # noqa: BLE001 - one source must not stop the others
                log("new asset run FAILED", team=team_id, source=source_id, error=type(exc).__name__)
                continue
            if result is None:
                break
            out += result
    return out


def prune(engine, now: _dt.datetime) -> int:
    """Delete decided signals older than ``RETENTION`` (at most ``PRUNE_BATCH`` a call; the tick calls it hourly)."""
    with Session(engine) as session:
        ids = list(session.exec(select(Signal.id).where(Signal.status != "pending", Signal.decided_at.is_not(None),  # type: ignore[union-attr]
                                                        Signal.decided_at < now - RETENTION)  # type: ignore[operator]
                                .order_by(Signal.id).limit(PRUNE_BATCH)).all())
        if not ids:
            return 0
        session.exec(delete(Signal).where(Signal.id.in_(ids)))  # type: ignore[call-overload, union-attr]
        session.commit()
    log("new asset signals pruned", signals=len(ids))
    return len(ids)


# ----------------------------------------------------------------------------------------------- the API
def public_policy(row: CbomNewAssetPolicy | None) -> dict[str, Any]:
    """The policy as the settings card shows it; with no row yet, the defaults (``id`` null, ``row_version`` 0)."""
    if row is None:
        return {"id": None, "enabled": False, "kinds": [], "coalesce_minutes": DEFAULT_WINDOW_MIN,
                "daily_run_cap": DEFAULT_RUN_CAP, "daily_credit_cap": credits(DEFAULT_CREDIT_CAP_C), "soc_ack": False,
                "soc_ack_at": None, "owner_user_id": None, "updated_by_user_id": None, "row_version": 0,
                "created_at": None, "last_updated": None}
    return {"id": row.id, "enabled": row.enabled, "kinds": [k for k in KINDS if k in (row.kinds or [])],
            "coalesce_minutes": row.coalesce_minutes, "daily_run_cap": row.daily_run_cap,
            "daily_credit_cap": credits(row.daily_credit_cap_c), "soc_ack": row.soc_ack_at is not None,
            "soc_ack_at": iso_z(row.soc_ack_at), "owner_user_id": row.owner_user_id,
            "updated_by_user_id": row.updated_by_user_id, "row_version": row.row_version,
            "created_at": iso_z(row.created_at), "last_updated": iso_z(row.last_updated)}


def _recent(session: Session, team_id: int) -> list[dict[str, Any]]:
    """The last ``RECENT`` decisions: one per run (queued or covered), one per (source, code, moment) for skips."""
    rows = session.exec(select(Signal).where(Signal.team_id == team_id, Signal.status != "pending",
                                             Signal.decided_at.is_not(None))  # type: ignore[union-attr]
                        .order_by(Signal.decided_at.desc(), Signal.id.desc()).limit(500)).all()  # type: ignore[union-attr]
    groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    for sig in rows:
        key = ("run", sig.status, sig.run_id) if sig.run_id is not None else (
            "skip", sig.status, sig.source_id, sig.reason_code, sig.decided_at)
        entry = groups.get(key)
        if entry is None:
            if len(groups) >= RECENT:
                continue
            entry = groups[key] = {"status": sig.status, "run_id": sig.run_id, "source_id": sig.source_id,
                                   "source_name": None, "reason_code": sig.reason_code, "reason": sig.reason,
                                   "kinds": [], "assets": [], "count": 0, "decided_at": iso_z(sig.decided_at)}
        entry["count"] += 1
        if sig.kind not in entry["kinds"]:
            entry["kinds"].append(sig.kind)
        if len(entry["assets"]) < EVENT_ASSETS:
            entry["assets"].append(sig.asset_label or sig.asset_key)
    ids = sorted({e["source_id"] for e in groups.values() if e["source_id"] is not None})
    names = dict(session.exec(select(CbomCollectionSource.id, CbomCollectionSource.name).where(
        CbomCollectionSource.team_id == team_id, CbomCollectionSource.id.in_(ids))).all()) if ids else {}  # type: ignore[union-attr]
    for entry in groups.values():
        entry["source_name"] = names.get(entry["source_id"])
        entry["kinds"].sort()
    return list(groups.values())


def policy_view(session: Session, team_id: int, user_id: int, now: _dt.datetime) -> dict[str, Any]:
    """``GET /{team}/cbom/sources/new-asset-policy``: the policy (or its defaults), each kind and whether this server
    offers it, today's use of the caps, the pending assets, the last decisions, what the viewer may do, the limits."""
    from backend.utilities.cbom_sources.http import is_team_admin

    row = _policy_row(session, team_id)
    tz_name = get_or_create_settings(session, team_id).window_timezone
    today = _local_day(now, tz_name)
    runs, used_c = (row.day_runs, row.day_credits_c) if row is not None and row.cap_day == today else (0, 0)
    admin = is_team_admin(session, user_id, team_id)
    available = kind_availability()
    pending = session.exec(select(func.count()).select_from(Signal).where(Signal.team_id == team_id,
                                                                         Signal.status == "pending")).one()
    return {
        "policy": public_policy(row),
        "kinds": [{"key": key, "label": label, "available": available[key]["available"],
                   "reason": available[key]["reason"]} for key, label in KINDS.items()],
        "today": {"day": today, "timezone": tz_name, "runs": runs, "credits": credits(used_c),
                  "daily_run_cap": row.daily_run_cap if row is not None else DEFAULT_RUN_CAP,
                  "daily_credit_cap": credits(row.daily_credit_cap_c if row is not None else DEFAULT_CREDIT_CAP_C)},
        "pending": int(pending),
        "recent": _recent(session, team_id),
        "viewer": {"can_edit": row is None or row.owner_user_id == user_id or admin, "is_admin": admin},
        "limits": {"coalesce_minutes": {"min": WINDOW_MIN, "max": WINDOW_MAX},
                   "daily_run_cap": {"min": RUN_CAP_MIN, "max": RUN_CAP_MAX},
                   "daily_credit_cap": {"min": credits(CREDIT_CAP_MIN_C), "max": credits(CREDIT_CAP_MAX_C)}},
    }


def save_policy(session: Session, team_id: int, user_id: int, body: Any, now: _dt.datetime) -> dict[str, Any]:
    """``PUT``: the first save of a team (any member) creates the policy and makes that member its owner; after that
    only the owner or a team admin may change it (400 otherwise), on the version they read (409). An admin who saves
    while the owner is no longer a member becomes the owner. ``body``: the route's validated model (the numeric
    limits are checked there); fields it leaves out keep their value. Returns ``policy_view``."""
    from backend.utilities.cbom_sources.http import CHANGED_ELSEWHERE, bump_version, check_version, \
        require_owner_or_admin

    fields = {k: v for k, v in body.model_dump(exclude_unset=True, exclude={"expected_version"}).items() if v is not None}
    changed = sorted(fields)
    row = _policy_row(session, team_id)
    created = row is None
    if row is None:
        row = CbomNewAssetPolicy(team_id=team_id, owner_user_id=user_id, created_at=now)
    else:
        require_owner_or_admin(session, user_id, team_id, row.owner_user_id, "automatic scan policy")
        check_version(row, body.expected_version)
        if row.owner_user_id != user_id and not _is_member(session, team_id, row.owner_user_id):
            row.owner_user_id = user_id  # an admin (the check above): the runs would otherwise skip for ever
            changed.append("owner_user_id")
    if "kinds" in fields:
        available = kind_availability()
        for key in fields["kinds"]:
            if key not in KINDS:
                raise HTTPException(status_code=400, detail="kinds: unknown kind of new asset; use inventory_host, "
                                                            "cmdb_source or host_agent")
            if not available[key]["available"]:
                raise HTTPException(status_code=400, detail=f"kinds: {KINDS[key]} is not available on this server. "
                                                            f"{available[key]['reason']}")
        row.kinds = [k for k in KINDS if k in set(fields["kinds"])]
    if "enabled" in fields:
        row.enabled = bool(fields["enabled"])
    for name in ("coalesce_minutes", "daily_run_cap"):
        if name in fields:
            setattr(row, name, int(fields[name]))
    if "daily_credit_cap" in fields:
        row.daily_credit_cap_c = round(float(fields["daily_credit_cap"]) * 100)
    if "soc_ack" in fields:
        row.soc_ack_by, row.soc_ack_at = (user_id, now) if fields["soc_ack"] else (None, None)
    if row.enabled and not row.kinds:
        raise HTTPException(status_code=400, detail="kinds: choose at least one kind of new asset to turn automatic "
                                                    "runs on")
    row.updated_by_user_id, row.last_updated = user_id, now
    session.add(row)
    if created:
        try:
            session.flush()
        except IntegrityError:  # another first save of the team won (one row per team)
            session.rollback()
            raise HTTPException(status_code=409, detail=CHANGED_ELSEWHERE) from None
    else:
        bump_version(session, row)
    # what was waiting for a kind that is now off (or for a policy that is off) is not run later by surprise
    off = update(Signal).where(Signal.team_id == team_id, Signal.status == "pending")
    if row.enabled:
        off = off.where(Signal.kind.not_in(list(row.kinds or [])))  # type: ignore[attr-defined]
    skipped = session.exec(off.values(  # type: ignore[call-overload]
        status="skipped", reason_code="policy_off", decided_at=now,
        reason=SKIP_CODES["policy_off"] if row.enabled else "Automatic runs for new assets were switched off")
        .execution_options(synchronize_session=False)).rowcount
    audit(session, team_id=team_id, actor_type="user", actor_id=user_id,
          action="new_asset_policy.create" if created else "new_asset_policy.update", object_type="new_asset_policy",
          object_id=row.id, changed_fields=changed)
    session.commit()
    log("new asset policy saved", team=team_id, policy=row.id, by=user_id, enabled=row.enabled,
        signals_off=skipped or None)
    return policy_view(session, team_id, user_id, now)


__all__ = ["KINDS", "MAX_PENDING", "MAX_SOURCES_PER_TEAM_TICK", "RETENTION", "SKIP_CODES", "fire_due",
           "kind_availability", "note_inventory_targets", "note_sources", "policy_view", "prune", "public_policy",
           "save_policy"]
