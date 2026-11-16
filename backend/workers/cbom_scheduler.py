"""CBOM Sources scheduler: fires due collection schedules and the automatic runs for new assets, and records drift
events of finished runs.

    python -m backend.workers.cbom_scheduler           # loop (its own process)
    python -m backend.workers.cbom_scheduler --once    # one tick (tests, cron)

The cloud worker also starts it on a background thread (``start_thread``; set ``CBOM_SCHEDULER=0`` to turn that off
when the scheduler runs as its own service). It never runs inside the cloud worker's job loop: an AWS collection can
hold that loop for hours, and schedules must fire on time. Several schedulers may run at once (replicas, a thread in
every cloud worker): a slot fires exactly once (see ``cbom_sources.schedules``), so does an automatic run for new
assets (``cbom_sources.new_assets``), and drift is recorded once per run.
"""
from __future__ import annotations

import argparse
import os
import signal
import threading
from typing import Any

from backend.utilities.cbom_sources.common import log, new_ref, utcnow

TICK_S = 30


def tick(engine, now=None) -> dict[str, Any]:
    from backend.utilities.cbom_sources.drift import record_pending_drift
    from backend.utilities.cbom_sources.schedules import fire_due

    now = now or utcnow()
    out: dict[str, Any] = {"fired": fire_due(engine, now)}
    try:  # D-NEWASSET: automatic runs for new assets (after the schedules: a source a slot just queued is busy)
        from backend.utilities.cbom_sources.new_assets import fire_due as fire_new_assets

        out["new_assets"] = fire_new_assets(engine, now)
    except Exception as exc:  # noqa: BLE001 - a failure here never stops schedules or drift
        log("new asset runs FAILED", ref=new_ref(), error=type(exc).__name__)
    out["drift_runs"] = record_pending_drift(engine, now)
    try:  # CB-20/CB-32: a store that missed a run (deferred by a request with a cold key index, or a failed write)
        from backend.utilities.cbom_sources.estate import repair_due

        out["estate_repair"] = repair_due(engine, now)
    except Exception as exc:
        log("estate repair FAILED", ref=new_ref(), error=type(exc).__name__)
    try:  # CB-32: the trigger-kept summary tables, checked against their base tables once a day per process
        from backend.utilities.cbom_sources.estate_summary_ddl import check_due

        out["estate_summary_check"] = check_due(engine, now)
    except Exception as exc:  # noqa: BLE001 - one failed check must not stop the tick
        log("estate summary check FAILED", ref=new_ref(), error=type(exc).__name__)
    try:  # CB-23: the register's daily re-judge (day 366 evidence; deleted sources), at most hourly per process
        from backend.utilities.cbom_sources.q0register import tick_due

        out["q0_register"] = tick_due(engine, now)
    except Exception as exc:
        log("q0 register tick FAILED", ref=new_ref(), error=type(exc).__name__)
    try:  # CB-23 PR-B: background re-grade of the risk register after an inputs or model change (one batch a team)
        from backend.utilities.cbom_sources.risk_register import regrade_due

        out["risk_register"] = regrade_due(engine, now)
    except Exception as exc:
        log("risk register re-grade FAILED", ref=new_ref(), error=type(exc).__name__)
    try:  # F1.4: the SSH CA audit is kept 13 months (at most hourly; a failure never stops schedules)
        from backend.utilities.cbom_sources.sshca.retention import purge_due

        out["sshca_retention"] = purge_due(engine, now)
    except Exception as exc:
        log("ssh ca audit retention FAILED", ref=new_ref(), error=type(exc).__name__)
    return out


def loop(engine, stop: threading.Event) -> None:
    log("scheduler started", tick_s=TICK_S)
    while not stop.is_set():
        try:
            tick(engine)
        except Exception as exc:  # a database hiccup: wait for the next tick
            log("scheduler tick FAILED", ref=new_ref(), error=type(exc).__name__)
        stop.wait(TICK_S)
    log("scheduler stopped")


def start_thread(engine) -> threading.Event | None:
    """Run the scheduler on a daemon thread of this process (unless CBOM_SCHEDULER=0)."""
    if os.environ.get("CBOM_SCHEDULER", "1").strip() == "0":
        return None
    stop = threading.Event()
    threading.Thread(target=loop, args=(engine, stop), name="cbom-scheduler", daemon=True).start()
    return stop


def main() -> None:
    from backend.get_db import get_db

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--once", action="store_true", help="run one tick and exit")
    args = parser.parse_args()
    engine = get_db()
    if args.once:
        out = tick(engine)
        log("scheduler tick", fired=len(out["fired"]), drift_runs=out["drift_runs"])
        return
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_a: stop.set())
    signal.signal(signal.SIGINT, lambda *_a: stop.set())
    loop(engine, stop)


if __name__ == "__main__":
    main()
