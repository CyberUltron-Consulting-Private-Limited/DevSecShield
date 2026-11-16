"""
Never start a DAST run the backend withdrew while it was queued.

The backend withdraws a run (backend/utilities/scan/cancel_scan.py ``tell_workers``) when a reinitialize replaces the
queued run of a scan (backend/utilities/scan/reinitialize.py), or a reinitialize's claim is given back. It sends a
Celery ``revoke`` AND writes a mark in the Celery result backend's Mongo database: collection ``scan_cancellations``,
``_id`` = the task id (the same mark the scan worker reads, RabbitMQ/worker/helpers/context/cancellation.py). A revoke
lives only in the memory of a worker that is up: it is lost when no worker is running (the "stuck in the queue" case a
reinitialize is for), when the worker restarts, and after 3 hours (Celery's REVOKE_EXPIRES). The mark is not.

The run gate (backend/utilities/scan/run_gate.py): a reinitialize withdraws the run it replaces BEFORE it sends the new
one, in the collection ``scan_run_gate`` (``_id`` = task id). ``begin_run`` records there that this run has started,
unless the withdrawal is there first; both writes create the same document, so exactly one of them wins: a run the
backend withdrew never starts, and a run that started first is never replaced (the reinitialize is refused). So a
running DAST scan is never replaced, and the mark is not polled during the scan.

``skip_if_withdrawn`` wraps the DAST task (``bind=True``): before the scan starts it reads the mark and the gate through
the task's own result backend; a withdrawn task is recorded as REVOKED and never run (Celery ``Ignore``). A Mongo
error lets the scan run (the backend never stores a withdrawn run's results: its poller only acts for the scan's
current task; and a reinitialize refuses to replace a run it cannot withdraw).
"""
from __future__ import annotations

import datetime
import functools
from typing import Any, Callable

CANCEL_COLLECTION = "scan_cancellations"
GATE_COLLECTION = "scan_run_gate"
RUN, SKIP = "run", "skip"
_GATE_ATTEMPTS = 5


def withdrawn(task: Any) -> bool:
    """True when the backend has withdrawn this task (its mark exists)."""
    task_id = getattr(getattr(task, "request", None), "id", None)
    if not task_id:
        return False
    try:
        return task.backend.database[CANCEL_COLLECTION].find_one({"_id": task_id}, {"_id": 1}) is not None
    except Exception:  # Mongo unreachable: run the scan (see the module docstring)
        return False


def begin_run(gate: Any, task_id: str | None) -> str:
    """Start this delivery of a run, or skip it when the backend withdrew it first: ``"run"`` or ``"skip"``. The same
    protocol as the scan worker's ``begin_run`` (RabbitMQ/worker/helpers/context/cancellation.py): a withdrawal is
    consumed by the update that finds it; a redelivery of a run that started runs again; Mongo unreachable: run."""
    if not task_id or gate is None:
        return RUN
    try:
        from pymongo import ReturnDocument
        from pymongo.errors import DuplicateKeyError

        for _attempt in range(_GATE_ATTEMPTS):
            now = datetime.datetime.now(datetime.timezone.utc)
            if gate.find_one_and_update({"_id": task_id, "withdrawn_at": {"$exists": True}},
                                        {"$set": {"skipped_at": now}}) is not None:
                return SKIP
            try:
                prior = gate.find_one_and_update({"_id": task_id}, {"$setOnInsert": {"started_at": now}},
                                                 upsert=True, return_document=ReturnDocument.BEFORE)
            except DuplicateKeyError:
                continue
            if prior is None or "started_at" in prior:
                return RUN
    except Exception:
        return RUN
    return RUN


def _gate_says_skip(task: Any) -> bool:
    try:
        gate = task.backend.database[GATE_COLLECTION]
    except Exception:
        return False
    return begin_run(gate, getattr(getattr(task, "request", None), "id", None)) == SKIP


def skip_if_withdrawn(func: Callable) -> Callable:
    """Decorator for the bound DAST task: a withdrawn task is never started (module docstring)."""

    @functools.wraps(func)
    def run(self, *args, **kwargs):
        if withdrawn(self) or _gate_says_skip(self):
            from celery.exceptions import Ignore

            try:
                self.backend.mark_as_revoked(self.request.id, "withdrawn by the backend", request=self.request)
            except Exception:
                pass  # the scan row already moved on; this only tidies Celery's own record
            raise Ignore()
        return func(self, *args, **kwargs)

    return run


__all__ = ["CANCEL_COLLECTION", "GATE_COLLECTION", "begin_run", "skip_if_withdrawn", "withdrawn"]
