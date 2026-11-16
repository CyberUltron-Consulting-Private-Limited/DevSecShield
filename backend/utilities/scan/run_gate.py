"""Whether a queued scan run is started by a worker or withdrawn by the backend, decided once (#33; PR #57 review).

A reinitialize replaces the queued run of a scan with a new one. Asking Celery whether the old run has started and then
revoking it is check-then-act: a worker can pick the run up in between, and then both runs execute. The gate is ONE
document per Celery task id in the result backend's Mongo database (collection ``scan_run_gate``), created by whichever
side gets there first:

* a worker that starts a run inserts ``started_at`` (``begin_run`` in RabbitMQ/worker/helpers/context/cancellation.py
  and RabbitMQ/dast_worker/helpers/cancel_mark.py); finding a withdrawal there first, it skips the run instead and
  records ``skipped_at`` on that document in the same update;
* the backend withdraws a run that has not started by inserting ``withdrawn_at`` + ``withdrawn_by`` (``withdraw``);
  finding ``started_at`` there first, it learns that the run has started and cannot be withdrawn.

Both inserts are ``find_one_and_update({_id}, {$setOnInsert: ...}, upsert=True)`` on the same ``_id``: Mongo applies
one of them, so a run is either started or withdrawn, never both, whatever the timing.

A withdrawal the backend no longer wants (the reinitialize that made it could not send its own run) is taken back with
``restore``: a delete of the document that only succeeds while no worker has skipped the run. Once a worker has skipped
it, the run's queue message is consumed and the run can never go ahead: ``restore`` answers ``consumed`` and the
caller settles the scan another way (utilities/scan/reinitialize.py ``give_back_claim``).

A cancel does not use the gate: it writes the cancel mark every worker checks before and while it runs
(utilities/scan/cancel_scan.py ``tell_workers``). Errors reaching Mongo are raised here (the backend then refuses or
retries); a worker that cannot reach Mongo runs the scan, as it does for the cancel mark.
"""
from __future__ import annotations

import datetime
from datetime import timezone
from typing import Any

GATE_COLLECTION = "scan_run_gate"
WITHDRAWN, STARTED = "withdrawn", "started"
RESTORED, ABSENT, CONSUMED = "restored", "absent", "consumed"
_ATTEMPTS = 3  # a concurrent insert of the same _id can fail with a duplicate key once; the retry then finds it


def _collection() -> Any:
    from backend.utilities.celery.celery_connection import get_celery_app

    return get_celery_app().backend.database[GATE_COLLECTION]


def withdraw(task_id: str, *, by: str) -> str:
    """Withdraw a run unless a worker has started it: ``"withdrawn"`` (it never starts; also when it was withdrawn
    already) or ``"started"``. ``by`` names the withdrawal (a reinitialize's claim token), for ``restore``."""
    from pymongo import ReturnDocument
    from pymongo.errors import DuplicateKeyError

    collection = _collection()
    for _attempt in range(_ATTEMPTS):
        try:
            prior = collection.find_one_and_update(
                {"_id": task_id},
                {"$setOnInsert": {"withdrawn_at": datetime.datetime.now(timezone.utc), "withdrawn_by": by}},
                upsert=True, return_document=ReturnDocument.BEFORE)
        except DuplicateKeyError:
            continue
        return STARTED if prior is not None and "started_at" in prior else WITHDRAWN
    raise RuntimeError(f"the run gate of task {task_id} did not settle")


def restore(task_id: str, *, by: str) -> str:
    """Take back the withdrawal ``by`` made: ``"restored"`` (the run goes ahead when a worker picks it up),
    ``"absent"`` (never withdrawn), ``"started"`` (a worker started it: it was never withdrawn) or ``"consumed"``
    (a worker skipped it, or another withdrawal holds it: it never runs)."""
    collection = _collection()
    if collection.delete_one({"_id": task_id, "withdrawn_by": by, "skipped_at": {"$exists": False}}).deleted_count:
        return RESTORED
    doc = collection.find_one({"_id": task_id})
    if doc is None:
        return ABSENT
    return STARTED if "started_at" in doc else CONSUMED


__all__ = ["ABSENT", "CONSUMED", "GATE_COLLECTION", "RESTORED", "STARTED", "WITHDRAWN", "restore", "withdraw"]
