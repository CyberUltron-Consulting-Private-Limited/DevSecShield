"""A DAST run the backend withdrew while it was queued is never started (helpers/cancel_mark.py).

The backend withdraws the queued run a reinitialize replaces with a revoke AND a mark in the result backend's Mongo
database (``scan_cancellations``, ``_id`` = task id). A revoke is lost when no worker is up, on a restart and after
3 h; on e13e24f the DAST task ignored the mark, so a withdrawn run still ran once a worker picked it up.
"""
from __future__ import annotations

import ast
import types
from pathlib import Path

import pytest
from celery.exceptions import Ignore

from helpers.cancel_mark import CANCEL_COLLECTION, GATE_COLLECTION, begin_run, skip_if_withdrawn, withdrawn

WORKER = Path(__file__).resolve().parents[2]


class _Marks:
    def __init__(self, ids=(), broken=False):
        self.ids, self.broken = set(ids), broken

    def find_one(self, flt, _projection=None):
        if self.broken:
            raise RuntimeError("mongo down")
        return {"_id": flt["_id"]} if flt["_id"] in self.ids else None


class _Task:
    def __init__(self, task_id, marks):
        self.request = types.SimpleNamespace(id=task_id)
        self.revoked = []
        self.backend = types.SimpleNamespace(
            database={CANCEL_COLLECTION: marks},
            mark_as_revoked=lambda tid, reason, request=None: self.revoked.append((tid, reason)))


def test_a_withdrawn_run_is_never_started_and_is_recorded_as_revoked():
    ran = []

    @skip_if_withdrawn
    def dast(self, dast_dict_context):
        ran.append(self.request.id)

    task = _Task("old-run", _Marks({"old-run"}))
    with pytest.raises(Ignore):
        dast(task, dast_dict_context={"target_url": "https://app.example/"})
    assert ran == [] and task.revoked == [("old-run", "withdrawn by the backend")]


def test_a_run_that_was_not_withdrawn_runs_and_returns_its_result():
    @skip_if_withdrawn
    def dast(self, dast_dict_context):
        return {"results": [], "target": dast_dict_context["target_url"]}

    task = _Task("new-run", _Marks({"old-run"}))
    assert dast(task, dast_dict_context={"target_url": "https://app.example/"})["target"] == "https://app.example/"
    assert task.revoked == []


def test_a_mongo_outage_lets_the_scan_run():
    assert withdrawn(_Task("any", _Marks(broken=True))) is False
    assert withdrawn(_Task(None, _Marks({"x"}))) is False


def test_the_dast_task_is_wired_to_it():
    tree = ast.parse((WORKER / "dast_worker.py").read_text())
    (dast,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "dast"]
    names = [d.id for d in dast.decorator_list if isinstance(d, ast.Name)]
    assert names == ["skip_if_withdrawn"]
    assert any(isinstance(n, ast.ImportFrom) and n.module == "helpers.cancel_mark"
               and any(a.name == "skip_if_withdrawn" for a in n.names) for n in tree.body)


class _Gate:
    """The run gate's collection (backend/utilities/scan/run_gate.py), as Mongo applies single-document updates."""

    def __init__(self, docs=None, broken=False):
        self.docs = {k: dict(v) for k, v in (docs or {}).items()}
        self.broken = broken

    def find_one_and_update(self, flt, update, upsert=False, return_document=False):
        if self.broken:
            raise RuntimeError("mongo down")
        doc = self.docs.get(flt["_id"])
        if doc is not None and all(isinstance(c, dict) and (k in doc) == c["$exists"] or k == "_id"
                                   for k, c in flt.items()):
            before = dict(doc)
            doc.update(update.get("$set", {}))
            return dict(doc) if return_document else before
        if doc is None and upsert:
            self.docs[flt["_id"]] = {"_id": flt["_id"], **update.get("$setOnInsert", {}), **update.get("$set", {})}
        return None


def _gated_task(task_id, gate):
    task = _Task(task_id, _Marks())
    task.backend.database[GATE_COLLECTION] = gate
    return task


def test_a_run_the_backend_withdrew_in_the_gate_is_never_started():
    """A reinitialize withdraws the queued DAST run before it sends the replacement: the run never starts (so a DAST
    scan is never running next to its replacement), and the gate records that this delivery consumed the withdrawal."""
    gate = _Gate({"old-run": {"_id": "old-run", "withdrawn_at": "t", "withdrawn_by": "reinit-new.old-run"}})
    ran = []

    @skip_if_withdrawn
    def dast(self, dast_dict_context):
        ran.append(self.request.id)

    task = _gated_task("old-run", gate)
    with pytest.raises(Ignore):
        dast(task, dast_dict_context={"target_url": "https://app.example/"})
    assert ran == [] and task.revoked == [("old-run", "withdrawn by the backend")]
    assert "skipped_at" in gate.docs["old-run"]


def test_a_run_that_starts_first_is_recorded_and_a_redelivery_runs_again():
    gate, ran = _Gate(), []

    @skip_if_withdrawn
    def dast(self, dast_dict_context):
        ran.append(self.request.id)
        return {"results": []}

    for _delivery in range(2):
        assert dast(_gated_task("new-run", gate), dast_dict_context={}) == {"results": []}
    assert ran == ["new-run", "new-run"] and set(gate.docs["new-run"]) == {"_id", "started_at"}


def test_a_gate_that_cannot_be_reached_lets_the_scan_run():
    assert begin_run(_Gate(broken=True), "any") == "run" and begin_run(None, "any") == "run"
    assert begin_run(_Gate(), None) == "run"
