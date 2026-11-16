"""A stand-in for the Mongo collection of the scan run gate, for tests (#33, PR #57 review F1/F3).

The gate (backend/utilities/scan/run_gate.py, and ``begin_run`` in the two workers) keeps one document per Celery task
id and uses four single-document operations: ``find_one_and_update`` (``$setOnInsert`` with ``upsert``), ``update_one``
(``$set``), ``delete_one`` and ``find_one``, with ``_id`` equality and ``$exists`` filters. ``GateCollection`` applies
each of them atomically under one lock, as Mongo applies a single-document write atomically. ``before`` is a hook run
just before an operation (outside the lock), so a test can let a worker start the run at exactly that moment.

``FileGate`` keeps its documents in a JSON file: a child process killed mid-request leaves them for the parent
(test_reinitialize_crash_window.py).

``worker_gates()`` loads the REAL ``begin_run`` of the scan worker and the DAST worker from their trees, so a test
plays the worker's side of the protocol with the code the workers run.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import threading
import types
from pathlib import Path
from typing import Any, Callable

from pymongo.errors import DuplicateKeyError

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN_WORKER_CANCELLATION = REPO_ROOT / "RabbitMQ/worker/helpers/context/cancellation.py"
DAST_CANCEL_MARK = REPO_ROOT / "RabbitMQ/dast_worker/helpers/cancel_mark.py"


def _matches(doc: dict | None, flt: dict) -> bool:
    if doc is None:
        return False
    for key, cond in flt.items():
        if isinstance(cond, dict) and "$exists" in cond:
            if (key in doc) != bool(cond["$exists"]):
                return False
        elif key not in doc or doc[key] != cond:
            return False
    return True


def _apply(doc: dict, update: dict, *, inserting: bool) -> None:
    for op, fields in update.items():
        if op == "$set" or (op == "$setOnInsert" and inserting):
            doc.update({k: str(v) for k, v in fields.items()})  # str: the file variant stores JSON
        elif op not in ("$set", "$setOnInsert"):
            raise NotImplementedError(op)


class GateCollection:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._docs: dict[str, dict] = {}
        self.before: Callable[[str, dict], None] | None = None  # (operation, filter): runs once, then clears itself

    # storage (FileGate overrides these two)
    def _load(self) -> dict[str, dict]:
        return self._docs

    def _save(self, docs: dict[str, dict]) -> None:
        self._docs = docs

    @property
    def docs(self) -> dict[str, dict]:
        with self.lock:
            return copy.deepcopy(self._load())

    def _hook(self, op: str, flt: dict) -> None:
        hook, self.before = self.before, None
        if hook is not None:
            hook(op, flt)

    def find_one(self, flt: dict, projection: Any = None) -> dict | None:
        with self.lock:
            doc = self._load().get(flt["_id"])
            return copy.deepcopy(doc) if _matches(doc, flt) else None

    def find_one_and_update(self, flt: dict, update: dict, upsert: bool = False, return_document: bool = False):
        self._hook("find_one_and_update", flt)
        with self.lock:
            docs = self._load()
            doc = docs.get(flt["_id"])
            if _matches(doc, flt):
                before = copy.deepcopy(doc)
                _apply(doc, update, inserting=False)
                self._save(docs)
                return copy.deepcopy(doc) if return_document else before
            if not upsert:
                return None
            if doc is not None:  # the _id exists but the filter does not match it: what Mongo answers too
                raise DuplicateKeyError("E11000 duplicate key error")
            new = {"_id": flt["_id"]}
            _apply(new, update, inserting=True)
            docs[flt["_id"]] = new
            self._save(docs)
            return copy.deepcopy(new) if return_document else None

    def update_one(self, flt: dict, update: dict, upsert: bool = False):
        self._hook("update_one", flt)
        with self.lock:
            docs = self._load()
            doc = docs.get(flt["_id"])
            if _matches(doc, flt):
                _apply(doc, update, inserting=False)
                self._save(docs)
                return types.SimpleNamespace(matched_count=1, modified_count=1, upserted_id=None)
            if upsert and doc is None:
                new = {"_id": flt["_id"]}
                _apply(new, update, inserting=True)
                docs[flt["_id"]] = new
                self._save(docs)
                return types.SimpleNamespace(matched_count=0, modified_count=0, upserted_id=flt["_id"])
            return types.SimpleNamespace(matched_count=0, modified_count=0, upserted_id=None)

    def delete_one(self, flt: dict):
        self._hook("delete_one", flt)
        with self.lock:
            docs = self._load()
            if _matches(docs.get(flt["_id"]), flt):
                del docs[flt["_id"]]
                self._save(docs)
                return types.SimpleNamespace(deleted_count=1)
            return types.SimpleNamespace(deleted_count=0)


class FileGate(GateCollection):
    """The same collection, its documents in a JSON file (one process at a time)."""

    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.path = Path(path)

    def _load(self) -> dict[str, dict]:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def _save(self, docs: dict[str, dict]) -> None:
        self.path.write_text(json.dumps(docs))


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


_WORKER_GATES: dict[str, Callable[[Any, str], str]] = {}


def worker_gates() -> dict[str, Callable[[Any, str], str]]:
    """{"scan_worker": begin_run, "dast_worker": begin_run}: the workers' own gate code, ``(collection, task_id)`` ->
    ``"run"`` | ``"skip"``."""
    if not _WORKER_GATES:
        _WORKER_GATES["scan_worker"] = _load_module(SCAN_WORKER_CANCELLATION, "zs_gate_scan_worker").begin_run
        _WORKER_GATES["dast_worker"] = _load_module(DAST_CANCEL_MARK, "zs_gate_dast_worker").begin_run
    return _WORKER_GATES


def worker_begins(gate: GateCollection, task_id: str, worker: str = "scan_worker") -> str:
    """A worker picks the run ``task_id`` up: what it decides (``"run"`` or ``"skip"``)."""
    return worker_gates()[worker](gate, task_id)


__all__ = ["DAST_CANCEL_MARK", "FileGate", "GateCollection", "SCAN_WORKER_CANCELLATION", "worker_begins",
           "worker_gates"]
