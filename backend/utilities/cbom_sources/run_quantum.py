"""Quantum-vulnerable public-key assets as findings of a CBOM Sources run (staging QA round 3 R3-03).

Run #59 of staging read two RSA-2048 JWKS signing keys (Q1 Critical, 0 % PQC readiness) and its card said "0 · A Low
risk" with "0 findings": the classifier gives a bare QUANTUM_VULNERABLE verdict no impact (it is a quantum verdict,
not a weakness, ``classify``), so every severity count left those keys out while the quantum risk grade called them
critical. The team documents name the same code "Quantum-vulnerable public-key algorithm" as a finding.

The rule, ONE function every run surface reads (the list row's ``risk_data``, the results card, the run's asset list
and its findings view, the run PDF): an asset of the run that

* is counted by the run (not a coverage row, not folded into another job's row, not a since-deleted source's row),
* has no impact of its own today (``classify.shown``; an asset with an impact is a finding already),
* is quantum-vulnerable by the class every surface shows (``posture.graded_class``: a public-key algorithm),

is a finding whose impact is its quantum risk grade's word (``QUANTUM_IMPACT``): Q1 Critical, Q2 High, Q3 Medium, and
Q0 Unknown Medium (an unknown quantum risk is never "Low risk"). So a run is never green while any asset is graded Q1,
nor while its PQC readiness is 0 % (every judged asset is then quantum-vulnerable, so at least Medium).

The grade is the asset list's (``qgrade.load_context(...).grade_row``, the record inputs), so the list's Q-grade chip
and the impact agree row by row. This module is outside ``GRADE_MODEL_VERSION`` (it grades nothing new: it reads the
grade), so it re-judges no run.
"""
from __future__ import annotations

import datetime as _dt
import threading
from collections import OrderedDict
from typing import Iterable

from sqlalchemy import or_
from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionRun

CODE = "QUANTUM_VULNERABLE"
TITLE = "Quantum-vulnerable public-key algorithm"  # the team documents' words for the code (cbom_deliverable_text)
QUANTUM_IMPACT = {"Q1": "Critical", "Q2": "High", "Q3": "Medium", "Q0": "Medium"}
CLASS = "quantum-vulnerable"

_CACHE: OrderedDict[tuple, dict[int, str]] = OrderedDict()
_CACHE_MAX = 256
_LOCK = threading.Lock()


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def _excluded(session: Session, team_id: int, run_id: int) -> tuple[set[int], tuple[int, ...]]:
    from backend.utilities.cbom_sources import resource_identity as RI

    fold = RI.run_fold(session, team_id, run_id)
    history = tuple(RI.history_jobs(session, team_id, [run_id])[run_id])
    return {int(i) for i in fold.dropped_ids}, history


def quantum_findings(session: Session, team_id: int, run_id: int, *, now: _dt.datetime | None = None
                     ) -> dict[int, str]:
    """``asset id -> impact`` of the run's quantum-vulnerable public-key assets with no impact of their own (module
    doc). Cached per run, its last update, the day, the grade model and the deleted sources' jobs."""
    from backend.utilities.cbom_sources import posture as P
    from backend.utilities.cbom_sources import qgrade as QG
    from backend.utilities.cbom_sources.classify import shown

    run = session.get(CbomCollectionRun, run_id)
    if run is None or run.team_id != team_id:
        return {}
    moment = now or _dt.datetime.utcnow()
    dropped, history = _excluded(session, team_id, run_id)
    key = (team_id, run_id, str(run.last_updated), str(run.status), moment.date().isoformat(), QG.GRADE_MODEL_VERSION,
           history, len(dropped))
    with _LOCK:
        hit = _CACHE.get(key)
        if hit is not None:
            _CACHE.move_to_end(key)
            return dict(hit)
    corrected = [int(i) for i, (_r, _old, new) in P.scope_corrections(session, team_id, run_id=run_id).items()
                 if new is True]
    verdict = CbomCollectedAsset.quantum_vulnerable.is_(True)  # type: ignore[union-attr]
    query = select(CbomCollectedAsset).where(
        CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id == run_id,
        CbomCollectedAsset.asset_type != "coverage",
        or_(verdict, CbomCollectedAsset.id.in_(corrected)) if corrected else verdict)  # type: ignore[union-attr]
    if history:
        query = query.where(CbomCollectedAsset.job_id.notin_(list(history)))  # type: ignore[union-attr]
    rows = [r for r in session.exec(query.order_by(CbomCollectedAsset.id)).all() if int(r.id or 0) not in dropped]
    out: dict[int, str] = {}
    if rows:
        ctx = QG.load_context(session, team_id=team_id, run_id=run_id)
        for row in rows:
            view = shown(row, moment)
            if view.get("impact"):
                continue  # a finding with its own impact already
            codes = [c for c in view.get("finding_codes") or [] if not str(c).startswith("COVERAGE_")]
            cls = P.graded_class(row, codes, elsewhere=ctx.elsewhere)[0]
            if cls != CLASS:
                continue
            grade = ctx.grade_row(row, codes, explain=False, cls=cls).q_grade
            impact = QUANTUM_IMPACT.get(grade or "")
            if impact:
                out[int(row.id)] = impact  # type: ignore[arg-type]
    with _LOCK:
        _CACHE[key] = dict(out)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)
    return out


def with_quantum(session: Session, team_id: int, run_id: int, posture: dict, *, now: _dt.datetime | None = None
                 ) -> dict:
    """``posture.run_posture``'s answer with the quantum findings in its ``impacts`` (``quantum_findings`` the count,
    ``impacts_classifier`` the classifier's own): what the /posture route, the results card and the run PDF read, so
    the run's header, card, list row, asset list and PDF give one severity count (Rule P)."""
    found = quantum_findings(session, team_id, run_id, now=now)
    impacts = dict(posture.get("impacts") or {})
    return {**posture, "impacts": add_impacts(impacts, found), "impacts_classifier": impacts,
            "quantum_findings": len(found)}


def by_impact(found: dict[int, str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for impact in found.values():
        out[impact] = out.get(impact, 0) + 1
    return out


def add_impacts(impacts: dict[str, int], found: dict[int, str] | Iterable[str]) -> dict[str, int]:
    """``impacts`` (posture's ``{"Critical": n, ...}``) plus the quantum findings."""
    out = dict(impacts)
    for impact in (found.values() if isinstance(found, dict) else found):
        out[impact] = int(out.get(impact, 0) or 0) + 1
    return out


__all__ = ["CLASS", "CODE", "QUANTUM_IMPACT", "TITLE", "add_impacts", "by_impact", "clear_cache", "quantum_findings",
           "with_quantum"]
