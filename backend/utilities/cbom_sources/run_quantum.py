"""Quantum-vulnerable public-key assets as findings of a CBOM Sources run (staging QA round 3 R3-03).

Run #59 of staging read two RSA-2048 JWKS signing keys (0 % PQC readiness) and its card said "0 · A Low risk" with
"0 findings": the classifier gives a bare QUANTUM_VULNERABLE verdict no impact (a quantum verdict, not a weakness,
``classify``), so every severity count left those keys out.

The rule, ONE function every surface reads (the run's /posture, results card, list row ``risk_data``, asset list,
findings view and detail, the run PDF, and the team views through ``collections_view.load_sources_result``): an asset
of the run that

* is counted by the run (not a coverage row, not folded into another job's row, not a since-deleted source's row),
* has no impact of its own today (``classify.shown``; an asset with an impact is a finding already),
* is quantum-vulnerable by the class every surface shows (``posture.graded_class``: a public-key algorithm),

is a **Medium** finding ("Quantum-vulnerable public-key algorithm"), whatever its quantum risk grade. That is the code
scan engine's own rule for a quantum-vulnerable RSA / ECC row (``aibom/cbom/normalize.py`` ``_impact_for``, SARIF
warning), so one RSA-2048 has one severity on one dashboard whether code or a source found it (review 6184809978 M1).
The quantum risk grade (Q0-Q4, Mosca X + Y > Z and exposure) stays on its own axis: D12, D13, the grade chips and the
waves. A run is never green with a quantum-vulnerable asset: one Medium scores at least 15 (B, "Moderate risk").

Nothing is graded here, so this module is outside ``GRADE_MODEL_VERSION`` and re-judges no run.
"""
from __future__ import annotations

import datetime as _dt
import threading
from collections import OrderedDict
from types import SimpleNamespace
from typing import Iterable

from sqlalchemy import or_
from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionRun

CODE = "QUANTUM_VULNERABLE"
TITLE = "Quantum-vulnerable public-key algorithm"  # the team documents' words for the code (cbom_deliverable_text)
IMPACT = "Medium"  # the code scan engine's impact for a quantum-vulnerable RSA / ECC row
CLASS = "quantum-vulnerable"

_COLUMNS = ("id", "run_id", "job_id", "source_id", "asset_type", "cdx_type", "algorithm", "key_size", "protocol",
            "facts", "created_at", "finding_codes", "impact", "finding", "quantum_vulnerable", "target", "location",
            "name")
_CACHE: OrderedDict[tuple, dict[int, str]] = OrderedDict()
_CACHE_MAX = 256
_LOCK = threading.Lock()


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)  # naive UTC, as ``classify.shown`` reads it


def quantum_findings(session: Session, team_id: int, run_id: int, *, now: _dt.datetime | None = None
                     ) -> dict[int, str]:
    """``asset id -> impact`` ("Medium") of the run's quantum-vulnerable public-key assets with no impact of their own
    (module doc). ``quantum_findings_many`` for one run."""
    return quantum_findings_many(session, team_id, [run_id], now=now).get(int(run_id), {})


def quantum_findings_many(session: Session, team_id: int, run_ids: Iterable[int], *,
                          now: _dt.datetime | None = None, folded: set[int] | None = None,
                          corrections: dict[int, dict[int, tuple]] | None = None) -> dict[int, dict[int, str]]:
    """``quantum_findings`` of many runs (the run list's 200): the runs, their deleted sources' jobs and their
    candidate rows each read in ONE statement, not one per run (review 6184809978 m2). Cached per run, its last update
    and status, the day, the class rules (``GRADE_MODEL_VERSION`` hashes ``posture.py``), its deleted sources' jobs
    and its folded rows. ``folded`` / ``corrections``: what a caller already read (``run_list.grouped_counts``: the
    folded-out row ids of these runs, ``posture.scope_corrections`` per run), so nothing is read twice."""
    from backend.utilities.cbom_sources import posture as P
    from backend.utilities.cbom_sources import resource_identity as RI
    from backend.utilities.cbom_sources.classify import shown
    from backend.utilities.cbom_sources.qgrade import GRADE_MODEL_VERSION

    ids = sorted({int(r) for r in run_ids})
    if not ids:
        return {}
    moment = now or _utcnow()
    runs = {int(r.id): r for r in session.exec(select(CbomCollectionRun).where(  # type: ignore[arg-type]
        CbomCollectionRun.team_id == team_id, CbomCollectionRun.id.in_(ids))).all()}  # type: ignore[union-attr]
    history = RI.history_jobs(session, team_id, list(runs))
    out: dict[int, dict[int, str]] = {i: {} for i in ids}
    todo: dict[int, tuple] = {}
    dropped: dict[int, set[int]] = {}
    for rid, run in runs.items():
        # a finished run's rows never change, so its fold does not either: the run's last update keys it
        dropped[rid] = folded if folded is not None else {int(i) for i in RI.run_fold(session, team_id, rid).dropped_ids}
        key = (team_id, rid, str(run.last_updated), str(run.status), moment.date().isoformat(), GRADE_MODEL_VERSION,
               tuple(history.get(rid, ())))
        with _LOCK:
            hit = _CACHE.get(key)
            if hit is not None:
                _CACHE.move_to_end(key)
        if hit is not None:
            out[rid] = dict(hit)
        else:
            todo[rid] = key
    if not todo:
        return out
    corrected: list[int] = []
    for rid in todo:
        found_c = (corrections or {}).get(rid)
        if found_c is None:
            found_c = P.scope_corrections(session, team_id, run_id=rid)
        corrected += [int(i) for i, (_r, _old, new) in found_c.items() if new is True]
    verdict = CbomCollectedAsset.quantum_vulnerable.is_(True)  # type: ignore[union-attr]
    # the columns ``classify.shown`` and ``posture.graded_class`` read, not ORM rows (review 6184809978 m2: 12k rows)
    query = select(*(getattr(CbomCollectedAsset, c) for c in _COLUMNS)).where(
        CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id.in_(sorted(todo)),  # type: ignore[union-attr]
        CbomCollectedAsset.asset_type != "coverage",
        or_(verdict, CbomCollectedAsset.id.in_(corrected)) if corrected else verdict)  # type: ignore[union-attr]
    gone = sorted({j for rid in todo for j in history.get(rid, ())})
    if gone:
        query = query.where(CbomCollectedAsset.job_id.notin_(gone))  # type: ignore[union-attr]
    found: dict[int, dict[int, str]] = {rid: {} for rid in todo}
    for values in session.exec(query.order_by(CbomCollectedAsset.id)).all():
        row = SimpleNamespace(**dict(zip(_COLUMNS, values)))
        rid = int(row.run_id or 0)
        if int(row.id or 0) in dropped.get(rid, ()):
            continue
        view = shown(row, moment)
        if view.get("impact"):
            continue  # a finding with its own impact already
        codes = [c for c in view.get("finding_codes") or [] if not str(c).startswith("COVERAGE_")]
        # the stored (or corrected) verdict is quantum-vulnerable, so the read-elsewhere rule (unknown rows) cannot
        # apply: no grade context is loaded
        if P.graded_class(row, codes)[0] == CLASS:
            found[rid][int(row.id)] = IMPACT  # type: ignore[arg-type]
    with _LOCK:
        for rid, key in todo.items():
            _CACHE[key] = dict(found[rid])
            out[rid] = found[rid]
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)
    return out


def _top_risks(session: Session, team_id: int, run_id: int, found: dict[int, str], risks: list[dict],
               top: int) -> list[dict]:
    """``posture.top_risks`` with the quantum findings scored by posture's own formula (impact weight x the source's
    criticality x the asset's exposure factor), the same order (score, then id). Review 6184809978 m1."""
    from backend.new_models import CbomCollectionSource
    from backend.utilities.cbom_sources import posture as P

    sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(
        CbomCollectionSource.team_id == team_id)).all()}
    ctx = P._job_context(session, team_id, run_id, sources)
    out = list(risks)
    rows = session.exec(select(CbomCollectedAsset).where(
        CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.id.in_(sorted(found)))).all()  # type: ignore[union-attr]
    for row in rows:
        job = ctx.get(row.job_id or 0) or {}
        crit = str(job.get("criticality") or "medium").lower()
        exposure, basis = P.asset_exposure(row.facts, row.target, row.location, override=job.get("exposure"),
                                           node_segment=job.get("segment"))
        source = sources.get(row.source_id or 0)
        impact = found[int(row.id)]  # type: ignore[index]
        out.append({"id": row.id, "type": row.asset_type, "name": row.name or row.location, "location": row.location,
                    "impact": impact, "criticality": crit, "exposure": exposure, "exposure_basis": basis,
                    "source_name": (source.name if source else None) or job.get("source_name"),
                    "score": round(P.IMPACT_WEIGHT.get(impact, 0) * P.CRITICALITY.get(crit, 1.0)
                                   * P.EXPOSURE_FACTOR[exposure], 1),
                    "hndl": P.hndl(row.asset_type, True), "finding": TITLE})
    out.sort(key=lambda r: (-r["score"], r["id"]))
    return out[:top]


def with_quantum(session: Session, team_id: int, run_id: int, posture: dict, *, now: _dt.datetime | None = None,
                 top: int = 10) -> dict:
    """``posture.run_posture``'s answer with the quantum findings in its ``impacts`` and ``top_risks``
    (``quantum_findings`` the count, ``impacts_classifier`` the classifier's own impacts): what the /posture route,
    the results card and the run PDF read, so the run's header, card, list row, asset list, top risks and PDF give one
    severity count (Rule P)."""
    from backend.utilities.cbom_sources.run_list import grouped_counts

    found = quantum_findings(session, team_id, run_id, now=now)
    impacts = dict(posture.get("impacts") or {})
    risks = list(posture.get("top_risks") or [])
    if found:
        risks = _top_risks(session, team_id, run_id, found, risks, max(top, len(risks)))
    # staging QA round 4 N4-01: the quantum-vulnerable asset ROWS, on the basis of the run's asset count ("Crypto
    # assets" = ``asset_rows``), from the list row's own function (``run_list.grouped_counts``: the stored verdict as
    # corrected, folded and deleted-source rows out), so the card, the list row, the chip and ?quantum=true give one
    # number. ``pqc_classes["quantum-vulnerable"]`` stays the distinct count the readiness is computed on.
    qv_rows = int(grouped_counts(session, team_id, [run_id]).get(int(run_id), {}).get("risk_data", {})
                  .get("total_quantum_vulnerable", 0) or 0)
    return {**posture, "impacts": add_impacts(impacts, found), "impacts_classifier": impacts,
            "quantum_findings": len(found), "top_risks": risks, "quantum_vulnerable_rows": qv_rows}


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


__all__ = ["CLASS", "CODE", "IMPACT", "TITLE", "add_impacts", "by_impact", "clear_cache", "quantum_findings",
           "quantum_findings_many", "with_quantum"]
