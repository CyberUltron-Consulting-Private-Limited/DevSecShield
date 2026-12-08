"""Read side of collected assets: the paged table, its facets, and the CycloneDX 1.6 export.

The table, the counts on the run and the export are built from the same query over
``cbomcollectedasset`` so they can never disagree.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import uuid
from typing import Any, BinaryIO, Callable, Iterator

from sqlalchemy import and_, bindparam, func, or_
from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionJob, CbomCollectionRun, CbomCollectionSource
from backend.utilities.build_info import build_sha, build_version
from backend.utilities.cbom_sources import agility as AGILITY
from backend.utilities.cbom_sources import cdx_algorithm as CDX_ALG
from backend.utilities.cbom_sources import crypto_kb
from backend.utilities.cbom_sources import policy_scope as PS
from backend.utilities.cbom_sources import qgrade as QG
from backend.utilities.cbom_sources import qgrade_store as QSTORE
from backend.utilities.cbom_sources import resource_identity as RI
from backend.utilities.cbom_sources.classify import DATED_TYPES, classify, shown
from backend.utilities.cbom_sources.common import enrichment_only, iso_z
# CB-06: per-component provenance, PQC class and algorithm families for the export
from backend.utilities.cbom_sources import provenance as PROV
from backend.utilities.cbom_sources.classify import family, quantum_vulnerable, standards_of
from backend.utilities.cbom_sources import standards as STD
from backend.utilities.cbom_sources import posture as POSTURE
from backend.utilities.cbom_sources import tls_suites
from backend.utilities.cbom_sources import vex_semantics as VEX

EXPORT_CAP = 50_000
# serialNumber = uuid5(this namespace, "<run id>:<KB version>"): the same run exported with the same knowledge base is
# the same BOM (same serial); a newer KB re-judges the findings, so it is a new serial.
_SERIAL_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://zeroshield.ai/cbom/sources/run")


def export_serial(run_id: int, kb_version: str, judged_on: str | None = None, class_model: str | None = None, *,
                  grade_model_version: str | None = None, grade_inputs_digest: str | None = None,
                  agility_version: str | None = None) -> str:
    """``judged_on``: the day a date-based rule (certificate expiry, library end of life) changed a finding since the
    run; the export then differs from the run's own record, so it gets its own serial. ``class_model``:
    ``posture.PQC_CLASS_MODEL`` (CB-18 ST-A): a release that changes the class rules changes ``zs:pqc_class`` on old
    runs, so the same run exported after it is a new BOM. The quantum risk grade model version and its inputs digest
    (CB-19 cx3 ST-A) and the agility version (CB-24) are in the key too: an export whose grade or fix-class content
    differs never reuses a serial."""
    key = f"{run_id}:{kb_version}" + (f":{judged_on}" if judged_on else "") + (f":{class_model}" if class_model else "")
    if grade_model_version is not None or grade_inputs_digest is not None:
        key += f":qg={grade_model_version}:gi={grade_inputs_digest}"
    if agility_version is not None:
        key += f":fx={agility_version}"
    return f"urn:uuid:{uuid.uuid5(_SERIAL_NS, key)}"
_IMPACT_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


_QUANTUM_TITLE = "Quantum-vulnerable public-key algorithm"  # run_quantum.TITLE (no import cycle)


def _now() -> _dt.datetime:
    return _dt.datetime.utcnow()  # naive UTC, as the stored collection times


def changed_today(session: Session, scope, now: _dt.datetime) -> dict[int, dict[str, Any]]:
    """Today's view (``classify.shown``) of every asset in ``scope`` whose date-based rule judges it differently
    than its run did, by asset id. Only certificate and library rows can change, so only they are read."""
    rows = session.exec(scope.where(CbomCollectedAsset.asset_type.in_(sorted(DATED_TYPES)))).all()  # type: ignore[union-attr]
    views = {row.id: shown(row, now) for row in rows}
    return {aid: view for aid, view in views.items() if view["as_of_run"]}


_ID_CHUNK = 5_000


def _ids_in(ids: list[int], role: str):
    """``id IN (...)`` over any number of asset ids without one bind parameter per id (review 6060527885 m1: PostgreSQL
    caps a statement at 65,535 parameters, SQLite at its compile-time limit): one expanding parameter per chunk of
    ``_ID_CHUNK``, its integers rendered as literals at execution, OR-ed together. The parameter names depend only on
    ``role`` and the chunk's position (review 6061787002: stable names, so SQLAlchemy's compiled cache hits)."""
    parts = [CbomCollectedAsset.id.in_(  # type: ignore[union-attr]
        bindparam(f"zs_{role}_ids_{n}", value=[int(i) for i in ids[start:start + _ID_CHUNK]], expanding=True,
                  literal_execute=True))
        for n, start in enumerate(range(0, len(ids), _ID_CHUNK))]
    return parts[0] if len(parts) == 1 else or_(*parts)


def _filtered(query, *, asset_type: str | None, impact: str | None, quantum: bool | None, text: str | None,
              source_id: int | None, changed: dict[int, dict[str, Any]] | None = None,
              corrected: dict[int, tuple[Any, Any, Any]] | None = None, overlay: dict[int, str] | None = None):
    changed = changed or {}
    corrected = corrected or {}
    if asset_type:
        query = query.where(CbomCollectedAsset.asset_type == asset_type)
    if impact:
        stored = (CbomCollectedAsset.impact.is_(None) if impact == "none"  # type: ignore[union-attr]
                  else CbomCollectedAsset.impact == impact)
        # a row a date-based rule changed is filtered by today's impact, not the run's; a quantum finding
        # (``overlay``, staging QA round 3 R3-03) by its finding's impact
        moved = {aid: view["impact"] for aid, view in changed.items()}
        moved.update(overlay or {})
        if moved:
            today = [aid for aid, value in moved.items() if (value or "none") == impact]
            stored = and_(stored, CbomCollectedAsset.id.notin_(list(moved)))  # type: ignore[union-attr]
            if today:
                stored = or_(stored, CbomCollectedAsset.id.in_(today))  # type: ignore[union-attr]
        query = query.where(stored)
    if quantum is not None:
        # the verdict the badge shows (``posture.stored_verdict``, review 6057476173 M1): a stored verdict the class
        # rule corrects (a symmetric key) is filtered by its corrected value
        away = sorted(a for a, (_r, old, _new) in corrected.items() if old is quantum)
        into = sorted(a for a, (_r, _old, new) in corrected.items() if new is quantum)
        stored = CbomCollectedAsset.quantum_vulnerable == quantum
        if away:
            stored = and_(stored, ~_ids_in(away, "away"))
        query = query.where(or_(stored, _ids_in(into, "into")) if into else stored)
    if source_id:
        query = query.where(CbomCollectedAsset.source_id == source_id)
    if text:
        like = f"%{text.lower()}%"
        match = or_(func.lower(CbomCollectedAsset.location).like(like),
                    func.lower(func.coalesce(CbomCollectedAsset.name, "")).like(like),
                    func.lower(func.coalesce(CbomCollectedAsset.finding, "")).like(like),
                    func.lower(func.coalesce(CbomCollectedAsset.algorithm, "")).like(like))
        today = [aid for aid, view in changed.items() if text.lower() in str(view["finding"] or "").lower()]
        query = query.where(or_(match, CbomCollectedAsset.id.in_(today)) if today else match)  # type: ignore[union-attr]
    return query


def endpoint_name(row: Any) -> Any:
    """The asset's name, with the server name (SNI) a TLS probe sent when it is not the host: one host:port probed
    for two server names is two endpoints, named as D7 keys them ("https 10.232.0.45:443/shop.lab", staging QA stg3
    Q4-04)."""
    from backend.utilities.cbom_sources.resource_identity import split_endpoint

    name = row.name
    facts = row.facts if isinstance(row.facts, dict) else {}
    sni = str(facts.get("sni") or facts.get("server_name") or "").strip()
    if not sni or not name or row.asset_type != "tls_endpoint":
        return name
    host = split_endpoint(str(row.location or "").split("#", 1)[0])[0].casefold().rstrip(".")
    if sni.casefold().rstrip(".") == host or str(name).casefold().endswith("/" + sni.casefold()):
        return name
    return f"{name}/{sni}"


def public_asset(row: CbomCollectedAsset, source_names: dict[int, str], job_names: dict[int, str] | None = None,
                 view: dict[str, Any] | None = None, grade: dict[str, Any] | None = None,
                 pqc: tuple[str, str] | None = None) -> dict[str, Any]:
    """One asset as the list shows it: findings judged today (``classify.shown``); ``as_of_run`` holds the run's own
    verdict when a date-based rule changed it since; ``q_grade`` / ``q_label`` / ``q_reason`` / ``q_item_key`` the
    quantum risk grade (``qgrade``; null when the asset has no grade)."""
    view = view or shown(row)
    grade = grade or {}
    return {
        "id": row.id, "type": row.asset_type, "cdx_type": row.cdx_type, "job_id": row.job_id,
        "source_id": row.source_id,
        "source_name": source_names.get(row.source_id or 0) or (job_names or {}).get(row.job_id),
        "target": row.target, "location": row.location, "name": endpoint_name(row), "algorithm": row.algorithm,
        # the corrected verdict (``posture.stored_verdict``): the Vulnerable badge agrees with ``pqc_class``
        "key_size": row.key_size, "protocol": row.protocol, "quantum_vulnerable": POSTURE.stored_verdict(row),
        "impact": view["impact"], "finding": view["finding"], "finding_codes": view["finding_codes"],
        "as_of_run": view["as_of_run"],
        "q_grade": grade.get("q_grade"), "q_label": grade.get("q_label"), "q_reason": grade.get("q_reason"),
        "q_item_key": grade.get("q_item_key"),
        "pqc_class": pqc[0] if pqc else None, "pqc_class_basis": pqc[1] if pqc else None,
        "facts": row.facts or {},
    }


def _source_names(session: Session, team_id: int, jobs: list[CbomCollectionJob]) -> dict[int, str]:
    names = {s.id: s.name for s in session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)).all()}
    for job in jobs:  # deleted sources keep their name on the job
        if job.source_id and job.source_id not in names and (job.params or {}).get("source_name"):
            names[job.source_id] = job.params["source_name"]
    return names


def list_assets(session: Session, *, team_id: int, run_id: int | None = None, job_id: int | None = None,
                refine: Any = None,  # (query, changed_today) -> query
                asset_type: str | None = None, impact: str | None = None, quantum: bool | None = None,
                text: str | None = None, source_id: int | None = None, page: int = 1, page_size: int = 50,
                now: _dt.datetime | None = None, risk_model: dict[str, Any] | None = None,
                facet_exclude_jobs: list[int] | None = None,
                impact_overlay: dict[int, str] | None = None) -> dict[str, Any]:
    """``facet_exclude_jobs``: jobs whose rows the list shows but no chip counts (a since-deleted source's rows,
    staging QA round 3 R3-06: the chips counted them beside "0 findings"). ``impact_overlay``: asset id -> the impact
    of a finding no stored verdict carries (``run_quantum``: a quantum-vulnerable public-key asset, staging QA round
    3 R3-03); the filter, the sort, the chips and the items read it as they read today's date-based verdicts."""
    overlay = dict(impact_overlay or {})
    now = now or _now()
    base = select(CbomCollectedAsset).where(CbomCollectedAsset.team_id == team_id)
    # a run whose jobs read the same resource lists it once (staging QA Q3-01): the newest job's row, with the other
    # sources in ``also_seen``; a job's own list is never folded
    fold = RI.run_fold(session, team_id, int(run_id)) if run_id is not None and job_id is None else RI.RunFold()
    if run_id is not None:
        base = base.where(CbomCollectedAsset.run_id == run_id, RI.kept_clause(fold))
    if job_id is not None:
        base = base.where(CbomCollectedAsset.job_id == job_id)
    changed = changed_today(session, base, now)
    corrected = POSTURE.scope_corrections(session, team_id, run_id=run_id, job_id=job_id)
    filtered = _filtered(base, asset_type=asset_type, impact=impact, quantum=quantum, text=text, source_id=source_id,
                         changed=changed, corrected=corrected, overlay=overlay)
    if refine is not None:  # CB-38: a caller's extra filter (run_assets: findings view, status), given today's view
        filtered = refine(filtered, changed)
    total = int(session.exec(select(func.count()).select_from(filtered.subquery())).one())
    rows = session.exec(filtered.order_by(CbomCollectedAsset.id).offset((page - 1) * page_size).limit(page_size)).all()
    views = {row.id: changed.get(row.id) or shown(row, now) for row in rows}
    for row in rows:
        if overlay.get(row.id) and not views[row.id]["impact"]:
            views[row.id] = {**views[row.id], "impact": overlay[row.id],
                             "finding": views[row.id]["finding"] or _QUANTUM_TITLE}
    rows = sorted(rows, key=lambda r: (_IMPACT_ORDER.get(views[r.id]["impact"] or "", 9), r.id or 0))

    # facets are over the whole run/job, not the filtered page, so the filter chips always add up
    scope = select(CbomCollectedAsset.asset_type, CbomCollectedAsset.impact, CbomCollectedAsset.quantum_vulnerable,
                   func.count()).where(CbomCollectedAsset.team_id == team_id)
    if run_id is not None:
        scope = scope.where(CbomCollectedAsset.run_id == run_id, RI.kept_clause(fold))
    if job_id is not None:
        scope = scope.where(CbomCollectedAsset.job_id == job_id)
    hidden: list[int] = []
    if facet_exclude_jobs:
        scope = scope.where(CbomCollectedAsset.job_id.notin_(list(facet_exclude_jobs)))  # type: ignore[union-attr]
        hidden = [int(i) for i in session.exec(select(CbomCollectedAsset.id).where(
            CbomCollectedAsset.team_id == team_id,
            CbomCollectedAsset.job_id.in_(list(facet_exclude_jobs)))).all()]  # type: ignore[union-attr]
    by_type: dict[str, int] = {}
    by_impact: dict[str, int] = {}
    quantum_count = 0
    all_total = 0
    if facet_exclude_jobs:  # "All assets" counts every row the list shows; the chips leave the excluded jobs' out
        every = select(func.count()).select_from(CbomCollectedAsset).where(CbomCollectedAsset.team_id == team_id)
        if run_id is not None:
            every = every.where(CbomCollectedAsset.run_id == run_id, RI.kept_clause(fold))
        if job_id is not None:
            every = every.where(CbomCollectedAsset.job_id == job_id)
        all_total = int(session.exec(every).one())
    for a_type, a_impact, a_qv, count in session.exec(scope.group_by(
            CbomCollectedAsset.asset_type, CbomCollectedAsset.impact, CbomCollectedAsset.quantum_vulnerable)).all():
        all_total += 0 if facet_exclude_jobs else count
        by_type[a_type] = by_type.get(a_type, 0) + count
        by_impact[a_impact or "none"] = by_impact.get(a_impact or "none", 0) + count
        if a_qv:
            quantum_count += count
    # the quantum chip counts the corrected verdict, as the badge and the filter read it
    skip = set(hidden)
    quantum_count += sum(1 for i, (_r, old, new) in corrected.items() if new is True and i not in skip) - sum(
        1 for i, (_r, old, new) in corrected.items() if old is True and i not in skip)
    for row_id, view in changed.items():  # the impact chips count today's verdicts, as the list shows them
        if row_id in skip:
            continue
        before, after = view["as_of_run"]["impact"] or "none", view["impact"] or "none"
        by_impact[before] = by_impact.get(before, 0) - 1
        by_impact[after] = by_impact.get(after, 0) + 1
    for row_id, found in overlay.items():  # a quantum finding: no impact today (``run_quantum``), its finding's now
        if row_id in skip or (changed.get(row_id) or {}).get("impact"):
            continue
        by_impact["none"] = by_impact.get("none", 0) - 1
        by_impact[found] = by_impact.get(found, 0) + 1
    by_impact = {k: v for k, v in by_impact.items() if v > 0}
    jobs = session.exec(select(CbomCollectionJob).where(
        CbomCollectionJob.team_id == team_id,
        (CbomCollectionJob.run_id == run_id) if run_id is not None else (CbomCollectionJob.id == job_id))).all()
    names = _source_names(session, team_id, list(jobs))
    job_names = {j.id: names.get(j.source_id or 0) or (j.params or {}).get("source_name") for j in jobs}
    grading = QG.load_context(session, team_id=team_id, run_id=run_id, job_id=job_id, risk_model=risk_model)
    pqcs = {r.id: POSTURE.graded_class(r, list(views[r.id]["finding_codes"]), elsewhere=grading.elsewhere)
            for r in rows}  # the class the list shows is the one the grade reads (CB-18 OB-1)
    grades = {r.id: grading.grade_row(r, views[r.id]["finding_codes"], explain=False, cls=pqcs[r.id][0]).fields()
              for r in rows}
    reads = job_reads(session, list(jobs))
    # CB-19 PR-3: a run's rows per stored grade (the grade chips), null when its grades were computed at view
    run = session.get(CbomCollectionRun, run_id) if run_id is not None else None
    stored = QSTORE.status(session, team_id, run) if run is not None and run.team_id == team_id else \
        {"available": False, "reason": "grades are filtered per run", "missing": None}
    items = [public_asset(r, names, job_names, views[r.id], grades[r.id], pqcs[r.id]) for r in rows]
    for item in items:  # the other sources of the run that read the same resource (Q3-01)
        item["also_seen"] = list(fold.also_seen.get(int(item["id"]), ()))
    return {
        "total": total, "all_total": all_total, "page": page, "page_size": page_size,
        "folded": len(fold.dropped),  # rows another job of the run also read, listed once
        "items": AGILITY.annotate_assets(session, team_id, jobs, items),  # CB-24: fix class per asset
        "grade_model_version": QG.GRADE_MODEL_VERSION, "grade_inputs": grading.inputs(),
        "facets": {"type": by_type, "impact": by_impact, "quantum_vulnerable": quantum_count,
                   "q_grade": QSTORE.facet(session, team_id, int(run_id), exclude=[*fold.dropped_ids, *hidden])
                   if stored["available"] else None},
        "grade_filter": {"available": stored["available"], "reason": stored["reason"]},
        "targets": [_job_targets(job, names, reads) for job in jobs],
    }


def job_reads(session: Session, jobs: list[CbomCollectionJob]) -> dict[int, tuple[int, int]]:
    """{job id: (assets read, gaps)} over each job's current attempt.  Assets read = stored rows that are not coverage
    rows; gaps = the places not fully read: coverage rows that are real gaps (drift's rule: not ``not_supported`` /
    ``not_installed`` and not ``by_choice``), counted once per (target, location before "#"), so the three refused
    parts (keys, certificates, secrets) of one Azure vault are one gap of that vault.  What the status label says (C4)
    comes from here, never from the target counts alone."""
    from backend.utilities.cbom_sources.drift import NOT_GAPS

    attempts = {j.id: j.attempts for j in jobs if j.id is not None}
    if not attempts:
        return {}
    read: dict[int, int] = {}
    for job_id, attempt, count in session.exec(
            select(CbomCollectedAsset.job_id, CbomCollectedAsset.attempt, func.count())
            .where(CbomCollectedAsset.job_id.in_(list(attempts)),  # type: ignore[attr-defined]
                   CbomCollectedAsset.asset_type != "coverage")
            .group_by(CbomCollectedAsset.job_id, CbomCollectedAsset.attempt)).all():
        if attempts.get(job_id) == attempt:
            read[job_id] = read.get(job_id, 0) + int(count)
    places: dict[int, set[tuple[str, str]]] = {}
    for job_id, attempt, target, location, facts in session.exec(
            select(CbomCollectedAsset.job_id, CbomCollectedAsset.attempt, CbomCollectedAsset.target,
                   CbomCollectedAsset.location, CbomCollectedAsset.facts)
            .where(CbomCollectedAsset.job_id.in_(list(attempts)),  # type: ignore[attr-defined]
                   CbomCollectedAsset.asset_type == "coverage")).all():
        facts = facts if isinstance(facts, dict) else {}
        if attempts.get(job_id) != attempt or str(facts.get("status") or "") in NOT_GAPS or facts.get("by_choice") \
                or enrichment_only(facts):  # a listed asset missing one added fact is a note, not a gap (F3)
            continue
        places.setdefault(job_id, set()).add((str(target or ""), str(location or "").split("#", 1)[0]))
    return {job_id: (read.get(job_id, 0), len(places.get(job_id, ()))) for job_id in attempts}


def _job_targets(job: CbomCollectionJob, names: dict[int, str],
                 reads: dict[int, tuple[int, int]] | None = None) -> dict[str, Any]:
    result = job.result if isinstance(job.result, dict) else {}
    targets = result.get("targets") if isinstance(result.get("targets"), list) else []
    assets_read, gaps = (reads or {}).get(job.id or 0, (None, None))
    return {
        "job_id": job.id, "source_id": job.source_id, "source_name": names.get(job.source_id or 0) or (job.params or {}).get("source_name"),
        "status": job.status, "outcome": job.outcome, "attempt": job.attempts, "asset_count": job.asset_count,
        "counts": result.get("counts") if isinstance(result.get("counts"), dict) else None,
        "summary": result.get("summary"), "truncated": bool(result.get("truncated")),
        "asset_mismatch": result.get("asset_mismatch"), "error": job.error,
        "targets": [t for t in targets[:1000] if isinstance(t, dict)],
        "duration_s": result.get("duration_s"),
        "lab_mode": result.get("lab_mode") if isinstance(result.get("lab_mode"), str) else None,
        # C4: assets read (coverage rows excluded) and places not fully read, for the "Partly read · 11 read, 2 gaps"
        # label; None when not counted (the export path)
        "assets_read": assets_read, "gaps": gaps,
    }


# ----------------------------------------------------------------------------- CycloneDX 1.6
_REL_TYPE = {"private_key": "private-key", "public_key": "public-key", "ssh_host_key": "public-key",
             "signing_key": "public-key", "kms_key": "key", "cloud_secret": "secret-key", "host_secret": "secret-key", "keystore": "key",
             "k8s_certificate": "key", "managed_key": "key",
             "kerberos_account": "secret-key"}  # the account's Kerberos long-term keys (#488 review M4)


# CycloneDX 1.6 enums (cryptoProperties): values outside them make the document invalid
_CDX_PRIMITIVES = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree",
                   "kem", "ae", "combiner", "other", "unknown"}
_CDX_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
_KEY_STATE = {"Enabled": "active", "Disabled": "suspended", "PendingDeletion": "deactivated",
              "PendingImport": "pre-activation", "Unavailable": "suspended", "active": "active",
              # KMIP states (managed_key facts from KMIP servers)
              "Pre-Active": "pre-activation", "Active": "active", "Deactivated": "deactivated",
              "Compromised": "compromised", "Destroyed": "destroyed", "Destroyed Compromised": "compromised"}
_SEVERITY = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}


def _rank(impact: str) -> int:
    order = list(_SEVERITY)
    value = str(impact or "").capitalize()
    return order.index(value) if value in order else len(order)


def _code_impacts(row: CbomCollectedAsset) -> dict[str, str | None]:
    """The impact the classifier gives each code on this asset (re-run on the stored facts; it is deterministic)."""
    try:
        return classify(row.asset_type, row.algorithm, row.key_size, row.protocol, row.facts or {}, row.created_at)["impacts"]
    except Exception:
        return {}


def vulnerabilities(rows: list[CbomCollectedAsset], views: dict[int, dict[str, Any]] | None = None, *,
                    grade_of: Callable[[CbomCollectedAsset], str | None] | None = None,
                    resolved: list[dict[str, Any]] | None = None, ref_of: dict[str, str] | None = None,
                    grade_meta: dict[str, str] | None = None,
                    link_of: Callable[[dict[str, Any]], str | None] | None = None,
                    drift_truncated: bool = False) -> list[dict[str, Any]]:
    """CycloneDX vulnerabilities with VEX analysis (``vex_semantics``, CB-22; KF-11 was "exploitable" for every code).

    One entry per finding code, its state by the code's reviewed ``vex_default`` (KB): a weakness the collector
    observed is ``exploitable`` (CERT-In "Affected"); a posture/hygiene code, a quantum-only code (no classical attack
    today) and a code inferred from a version or date are ``in_triage`` (CERT-In "Under Investigation"), the
    quantum-only detail citing the listed assets' Q-grades (``grade_of``: the run's ``qgrade`` per row). One per CVE
    and basis: a CVE inherent to an algorithm or protocol an observed code found (SWEET32 from 3DES) is
    ``exploitable`` on those assets, any other match (a library version, an implementation-specific flaw) ``in_triage``.
    One ``resolved`` per code the run's drift resolved (``resolved``: ``vex_semantics.drift_resolved``; ``ref_of``:
    stable asset key -> bom-ref in this export; ``link_of``: BOM-Link into the baseline export for an asset that is
    gone; ``drift_truncated``: drift reached its event cap). ``affects`` lists at most ``AFFECTS_CAP`` assets; a cut
    entry says so with the true count (``zs:affected_truncated`` / ``zs:affected_total``)."""
    by_code: dict[str, list[CbomCollectedAsset]] = {}
    code_impacts: dict[str, list[str]] = {}
    by_cve: dict[str, dict[str, Any]] = {}
    views = views or {}
    for row in rows:
        view = views.get(row.id) or shown(row)
        own = view["impacts"] or _code_impacts(row)
        for code in view["finding_codes"]:
            if isinstance(code, str) and crypto_kb.entry("node", code):
                by_code.setdefault(code, []).append(row)
                impact = own.get(code) or (crypto_kb.entry("node", code) or {}).get("default_impact")
                if impact:
                    code_impacts.setdefault(code, []).append(impact)
                for cve in crypto_kb.cves_for("node", code, view["finding"] or ""):
                    if code == "LIB_KNOWN_CVE":
                        continue
                    hit = by_cve.setdefault(cve["id"], {"cve": cve, "rows": {}, "why": {}})
                    hit["rows"].setdefault(row.id, set()).add(code)
                    hit["why"].setdefault(row.id, set()).add(f"{code} ({cve.get('matched_on')})")
        facts = row.facts or {}
        if "LIB_KNOWN_CVE" in view["finding_codes"] and facts.get("version"):
            status = crypto_kb.library_status(str(facts.get("name") or facts.get("package") or ""), str(facts["version"]))
            for cid in (status or {}).get("cves") or []:
                hit = by_cve.setdefault(cid, {"cve": crypto_kb.cve(cid) or {"id": cid}, "rows": {}, "why": {}})
                hit["rows"].setdefault(row.id, set()).add("LIB_KNOWN_CVE")
                hit["why"].setdefault(row.id, set()).add(
                    f"{status['package']} {status['upstream_version']} is in the affected range")
    out: list[dict[str, Any]] = []
    cap = VEX.AFFECTS_CAP
    for code, hits in sorted(by_code.items()):
        e = crypto_kb.entry("node", code) or {}
        # the severity of THIS finding (worst across the assets that have it), not the worst finding on those assets
        worst = min(code_impacts.get(code) or [], key=_rank, default=None)
        unique = list({h.id: h for h in hits}.values())
        basis = VEX.code_basis(code, "node")
        grades: dict[str | None, int] = {}
        if basis == VEX.QUANTUM_ONLY and grade_of is not None:
            for h in unique:
                grade = grade_of(h)
                grades[grade] = grades.get(grade, 0) + 1
        out.append({
            "bom-ref": f"zs-vuln-{code.lower()}", "id": f"ZS-CBOM-{code}",
            "source": {"name": "ZeroShield crypto knowledge base", "url": "https://cwe.mitre.org/"},
            "ratings": [{"severity": _SEVERITY.get(str(worst or "").capitalize(), "info"), "method": "other"}],
            "cwes": [int(c[4:]) for c in e.get("cwe") or []],
            "description": e.get("description"), "detail": e.get("attack"),
            "recommendation": (e.get("remediation") or {}).get("summary"),
            "analysis": VEX.analysis_for(basis, code=code, q_grades=grades or None),
            "affects": [{"ref": f"zs-asset-{h.id}"} for h in unique[:cap]],
            "properties": [{"name": "zs:kb_version", "value": crypto_kb.version()}, VEX.prop("zs:vex_basis", basis),
                           *VEX.affects_cut(min(len(unique), cap), len(unique)),
                           *(VEX.grade_props(grades, **(grade_meta or {})) if grades else [])],
        })
    for cid, hit in sorted(by_cve.items()):
        cve = hit["cve"]
        cvss = cve.get("cvss") or {}
        rating = {"method": "CVSSv31" if cvss.get("version") == "3.1" else "CVSSv3" if cvss.get("version") == "3.0" else "other"}
        if cvss.get("score") is not None:
            rating.update({"score": cvss["score"], "severity": str(cvss.get("severity") or "unknown").lower(),
                           "vector": cvss.get("vector")})
        # one entry per basis: a CVE inherent to an algorithm or protocol a collector observed is exploitable on that
        # asset; elsewhere (a library version, an implementation flaw, an unobserved finding) it stays in triage
        groups: dict[str, dict[str, Any]] = {}
        for rid, codes in hit["rows"].items():
            basis, anchor = VEX.cve_basis(cid, codes)
            group = groups.setdefault(basis, {"ids": [], "why": set(), "anchor": anchor, "codes": set()})
            group["ids"].append(rid)
            group["why"] |= hit["why"][rid]
            group["codes"] |= codes
        for index, basis in enumerate(sorted(groups, key=lambda b: b != VEX.OBSERVED)):
            group = groups[basis]
            matched = "Matched on: " + "; ".join(sorted(group["why"]))[:900] + ". "
            if basis == VEX.OBSERVED:
                detail = matched + VEX.DETAIL_CVE_INHERENT.format(code=group["anchor"], cve=cid)
            elif group["codes"] <= {"LIB_KNOWN_CVE"} or VEX.cve_inherent(cid):
                detail = matched + VEX.DETAIL_CVE
            else:
                detail = matched + VEX.DETAIL_CVE_IMPLEMENTATION
            ids = list(dict.fromkeys(group["ids"]))
            out.append({
                "bom-ref": f"zs-vuln-{cid.lower()}" + (f"-{basis}" if index else ""), "id": cid,
                "source": {"name": "NVD", "url": cve.get("url") or f"https://nvd.nist.gov/vuln/detail/{cid}"},
                "ratings": [{k: v for k, v in rating.items() if v is not None}],
                "cwes": [int(c[4:]) for c in cve.get("cwe") or [] if c[4:].isdigit()],
                "description": cve.get("summary") or f"{cid}: see the NVD record (not in the offline knowledge base).",
                "analysis": VEX.analysis_for(basis, cve_detail=detail),
                "affects": [{"ref": f"zs-asset-{rid}"} for rid in ids[:cap]],
                "properties": [VEX.prop("zs:vex_basis", basis), *VEX.affects_cut(min(len(ids), cap), len(ids))],
            })
    if resolved:
        out += VEX.resolved_entries(resolved, ref_of or {}, namespace="node", baseline_name="run",
                                    taken={v["bom-ref"] for v in out}, link_of=link_of, truncated=drift_truncated)
    return out


def ct_properties(facts: dict[str, Any]) -> list[dict[str, str]]:
    """What a certificate found in Certificate Transparency logs (ct_collect) adds to its component.  ``zs:collector``
    (``ct``), ``zs:method`` and the rest of the provenance come from provenance.py like every other row's (one emitter,
    CB-06); ``zs:source`` keeps meaning the source's name."""
    out: list[dict[str, str]] = []
    for prop, key in (("zs:ct_provider", "ct_provider"), ("zs:ct_entry_id", "ct_provider_id"), ("zs:ct_detail", "ct_detail"),
                      ("zs:tbs_sha256", "tbs_sha256"), ("zs:fingerprint_sha256", "fingerprint_sha256"),
                      ("zs:precert_sha256", "precert_sha256"), ("zs:serial", "serial")):
        if facts.get(key):
            out.append({"name": prop, "value": str(facts[key])[:255]})
    for domain in (facts.get("matched_domains") or [])[:20]:
        out.append({"name": "zs:ct_matched_domain", "value": str(domain)[:253]})
    if facts.get("revoked") is not None:
        out.append({"name": "zs:revoked", "value": str(bool(facts["revoked"])).lower()})
    return out


# ----------------------------------------------------------------------------- what each component carries (CB-06)
COVERAGE = "coverage"  # a coverage row says what was NOT read: a gap of the document, never a cryptographic asset
COVERAGE_GAP_CAP = 5_000
_LIST_CAP = 200
_OID = re.compile(r"^[0-2](\.[0-9]{1,20}){1,40}$")
# RFC 3339 date-time with upper-case T/Z (what both the JSON schema's date-time and the XSD's xs:dateTime accept)
_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,12})?(Z|[+-](\d{2}):(\d{2}))$")
# facts CB-04 adds to the collectors' output (KF-9 extended), exported as zs:<name> whenever a collector wrote them
_IDENTITY_FACTS = ("key_alg_oid", "sig_alg_oid", "parameter_set", "nist_category", "algorithm_unknown")


def _text(value: Any, limit: int = 128) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = (str(value).lower() if isinstance(value, bool) else str(value)).strip()[:limit]
    return text or None


def _first(facts: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        text = _text(facts.get(key))
        if text:
            return text
    return None


def _names(*values: Any) -> list[str]:
    """Names from lists or comma-separated strings, in order, each once (at most ``_LIST_CAP``)."""
    out: list[str] = []
    for value in values:
        items = value.split(",") if isinstance(value, str) else value if isinstance(value, (list, tuple)) else []
        for item in items:
            text = _text(item)
            if text and text not in out and len(out) < _LIST_CAP:
                out.append(text)
    return out


def _date_time(value: Any) -> str | None:
    """A certificate date as an RFC 3339 date-time (CycloneDX ``notValidBefore/After``): kept as collected when it is
    one; another readable time is written in UTC with Z (a time without an offset is UTC, as everywhere here);
    anything else is left out, so one odd value from a collector never makes the whole document invalid."""
    text = _text(value, 64)
    if not text:
        return None
    text = text.upper()
    match = _DATE_TIME.match(text)
    if match:
        try:  # a real calendar time (strptime's check, without its parser: the pattern already fixed the digits)
            _dt.datetime(int(text[0:4]), int(text[5:7]), int(text[8:10]), int(text[11:13]), int(text[14:16]),
                         int(text[17:19]))
        except ValueError:
            return None
        if match.group(3) is not None:
            hours, minutes = int(match.group(3)), int(match.group(4))
            if hours > 14 or minutes > 59 or (hours == 14 and minutes):
                return None  # xs:dateTime offsets stop at 14:00 (RFC 3339 allows +14:30, the XSD does not)
        return text
    try:
        moment = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return iso_z(moment)


def _protocol_versions(row: CbomCollectedAsset, facts: dict[str, Any]) -> list[str]:
    """The versions the server accepted, read as the classifier reads them (``classify._normalise``): its own list,
    else the version probes that succeeded (``versions``: {"TLSv1.2": true, "TLSv1.1": null ...}; null = not read),
    else the SSH banner (RFC 4253 4.2: "SSH-2.0-" and the compatibility "SSH-1.99-" are protocol 2), else the
    negotiated version, else the stored protocol."""
    listed = _names(facts.get("protocols") or facts.get("accepted_versions"))
    if listed:
        return listed
    versions = facts.get("versions")
    if isinstance(versions, dict):
        return _names([name for name, offered in versions.items() if offered is True])
    if isinstance(versions, (list, tuple)) and versions:
        return _names(versions)
    banner = str(facts.get("banner") or "")
    if banner.startswith(("SSH-2.0-", "SSH-1.99-")):
        return ["SSHv2"]
    if banner.startswith("SSH-1."):
        return ["SSHv1"]
    return _names(facts.get("negotiated_version")) or _names(row.protocol)


def _named(values: list[str]) -> list[str]:
    """``values`` without the sentinels tools print for "none" (``<NULL>``, ``(NONE)`` ...)."""
    return [v for v in values if not tls_suites.is_sentinel(v)]


def _database_suites(facts: dict[str, Any]) -> list[Any]:
    """Suites of the database collector's own connection and of the live connections it saw (PostgreSQL
    ``pg_stat_ssl``: {"version", "cipher"}; MySQL status variables: {"Ssl_cipher"} / {"variable", "value"})."""
    own = facts.get("own_connection")
    out: list[Any] = []
    if isinstance(own, dict):
        out += [own.get("cipher"), own.get("Ssl_cipher")]
    live = facts.get("live_connections")
    for conn in live if isinstance(live, list) else []:
        if isinstance(conn, dict):
            out.append(conn.get("cipher"))
            if conn.get("variable") == "Ssl_cipher":
                out.append(conn.get("value"))
    return out


def _cipher_suites(facts: dict[str, Any], tls: bool) -> list[dict[str, Any]]:
    """Every suite the collector saw the server accept: its own list (a list, or sshd's comma-separated string), else
    the negotiated suite, the suites the weak-class probes found accepted (``weak_ciphers_accepted``) and the
    database connections' suites. TLS suites are listed once each by their IANA name with their code
    (``tls_suites``): one suite stored under its OpenSSL and its IANA name is one suite."""
    names = _names(facts.get("ciphers"))
    if not names:
        weak = facts.get("weak_ciphers_accepted")
        extra = [v for v in weak.values() if isinstance(v, (list, tuple))] if isinstance(weak, dict) else []
        # the probe's per-version enumeration (``cipher_suites``: version -> [{name} | name]) is the list of suites the
        # server accepts (pre-staging QA 3, N6: the run CBOM listed only the negotiated one)
        listed = facts.get("cipher_suites") if isinstance(facts.get("cipher_suites"), dict) else {}
        enumerated = [item.get("name") if isinstance(item, dict) else item
                      for items in listed.values() if isinstance(items, (list, tuple)) for item in items]
        names = _names(facts.get("cipher") or facts.get("negotiated_cipher"), enumerated, *extra,
                       _database_suites(facts))
    if not tls:
        return [{"name": name} for name in names]
    out: dict[str, dict[str, Any]] = {}
    for name in _named(names):
        iana, code = tls_suites.canonical(name)
        if iana not in out:
            out[iana] = {"name": iana, **({"identifiers": tls_suites.identifiers(code)} if code else {})}
    return list(out.values())


def _key_primitive(algorithm: str) -> str:
    """CycloneDX primitive of a certificate's subject key algorithm, by family (unknown when the family does not say)."""
    fam = family(algorithm)
    if fam == "RSA":
        return "pke"
    if fam in ("EC", "ECDSA", "ED25519", "ED448", "EDDSA", "DSA", "SM2"):
        return "signature"
    if fam in ("X25519", "X448", "ECDH", "DH"):
        return "key-agree"
    return "unknown"


def algid_identity(name: Any) -> dict[str, Any]:
    """What the one algorithm table (``algid``, single source of algorithm and post-quantum names) says about
    ``name`` for CycloneDX 1.6 ``cryptoProperties``: ``oid`` (the algorithm's own, else, for a key-size-suffixed
    name such as RSA-2048, its family's key algorithm OID), ``nistQuantumSecurityLevel`` (0 when a quantum computer
    breaks it, the FIPS 203/204/205 category of a post-quantum set) and ``parameterSetIdentifier`` (a FIPS set name).
    Empty when algid does not know the name."""
    from backend.utilities.cbom_sources import algid

    ident = algid.resolve(name) if isinstance(name, str) and name.strip() else None
    if ident is None:
        return {}
    oid = ident.oid
    if not oid and ident.family_label and ident.name and re.fullmatch(
            rf"{re.escape(ident.family_label)}[-_ ]?\d+", ident.name, re.IGNORECASE):
        family_ident = algid.resolve(ident.family_label)
        oid = family_ident.oid if family_ident is not None else None
    level = 0 if ident.quantum == "vulnerable" else ident.nist_category
    return {k: v for k, v in {"oid": oid if oid and _OID.match(oid) else None, "nistQuantumSecurityLevel": level,
                              "parameterSetIdentifier": ident.parameter_set}.items() if v is not None}


def _algorithm(ref: str, name: str, primitive: str, *, oid: str | None = None, curve: str | None = None,
               parameter: str | None = None) -> dict[str, Any]:
    known = algid_identity(name)
    props = {k: v for k, v in {"primitive": primitive, "parameterSetIdentifier": parameter or (
                                   known.get("parameterSetIdentifier")), "curve": curve,
                               # 0: a quantum computer breaks it (CycloneDX allows the level only on algorithms)
                               "nistQuantumSecurityLevel": 0 if quantum_vulnerable(name) is True else
                               known.get("nistQuantumSecurityLevel"),
                               }.items() if v is not None}
    # pre-staging QA 3, N6: the classical strength, quantum level, OID, mode and padding the code-scan CBOM states
    described = CDX_ALG.describe(name, key_size=int(parameter) if parameter and parameter.isdigit() else None,
                                 curve=curve)
    if props.get("primitive") in (None, "other", "unknown") and described.get("primitive") in _CDX_PRIMITIVES:
        props["primitive"] = described["primitive"]
    for key in ("parameterSetIdentifier", "curve", "mode", "padding", "classicalSecurityLevel",
                "nistQuantumSecurityLevel"):
        if key in described and key not in props:
            props[key] = described[key]
    crypto: dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": _ordered(props)}
    oid = oid or (name if _OID.match(name) else None) or known.get("oid") or described.get("oid")
    if oid and _OID.match(oid):
        crypto["oid"] = oid
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name[:255], "cryptoProperties": crypto}


# staging QA stg3 Q4-02: why an algorithm carries no OID (the code lane's rule: what was read does not resolve to one
# OID, e.g. AES or 3DES without a mode, ECDSA without a hash; none is invented)
OID_UNRESOLVED = {"name": "zs:oid_basis", "value": "not resolvable to one OID (no mode or hash read); none is invented"}


def _oid_basis(component: dict[str, Any]) -> list[dict[str, str]]:
    crypto = component.get("cryptoProperties") or {}
    return [OID_UNRESOLVED] if crypto.get("assetType") == "algorithm" and "oid" not in crypto else []


def _key_oid(name: str) -> str | None:
    """The OID of an elliptic-curve KEY's algorithm (staging QA stg3 Q4-02): an EC / ECDSA / ECDH key (Weierstrass
    curve, named or not) is an id-ecPublicKey key (RFC 5480 s2.1.1), whatever scheme it is used with; algid states
    that OID. X25519 / Ed25519 keys have their own rows."""
    from backend.utilities.cbom_sources import algid

    ident = algid.resolve(name)
    if ident is None or ident.family_label not in ("EC", "ECDSA", "ECDH"):
        return None
    ec = algid.resolve("EC")
    return ec.oid if ec is not None else None


# CycloneDX 1.6 algorithmProperties in schema order (the XML writer follows its own spec order)
_ALGORITHM_ORDER = ("primitive", "parameterSetIdentifier", "curve", "executionEnvironment", "implementationPlatform",
                    "certificationLevel", "mode", "padding", "cryptoFunctions", "classicalSecurityLevel",
                    "nistQuantumSecurityLevel")


def _ordered(props: dict[str, Any]) -> dict[str, Any]:
    return {k: props[k] for k in (*_ALGORITHM_ORDER, *[k for k in props if k not in _ALGORITHM_ORDER]) if k in props}


# A storage or database encryption setting names its cipher in a provider field: S3 SSE-S3 ("AES256") and SSE-KMS
# ("aws:kms", "aws:kms:dsse") both encrypt objects with AES-256 (AWS S3 user guide, server-side encryption)
_SSE_ALGORITHM = {"AES256": "AES-256", "aws:kms": "AES-256", "aws:kms:dsse": "AES-256"}


def _stated_algorithm(row: CbomCollectedAsset, facts: dict[str, Any]) -> str | None:
    """The algorithm an algorithm-type asset states: its own, else the provider's encryption setting."""
    own = _text(row.algorithm)
    if own:
        return own
    return _SSE_ALGORITHM.get(str(facts.get("sse_algorithm") or ""))


def _key_algorithm_name(row: CbomCollectedAsset) -> tuple[str, str | None] | None:
    """(algorithm name, curve) of a key's algorithm, for its ``algorithmRef`` (pre-staging QA 3, N6): a KMS key spec
    through algid (SYMMETRIC_DEFAULT -> AES-256-GCM, RSA_2048 -> RSA-2048), else the stored algorithm with its size
    (RSA 3072 -> RSA-3072, AES 256 -> AES-256)."""
    from backend.utilities.cbom_sources import algid

    raw = _text(row.algorithm)
    if not raw or raw.lower() == "unknown":
        return None
    facts = row.facts if isinstance(row.facts, dict) else {}
    curve = _first(facts, "curve", "crv")
    if row.asset_type == "kms_key":
        ident = algid.aws("kms", "KeySpec", raw)
        if ident is not None and ident.name:
            return ident.name, (ident.name if ident.family_label == "EC" else curve)
    ident = algid.resolve(raw)
    size = row.key_size if isinstance(row.key_size, int) and not isinstance(row.key_size, bool) else None
    family = (ident.family_label if ident is not None else None) or raw.upper()
    if ident is not None and ident.name and (re.search(r"\d", ident.name) or family not in ("RSA", "DH", "DSA")):
        return ident.name, curve
    if family in ("RSA", "DH", "DSA") and size:
        return f"{family}-{size}", None
    if raw.upper() in ("AES", "AES-GCM") and size in (128, 192, 256):
        return f"AES-{size}", None
    return raw[:64], curve


class CertificateParts:
    """One export's certificate parts: the signature algorithms, public keys and key algorithms its certificates
    reference (CycloneDX 1.6 ``signatureAlgorithmRef`` / ``subjectPublicKeyRef`` / ``algorithmRef``), one component per
    distinct content, shared by bom-ref by every certificate that has it. An estate's certificates share a handful of
    (signature algorithm, key algorithm, size, curve) tuples, so 50,000 certificates need a few dozen parts, not
    150,000 nested copies (review 5879114669: 2.2 GB to write such an export as XML).

    The parts are top-level components after the assets, with bom-refs ``zs-signature-algorithm-<hash>``,
    ``zs-public-key-<hash>`` and ``zs-public-key-algorithm-<hash>`` (a hash of the content: the same content has the
    same ref in every export) and one property, ``zs:part_of`` = ``certificate``: they describe parts of
    certificates, not assets of their own (no ``zs-asset-`` ref, no provenance, not in ``zs:asset_count``)."""

    PART_OF = {"name": "zs:part_of", "value": "certificate"}

    def __init__(self) -> None:
        self._by_key: dict[tuple, str] = {}
        self._refs: set[str] = set()
        self._components: list[dict[str, Any]] = []

    def ref(self, kind: str, key: tuple, build, part_of: str = "certificate") -> str:
        """The bom-ref of the ``kind`` part with content ``key``; ``build(ref)`` makes its component the first time.
        ``part_of``: what the part belongs to (``zs:part_of``; ``kerberos_key`` for a Kerberos account's key types)."""
        full = (kind, *key)
        ref = self._by_key.get(full)
        if ref is None:
            digest = hashlib.sha256(json.dumps(full, default=str).encode()).hexdigest()[:16]
            ref = f"zs-{kind}-{digest}"
            while ref in self._refs:  # a 64-bit prefix collision: never in practice, still never a shared ref
                ref += "x"
            self._refs.add(ref)
            self._by_key[full] = ref
            component = build(ref)
            component["properties"] = [self.PART_OF if part_of == "certificate" else
                                        {"name": "zs:part_of", "value": part_of}, *_oid_basis(component)]
            self._components.append(component)
        return ref

    def components(self) -> list[dict[str, Any]]:
        return self._components


def _certificate_parts(row: CbomCollectedAsset, facts: dict[str, Any], size: int | None, curve: str | None,
                       signature: str | None, parts: CertificateParts) -> dict[str, Any]:
    """The certificate's CycloneDX 1.6 references into the export's shared ``parts``: ``signatureAlgorithmRef`` ->
    the signature algorithm; ``subjectPublicKeyRef`` -> the public key (size), whose ``algorithmRef`` -> the key
    algorithm (curve, or the size as its parameter set)."""
    refs: dict[str, Any] = {}
    if signature and signature.lower() != "unknown":
        sig_oid = _first(facts, "sig_alg_oid")
        refs["signatureAlgorithmRef"] = parts.ref("signature-algorithm", (signature, sig_oid), lambda ref: _algorithm(
            ref, signature, "signature", oid=sig_oid))
    key_alg = _first(facts, "key_alg") or _text(row.algorithm)
    key_alg = key_alg if key_alg and key_alg.lower() != "unknown" else None
    if key_alg or size:
        alg_ref = None
        if key_alg:
            key_oid, parameter = _first(facts, "key_alg_oid"), None if curve or not size else str(size)
            alg_ref = parts.ref("public-key-algorithm", (key_alg, key_oid, curve, parameter), lambda ref: _algorithm(
                ref, key_alg, _key_primitive(key_alg), oid=key_oid, curve=curve, parameter=parameter))
        label = ("-".join(str(part) for part in (key_alg, curve or size) if part) or "public key")[:255]

        def public_key(ref: str) -> dict[str, Any]:
            material: dict[str, Any] = {"type": "public-key"}
            if size:
                material["size"] = size
            if alg_ref:
                material["algorithmRef"] = alg_ref
            return {"type": "cryptographic-asset", "bom-ref": ref, "name": label, "cryptoProperties": {
                "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material}}

        refs["subjectPublicKeyRef"] = parts.ref("public-key", (label, size, alg_ref), public_key)
    return refs


def _kerberos_parts(facts: dict[str, Any], parts: CertificateParts) -> tuple[str | None, list[dict[str, str]]]:
    """A Kerberos account's key (#488 review M4): (``algorithmRef`` of its strongest key type, properties).  Every key
    type it allows is an algorithm part (shared by bom-ref, ``zs:part_of`` = ``kerberos_key``), listed in
    ``zs:kerberos_enc_type_refs``; ``zs:kerberos_enc_types`` is the full list as read, ``zs:msds_supported_encryption_
    types`` the attribute's value (``unset``: the domain controller's default applies) and ``zs:enc_types_source``
    where the list came from."""
    from backend.utilities.cbom_sources.classify_ext import ad as AD

    names = AD.account_enctypes(facts)
    refs: dict[str, str] = {}
    for name, (primitive, mode, bits, etype) in AD.KERBEROS_ENCTYPES.items():
        if name not in names:
            continue

        def build(ref: str, name=name, primitive=primitive, mode=mode, bits=bits) -> dict[str, Any]:
            component = _algorithm(ref, name, primitive, parameter=str(bits))
            if mode:
                component["cryptoProperties"]["algorithmProperties"]["mode"] = mode
            return component

        refs[name] = parts.ref("kerberos-enctype", (name, etype), build, part_of="kerberos_key")
    value = facts.get("enc_types_value")
    props = [("zs:kerberos_enc_types", ",".join(names) or None),
             ("zs:msds_supported_encryption_types", str(value) if isinstance(value, int) and not isinstance(value, bool)
              and value else "unset"),
             ("zs:enc_types_source", _text(facts.get("enc_types_source"))),
             ("zs:kerberos_enc_type_refs", ",".join(refs.values()) or None)]
    best = AD.strongest_enctype(names)
    return (refs.get(best) if best else None), [{"name": k, "value": v} for k, v in props if v]


FIX_CLASS_BASIS_CAP = 512


def _compact(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fix_class_basis(per_code: Any) -> str:
    """``zs:fix_class_basis``: compact JSON ``[{"code","class","rule"}]`` of an asset's codes (``agility.evaluate``'s
    ``by_code``), at most ``FIX_CLASS_BASIS_CAP`` characters; when cut, the list ends with the string ``…+<n>`` (n:
    the codes left out), so the value is always JSON."""
    items = [{"code": p["code"], "class": p["class"], "rule": p["rule"]} for p in per_code]
    out = _compact(items)
    if len(out) <= FIX_CLASS_BASIS_CAP:
        return out
    for keep in range(len(items) - 1, -1, -1):
        out = _compact([*items[:keep], f"…+{len(items) - keep}"])
        if len(out) <= FIX_CLASS_BASIS_CAP:
            return out
    return _compact([f"…+{len(items)}"])


class Assessment:
    """One export's quantum risk grade (CB-19) and fix class (CB-24) per asset, from the same view-time functions the
    run API uses: ``qgrade.load_context`` / ``GradeContext.grade_row`` (the run asset list's grade) and
    ``agility.RunAgility`` (the run posture's accumulator, whose per-asset result is ``agility.evaluate``'s, the list's
    fix class). Contexts are loaded once per export; ``add`` grades one row and counts it. The property list of a
    component is shared by every asset with the same values (a few dozen lists for 50,000 assets), like provenance."""

    def __init__(self, session: Session, run: CbomCollectionRun) -> None:
        self.grading = QG.load_context(session, team_id=run.team_id, run_id=run.id)  # as the list: snapshot or Mosca now
        self.agility = AGILITY.RunAgility(session, run.team_id, run.id, self.grading.sources)
        self.q_grades: dict[str, int] = {g: 0 for g in (*QG.GRADES, "none")}
        self._basis: dict[int, tuple[Any, str]] = {}  # id(by_code tuple) -> (the tuple, kept alive; its JSON)
        self._lists: dict[tuple, list[dict[str, str]]] = {}

    def add(self, row: CbomCollectedAsset, codes: list[str]) -> list[dict[str, str]]:
        graded = self.grading.grade_row(row, codes, explain=False)
        whole, per = self.agility.add(row, codes)
        self.q_grades[graded.q_grade or "none"] += 1
        held = self._basis.get(id(per))
        if held is None or held[0] is not per:
            held = self._basis[id(per)] = (per, fix_class_basis(per))
        key = (graded.q_grade, graded.q_reason, whole["fix_class"], whole["floor"], whole["confidence"], held[1])
        props = self._lists.get(key)
        if props is None:  # "none": the API's null (no grade, no floor, no confidence); every property always present
            props = self._lists[key] = [
                {"name": "zs:q_grade", "value": graded.q_grade or "none"},
                {"name": "zs:q_label", "value": graded.q_label or "none"},
                {"name": "zs:q_reason", "value": graded.q_reason},
                {"name": "zs:fix_class", "value": whole["fix_class"]},
                {"name": "zs:fix_class_floor", "value": whole["floor"] or "none"},
                {"name": "zs:fix_class_confidence", "value": whole["confidence"] or "none"},
                {"name": "zs:fix_class_basis", "value": held[1]},
            ]
        return props

    def metadata(self) -> list[dict[str, str]]:
        """The run-level values, equal to the run posture API's (``grade_inputs``, ``q_grades``, ``fix_classes*``,
        ``fix_class_self_fixable_pct``, ``agility_version``) over the exported components. ``zs:grade_inputs`` is the
        API's ``grade_inputs`` as is: the run's snapshot taken at Start (``source: snapshot``, its ``captured_at``), or
        for a run from before the snapshot the team's Mosca now (``source: current``, ``captured_at`` null), never the
        request time, so repeat downloads of a run stay byte-identical."""
        agility = self.agility.result()
        pct = agility["fix_class_self_fixable_pct"]
        return [
            {"name": "zs:grade_model", "value": QG.GRADE_MODEL},  # its version: zs:grade_model_version (_document)
            {"name": "zs:grade_model_sha256", "value": hashlib.sha256(QG.FORMULA_TEXT.encode("utf-8")).hexdigest()},
            {"name": "zs:grade_inputs", "value": _compact(self.grading.inputs())},
            {"name": "zs:q_distribution", "value": _compact(self.q_grades)},
            {"name": "zs:agility_model", "value": AGILITY.MODEL},
            {"name": "zs:agility_version", "value": agility["agility_version"]},
            {"name": "zs:fix_class_distribution", "value": _compact(agility["fix_classes"])},
            {"name": "zs:fix_class_distribution_excl_pq", "value": _compact(agility["fix_classes_excl_pq"])},
            {"name": "zs:fix_class_self_fixable_pct", "value": "none" if pct is None else str(pct)},
        ]


def _detail_properties(row: CbomCollectedAsset, facts: dict[str, Any], crypto: dict[str, Any], size: int | None,
                       curve: str | None, signature: str | None, pqc: tuple[str, str],
                       assessed: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    """The values the asset table and the oracle compare that CycloneDX has no field for (or not on this asset type):
    PQC class and why (``posture.classify_pqc``), then the quantum risk grade and fix class (``assessed``:
    ``Assessment.add``'s list), key size, curve, signature algorithm, key-exchange groups, SSH algorithm lists, CB-04
    identity facts, the standards statuses (CB-16)."""
    out: list[tuple[str, str | None]] = [
        ("zs:pqc_class", pqc[0]), ("zs:pqc_class_basis", pqc[1]),
        ("zs:key_size", str(size) if size else None), ("zs:curve", curve), ("zs:signature_algorithm", signature),
    ]
    out += [(f"zs:{name}", _text(facts.get(name))) for name in _IDENTITY_FACTS]
    # CB-16: FIPS 203/204/205, CNSA 2.0 and SP 800-131A status of the asset, as the asset drawer shows them
    out += [(f"zs:standard:{r['id']}", STD.export_value(r))
            for r in STD.rows(standards_of(row.asset_type, row.algorithm, row.key_size, facts))]
    proto = crypto.get("protocolProperties") or {}
    if crypto.get("assetType") == "protocol" and proto.get("type") == "ssh":
        out += [("zs:kex_algorithms", ",".join(_names(facts.get("kex"), facts.get("kexalgorithms"))) or None),
                ("zs:host_key_algorithms", ",".join(_names(facts.get("host_key_algs"), facts.get("hostkey_algorithms"),
                                                           facts.get("hostkeyalgorithms"))) or None),
                ("zs:ciphers", ",".join(_names(facts.get("ciphers"), facts.get("ciphers_s2c"),
                                               facts.get("ciphers_c2s"))) or None),
                ("zs:macs", ",".join(_names(facts.get("macs"), facts.get("macs_s2c"), facts.get("macs_c2s"))) or None)]
    elif crypto.get("assetType") == "protocol":
        # every group the server was seen to offer or accept: its own lists, the negotiated one, the PQ probe's
        # ("<NULL>" is what s_client prints when no handshake completed: not a group)
        groups = sorted(set(_named(_names(*(facts.get(k) for k in ("groups", "supported_groups", "accepted_groups",
                                                                   "pq_groups", "negotiated_group", "group",
                                                                   "pq_group"))))))
        negotiated = _named([v for v in (_text(facts.get("negotiated_group")), _text(facts.get("group"))) if v])
        out += [("zs:groups", ",".join(groups) or None), ("zs:groups_negotiated", negotiated[0] if negotiated else None)]
    props = [{"name": name, "value": value} for name, value in out if value]
    at = 0
    while at < len(props) and props[at]["name"] in ("zs:pqc_class", "zs:pqc_class_basis"):
        at += 1
    props[at:at] = assessed or ()  # the shared (read-only) dicts as they are: after the PQC class and its basis
    return props


# staging QA stg3 Q4-02: the CycloneDX component type of a posture fact (an asset that states no algorithm and is not a
# certificate, protocol or key): what the fact describes; anything else is a "platform" (a service or appliance)
POSTURE_FACT_KIND = {
    "os_crypto_policy": "operating-system",
    "database_config": "application", "database_user_auth": "application", "db_login_policy": "application",
    "identity_provider": "application",
    "db_encryption": "data", "storage_encryption": "data", "disk_encryption": "data",
}


# staging QA stg4 Q4-02: a resource that is protected by or issues with an algorithm (an S3 bucket's server-side
# encryption, a database's TDE, an encrypted volume, a CA's certificate profile or issuer) is not itself a CycloneDX algorithm: it is the
# component it is (its type and ``zs:component_role``), and it ``dependsOn`` an algorithm component named for the
# algorithm (``zs:algorithm_ref``, shared by every resource with the same algorithm, ``zs:part_of`` = its role)
RESOURCE_KIND = {
    "storage_encryption": ("data", "encrypted_resource"),
    "db_encryption": ("data", "encrypted_resource"),
    "disk_encryption": ("data", "encrypted_resource"),
    "ca_template": ("data", "certificate_profile"),
    "ca_authority": ("platform", "certificate_authority"),
}


def _resource_algorithm(row: CbomCollectedAsset, facts: dict[str, Any], curve: str | None, mode: str,
                        parts: CertificateParts, role: str) -> str | None:
    """The bom-ref of the algorithm component a resource row uses (named for the algorithm: AES-256, RSA-2048,
    a post-quantum signature by its algid name), or None when the row states no algorithm."""
    stated = _stated_algorithm(row, facts)
    if not stated or stated.lower() == "unknown":
        return None
    named = _key_algorithm_name(row)
    name, alg_curve = named if named is not None else (stated, curve)
    size = row.key_size if isinstance(row.key_size, int) and not isinstance(row.key_size, bool) else None
    if size and not alg_curve and not re.search(r"\d", name):
        name = f"{name}-{size}"  # AES with a 256-bit key is AES-256, as the key rows name it
    upper_mode = mode.upper() if mode else None
    described = CDX_ALG.describe(name, key_size=size, curve=alg_curve, mode=upper_mode)
    primitive = described.get("primitive") or (facts.get("primitive") if facts.get("primitive") in _CDX_PRIMITIVES
                                                else "unknown")

    def build(ref: str) -> dict[str, Any]:
        comp = _algorithm(ref, name, primitive, curve=alg_curve)
        crypto = comp["cryptoProperties"]
        algo = crypto["algorithmProperties"]
        # the strength the asset's key size gives (an XTS key is two AES keys: 512 bits is AES-256)
        for key in ("parameterSetIdentifier", "curve", "mode", "padding", "classicalSecurityLevel",
                    "nistQuantumSecurityLevel"):
            if key in described and key not in algo:
                algo[key] = described[key]
        if upper_mode and "mode" not in algo:
            algo["mode"] = mode if mode in _CDX_MODES else "other"
        crypto["algorithmProperties"] = _ordered(algo)
        if "oid" in described and "oid" not in crypto and _OID.match(str(described["oid"])):
            crypto["oid"] = described["oid"]
        return comp

    # one component per algorithm as described: AES-256 stated by a bucket and by a 256-bit TDE key is one, an XTS
    # volume with a 256-bit and one with a 512-bit key are two
    content = (name, alg_curve, mode or None, described.get("parameterSetIdentifier"),
               described.get("classicalSecurityLevel"))
    return parts.ref("resource-algorithm", content, build, part_of=role)


def _component(row: CbomCollectedAsset, source_name: str | None, view: dict[str, Any] | None = None,
               prov: PROV.JobProvenance | None = None, shared: dict[tuple, list] | None = None,
               parts: CertificateParts | None = None, elsewhere: POSTURE.JudgedElsewhere | None = None,
               assessed: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """One asset as a CycloneDX component. ``shared``: one export's cache of provenance property lists. Rows of one
    job attempt stored in one batch have the same provenance, so their components share the same (read-only)
    property objects: a 50k-asset export then holds a few hundred provenance lists instead of 50,000. ``parts``: the
    export's certificate parts; a certificate references them, and the document lists ``parts.components()`` after
    the assets. ``assessed``: the asset's quantum risk grade and fix class properties (``Assessment.add``)."""
    facts = row.facts or {}
    view = view or shown(row)
    ref = f"zs-asset-{row.id}"
    pqc = POSTURE.graded_class(row, list(view["finding_codes"]), elsewhere=elsewhere)
    # one "unknown" per document (OB-7): a verdict-less row reads unknown only when its class is unknown
    # the verdict the class and the grade read (review 6038529822 M5): a symmetric cipher, MAC or hash a collector
    # marked quantum-vulnerable is not, so the document never says "true" (or quantum level 0) next to quantum-safe
    verdict = POSTURE.stored_verdict(row)
    qv_text = str(verdict).lower() if verdict is not None else (
        "unknown" if pqc[0] == "unknown" else "not-applicable")
    props = [
        {"name": "zs:location", "value": row.location},
        {"name": "zs:asset_type", "value": row.asset_type},
        {"name": "zs:target", "value": row.target or ""},
        {"name": "zs:source", "value": source_name or ""},
        {"name": "zs:impact", "value": view["impact"] or "Info"},
        {"name": "zs:quantum_vulnerable", "value": qv_text},
    ]
    if view["finding"]:
        props.append({"name": "zs:finding", "value": view["finding"]})
    for code in view["finding_codes"]:
        props.append({"name": "zs:finding_code", "value": str(code)})
    run = view["as_of_run"]
    if run:  # a date-based rule changed this finding since the run: the run's own verdict, kept beside it
        props.append({"name": "zs:judged_on", "value": run["judged_on"]})
        props.append({"name": "zs:run_impact", "value": run["impact"] or "Info"})
        if run["finding"]:
            props.append({"name": "zs:run_finding", "value": run["finding"]})
    name = row.name or row.algorithm or row.location
    size = next((v for v in (row.key_size, facts.get("key_size"))
                 if isinstance(v, int) and not isinstance(v, bool) and 0 < v < 1_000_000), None)
    curve = _first(facts, "curve", "crv")
    signature = _first(facts, "sig_alg", "signature_alg", "signature_algorithm")
    key = (row.job_id, row.attempt, row.created_at)
    provenance = shared.get(key) if shared is not None else None
    if provenance is None:
        provenance = [{"name": name, "value": value} for name, value in PROV.values(row, prov).items()]
        if shared is not None:
            shared[key] = provenance
    if row.cdx_type == "library":
        from backend.utilities.cbom_sources.sbom_link import ecosystem_of, library_purl

        package, version = str(facts.get("package") or name)[:255], str(facts.get("version") or "")
        props += _detail_properties(row, facts, {}, size, curve, signature, pqc, assessed) + provenance
        out = {"type": "library", "bom-ref": ref, "name": package, "version": version,
               "evidence": {"occurrences": [{"location": row.location}]}, "properties": props}
        # an OS package the node read from a package database carries its own purl (pkg:deb/ubuntu/libssl3@...,
        # agent mode and registry images, WP8b); otherwise build one (OS packages without an ecosystem: pkg:generic)
        own = str(facts.get("purl") or "")
        purl = own[:512] if own.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/")) else \
            library_purl(package, version, ecosystem_of(facts.get("ecosystem") or facts.get("language")))
        if purl:
            out["purl"] = purl
        return out
    crypto: dict[str, Any] = {"assetType": row.cdx_type if row.cdx_type in ("certificate", "protocol", "related-crypto-material") else "algorithm"}
    resource = RESOURCE_KIND.get(row.asset_type) if crypto["assetType"] == "algorithm" else None
    alg_ref = _resource_algorithm(row, facts, curve, str(facts.get("mode") or "").lower(),
                                  parts if parts is not None else CertificateParts(), resource[1]) if resource else None
    if resource is not None and alg_ref is not None:
        kind, role = resource
        props.append({"name": "zs:component_role", "value": role})
        if row.algorithm:
            props.append({"name": "zs:algorithm", "value": row.algorithm})
        props.append({"name": "zs:algorithm_ref", "value": alg_ref})
        if row.protocol:
            props.append({"name": "zs:protocol", "value": row.protocol})
        props += _detail_properties(row, facts, {}, size, curve, signature, pqc, assessed) + provenance
        return {"type": kind, "bom-ref": ref, "name": str(name)[:255],
                "evidence": {"occurrences": [{"location": row.location}]}, "properties": props}
    if crypto["assetType"] == "algorithm" and row.cdx_type != "algorithm" and not _stated_algorithm(row, facts):
        # staging QA stg3 Q4-02: a posture fact (an OS crypto policy, a database's settings, a tablespace without
        # encryption, a key store or cluster) states no algorithm, so it is not a CycloneDX algorithm: it is the
        # component kind it describes, with its findings and grade as properties (still an asset of the run)
        props.append({"name": "zs:component_role", "value": "posture_fact"})
        if row.protocol:
            props.append({"name": "zs:protocol", "value": row.protocol})
        props += _detail_properties(row, facts, {}, size, curve, signature, pqc, assessed) + provenance
        return {"type": POSTURE_FACT_KIND.get(row.asset_type, "platform"), "bom-ref": ref, "name": str(name)[:255],
                "evidence": {"occurrences": [{"location": row.location}]}, "properties": props}
    algorithm = row.algorithm
    if crypto["assetType"] == "certificate":
        refs = _certificate_parts(row, facts, size, curve, signature, parts if parts is not None else CertificateParts())
        subject, issuer = _text(facts.get("subject"), 2048), _text(facts.get("issuer"), 2048)
        if not subject and row.asset_type == "cloud_ca" and re.match(r"^[A-Za-z][A-Za-z0-9.]*=", str(name)):
            # a cloud CA row stores its subject DN as its name (review 6151264901 m3: AWS Private CA without subject)
            subject = _text(name, 2048)
        if not issuer and subject and (str(facts.get("ca_type") or "").upper() == "ROOT"
                                       or facts.get("self_signed") is True):
            issuer = subject  # a root CA is self-issued
        crypto["certificateProperties"] = {
            "subjectName": subject, "issuerName": issuer,
            "notValidBefore": _date_time(facts.get("not_before")), "notValidAfter": _date_time(facts.get("not_after")),
            **refs, "certificateFormat": "X.509", "certificateExtension": _text(facts.get("format"), 32) or "pem",
        }
        crypto["certificateProperties"] = {k: v for k, v in crypto["certificateProperties"].items() if v}
    elif crypto["assetType"] == "protocol":
        proto = (row.protocol or ("ssh" if "ssh" in row.asset_type else "tls")).lower()
        versions = _protocol_versions(row, facts)
        crypto["protocolProperties"] = {
            "type": "ssh" if proto.startswith("ssh") else ("tls" if "tls" in proto or "ssl" in proto or proto == "tls" else "other"),
            "version": ",".join(versions)[:255] if versions else None,
            "cipherSuites": _cipher_suites(facts, tls=not proto.startswith("ssh")),
        }
        crypto["protocolProperties"] = {k: v for k, v in crypto["protocolProperties"].items() if v}
        # pre-staging QA 3, N6: each TLS suite -> the algorithms it is made of (CycloneDX 1.6 cipherSuites[].algorithms,
        # a "uses" dependency of the protocol), as the code-scan CBOM links a protocol to its suites' algorithms
        if not proto.startswith("ssh"):
            shared_parts = parts if parts is not None else CertificateParts()
            for suite in crypto["protocolProperties"].get("cipherSuites") or []:
                refs = [shared_parts.ref("suite-algorithm", (alg, primitive), lambda ref, alg=alg, primitive=primitive:
                                         _algorithm(ref, alg, primitive), part_of="cipher_suite")
                        for alg, primitive in CDX_ALG.suite_algorithms(suite.get("name"))]
                if refs:
                    suite["algorithms"] = list(dict.fromkeys(refs))
    elif crypto["assetType"] == "related-crypto-material":
        crypto["relatedCryptoMaterialProperties"] = {k: v for k, v in {
            "type": _REL_TYPE.get(row.asset_type, "other"), "size": row.key_size,
            "format": facts.get("format"), "state": _KEY_STATE.get(str(facts.get("key_state") or "")),
        }.items() if v}
        key_alg = _key_algorithm_name(row) if row.asset_type != "kerberos_account" else None
        if key_alg is not None:
            # the key -> its algorithm (CycloneDX 1.6 algorithmRef, a "uses" dependency), as the code scan links them
            alg_name, alg_curve = key_alg
            size = row.key_size if isinstance(row.key_size, int) and not isinstance(row.key_size, bool) else None
            crypto["relatedCryptoMaterialProperties"]["algorithmRef"] = (parts if parts is not None else
                                                                         CertificateParts()).ref(
                "key-algorithm", (alg_name, size, alg_curve), lambda ref: _algorithm(
                    ref, alg_name, CDX_ALG.describe(alg_name, key_size=size).get("primitive") or "unknown",
                    oid=_key_oid(alg_name), curve=alg_curve,
                    parameter=str(size) if size and not alg_curve else None), part_of="key")
        if row.asset_type == "kerberos_account":
            alg_ref, kerberos = _kerberos_parts(facts, parts if parts is not None else CertificateParts())
            if alg_ref:
                crypto["relatedCryptoMaterialProperties"]["algorithmRef"] = alg_ref
            props += kerberos
            # the strongest key type read, also for rows stored before #488 review M4 (their algorithm was the weakest
            # bit, or RC4 assumed for an unset attribute)
            from backend.utilities.cbom_sources.classify_ext import ad as AD

            algorithm = AD.strongest_enctype(AD.account_enctypes(facts))
    else:
        mode = str(facts.get("mode") or "").lower()
        crypto["algorithmProperties"] = {k: v for k, v in {
            "primitive": facts.get("primitive") if facts.get("primitive") in _CDX_PRIMITIVES else "other",
            "parameterSetIdentifier": str(row.key_size) if row.key_size else None,
            "mode": (mode if mode in _CDX_MODES else "other") if mode else None,
            # CycloneDX allows the quantum level only on algorithms: 0 means a quantum computer breaks it
            "nistQuantumSecurityLevel": 0 if verdict is True else None,
        }.items() if v is not None and v != ""}
        # D11 / A-14: the OID and quantum level from algid (the single source of algorithm identities)
        known = algid_identity(row.algorithm or name)
        if "oid" in known:
            crypto["oid"] = known["oid"]
        level = known.get("nistQuantumSecurityLevel")
        if level is not None and not (level == 0 and verdict is False):  # the row's own verdict wins
            crypto["algorithmProperties"].setdefault("nistQuantumSecurityLevel", level)
        if "parameterSetIdentifier" in known:
            crypto["algorithmProperties"].setdefault("parameterSetIdentifier", known["parameterSetIdentifier"])
        # pre-staging QA 3, N6: the algorithm the asset states (its own, or a storage setting's cipher) described as
        # the code-scan CBOM describes it: primitive, strength, quantum level, OID, mode
        stated = _stated_algorithm(row, facts)
        described = CDX_ALG.describe(stated, key_size=row.key_size, curve=curve,
                                     mode=mode.upper() if mode else None) if stated else {}
        algo = crypto["algorithmProperties"]
        if algo.get("primitive") in ("other", "unknown") and described.get("primitive") in _CDX_PRIMITIVES:
            algo["primitive"] = described["primitive"]
        for key in ("parameterSetIdentifier", "curve", "mode", "padding", "classicalSecurityLevel"):
            if key in described and key not in algo:
                algo[key] = described[key]
        if stated and "XTS" in stated.upper() and "parameterSetIdentifier" in described:
            # an XTS key is two AES keys: aes-xts-plain64 with a 512-bit key is AES-256, so its parameter set is
            # 256 like its strength (review 6151264901 n1)
            algo["parameterSetIdentifier"] = described["parameterSetIdentifier"]
        level = described.get("nistQuantumSecurityLevel")
        if level is not None and not (level == 0 and verdict is False):
            algo.setdefault("nistQuantumSecurityLevel", level)
        if "oid" in described and "oid" not in crypto:
            crypto["oid"] = described["oid"]
        crypto["algorithmProperties"] = _ordered({k: v for k, v in algo.items() if v is not None})
    if algorithm:
        props.append({"name": "zs:algorithm", "value": algorithm})
    if row.protocol:  # the asset table's protocol column as stored (protocolProperties.type is CycloneDX's enum)
        props.append({"name": "zs:protocol", "value": row.protocol})
    props += _detail_properties(row, facts, crypto, size, curve, signature, pqc, assessed) + provenance
    if facts.get("source") == "ct":
        props += ct_properties(facts)
    if crypto["assetType"] == "algorithm":
        props += _oid_basis({"cryptoProperties": crypto})
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": str(name)[:255], "cryptoProperties": crypto,
            "evidence": {"occurrences": [{"location": row.location}]}, "properties": props}


def coverage_gaps(rows: list[CbomCollectedAsset], names: dict[int, str], job_names: dict[int, Any],
                  provs: dict[int, PROV.JobProvenance]) -> list[dict[str, str]]:
    """The run's coverage rows as document gaps: ``zs:coverage_gap_count`` (all of them) and one ``zs:coverage_gap``
    per row (at most ``COVERAGE_GAP_CAP``), whose value is compact JSON: ``ref`` (``zs-asset-<id>``, the id the asset
    API lists the row under), source, target, location, check, status, detail, scope, incomplete, by_choice, finding,
    ``enrichment_only`` (only when set: a note, not an unread scope) and the row's provenance (``provenance.NAMES`` without the ``zs:`` prefix; job_id and attempt as numbers)."""
    # a note (``enrichment_only``: a listed asset missing one added fact) is not a gap: counted apart, as the job badge,
    # Q0 and drift count it (review 6060688856 m1); each row is still listed with its flag
    notes = sum(1 for row in rows if enrichment_only(row.facts))
    out = [{"name": "zs:coverage_gap_count", "value": str(len(rows) - notes)}] if rows else []
    if notes:
        out.append({"name": "zs:coverage_note_count", "value": str(notes)})
    for row in rows[:COVERAGE_GAP_CAP]:
        facts = row.facts if isinstance(row.facts, dict) else {}
        gap: dict[str, Any] = {
            "ref": f"zs-asset-{row.id}", "source": names.get(row.source_id or 0) or job_names.get(row.job_id) or "",
            "target": row.target or "", "location": row.location, "check": _text(facts.get("check"), 255),
            "status": _text(facts.get("status"), 64), "detail": _text(facts.get("detail"), 512),
            "scope": _names(facts.get("scope"))[:20], "incomplete": facts.get("incomplete") is True,
            "by_choice": facts.get("by_choice") is True, "finding": row.finding,
            # a note, not a gap: the asset is listed, one added fact was not read (review 6058574998 F3)
            **({"enrichment_only": True} if enrichment_only(facts) else {}),
        }
        for key, value in PROV.values(row, provs.get(row.job_id)).items():
            gap[key[3:]] = int(value) if key in ("zs:job_id", "zs:attempt") and value.isdigit() else value
        out.append({"name": "zs:coverage_gap", "value": json.dumps(gap, sort_keys=True, separators=(",", ":"),
                                                                     ensure_ascii=False)})
    return out


EXCLUDED_CAP = 500  # zs:excluded properties per document (CB-11); zs:excluded_count is always the exact number
Q0_GAP_CAP = 5_000  # zs:q0_gap properties per document; zs:q0_gap_count is always the exact number


def q0_gap_properties(snapshot: dict[str, Any] | None, scope: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The run's Q0 gaps (CB-19 PR-2, KF-14-snapshot): ``zs:q0_gap_count`` and one ``zs:q0_gap`` per gap (at most
    ``Q0_GAP_CAP``), compact JSON. First the evidence gaps of the snapshot taken at Start (``kind`` area / vendor,
    ``key`` the area key or vendor id, ``level`` E0, ``reason`` the CB-18 sub-reason, ``as_of`` the day it was
    judged); areas and vendors above E0 are in the snapshot but are not gaps. Then the run's unread scope
    (``qgrade.scope_items``, ``kind: scope``); its coverage rows are also ``zs:coverage_gap`` (``refs`` links them).
    A run from before the snapshot has no evidence part."""
    evidence = (snapshot or {}).get("evidence") if isinstance(snapshot, dict) else None
    as_of = evidence.get("as_of") if isinstance(evidence, dict) else None
    gaps: list[dict[str, Any]] = []
    for item in (evidence.get("items") or []) if isinstance(evidence, dict) else []:
        if isinstance(item, dict) and item.get("level") == "E0" and item.get("reason"):
            gaps.append({"key": item.get("key"), "kind": item.get("kind"), "reason": item.get("reason"),
                         "detail": item.get("detail"), "as_of": as_of, "level": "E0", "title": item.get("title")})
    for item in scope:
        gap = {"key": item["key"], "kind": item.get("kind") or "scope", "reason": item["reason"],
               "detail": item.get("detail"), "as_of": None, "count": item.get("count", 1)}
        if item.get("refs"):
            gap["refs"] = [f"zs-asset-{i}" for i in item["refs"][:20]]
        if item.get("policy"):  # CB-11: a never-scan exclusion says so (excluded by policy, not a gap)
            gap.update(policy=True, label=item.get("label"))
        gaps.append(gap)
    if not gaps:
        return []
    return [{"name": "zs:q0_gap_count", "value": str(len(gaps))},
            *[{"name": "zs:q0_gap", "value": json.dumps(g, sort_keys=True, separators=(",", ":"), ensure_ascii=False)}
              for g in gaps[:Q0_GAP_CAP]]]


def _run_scope_items(ctx: QG.GradeContext, coverage: list[CbomCollectedAsset]) -> list[dict[str, Any]]:
    graded = [(row, ctx.grade_row(row, None, explain=False)) for row in coverage]
    return QG.scope_items(ctx, graded)[0]


def _document(session: Session, run: CbomCollectionRun, now: _dt.datetime
              ) -> tuple[dict[str, Any], Iterator[dict[str, Any]], Callable[[], list[dict[str, Any]]]]:
    """The run's CycloneDX document in three parts, for writing it piece by piece: the head (every key before
    ``components``), the components (made one at a time: the assets, one ``zs-asset-<id>`` component each, then the
    certificate parts they reference) and the vulnerabilities (call it once the components are consumed)."""
    # one component per resource (review 6039899144 B1): the rows the run's assets API lists, so zs:asset_count,
    # zs:run_asset_count and the class counts describe the same assets; a dropped row's stable key resolves to the
    # component kept for it (``_vex_inputs``)
    fold = RI.run_fold(session, run.team_id, int(run.id or 0))
    rows = session.exec(select(CbomCollectedAsset).where(CbomCollectedAsset.team_id == run.team_id,
                                                         CbomCollectedAsset.run_id == run.id, RI.kept_clause(fold))
                        .order_by(CbomCollectedAsset.id).limit(EXPORT_CAP + 1)).all()
    truncated = len(rows) > EXPORT_CAP
    rows = rows[:EXPORT_CAP]
    coverage = [row for row in rows if row.asset_type == COVERAGE]  # what was not read: gaps of the document
    rows = [row for row in rows if row.asset_type != COVERAGE]  # the cryptographic assets: one component each
    today = now if now.tzinfo is None else now.astimezone(_dt.timezone.utc).replace(tzinfo=None)
    views = {row.id: shown(row, today) for row in rows}
    judged_on = next((v["as_of_run"]["judged_on"] for v in views.values() if v["as_of_run"]), None)
    jobs = session.exec(select(CbomCollectionJob).where(CbomCollectionJob.run_id == run.id)).all()
    names = _source_names(session, run.team_id, list(jobs))
    job_names = {j.id: names.get(j.source_id or 0) or (j.params or {}).get("source_name") for j in jobs}
    provs = PROV.load(session, run.team_id, jobs)
    shared: dict[tuple, list] = {}
    parts = CertificateParts()
    gaps = []
    excluded: list[dict[str, str]] = []  # CB-11: never-scan targets are excluded by policy, never a gap
    excluded_total = 0
    for job in jobs:
        info = _job_targets(job, names)
        excluded_total += PS.excluded_count(job.result if isinstance(job.result, dict) else {})
        for target in info["targets"]:
            status = target.get("status")
            if status == PS.STATUS:
                excluded.append({"source": str(info["source_name"] or ""), "target": str(target.get("target") or ""),
                                 "reason": PS.REASON})
            elif status == "summary":  # the node's "+N more" row: its never-scan count is excluded, the rest gaps
                rest = {k: v for k, v in PS.summary_counts(target).items() if k != PS.STATUS and k not in ("ok", "partial")}
                if rest:
                    gaps.append(f"{info['source_name']}: {target.get('target')} {_compact(rest)}")
            elif status not in ("ok", None):
                gaps.append(f"{info['source_name']}: {target.get('target')} {status}")
        if job.status != "success":
            gaps.append(f"{info['source_name']}: job {job.status}")
    # CB-19 / CB-24: grade and fix class of every asset before the head (its metadata holds their distributions);
    # each asset keeps a reference to a shared property list, its component is still made in the stream below
    assessment = Assessment(session, run)
    assessed = {row.id: assessment.add(row, views[row.id]["finding_codes"]) for row in rows}
    kb_version = crypto_kb.version()
    # whole-run class counts from the one class function, so a document cut at EXPORT_CAP still says how many assets
    # of each class the run holds (CB-18 EC-8); the components' classes use the same read-elsewhere rule
    summary = POSTURE.run_class_summary(session, team_id=run.team_id, run_id=run.id or 0)
    elsewhere = POSTURE.JudgedElsewhere(session=session, team_id=run.team_id, run_id=run.id)
    versions = [(name, value) for name, value in (("zs:run_kb_version", run.kb_version),
                                                   ("zs:classifier_version", run.classifier_version),
                                                   ("zs:engine_version", run.engine_version)) if value]
    grading = assessment.grading  # one grade context for the components, the metadata and the VEX (CB-22)
    drift_cut = run.id is not None and VEX.drift_truncated(session, team_id=run.team_id, run_id=run.id)
    head = {
        # serial: CB-18's class model (a class-rule release is a new BOM); version: dev's drift-recorded rule (CB-22)
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": export_serial(run.id or 0, kb_version, judged_on, POSTURE.PQC_CLASS_MODEL,
                                      grade_model_version=QG.GRADE_MODEL_VERSION, grade_inputs_digest=grading.digest,
                                      agility_version=AGILITY.version()),
        "version": export_version(run),
        "metadata": {
            "timestamp": iso_z(now),
            # the build that wrote this file; the run's own judge is zs:engine_version (CB-03)
            "tools": {"components": [{"type": "application", "name": "ZeroShield CBOM Sources", "version": build_version()}]},
            # what the BOM describes: the run (staging QA round 3 / 4 q2 m-Q2-12: no metadata.component)
            "component": {"type": "application", "bom-ref": f"urn:zs:run:{run.id}", "name": f"Sources run #{run.id}"},
            "properties": [
                {"name": "zs:run_id", "value": str(run.id)},
                {"name": "zs:team_id", "value": str(run.team_id)},  # with zs:run_id, what binds a signed file (D11)
                {"name": "zs:run_status", "value": run.status},
                {"name": "zs:asset_count", "value": str(len(rows))}, {"name": "zs:truncated", "value": str(truncated).lower()},
                {"name": "zs:kb_version", "value": kb_version}, {"name": "zs:build", "value": build_sha()},
                {"name": "zs:vex_rules", "value": VEX.VEX_RULES},
                # the VEX reads inputs that change after the run: drift (recorded once the run finished; version 2
                # from then on) and, on runs from before CB-19 PR-2, the grade inputs (team Mosca now; newer runs read
                # their snapshot taken at Start)
                {"name": "zs:drift_recorded", "value": iso_z(run.drift_at) if run.drift_at else "false"},
                *([{"name": "zs:drift_events_truncated", "value": "true"}] if drift_cut else []),
                {"name": "zs:grade_model_version", "value": QG.GRADE_MODEL_VERSION},
                {"name": "zs:grade_inputs_digest", "value": grading.digest},
                *[{"name": name, "value": str(value)} for name, value in versions],
                *([{"name": "zs:judged_on", "value": judged_on}] if judged_on else []),
                {"name": "zs:pqc_class_model", "value": POSTURE.PQC_CLASS_MODEL},
                {"name": "zs:run_asset_count", "value": str(summary["assets"])},
                *[{"name": f"zs:pqc_class_count:{cls}", "value": str(n)} for cls, n in summary["pqc_classes"].items()],
                *([{"name": "zs:pqc_readiness_pct", "value": str(summary["pqc_readiness_pct"])}]
                  if summary["pqc_readiness_pct"] is not None else []),
                {"name": "zs:pqc_readiness_status", "value": summary["readiness_basis"]["status"]},
                *assessment.metadata(),
                *[{"name": "zs:gap", "value": gap[:255]} for gap in gaps[:500]],
                *([{"name": "zs:excluded_count", "value": str(excluded_total)}] if excluded_total else []),
                *[{"name": "zs:excluded", "value": _compact(e)} for e in excluded[:EXCLUDED_CAP]],
                *coverage_gaps(coverage, names, job_names, provs),
                *q0_gap_properties(run.grade_inputs, _run_scope_items(grading, coverage)),
            ],
        },
    }

    business = _business_properties(session, run.team_id, list(jobs))

    def components() -> Iterator[dict[str, Any]]:
        for row in rows:  # the assets, then the certificate parts they reference
            comp = _component(row, names.get(row.source_id or 0) or job_names.get(row.job_id), views[row.id],
                              provs.get(row.job_id), shared, parts, elsewhere, assessed[row.id])
            comp["properties"] = [*comp["properties"], *business.get(row.job_id, ())]
            yield comp
        yield from parts.components()

    return head, components(), lambda: vulnerabilities(
        list(rows), views, **_vex_inputs(session, run, rows, views, jobs, grading, now, fold), drift_truncated=drift_cut)


def _business_properties(session: Session, team_id: int, jobs: list[CbomCollectionJob]
                         ) -> dict[int, list[dict[str, str]]]:
    """Per job: the C5 business metadata of the source that ran it (``estate_links._metadata``: the source's current
    owner, application and data classification, or what a deleted source's job snapshotted) as ``zs:owner``,
    ``zs:application`` and ``zs:data_classification``, the properties the estate export carries (D11: "linked to
    applications and owners"). One shared list per job; a field the source leaves empty is left out."""
    from backend.utilities.cbom_sources.estate_links import _metadata

    sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(
        CbomCollectionSource.team_id == team_id)).all()}
    out: dict[int, list[dict[str, str]]] = {}
    for job in jobs:
        meta = _metadata(sources.get(job.source_id or 0), job)
        out[job.id] = [{"name": f"zs:{field}", "value": str(meta[field]).strip()[:255]}
                       for field in ("owner", "application", "data_classification")
                       if meta.get(field) is not None and str(meta[field]).strip()]
    return out


def export_version(run: CbomCollectionRun) -> int:
    """The export's CycloneDX ``version``: 2 once the run's drift is recorded (its VEX then carries the drift-resolved
    findings, content added after the run finished), else 1."""
    return 2 if run.drift_at is not None else 1


def export_identity(session: Session, run: CbomCollectionRun, now: _dt.datetime) -> tuple[str, int]:
    """(serialNumber, version) of the run's export as ``_document`` would write it ``now``: the BOM-Link target of a
    later run's drift-resolved finding whose asset is gone."""
    today = now if now.tzinfo is None else now.astimezone(_dt.timezone.utc).replace(tzinfo=None)
    scope = select(CbomCollectedAsset).where(CbomCollectedAsset.team_id == run.team_id,
                                             CbomCollectedAsset.run_id == run.id,
                                             RI.kept_clause(RI.run_fold(session, run.team_id, int(run.id or 0))))
    judged_on = today.date().isoformat() if changed_today(session, scope, today) else None
    digest = QG.load_context(session, team_id=run.team_id, run_id=run.id).digest  # the serial keys the grade inputs
    return export_serial(run.id or 0, crypto_kb.version(), judged_on, POSTURE.PQC_CLASS_MODEL,
                         grade_model_version=QG.GRADE_MODEL_VERSION, grade_inputs_digest=digest,
                         agility_version=AGILITY.version()), export_version(run)


def _vex_inputs(session: Session, run: CbomCollectionRun, rows: list[CbomCollectedAsset],
                views: dict[int, dict[str, Any]], jobs: list[CbomCollectionJob], grading: Any,
                now: _dt.datetime, fold: RI.RunFold | None = None) -> dict[str, Any]:
    """What the VEX analysis reads besides the rows (CB-22): each row's Q-grade (``qgrade``, the run API's grade; only
    asked for rows with a quantum-only code), the run's drift-resolved findings with the bom-ref of each asset still
    listed (by the stable key drift records, ``identity``) and a BOM-Link into the baseline export for each asset that
    is gone."""
    from backend.utilities.cbom_sources import identity as ID

    def grade_of(row: CbomCollectedAsset) -> str | None:
        return grading.grade_row(row, views[row.id]["finding_codes"], explain=False).q_grade

    resolved = VEX.drift_resolved(session, team_id=run.team_id, run_id=run.id) if run.id is not None else []
    ref_of: dict[str, str] = {}
    baselines: dict[int, tuple[str, int] | None] = {}

    def link_of(event: dict[str, Any]) -> str | None:
        base_id, asset_id = event.get("baseline"), event.get("baseline_asset_id")
        if base_id is None or asset_id is None:
            return None
        if base_id not in baselines:
            base = session.get(CbomCollectionRun, base_id)
            baselines[base_id] = export_identity(session, base, now) if base is not None and \
                base.team_id == run.team_id else None
        identity = baselines[base_id]
        return VEX.bom_link(identity[0], identity[1], f"zs-asset-{asset_id}") if identity else None

    if resolved:
        sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(
            CbomCollectionSource.team_id == run.team_id)).all()}
        by_job = {j.id: ID.job_source_ref(j, sources.get(j.source_id or 0)) for j in jobs}
        for row in rows:
            if row.job_id in by_job:
                ref_of.setdefault(ID.stable_key("node", by_job[row.job_id], ID.node_identity(row)), f"zs-asset-{row.id}")
        if fold is not None and fold.dropped:
            # a finding drift recorded under the other source's key is the component kept for that resource
            for row in session.exec(select(CbomCollectedAsset).where(
                    CbomCollectedAsset.team_id == run.team_id, CbomCollectedAsset.run_id == run.id,
                    CbomCollectedAsset.id.in_(fold.dropped_ids))).all():  # type: ignore[union-attr]
                if row.job_id in by_job:
                    ref_of.setdefault(ID.stable_key("node", by_job[row.job_id], ID.node_identity(row)),
                                      f"zs-asset-{fold.dropped[int(row.id or 0)]}")
    return {"grade_of": grade_of, "resolved": resolved, "ref_of": ref_of, "link_of": link_of,
            "grade_meta": {"model_version": QG.GRADE_MODEL_VERSION, "inputs_digest": grading.digest}}


def cyclonedx(session: Session, run: CbomCollectionRun, now: _dt.datetime) -> dict[str, Any]:
    """The run's CycloneDX 1.6 document as one (unsigned) dict: what ``write_cyclonedx`` writes, piece by piece,
    with its ``dependencies`` (``cdx_write.Links``)."""
    from backend.utilities.cbom_sources import cdx_write

    return cdx_write.document(*_document(session, run, now))


def write_cyclonedx(session: Session, run: CbomCollectionRun, now: _dt.datetime, fmt: str, out: BinaryIO) -> None:
    """Write the run's CycloneDX document to ``out`` as JSON (signed: an embedded JSF signature, ``bom_signing``) or
    XML (``cdx_xml``), one component at a time: neither the whole dict, nor an XML tree, nor the encoded bytes is ever
    held in memory at once (review 5879114669 major 2: a 50,000-component XML export peaked near 2.2 GB). The one
    writer is ``cdx_write.write`` (run_deliverables.write_document uses it with a stable timestamp)."""
    from backend.utilities.cbom_sources import cdx_write

    head, components, vulns = _document(session, run, now)
    cdx_write.write(out, head, components, vulns, fmt)
