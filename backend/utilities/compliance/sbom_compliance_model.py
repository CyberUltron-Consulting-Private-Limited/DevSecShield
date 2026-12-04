"""One SBOM compliance result per scan, whatever reads it (Rule P; review 6185634361 M3).

An SBOM scan stores the engine's framework verdicts (``scan_data.sbom_compliance``) when it finishes. When the engine's
compliance rules change (staging QA round 3: partial coverage counted with its numbers, registries are no suppliers,
NTIA recommended fields outside the score), a scan stored before the change still holds the old verdicts, while the PDF
recomputed them from the served SBOM: the same PDF, pack and page showed two answers.

The stored result carries the rules it was computed with (``scan_data.sbom_compliance_model``, the engine's
``SBOM_COMPLIANCE_MODEL``). ``current`` returns it as stored when it is current, and otherwise recomputes it from the
SBOM the scan serves (``certin_attest.bom_dict_from_scan_data``) with the scan's attestations, exactly as the PDF's
framework table did. The API, both PDF tables and the evidence pack's ``compliance.json`` read ``current``; the routes
that hold a session write the recomputed result back (``refresh``), so it is computed once per scan.
"""
from __future__ import annotations

import logging
from typing import Any

MODEL_KEY = "sbom_compliance_model"


def engine_model() -> str | None:
    """The engine's compliance model, or None when the engine is not importable."""
    try:
        from backend.utilities.cbom_sources.run_parity import engine

        engine()
        from aibom.sbom.compliance import SBOM_COMPLIANCE_MODEL
    except Exception:
        return None
    return str(SBOM_COMPLIANCE_MODEL)


def is_current(scan_data: Any) -> bool:
    model = engine_model()
    return bool(isinstance(scan_data, dict) and model and scan_data.get(MODEL_KEY) == model
                and isinstance(scan_data.get("sbom_compliance"), dict))


def recompute(scan_data: dict[str, Any], bom: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The engine's verdicts on the SBOM the scan serves (None without an SBOM or an engine)."""
    try:
        from backend.utilities.cbom_sources.run_parity import engine
        from backend.utilities.compliance.certin_attest import (
            bom_dict_from_scan_data,
            evidence_map_from_attestations,
        )

        engine()
        from aibom.sbom.compliance import run_sbom_compliance

        if bom is None:
            bom = bom_dict_from_scan_data("sbom_sca", scan_data)
        if not isinstance(bom, dict) or not bom.get("components"):
            return None
        rows = scan_data.get("results") if isinstance(scan_data.get("results"), list) else []
        evidence = evidence_map_from_attestations(scan_data.get("attestations") or {})
        return run_sbom_compliance(rows, evidence=evidence, sbom_json=bom)
    except Exception:
        logging.getLogger(__name__).warning("sbom compliance: recompute failed", exc_info=True)
        return None


def current(scan_data: Any, bom: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The scan's compliance result under today's rules: the stored one when current, else recomputed (the stored
    one when it cannot be recomputed)."""
    if not isinstance(scan_data, dict):
        return None
    stored = scan_data.get("sbom_compliance") if isinstance(scan_data.get("sbom_compliance"), dict) else None
    if is_current(scan_data):
        return stored
    fresh = recompute(scan_data, bom)
    return fresh if fresh is not None else stored


def refresh(scan_data: Any, bom: dict[str, Any] | None = None) -> bool:
    """Bring ``scan_data`` (in place) to today's rules; True when it changed (the caller persists it)."""
    if not isinstance(scan_data, dict) or is_current(scan_data):
        return False
    fresh = recompute(scan_data, bom)
    if fresh is None:
        return False
    scan_data["sbom_compliance"] = fresh
    model = engine_model()
    if model:
        scan_data[MODEL_KEY] = model
    return True


def persist_if_stale(engine: Any, scan_id: int, team_id: int, scan_data: Any) -> bool:
    """``refresh`` a stored SBOM scan and write it back, once: the next read finds it current. Never fails the read."""
    if not refresh(scan_data):
        return False
    try:
        from sqlmodel import Session, select

        from backend.new_models import Scan

        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id)
                                .where(Scan.scan_type == "sbom_sca")).first()
            if scan is None:
                return False
            stored = dict(scan.scan_data) if isinstance(scan.scan_data, dict) else {}
            stored["sbom_compliance"] = scan_data["sbom_compliance"]
            stored[MODEL_KEY] = scan_data.get(MODEL_KEY)
            scan.scan_data = stored
            session.add(scan)
            session.commit()
        return True
    except Exception:
        logging.getLogger(__name__).warning("sbom compliance: refreshed result not saved", exc_info=True)
        return False


__all__ = ["MODEL_KEY", "current", "engine_model", "is_current", "persist_if_stale", "recompute", "refresh"]
