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

Staging QA round 4 (q2 B1): the worker computes its verdicts on the BOM it assembled, before the backend derives
suppliers (``sbom_cyclonedx._supplier``: npm scope, Maven group, GitHub owner) for the document it serves, so a fresh
scan said "0/12 suppliers" while its download carried 8/12. The stored result therefore also carries the digest of
the served BOM it was computed on (``scan_data.sbom_compliance_bom_digest``, ``served_digest``); a result is current
only when both the model and that digest match, so fresh and old scans alike are judged on the BOM the platform serves.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
from typing import Any

MODEL_KEY = "sbom_compliance_model"
DIGEST_KEY = "sbom_compliance_bom_digest"


def _stamp(name: str) -> bool:
    # the verdicts themselves, and the server's per-scan binding (zs:scan_id / zs:scan_type / zs:team_id)
    return name == "dss:compliance" or name.startswith("dss:compliance.") or name.startswith("zs:")


def _strip_stamps(node: Any) -> Any:
    """``node`` without the verdict stamps (``dss:compliance`` / ``dss:compliance.*``: the result, not its input), the
    server's ``zs:`` binding and an embedded signature."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, val in node.items():
            if key == "properties" and isinstance(val, list):
                val = [p for p in val if not (isinstance(p, dict) and _stamp(str(p.get("name") or "")))]
            if key == "signature":  # an embedded JSF signature signs the document, it is no input
                continue
            out[key] = _strip_stamps(val)
        return out
    if isinstance(node, list):
        return [_strip_stamps(v) for v in node]
    return node


def served_digest(bom: Any) -> str | None:
    """SHA-256 of the served SBOM's compliance inputs: the document without its verdict stamps, serial number and
    timestamp value (a missing timestamp is "now" at every download), with the subject's name and bom-ref neutralised
    (each route names the subject; the graph is the same). The same BOM gives the same digest on every read."""
    if not isinstance(bom, dict) or not bom.get("components"):
        return None
    doc = _strip_stamps(copy.deepcopy(bom))
    doc.pop("serialNumber", None)
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    if "timestamp" in meta:
        meta["timestamp"] = bool(meta["timestamp"])
    subject = meta.get("component") if isinstance(meta.get("component"), dict) else None
    root = str((subject or {}).get("bom-ref") or "")
    if subject is not None:
        meta["component"] = {k: v for k, v in subject.items() if k not in ("name", "bom-ref", "version")}
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str)
    if root:
        text = text.replace(json.dumps(root)[1:-1], "<subject>")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _served(scan_data: dict[str, Any], subject_name: str | None = None) -> dict[str, Any] | None:
    """The SBOM the scan serves, as its compliance input (no recompute: the stamps are stripped by the digest)."""
    try:
        from backend.utilities.compliance.certin_attest import served_sbom_unjudged

        return served_sbom_unjudged(scan_data, subject_name=subject_name)
    except Exception:
        logging.getLogger(__name__).warning("sbom compliance: served SBOM not built", exc_info=True)
        return None


def engine_model() -> str | None:
    """The engine's compliance model, or None when the engine is not importable."""
    try:
        from backend.utilities.cbom_sources.run_parity import engine

        engine()
        from aibom.sbom.compliance import SBOM_COMPLIANCE_MODEL
    except Exception:
        return None
    return str(SBOM_COMPLIANCE_MODEL)


def is_current(scan_data: Any, bom: dict[str, Any] | None = None) -> bool:
    """The stored result follows today's rules and was computed on this served BOM (``bom``; built from the scan
    when not given)."""
    model = engine_model()
    if not (isinstance(scan_data, dict) and model and scan_data.get(MODEL_KEY) == model
            and isinstance(scan_data.get("sbom_compliance"), dict)):
        return False
    stored = scan_data.get(DIGEST_KEY)
    if not stored:
        return False
    if bom is None:
        bom = _served(scan_data)
    digest = served_digest(bom)
    return digest is None or stored == digest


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
            bom = _served(scan_data) or bom_dict_from_scan_data("sbom_sca", scan_data)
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
    if bom is None:
        bom = _served(scan_data)
    if is_current(scan_data, bom):
        return stored
    fresh = recompute(scan_data, bom)
    return fresh if fresh is not None else stored


def refresh(scan_data: Any, bom: dict[str, Any] | None = None, *, subject_name: str | None = None) -> bool:
    """Bring ``scan_data`` (in place) to today's rules and its served BOM; True when it changed (the caller persists
    it)."""
    if not isinstance(scan_data, dict):
        return False
    if bom is None:
        bom = _served(scan_data, subject_name)
    if is_current(scan_data, bom):
        return False
    fresh = recompute(scan_data, bom)
    if fresh is None:
        return False
    scan_data["sbom_compliance"] = fresh
    model = engine_model()
    if model:
        scan_data[MODEL_KEY] = model
    digest = served_digest(bom)
    if digest:
        scan_data[DIGEST_KEY] = digest
    return True


def persist_if_stale(engine: Any, scan_id: int, team_id: int, scan_data: Any, *,
                     subject_name: str | None = None) -> bool:
    """``refresh`` a stored SBOM scan and write it back, once: the next read finds it current. Never fails the read."""
    if not refresh(scan_data, subject_name=subject_name):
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
            stored[DIGEST_KEY] = scan_data.get(DIGEST_KEY)
            scan.scan_data = stored
            session.add(scan)
            session.commit()
        return True
    except Exception:
        logging.getLogger(__name__).warning("sbom compliance: refreshed result not saved", exc_info=True)
        return False


__all__ = ["DIGEST_KEY", "MODEL_KEY", "current", "engine_model", "is_current", "persist_if_stale", "recompute",
           "refresh", "served_digest"]
