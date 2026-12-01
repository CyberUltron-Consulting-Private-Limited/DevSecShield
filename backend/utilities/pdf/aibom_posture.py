"""The AI BOM posture score and grade, from the engine's own module.

``aibom/src/aibom/score/posture.py`` holds the one formula, cap table and band words of the AI BOM risk score. It is
standard library only, so it is loaded here by file path (never imported as the ``aibom`` package, whose name a
repository folder may shadow): the engine's ``risk_band`` on the dashboard and the PDF grade say the same word for the
same score (review of #487 m2). The backend image carries the engine under ``/opt/aibom/src`` (backend/Dockerfile,
named build context ``aibom``); tests and local runs use the repository checkout.
"""
from __future__ import annotations

import importlib.util
import os
import threading
from pathlib import Path
from types import ModuleType
from typing import Any, Tuple

_LOCK = threading.Lock()
_MODULE: list[ModuleType] = []


def _candidates() -> list[Path]:
    roots = []
    if os.environ.get("CBOM_AIBOM_SRC"):
        roots.append(Path(os.environ["CBOM_AIBOM_SRC"]))
    roots.append(Path("/opt/aibom/src"))
    roots.append(Path(__file__).resolve().parents[3] / "aibom" / "src")
    return [r / "aibom" / "score" / "posture.py" for r in roots]


def engine_posture() -> ModuleType:
    """The engine's posture module, loaded once per process."""
    with _LOCK:
        if _MODULE:
            return _MODULE[0]
        for path in _candidates():
            if path.is_file():
                spec = importlib.util.spec_from_file_location("dss_aibom_posture", path)
                if spec is None or spec.loader is None:
                    continue
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                _MODULE.append(module)
                return module
        raise ImportError("aibom/src/aibom/score/posture.py not found (CBOM_AIBOM_SRC, /opt/aibom/src, repository)")


def posture_risk(critical: int, high: int, medium: int, low: int) -> Tuple[int, str, str]:
    """``(score, grade, label)``, e.g. ``(14, "A", "Low risk")`` for seven lows: the engine's function."""
    score, grade, label = engine_posture().posture_risk(critical, high, medium, low)
    return int(score), str(grade), str(label)


def current_scores(scores: Any, bom: Any = None, rows: Any = None, *, succeeded: bool = True) -> Any:
    """A stored AI BOM ``ai_bom_scores`` with its headline (``risk_normalized``, ``risk_grade``, ``risk_band``,
    ``risk_label``) recomputed by the engine's posture function: a scan stored before a posture change shows on the
    page what the PDF and the API compute now (Rule P; review 6037909737 of #498, M5). The ONE read-time recompute:
    ``risk_scale.ai_bom_scores_now`` (#505) is this function.

    The counts are the stored ``severity_counts`` (what the engine scored); without them, when the scan's ``rows`` are
    given, those rows counted by impact (what the headline and the PDF count; review 6065663183 of #505, 3), written
    back as ``severity_counts``. Neither: the stored headline stands. ``by_component`` stays as stored.

    A partial scan (the scores say so, or the stored BOM's metadata does) has its grade AND band withheld, so no
    surface reads "LOW" for a scan that did not finish (review 6063929550 of #498, R5-M2). A complete scan with
    nothing to judge (:func:`nothing_to_judge`: no AI component) reads "Not assessed" with no number, grade "—" and
    band ``not_assessed``, never "0 · A" (the CBOM rule; review 6114092591). A scan that did not succeed
    (``succeeded=False``) has no headline at all: the four fields are null, as ``risk_scale.gate_dashboard`` nulls its
    card (review 6114092591, m2)."""
    if not isinstance(scores, dict):
        return scores
    out = dict(scores)
    keys = ("critical", "high", "medium", "low")
    stored = scores.get("severity_counts")
    counts: dict | None = None
    if isinstance(stored, dict) and all(isinstance(stored.get(k), (int, float)) for k in keys):
        counts = {k: int(stored[k]) for k in keys}
    elif isinstance(rows, list):
        counts = impact_counts(rows)
        out["severity_counts"] = counts
    if counts is not None:
        module = engine_posture()
        score = module.posture_score(*(counts[k] for k in keys))
        grade, band = module.posture_grade(score)
        out.update(risk_normalized=float(score), risk_grade=grade, risk_band=band,
                   risk_label=module.posture_label(band))
    if is_partial(scores, bom):
        out.update(completeness="partial", risk_grade=GRADE_WITHHELD, risk_label=WITHHELD_LABEL,
                   risk_band=BAND_WITHHELD)
    elif counts is not None and nothing_to_judge(counts):
        out.update(risk_normalized=None, risk_grade=GRADE_WITHHELD, risk_label=NOT_ASSESSED_LABEL,
                   risk_band=BAND_NOT_ASSESSED, risk_not_assessed_reason=NOTHING_TO_JUDGE_REASON)
    if not succeeded:
        out.update(dict.fromkeys(HEADLINE_KEYS))
    return out


#: the "Risk by Component" headline fields a scan that did not succeed leaves null (review 6114092591, m2)
HEADLINE_KEYS = ("risk_normalized", "risk_grade", "risk_band", "risk_label")
#: a complete AI BOM scan that found no AI component: nothing to judge, so "Not assessed", never "0 · A" (the CBOM
#: rule of review 6108374811 of #505, applied to the AI BOM by review 6114092591)
NOTHING_TO_JUDGE_CODE = "ai_bom_no_ai_components"
NOTHING_TO_JUDGE_REASON = "The scan found no AI component to judge."
TEAM_NOTHING_TO_JUDGE_REASON = "The latest scans found no AI component to judge."
NOT_ASSESSED_LABEL = "Not assessed"  # risk_scale.NOT_ASSESSED_LABEL
BAND_NOT_ASSESSED = "not_assessed"  # risk_scale.NOT_ASSESSED


def nothing_to_judge(counts: Any) -> bool:
    """True when the four impact counts (critical / high / medium / low, any key case) sum to 0. Every AI component
    the engine inventories is rated at least Low (``integrations/devsecshield._finding``), so this is "the scan found
    no AI component". Callers ask it only of a complete, successful scan: a partial one keeps "grade withheld"."""
    if not isinstance(counts, dict):
        return True
    return sum(max(0, int(n or 0)) for k, n in counts.items()
               if str(k).strip().lower() in ("critical", "high", "medium", "low")
               and isinstance(n, (int, float))) == 0


def scan_has_nothing_to_judge(scan: Any) -> bool:
    """A successful, complete AI BOM scan row whose rows by impact are all zero: its list row, its results card and
    the team tile read "Not assessed"."""
    if not scan_succeeded(scan) or partial_ai_bom_scan(scan):
        return False
    data = getattr(scan, "scan_data", None)
    return nothing_to_judge(impact_counts(data.get("results") if isinstance(data, dict) else None))


def not_assessed(reason: str = NOTHING_TO_JUDGE_REASON, *, flat: bool = False) -> dict:
    """``risk_scale.not_assessed_field`` for an AI BOM with nothing to judge."""
    from backend.utilities.dashboard import risk_scale

    return risk_scale.not_assessed_field(NOTHING_TO_JUDGE_CODE, reason, flat=flat)


def is_partial(scores: Any = None, bom: Any = None) -> bool:
    """True when a scanner did not finish: the stored scores say ``completeness: partial`` or the BOM's metadata
    carries ``aibom:scan_completeness=partial`` / ``aibom:scanner_errors``."""
    if isinstance(scores, dict) and scores.get("completeness") == "partial":
        return True
    info = scan_completeness(bom)
    return bool(info and info.get("status") == "partial")


GRADE_WITHHELD = "—"
WITHHELD_LABEL = "Grade withheld: scan incomplete"
BAND_WITHHELD = "withheld"


def scan_completeness(bom: Any) -> dict | None:
    """``{status: "partial", scanner_errors, notebooks_unreadable}`` from an AI BOM's metadata properties when the
    scan did not read everything, else None (review 6063080163 of #498, R4-M2): the page, the PDF and the dashboard
    say so instead of presenting a complete inventory."""
    meta = bom.get("metadata") if isinstance(bom, dict) else None
    props = {str(p.get("name")): str(p.get("value")) for p in (meta or {}).get("properties") or []
             if isinstance(p, dict)}
    errors = props.get("aibom:scanner_errors")
    notebooks = props.get("aibom:notebooks_unreadable")
    partial = bool(errors) or props.get("aibom:scan_completeness") == "partial"
    if not partial and not notebooks:
        return None
    return {"status": "partial" if partial else "complete_with_warnings", "scanner_errors": errors,
            "notebooks_unreadable": notebooks}


#: customer-facing names of the engine's scanners (aibom/src/aibom/scan/scanners, ``name``): a report says "the
#: network/endpoint scanner did not finish", the exception class goes to a footnote (review 6063929550 of #498, nit)
SCANNER_LABELS = {
    "cloud-iac": "cloud infrastructure-as-code",
    "code-import": "AI library import",
    "docker": "container",
    "licence-coverage": "licence coverage",
    "live-cloud": "live cloud",
    "model-considerations": "model considerations",
    "model-file": "model file",
    "model-graph-link": "model linking",
    "model-ref": "model reference",
    "model-repo": "model repository",
    "net-env": "network/endpoint",
    "requirements": "dependency manifest",
    "secret": "secret",
    "unnamed-models": "unidentified model",
}


def scanners_not_finished(errors: Any) -> tuple[str, str]:
    """``("the network/endpoint scanner did not finish", "net-env: RuntimeError (unexpected)")`` from the BOM's
    ``aibom:scanner_errors``: a sentence for the customer and the technical detail for a footnote."""
    parts = [p.strip() for p in str(errors or "").split(";") if p.strip()]
    if not parts:
        return "", ""
    names = [SCANNER_LABELS.get(p.split(":", 1)[0].strip(), p.split(":", 1)[0].strip()) for p in parts]
    if len(names) == 1:
        sentence = f"the {names[0]} scanner did not finish"
    else:
        sentence = f"the {', '.join(names[:-1])} and {names[-1]} scanners did not finish"
    return sentence, "; ".join(parts)


def scan_data_partial(scan_data: Any) -> bool:
    """True when a stored AI BOM scan is partial, by its scores or its BOM's metadata: the scan list, the team
    dashboard and its tile mark it (review 6063929550 of #498, R5-M2)."""
    if not isinstance(scan_data, dict):
        return False
    return is_partial(scan_data.get("ai_bom_scores"), scan_data.get("ai_bom_json"))


def scan_succeeded(scan: Any) -> bool:
    """A stored scan row finished successfully, whatever the case of its ``scan_status`` (review 6065595627 of #498,
    m5: the team tile lowercased it, the list and the AI BOM dashboard compared it exactly)."""
    return str(getattr(scan, "scan_status", None) or "").lower() == "success"


def partial_ai_bom_scan(scan: Any) -> bool:
    """A successful AI BOM scan a scanner did not finish: the one rule the scan list, the team AI BOM dashboard and
    the team tile use."""
    return scan_succeeded(scan) and scan_data_partial(getattr(scan, "scan_data", None))



def impact_counts(rows: Any) -> dict[str, int]:
    """An AI BOM scan's rows per impact (critical / high / medium / low; a row without one is not counted): the counts
    every surface scores, the list row, the team tile, the results card, the "Risk by Component" headline of a scan
    stored without ``severity_counts`` and the PDF (Rule P)."""
    counts = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    for row in rows if isinstance(rows, list) else []:
        key = str(row.get("impact") or "").strip().lower() if isinstance(row, dict) else ""
        if key in counts:
            counts[key] += 1
    return counts


def withhold_posture(field: dict, partial: bool) -> dict:
    """A ``risk_scale.posture_field`` with its grade, words and band withheld when a scanner did not finish: the score
    stays, the grade reads "—" as in the PDF and the results page (review 6063929550 of #498, R5-M2)."""
    p = field.get("risk_posture")
    if not partial or not isinstance(p, dict):
        return field
    return {**field, "risk_posture": {**p, "grade": GRADE_WITHHELD, "label": WITHHELD_LABEL, "band": BAND_WITHHELD}}


def ai_bom_posture_field(scan: Any) -> dict:
    """``risk_posture`` / ``risk_posture_status`` of one AI BOM scan row (the list row): the engine's posture over its
    rows by impact; no score unless it succeeded; grade withheld when partial (Rule P: the results card, the
    "Risk by Component" headline and the PDF read the same number)."""
    from backend.utilities.dashboard import risk_scale

    if scan_has_nothing_to_judge(scan):  # no AI component: "Not assessed", never "0 · A" (review 6114092591)
        return not_assessed()
    data = getattr(scan, "scan_data", None)
    rows = data.get("results") if isinstance(data, dict) else None
    field = risk_scale.posture_field(impact_counts(rows), judged=scan_succeeded(scan))
    return withhold_posture(field, partial_ai_bom_scan(scan))

__all__ = ["BAND_NOT_ASSESSED", "HEADLINE_KEYS", "NOTHING_TO_JUDGE_CODE", "NOTHING_TO_JUDGE_REASON", "NOT_ASSESSED_LABEL",
           "TEAM_NOTHING_TO_JUDGE_REASON", "not_assessed", "nothing_to_judge", "scan_has_nothing_to_judge",
           "ai_bom_posture_field", "current_scores", "impact_counts", "withhold_posture", "engine_posture", "is_partial", "partial_ai_bom_scan", "posture_risk",
           "scan_completeness", "scan_data_partial", "scan_succeeded", "scanners_not_finished"]
