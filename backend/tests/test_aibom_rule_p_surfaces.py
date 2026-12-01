"""Rule P for the AI BOM: one risk score on every surface that shows one.

The list row (``return_ai_bom_list_item``), the team tile (``generate_ai_bom_dashboard_data``), the results card
(``GET /scan`` dashboard ``card_data``), the results page's "Risk by Component" headline (``scan_metadata.ai_bom_scores``)
and the PDF ("Risk score" row of GET /export) print the same 0-100 number and grade for one scan: the engine's posture
function over the scan's rows by impact. A scan a scanner did not finish keeps its number and has its grade withheld
("—") on all of them. Before this, the list row and the team tile showed a 0-10 average (3.1) next to a results card
and a PDF reading 88 · F. The CBOM Board Report holds no AI BOM score.

Run (from backend/): python -m pytest tests/test_aibom_rule_p_surfaces.py -q
"""
from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

from sqlmodel import Session

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.tests import test_aibom_d5_qa2_profile as PROFILE  # noqa: E402
from backend.tests import test_aibom_d5_review_6037909737 as REVIEW  # noqa: E402

api = PROFILE.api
page = REVIEW.page
aibom_api = PROFILE.aibom_api
bank_payload = PROFILE.bank_payload
AUTH = PROFILE.AUTH
_PDF_RISK = re.compile(r"Risk score (\d+) / 100 · grade (\S+)")


def _surfaces(page, payload: dict) -> dict[str, tuple]:
    """(score, grade) as each surface shows it."""
    from backend.new_models import Scan
    from backend.utilities.dashboard.scan_list import generate_ai_bom_dashboard_data
    from backend.utilities.db.scan_list_item import return_ai_bom_list_item

    http, engine, _team_id, get = page
    body, base = get(payload)
    scan_id = int(base.rsplit("/", 1)[1])
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        row = return_ai_bom_list_item(scan)
        tile = generate_ai_bom_dashboard_data(scans=[scan])["card_data"]
    card = body["dashboard"]["card_data"]
    headline = body["scan_metadata"]["ai_bom_scores"]
    r = http.get(f"{base}/export", headers=AUTH)
    assert r.status_code == 200, r.text[:300]
    m = _PDF_RISK.search(PROFILE._pdf_text(r.content))
    assert m, "the PDF prints its Risk score row"
    return {
        "list row": (row["risk_posture"]["score"], row["risk_posture"]["grade"]),
        "team tile": (tile["risk_posture"]["score"], tile["risk_posture"]["grade"]),
        "results card": (card["risk_score"], card["risk_grade"]),
        "card posture": (card["risk_posture"]["score"], card["risk_posture"]["grade"]),
        "risk by component": (int(headline["risk_normalized"]), headline["risk_grade"]),
        "pdf": (int(m.group(1)), m.group(2)),
    }


def test_one_ai_bom_score_on_every_surface(page, bank_payload):
    shown = _surfaces(page, bank_payload)
    assert len(set(shown.values())) == 1, shown
    score, grade = next(iter(shown.values()))
    assert 0 <= score <= 100 and grade in {"A", "B", "C", "D", "F"}


def test_a_scan_stored_without_severity_counts_reads_the_same_everywhere(page, bank_payload):
    stored = copy.deepcopy(bank_payload)
    scores = {k: v for k, v in stored["ai_bom_scores"].items() if k != "severity_counts"}
    stored["ai_bom_scores"] = {**scores, "risk_normalized": 29.0, "risk_grade": "B", "risk_band": "moderate",
                               "risk_label": "Moderate risk"}
    shown = _surfaces(page, stored)
    assert len(set(shown.values())) == 1, shown


def test_a_partial_scan_keeps_its_number_and_withholds_its_grade_everywhere(page, bank_payload):
    partial = copy.deepcopy(bank_payload)
    meta = partial["ai_bom_json"].setdefault("metadata", {})
    meta["properties"] = [*(meta.get("properties") or []), {"name": "aibom:scanner_errors", "value": "docker"}]
    shown = _surfaces(page, partial)
    assert len(set(shown.values())) == 1, shown
    assert next(iter(shown.values()))[1] == "—"


def test_a_failed_scan_has_no_score_on_its_row():
    from types import SimpleNamespace

    from backend.utilities.db.scan_list_item import return_ai_bom_list_item

    scan = SimpleNamespace(id=1, title="t", created_at=None, last_updated=None, scan_status="failure",
                           credit_consumed=0, owner_user=SimpleNamespace(email="a@example.com", first_name="a",
                                                                         last_name="b"),
                           info=None, scan_metadata={}, scan_data={"results": [{"impact": "Critical"}]})
    row = return_ai_bom_list_item(scan)
    assert row["risk_posture"] is None and row["risk_posture_status"] == "not_scored"


def test_a_failed_scan_has_no_score_on_its_results_card():
    from backend.utilities.dashboard import risk_scale

    card = {"risk_score": 88, "risk_grade": "F", "risk_label": "Critical risk",
            "risk_posture": {"score": 88, "grade": "F"}, "risk_posture_status": "scored"}
    out = risk_scale.gate_dashboard("ai_bom", {"card_data": card}, "failure")["card_data"]
    assert (out["risk_score"], out["risk_grade"], out["risk_label"], out["risk_posture"]) == (None, None, None, None)
    assert out["risk_posture_status"] == "not_scored"
