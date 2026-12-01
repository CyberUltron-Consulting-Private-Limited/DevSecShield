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


# --------------------------------------------------------------------------- nothing to judge (review 6114092591)
# A successful AI BOM scan that found no AI component has nothing to judge: every surface reads "Not assessed" with
# the reason, never "0 · A" (the CBOM rule, review 6108374811 of #505). A partial scan keeps "grade withheld".

import pytest  # noqa: E402

_NOT_ASSESSED = "Not assessed"


@pytest.fixture(scope="module")
def empty_payload(tmp_path_factory) -> dict:
    """The real engine's result for a repository with no AI component."""
    root = tmp_path_factory.mktemp("aibom-empty")
    (root / "README.md").write_text("# A service with no AI component\n")
    (root / "app.py").write_text("def add(a, b):\n    return a + b\n")
    payload = PROFILE._engine(root)
    assert payload["results"] == [], "the fixture must have no AI component"
    return payload


def _scan_row(engine, payload: dict, scan_id: int | None = None, **fields):
    """A stored AI BOM scan (a new row unless ``scan_id``) with ``payload`` as its data."""
    import json as _json
    from datetime import datetime, timezone

    from backend.new_models import Scan

    with Session(engine) as session:
        if scan_id is None:
            base = session.get(Scan, PROFILE_SCAN_ID[0])
            scan = Scan(team_id=base.team_id, owner_user_id=base.owner_user_id, scan_type="ai_bom",
                        title=fields.pop("title", "extra"), scan_status="success",
                        created_at=datetime.now(timezone.utc), last_updated=datetime.now(timezone.utc))
        else:
            scan = session.get(Scan, scan_id)
        scan.scan_data = _json.loads(_json.dumps(payload))
        for k, v in fields.items():
            setattr(scan, k, v)
        session.add(scan)
        session.commit()
        session.refresh(scan)
        return scan.id


PROFILE_SCAN_ID: list[int] = []


def _what_each_surface_says(page, payload: dict) -> dict:
    """status / score / grade / words of each surface for one stored scan, and the PDF's text."""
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
    r = http.get(f"{base}/export", headers=AUTH)
    assert r.status_code == 200, r.text[:300]
    return {"row": row, "tile": tile, "card": body["dashboard"]["card_data"],
            "headline": body["scan_metadata"]["ai_bom_scores"], "pdf": PROFILE._pdf_text(r.content)}


def test_nothing_to_judge_is_the_four_counts_summing_to_zero():
    from backend.utilities.pdf import aibom_posture

    assert aibom_posture.nothing_to_judge({"critical": 0, "high": 0, "medium": 0, "low": 0})
    assert aibom_posture.nothing_to_judge({})
    assert not aibom_posture.nothing_to_judge({"critical": 0, "high": 0, "medium": 0, "low": 1})
    assert not aibom_posture.nothing_to_judge({"Critical": 1})


def test_a_zero_component_scan_is_not_assessed_on_every_surface(page, empty_payload):
    from backend.utilities.dashboard import risk_scale

    said = _what_each_surface_says(page, empty_payload)
    for where in ("row", "tile", "card"):
        item = said[where]
        assert item["risk_posture_status"] == risk_scale.NOT_ASSESSED, (where, item)
        assert item["risk_posture"] is None, (where, item)
        assert "no AI component" in (item[risk_scale.REASON_KEY] or ""), (where, item)
    card = said["card"]
    assert (card["risk_score"], card["risk_grade"], card["risk_label"]) == (None, None, None)
    headline = said["headline"]
    assert (headline["risk_grade"], headline["risk_label"], headline["risk_band"]) == \
        ("—", _NOT_ASSESSED, "not_assessed"), headline
    pdf = said["pdf"]
    assert _NOT_ASSESSED in pdf and "no AI component" in pdf
    assert not _PDF_RISK.search(pdf), "the PDF prints no 0 / 100 · grade A for a scan with nothing to judge"
    assert "Low risk" not in pdf


def test_a_team_with_only_zero_component_scans_is_not_assessed(page, empty_payload):
    from backend.new_models import Scan
    from backend.utilities.dashboard import risk_scale
    from backend.utilities.dashboard.scan_list import generate_ai_bom_dashboard_data

    _http, engine, _team_id, get = page
    _body, base = get(empty_payload)
    PROFILE_SCAN_ID[:] = [int(base.rsplit("/", 1)[1])]
    other = _scan_row(engine, empty_payload, title="second target",
                      scan_metadata={"repo_url": "https://github.com/acme/other.git", "branch": "main"})
    with Session(engine) as session:
        scans = [session.get(Scan, PROFILE_SCAN_ID[0]), session.get(Scan, other)]
        tile = generate_ai_bom_dashboard_data(scans=scans)["card_data"]
    assert tile["risk_posture_status"] == risk_scale.NOT_ASSESSED, tile
    assert tile["risk_posture"] is None
    assert "no AI component" in tile[risk_scale.REASON_KEY]
    assert tile["risk_posture_scope"]["targets"] == 2  # it still says what it read


def test_a_zero_component_scan_leaves_a_scored_team_tile_alone(page, empty_payload, bank_payload):
    from backend.new_models import Scan
    from backend.utilities.dashboard.scan_list import generate_ai_bom_dashboard_data
    from backend.utilities.db.scan_list_item import return_ai_bom_list_item

    _http, engine, _team_id, get = page
    _body, base = get(bank_payload)
    scored_id = int(base.rsplit("/", 1)[1])
    PROFILE_SCAN_ID[:] = [scored_id]
    empty_id = _scan_row(engine, empty_payload, title="empty target",
                         scan_metadata={"repo_url": "https://github.com/acme/empty.git", "branch": "main"})
    with Session(engine) as session:
        scored = session.get(Scan, scored_id)
        alone = generate_ai_bom_dashboard_data(scans=[scored])["card_data"]
        both = generate_ai_bom_dashboard_data(scans=[scored, session.get(Scan, empty_id)])["card_data"]
        row = return_ai_bom_list_item(scored)
    assert both["risk_posture_status"] == "scored"
    assert both["risk_posture"]["score"] == alone["risk_posture"]["score"] == row["risk_posture"]["score"]
    assert both["risk_posture"]["grade"] == alone["risk_posture"]["grade"]


def test_a_partial_zero_component_scan_withholds_its_grade_not_not_assessed(page, empty_payload):
    partial = copy.deepcopy(empty_payload)
    meta = partial["ai_bom_json"].setdefault("metadata", {})
    meta["properties"] = [*(meta.get("properties") or []), {"name": "aibom:scanner_errors", "value": "docker"}]
    partial.setdefault("ai_bom_scores", {})["completeness"] = "partial"
    said = _what_each_surface_says(page, partial)
    for where in ("row", "card"):
        assert said[where]["risk_posture_status"] == "scored", (where, said[where])
        assert said[where]["risk_posture"]["grade"] == "—", (where, said[where])
    assert said["headline"]["risk_grade"] == "—" and said["headline"]["risk_band"] == "withheld"
    assert "Grade withheld" in said["pdf"] and _NOT_ASSESSED not in said["pdf"]


# --------------------------------------------------------------------------- m1 / m2 (review 6114092591)

def test_m1_the_pdf_withholds_the_grade_by_the_pages_rule(page, bank_payload):
    """Scores say partial, the BOM carries no ``aibom:scanner_errors``: the page withholds the grade, so the PDF does."""
    partial = copy.deepcopy(bank_payload)
    partial["ai_bom_scores"] = {**partial["ai_bom_scores"], "completeness": "partial"}
    props = (partial["ai_bom_json"].get("metadata") or {}).get("properties") or []
    assert not any(p.get("name") == "aibom:scanner_errors" for p in props)
    shown = _surfaces(page, partial)
    assert len(set(shown.values())) == 1, shown
    assert next(iter(shown.values()))[1] == "—"


def test_m2_a_failed_scan_shows_no_score_under_risk_by_component(page, bank_payload):
    from backend.new_models import Scan

    http, engine, _team_id, get = page
    _body, base = get(bank_payload)
    scan_id = int(base.rsplit("/", 1)[1])
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        scan.scan_status = "failure"
        session.add(scan)
        session.commit()
    try:
        r = http.get(base, headers=AUTH)
        assert r.status_code == 200, r.text[:300]
        body = r.json()
        headline = body["scan_metadata"]["ai_bom_scores"]
        assert all(headline.get(k) is None for k in ("risk_normalized", "risk_grade", "risk_band", "risk_label")), \
            headline
        assert body["dashboard"]["card_data"]["risk_posture_status"] == "not_scored"
    finally:
        with Session(engine) as session:
            scan = session.get(Scan, scan_id)
            scan.scan_status = "success"
            session.add(scan)
            session.commit()
