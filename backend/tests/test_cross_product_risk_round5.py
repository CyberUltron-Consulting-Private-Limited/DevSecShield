"""Review 6108374811 of #505: ONE band table, and "Not assessed" for a CBOM scan nothing could be judged on.

The band table (the engine's ``aibom/src/aibom/score/posture.py``): the grade names the worst severity found.

    Critical 70-100 F | High 50-69 D | Medium 15-49 B, C | Low 0-14 A | none 0 A
"""
from __future__ import annotations

import itertools
import math
import re
from pathlib import Path

import pytest

from backend.utilities.dashboard import risk_scale
from backend.utilities.pdf.aibom_posture import posture_risk

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _no_mongo(monkeypatch: pytest.MonkeyPatch):
    from backend.utilities.dashboard import scan as scan_mod
    from backend.utilities.dashboard import scan_list as scan_list_mod

    monkeypatch.setattr(scan_list_mod, "get_findings_for_scan_id", lambda *a, **k: [])
    monkeypatch.setattr(scan_mod, "get_findings_for_scan_id", lambda *a, **k: [])

BANDS = {"critical": (70, 100, {"F"}), "high": (50, 69, {"D"}), "medium": (15, 49, {"B", "C"}), "low": (0, 14, {"A"})}


def _filter_tiers() -> dict[str, tuple[float, float]]:
    """The scan lists' Risk score filter, read from the page code (``matchesRiskTier``)."""
    src = (REPO / "frontend" / "utils" / "riskPosture.ts").read_text(encoding="utf-8")
    body = re.search(r"export function matchesRiskTier\(.*?\n\}", src, re.DOTALL).group(0)
    crit = re.search(r'tier === "critical"\) return score >= (\d+)', body)
    high = re.search(r'tier === "high"\) return score >= (\d+) && score < (\d+)', body)
    med = re.search(r'tier === "medium"\) return score >= (\d+) && score < (\d+)', body)
    low = re.search(r"return score < (\d+);", body)
    assert crit and high and med and low, "matchesRiskTier changed shape; update this test"
    return {"critical": (float(crit.group(1)), math.inf), "high": (float(high.group(1)), float(high.group(2))),
            "medium": (float(med.group(1)), float(med.group(2))), "low": (-math.inf, float(low.group(1)))}


def _worst(counts: dict[str, int]) -> str:
    return next((s for s in risk_scale.SEVERITIES if counts[s]), "low")


@pytest.mark.parametrize("counts,want", [
    ({"medium": 1}, (15, "B", "Moderate risk")),  # read 8 / A "Low risk" and filed under "Low"
    ({"low": 8}, (14, "A", "Low risk")),  # read 29 / B "Moderate risk" and filed under "Medium"
    ({"low": 1000}, (14, "A", "Low risk")),
    ({"medium": 1, "low": 1}, (15, "B", "Moderate risk")),
    ({"medium": 4}, (32, "C", "Elevated risk")),
    ({"medium": 100}, (49, "C", "Elevated risk")),
    ({"high": 1}, (50, "D", "High risk")),
    ({"critical": 1}, (70, "F", "Critical risk")),
    ({}, (0, "A", "Low risk")),
])
def test_one_medium_is_not_low_and_eight_lows_are_not_medium(counts, want):
    full = {s: counts.get(s, 0) for s in risk_scale.SEVERITIES}
    assert posture_risk(full["critical"], full["high"], full["medium"], full["low"]) == want
    tiers = _filter_tiers()
    assert [t for t, (lo, hi) in tiers.items() if lo <= want[0] < hi] == [_worst(full)]


def test_the_grade_the_band_and_the_filter_name_the_worst_severity_found():
    """Every mix of counts: the score sits in the band of its worst severity, the grade is that band's, and the
    lists' filter files the scan under that severity's label and under no other."""
    tiers = _filter_tiers()
    labels = (REPO / "frontend" / "utils" / "riskPosture.ts").read_text(encoding="utf-8")
    for word in ("Critical (F, ≥70)", "High (D, 50–69)", "Medium (B–C, 15–49)", "Low (A, <15)"):
        assert word in labels  # the labels the table below is checked against
    sizes = (0, 1, 2, 7, 8, 30, 400)
    for critical, high, medium, low in itertools.product(sizes, repeat=4):
        counts = {"critical": critical, "high": high, "medium": medium, "low": low}
        score, grade, _label = posture_risk(critical, high, medium, low)
        worst = _worst(counts)
        lo, hi, grades = BANDS[worst]
        if not any(counts.values()):
            assert (score, grade) == (0, "A")
        assert lo <= score <= hi and grade in grades, (counts, score, grade)
        assert [t for t, (a, b) in tiers.items() if a <= score < b] == [worst], (counts, score)
        assert risk_scale.posture(counts)["score"] == score


def test_every_printed_copy_of_the_band_table_is_the_engines():
    from backend.utilities.pdf import aibom_posture
    from backend.utilities.pdf import cbom_deliverable_text as text
    from backend.utilities.pdf.report_branding import POSTURE_METHOD

    engine = aibom_posture.engine_posture()
    caps, floors = dict(engine.POSTURE_CAPS), dict(engine.POSTURE_FLOORS)
    assert caps == {"critical": 100, "high": 69, "medium": 49, "low": 14}
    assert floors == {"critical": 70, "high": 50, "medium": 15, "low": 0}  # Low: no floor above 0
    assert {k.lower(): v for k, v in text.GRADE_CAPS.items()} == caps
    assert {k.lower(): v for k, v in text.GRADE_FLOORS.items()} == {k: v for k, v in floors.items() if v}
    for printed in (text.GRADE_FORMULA, POSTURE_METHOD):
        assert "at most 29" not in printed and "Medium at most 49" not in printed
    tips = REPO / "frontend" / "content" / "infotips" / "text"
    told = 0
    for name in ("dast", "iac", "llm", "mcp", "sast", "sbom", "scan"):
        body = (tips / f"{name}.ts").read_text(encoding="utf-8")
        assert "Low only 29" not in body and "Medium at most 49" not in body, name
        told += body.count("any Medium 15–49, Low only 0–14.")
    assert told == 12


# ---------------------------------------------------------------------------------------------
# generic upload titles (review 6108374811, 4): two projects titled "app.zip" are two targets
# ---------------------------------------------------------------------------------------------
def _sast_upload(sid, title, hours, impacts):
    import datetime as dt

    import test_cross_product_risk_round4 as t4

    scan = t4._upload("sast", title, sid=sid, sha=f"{sid:064d}")
    scan.created_at = scan.last_updated = t4.T0 + dt.timedelta(hours=hours)
    scan.owner_user, scan.credit_consumed, scan.info, scan.team_id = t4.OWNER, 1.0, None, 1
    scan.scan_data = {"results": [{"logical_component_title": "app", "vulnerabilities": [
        {"title": f"f{i}", "impact": imp, "description": "d"} for i, imp in enumerate(impacts)]}]}
    return scan


@pytest.mark.parametrize("older,newer", [("app.zip", "app.zip"), ("test", "test 2"), ("backend.zip", "backend-v2.zip"),
                                         ("Frontend.ZIP", "frontend_2026-11-20.tar.gz"), ("demo", "demo"),
                                         ("main.zip", "main.zip"), ("code.zip", "code-v3.zip"),
                                         ("archive.zip", "archive (1).zip"), ("src.zip", "src.zip")])
def test_two_projects_with_one_generic_title_do_not_share_a_target(older, newer):
    """Project X (one Critical) and project Y (clean, uploaded later) under the same everyday title: the tile read
    0 / A from Y alone. A generic title names no project, so each upload is keyed by its file."""
    from backend.utilities.dashboard import risk_rollup
    from backend.utilities.dashboard import scan_list as scan_list_mod

    scans = [_sast_upload(1, older, 0, ["Critical"]), _sast_upload(2, newer, 1, [])]
    keys = [risk_rollup.target_key("sast", s) for s in scans]
    assert keys[0] != keys[1] and {k[0] for k in keys} == {"upload-file"}, keys
    tile = scan_list_mod.generate_sast_dashboard_data(scans)
    assert (tile["risk_posture"]["score"], tile["risk_posture"]["grade"]) == (70, "F")
    scope = tile["risk_posture_scope"]
    assert scope["targets"] == 2 and scope["scan_ids"] == [1, 2] and scope["names"] == [older, newer]


def test_a_named_project_still_replaces_its_older_upload():
    from backend.utilities.dashboard import risk_rollup
    from backend.utilities.dashboard import scan_list as scan_list_mod

    scans = [_sast_upload(1, "payments-api-v1.zip", 0, ["Critical"]), _sast_upload(2, "payments-api-v2.zip", 1, []),
             _sast_upload(3, "web-shop.zip", 2, ["Low"])]
    assert risk_rollup.target_key("sast", scans[0]) == risk_rollup.target_key("sast", scans[1]) == (
        "upload", "payments-api")
    tile = scan_list_mod.generate_sast_dashboard_data(scans)
    assert tile["risk_posture_scope"] == {"basis": "latest successful scan per target", "targets": 2,
                                          "scan_ids": [2, 3], "names": ["payments-api-v2.zip", "web-shop.zip"]}
    assert (tile["risk_posture"]["score"], tile["risk_posture"]["grade"]) == (4, "A")


def test_the_tiles_print_the_scope_they_counted():
    """The six list pages print "latest scan of N targets" under the Risk score tile, from ``risk_posture_scope``."""
    util = (REPO / "frontend" / "utils" / "riskPosture.ts").read_text(encoding="utf-8")
    assert "export function riskScopeText(" in util and "export function riskScopeNames(" in util
    for page in ("sast", "sbom_sca", "iac", "dast", "llm", "mcp"):
        src = (REPO / "frontend" / "app" / "[team_id]" / page / "page.tsx").read_text(encoding="utf-8")
        assert "riskScopeText(" in src and 'data-testid="risk-scope"' in src, page


# ---------------------------------------------------------------------------------------------
# "Not assessed" (review 6108374811, 2): ONE predicate for the Board Report, the tile and a scan
# ---------------------------------------------------------------------------------------------
def _fixture_scans():
    import json

    raw = json.loads((REPO / "backend" / "tests" / "fixtures" / "cbom_team_rollup_scans.json").read_text("utf-8"))
    return raw["scans"]


def _shapes():
    """Stored ``scan_data`` of every kind the roll-up meets: the fixture's real engine run-objects (full fidelity,
    legacy, with and without posture facts, failed, running) and, of each successful one, the same scan with no asset,
    with its finding codes stripped, and with clean rows only."""
    import copy

    out = []
    for scan in _fixture_scans():
        data, status = scan.get("scan_data"), scan.get("status")
        out.append((f"scan{scan['id']}", status, data))
        if status != "success" or not isinstance(data, dict):
            continue
        rows = [r for r in data.get("results") or [] if isinstance(r, dict)]
        no_asset = {**copy.deepcopy(data), "results": []}
        out.append((f"scan{scan['id']}-no-asset", status, no_asset))
        bare = copy.deepcopy(data)
        bare.pop("cbom_posture", None)
        out.append((f"scan{scan['id']}-no-asset-no-posture", status, {**bare, "results": []}))
        out.append((f"scan{scan['id']}-no-codes", status, {**bare, "results": [
            {k: v for k, v in r.items() if k != "finding_codes"} for r in rows]}))
        out.append((f"scan{scan['id']}-clean", status, {**bare, "results": [
            {**r, "finding_codes": [], "weak": False, "quantum_safe": True} for r in rows]}))
        out.append((f"scan{scan['id']}-rows-only", status, {"results": copy.deepcopy(rows)}))
        out.append((f"scan{scan['id']}-rows-only-no-codes", status, {"results": [
            {k: v for k, v in r.items() if k != "finding_codes"} for r in rows]}))
    out += [("none", "success", None), ("empty", "success", {}), ("no-results-key", "success", {"duration_of_scan": 1}),
            ("results-not-a-list", "success", {"results": "x"}), ("junk-rows", "success", {"results": [1, "a", None]}),
            ("empty-results", "success", {"results": []}), ("bom-only", "success", {"cbom_json": {"components": []}})]
    return out


def _one_scan_view(status, data):
    import datetime as dt

    from backend.utilities.dashboard import cbom_team_rollup as rollup

    when = dt.datetime(2026, 11, 25, 9, 0, tzinfo=dt.timezone.utc)
    head = rollup.ScanHead(id=7, team_id=1, scan_type="cbom", title="t", status=status, created_at=when,
                           last_updated=when, scan_metadata={"repo_url": "https://github.com/acme/app", "branch": "main"})
    return rollup.fold_scans([head], lambda ids: {i: data for i in ids}, team_id=1, team_name="t", now=when)


def test_a_scan_is_not_assessed_exactly_when_the_board_report_of_its_team_is():
    """The row, the results card and the scan PDF ask ``scan_not_assessed``; the Board Report and the tile ask
    ``view_not_assessed``. For a team whose only scan it is, the two give the same answer on every stored shape."""
    from backend.utilities.dashboard import cbom_team_rollup as rollup
    from backend.utilities.pdf import cbom_board_report_pdf as board

    seen = set()
    for name, status, data in _shapes():
        view = _one_scan_view(status, data)
        want = rollup.view_not_assessed(view)
        assert rollup.scan_not_assessed(data, status=status) == want, name
        reason = board._not_assessed_reason(view)
        assert reason == (None if want is None else rollup.TEAM_NOT_ASSESSED_REASONS[want]), name
        assert board.posture_grade(view).assessed == (want is None), name
        seen.add(want)
    assert seen == {None, *rollup.NOT_ASSESSED_CODES}  # every branch of the rule is met by a shape above


@pytest.mark.parametrize("kwargs,want", [
    (dict(included=0, occurrences=0, graded_sources=0, finding_codes=False, posture_findings=False), "no_scans"),
    (dict(included=1, occurrences=0, graded_sources=1, finding_codes=False, posture_findings=False), "no_assets"),
    (dict(included=1, occurrences=0, graded_sources=1, finding_codes=False, posture_findings=True), None),
    (dict(included=1, occurrences=3, graded_sources=0, finding_codes=False, posture_findings=False), "legacy_only"),
    (dict(included=1, occurrences=3, graded_sources=0, finding_codes=True, posture_findings=False), None),
    (dict(included=1, occurrences=3, graded_sources=1, finding_codes=False, posture_findings=False), None),  # clean: A
])
def test_the_one_rule(kwargs, want):
    from backend.utilities.dashboard import cbom_team_rollup as rollup

    assert rollup.not_assessed(**kwargs) == want


def test_there_is_one_rule_and_every_surface_asks_it():
    """No surface keeps its own copy: the Board Report, the tile gate, the row gate, the results card and the scan
    and run PDFs reach ``cbom_team_rollup.not_assessed`` through ``view_not_assessed`` / ``scan_not_assessed``."""
    backend = REPO / "backend" / "utilities"
    board = (backend / "pdf" / "cbom_board_report_pdf.py").read_text(encoding="utf-8")
    assert "code = view_not_assessed(view)" in board and "view.asset_occurrences <= 0 and not posture_active" not in board
    assert "view_not_assessed(view)" in (backend / "dashboard" / "scan_list.py").read_text(encoding="utf-8")
    assert "scan_not_assessed(scan_data)" in (backend / "db" / "scan_list_item.py").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# "Not assessed" on the results card and on a Sources run (the surfaces PR #500 added)
# ---------------------------------------------------------------------------------------------
_FLAT_A = {"risk_posture": {"score": 0, "grade": "A", "label": "Low risk", "band": "low"}, "risk_posture_status": "scored",
           "risk_score": 0, "risk_grade": "A", "risk_label": "Low risk", "risk_unverified": None}
_NOTHING = {"risk_posture": None, "risk_posture_status": "not_assessed", "risk_score": None, "risk_grade": None,
            "risk_label": None, "risk_unverified": None}


def test_the_gate_overrides_a_scored_0_a_when_nothing_was_judged():
    """PR #500 computes ``scored`` 0 / A for any successful scan; the gate passed that status through."""
    from backend.utilities.db import scan_list_item as items

    reason = "The scan inventoried no cryptographic assets."
    got = items.gate_judged(dict(_FLAT_A), [], ("no_assets", reason))
    assert got == {**_NOTHING, "risk_not_assessed_reason": reason}
    # something was judged: unchanged, and the reason key is there, null
    assert items.gate_judged(dict(_FLAT_A), [], None) == {**_FLAT_A, "risk_not_assessed_reason": None}
    assert items.cbom_not_assessed({"results": []}) == ("no_assets", reason)


@pytest.mark.parametrize("case", ["no-asset", "legacy-clean", "legacy-2-weak-highs", "1-high", "clean-full"])
def test_the_results_card_is_the_rows_answer(case):
    """The results page's "Risk score" card and the list row of one stored scan: both "Not assessed" with one reason,
    or both the same score (the reviewer saw "Crypto assets 0 · Quantum ready n/a · Risk score 0 · A")."""
    import copy

    import test_cross_product_risk_round4 as t4

    from backend.utilities.dashboard import scan as scan_mod
    from backend.utilities.db import scan_list_item as items

    if case == "clean-full":  # a current-engine scan with assets and no finding: a real 0 · A
        data = copy.deepcopy(next(s for s in _fixture_scans() if s["id"] == 1)["scan_data"])
        data.pop("cbom_posture", None)
        from backend.utilities.cbom_sources.cbom_metrics import finding_severity

        cleaned = [{**r, "finding_codes": [], "weak": False, "quantum_safe": True, "impact": None}
                   for r in data["results"]]
        data["results"] = [r for r in cleaned if finding_severity(dict(r)) is None]
        assert len(data["results"]) >= 5  # an inventory, and no finding in it
        scan = t4._cbom([])
        scan.scan_data = data
    else:
        rows = {"no-asset": t4.NO_ASSET, "legacy-clean": t4.LEGACY_CLEAN, "legacy-2-weak-highs": t4.LEGACY_WEAK,
                "1-high": [t4._crypto("High", 1)]}[case]
        scan = t4._cbom([dict(r) for r in rows])
    row = items.return_cbom_list_item(scan)
    card = scan_mod.generate_scan_dashboard(scan_type="cbom", scan_object=scan)["card_data"]
    keys = ("risk_posture_status", "risk_score", "risk_grade", "risk_label", "risk_not_assessed_reason")
    assert {k: card.get(k) for k in keys} == {k: row.get(k) for k in keys}
    want = {"no-asset": ("not_assessed", None, None), "legacy-clean": ("not_assessed", None, None),
            "legacy-2-weak-highs": ("not_assessed", None, None), "1-high": ("scored", 50, "D"),
            "clean-full": ("scored", 0, "A")}[case]
    assert (card["risk_posture_status"], card["risk_score"], card["risk_grade"]) == want
    if want[0] == "not_assessed":
        assert card["risk_posture"] is None and card["risk_not_assessed_reason"]
    else:
        assert card["risk_not_assessed_reason"] is None and row["risk_not_assessed_reason"] is None


def test_a_failed_scans_card_stays_not_scored():
    import test_cross_product_risk_round4 as t4

    from backend.utilities.dashboard import scan as scan_mod

    card = scan_mod.generate_scan_dashboard(scan_type="cbom", scan_object=t4._cbom([], status="failure"))["card_data"]
    assert card["risk_posture_status"] == "not_scored" and card["risk_score"] is None


@pytest.mark.parametrize("fields,assets,findings,want", [
    (_FLAT_A, 0, 0, "not_assessed"),  # a finished run that inventoried nothing
    (_FLAT_A, 4, 0, "scored"),  # clean inventory: a real 0 / A
    (_FLAT_A, 0, 1, "scored"),  # a finding on a probed endpoint grades
    ({**_NOTHING, "risk_posture_status": "not_scored"}, 0, 0, "not_scored"),  # queued, running, failed, cancelled
    ({**_NOTHING, "risk_posture_status": "incomplete"}, 0, 0, "incomplete"),  # partial
])
def test_a_sources_run_that_inventoried_nothing_is_not_assessed(fields, assets, findings, want):
    from backend.utilities.dashboard import risk_rollup

    got = risk_rollup.cbom_run_risk(fields, assets, findings)
    assert got["risk_posture_status"] == want
    if want == "not_assessed":
        assert got == {**_NOTHING, "risk_not_assessed_reason": "The run inventoried no cryptographic assets."}
    else:
        assert got == {**fields, "risk_not_assessed_reason": None}


def test_the_run_row_and_the_run_card_ask_the_same_rule():
    sources = REPO / "backend" / "utilities" / "cbom_sources"
    assert "cbom_run_risk(fields, assets, findings)" in (sources / "run_list.py").read_text(encoding="utf-8")
    assert "**_gated(run_risk_fields(risk_posture(severity), run.status)" in (
        sources / "run_list.py").read_text(encoding="utf-8")
    assert "**_run_risk(risk_fields(risk_posture(severity)), assets, findings)" in (
        sources / "run_results.py").read_text(encoding="utf-8")
    pdf = (REPO / "backend" / "utilities" / "pdf" / "cbom_run_pdf.py").read_text(encoding="utf-8")
    # the run's status first (``run_headline``: review 6112258694), then the roll-up's rule over its counts
    assert "return headline_not_assessed(posture), None" in pdf and "run_not_assessed(" in pdf
    assert "not_assessed=not_assessed, risk_override=risk_override" in pdf


def test_the_cbom_tile_says_what_it_counted():
    """The CBOM tile prints "latest scan of N targets" like the other six (review 6108374811 of #505, item 4): the
    current code scans and each source's latest collection, by name."""
    from types import SimpleNamespace

    from backend.utilities.dashboard import scan_list

    scans = [SimpleNamespace(id=7, title="payments-api"), SimpleNamespace(id=3, title="web-shop")]
    sources = SimpleNamespace(rows=[object()], collections=[SimpleNamespace(source_name="edge TLS", run_id=4)])
    card = scan_list._gate_cbom_tile(scans, sources, {"card_data": {}}, [])["card_data"]
    scope = card["risk_posture_scope"]
    assert (scope["targets"], scope["scan_ids"], scope["names"]) == (3, [3, 7], ["web-shop", "payments-api", "edge TLS"])
    none = scan_list._gate_cbom_tile([], SimpleNamespace(rows=[], collections=[]), {"card_data": {}}, [])["card_data"]
    assert none["risk_posture_scope"]["targets"] == 0 and none["risk_posture_status"] == "not_scored"
    page = (REPO / "frontend" / "app" / "[team_id]" / "cbom" / "page.tsx").read_text(encoding="utf-8")
    assert "riskScopeText(card)" in page and 'data-testid="risk-scope"' in page
