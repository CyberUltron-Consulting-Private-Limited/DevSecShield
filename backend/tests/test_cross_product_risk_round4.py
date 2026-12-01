"""Review 6066492618 of #505 (round 4): the reviewer's probes, as tests.

1. An upload's tile target is its project: the uploaded BOM's subject (``metadata.component.name``, version-less), else
   the upload title without extension or version; the file hash only when neither names one.
2. The CBOM gate passes any ``risk_posture_status`` through (#500's coming ``unverified`` too): it computes only when
   neither #500 field is there, and never turns ``unverified`` or ``incomplete`` into ``scored 0 · A``.
3. The Board Report (D14) counts as the other surfaces: test code is not scored; an unconfirmed setting is
   "unverified" (its worst case when it is all the team has, else a note). Board Report = dashboard tile.
4. Every posture PDF prints the "Risk score" method line, the CBOM scan and run PDFs too, with the CBOM sentence.
5. A custom LLM scan stored before the endpoint was recorded groups by its model name.
"""
from __future__ import annotations

import datetime as dt
import itertools
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.utilities.dashboard import risk_rollup, risk_scale
from backend.utilities.dashboard import scan as scan_mod
from backend.utilities.dashboard import scan_list as scan_list_mod
from backend.utilities.db import scan_list_item as items

T0 = dt.datetime(2026, 11, 25, 9, 0, tzinfo=dt.timezone.utc)
OWNER = SimpleNamespace(email="o@example.test", first_name="O", last_name="Wner")
P, S, U = risk_scale.POSTURE_KEY, risk_scale.STATUS_KEY, risk_scale.UNVERIFIED_KEY
_IDS = itertools.count(4000)


@pytest.fixture(autouse=True)
def _no_mongo(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(scan_list_mod, "get_findings_for_scan_id", lambda *a, **k: [])
    monkeypatch.setattr(scan_mod, "get_findings_for_scan_id", lambda *a, **k: [])


def _sg(obj):
    p = obj.get(P)
    return None if p is None else (p["score"], p["grade"])


# ------------------------------------------------------------------------------------------------- 1. uploads
def _upload(scan_type, title, *, sid, sha=None, bom=None, flag="zip_file_used"):
    data = {"results": []}
    if bom is not None:
        data[{"sbom_sca": "sbom_json", "cbom": "cbom_json", "ai_bom": "ai_bom_json"}[scan_type]] = bom
    return SimpleNamespace(id=sid, title=title, scan_type=scan_type, scan_status="success", scan_metadata={flag: True},
                           scan_data=data, credit_estimate={"file_sha256": sha} if sha else None, created_at=T0)


def _cdx(name, version=None):
    comp = {"type": "application", "name": name, **({"version": version} if version else {})}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": comp}, "components": []}


def test_two_uploads_of_one_project_are_one_target_and_another_project_is_not():
    """The reviewer's probe: each weekly zip of one project was a new target (its own hash), so the tile added them."""
    k = risk_rollup.target_key
    week1 = _upload("sast", "acme-shop-v1.2.zip", sid=1, sha="a" * 64)
    week2 = _upload("sast", "Acme Shop v1.3.ZIP", sid=2, sha="b" * 64)
    dated = _upload("sast", "acme_shop 2026-11-20.tar.gz", sid=3, sha="c" * 64)
    other = _upload("sast", "billing-api-v1.2.zip", sid=4, sha="d" * 64)
    assert k("sast", week1) == k("sast", week2) == k("sast", dated) == ("upload", "acme-shop")
    assert k("sast", other) == ("upload", "billing-api") != k("sast", week1)


def test_an_uploaded_bom_is_keyed_on_its_subject_without_the_version():
    k = risk_rollup.target_key
    a = _upload("sbom_sca", "first import.json", sid=5, bom=_cdx("acme-shop", "1.2.0"), flag="sbom_file_used")
    b = _upload("sbom_sca", "sbom-final.json", sid=6, bom=_cdx("Acme-Shop@1.3.0"), flag="sbom_file_used")
    c = _upload("sbom_sca", "first import.json", sid=7, bom=_cdx("billing-api", "1.2.0"), flag="sbom_file_used")
    assert k("sbom_sca", a) == k("sbom_sca", b) == ("upload", "acme-shop")
    assert k("sbom_sca", c) == ("upload", "billing-api")  # same title, another project
    spdx = {"spdxVersion": "SPDX-2.3", "name": "doc", "documentDescribes": ["SPDXRef-root"],
            "packages": [{"SPDXID": "SPDXRef-root", "name": "acme-shop", "versionInfo": "2.0"}]}
    d = _upload("sbom_sca", "x.spdx.json", sid=8, bom=spdx, flag="sbom_file_used")
    assert k("sbom_sca", d) == ("upload", "acme-shop")
    # a placeholder subject the worker writes for an upload (no repository) is not a project name: the title is
    e = _upload("cbom", "acme-shop-2.zip", sid=9, bom=_cdx("unknown"))
    assert k("cbom", e) == ("upload", "acme-shop")


def test_the_hash_is_only_the_fallback():
    k = risk_rollup.target_key
    assert k("sast", _upload("sast", "v1.2.zip", sid=10, sha="E" * 64)) == ("upload-file", "e" * 64)
    assert k("sast", _upload("sast", "1.0.zip", sid=11)) == ("scan", 11)


def test_the_tile_reads_the_latest_upload_of_a_project(monkeypatch):
    def up(sid, title, hours, impacts):
        scan = _upload("sast", title, sid=sid, sha=str(sid) * 64)
        scan.created_at = scan.last_updated = T0 + dt.timedelta(hours=hours)
        scan.owner_user, scan.credit_consumed, scan.info, scan.team_id = OWNER, 1.0, None, 1
        scan.scan_data = {"results": [{"logical_component_title": "app", "vulnerabilities": [
            {"title": f"f{i}", "impact": imp, "description": "d"} for i, imp in enumerate(impacts)]}]}
        return scan

    scans = [up(1, "shop-v1.zip", 0, ["High"]), up(2, "shop-v2.zip", 1, ["High"]), up(3, "shop-v3.zip", 2, ["High"]),
             up(4, "billing.zip", 3, ["Low"])]
    tile = scan_list_mod.generate_sast_dashboard_data(scans)
    assert tile["risk_posture_scope"]["scan_ids"] == [3, 4]  # one target per project
    assert _sg(tile) == (50, "D")  # 1 High + 1 Low, not 3 Highs added up


# ------------------------------------------------------------------------------------------------- 2. CBOM gate
def _crypto(impact, i, **extra):
    return {"title": f"MD5-{i}", "algorithm_name": "MD5", "algorithm_type": "hash", "impact": impact, "weak": True,
            "finding_codes": ["WEAK_ALGORITHM"], "crypto_strength": "weak", "quantum_safe": False,
            "owasp_top_10": {}, "compliance_controls": {}, "file_path": f"src/f{i}.py", "location": f"src/f{i}.py",
            **extra}


def _cbom(rows, status="success"):
    sid = next(_IDS)
    return SimpleNamespace(
        id=sid, title=f"c{sid}", scan_type="cbom", scan_status=status, team_id=sid, created_at=T0,
        last_updated=T0 + dt.timedelta(seconds=sid), credit_consumed=1.0, info=None, owner_user=OWNER,
        scan_metadata={"repo_url": f"https://github.com/acme/app{sid}", "branch": "main"},
        scan_data={"results": rows, "duration_of_scan": 1.0})


@pytest.mark.parametrize("given", [
    {P: None, S: "unverified"},  # the reviewer's probe: read back as 0 · A "scored"
    {P: {"score": 70, "grade": "F", "label": "Critical risk"}, S: "unverified", "risk_score": 70, "risk_grade": "F"},
    {P: None, S: "incomplete", "risk_score": None, "risk_grade": None},
    {P: {"score": 4, "grade": "A", "label": "Low risk"}, S: "scored", "risk_score": 4, "risk_grade": "A"},
], ids=["unverified-no-posture", "unverified-worst-case", "incomplete", "scored"])
def test_the_cbom_gate_passes_a_status_through(given):
    scan = _cbom([_crypto("Critical", 1)])
    row = items._cbom_gate(scan, dict(given), scan.scan_data["results"])
    # passed through untouched; the reason key is on every CBOM row and tile, null when something was judged
    passed = {**given, "risk_not_assessed_reason": None}
    assert row == passed
    out = scan_list_mod._gate_cbom_tile([object()], SimpleNamespace(rows=[]), {"card_data": dict(given)},
                                        scan.scan_data["results"])["card_data"]
    assert out.pop("risk_posture_scope")["targets"] == 1  # what the tile read (one scan)
    assert out == passed
    for got in (row, out):
        assert not (got[S] == "scored" and _sg(got) == (0, "A") and given[S] != "scored")


def test_the_cbom_gate_computes_only_without_500s_fields():
    scan = _cbom([_crypto("Critical", 1)])
    row = items._cbom_gate(scan, {"title": "x"}, scan.scan_data["results"])
    assert _sg(row) == (70, "F") and row[S] == "scored"
    # #500's posture without a status: kept, and called what it is
    p500 = {"score": 4, "grade": "A", "label": "Low risk"}
    assert items._cbom_gate(scan, {P: dict(p500)}, [])[S] == "scored"
    assert items._cbom_gate(scan, {P: None}, [])[S] == "not_scored"  # never a computed 0 · A under a null posture


# ------------------------------------------------------------------------------------------------- 3. Board Report
def _board_and_tile(rows):
    from backend.utilities.cbom_sources import reconciliation as RECON
    from backend.utilities.cbom_sources.collections_view import SourcesResult
    from backend.utilities.pdf import cbom_board_report_pdf as board

    scan = _cbom(rows)
    tile = scan_list_mod.generate_cbom_dashboard_data([scan], team_id=scan.team_id)["card_data"]
    view = RECON.team_view(scan.team_id, [scan], SourcesResult(), None)
    return board.posture_grade(view), tile, items.return_cbom_list_item(scan)


TEST_HIGHS = [_crypto("High", i, code_context="test", file_path=f"tests/t{i}.py", location=f"tests/t{i}.py")
              for i in range(6)]
# an unconfirmed MD5 setting as the engine stores it (#500): a Low row, High if a crypto call were proven to read it
UNCONFIRMED_MD5 = [_crypto("Low", 50, config_status="unconfirmed", unverified_severity="high", location="conf/app.yaml")]
# an older unconfirmed row without ``unverified_severity``: counted at its own impact
UNCONFIRMED_OLD = [_crypto("Critical", 51, config_status="unconfirmed", location="conf/old.yaml")]


def test_board_report_test_code_only_team_reads_0_a_as_the_tile():
    """The reviewer's probe: 6 test-code Highs read 0 · A on row, card and tile, 69 · D on the Board Report."""
    grade, tile, row = _board_and_tile(TEST_HIGHS)
    assert (grade.score, grade.grade, grade.status) == (0, "A", "scored")
    assert (grade.score, grade.grade) == _sg(tile) == _sg(row)
    assert grade.excluded_test == 6


def test_board_report_unconfirmed_only_team_reads_its_worst_case_unverified():
    """The reviewer's probe (review 6066887930 of #500): one unconfirmed MD5 is a Low row; its worst case is High, so
    row, tile and Board Report read 50 · D "unverified (worst: High)", never 4 · A from the Low row impact."""
    grade, tile, row = _board_and_tile(UNCONFIRMED_MD5)
    assert (grade.score, grade.grade, grade.status) == (50, "D", "unverified")
    assert grade.band == "High risk (unverified)"
    for got in (tile, row):
        assert _sg(got) == (50, "D") and got[S] == "unverified"
        assert got[U]["kind"] == "unconfirmed_setting" and got[U]["count"] == 1 and got[U]["worst"] == "high"
    assert risk_scale.unverified_note(row[U]) == "unverified: 1 unconfirmed setting (worst: High)"
    old, old_tile, _row = _board_and_tile(UNCONFIRMED_OLD)  # no unverified_severity stored: its impact
    assert (old.score, old.grade, old.status) == _sg(old_tile) + ("unverified",) == (70, "F", "unverified")


def test_board_report_mixed_team_shows_the_confirmed_score_with_a_note():
    grade, tile, row = _board_and_tile([_crypto("Low", 99)] + UNCONFIRMED_MD5 + TEST_HIGHS)
    assert (grade.score, grade.grade, grade.status) == (4, "A", "scored")
    assert grade.note == "unverified: 1 unconfirmed setting (worst: High)"
    for got in (tile, row):
        assert _sg(got) == (4, "A") and got[S] == "scored"
        assert risk_scale.unverified_note(got[U]) == grade.note
        assert got[U]["worst_case"]["score"] == 50  # what the filter and the sort read: 1 Low + 1 High


def test_one_stored_scan_reads_one_score_and_one_note_everywhere(tmp_path):
    """Review 6066887930 of #500: list row, tile, Board Report and (once #500's PDF scores the summary) the scan PDF
    give one score and one note for the same stored scan, whichever PR lands first."""
    rows = [_crypto("Low", 99)] + UNCONFIRMED_MD5 + TEST_HIGHS
    grade, tile, row = _board_and_tile(rows)
    assert (grade.score, grade.grade) == _sg(tile) == _sg(row) == (4, "A")
    assert grade.note == risk_scale.unverified_note(tile[U]) == risk_scale.unverified_note(row[U])
    from backend.utilities.cbom_sources.cbom_metrics import CodeRowSummary

    summary = CodeRowSummary().add_rows(rows)
    if hasattr(summary, "risk"):  # #500 merged: its summary is what the scan PDF and the results card print
        risk = summary.risk
        assert (risk["risk_score"], risk["risk_grade"]) == (4, "A")
        note = risk_scale.unverified_note(risk.get(U) or risk.get("risk_posture", {}).get(U))
        assert note in (None, grade.note)


def _legacy(impact, i, **extra):
    """A row of the old scan format: no ``finding_codes`` (a finding by its stored ``weak`` flag and impact)."""
    row = _crypto(impact, i, **extra)
    del row["finding_codes"]
    return row


# nothing a score can be judged on (review 6108374811 of #505): the Board Report says NOT ASSESSED, and so do the rest
NO_ASSET = []  # the scan inventoried no cryptographic asset (a repository without crypto calls, or one not read)
LEGACY_CLEAN = [{"title": "AES-256-GCM", "algorithm_name": "AES", "algorithm_type": "block-cipher", "impact": "Low",
                 "weak": False, "crypto_strength": "strong", "quantum_safe": True, "location": "src/a.py"}]
LEGACY_WEAK = [_legacy("High", 1), _legacy("High", 2)]
_NOT_ASSESSED = {"no-asset": (NO_ASSET, "no_assets"), "legacy-clean": (LEGACY_CLEAN, "legacy_only"),
                 "legacy-2-weak-highs": (LEGACY_WEAK, "legacy_only")}


@pytest.mark.parametrize("rows", [
    [_crypto("High", 1)], [_crypto("Critical", 1), _crypto("Low", 2)], [_crypto("Medium", i) for i in range(8)],
    TEST_HIGHS, UNCONFIRMED_MD5, UNCONFIRMED_OLD, [_crypto("Low", 99)] + UNCONFIRMED_MD5,
    NO_ASSET, LEGACY_CLEAN, LEGACY_WEAK,
], ids=["1-high", "critical-and-low", "8-mediums", "test-code-only", "unconfirmed-only", "unconfirmed-old-row",
        "low-plus-unconfirmed", "no-asset", "legacy-clean", "legacy-2-weak-highs"])
def test_board_report_equals_the_dashboard_tile(rows, request):
    from backend.utilities.dashboard import cbom_team_rollup as rollup

    grade, tile, row = _board_and_tile(rows)
    case = request.node.callspec.id
    assert grade.assessed == (case not in _NOT_ASSESSED)
    if not grade.assessed:
        # NOT ASSESSED on the Board Report is "Not assessed" on the tile and on the row, with the reason: never the
        # "0 · A Low risk" (or, for two weak Highs in legacy rows, "50 · D") they read before
        code = _NOT_ASSESSED[case][1]
        assert grade.reason == rollup.TEAM_NOT_ASSESSED_REASONS[code] == tile["risk_not_assessed_reason"]
        assert row["risk_not_assessed_reason"] == rollup.SCAN_NOT_ASSESSED_REASONS[code]
        for got in (tile, row):
            assert got[P] is None and got[S] == "not_assessed"
            assert (got["risk_score"], got["risk_grade"], got["risk_label"]) == (None, None, None)  # #500's flat fields
            assert got[U] is None
        return
    assert (grade.score, grade.grade) == _sg(tile) == _sg(row)
    assert grade.status == tile[S]


def test_board_report_prints_the_exclusion_and_the_unverified_mark():
    from backend.utilities.pdf import cbom_board_report_pdf as board
    from backend.utilities.pdf import cbom_deliverable_text as text

    assert "test, fixture or example code" in text.GRADE_EXCLUSION and "unverified" in text.GRADE_EXCLUSION
    src = Path(board.__file__).read_text(encoding="utf-8")
    assert "_para(authored.GRADE_EXCLUSION, styles)" in src  # Appendix A prints it after the grade input
    grade = board.PostureGrade(True, "A", 4, "Low risk", None, 0, 0, 0, 1, 1, status="scored",
                               note="unverified: 1 unconfirmed setting (worst: Critical)")
    assert board.worked_grade_text(grade).endswith(
        "Grade A (Low risk). Not in the score: unverified: 1 unconfirmed setting (worst: Critical).")


# ------------------------------------------------------------------------------------------------- 4. method line
def _summary_text(**kw):
    from backend.utilities.pdf.report_branding import append_executive_summary, get_report_styles

    story: list = []
    append_executive_summary(story, report_key="cbom", overview_rows=[("Scan type", "CBOM")],
                             severity_counts={"High": 1}, styles=get_report_styles(), project_name="x",
                             scan_time="1s", meta_chips=[("Scan type", "CBOM")], **kw)

    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_pdf_branding import _walk_markup

    return " ".join(_walk_markup(story))


def test_the_method_line_is_an_explicit_flag():
    from backend.utilities.pdf.report_branding import CBOM_METHOD_NOTE

    assert "Risk score:" in _summary_text(posture_method=True)
    assert "Risk score:" in _summary_text()  # no function given: the headline is the shared posture
    assert "Risk score:" in _summary_text(risk_score_fn=lambda *c: (50, "D", "High risk"), posture_method=True)
    assert "Risk score:" not in _summary_text(risk_score_fn=lambda *c: (50, "D", "High risk"))
    text = _summary_text(posture_method=True, method_note=CBOM_METHOD_NOTE)
    assert CBOM_METHOD_NOTE.split(";")[0] in text
    assert "test, fixture or example code" in CBOM_METHOD_NOTE and "unverified" in CBOM_METHOD_NOTE


@pytest.mark.parametrize("module", ["cbom_pdf", "cbom_run_pdf"])
def test_the_cbom_scan_and_run_pdfs_ask_for_the_method_line(module):
    src = (Path(__file__).resolve().parents[1] / "utilities" / "pdf" / f"{module}.py").read_text(encoding="utf-8")
    # the run PDF asks for it only when its headline has a number (review of #512, nit: no method under a "—")
    flag = "posture_method=risk_override is None" if module == "cbom_run_pdf" else "posture_method=True"
    assert flag in src and "method_note=CBOM_METHOD_NOTE" in src


def test_the_cbom_scan_pdf_prints_the_method_and_the_exclusion(tmp_path):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_pdf_export_smoke as smoke
    from support.pdf_text import pdf_pages_text

    from backend.utilities.pdf.combined import generate_pdf_for_type, prepare_pdf_export_payload

    out = str(tmp_path / "c.pdf")
    generate_pdf_for_type("cbom", prepare_pdf_export_payload("cbom", smoke._typical_payload("cbom")), out)
    page = " ".join(pdf_pages_text(Path(out).read_bytes())[0].split())
    assert "Risk score: 0 to 100 = 4 x (10 per Critical" in page
    assert "Findings in test, fixture or example code are listed but not scored" in page


_PLAIN_ROWS = {
    "1-high": [_crypto("High", 1)],
    "critical-and-low": [_crypto("Critical", 1), _crypto("Low", 2)],
    "15-highs": [_crypto("High", i) for i in range(15)],
    "8-mediums": [_crypto("Medium", i) for i in range(8)],
}
# rows only #500's engine writes (``code_context: test``, ``config_status: unconfirmed``): the scan PDF scores them
# as the row does once #500's summary is on the tree; dev's engine never stores one
_D3_ROWS = {
    "test-code-only": TEST_HIGHS,
    "unconfirmed-only": UNCONFIRMED_MD5,
    "unconfirmed-old-row": UNCONFIRMED_OLD,
    "low-plus-unconfirmed": [_crypto("Low", 99)] + UNCONFIRMED_MD5,
    "high-plus-unconfirmed-plus-test": [_crypto("High", 98)] + UNCONFIRMED_MD5 + TEST_HIGHS,
}


@pytest.mark.parametrize("case", [*_PLAIN_ROWS, *_D3_ROWS, *_NOT_ASSESSED])
def test_the_cbom_scan_pdf_headline_is_the_rows_score(case, tmp_path):
    """Rule P: the scan PDF's headline (grade, score, words) is the list row's, the tile's and the Board Report's for
    the same stored rows, an "unverified" score marked so on each; and "Not assessed" with the reason, no grade
    letter and no band word, where the Board Report says NOT ASSESSED (review 6108374811 of #505)."""
    import re

    from support.pdf_text import pdf_pages_text

    from backend.utilities.cbom_sources.cbom_metrics import CodeRowSummary
    from backend.utilities.pdf.combined import generate_pdf_for_type, prepare_pdf_export_payload

    rows = [dict(r) for r in {**_PLAIN_ROWS, **_D3_ROWS, **{k: v[0] for k, v in _NOT_ASSESSED.items()}}[case]]
    if case in _D3_ROWS and not hasattr(CodeRowSummary().add_rows([]), "risk"):
        pytest.skip("the scan PDF scores test-code and unconfirmed rows by #500's summary (not on this tree)")
    grade, tile, row = _board_and_tile(rows)
    out = str(tmp_path / "c.pdf")
    payload = {"results": [dict(r) for r in rows], "duration_of_scan": 1.0}
    generate_pdf_for_type("cbom", prepare_pdf_export_payload("cbom", payload), out)
    page = pdf_pages_text(Path(out).read_bytes())[0]
    if case in _NOT_ASSESSED:
        assert not grade.assessed and row[S] == tile[S] == "not_assessed"
        flat = " ".join(page.split())
        card = re.search(r"\nRisk score\nNot assessed\n(.+?)\nTotal Issues\n", page, re.DOTALL)
        assert card, page[:700]
        assert " ".join(card.group(1).split()) == row["risk_not_assessed_reason"]
        # no grade letter above the card, no number, no band word, no method of a score that is not there
        assert not re.search(r"\n[A-F]\nRisk score\n", page) and not re.search(r"\nRisk score\n\d+\n", page)
        assert not re.search(r"(Low|Moderate|Elevated|High|Critical) risk", flat)
        assert f"Risk score: Not assessed. {row['risk_not_assessed_reason']}" in flat
        assert "0 to 100 = 4 x" not in flat
        return
    # the band words wrap inside the card ("Critical risk (unverified)" takes two lines: review 6112258694)
    head = re.search(r"\n(\S+)\nRisk score\n(\d+)\n(.+?)\nTotal Issues\n", page, re.DOTALL)
    assert head, page[:600]
    letter, score, words = head.group(1), int(head.group(2)), " ".join(head.group(3).split())
    assert (score, letter) == _sg(row) == _sg(tile) == (grade.score, grade.grade)
    assert words == grade.band  # "High risk", or "High risk (unverified)" when unconfirmed settings are all there is
    assert words.endswith("(unverified)") == (row[S] == "unverified") == (tile[S] == "unverified")


# ------------------------------------------------------------------------------------------------- 5. legacy LLM
def test_a_legacy_custom_llm_scan_groups_by_its_model_name():
    k = risk_rollup.target_key

    def llm(sid, **meta):
        return SimpleNamespace(id=sid, scan_metadata=meta, scan_data={}, created_at=T0)

    a, b = llm(1, model_type="custom", model_name="chat"), llm(2, model_type="custom", model_name="Chat")
    assert k("llm", a) == k("llm", b) == ("model", "custom", "chat")
    with_endpoint = llm(3, model_type="custom", model_name="chat", model_uri="https://ml.acme.test/v1")
    assert k("llm", with_endpoint) != k("llm", a)


# ------------------------------------------------------------------------------------------------- 6. run PDF
def _run_pdf_page(posture):
    from support.pdf_text import pdf_pages_text

    from backend.utilities.pdf.cbom_run_pdf import build_run_pdf

    raw = build_run_pdf(
        run={"id": 9, "status": "done", "created_at": "2026-11-14T09:00:00Z", "finished_at": "2026-11-14T09:05:00Z",
             "last_updated": "2026-11-14T09:05:00Z"},
        sources=[{"id": 1, "name": "edge", "kind": "tls_endpoint"}], posture=posture, heatmap={}, head={},
        findings=[], vex_states={}, provenance=[], at=dt.datetime(2026, 11, 14, 9, 5, tzinfo=dt.timezone.utc),
        as_of_note=None, findings_cap=100, export_cap=100, cbom_sha256="0" * 64)
    return pdf_pages_text(raw)[0]


def test_the_run_pdf_headline_says_not_assessed_for_a_run_that_inventoried_nothing():
    """A finished Sources run with no asset: "Not assessed" and why, never "A · 0 · Low risk"."""
    import re

    page = _run_pdf_page({"assets": 0, "impacts": {"critical": 0, "high": 0, "medium": 0, "low": 0}})
    card = re.search(r"\nRisk score\nNot assessed\n(.+?)\nTotal Issues\n", page, re.DOTALL)
    assert card, page[:700]
    assert " ".join(card.group(1).split()) == "The run inventoried no cryptographic assets."
    assert not re.search(r"\n[A-F]\nRisk score\n", page) and "Low risk" not in page


@pytest.mark.parametrize("posture,want", [
    ({"assets": 4, "impacts": {"critical": 0, "high": 0, "medium": 0, "low": 0}}, ("A", "0", "Low risk")),  # clean
    ({"assets": 4, "impacts": {"critical": 0, "high": 1, "medium": 0, "low": 0}}, ("D", "50", "High risk")),
    ({"assets": 0, "impacts": {"critical": 1, "high": 0, "medium": 0, "low": 0}}, ("F", "70", "Critical risk")),
])
def test_the_run_pdf_headline_keeps_its_score_when_something_was_judged(posture, want):
    import re

    head = re.search(r"\n(\S+)\nRisk score\n(\d+)\n([^\n]+)\nTotal Issues\n", _run_pdf_page(posture))
    assert head and head.groups() == want
