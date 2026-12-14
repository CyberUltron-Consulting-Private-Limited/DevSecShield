"""No table cell taller than a page: large AI BOM, CBOM and SBOM reports still build.

On dev 34e4323fa the AI BOM PDF of a repo with about 19 or more AI sub-projects stopped with a reportlab
``LayoutError``: the "What this AI BOM counts" table put the list of model calls whose model is not identified (one
per sub-project, up to 20) in one 1.5 inch cell, about 780 pt high, and a table row cannot split across pages (the
frame is 672 pt). The fix bounds every text row of the shared tables (``report_branding.bound_row_heights``): a row
whose text would be taller than ``MAX_ROW_HEIGHT`` is split into continuation rows under the repeated header, so the
table continues across pages and no text is lost.

Run (repo root): PYTHONPATH=. backend/.venv/bin/python -m pytest backend/tests/test_pdf_tall_cell.py -q
"""
from __future__ import annotations

import io
import pathlib

import pytest
from reportlab.platypus import Paragraph, Table

from backend.utilities.pdf.ai_bom_pdf import _bom_scope_rows
from backend.utilities.pdf.ai_bom_pdf import generate_pdf as aibom_pdf
from backend.utilities.pdf.report_branding import get_report_styles

SIZES = (19, 40, 200)
#: the frame of a report page: letter, 56 pt top and 52 pt bottom margins
FRAME_HEIGHT = 792 - 56 - 52


def _text(path: pathlib.Path) -> str:
    pypdf = pytest.importorskip("pypdf")
    reader = pypdf.PdfReader(io.BytesIO(path.read_bytes()))
    return " ".join(" ".join(page.extract_text() or "" for page in reader.pages).split())


def aibom_payload(n: int) -> dict:
    """An engine-shaped AI BOM of a repo with ``n`` AI sub-projects: each makes a LangChain and an OpenAI call whose
    model comes from configuration (the engine lists at most 20 such calls in ``aibom:model_unnamed_detail``), one
    notebook per sub-project is not valid JSON."""
    results, comps = [], []
    for i in range(n):
        path = f"services/ai_sub_project_{i:03d}/src/inference/app.py"
        results.append({"component_name": f"gpt-4o-sub{i}", "component_type": "external_provider", "impact": "medium",
                        "title": f"Model call in {path}", "location": f"{path}:4", "snippet": "llm = ChatOpenAI()"})
        comps.append({"type": "machine-learning-model", "name": f"ChatOpenAI default ({i})",
                      "properties": [{"name": "model:identified", "value": "false"}]})
    calls = [f"{call} in services/ai_sub_project_{i:03d}/src/inference/app.py"
             for i in range(n) for call in ("ChatOpenAI()", "OpenAI create(model=CFG[...])")]
    props = {
        "aibom:model_unnamed_calls": str(len(calls)),
        "aibom:model_unnamed_library": "langchain (version not pinned); openai (version not pinned)",
        "aibom:model_unnamed_detail": "; ".join(calls[:20]),
        "aibom:notebooks_unreadable": ", ".join(f"services/ai_sub_project_{i:03d}/notebooks/eval.ipynb"
                                                for i in range(n)),
    }
    return {"results": results, "ai_bom_json": {
        "components": comps, "services": [],
        "metadata": {"properties": [{"name": k, "value": v} for k, v in props.items()]}}}


@pytest.mark.parametrize("n", SIZES)
def test_aibom_pdf_builds_for_many_sub_projects(tmp_path, n):
    from backend.utilities.pdf.ai_bom_pdf import SCOPE_LIST_SHOWN

    out = tmp_path / f"aibom-{n}.pdf"
    aibom_pdf(aibom_payload(n), str(out))  # dev: LayoutError ("MEASURE" cell taller than the 672 pt frame)
    text = _text(out)
    rows = dict(_bom_scope_rows(aibom_payload(n)))
    # Rule P: the numbers printed are the numbers the BOM states, unchanged by the split
    assert f"Models {n} ({n} in use (0 identified, {n} not identified))" in text
    assert rows["Model calls whose model is not identified (library default or configuration)"].startswith(
        f"{2 * n} (langchain")
    # every model call the BOM names is listed, one per row; the calls it only counted are counted
    for i in range(10):
        assert f"- ChatOpenAI() in services/ai_sub_project_{i:03d}/src/inference/app.py" in text
    assert f"+{2 * n - 20} more (the AI BOM names the first 20)" in text
    # the notebooks: one per row, at most SCOPE_LIST_SHOWN, the rest counted with where to find them
    shown = min(n, SCOPE_LIST_SHOWN)
    for i in range(shown):
        assert f"- services/ai_sub_project_{i:03d}/notebooks/eval.ipynb" in text
    assert f"services/ai_sub_project_{shown:03d}/notebooks" not in text
    if n > shown:
        assert (f"+{n - shown} more (see the AI BOM JSON, metadata property aibom:notebooks_unreadable)"
                in text)
    assert f"Notebooks read as raw text (not valid notebooks) {n}, listed below" in text


def test_short_lists_stay_in_their_value_cell():
    from backend.utilities.pdf.ai_bom_pdf import _scope_table_rows

    payload = aibom_payload(1)  # two model calls, one notebook: printed as before
    rows = _scope_table_rows(payload, _bom_scope_rows(payload), get_report_styles())
    assert [r for r in rows if not isinstance(r[0], str)] == []
    assert dict(rows)["Notebooks read as raw text (not valid notebooks)"] == (
        "services/ai_sub_project_000/notebooks/eval.ipynb")


def test_bound_row_heights_splits_only_tall_rows():
    from backend.utilities.pdf.report_branding import MAX_ROW_HEIGHT, bound_row_heights, get_report_styles

    styles = get_report_styles()
    short = [Paragraph("Models in use", styles["table_cell"]), Paragraph("3", styles["table_cell"])]
    tall = [Paragraph("Notebooks", styles["table_cell"]),
            Paragraph(", ".join(f"nb_{i}.ipynb" for i in range(400)), styles["table_cell"])]
    out = bound_row_heights([short, tall], [4.0 * 72, 1.5 * 72], h_pad=8, v_pad=7)
    assert out[0] is short  # a row that fits is passed through as it is
    assert len(out) > 3
    for row in out:
        for cell, width in zip(row, (4.0 * 72, 1.5 * 72)):
            if isinstance(cell, Paragraph):
                assert cell.wrap(width - 16, 1e6)[1] + 14 <= MAX_ROW_HEIGHT
    assert MAX_ROW_HEIGHT < FRAME_HEIGHT / 2
    table = Table(out, colWidths=[4.0 * 72, 1.5 * 72])
    assert table.wrap(5.5 * 72, FRAME_HEIGHT)[1] > FRAME_HEIGHT  # taller than a page as a whole: it splits by rows
    assert len(table.split(5.5 * 72, FRAME_HEIGHT)) == 2


# ------------------------------------------------------------------------------ the other builders, extreme sizes
def _inflate(value, n, key=None):
    """Every free-text field ``n`` times longer ("text item0; text item1; ...") and every list of strings ``n``
    items long: a finding description, a fix, a location, a CWE / CVE list, a project name."""
    keep = {"impact", "severity", "issue_severity", "asset_type", "algorithm_type", "crypto_strength", "type",
            "primitive", "quantum_safe", "quantum_vulnerable", "weak", "confidence", "category", "verdict", "name"}
    if isinstance(value, dict):
        return {k: _inflate(v, n, k) for k, v in value.items()}
    if isinstance(value, list):
        if value and all(isinstance(i, str) for i in value):
            return [f"{value[0]}-{i}" for i in range(n)]
        return [_inflate(i, n) for i in value]
    if isinstance(value, str) and key not in keep and len(value) > 3:
        return "; ".join(f"{value} item{i}" for i in range(n))
    return value


#: the payload shape whose findings survive ``prepare_pdf_export_payload`` for each builder: the smoke "typical"
#: payload of sbom_sca, mcp and llm is reduced to "0 issues" by it (review 6131653658 m2), so those three use the
#: shape the Celery worker stores (``_worker_persist_payload``), whose findings are drawn
_WORKER_SHAPED = ("sbom_sca", "mcp", "llm")
#: a finding title each builder prints, before inflation (``_inflate`` makes it "<title> item0; <title> item1; ...")
_TITLE = {"cbom": "3DES-CBC", "sbom_sca": "ReDoS in lodash-es", "sast": "SQL injection",
          "dast": "Reflected XSS", "iac": "Public S3 bucket", "mcp": "Tool exposes secrets",
          "llm": "Malware Evasion vulnerability", "ai_bom": "openai_api_key"}


def huge_payload(scan_type: str, n: int = 200) -> dict:
    import copy

    import test_pdf_export_smoke as smoke

    shape = smoke._worker_persist_payload if scan_type in _WORKER_SHAPED else smoke._typical_payload
    return _inflate(copy.deepcopy(shape(scan_type)), n)


@pytest.mark.parametrize("scan_type", ("cbom", "sbom_sca", "sast", "dast", "iac", "mcp", "llm", "ai_bom"))
def test_code_lane_pdf_builds_with_huge_fields(tmp_path, scan_type):
    """dev 34e4323fa: LayoutError for every builder (a finding card, a catalog panel or the masthead taller than a
    page). A finding is drawn: its inflated title is in the text, first and last item, so the case tests a card."""
    from backend.utilities.pdf.combined import generate_pdf_for_type, prepare_pdf_export_payload

    out = tmp_path / f"{scan_type}.pdf"
    generate_pdf_for_type(scan_type, prepare_pdf_export_payload(scan_type, huge_payload(scan_type)), str(out))
    assert out.read_bytes()[:5] == b"%PDF-"
    text = _text(out)
    assert "0 issues" not in text
    flat = "".join(text.split())
    title = "".join(_TITLE[scan_type].split())
    if scan_type in ("cbom", "ai_bom"):  # the title is a kept field (a component name), printed as it is
        assert title in flat, scan_type
    else:
        assert f"{title}item0;" in flat and f"{title}item199" in flat, scan_type


def test_sources_run_pdf_builds_with_200_sources():
    """dev: LayoutError, the run identity's "Sources" cell (every source name) 1060 pt high."""
    import datetime as dt

    from backend.utilities.pdf.cbom_run_pdf import build_run_pdf

    n = 200
    sources = [{"id": i, "name": f"prod-edge-load-balancer-{i:04d}.bank.example", "kind": "tls_endpoint"}
               for i in range(n)]
    posture = {"assets": n, "impacts": {"critical": 1, "high": n, "medium": 0, "low": 0}, "pqc_readiness_pct": 12.5,
               "compliance": [{"framework": "RBI", "clauses": [{"id": "Annex 1", "text": "Use strong crypto " * n,
                                                                "assets": n,
                                                                "codes": [f"WEAK_ALGORITHM_{i}" for i in range(n)]}]}],
               "top_risks": [{"score": 9, "impact": "high", "finding": "RSA-1024 " * n, "location": "/etc/ssl/" * n,
                              "exposure": "internet", "criticality": "high"}]}
    findings = [{"impact": "high", "finding": "weak " * n, "name": "x", "type": "algorithm", "location": "/srv/" * n}
                for _ in range(50)]
    raw = build_run_pdf(
        run={"id": 9, "status": "done", "created_at": "2026-11-14T09:00:00Z", "finished_at": "2026-11-14T09:05:00Z",
             "last_updated": "2026-11-14T09:05:00Z"},
        sources=sources, posture=posture, heatmap={}, head={}, findings=findings, vex_states={}, provenance=[],
        at=dt.datetime(2026, 11, 14, 9, 5, tzinfo=dt.timezone.utc), as_of_note=None, findings_cap=100,
        export_cap=100, cbom_sha256="0" * 64)
    text = " ".join(_text_bytes(raw).split())
    # the posture numbers are printed as the run API gives them (Rule P)
    assert "FINDINGS 201" in text and "Total Issues 201 1 C · 200 H · 0 M · 0 L" in text
    flat = "".join(text.split())
    assert all(f"prod-edge-load-balancer-{i:04d}.bank.example" in flat for i in range(n))  # every source, none lost


def _text_bytes(raw: bytes) -> str:
    pypdf = pytest.importorskip("pypdf")
    reader = pypdf.PdfReader(io.BytesIO(raw))
    return " ".join(page.extract_text() or "" for page in reader.pages)


def test_board_report_and_deliverables_build_for_200_repositories():
    """The CBOM deliverables (Board Report included) over 200 repositories with long titles, locations, six finding
    codes per finding and 200 failing requirements: their ``dense_table`` already bounds every cell; this keeps it."""
    import test_cbom_deliverable_board_report as board

    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    codes = ["WEAK_ALGORITHM", "QUANTUM_VULNERABLE", "SHORT_KEY", "DEPRECATED_PROTOCOL", "HARDCODED_KEY"]
    scans = []
    for s in range(200):
        rows = [board._row(f"RSA-1024 in service {s} module {i} " + "legacy " * 20, impact="High", codes=codes,
                           location=f"services/team_{s:03d}/" + "nested/" * 30 + f"crypto_{i}.py",
                           quantum_vulnerable=True, quantum_safe=False, key_size="1024") for i in range(3)]
        scans.append(board.synth(s + 1, board.full_blob(rows, (), {f"KM-{k}": "fail" for k in range(200)}),
                                 title="repository-" + "x" * 200 + str(s)))
    view = board.run_fold(scans)
    for slug, spec in DELIVERABLES.items():
        assert spec.build(view)[:5] == b"%PDF-", slug


def _panels(monkeypatch) -> list:
    """(title, meta, panel) of every catalog panel append_findings_catalog draws."""
    from backend.utilities.pdf import report_branding

    drawn: list = []
    real = report_branding.panel_wrap

    def spy(title, meta, body, *, styles):
        panel = real(title, meta, body, styles=styles)
        drawn.append((title, meta, panel))
        return panel

    monkeypatch.setattr(report_branding, "panel_wrap", spy)
    return drawn


def test_catalog_panels_never_exceed_a_page_and_keep_their_numbers(monkeypatch):
    from backend.utilities.pdf.report_branding import BLOCK_MAX_HEIGHT, append_findings_catalog

    drawn = _panels(monkeypatch)
    styles = get_report_styles()
    rows = [[str(i), "High", Paragraph(f"finding {i} " + ("long title " * 300 if i == 5 else ""),
                                       styles["table_cell"]), f"app/{i}.py"] for i in range(1, 41)]
    story: list = []
    append_findings_catalog(story, catalog_rows=rows, styles=styles)
    assert len(drawn) > 3
    assert all(p.wrap(7.1 * 72, 1e6)[1] <= BLOCK_MAX_HEIGHT for _t, _m, p in drawn)
    metas = [m for _t, m, _p in drawn]
    assert metas[0] == "40 issues"
    # finding 5's title spans panels; the numbers say which findings each panel shows, ending at 40
    assert metas[-1].endswith("–40 of 40")
    assert any(m.startswith("5–") for m in metas[1:])


def test_short_catalog_keeps_its_18_row_panels(monkeypatch):
    from backend.utilities.pdf.report_branding import append_findings_catalog

    drawn = _panels(monkeypatch)
    styles = get_report_styles()
    story: list = []
    append_findings_catalog(story, catalog_rows=[[str(i), "Low", f"finding {i}", "app.py"] for i in range(1, 41)],
                            styles=styles)
    metas = [m for _t, m, _p in drawn]
    assert metas == ["40 issues", "19–36 of 40", "37–40 of 40"]  # as before the fix


def test_height_bound_is_never_below_the_wrapped_height():
    """Review 6131653658 m3: cells and cards that surely fit are no longer wrapped once more to be measured; the bound
    that decides it must never be below the real height (else a too-tall row or card would slip through)."""
    import random

    from reportlab.platypus import Preformatted, Spacer

    from backend.utilities.pdf.report_branding import (
        build_finding_section,
        card_shell,
        fits_within,
        height_bound,
        padded_block,
    )

    rng = random.Random(6131653658)
    styles = get_report_styles()
    words = ["a", "SQL", "injection", "WWWWWWWWWW", "/srv/app/very/long/path/" * 6, "x" * 300, "—", "café", "&amp;"]
    checked = 0
    for _ in range(600):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(0, 120)))
        if rng.random() < 0.3:
            text = text.replace(" a ", " <b>a</b> ").replace(" SQL ", " SQL<br/>")
        style = styles[rng.choice(["body", "table_cell", "mono_cell", "finding_title", "table_label", "muted"])]
        para = Paragraph(text, style)
        width = rng.uniform(30, 520)
        bounds = [height_bound(para, width, exact=exact) for exact in (False, True)]  # before wrap() splits frags
        height = para.wrap(width, 1e7)[1]
        for exact, bound in zip((False, True), bounds):
            if bound is not None:
                assert bound + 1e-6 >= height, (text[:80], width, exact)
                checked += 1
    assert checked == 1200
    blocks = [Paragraph("Title", styles["finding_title"]), Spacer(1, 6), Preformatted("x = 1\n" * 14, styles["code"]),
              Paragraph("words " * 300, styles["body"])]
    card = card_shell(padded_block(blocks, pad=12))
    assert height_bound(card, 7.1 * 72) >= card.wrap(7.1 * 72, 1e7)[1]
    # a typical card is not measured by wrapping; a card with a 20 KB description still is, and is laid out open
    small = build_finding_section(index=1, title="SQL injection", severity="High", detail_rows=[("File", "app.py:42")],
                                  description="Unparameterized query", recommended_fix="Use parameters")
    assert fits_within(small._content[0], 7.1 * 72, 600)
    big = build_finding_section(index=1, title="SQL injection", severity="High", detail_rows=[("File", "app.py:42")],
                                description="word " * 4000)
    assert len(big._content) > 3  # the open layout (rule, spacer, blocks...), not one card


def test_more_line_claims_only_what_the_ai_bom_json_names():
    """Review 6131653658 n1: 30 calls named, 400 counted. The JSON names 30: the line must not send the reader there
    for 375 of them."""
    from backend.utilities.pdf.ai_bom_pdf import SCOPE_LIST_SHOWN, UNNAMED_CALLS_LABEL, _scope_table_rows

    payload = aibom_payload(1)
    props = payload["ai_bom_json"]["metadata"]["properties"]
    for prop in props:
        if prop["name"] == "aibom:model_unnamed_detail":
            prop["value"] = "; ".join(f"ChatOpenAI() in svc_{i}/app.py" for i in range(30))
        if prop["name"] == "aibom:model_unnamed_calls":
            prop["value"] = "400"
    rows = _scope_table_rows(payload, _bom_scope_rows(payload), get_report_styles())
    notes = [r[0].text for r in rows if isinstance(r[0], Paragraph) and r[0].text.startswith("+")]
    assert notes == [f"+{400 - SCOPE_LIST_SHOWN} more; the AI BOM names the first 30 "
                     "(metadata property aibom:model_unnamed_detail)"]
    assert any(isinstance(r[0], str) and r[0] == UNNAMED_CALLS_LABEL for r in rows)


def test_a_notebook_path_with_a_comma_is_one_notebook():
    """Review 6131653658 n4: "eval, v2.ipynb" was counted as two notebooks."""
    from backend.utilities.pdf.ai_bom_pdf import notebook_paths

    assert notebook_paths("a/eval, v2.ipynb, b/x.ipynb") == ["a/eval, v2.ipynb", "b/x.ipynb"]
    assert notebook_paths("a.ipynb, b.IPYNB") == ["a.ipynb", "b.IPYNB"]
    assert notebook_paths("x, y") == ["x", "y"]  # not notebook paths: split as before
    payload = aibom_payload(1)
    for prop in payload["ai_bom_json"]["metadata"]["properties"]:
        if prop["name"] == "aibom:notebooks_unreadable":
            prop["value"] = ", ".join([f"n/eval, run {i}.ipynb" for i in range(4)])
    rows = dict((r[0], r[1]) for r in _bom_scope_rows(payload))
    from backend.utilities.pdf.ai_bom_pdf import NOTEBOOKS_LABEL, _scope_lists

    assert _scope_lists(payload)[NOTEBOOKS_LABEL][2] == "4, listed below"
    assert NOTEBOOKS_LABEL in rows
