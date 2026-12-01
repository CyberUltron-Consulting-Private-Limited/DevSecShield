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

from backend.utilities.pdf.ai_bom_pdf import SCOPE_LIST_SHOWN, _bom_scope_rows, _scope_table_rows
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
    out = tmp_path / f"aibom-{n}.pdf"
    aibom_pdf(aibom_payload(n), str(out))  # dev: LayoutError ("MEASURE" cell taller than the 672 pt frame)
    text = _text(out)
    rows = dict(_bom_scope_rows(aibom_payload(n)))
    # Rule P: the numbers printed are the numbers the BOM states, unchanged by the split
    assert f"Models in use {n} (0 identified, {n} not identified)" in text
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
