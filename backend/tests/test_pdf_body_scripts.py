"""Indian and CJK scripts in the body of every PDF report: finding cards, catalog rows, key/value cells.

Scan data is not limited to Windows-1252: a finding title, a description, a file path or a fix can carry Hindi,
Marathi, Tamil, Bengali or Chinese/Japanese text (an Indian bank's code comments, resource names, translated
advisories). Before this, only the masthead title and "Prepared for" were drawn with the vendored Noto fonts
(``report_fonts.unicode_paragraph``); every other Paragraph used Helvetica/Courier (WinAnsi), so that text printed as
empty boxes (ReportLab's ZapfDingbats ``■``, which also copies as ``■``; the severity legend's squares are real ``■``
characters, so the tests assert the typed text itself). ``report_fonts.localize_paragraph`` now gives
each run of characters the report font cannot draw the Noto face of its script, shaped with HarfBuzz, in every
Paragraph a report builds; Windows-1252 text keeps Helvetica, unchanged byte for byte.

Each case below extracts the PDF with pdftotext (poppler, as CI installs it; exact code point for code point, as in
``test_report_fonts``) and asserts the typed text in the finding card (title, description, fix), the catalog row and
a key/value cell. Visual check: ``pdftoppm`` renders of the same PDFs, looked at by hand (PR description).
"""
from __future__ import annotations

import copy
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS / "fixtures"))

import test_pdf_export_smoke as smoke  # noqa: E402

from backend.utilities.pdf.combined import generate_pdf_for_type, prepare_pdf_export_payload  # noqa: E402

needs_shaping = pytest.mark.skipif(
    shutil.which("pdftotext") is None or importlib.util.find_spec("uharfbuzz") is None,
    reason="pdftotext (poppler-utils) or uharfbuzz not installed")

HINDI = "भुगतान सेवा की कुंजी"  # conjunct-free but with matras, a reordered-looking ि is avoided here (see FIX)
MARATHI = "प्रमाणपत्र बदला आणि क्षेत्र तपासा"  # conjuncts प्र, क्ष, त्र
TAMIL = "கடவுச்சொல் சேமிப்பு"  # two-part vowel ொ, pre-base ே
BENGALI = "নিরাপত্তা ত্রুটি"  # pre-base ি, conjunct ত্ত and ত্র
CHINESE = "密钥泄露"
JAPANESE = "パスワード管理"

TITLE = f"Hardcoded key in {HINDI}"
DESCRIPTION = f"The key leaks through {TAMIL} and {BENGALI} logs ({CHINESE}, {JAPANESE})."
FIX = f"Rotate it: {MARATHI}"
LOCATION = f"src/支付/{BENGALI.split()[0]}.py"
SCRIPTS = (HINDI, MARATHI, TAMIL, BENGALI, CHINESE, JAPANESE)

_WORKER_SHAPED = ("sbom_sca", "mcp", "llm", "cbom", "ai_bom")
_TITLE_KEYS = ("title", "issue_text", "algorithm_name", "component_name")


def _first_finding(value):
    if isinstance(value, dict):
        if "impact" in value and any(k in value for k in _TITLE_KEYS) and not value.get("inventory_only"):
            return value
        children = value.values()
    elif isinstance(value, list):
        children = value
    else:
        return None
    for child in children:
        found = _first_finding(child)
        if found is not None:
            return found
    return None


def payload(scan_type: str):
    shape = smoke._worker_persist_payload if scan_type in _WORKER_SHAPED else smoke._typical_payload
    data = copy.deepcopy(shape(scan_type))
    finding = _first_finding(data)
    assert finding is not None, scan_type
    for key in _TITLE_KEYS:
        if key in finding:
            finding[key] = TITLE
    finding["description"] = DESCRIPTION
    finding["suggested_fix"] = FIX
    for key in ("location", "url"):
        if key in finding:
            finding[key] = LOCATION if key == "location" else f"https://example.test/{CHINESE}"
    return data


def pdftotext(path: Path) -> str:
    out = subprocess.run(["pdftotext", "-enc", "UTF-8", str(path), "-"], capture_output=True, check=True, timeout=120)
    return " ".join(out.stdout.decode("utf-8").split())


def build(tmp_path: Path, scan_type: str) -> tuple[Path, str]:
    out = tmp_path / f"{scan_type}-scripts.pdf"
    generate_pdf_for_type(scan_type, prepare_pdf_export_payload(scan_type, payload(scan_type)), str(out))
    return out, pdftotext(out)


@needs_shaping
@pytest.mark.parametrize("scan_type", smoke._SCAN_TYPES)
def test_non_latin_finding_text_prints_and_copies_as_typed(tmp_path, scan_type):
    """dev and #521: every non-Latin character below printed as ■ (Helvetica cannot draw it)."""
    _path, text = build(tmp_path, scan_type)
    # the card: title (and the catalog row: the title is printed there too, so it appears at least twice)
    assert text.count(TITLE) >= 2, (scan_type, text[:3000])
    assert DESCRIPTION in text, scan_type
    assert FIX in text, scan_type
    for sample in SCRIPTS:
        assert sample in text, (scan_type, sample)


@needs_shaping
@pytest.mark.parametrize("scan_type", ("sast", "iac", "cbom", "ai_bom"))
def test_non_latin_location_prints_in_the_catalog_row_and_the_key_value_cell(tmp_path, scan_type):
    _path, text = build(tmp_path, scan_type)
    assert text.count(LOCATION) >= 2, (scan_type, text[:3000])  # catalog "Location" and the card's key/value row


@needs_shaping
def test_key_value_and_catalog_cells_directly(tmp_path):
    """The shared helpers every builder uses: a key/value value, a key/value label and a catalog row."""
    from reportlab.platypus import SimpleDocTemplate

    from backend.utilities.pdf.report_branding import append_findings_catalog, get_report_styles, key_value_table

    styles = get_report_styles()
    story: list = [key_value_table([(f"Owner {CHINESE}", f"{TAMIL} team"), ("Branch", f"{HINDI} / main")],
                                   styles=styles)]
    append_findings_catalog(story, catalog_rows=[["1", "High", f"{BENGALI} weak cipher", f"lib/{JAPANESE}.c"]],
                            styles=styles)
    out = tmp_path / "cells.pdf"
    SimpleDocTemplate(str(out)).build(story)
    text = pdftotext(out)
    for expected in (f"Owner {CHINESE}", f"{TAMIL} team", f"{HINDI} / main", f"{BENGALI} weak cipher",
                     f"lib/{JAPANESE}.c"):
        assert expected in text, (expected, text)
    assert "■" not in text  # nothing else on this page draws a box


def test_latin_paragraphs_are_left_exactly_as_they_were():
    """Windows-1252 text keeps the report's own fonts and ReportLab's own code path (no shaping)."""
    from reportlab.platypus import Paragraph

    from backend.utilities.pdf.report_branding import get_report_styles

    style = get_report_styles()["body"]
    para = Paragraph("Société Générale – “Zürich” € <b>bold</b> &amp; x", style)
    assert para.style is style
    assert {f.fontName for f in para.frags} <= {"Helvetica", "Helvetica-Bold"}


@needs_shaping
def test_a_long_cjk_run_with_no_spaces_wraps_inside_its_cell(tmp_path):
    """CJK has no spaces: a long run still wraps by character inside the column, nothing lost."""
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    from backend.utilities.pdf.report_branding import get_report_styles

    text = (CHINESE + "数据库连接字符串") * 60
    para = Paragraph(text, get_report_styles()["body"])
    _width, height = para.wrap(300, 10_000)
    assert height > 100  # many lines, not one line running off the page
    out = tmp_path / "cjk.pdf"
    SimpleDocTemplate(str(out)).build([Paragraph(text, get_report_styles()["body"])])
    assert "".join(pdftotext(out).split()) == text


def _forms(script: str) -> list[str]:
    """Every consonant with every dependent vowel sign, and the virama conjuncts of the first twelve consonants with
    every consonant, of an Indian script's block (NFC, as text is stored)."""
    import unicodedata

    from backend.utilities.pdf import report_fonts as RF

    low, high = RF.BODY_SCRIPTS[script][0][0]
    chars = [chr(c) for c in range(low, high + 1) if unicodedata.category(chr(c)) != "Cn"]
    consonants = [c for c in chars if unicodedata.category(c) == "Lo" and "LETTER" in unicodedata.name(c, "")
                  and "VOWEL" not in unicodedata.name(c, "")]
    signs = [c for c in chars if unicodedata.category(c) in ("Mn", "Mc") and "VOWEL SIGN" in unicodedata.name(c, "")]
    virama = [c for c in chars if "VIRAMA" in unicodedata.name(c, "") or "PULLI" in unicodedata.name(c, "")]
    words = [k + s for k in consonants for s in signs]
    words += [a + virama[0] + b for a in consonants[:12] for b in consonants] if virama else []
    return [unicodedata.normalize("NFC", w) for w in words]


@needs_shaping
@pytest.mark.parametrize("script", ["devanagari", "bengali", "gurmukhi", "gujarati", "oriya", "tamil", "telugu",
                                    "kannada", "malayalam"])
def test_every_vowel_sign_and_conjunct_of_each_indian_script_copies_as_typed(tmp_path, script):
    """Shaped clusters whose glyphs are drawn in another order than typed (a pre-base vowel sign, a two-part vowel,
    a reph) extract exactly as typed in poppler, in a body paragraph of the report's Helvetica style."""
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    from backend.utilities.pdf.report_branding import get_report_styles

    words = _forms(script)
    assert len(words) > 500
    out = tmp_path / f"{script}.pdf"
    style = get_report_styles()["body"]
    SimpleDocTemplate(str(out)).build([Paragraph(" ".join(words[i:i + 8]), style) for i in range(0, len(words), 8)])
    got = set(pdftotext(out).split())
    assert [w for w in words if w not in got] == []


def test_continuation_rows_say_what_they_continue():
    """Review 6131653658 n2/n3: a catalog row split over rows repeats the finding's name with "(cont.)"; a key/value
    row repeats its label with "(continued)"; a narrow "#" column stays blank."""
    from reportlab.platypus import Paragraph

    from backend.utilities.pdf.report_branding import bound_row_heights, get_report_styles, key_value_table

    styles = get_report_styles()
    widths = [0.35 * 72, 0.85 * 72, 3.55 * 72, 2.25 * 72]
    row = ["1", "", Paragraph("Weak cipher suite", styles["table_cell"]),
           Paragraph("/srv/" * 400, styles["mono_cell"])]
    rows = bound_row_heights([row], widths, h_pad=8, v_pad=7, continued_suffix="(cont.)")
    assert len(rows) > 1
    for cont in rows[1:]:
        assert cont[0] == "" and isinstance(cont[2], Paragraph)
        assert cont[2].text == "Weak cipher suite (cont.)"

    table = key_value_table([("Sources", ", ".join(f"edge-{i}.bank.example" for i in range(300)))], styles=styles)
    labels = [r[0].text for r in table._cellvalues]
    assert labels[0] == "Sources" and len(labels) > 1
    assert set(labels[1:]) == {"Sources (continued)"}
