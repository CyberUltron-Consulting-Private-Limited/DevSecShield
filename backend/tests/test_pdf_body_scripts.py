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


_LONG_WORDS = {
    "devanagari": "src/" + "प्रमाणपत्र/" * 8 + "x.py",
    "tamil": "/srv/" + "கடவுச்சொல்/" * 8,
    "bengali": "data/" + "নিরাপত্তা_ত্রুটি/" * 6 + "log.txt",
    "devanagari-only": "प्रमाणपत्र" * 12,
    "mixed": "ENDT1" + "प्रमाणपत्र" * 3 + "密钥泄露" * 6 + "W" * 40,
}


def _private_use(text: str) -> list[str]:
    return [f"U+{ord(ch):04X}" for ch in text if 0xE000 <= ord(ch) <= 0xF8FF or ord(ch) >= 0xF0000]


@needs_shaping
@pytest.mark.parametrize("style", ["mono_cell", "table_cell", "body"])
@pytest.mark.parametrize("case", list(_LONG_WORDS))
def test_a_shaped_word_wider_than_its_column_wraps_and_copies_as_typed(tmp_path, case, style):
    """Review 6136318080 M1: ReportLab cut a shaped word (a long path with Hindi or Tamil folder names) glyph code by
    glyph code, so it printed boxes and copied as private-use codes ("src/माणप/माणप..."). It is now cut between
    syllables and each piece shaped on its own."""
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Table

    from backend.utilities.pdf.report_branding import get_report_styles

    text = _LONG_WORDS[case]
    out = tmp_path / f"{case}-{style}.pdf"
    para = Paragraph(text, get_report_styles()[style])
    # wrapped at two widths first (a table measures, then draws; a split cell is wrapped again elsewhere)
    para.wrap(90, 1e6)
    SimpleDocTemplate(str(out)).build([Table([[para]], colWidths=[150])])
    got = "".join(pdftotext(out).split())
    assert got == text, got
    assert _private_use(got) == []
    import pypdf

    flat = "".join("".join(p.extract_text() or "" for p in pypdf.PdfReader(str(out)).pages).split())
    assert _private_use(flat) == []


@needs_shaping
def test_a_long_non_latin_path_in_the_catalog_and_the_card(tmp_path):
    """The real place M1 showed: the catalog's Location column and the card's "Where it was found" cell."""
    data = payload("sast")
    finding = _first_finding(data)
    finding["location"] = _LONG_WORDS["devanagari"]
    out = tmp_path / "sast-long-path.pdf"
    generate_pdf_for_type("sast", prepare_pdf_export_payload("sast", data), str(out))
    flat = "".join(pdftotext(out).split())
    assert flat.count(_LONG_WORDS["devanagari"]) >= 2
    assert _private_use(flat) == []


DELIVERABLE_TEAM = "भारतीय स्टेट बैंक கடவுச்சொல் 银行"
DELIVERABLE_FINDING = "RSA-1024 प्रमाणपत्र சேமிப்பு"
DELIVERABLE_LOCATION = "src/भुगतान/கடவு.py"
DELIVERABLE_SCAN = "भुगतान-सेवा கடவுச்சொல்"


@pytest.fixture(scope="module")
def indic_view():
    import test_cbom_deliverable_board_report as board

    rows = [board._row(DELIVERABLE_FINDING, impact="High", codes=["WEAK_ALGORITHM", "QUANTUM_VULNERABLE"],
                       location=DELIVERABLE_LOCATION, quantum_vulnerable=True, quantum_safe=False, key_size="1024")]
    return board.run_fold([board.synth(1, board.full_blob(rows, (), {}), title=DELIVERABLE_SCAN)],
                          name=DELIVERABLE_TEAM)


@needs_shaping
@pytest.mark.parametrize("number, expected", [
    (1, (DELIVERABLE_TEAM,)),
    (2, (DELIVERABLE_TEAM, DELIVERABLE_SCAN)),
    (12, (DELIVERABLE_TEAM,)),
    (14, (DELIVERABLE_TEAM, DELIVERABLE_FINDING, DELIVERABLE_LOCATION)),
])
def test_cbom_deliverables_print_hindi_and_tamil_names(tmp_path, indic_view, number, expected):
    """Review 6136318080 M2: the deliverables' sanitiser folded every non-Windows-1252 character to '?' before the
    Paragraph existed ("State Bank ?????? ?? ??????????"). It now keeps what the report fonts draw."""
    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    spec = next(s for s in DELIVERABLES.values() if s.number == number)
    out = tmp_path / f"d{number}.pdf"
    out.write_bytes(spec.build(indic_view))
    text = pdftotext(out)
    for value in expected:
        assert value in text, (number, value)
    assert "??" not in text  # no folded name left (the limits text has one quoted '?')
    assert _private_use(text) == []
    assert b"NotoSansDevanagari" in out.read_bytes() and b"NotoSansTamil" in out.read_bytes()


def test_deliverable_sanitiser_keeps_drawable_scripts_and_still_folds_the_rest():
    from backend.utilities.pdf.cbom_deliverable_common import pdf_plain, pdf_text

    shaping = importlib.util.find_spec("uharfbuzz") is not None
    assert pdf_text("key ≥ 2048 → ok ✓") == "key &gt;= 2048 -&gt; ok Yes"  # Latin folding unchanged
    assert pdf_text("שלום \U0001f600") == "???? ?"  # no report font: still '?'
    for text in ("भारतीय रिज़र्व बैंक।", "கடவுச்சொல்", "নিরাপত্তা", "密钥泄露。", "Łódź", "₹ 500"):
        assert pdf_plain(text) == (text if shaping else pdf_plain(text, keep_scripts=False))
    assert pdf_plain("भारतीय", keep_scripts=False) == "??????"  # canvas-drawn text (cert register) still folds


def test_a_long_non_latin_description_is_set_as_consecutive_paragraphs_in_order():
    """Review 6136318080 m3: a 15k-word mixed-script description took 19 s (ReportLab re-breaks the whole rest of a
    paragraph at every page). Long non-Windows-1252 text is set in chunks; Latin text stays one paragraph."""
    from backend.utilities.pdf.report_branding import LONG_TEXT_CHUNK, get_report_styles, text_paragraphs

    style = get_report_styles()["body"]
    latin = "word " * 3000
    assert len(text_paragraphs(latin, style)) == 1
    short = "भारतीय " * 100
    assert len(text_paragraphs(short, style)) == 1
    words = ["भारतीय", "密钥", "கடவுச்சொல்", "নিরাপত্তা", "key."]
    text = " ".join(f"{words[i % 5]}{i}" for i in range(3000))
    paras = text_paragraphs(text, style)
    assert len(paras) > 5 and all(len("".join(f.text for f in p.frags)) <= LONG_TEXT_CHUNK for p in paras)
    joined = " ".join(" ".join("".join(f.text for f in p.frags).split()) for p in paras)
    assert joined == text  # nothing lost, nothing reordered
    assert paras[0].style.spaceAfter == 0 and paras[1].style.spaceBefore == 0


def _bad_joins(texts: list[str]) -> list[tuple[str, str]]:
    """Adjacent pieces whose boundary splits what is drawn as one: a piece starting with a mark or a joiner, or ending
    after a virama (Devanagari ्, Bengali ্, Tamil ், ...) or a joiner."""
    import unicodedata

    bad = []
    for a, b in zip(texts, texts[1:]):
        if (b and (unicodedata.category(b[0])[0] == "M" or b[0] in "‌‍")) or (
                a and (unicodedata.combining(a[-1]) == 9 or a[-1] in "‌‍")):
            bad.append((a[-4:], b[:4]))
    return bad


@pytest.mark.parametrize("case, text", [
    ("devanagari", "क्षेत्रीय" * 600),  # 5,400 code points, no space: the cut at 2,000 fell between क् and षे
    ("bengali-zwj", "র‍্যাবক্ষমতা" * 500),  # explicit ZWJ (র‍্য): the cut fell right after the joiner
    ("tamil", "கடவுச்சொல்" * 500),  # pulli (்) at every 5th code point
    ("tamil-ksha", "க்ஷேத்திரம்" * 500),
])
def test_a_long_run_without_spaces_is_cut_between_syllables(case, text):
    """Review 6153300419 n1: with no space or sentence end in the window, ``text_paragraphs`` cut at code point 2,000
    wherever it fell, which split a conjunct over two paragraphs (क् at one line end, a bare षे starting the next)."""
    from backend.utilities.pdf.report_branding import LONG_TEXT_CHUNK, get_report_styles, text_paragraphs

    paras = text_paragraphs(text, get_report_styles()["body"])
    texts = ["".join(f.text for f in p.frags) if p.frags else p.text for p in paras]
    assert len(paras) >= 3 and all(len(t) <= LONG_TEXT_CHUNK for t in texts), case
    assert "".join(texts) == text  # nothing lost, nothing reordered
    assert _bad_joins(texts) == [], case


def test_a_long_description_is_cut_after_a_clause_before_a_bare_space():
    """Review 6153300419 n3: with no sentence end in the window, a chunk ends after a comma or semicolon near the limit
    (one bare word left on the chunk's last line read as a stray line); a bare space only when there is none."""
    from backend.utilities.pdf.report_branding import LONG_TEXT_CHUNK, get_report_styles, text_paragraphs

    style = get_report_styles()["body"]
    clause = "कुंजी बदलें, प्रमाणपत्र जाँचें; பதிவு சேமிப்பு "  # commas and semicolons, no sentence end
    paras = text_paragraphs(clause * 300, style)
    texts = ["".join(f.text for f in p.frags) for p in paras]
    assert all(t.endswith((",", ";")) for t in texts[:-1]), [t[-12:] for t in texts]
    assert all(LONG_TEXT_CHUNK - 200 <= len(t) <= LONG_TEXT_CHUNK for t in texts[:-1])
    words = " ".join(f"கடவுச்சொல்{i:05d}" for i in range(600))  # no punctuation at all: a space, as before
    texts = ["".join(f.text for f in p.frags) for p in text_paragraphs(words, style)]
    assert " ".join(texts) == words and all(LONG_TEXT_CHUNK - 200 <= len(t) <= LONG_TEXT_CHUNK for t in texts[:-1])


CERT_CN = "भुगतान-सेवा.बैंक.भारत"
CERT_ISSUER = "भारतीय स्टेट बैंक प्रमाणन"
CERT_TAMIL = "கடவுச்சொல்-சேவை.வங்கி"
CERT_CHINESE = "支付服务.银行.中国"
CERT_FILE = "प्रमाणपत्र.pem"
CERT_PATH = "certs/क्षेत्रीय/கடவு/证书.pem"
CERT_MARKUP = "<i>வங்கி</i>"


def _cert_register(tmp_path, certs, name):
    import test_cbom_deliverable_cert_register as reg

    from backend.utilities.pdf.cbom_cert_register_pdf import build_pdf

    out = tmp_path / f"{name}.pdf"
    out.write_bytes(build_pdf(reg.view_with(*certs, team_name=DELIVERABLE_TEAM)))
    return out


@needs_shaping
def test_the_certificate_register_prints_indian_and_chinese_certificate_names(tmp_path):
    """Review 6153300419 n2: the certificate register drew its cells straight on the canvas in Helvetica, so a Hindi
    certificate name printed as "??????-????.????.???" while the same PDF printed the team name in Hindi. Cells with
    such text are now set as Paragraphs (the report's Noto faces, shaped); the Latin cells are unchanged."""
    import test_cbom_deliverable_cert_register as reg

    certs = [
        reg.cert_agg(1, subject_cn=CERT_CN, issuer_cn=CERT_ISSUER, name=CERT_FILE, file_names=(CERT_FILE,),
                     locations=(("example.test/org/app (main)", CERT_PATH),), signed_by=()),
        reg.cert_agg(2, subject_cn=CERT_TAMIL, issuer_cn=CERT_CHINESE, finding_codes=("WEAK_CERTIFICATE_KEY",)),
        reg.cert_agg(3, subject_cn=CERT_CHINESE, issuer_cn=CERT_MARKUP),  # markup stays literal
        reg.cert_agg(4),
    ]
    out = _cert_register(tmp_path, certs, "d8-indic")
    flat = "".join(pdftotext(out).split())
    for value in (CERT_CN, CERT_ISSUER, CERT_TAMIL, CERT_CHINESE, CERT_FILE, CERT_PATH, CERT_MARKUP,
                  "svc-4.corp.example.com", "".join(DELIVERABLE_TEAM.split())):
        assert "".join(value.split()) in flat, value
    assert "??" not in flat
    assert _private_use(flat) == []
    data = out.read_bytes()
    assert b"NotoSansDevanagari" in data and b"NotoSansTamil" in data and b"NotoSansSC" in data


@needs_shaping
def test_a_certificate_cell_in_an_indian_script_keeps_its_line_cap_and_cuts_at_a_syllable():
    """A Paragraph cell keeps the register's line cap (``max_lines``): text that needs more lines is cut between two
    syllables and ends in an ellipsis, as the Helvetica cells are; a Latin cell is still drawn text, not a Paragraph."""
    from backend.utilities.pdf import cbom_cert_register_pdf as register

    lines = register._lines("क्षेत्रीय-प्रमाणपत्र." * 8, 40.0, max_lines=3, limit=120)
    assert len(lines) == 1 and lines[0].para is not None
    para = lines[0].para
    shown = lines[0].text
    assert shown.endswith("…") and len(para.blPara.lines) <= 3
    assert _bad_joins([shown[:-1], ("क्षेत्रीय-प्रमाणपत्र." * 8)[len(shown) - 1:]]) == []
    assert lines[0].height == pytest.approx(para.height) and para.height > 3 * 8.6  # the taller Devanagari leading
    latin = register._lines("svc-1.corp.example.com", 40.0)
    assert all(line.para is None for line in latin)


# Review 6154912951 m1: ZWJ/ZWNJ (category Cf) folded to "?" in the deliverables' sanitiser, and the shaper then drew
# a dotted circle under the next mark (Bengali "র‍্যাব" printed "র?◌্যাব").
BENGALI_ZWJ = "বাংলাদেশ ব্যাংক র‍্যাব সনদ"  # র‍্য: the joiner asks for the ya-phala form
DEVANAGARI_ZWJ = "क्‍ष"  # half form of क before ष
DEVANAGARI_ZWNJ = "क्‌ष"  # explicit halant, no conjunct
MALAYALAM_CHILLU = "അവന്‍"  # old-style chillu n (ന്‍)
JOINER_CASES = (BENGALI_ZWJ, DEVANAGARI_ZWJ, DEVANAGARI_ZWNJ, MALAYALAM_CHILLU)


@needs_shaping
@pytest.mark.parametrize("text", JOINER_CASES)
def test_the_deliverable_sanitiser_keeps_zero_width_joiners_in_indian_text(text):
    from backend.utilities.pdf.cbom_deliverable_common import pdf_multiline, pdf_plain, pdf_text

    assert pdf_plain(text) == text
    assert pdf_text(text) == text
    assert pdf_multiline(f"{text}\n{text}") == f"{text}<br/>{text}"


def test_a_joiner_outside_indian_text_still_folds_as_before():
    """Latin text and emoji sequences are unchanged: a joiner is kept only after a character a report font draws in
    a script face, so Helvetica text with a stray joiner prints exactly as before."""
    from backend.utilities.pdf.cbom_deliverable_common import pdf_plain

    assert pdf_plain("a‍b‌c") == "a?b?c"
    assert pdf_plain("‍start") == "?start"
    assert pdf_plain("\U0001f468‍\U0001f469") == "???"
    assert pdf_plain("र‍्य", keep_scripts=False) == "????"  # canvas-drawn text folds every code point


@needs_shaping
def test_the_certificate_register_prints_a_bengali_name_with_a_joiner(tmp_path):
    import test_cbom_deliverable_cert_register as reg

    certs = [reg.cert_agg(1, subject_cn=DEVANAGARI_ZWJ + "-सेवा", issuer_cn=BENGALI_ZWJ, signed_by=()),
             reg.cert_agg(2, subject_cn=MALAYALAM_CHILLU, issuer_cn=DEVANAGARI_ZWNJ + " प्रमाणन")]
    out = _cert_register(tmp_path, certs, "d8-joiners")
    raw = subprocess.run(["pdftotext", "-enc", "UTF-8", str(out), "-"], capture_output=True, check=True).stdout
    text = raw.decode("utf-8")
    flat = "".join(text.split())
    assert "?" not in flat.replace("'?'", "")
    assert "◌" not in text  # no dotted circle: the mark after the joiner is shaped onto its letter
    for value in ("র‍্যাব", "ব্যাংক", "সনদ", DEVANAGARI_ZWJ, DEVANAGARI_ZWNJ, MALAYALAM_CHILLU):
        assert value in flat, value
    assert _private_use(flat) == []


# Review 6154912951 m2: the character limit cut at ``limit - 1`` wherever it fell, so a 64-character name could end on
# a virama before the ellipsis ("…सेक्षेत्…"). It now cuts between two syllables, as the line cap does.
@pytest.mark.parametrize("text, limit", [
    ("अत्यधिक-लम्बा-प्रमाणपत्र-नाम-जो-चार-पंक्तियों-से-अधिक-है-क्षेत्रीय-श्रृंगार", 64),
    ("क्षेत्रीय" * 20, 64),
    ("க்ஷேத்திரம்" * 20, 50),
    ("র‍্যাবক্ষমতা" * 20, 64),
    ("a" * 62 + "क्ष", 64),
])
def test_the_character_limit_cuts_between_two_syllables(text, limit):
    from backend.utilities.pdf.cbom_deliverable_common import pdf_plain

    if importlib.util.find_spec("uharfbuzz") is None:
        pytest.skip("uharfbuzz not installed: Indian letters fold to '?'")
    shown = pdf_plain(text, limit=limit)
    assert shown.endswith("…") and len(shown) <= limit
    body = shown[:-1]
    assert text.startswith(body)
    assert _bad_joins([body, text[len(body):]]) == [], shown[-6:]
    assert len(body) >= limit - 12  # one syllable back at most, not a big jump


def test_the_character_limit_of_latin_text_is_unchanged():
    from backend.utilities.pdf.cbom_deliverable_common import pdf_plain

    assert pdf_plain("x" * 100, limit=10) == "x" * 9 + "…"
    assert pdf_plain("abc def ghi", limit=8) == "abc def…"
    assert pdf_plain("abc def ghi", limit=5) == "abc…"  # trailing space dropped, as before
    zalgo = "Z" + "́" * 40 + "algo"  # a mark run far longer than a syllable: cut inside it as before
    assert pdf_plain(zalgo, limit=20) == pdf_plain(zalgo, limit=1000)[:19].rstrip() + "…"


# Review 6154912951 m3: a 1,000-row certificate register in Indian scripts took ~12 s (Latin 1.7 s). The syllable
# splitter shaped every candidate line in turn (~9 shapes a line), and a cell over its line cap was bisected over all
# its cuts. Both searches now start from an estimate and check it; the result must be what trying each gave.
LONG_PATHS = (
    "certs/क्षेत्रीय/श्रृंखला/" + "गहरा/" * 6 + "प्रमाणपत्र-976.pem",
    "tls/கடவு/ஸ்ரீ/" + "ஆழம்/" * 5 + "சான்றிதழ்-41.pem",
    "certs/র‍্যাব/ক্ষমতা/" + "গভীর/" * 5 + "সনদ-102.pem",
    "क्षेत्रीय" * 12,
    "a/证书/银行/" * 6,
)


def _linear_longest_fitting(chars, cuts, start, first, first_width, limit, shape, tried):
    """The search before m3: try each next syllable in turn and stop at the first that does not fit."""
    from backend.utilities.pdf.report_fonts import _piece

    k = first
    while k + 1 < len(cuts):
        typed = _piece(chars, start, cuts[k + 1])
        shaped = shape(typed)
        if shaped[0] > limit:
            break
        k += 1
        tried.clear()
        tried[k] = (shaped, typed)
    return k


def _cell_lines(text, usable, max_lines=40):
    from backend.utilities.pdf import cbom_cert_register_pdf as register

    para, shown = register._wrap_script_lines(text, usable, register._FONT, register.COLOR_BODY, max_lines)
    from reportlab.pdfgen.canvas import Canvas
    import io

    canvas = Canvas(io.BytesIO())
    para.drawOn(canvas, 0, 0)
    return shown, len(para.blPara.lines), canvas._code[-1] if canvas._code else ""


@needs_shaping
@pytest.mark.parametrize("text", LONG_PATHS)
@pytest.mark.parametrize("usable", [38.0, 52.0, 77.0, 120.0])
def test_the_syllable_splitter_ends_each_line_where_trying_each_syllable_did(monkeypatch, text, usable):
    from backend.utilities.pdf import report_fonts

    got = _cell_lines(text, usable)
    monkeypatch.setattr(report_fonts, "_longest_fitting", _linear_longest_fitting)
    assert got == _cell_lines(text, usable)


@needs_shaping
def test_the_syllable_splitter_shapes_a_few_pieces_a_line(monkeypatch):
    import reportlab.platypus.paragraph as P

    from backend.utilities.pdf import report_fonts

    report_fonts.ensure_registered()
    current = P.shapeFragWord
    calls = []

    def counting(word, *args, **kwargs):
        calls.append(1)
        return current(word, *args, **kwargs)

    counting._zs_by_font = True
    monkeypatch.setattr(P, "shapeFragWord", counting)
    text = "certs/क्षेत्रीय/श्रृंखला/" + "गहरा/" * 12 + "प्रमाणपत्र-976.pem"
    _shown, lines, _code = _cell_lines(text, 52.0)
    assert lines >= 6
    assert len(calls) <= 5 * lines, (len(calls), lines)  # trying each syllable took ~9 a line


def _bisected(text, usable, max_lines):
    """The line-cap cut before m3: a bisection over every syllable cut of ``text``."""
    from backend.utilities.pdf import cbom_cert_register_pdf as register
    from backend.utilities.pdf.report_fonts import _syllables

    style = register._cell_style(register._FONT, register.COLOR_BODY)

    def count(shown):
        para = register.Paragraph(register.pdf_text(shown, limit=len(shown)), style)
        para.wrap(usable, 1e6)
        return len(para.blPara.lines)

    if count(text) <= max_lines:
        return text
    cuts = [c for c in _syllables(text) if c > 0]
    low, high, best = 0, len(cuts) - 1, "…"
    while low <= high:
        mid = (low + high) // 2
        shown = text[: cuts[mid]].rstrip() + "…"
        if count(shown) <= max_lines:
            best, low = shown, mid + 1
        else:
            high = mid - 1
    return best


@needs_shaping
@pytest.mark.parametrize("text", LONG_PATHS + ("अत्यधिक लम्बा प्रमाणपत्र नाम जो चार पंक्तियों से अधिक है " * 3,))
@pytest.mark.parametrize("usable, max_lines", [(38.0, 2), (52.0, 3), (77.0, 4), (120.0, 1)])
def test_a_cell_over_its_line_cap_is_cut_where_the_bisection_cut_it(monkeypatch, text, usable, max_lines):
    from reportlab.platypus import Paragraph

    from backend.utilities.pdf import cbom_cert_register_pdf as register

    wraps = []
    original = Paragraph.wrap

    def counting(self, *args):
        wraps.append(1)
        return original(self, *args)

    monkeypatch.setattr(Paragraph, "wrap", counting)
    para, shown = register._wrap_script_lines(text, usable, register._FONT, register.COLOR_BODY, max_lines)
    used = len(wraps)
    wraps.clear()
    assert shown == _bisected(text, usable, max_lines)
    bisection = len(wraps) + 1  # and the "…" it wrapped first
    assert len(para.blPara.lines) <= max_lines
    assert used <= min(bisection, 7), (used, bisection)  # 3.8 on average over these cases, against 7.1


@needs_shaping
def test_a_repeated_script_cell_is_set_once_per_table():
    from backend.utilities.pdf import cbom_cert_register_pdf as register

    args = ("भारतीय स्टेट बैंक प्रमाणन", 60.0, register._FONT, register.COLOR_BODY, 3)
    with register._sharing_cells():
        first = register._script_lines(*args)
        assert register._script_lines(*args) is first
        assert register._script_lines(args[0], 61.0, *args[2:]) is not first  # another column width
    assert register._script_lines(*args) is not first  # nothing is kept after the table is made


def _typed_lines(para):
    """The text of each line of a wrapped Paragraph, shaped glyph codes read back as the text they stand for."""
    from reportlab.pdfbase.pdfmetrics import getFont

    lines = []
    for line in para.blPara.lines:
        text = ""
        for word in line.words:
            font = getFont(word.fontName)
            text_of = getattr(font, "text_of", None)
            text += "".join(text_of(ord(ch)) if text_of else ch for ch in getattr(word, "text", ""))
        lines.append(text)
    return lines


@needs_shaping
@pytest.mark.parametrize("text, usable", [
    ("src 976: certs/क्षेत्रीय/श्रृंखला/गहरा/गहरा/प्रमाणपत्र-153.pem", 52.0),
    ("certs/支付服务.银行.中国/证书-153.pem", 40.0),
    ("tls/கடவு/ஸ்ரீ/சான்றிதழ்-41.pem", 45.0),
])
def test_a_long_mixed_script_path_breaks_after_its_punctuation(text, usable):
    """Review 6154912951 nit: the Latin part of a mixed-script path broke between any two letters (``153.p`` / ``em``)
    where the register's Latin cells break at ``.`` and ``/``. A cut word now ends its line after such punctuation
    or before a "-", when there is one in the second half of the line (not after "-": pdftotext drops a hyphen that
    ends a line)."""
    from backend.utilities.pdf import cbom_cert_register_pdf as register

    para, shown = register._wrap_script_lines(text, usable, register._FONT, register.COLOR_BODY, 12)
    lines = _typed_lines(para)
    assert shown == text and "".join(lines).replace(" ", "") == text.replace(" ", "")
    assert len(lines) >= 3
    for line, following in zip(lines, lines[1:]):  # no line ends inside a Latin token ("153.p" | "em")
        assert not (line[-1:].isascii() and line[-1:].isalnum() and following[:1].isascii() and following[:1].isalnum()), lines
    assert not any(line.endswith("-") for line in lines[:-1])


def test_the_punctuation_cut_keeps_at_least_half_the_line():
    from backend.utilities.pdf.report_fonts import _punctuation_cut, _syllables

    text = "a/bcdefghijklmnop"
    cuts = _syllables(text) + [len(text)]
    assert _punctuation_cut(text, cuts, 0, 1, 12) is None  # "a/" is less than half of "a/bcdefghij"
    text = "abcdef/ghijklmnop"
    cuts = _syllables(text) + [len(text)]
    assert cuts[_punctuation_cut(text, cuts, 0, 1, 10)] == 7  # "abcdef/" | "ghij..."
    text = "abcdef-ghijklmnop"
    cuts = _syllables(text) + [len(text)]
    assert cuts[_punctuation_cut(text, cuts, 0, 1, 10)] == 6  # "abcdef" | "-ghij...": a hyphen never ends a line
    assert _punctuation_cut(text, cuts, 0, 1, len(cuts) - 1) is None  # the word ends on this line
