"""Certificate Estate Register (SOW D8): one landscape PDF row per UNIQUE certificate.

``build_pdf(view)`` renders a ``TeamCbomView`` (``backend.utilities.dashboard.cbom_team_rollup``)
into the register described in plan section 5.4:

1. Summary KPI strip (certificates, expired, <=30 days, <=90 days, weak crypto, self-signed
   leaf, issuer not found);
2. validity-band table;
3. the register itself (14 columns, dense style, repeated header, sorted by expiry urgency);
4. "Previously seen, not in latest scan" (only when such a certificate exists);
5. discovery limits and manual-field guidance;
6. reviewer sign-off.

Rules this renderer follows (they are the point of the document, so they are tested):

* Certificates are de-duplicated by ``cert_estate.unique_certificates`` (one row per SHA-256 thumbprint, Rule P:
  the CSV and the D7 certificate count read the same list); one row however many sources, paths and scans it was
  seen in.  The row says how many ("3 locations",
  "4 scans").  Only certificates present in their source's CURRENT scan are rows; the others
  go to the "previously seen" appendix and are excluded from every count.
* Expiry is computed HERE from ``notAfter`` and ``view.as_of`` (plan F-03: the scanner never
  raises a near-expiry finding), not read from the view.  When the scan recorded a different
  expired flag than the one computed now, the row says "scan-time flag differs".
* Weakness comes from ``finding_codes`` / ``impact`` (plan F-04); a certificate row's ``weak``
  and ``crypto_strength`` fields ignore certificate findings, so they are never used.
* Owner and Business system are MANUAL columns: always blank, headed "(assessor)".  Nothing is
  inferred about ownership.
* Chain flags are factual.  "Signed by <file>" needs an issuer certificate in the estate (a
  scan-time ``signed_by`` edge, else an issuer name that matches the subject of a current
  certificate); "Issuer not in estate" means neither exists.

How cells are drawn.  A 1 000-row register has 14 000 cells.  Building, wrapping and drawing
that many ``Paragraph`` objects (each one parses mini-HTML) is what makes big tables slow, so
the register's text cells are ``_TextBlock`` flowables: the text is sanitised
(``pdf_plain``: controls stripped, folded to WinAnsi, clamped), wrapped to the column here
(``_wrap``, which also breaks over-wide host names, paths and identifiers at punctuation
instead of mid-word) and drawn straight onto the canvas.  There is no markup to interpret, so
hostile certificate fields (``<img src=...>``, ``<font ...>``) are printed literally.  Text in a
script Helvetica cannot draw (a Hindi, Tamil or Chinese certificate name) is the exception: it is
set as an escaped Paragraph in its Noto face, shaped (``_script_lines``), where it printed as
"??????" before (review 6153300419 n2).  The status chips and the table chrome are the shared
``cbom_deliverable_common`` helpers.

Hard rules (plan 5.1 / 6.5): reportlab + standard library + ``backend.utilities.pdf`` +
``backend.utilities.dashboard.cbom_team_rollup`` only; no network, no language model, no wall
clock (everything is a function of the view); Helvetica/Courier, and the report's Noto faces for
other scripts; Python 3.10 syntax.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import lru_cache
from typing import Any, NamedTuple

from reportlab.lib.colors import Color
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase.pdfmetrics import getFont, stringWidth
from reportlab.platypus import Flowable, KeepTogether, Paragraph, Spacer, Table

from backend.utilities.dashboard.cbom_team_rollup import (
    EXPIRED,
    EXPIRY_BANDS,
    IMPACT_LEVELS,
    LE_30,
    LE_90,
    NEAR_EXPIRY_DAYS,
    TIER_C,
    UNKNOWN,
    VALID,
    CertAgg,
    ExpiryBand,
    TeamCbomView,
    classify_expiry,
    newer_attempt_note,
)
from backend.utilities.cbom_sources.cert_estate import (
    WEAK_CERT_CODES,
    EstateCert,
    EstateResult,
    count_phrase,
    unique_certificates,
    weak_crypto,
)
from backend.utilities.pdf import cbom_deliverable_text as authored
from backend.utilities.pdf.cbom_deliverable_common import (
    Styles,
    _is_winansi,
    build_document,
    dense_table,
    fmt_date_utc,
    kpi_strip,
    pdf_plain,
    pdf_text,
    section_heading,
    signoff_block,
    status_chip,
    tone_for_impact,
)
from backend.utilities.pdf.cbom_pdf_outline import Bookmark
from backend.utilities.pdf.report_branding import COLOR_BODY, COLOR_SLATE, REPORT_META
from backend.utilities.pdf.report_fonts import _syllables

REPORT_KEY = "cbom_cert_register"
NUMBER = 8  # SOW D8 (REPORT_META sow_id; the Document ID reads it)
TITLE = REPORT_META[REPORT_KEY]["title"]

MAX_REGISTER_ROWS = 2000  # decision D-04: table cap for the certificate and PQC registers

# How much of a long list one cell prints before "+N more"; keeps a row far below a page.
MAX_LOCATIONS_SHOWN = 3
MAX_FILES_SHOWN = 3
MAX_FINDINGS_SHOWN = 4
MAX_ISSUER_FILES_SHOWN = 3

_DASH = "\u2014"
_BULLET = "\u2022"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_PAD = 3  # dense_table cell padding (left and right), points
_FONT = "Helvetica"
_FONT_BOLD = "Helvetica-Bold"
_FONT_SIZE = 7.0  # the dense cell font size ...
_LEADING = 8.6  # ... and line height of cbom_deliverable_common's "dense_cell" style
_BULLET_INDENT = 6.0
_MIN_PIECE = 3  # a word is not broken at punctuation earlier than this many characters in

# Register columns, left to right: (header, width in points).  The widths sum to the 720 pt
# landscape frame; ``_column_widths`` rescales them for any other frame width.
_COLUMNS = (
    ("#", 18),
    ("Certificate", 86),
    ("SHA-256 thumbprint", 44),
    ("Serial", 40),
    ("Issuer CN", 52),
    ("Public key", 36),
    ("Signature algorithm", 42),
    ("Valid from / Valid to", 46),
    ("Expiry", 44),
    ("CA / self-signed / chain", 50),
    ("Findings", 72),
    ("Where found", 62),
    ("Seen (first -> last)", 52),
    ("Owner (assessor)", 38),
    ("Business system (assessor)", 38),
)
(
    _COL_NUMBER,
    _COL_CERT,
    _COL_THUMB,
    _COL_SERIAL,
    _COL_ISSUER,
    _COL_KEY,
    _COL_SIG,
    _COL_VALID,
    _COL_EXPIRY,
    _COL_CHAIN,
    _COL_FINDINGS,
    _COL_WHERE,
    _COL_SEEN,
    _COL_OWNER,
    _COL_SYSTEM,
) = range(len(_COLUMNS))
MANUAL_COLUMNS = (_COL_OWNER, _COL_SYSTEM)  # filled in by the assessor, never by the platform

# Appendix ("previously seen") columns.
_APPENDIX_COLUMNS = (
    ("#", 24),
    ("Certificate", 150),
    ("Issuer CN", 120),
    ("Public key", 70),
    ("Valid to", 60),
    ("Last seen", 60),
    ("Scans", 36),
    ("Where last found", 200),
)

# Local wording (plan 8.3: a renderer keeps its document-specific paragraphs in its own module).
NO_FINDINGS = "No findings"
# Pre-reconcile (tier C) scans never recorded finding codes, so "No findings" would be a claim.
FINDINGS_NOT_RECORDED = "Not recorded (legacy scan)"
SELF_SIGNED_NO_CA_FLAG = "Self-signed (CA flag not recorded)"
CA_CERTIFICATE = "CA certificate"
CHAIN_NOT_RECORDED = "Chain not recorded"
EXPIRY_NOT_RECORDED = "expiry not recorded"
REGISTER_INTRO = (
    "One row per unique certificate in the current state of the team's sources (the latest "
    "successful scan of each source). Rows are sorted by expiry urgency (expired first, then "
    "{le30}, then {le90}), then by impact, valid-to date and subject. Expiry is computed from "
    "the notAfter date as of {as_of}; the Findings column shows what the scan recorded, and a "
    "row marked '{differs}' was flagged differently when it was scanned because time has "
    "passed since."
)
MANUAL_GUIDANCE = (
    "Owner and Business system are intentionally blank. Record the accountable owner and the "
    "business system each certificate protects from your PKI or CMDB inventory; do not infer "
    "ownership from the file path or the name of the source."
)
OMITTED_NOTICE = (
    "{omitted} further {noun} omitted. The register is limited to {max_rows} rows and lists "
    "the most urgent certificates first."
)
APPENDIX_INTRO = (
    "These certificates were found in earlier scans of a source but are not in that source's "
    "latest scan. They are excluded from every count and from the register above."
)
SIGNOFF_ROLES = ("Prepared by", "Reviewed by", "Approved by")

# Per-field character budgets (longer text is cut with an ellipsis); an X.509 common name is at
# most 64 characters, so real certificates are never cut.
_NAME_CHARS = 64
_LOCATION_CHARS = 120
_FINDING_CHARS = 110

# Certificate public-key algorithm names (as recorded from the X.509 SubjectPublicKeyInfo).
_KEY_FAMILIES = {
    "rsaencryption": "RSA",
    "rsa": "RSA",
    "rsassa-pss": "RSA-PSS",
    "ecpublickey": "EC",
    "id-ecpublickey": "EC",
    "ec": "EC",
    "ecdsa": "EC",
    "dsaencryption": "DSA",
    "dsa": "DSA",
    "ed25519": "Ed25519",
    "id-ed25519": "Ed25519",
    "ed448": "Ed448",
    "id-ed448": "Ed448",
    "x25519": "X25519",
    "x448": "X448",
}
_FIXED_SIZE_FAMILIES = frozenset({"Ed25519", "Ed448", "X25519", "X448"})

# Expiry urgency groups first; everything else shares the last group (then impact decides).
_URGENCY = {EXPIRED: 0, LE_30: 1, LE_90: 2}
_NOT_URGENT = 3
_IMPACT_RANK = {level: rank for rank, level in enumerate(IMPACT_LEVELS)}

# Line-break opportunities inside a word that is wider than its column: after punctuation, or at
# a lower-case/digit -> upper-case change ("sha256With|RSAEncryption").
_BREAK_AFTER = frozenset("-._/@:;,+=&?#")


# ---------------------------------------------------------------------------------------------
# Row model
# ---------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class RegisterRow:
    """One register row: a unique current certificate plus everything derived for display."""

    number: int  # 1-based position in the sorted register
    cert: CertAgg
    band: ExpiryBand  # computed from notAfter and view.as_of (never trusted from the view)
    expiry_note: str  # "35 days ago", "20 days left", "expiry not recorded"
    flag_differs: bool  # the scan recorded a different expired flag than the one computed now
    public_key: str  # "RSA 2048", "EC P-256", "" when nothing was recorded
    # root_ca | self_signed_leaf | self_signed | signed_by | issuer_not_in_estate | unrecorded
    chain_kind: str
    chain_lines: tuple[str, ...]
    estate: EstateCert | None = None  # the unique-certificate record (thumbprint, serial, SANs, sightings)


def _fold(text: str | None) -> str:
    return (text or "").strip().casefold()


def _count_noun(count: int, noun: str) -> str:
    """``1 scan`` / ``4 scans``."""
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _valid_to_ordinal(cert: CertAgg) -> int:
    try:
        return date.fromisoformat((cert.not_after or "").strip()[:10]).toordinal()
    except ValueError:
        return date.max.toordinal()  # no usable notAfter: after every dated certificate


def _impact_rank(impact: str | None) -> int:
    return _IMPACT_RANK.get(impact or "", len(IMPACT_LEVELS))


def _join_limited(items: Sequence[str], limit: int) -> str:
    shown = ", ".join(items[:limit])
    return f"{shown} +{len(items) - limit} more" if len(items) > limit else shown


def _estate_index(certs: Sequence[CertAgg]) -> dict[str, list[CertAgg]]:
    """Current certificates by casefolded subject CN: the 'estate' an issuer is looked up in."""
    index: dict[str, list[CertAgg]] = {}
    for cert in certs:
        if cert.subject_cn and cert.subject_cn.strip():
            index.setdefault(_fold(cert.subject_cn), []).append(cert)
    return index


def _chain(cert: CertAgg, estate: dict[str, list[CertAgg]]) -> tuple[str, tuple[str, ...]]:
    """``(kind, display lines)`` of the CA / self-signed / chain column."""
    labels = authored.CERT_CHAIN_LABELS
    self_signed = cert.self_signed
    if (
        self_signed is None
        and cert.subject_cn
        and cert.issuer_cn
        and _fold(cert.subject_cn) == _fold(cert.issuer_cn)
    ):
        self_signed = True  # self-issued by name; the flag itself was not recorded
    if self_signed:
        if cert.is_ca is True:
            return "root_ca", (labels["root_ca"],)
        if cert.is_ca is False:
            return "self_signed_leaf", (labels["self_signed_leaf"],)
        return "self_signed", (SELF_SIGNED_NO_CA_FLAG,)
    lines: list[str] = []
    if cert.is_ca is True:
        lines.append(CA_CERTIFICATE)
    issuers = list(cert.signed_by)
    if not issuers and cert.issuer_cn:
        found = estate.get(_fold(cert.issuer_cn), ())
        issuers = sorted({other.name for other in found if other.key != cert.key})
    if issuers:
        issuer_file = _join_limited(issuers, MAX_ISSUER_FILES_SHOWN)
        lines.append(labels["signed_by"].format(issuer_file=issuer_file))
        return "signed_by", tuple(lines)
    if cert.issuer_cn and cert.issuer_cn.strip():
        lines.append(labels["issuer_not_in_estate"])
        return "issuer_not_in_estate", tuple(lines)
    lines.append(CHAIN_NOT_RECORDED)
    return "unrecorded", tuple(lines)


def _public_key(cert: CertAgg) -> str:
    raw = (cert.public_key_algorithm or "").strip()
    family = _KEY_FAMILIES.get(raw.casefold(), raw)
    curve = (cert.curve or "").strip()
    size = (cert.key_size or "").strip()
    if family == "EC":
        detail = curve or (f"{size}-bit" if size else "")
    elif family in _FIXED_SIZE_FAMILIES:
        detail = ""
    elif family:
        detail = size
    else:
        detail = curve or (f"{size}-bit" if size else "")
    return " ".join(part for part in (family, detail) if part)


def _days_text(band: ExpiryBand) -> str:
    days = band.days_left
    if band.band == UNKNOWN or days is None:
        return EXPIRY_NOT_RECORDED
    if days < 0:
        return f"{-days} day{'s' if days != -1 else ''} ago"
    if days == 0:
        return "expires today"
    return f"{days} day{'s' if days != 1 else ''} left"


def _flag_differs(cert: CertAgg, band: ExpiryBand) -> bool:
    recorded = cert.scan_time_expired  # None on legacy tiers: nothing to compare
    return recorded is not None and recorded != (band.band == EXPIRED)


def register_rows(view: TeamCbomView, estate: EstateResult | None = None) -> list[RegisterRow]:
    """The register's rows: every CURRENT unique certificate, sorted, numbered from 1.

    Sort key (plan 5.4): expiry urgency (EXPIRED, then <=30 days, then <=90 days; every other
    certificate shares the last group), then impact (Critical first), then valid-to ascending,
    then subject.  The certificate key is the final tie-break, so the order is total and the
    PDF byte-stable.
    """
    found = estate if estate is not None else unique_certificates(view)
    by_key = {item.cert.key: item for item in found.certificates}
    current = [item.cert for item in found.certificates]
    index = _estate_index(current)
    staged = []
    for cert in current:
        band = classify_expiry(cert.not_after, view.as_of)
        key = (
            _URGENCY.get(band.band, _NOT_URGENT),
            _impact_rank(cert.impact),
            _valid_to_ordinal(cert),
            _fold(cert.subject_cn or cert.name),
            cert.key,
        )
        staged.append((key, cert, band))
    staged.sort(key=lambda item: item[0])
    rows = []
    for number, (_key, cert, band) in enumerate(staged, start=1):
        kind, lines = _chain(cert, index)
        record = by_key.get(cert.key)
        if record is not None and record.issuer_thumbprint and not cert.self_signed:
            lines = (*lines, f"Issuer SHA-256 {record.issuer_thumbprint[:16]}")
        rows.append(
            RegisterRow(
                number=number,
                cert=cert,
                band=band,
                expiry_note=_days_text(band),
                flag_differs=_flag_differs(cert, band),
                public_key=_public_key(cert),
                chain_kind=kind,
                chain_lines=lines,
                estate=record,
            )
        )
    return rows


def previously_seen(view: TeamCbomView) -> list[CertAgg]:
    """Certificates found in earlier scans but absent from every source's current scan."""
    gone = [cert for cert in view.certs if not cert.current]
    gone.sort(key=lambda c: (_fold(c.subject_cn or c.name), c.key))
    gone.sort(key=lambda c: (c.last_seen or _EPOCH).timestamp(), reverse=True)  # stable
    return gone


# ---------------------------------------------------------------------------------------------
# Text fitting: wrap to the column, breaking over-wide words at natural boundaries
# ---------------------------------------------------------------------------------------------
def _is_boundary(text: str, index: int) -> bool:
    """May a line end after ``text[:index]``?  (``0 < index < len(text)``)"""
    before, after = text[index - 1], text[index]
    if before in _BREAK_AFTER:
        return True
    if (before.islower() or before.isdigit()) and after.isupper():  # sha256With|RSA
        return True
    # an upper-case run before a capitalised word: RSA|Encryption
    return before.isupper() and after.isupper() and text[index + 1 : index + 2].islower()


@lru_cache(maxsize=16384)
def _width(text: str, font: str) -> float:
    """Width of ``text`` at the dense font size.  Cached: registers repeat the same words."""
    return stringWidth(text, font, _FONT_SIZE)


def _fitting_prefix(text: str, usable: float, font: str) -> int:
    """How many leading characters fit in ``usable`` points (at least one)."""
    total = 0.0
    for index, char in enumerate(text):
        total += _width(char, font)
        if total > usable:
            return max(1, index)
    return len(text)


def _break_word(word: str, usable: float, font: str) -> list[str]:
    """Split one over-wide word into pieces that fit, preferring punctuation / case changes."""
    pieces: list[str] = []
    rest = word
    while rest and _width(rest, font) > usable:
        fits = _fitting_prefix(rest, usable, font)
        cut = fits
        for index in range(min(fits, len(rest) - 1), _MIN_PIECE - 1, -1):
            if _is_boundary(rest, index):
                cut = index
                break
        pieces.append(rest[:cut])
        rest = rest[cut:]
    if rest:
        pieces.append(rest)
    return pieces


def _clip(lines: list[str], max_lines: int, usable: float, font: str) -> list[str]:
    if len(lines) <= max_lines:
        return lines
    kept = lines[:max_lines]
    last = kept[-1]
    while last and _width(last + "\u2026", font) > usable:
        last = last[:-1]
    kept[-1] = last.rstrip() + "\u2026"
    return kept


def _wrap(text: str, usable: float, font: str = _FONT, *, max_lines: int = 8) -> list[str]:
    """Greedy word wrap of sanitised ``text`` into lines of at most ``usable`` points.

    Explicit ``\\n`` starts a new line.  A word wider than the column is broken at punctuation or
    a case change where there is one (``chain-`` / ``root.crt``), else at the last character that
    fits; ``Paragraph`` would cut it anywhere.  At most ``max_lines`` lines are returned, the
    last one ending in an ellipsis when text was dropped.
    """
    usable = max(usable, 1.0)
    space = _width(" ", font)
    lines: list[str] = []
    for chunk in text.split("\n"):
        line, line_width = "", 0.0
        for word in chunk.split(" "):
            if not word:
                continue
            width = _width(word, font)
            pieces = [word] if width <= usable else _break_word(word, usable, font)
            for index, piece in enumerate(pieces):
                piece_width = width if len(pieces) == 1 else _width(piece, font)
                if index == 0 and line and line_width + space + piece_width <= usable:
                    line, line_width = f"{line} {piece}", line_width + space + piece_width
                else:  # the pieces of a broken word each start a line
                    if line:
                        lines.append(line)
                    line, line_width = piece, piece_width
        lines.append(line)
    return _clip(lines, max_lines, usable, font)


class _Line(NamedTuple):
    text: str
    font: str
    color: Color
    x: float  # left offset inside the cell (hanging indent of a bulleted entry)
    bullet: bool  # draw a bullet at x=0 before this line
    para: Paragraph | None = None  # text Helvetica cannot draw: the wrapped Paragraph that shows ``text``
    height: float = _LEADING


class _TextBlock(Flowable):
    """The pre-wrapped text lines of one table cell, drawn straight onto the canvas.

    The text has already been sanitised and wrapped to the column, so nothing here parses markup:
    hostile text is printed literally.  Height is ``lines x leading`` (the same line height as the
    ``dense_cell`` paragraph style) and the first baseline sits one font size below the top,
    like a ``Paragraph``.
    """

    def __init__(self, lines: Sequence[_Line]) -> None:
        super().__init__()
        self.lines = tuple(lines)
        self._block_height = sum(line.height for line in self.lines)

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        return availWidth, self._block_height

    def draw(self) -> None:
        canv = self.canv
        font: str | None = None
        color: Color | None = None
        top = self._block_height
        for line in self.lines:
            if line.font != font:
                font = line.font
                canv.setFont(font, _FONT_SIZE)
            if line.color is not color:
                color = line.color
                canv.setFillColor(color)
            baseline = top - _FONT_SIZE  # a Paragraph's first baseline too
            if line.bullet:
                canv.drawString(0, baseline, _BULLET)
            if line.para is None:
                canv.drawString(line.x, baseline, line.text)
            else:  # drawOn saves and restores the canvas state: font and colour stay as set here
                line.para.drawOn(canv, line.x, top - line.height)
            top -= line.height

    def getPlainText(self) -> str:
        return "\n".join(line.text for line in self.lines)


_CELL_STYLES: dict[tuple[str, str], ParagraphStyle] = {}


def _cell_style(font: str, color: Color) -> ParagraphStyle:
    """The dense cell style (``dense_cell``: 7 pt on 8.6 pt) in ``font`` and ``color``, for a Paragraph line."""
    key = (font, color.hexval())
    style = _CELL_STYLES.get(key)
    if style is None:
        style = _CELL_STYLES[key] = ParagraphStyle(
            f"CertRegisterCell-{font}-{key[1]}", fontName=font, fontSize=_FONT_SIZE, leading=_LEADING,
            textColor=color, splitLongWords=1,
        )
    return style


_script_cells = threading.local()  # the cells of the table being built in this thread (``_sharing_cells``)


@contextmanager
def _sharing_cells() -> Iterator[None]:
    """While a register table's cells are made, ``_script_lines`` sets each repeated script cell once: a register
    of 1,000 certificates from a few CAs repeats each CA's name in two columns (review 6154912951 m3). The kept
    Paragraphs are only drawn, never changed, and are dropped when the table is made."""
    _script_cells.cells = {}
    try:
        yield
    finally:
        _script_cells.cells = None


def _script_lines(plain: str, usable: float, font: str, color: Color, max_lines: int) -> tuple[Paragraph, str]:
    """``_wrap_script_lines``, once per text, column width, font, colour and line cap within ``_sharing_cells``."""
    cache = getattr(_script_cells, "cells", None)
    if cache is None:
        return _wrap_script_lines(plain, usable, font, color, max_lines)
    key = (plain, usable, font, color.hexval(), max_lines)
    hit = cache.get(key)
    if hit is None:
        hit = cache[key] = _wrap_script_lines(plain, usable, font, color, max_lines)
    return hit


def _wrap_script_lines(plain: str, usable: float, font: str, color: Color, max_lines: int) -> tuple[Paragraph, str]:
    """``plain`` (with letters Helvetica cannot draw: Hindi, Tamil, Chinese...) as a Paragraph wrapped to ``usable``
    points: ``report_fonts.localize_paragraph`` sets each script run in its Noto face, shaped, and a word wider than
    the column is cut between syllables. Escaped (``pdf_text``), so markup in a certificate field still prints literally. Longer than
    ``max_lines`` lines, it is cut at a syllable and ends in an ellipsis, as ``_clip`` does. Returns the Paragraph and
    the text it shows."""
    style = _cell_style(font, color)

    def wrapped(text: str) -> tuple[Paragraph, int]:
        para = Paragraph(pdf_text(text, limit=len(text)), style)  # already sanitised: only escaped here
        para.wrap(usable, 1e6)
        return para, len(para.blPara.lines)

    para, count = wrapped(plain)
    if count <= max_lines:
        return para, plain
    cuts = [c for c in _syllables(plain) if c > 0]
    # The longest prefix (cut at a syllable, with an ellipsis) that fits in ``max_lines`` lines. A Paragraph wrap of
    # shaped text is costly (review 6154912951 m3: a bisection over every cut wrapped each cut cell ~8 times), so the
    # search starts where the first wrap's ``max_lines`` lines end, steps out from there by 1, 2, 4... cuts until it
    # brackets the answer, and bisects that bracket: usually 2 or 3 wraps. Line count grows with the prefix, so this
    # finds the same cut as a bisection over all cuts.
    fits: dict[int, tuple[Paragraph, str] | None] = {}

    def trial(index: int) -> bool:
        if index not in fits:
            shown = plain[: cuts[index]].rstrip() + "\u2026"
            candidate, lines = wrapped(shown)
            fits[index] = (candidate, shown) if lines <= max_lines else None
        return fits[index] is not None

    start = _first_lines_cut(para.blPara.lines, max_lines, cuts)
    if trial(start):  # step up: ``low`` fits, ``high`` is the first index found that does not
        low, step, high = start, 1, len(cuts)
        while low + step < len(cuts):
            if not trial(low + step):
                high = low + step
                break
            low, step = low + step, step * 2
    else:  # step down: ``high`` does not fit, ``low`` is the first index found that does (-1: none does)
        high, step, low = start, 1, -1
        while high - step >= 0:
            if trial(high - step):
                low = high - step
                break
            high, step = high - step, step * 2
    while high - low > 1:
        mid = (low + high) // 2
        if trial(mid):
            low = mid
        else:
            high = mid
    if low < 0:
        return wrapped("\u2026")[0], "\u2026"
    best = fits[low]
    assert best is not None
    return best


def _first_lines_cut(lines: Sequence[Any], max_lines: int, cuts: Sequence[int]) -> int:
    """The index in ``cuts`` where the text of the first ``max_lines`` of ``lines`` (a wrapped Paragraph's lines) ends:
    where ``_script_lines`` starts its search for the cut. A shaped run's glyph
    codes are counted as the text each stands for (``report_fonts`` fonts' ``text_of``: a conjunct is one glyph)."""
    shown = max_lines - 1  # the spaces the line breaks took (none where a long word was cut: a step back then)
    for line in lines[:max_lines]:
        for word in getattr(line, "words", ()):
            text = getattr(word, "text", "") or ""
            text_of = getattr(_font_of(getattr(word, "fontName", "")), "text_of", None)
            shown += len(text) if text_of is None else sum(len(text_of(ord(ch))) for ch in text)
    index = 0
    while index + 1 < len(cuts) and cuts[index + 1] <= shown:
        index += 1
    return index


def _font_of(name: str) -> Any:
    try:
        return getFont(name)
    except (KeyError, AttributeError):
        return None


def _lines(
    text: object,
    usable: float,
    *,
    font: str = _FONT,
    color: Color = COLOR_BODY,
    limit: int = _NAME_CHARS,
    max_lines: int = 8,
    bullet: bool = False,
) -> list[_Line]:
    """Sanitise, clamp and wrap ``text`` into drawable lines (a bulleted entry hangs its text).

    Windows-1252 text is wrapped here and drawn on the canvas in Helvetica, as always. Text with letters of the
    scripts the report's Noto faces draw (Hindi, Tamil, Bengali..., Chinese, Japanese) becomes one Paragraph line
    (``_script_lines``): it printed as "??????" before (review 6153300419 n2)."""
    plain = pdf_plain(text, limit=limit)
    indent = _BULLET_INDENT if bullet else 0.0
    # ``pdf_plain`` returns Windows-1252 and the script characters it keeps: any other character is one Helvetica
    # cannot draw (the same test as comparing with ``pdf_plain(..., keep_scripts=False)``, without sanitising twice)
    if not plain.isascii() and not all(_is_winansi(ch) for ch in plain):
        para, shown = _script_lines(plain, max(usable - indent, 1.0), font, color, max_lines)
        return [_Line(shown, font, color, indent, bullet, para, para.height)]
    wrapped = _wrap(plain, usable - indent, font, max_lines=max_lines)
    return [_Line(part, font, color, indent, bullet and i == 0) for i, part in enumerate(wrapped)]


def _block(*groups: list[_Line]) -> _TextBlock:
    return _TextBlock([line for group in groups for line in group])


def _dash_if_empty(text: object) -> str:
    value = "" if text is None else str(text)
    return value if value.strip() else _DASH


def _date_text(value: str | None) -> str:
    text = (value or "").strip()
    if not text:
        return _DASH
    head = text[:10]
    try:
        date.fromisoformat(head)
    except ValueError:
        return pdf_plain(text, limit=20)
    return head


def _seen_parts(cert: CertAgg) -> list[str]:
    """The Seen cell, one string per line: first -> last date, then the scan count."""
    first, last = fmt_date_utc(cert.first_seen), fmt_date_utc(cert.last_seen)
    span = [first] if first == last else [f"{first} ->", last]
    count = int(cert.scan_count or 0)
    latest = cert.latest_scan_id
    if latest is None:
        return [*span, _count_noun(count, "scan")]
    if count == 1:
        return [*span, f"1 scan (#{latest})"]
    return [*span, _count_noun(count, "scan"), f"latest #{latest}"]


# ---------------------------------------------------------------------------------------------
# Cells
# ---------------------------------------------------------------------------------------------
def _certificate_cell(cert: CertAgg, usable: float) -> _TextBlock:
    """Subject CN in bold, the file name(s) under it, a note when the identity is weak."""
    groups = [_lines(cert.subject_cn or cert.name, usable, font=_FONT_BOLD, max_lines=4)]
    if cert.subject_cn:
        names = [pdf_plain(name, limit=40) for name in cert.file_names] or [cert.name]
        files = _join_limited(names, MAX_FILES_SHOWN)
        groups.append(_lines(files, usable, color=COLOR_SLATE, max_lines=3))
    if not cert.identity_strong:
        groups.append(_lines(authored.IDENTITY_WEAK_NOTE, usable, color=COLOR_SLATE, max_lines=3))
    return _block(*groups)


def _expiry_cell(row: RegisterRow, usable: float) -> list[Flowable]:
    band = row.band.band
    lifecycle = row.estate.lifecycle if row.estate is not None else ""
    # a certificate its provider took out of service (a DELETED AWS Private CA) is never shown as valid (Q3-08)
    chip = status_chip(lifecycle.upper(), "high") if lifecycle else status_chip(
        authored.EXPIRY_BAND_CHIP_TEXT.get(band, band),
        authored.EXPIRY_BAND_TONE.get(band, "unknown"),
    )
    groups = [_lines(row.expiry_note, usable)]
    if lifecycle:
        groups.append(_lines(f"Provider status: {lifecycle}", usable, color=COLOR_SLATE))
    if row.flag_differs:
        groups.append(_lines(authored.CERT_SCAN_FLAG_DIFFERS, usable, color=COLOR_SLATE))
    return [chip, Spacer(1, 2), _block(*groups)]


def _chain_cell(row: RegisterRow, usable: float) -> _TextBlock:
    return _block(*(_lines(text, usable, limit=120, max_lines=8) for text in row.chain_lines))


def _findings_cell(cert: CertAgg, usable: float) -> list[Flowable]:
    impact = (cert.impact or "Low").strip() or "Low"
    chip = status_chip(impact.upper(), tone_for_impact(impact))
    codes = list(cert.finding_codes)
    if not codes:
        text = FINDINGS_NOT_RECORDED if cert.tier == TIER_C else NO_FINDINGS
        return [chip, Spacer(1, 2), _block(_lines(text, usable, color=COLOR_SLATE))]
    many = len(codes) > 1
    groups = [
        _lines(
            f"{authored.finding_label(code)} ({pdf_plain(code, limit=40)})",
            usable,
            limit=_FINDING_CHARS,
            max_lines=7,
            bullet=many,
        )
        for code in codes[:MAX_FINDINGS_SHOWN]
    ]
    if len(codes) > MAX_FINDINGS_SHOWN:
        groups.append(_lines(f"+{len(codes) - MAX_FINDINGS_SHOWN} more", usable, color=COLOR_SLATE))
    return [chip, Spacer(1, 2), _block(*groups)]


def _where_cell(cert: CertAgg, usable: float) -> _TextBlock:
    """``source: path`` per location (newest first), preceded by a count when there are several."""
    shown = cert.locations[:MAX_LOCATIONS_SHOWN]
    total = max(int(cert.locations_total or 0), len(cert.locations))
    many = total > 1
    groups: list[list[_Line]] = []
    if many:
        groups.append(_lines(f"{total} locations", usable, font=_FONT_BOLD))
    for label, path in shown:
        groups.append(
            _lines(
                f"{label}: {path}",
                usable,
                limit=_LOCATION_CHARS,
                max_lines=8,
                bullet=many,
            )
        )
    if total > len(shown):
        groups.append(_lines(f"+{total - len(shown)} more", usable, color=COLOR_SLATE))
    return _block(*groups) if groups else _block(_lines(_DASH, usable))


def _hex_cell(value: str, usable: float, *, keep: int) -> _TextBlock:
    """A thumbprint or serial in groups of eight (the CSV carries the full value); a dash when not recorded."""
    text = (value or "").strip()
    if not text:
        return _block(_lines(_DASH, usable))
    shown = text[:keep] + ("\u2026" if len(text) > keep else "")
    groups = " ".join(shown[i:i + 8] for i in range(0, len(shown), 8))
    return _block(_lines(groups, usable, font="Courier", limit=keep + 12, max_lines=6))


def _text_cell(text: object, usable: float, *, limit: int = _NAME_CHARS) -> _TextBlock:
    return _block(_lines(_dash_if_empty(text), usable, limit=limit))


def _column_widths(columns: Sequence[tuple[str, int]], width: float) -> list[float]:
    """The column widths scaled to ``width`` points (the remainder lands on the last column)."""
    base = float(sum(w for _name, w in columns))
    if abs(width - base) < 1e-6:
        return [float(w) for _name, w in columns]
    widths = [round(w * width / base, 2) for _name, w in columns[:-1]]
    return [*widths, round(width - sum(widths), 2)]


def _row_cells(row: RegisterRow, usable: Sequence[float]) -> list[object]:
    cert = row.cert
    return [
        _text_cell(row.number, usable[_COL_NUMBER]),
        _certificate_cell(cert, usable[_COL_CERT]),
        _hex_cell(row.estate.thumbprint if row.estate else "", usable[_COL_THUMB], keep=16),
        _hex_cell(row.estate.serial if row.estate else "", usable[_COL_SERIAL], keep=40),
        _text_cell(cert.issuer_cn, usable[_COL_ISSUER]),
        _text_cell(row.public_key, usable[_COL_KEY]),
        _text_cell(cert.signature_algorithm, usable[_COL_SIG], limit=40),
        _block(_lines(_date_text(cert.not_before), usable[_COL_VALID], max_lines=1),
               _lines(_date_text(cert.not_after), usable[_COL_VALID], max_lines=1)),
        _expiry_cell(row, usable[_COL_EXPIRY]),
        _chain_cell(row, usable[_COL_CHAIN]),
        _findings_cell(cert, usable[_COL_FINDINGS]),
        _where_cell(cert, usable[_COL_WHERE]),
        _block(*(_lines(part, usable[_COL_SEEN], max_lines=2) for part in _seen_parts(cert))),
        _TextBlock(()),  # Owner (assessor): MANUAL, never pre-filled
        _TextBlock(()),  # Business system (assessor): MANUAL, never pre-filled
    ]


def register_table(rows: Sequence[RegisterRow], width: float, *, as_of: date) -> Table:
    """The 14-column register for ``rows`` (already sorted and capped by the caller)."""
    widths = _column_widths(_COLUMNS, width)
    usable = [w - 2 * _PAD for w in widths]
    headers = [name for name, _w in _COLUMNS]
    headers[_COL_EXPIRY] = f"Expiry as of {fmt_date_utc(as_of)}"
    with _sharing_cells():
        cells = [_row_cells(row, usable) for row in rows]
    return dense_table(
        headers,
        cells,
        widths,
        manual_cols=MANUAL_COLUMNS,
    )


def _appendix_table(certs: Sequence[CertAgg], width: float) -> Table:
    widths = _column_widths(_APPENDIX_COLUMNS, width)
    usable = [w - 2 * _PAD for w in widths]
    body = []
    for number, cert in enumerate(certs, start=1):
        groups: list[list[_Line]] = []
        if cert.locations:
            label, path = cert.locations[0]
            groups.append(_lines(f"{label}: {path}", usable[7], limit=_LOCATION_CHARS))
        more = max(int(cert.locations_total or 0), len(cert.locations)) - 1
        if more > 0:
            groups.append(_lines(f"+{more} more", usable[7], color=COLOR_SLATE))
        body.append(
            [
                _text_cell(number, usable[0]),
                _certificate_cell(cert, usable[1]),
                _text_cell(cert.issuer_cn, usable[2]),
                _text_cell(_public_key(cert), usable[3]),
                _text_cell(_date_text(cert.not_after), usable[4]),
                _text_cell(fmt_date_utc(cert.last_seen), usable[5]),
                _text_cell(int(cert.scan_count or 0), usable[6]),
                _block(*groups) if groups else _text_cell(None, usable[7]),
            ]
        )
    return dense_table([name for name, _w in _APPENDIX_COLUMNS], body, widths)


# ---------------------------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------------------------
def _weak(row: RegisterRow) -> bool:
    if row.estate is not None:
        return weak_crypto(row.estate)
    codes = set(row.cert.finding_codes)
    return bool(codes & WEAK_CERT_CODES) or any(c.startswith("WEAK_") for c in codes)


def _kpi_cards(rows: Sequence[RegisterRow]) -> list[tuple[str, ...]]:
    bands = Counter(row.band.band for row in rows)
    chips = authored.EXPIRY_BAND_CHIP_TEXT
    # the classifier's weak-key / weak-signature verdict (cert_estate.weak_crypto: SP 800-131A disallowed, or a weak
    # code such as RSA_LT_2048, SIG_SHA1, CERT_SELF_SHA1), never a code prefix (staging QA Q3-02: always 0)
    weak = sum(1 for r in rows if _weak(r))
    leaf = sum(1 for r in rows if r.chain_kind == "self_signed_leaf")
    orphan = sum(1 for r in rows if r.chain_kind == "issuer_not_in_estate")
    # hints stay on one line (about 20 characters) so the cards of the strip are equally tall
    return [
        ("Certificates", str(len(rows)), "Unique certificates"),
        ("Expired", str(bands[EXPIRED]), "Past notAfter date", "critical"),
        (chips[LE_30], str(bands[LE_30]), "Due in 0 to 30 days", "high"),
        (chips[LE_90], str(bands[LE_90]), "Due in 31 to 90 days", "medium"),
        ("Weak crypto", str(weak), "Weak key or signature", "high"),
        ("Self-signed leaf", str(leaf), "Self-signed, not a CA", "medium"),
        ("Issuer not found", str(orphan), "Issuer not in estate", "unknown"),
    ]


def _band_definitions(as_of: date) -> dict[str, str]:
    return {
        EXPIRED: f"notAfter date is before {fmt_date_utc(as_of)}",
        LE_30: "Expires in 0 to 30 days",
        LE_90: f"Expires in 31 to {NEAR_EXPIRY_DAYS} days",
        VALID: f"Expires in more than {NEAR_EXPIRY_DAYS} days",
        UNKNOWN: "notAfter date missing or unreadable",
    }


def _bands_table(rows: Sequence[RegisterRow], as_of: date, width: float) -> Table:
    counts = Counter(row.band.band for row in rows)
    definitions = _band_definitions(as_of)
    # the UNKNOWN row only appears when some certificate has no readable notAfter
    bands = [band for band in EXPIRY_BANDS if band != UNKNOWN or counts[UNKNOWN]]
    body = [
        [
            status_chip(
                authored.EXPIRY_BAND_CHIP_TEXT[band], authored.EXPIRY_BAND_TONE.get(band, "unknown")
            ),
            definitions.get(band, ""),
            str(counts[band]),
        ]
        for band in bands
    ]
    widths = [width * 0.18, width * 0.64, width * 0.18]
    return dense_table(["Validity band", "Definition", "Certificates"], body, widths)


def _bullets(items: Sequence[str], styles: Styles) -> list[Flowable]:
    style = ParagraphStyle(
        "CertRegisterBullet", parent=styles["body"], leftIndent=12, bulletIndent=2
    )
    return [Paragraph(pdf_text(item, limit=700), style, bulletText=_BULLET) for item in items]


def _scope_note(estate: EstateResult, view: TeamCbomView | None = None) -> str:
    """What the unique set leaves out, and where the full detail is (the CSV has every column untruncated)."""
    parts = ["The CSV export of this register has one row per certificate in the same order with the full "
             "thumbprint, serial, subject alternative names and every location.",
             # staging QA Q3-04: the hygiene list is this list (cert_hygiene.build reads the same team view)
             "The certificate hygiene list (orphaned / unmanaged) lists the same certificates: the code scans' and "
             "each source's latest collection, with the same thumbprint identity; a certificate no source collects "
             "any more is reported by drift."]
    if estate.deleted_only:
        parts.append(f"{count_phrase(estate.deleted_only)} seen only by deleted sources "
                     f"{'is' if estate.deleted_only == 1 else 'are'} not listed.")
    if estate.provider_deleted:
        parts.append(f"{count_phrase(estate.provider_deleted)} the cloud provider reports deleted "
                     f"{'is' if estate.provider_deleted == 1 else 'are'} not listed: "
                     f"{'; '.join(estate.provider_deleted_ids[:10])}"
                     f"{f' and {estate.provider_deleted - 10} more' if estate.provider_deleted > 10 else ''}.")
    if estate.bundles_skipped:
        parts.append(f"{estate.bundles_skipped} trust-store bundle file row{'s' if estate.bundles_skipped != 1 else ''} "
                     "(a file of CA roots, not one certificate) not counted.")
    # review 6039899144 M4: a newer attempt that read nothing never empties a source; its last real read is listed
    for collection in (view.collections if view is not None else ()):
        note = newer_attempt_note(collection)
        if note:
            parts.append(f"{collection.label}: {note}; the certificates of that last read are listed.")
    return " ".join(parts)


def _omitted_notice(omitted: int, cap: int) -> str:
    noun = "row" if omitted == 1 else "rows"
    return OMITTED_NOTICE.format(omitted=omitted, noun=noun, max_rows=cap)


def _body(view: TeamCbomView, max_rows: int) -> Callable[[Styles, float], list[Flowable]]:
    def body(styles: Styles, width: float) -> list[Flowable]:
        estate = unique_certificates(view)
        rows = register_rows(view, estate)
        earlier = previously_seen(view)
        cap = max(0, int(max_rows))
        shown = rows[:cap]
        as_of_text = fmt_date_utc(view.as_of)
        unique = count_phrase(len(rows))
        story: list[Flowable] = []
        section = 0

        def heading(title: str, min_space: float = 90) -> list[Flowable]:
            """The next numbered section heading (numbers stay consecutive when 4 is absent)."""
            nonlocal section
            section += 1
            flow = section_heading(f"{section}. {title}", styles, min_space=min_space)
            # a level-0 bookmark per section (the PDF outline panel): first the page break, then the mark
            return [flow[0], Bookmark(f"{section}. {title}", f"d8-section-{section}", 0), *flow[1:]]

        story.extend(heading("Summary"))
        story.append(kpi_strip(_kpi_cards(rows), width, max_per_row=7))
        story.append(Spacer(1, 6))

        # the band table is five rows: keep it, its lead and its heading on one page
        *bands_mark, bands_heading = heading(f"Validity bands as of {as_of_text}")
        bands_lead = Paragraph(pdf_text(f"{unique}, validity as of {as_of_text}."), styles["muted"])
        story.append(
            KeepTogether([*bands_mark[1:], bands_heading, bands_lead, _bands_table(rows, view.as_of, width)])
        )
        story.append(Spacer(1, 6))

        story.extend(heading("Certificate register", min_space=150))
        if not rows:
            lead = "No certificates were found in the current scans."
        elif len(shown) < len(rows):
            lead = f"Showing {len(shown)} of {unique}."
        else:
            lead = f"Showing all {unique}."
        intro = REGISTER_INTRO.format(
            le30=authored.EXPIRY_BAND_CHIP_TEXT[LE_30],
            le90=authored.EXPIRY_BAND_CHIP_TEXT[LE_90],
            as_of=as_of_text,
            differs=authored.CERT_SCAN_FLAG_DIFFERS,
        )
        story.append(Paragraph(pdf_text(f"{lead} {intro} {_scope_note(estate, view)}", limit=2400), styles["muted"]))
        story.append(register_table(shown, width, as_of=view.as_of))
        if len(rows) > len(shown):
            story.append(Spacer(1, 4))
            notice = _omitted_notice(len(rows) - len(shown), cap)
            story.append(Paragraph(pdf_text(notice, limit=400), styles["muted"]))
        story.append(Spacer(1, 6))

        if earlier:
            story.extend(heading(authored.PREVIOUSLY_SEEN_TITLE, min_space=120))
            story.append(Paragraph(pdf_text(APPENDIX_INTRO, limit=400), styles["muted"]))
            story.append(_appendix_table(earlier[:cap], width))
            if len(earlier) > cap:
                notice = _omitted_notice(len(earlier) - cap, cap)
                story.append(Paragraph(pdf_text(notice, limit=400), styles["muted"]))
            story.append(Spacer(1, 6))

        story.extend(heading("Discovery limits and manual-field guidance"))
        story.extend(_bullets([*authored.CERT_DISCOVERY_LIMITS, MANUAL_GUIDANCE], styles))
        story.append(Paragraph(pdf_text(authored.CERT_CHAIN_NOTE, limit=500), styles["muted"]))
        story.append(Spacer(1, 6))

        story.extend(heading("Reviewer sign-off", min_space=140))
        story.append(signoff_block(SIGNOFF_ROLES, title=None, width=width))
        return story

    return body


def build_pdf(view: TeamCbomView, *, max_rows: int = MAX_REGISTER_ROWS, ctx: Any = None) -> bytes:
    """Render the Certificate Estate Register for ``view`` and return the PDF bytes.

    ``max_rows`` caps the register (and the "previously seen" table) at that many rows; the rows
    left out are announced ("N further rows omitted") and the KPI strip and validity bands still
    count every certificate.  An empty team still gets a complete document: the "NO COMPLETED
    CBOM SCANS" banner, zero counts and an empty register, never a failure.
    """
    return build_document(ctx=ctx, 
        view=view,
        number=NUMBER,
        report_key=REPORT_KEY,
        title=TITLE,
        landscape=True,
        body=_body(view, max_rows),
    )


__all__ = [
    "CSV_COLUMNS",
    "MANUAL_COLUMNS",
    "MAX_REGISTER_ROWS",
    "NUMBER",
    "REPORT_KEY",
    "TITLE",
    "RegisterRow",
    "build_csv",
    "build_pdf",
    "csv_cell",
    "csv_records",
    "previously_seen",
    "register_rows",
    "register_table",
]


# ---------------------------------------------------------------------------------------------
# CSV (SOW Table 7: D8 is delivered as PDF and CSV)
# ---------------------------------------------------------------------------------------------
CSV_COLUMNS = (
    "row", "sha256_thumbprint", "certificate_key", "serial", "subject", "issuer", "subject_alt_names",
    "key_algorithm", "key_size", "curve", "signature_algorithm", "not_before", "not_after", "days_to_expiry",
    "status", "is_ca", "self_signed", "chain_position", "issuer_thumbprint", "where_seen", "sources", "seen_count",
    "owner", "pqc_class", "impact", "finding_codes", "origin", "first_seen", "last_seen",
)
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r", "|", "%")


def csv_cell(value: Any) -> Any:
    """One CSV cell that a spreadsheet never runs as a formula (OWASP CSV injection): text whose first non-blank
    character is = + - @ | % or a tab / CR gets a leading apostrophe; control characters other than tab and newline
    are dropped. Numbers stay numbers (a negative day count is a number, not a formula)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    text = "".join(ch for ch in str(value) if ch in "\t\n" or ord(ch) >= 32 and ord(ch) != 127)
    if text[:1] in ("\t", "\r") or text.lstrip()[:1] in _FORMULA_LEAD:
        return "'" + text
    return text


def _tri_text(value: bool | None) -> str:
    return "" if value is None else ("true" if value else "false")


def csv_records(view: TeamCbomView) -> list[dict[str, Any]]:
    """The CSV rows: the PDF register's rows (same unique set, same order), every field untruncated."""
    out = []
    for row in register_rows(view):
        cert, record = row.cert, row.estate
        where = record.sightings if record is not None else ()
        out.append({
            "row": row.number,
            "sha256_thumbprint": record.thumbprint if record else "",
            "certificate_key": record.key if record else cert.key,
            "serial": record.serial if record else "",
            "subject": (record.subject if record else "") or cert.subject_cn or cert.name,
            "issuer": (record.issuer if record else "") or cert.issuer_cn or "",
            "subject_alt_names": "; ".join(record.sans) if record else "",
            "key_algorithm": cert.public_key_algorithm or "",
            "key_size": cert.key_size or "",
            "curve": cert.curve or "",
            "signature_algorithm": cert.signature_algorithm or "",
            "not_before": cert.not_before or "",
            "not_after": cert.not_after or "",
            "days_to_expiry": row.band.days_left if row.band.days_left is not None else "",
            "status": record.status if record else row.band.band.lower(),
            "is_ca": _tri_text(cert.is_ca),
            "self_signed": _tri_text(cert.self_signed),
            "chain_position": record.chain_position if record else "unknown",
            "issuer_thumbprint": record.issuer_thumbprint if record else "",
            "where_seen": "; ".join(f"{s.source}: {s.location}" if s.location else s.source for s in where)
            or "; ".join(f"{label}: {path}" for label, path in cert.locations),
            "sources": "; ".join(record.sources) if record else "",
            "seen_count": len(where) if where else max(int(cert.locations_total or 0), len(cert.locations)),
            "owner": "; ".join(record.owners) if record else "",
            "pqc_class": record.pqc_class if record else "",
            "impact": cert.impact or "",
            "finding_codes": " ".join(cert.finding_codes),
            "origin": record.origin if record else "",
            "first_seen": fmt_date_utc(cert.first_seen) if cert.first_seen else "",
            "last_seen": fmt_date_utc(cert.last_seen) if cert.last_seen else "",
        })
    return out


def build_csv(view: TeamCbomView) -> bytes:
    """The register as CSV: UTF-8 with a byte-order mark (Excel reads the encoding), RFC 4180 (comma, double-quote
    escaping, CRLF), one header row, one row per unique certificate in the PDF's order."""
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for record in csv_records(view):
        writer.writerow([csv_cell(record[col]) for col in CSV_COLUMNS])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")
