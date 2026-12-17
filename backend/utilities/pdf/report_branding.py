"""
Shared enterprise PDF branding — dashboard aesthetic matching the HTML report sample.

Visual language (mirrors Enterprise_Security_Report_Sample.html):
- Slate page chrome, white cards, soft gray-200 borders
- Soft severity pills (light bg + dark text)
- 4 KPI metric cards in the executive summary
- Premium tables: soft sticky-style headers, row rules (no heavy grid)
- Monospace for paths, CVEs, packages, snippets
- Dark evidence/code blocks
"""

from __future__ import annotations

import io
import logging
import math
import os
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch, mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics  # noqa: E402 (as the imports around it)
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Image as PlatypusImage,
    Flowable,
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.utilities.pdf.report_fonts import (  # noqa: E402 (as the imports above)
    base_style,
    install_body_fonts,
    needs_unicode_font,
    unicode_paragraph,
)

# every Paragraph of every report: text Helvetica/Courier cannot draw (Indian scripts, CJK, ...) in its Noto face
install_body_fonts()

BRAND_NAME = "Zero Shield"
BRAND_URL = "zeroshield.ai"
BRAND_URL_FULL = "https://zeroshield.ai"
HEADER_HEIGHT = 42
FOOTER_HEIGHT = 40

REPORT_META: Dict[str, Dict[str, str]] = {
    "sast": {
        "title": "SAST Findings",
        "subtitle": "Static Application Security Testing",
        "footer_label": "SAST Report",
        "kicker": "Security Assessment",
        "intro": (
            "Static analysis findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Scan the catalog for priority items, then open matching detail cards "
            "for location, evidence, and remediation guidance."
        ),
    },
    "sbom_sca": {
        "title": "SBOM / SCA Dependencies",
        "subtitle": "Software Bill of Materials & Supply Chain Security",
        "footer_label": "SBOM/SCA Report",
        "kicker": "Security Assessment",
        "intro": (
            "Dependency and bill-of-materials vulnerabilities for this scan. "
            "Package impact and remediation guidance are listed below."
        ),
        "how_to_read": (
            "Use the catalog to identify affected packages, then review each "
            "detail card for CVE context and upgrade guidance."
        ),
    },
    "dast": {
        "title": "DAST Findings",
        "subtitle": "Dynamic Application Security Testing",
        "footer_label": "DAST Report",
        "kicker": "Security Assessment",
        "intro": (
            "Dynamic testing findings against live application endpoints. "
            "Severity, confidence, and remediation steps are included for each issue."
        ),
        "how_to_read": (
            "Filter priority by severity in the catalog, then review URL-level "
            "detail cards for description and recommended fixes."
        ),
    },
    "iac": {
        "title": "IAC Findings",
        "subtitle": "Infrastructure as Code Security Testing",
        "footer_label": "IAC Report",
        "kicker": "Security Assessment",
        "intro": (
            "Infrastructure-as-code findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Scan the catalog for priority misconfigurations, then open matching "
            "detail cards for location, evidence, and remediation guidance."
        ),
    },
    "mcp": {
        "title": "MCP Findings",
        "subtitle": "Model Context Protocol Security Testing",
        "footer_label": "MCP Report",
        "kicker": "Security Assessment",
        "intro": (
            "MCP tool, prompt, and resource findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Use the catalog to identify affected MCP resources, then review each "
            "detail card for description and recommended fixes."
        ),
    },
    "llm": {
        "title": "LLM Findings",
        "subtitle": "Large Language Model Security Benchmark",
        "footer_label": "LLM Report",
        "kicker": "Security Assessment",
        "intro": (
            "LLM benchmark findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Filter priority by severity in the catalog, then review each detail card "
            "for OWASP LLM mappings and remediation guidance."
        ),
    },
    "cbom": {
        "title": "CBOM Findings",
        "subtitle": "Cryptographic Bill of Materials",
        "footer_label": "CBOM Report",
        "kicker": "Security Assessment",
        "intro": (
            "Cryptographic inventory findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Use the catalog to identify weak or quantum-vulnerable algorithms, "
            "then review each detail card for location and upgrade guidance."
        ),
    },
    "ai_bom": {
        "title": "AI BOM Findings",
        "subtitle": "AI Bill of Materials",
        "footer_label": "AI BOM Report",
        "kicker": "Security Assessment",
        "intro": (
            "AI asset inventory findings for this scan. KPI summary first; "
            "catalog and per-finding detail follow."
        ),
        "how_to_read": (
            "Use the catalog to identify high-risk AI assets, then review each "
            "detail card for provider, license, and remediation guidance."
        ),
    },
    # Team-wide CBOM regulatory deliverables (backend/utilities/pdf/cbom_*_pdf.py). Every key
    # needs its own entry: an unknown key silently falls back to the SAST header/footer.
    "cbom_scope_register": {
        # SOW Table 7 ID and title (the Document ID prints D1; the client accepts deliverables by these)
        "sow_id": 1,
        "title": "Scope Baseline and Asset Population Register",
        "subtitle": "Cryptographic Bill of Materials · Team-wide scope and asset population",
        "footer_label": "CBOM Scope Baseline Register",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Register of the sources assessed and the cryptographic asset population "
            "found across all completed CBOM scans of the team."
        ),
        "how_to_read": (
            "Review the sources and asset population first, then complete the cells "
            "marked (assessor) to finalise the assessment boundary."
        ),
    },
    "cbom_methodology": {
        # SOW Table 7 ID and title (the Document ID prints D2; the client accepts deliverables by these)
        "sow_id": 2,
        "title": "Discovery Methodology and Evidence Plan",
        "subtitle": "Cryptographic Bill of Materials · Discovery methodology and evidence plan",
        "footer_label": "CBOM Discovery Methodology",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "How cryptographic assets are discovered, classified and evidenced, with "
            "live figures from the team's completed CBOM scans."
        ),
        "how_to_read": (
            "Read the automated discovery sections first, then complete the manual "
            "discovery checklist and ownership tables marked (assessor)."
        ),
    },
    "cbom_cert_register": {
        # SOW Table 7 ID and title (the Document ID prints D8; the client accepts deliverables by these)
        "sow_id": 8,
        "title": "Certificate Estate Register",
        "subtitle": "Cryptographic Bill of Materials · Team-wide certificate estate",
        "footer_label": "CBOM Certificate Estate Register",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Every unique X.509 certificate found across the team's completed CBOM "
            "scans, with validity, algorithm and trust-chain details."
        ),
        "how_to_read": (
            "Start with the validity bands, then review the register; owner and "
            "business-system columns marked (assessor) are completed by the assessor."
        ),
    },
    "cbom_assurance_register": {
        # SOW Table 7 ID and title (the Document ID prints D10; the client accepts deliverables by these)
        "sow_id": 10,
        "title": "Third-Party Cryptographic Assurance and Attestation Register",
        "subtitle": "Cryptographic Bill of Materials · Third-party assurance and attestations",
        "footer_label": "CBOM Third-Party Assurance Register",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Third-party cryptographic components and the control attestation ledger "
            "rolled up across the team's completed CBOM scans."
        ),
        "how_to_read": (
            "Review the component and attestation tables, then record vendor assurance "
            "evidence in the cells marked (assessor)."
        ),
    },
    "cbom_risk_register": {
        # SOW Table 7 ID and title (the Document ID prints D12; the client accepts deliverables by these)
        "sow_id": 12,
        "title": "Quantum Risk Register",
        "subtitle": "Cryptographic Bill of Materials · Quantum risk grade per asset (Q1-Q4, Q0 kept visible)",
        "footer_label": "CBOM Quantum Risk Register",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Every asset of the team's estate once, with its current quantum risk grade, "
            "every Q0 Unknown gap and its reason, and the gaps closed week by week."
        ),
        "how_to_read": (
            "Q1 Critical to Q4 Low rank quantum risk under the team's Mosca inputs (the documented defaults "
            "where they are not set); Q0 Unknown "
            "means the product could not grade the item, never that it is safe."
        ),
    },
    "cbom_pqc_roadmap": {
        # SOW Table 7 ID and title (the Document ID prints D13; the client accepts deliverables by these)
        "sow_id": 13,
        "title": "PQC Migration Roadmap",
        "subtitle": "Cryptographic Bill of Materials · Post-quantum migration planning",
        "footer_label": "CBOM PQC Migration Roadmap",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Quantum-vulnerable public-key assets across the team's completed CBOM "
            "scans, with the NIST post-quantum target for each."
        ),
        "how_to_read": (
            "Read the regulatory timeline for context. Each row carries its wave, the date to fix any "
            "classical weakness (counted from the day the asset was first found, and marked overdue once past) and "
            "its post-quantum date; waves, dates and owners are proposals for the asset owners to confirm."
        ),
    },
    "cbom_board_report": {
        # SOW Table 7 ID and title (the Document ID prints D14; the client accepts deliverables by these)
        "sow_id": 14,
        "title": "Board / IT Strategy Committee Report",
        "subtitle": "Cryptographic Bill of Materials · Board and executive regulatory report",
        "footer_label": "CBOM Board Report",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Executive view of the team's cryptographic posture, quantum readiness and "
            "regulatory exposure, based on all completed CBOM scans."
        ),
        "how_to_read": (
            "Read the executive summary and material risks first; decisions required "
            "and sign-offs are completed by the named owners."
        ),
    },
    # Posture deliverables (SOW D6, D7, D9). Appended after the six regulatory documents so their
    # headers and footers stay on the entries above.
    "cbom_infra_posture": {
        # SOW Table 7 ID and title (the Document ID prints D6; the client accepts deliverables by these)
        "sow_id": 6,
        "title": "Infrastructure and Cloud Encryption Posture",
        "subtitle": "Cryptographic Bill of Materials · Declared infrastructure encryption",
        "footer_label": "CBOM Infrastructure Posture",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Declared encryption settings for cloud and infrastructure resources across "
            "the team's completed CBOM scans."
        ),
        "how_to_read": (
            "Read the KPI strip and the key and resource registers first, then complete "
            "the cells marked (assessor). A declared setting is not proof of operation."
        ),
    },
    "cbom_network_tls": {
        # SOW Table 7 ID and title (the Document ID prints D7; the client accepts deliverables by these)
        "sow_id": 7,
        "title": "Network, TLS and Crypto Protocol Assessment",
        "subtitle": "Cryptographic Bill of Materials · Declared and imported TLS evidence",
        "footer_label": "CBOM Network TLS Assessment",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Declared listeners, imported TLS result files and the endpoints the team's "
            "CBOM Sources runs probed, across the team's completed CBOM results."
        ),
        "how_to_read": (
            "Read the endpoint register and the protocol matrix first, then complete "
            "the cells marked (assessor). Imported rows reflect the tool's own run."
        ),
    },
    "cbom_data_at_rest": {
        # SOW Table 7 ID and title (the Document ID prints D9; the client accepts deliverables by these)
        "sow_id": 9,
        "title": "Data-at-Rest Encryption Assessment",
        "subtitle": "Cryptographic Bill of Materials · Declared storage encryption",
        "footer_label": "CBOM Data-at-Rest Assessment",
        "kicker": "Regulatory Deliverable",
        "intro": (
            "Declared encryption of stores, backups and disks across the team's "
            "completed CBOM scans. Stored data was not inspected."
        ),
        "how_to_read": (
            "Read the store and backup registers first, then complete the cells marked "
            "(assessor). A declared setting is not proof that stored data is protected."
        ),
    },
}

SEVERITY_MEANING = {
    "CRITICAL": "Immediate remediation required — severe exploitability / impact.",
    "HIGH": "Remediate in the current cycle — significant risk if left open.",
    "MEDIUM": "Schedule remediation — real risk with moderate urgency.",
    "LOW": "Track and harden opportunistically — limited immediate impact.",
    "ERROR": "Remediate in the current cycle — significant risk if left open.",
    "WARNING": "Schedule remediation — real risk with moderate urgency.",
    "INFO": "Informational — review for hardening opportunities.",
    "UNKNOWN": "Unclassified — review manually.",
}

# Brand palette — navy + teal enterprise
BRAND_NAVY = colors.HexColor("#0B1F33")
BRAND_TEAL = colors.HexColor("#0F766E")

PILL_CRITICAL_BG = colors.HexColor("#FFF1F2")
PILL_CRITICAL_FG = colors.HexColor("#9F1239")
PILL_CRITICAL_BD = colors.HexColor("#FECDD3")
PILL_HIGH_BG = colors.HexColor("#FFF7ED")
PILL_HIGH_FG = colors.HexColor("#9A3412")
PILL_HIGH_BD = colors.HexColor("#FED7AA")
PILL_MEDIUM_BG = colors.HexColor("#FFFBEB")
PILL_MEDIUM_FG = colors.HexColor("#92400E")
PILL_MEDIUM_BD = colors.HexColor("#FDE68A")
PILL_LOW_BG = colors.HexColor("#ECFEFF")
PILL_LOW_FG = colors.HexColor("#0E7490")
PILL_LOW_BD = colors.HexColor("#A5F3FC")
PILL_UNKNOWN_BG = colors.HexColor("#F4F4F5")
PILL_UNKNOWN_FG = colors.HexColor("#52525B")
PILL_UNKNOWN_BD = colors.HexColor("#E4E4E7")

KPI_ACCENT_TOTAL = BRAND_TEAL
KPI_ACCENT_CRITICAL = colors.HexColor("#E11D48")
KPI_ACCENT_HIGH = colors.HexColor("#EA580C")
KPI_ACCENT_TIME = BRAND_NAVY
BAR_CRITICAL = colors.HexColor("#E11D48")
BAR_HIGH = colors.HexColor("#EA580C")
BAR_MEDIUM = colors.HexColor("#D97706")
BAR_LOW = colors.HexColor("#0891B2")
BAR_UNKNOWN = colors.HexColor("#64748B")

SEV_CRITICAL = PILL_CRITICAL_FG
SEV_HIGH = PILL_HIGH_FG
SEV_MEDIUM = PILL_MEDIUM_FG
SEV_LOW = PILL_LOW_FG
SEV_UNKNOWN = PILL_UNKNOWN_FG

COLOR_NAVY = BRAND_NAVY
COLOR_SLATE = colors.HexColor("#64748B")
COLOR_BODY = colors.HexColor("#334155")
COLOR_BORDER = colors.HexColor("#E2E8F0")
COLOR_BORDER_STRONG = colors.HexColor("#CBD5E1")
COLOR_CARD_BG = colors.HexColor("#FFFFFF")
COLOR_ROW_ALT = colors.HexColor("#F8FAFC")
COLOR_HEADER = BRAND_NAVY
COLOR_HEADER_SOFT = colors.HexColor("#F1F5F9")
COLOR_PAGE_BG = colors.HexColor("#F1F5F9")
COLOR_CODE_BG = colors.HexColor("#0B1F33")
COLOR_CODE_FG = colors.HexColor("#E2E8F0")
COLOR_WHITE = colors.white
COLOR_LABEL = BRAND_NAVY
CONTENT_WIDTH = 7.1 * inch


def logo_path() -> str:
    return os.path.join(os.path.dirname(__file__), "Zero Shield Logo.png")


def _draw_logo(canvas_obj: canvas.Canvas, x: float, y: float, *, max_height: float = 22) -> float:
    path = logo_path()
    if not os.path.exists(path):
        return 0.0
    try:
        img = ImageReader(path)
        iw, ih = img.getSize()
        scale = max_height / float(ih)
        w, h = iw * scale, ih * scale
        canvas_obj.drawImage(path, x, y, width=w, height=h, mask="auto", preserveAspectRatio=True)
        return float(w)
    except Exception:
        logger.warning("Enterprise report logo failed to draw; continuing without it", exc_info=True)
        return 0.0


def _fit(width: float, height: float, max_w: float, max_h: float) -> Tuple[float, float]:
    scale = min(max_w / float(width), max_h / float(height))
    return width * scale, height * scale


def _client_logo(ctx: Any) -> Optional[Tuple[ImageReader, int, int, str, bool]]:
    """``(reader, width, height, tone, has_alpha)`` for the team logo in this build, or None.

    One reader per build (cached on the context), so every page draws the same image object and
    the PDF stores the image once.
    """
    branding = getattr(ctx, "branding", None)
    if branding is None or not branding.applied:
        return None
    cached = getattr(ctx, "_logo_reader", None)
    if cached is None:
        try:
            cached = (branding.reader(), branding.width, branding.height, branding.tone,
                      getattr(branding, "has_alpha", True))
        except Exception:  # noqa: BLE001 - a broken logo never breaks a report
            logger.warning("report logo skipped while drawing")
            cached = False
        try:
            ctx._logo_reader = cached
        except AttributeError:
            pass
    return cached or None


def _draw_client_logo_chip(
    canvas_obj: canvas.Canvas,
    logo: Tuple[ImageReader, int, int, str, bool],
    x: float,
    center_y: float,
    *,
    max_w: float,
    max_h: float,
    chip: Optional[colors.Color],
    pad: float = 3.0,
) -> float:
    """Draw the client logo (on a rounded chip when ``chip``); returns the width used."""
    reader, iw, ih, _tone, _alpha = logo
    if max_w <= 2 * pad + 8 or max_h <= 2 * pad + 4:
        return 0.0
    w, h = _fit(iw, ih, max_w - 2 * pad, max_h - 2 * pad)
    try:
        if chip is not None:
            canvas_obj.saveState()
            canvas_obj.setFillColor(chip)
            canvas_obj.roundRect(x, center_y - h / 2 - pad, w + 2 * pad, h + 2 * pad, 4, fill=1, stroke=0)
            canvas_obj.restoreState()
        canvas_obj.drawImage(reader, x + pad, center_y - h / 2, width=w, height=h, mask="auto")
    except Exception:  # noqa: BLE001
        logger.warning("report logo failed to draw on a page; continuing without it")
        return 0.0
    return w + 2 * pad


def _cvss_band(severity: str) -> str | None:
    """A numeric CVSS score uses the same colors as its qualitative band. The label stays the number."""
    try:
        score = float((severity or "").strip())
    except ValueError:
        return None
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return None


def severity_color(severity: str) -> colors.Color:
    """Accent / text color for a severity (legacy API)."""
    band = _cvss_band(severity)
    val = band or (severity or "").strip().upper()
    if val in ("CRITICAL",):
        return PILL_CRITICAL_FG
    if val in ("HIGH", "ERROR"):
        return PILL_HIGH_FG
    if val in ("MEDIUM", "WARNING"):
        return PILL_MEDIUM_FG
    if val in ("LOW", "INFO"):
        return PILL_LOW_FG
    return PILL_UNKNOWN_FG


def severity_pill_colors(severity: str) -> Tuple[colors.Color, colors.Color, colors.Color]:
    band = _cvss_band(severity)
    val = band or (severity or "").strip().upper()
    if val in ("CRITICAL",):
        return PILL_CRITICAL_BG, PILL_CRITICAL_FG, PILL_CRITICAL_BD
    if val in ("HIGH", "ERROR"):
        return PILL_HIGH_BG, PILL_HIGH_FG, PILL_HIGH_BD
    if val in ("MEDIUM", "WARNING"):
        return PILL_MEDIUM_BG, PILL_MEDIUM_FG, PILL_MEDIUM_BD
    if val in ("LOW", "INFO"):
        return PILL_LOW_BG, PILL_LOW_FG, PILL_LOW_BD
    return PILL_UNKNOWN_BG, PILL_UNKNOWN_FG, PILL_UNKNOWN_BD


def severity_label(severity: str) -> str:
    val = (severity or "").strip()
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
    }
    upper = val.upper()
    return mapping.get(upper, upper or "UNKNOWN")


def count_label(severity: str) -> str:
    """Canonical title-case label for KPI / breakdown counts (High, Medium, ...)."""
    return severity_label(severity).title()


# Stored enum values (an algorithm type, a crypto strength, an AI asset type) in a reader's words: the PDFs printed
# them through str.title() ("Quantum_Safe", "Ml_Framework", "Ae", "Pke"; staging QA Q2-10).
_ENUM_LABELS = {
    "quantum_safe": "Quantum-safe", "not-applicable": "Not applicable", "ae": "Authenticated encryption (AEAD)",
    "pke": "Public-key encryption", "kdf": "Key derivation (KDF)", "mac": "Message authentication (MAC)",
    "kem": "Key encapsulation (KEM)", "key-agree": "Key agreement", "xof": "Extendable-output function (XOF)",
    "drbg": "Random bit generator (DRBG)", "block-cipher": "Block cipher", "stream-cipher": "Stream cipher",
    "ml_framework": "ML framework", "llm": "LLM", "external_provider": "External provider",
    "local_model_file": "Local model file", "huggingface_model": "Hugging Face model",
    "local_model": "Local model (model card)",
    "secret_credential": "Secret / credential", "model_theft_exposure": "Model access exposure (leaked credential)",
}
_ACRONYMS = {"ml", "ai", "llm", "api", "sdk", "kdf", "mac", "aead", "rsa", "tls", "ssh", "pqc", "jwt", "mcp", "rag",
             "gpu", "url", "id"}


def enum_label(value: Any) -> str:
    """``quantum_safe`` -> "Quantum-safe", ``ml_framework`` -> "ML framework", ``vector_store`` -> "Vector store"."""
    text = str(value or "").strip()
    if not text:
        return "—"
    known = _ENUM_LABELS.get(text.lower())
    if known:
        return known
    words = [w for w in re.split(r"[_\-\s]+", text) if w]
    out = [w.upper() if w.lower() in _ACRONYMS else w.lower() for w in words]
    if out and out[0] == out[0].lower():
        out[0] = out[0][:1].upper() + out[0][1:]
    return " ".join(out)


def color_to_hex(color: colors.Color) -> str:
    """Return ``#rrggbb`` for Paragraph markup. ``Color.hexval()`` is ``0xRRGGBB``."""
    r, g, b = color.bitmap_rgb()
    return f"#{r:02x}{g:02x}{b:02x}"


def mapping_entries(val: Any) -> List[Tuple[str, str]]:
    """Normalize OWASP / compliance / CVE blobs to (key, value) pairs."""
    if val is None:
        return []
    out: List[Tuple[str, str]] = []
    if isinstance(val, dict) and not isinstance(val, list):
        for k, v in val.items():
            if v is None or (isinstance(v, str) and not str(v).strip()):
                continue
            out.append((str(k), str(v)))
        return out
    if isinstance(val, list):
        for item in val:
            if isinstance(item, dict) and item:
                k, v = next(iter(item.items()))
                if v is None or (isinstance(v, str) and not str(v).strip()):
                    continue
                out.append((str(k), str(v)))
            elif item is not None and str(item).strip():
                out.append(("", str(item)))
        return out
    if str(val).strip():
        return [("", str(val))]
    return []


def mapping_rows(val: Any, *, label: str, limit: int = 6) -> List[List[str]]:
    """Format mapping blobs as [label, 'key: value'] rows for finding cards."""
    entries = mapping_entries(val)
    rows: List[List[str]] = []
    for k, v in entries[:limit]:
        # a stored enum key (CRYPTOGRAPHIC_FAILURES, ISO27001_A10_CRYPTOGRAPHY) next to its own readable label
        # ("A02:2021 - Cryptographic Failures") is not printed (staging QA Q2-10: raw enums in the PDF)
        enum_key = bool(re.fullmatch(r"[A-Z0-9]+(?:_[A-Z0-9]+)+", str(k or ""))) and bool(v)
        # "LLM02: LLM02:2025 - …": a key its value already starts with is not printed twice (QA stg3 Q3-08)
        repeated = bool(k) and str(v).startswith(str(k))
        text = f"{k}: {v}" if k and not enum_key and not repeated else v
        rows.append([label, text])
    leftover = len(entries) - limit
    if leftover > 0:
        rows.append([label, f"… and {leftover} more"])
    return rows


def split_scan_payload(data: Any) -> Tuple[Any, Optional[float], Dict[str, Any]]:
    """Unwrap ``{results, duration_of_scan}`` worker payloads.

    Returns ``(inner, duration_seconds, raw_dict)``. A bare list is returned as
    inner with no duration so existing list-only callers keep working.

    Export passes the full ``scan_data`` dict so duration / BOM compliance
    appendices survive, but PDF generators never dump that dict wholesale —
    they only render allowlisted finding fields (title, severity, location,
    description, evidence, remediation, OWASP/compliance mappings). Keys such
    as ``metadata``, raw BOM JSON blobs, and other non-finding payloads must
    not appear as free-form PDF text.
    """
    if isinstance(data, list):
        return data, None, {}
    if isinstance(data, dict):
        duration: Optional[float] = None
        raw_dur = data.get("duration_of_scan")
        if raw_dur is not None and raw_dur != "":
            try:
                duration = float(raw_dur)
            except (TypeError, ValueError):
                duration = None
        if "results" in data:
            return data.get("results"), duration, data
        return data, duration, data
    return data, None, {}


def elapsed_seconds(started_at: Any, completed_at: Any) -> Optional[float]:
    """Wall-clock scan duration from the scan row; None if unusable."""
    if not started_at or not completed_at:
        return None
    # Scan.created_at / last_updated are written aware but read back naive.
    if (started_at.tzinfo is None) != (completed_at.tzinfo is None):
        started_at = started_at.replace(tzinfo=None)
        completed_at = completed_at.replace(tzinfo=None)
    seconds = (completed_at - started_at).total_seconds()
    return seconds if seconds >= 0 else None


def with_scan_duration(data: Any, started_at: Any = None, completed_at: Any = None) -> Any:
    """Attach duration_of_scan when the payload has none."""
    fallback = elapsed_seconds(started_at, completed_at)
    if fallback is None:
        return data
    if isinstance(data, dict):
        if data.get("duration_of_scan") in (None, ""):
            return {**data, "duration_of_scan": fallback}
        return data
    if isinstance(data, list):
        return {"results": data, "duration_of_scan": fallback}
    return data


def report_generated(*, long: bool = False, now: datetime | None = None) -> str:
    """When a scan report was built, in UTC and labelled so, as the run report states its time (``cbom_run_pdf``,
    ``%b %d, %Y · %H:%M UTC``): ``Nov 23, 2026 · 17:05 UTC`` (cover chip), ``November 23, 2026 at 17:05 UTC`` with
    ``long`` (overview row). It used to be the server's local time without a zone (UTC in the containers, unstated)."""
    at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return at.strftime("%B %d, %Y at %H:%M UTC" if long else "%b %d, %Y · %H:%M UTC")


def format_scan_duration(seconds: Any) -> str:
    """Format seconds as the sample KPI string (``2m 14s``, ``45s``, ``—``)."""
    if seconds is None or seconds == "":
        return "—"
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        return "—"
    if value < 0:
        return "—"
    if value < 1:
        return "<1s"
    total = int(round(value))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


# tempfile.mkdtemp(prefix="repo_") lives under the process temp dir
# (/tmp, %TEMP%, macOS /var/folders/.../T). Require that parent so project
# paths like src/repo_utils/foo.py are not truncated. Leading-segment form
# covers workers that stored repo_<id>/... without the temp parent.
_CLONE_ROOT_RE = re.compile(
    r"(?i)(?:^|/)(?:tmp|temp|var/folders/[^/]+/[^/]+/T)/repo_[^/]+/"
)
# {8,} so repo_utils (5 chars after repo_) is kept, but UUID-length clone dirs strip.
_LEADING_CLONE_RE = re.compile(r"(?i)^repo_[a-z0-9_]{8,}/")


def relative_scan_path(path: Any) -> str:
    """Strip clone prefixes like ``/tmp/repo_<id>/`` from a filesystem path."""
    raw = str(path or "").strip().replace("\\", "/")
    if not raw:
        return ""
    m = _CLONE_ROOT_RE.search(raw)
    if m:
        stripped = raw[m.end() :]
        return stripped or raw
    m = _LEADING_CLONE_RE.match(raw)
    if m:
        stripped = raw[m.end() :]
        return stripped or raw
    return raw


def path_cell_markup(path: str, *, font: str = "Courier", size: float = 7.5, width: float = 2.25 * inch - 16) -> str:
    """A file path as Paragraph markup that wraps at its ``/`` separators, never inside a name (QA stg4 q3 Q3-14:
    ``third_party/other-vendor-model/p`` + ``ytorch_model.bin``). Segments are packed greedily into lines of at most
    ``width`` points; a single name longer than a line is left to the Paragraph."""
    from reportlab.pdfbase.pdfmetrics import stringWidth

    text = str(path or "")
    parts = [p + "/" for p in text.split("/")[:-1]] + [text.split("/")[-1]]
    lines: list[str] = []
    line = ""
    for part in parts:
        if line and stringWidth(line + part, font, size) > width:
            lines.append(line)
            line = part
        else:
            line += part
    if line:
        lines.append(line)
    return "<br/>".join(escape_html(x) for x in lines)


def finding_location(row: Any) -> str:
    """Catalog/detail location from API finding keys (never invent)."""
    if not isinstance(row, dict):
        return "—"
    loc = row.get("location")
    if isinstance(loc, str) and loc.strip():
        return relative_scan_path(loc.strip()) or loc.strip()
    if isinstance(loc, dict):
        filename = loc.get("filename") or loc.get("file") or loc.get("path") or ""
        path = relative_scan_path(filename) if filename else ""
        line = loc.get("start_line")
        if line in (None, "", "?"):
            line = loc.get("line")
        if path and line not in (None, "", "?"):
            return f"{path}:{line}"
        if path:
            return path
    dep = row.get("dependency")
    if isinstance(dep, str) and dep.strip():
        return dep.strip()
    deps = row.get("dependencies")
    if isinstance(deps, list) and deps:
        first = deps[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
        if first:
            return str(first)
    title = str(row.get("title") or "").strip()
    if title and ("/" in title or title.endswith((".json", ".lock", ".py", ".tf", ".js", ".ts"))):
        cleaned = relative_scan_path(title)
        if cleaned:
            return cleaned
    return "—"


def make_enterprise_document(output_path: str) -> SimpleDocTemplate:
    return SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=56,
        bottomMargin=52,
    )


def append_bom_compliance_sections(
    story: List[Any],
    scan_results: Any,
    styles: Optional[Dict[str, ParagraphStyle]] = None,
) -> None:
    """Append RBI + CERT-In appendix when the scan payload is a dict.

    Failures are logged and swallowed so a missing appendix cannot break export.
    """
    if not isinstance(scan_results, dict):
        return
    styles = styles or get_report_styles()
    try:
        from backend.utilities.pdf.rbi_compliance_pdf import append_rbi_compliance_pdf_section
        from backend.utilities.pdf.certin_compliance_pdf import (
            append_certin_compliance_pdf_section,
        )

        append_rbi_compliance_pdf_section(
            story,
            scan_results,
            styles["heading"],
            styles["body"],
            styles["table_cell"],
        )
        append_certin_compliance_pdf_section(
            story,
            scan_results,
            styles["heading"],
            styles["body"],
            styles["table_cell"],
        )
    except Exception:
        logger.warning("BOM compliance appendix failed; continuing PDF export", exc_info=True)


def wrap_at_separators(text: str, style: ParagraphStyle, width: float, separators: str = "-/:_.") -> str:
    """Escaped Paragraph markup of ``text`` broken into lines of at most ``width`` points, only after one of
    ``separators`` (a path at "/" and ":", an id or a primitive at "-"), so a narrow table column never breaks a
    word in the middle ("block-ciph er"). A single part wider than the column is left to the paragraph."""
    from reportlab.pdfbase.pdfmetrics import stringWidth

    parts: List[str] = []
    current = ""
    for ch in text:
        current += ch
        if ch in separators:
            parts.append(current)
            current = ""
    if current:
        parts.append(current)
    lines: List[str] = []
    line = ""
    for part in parts:
        if line and stringWidth(line + part, style.fontName, style.fontSize) > width:
            lines.append(line)
            line = part
        else:
            line += part
    if line:
        lines.append(line)
    return "<br/>".join(escape_html(x) for x in lines)


def escape_html(text: Any) -> str:
    if text is None:
        return ""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def mono(text: Any, *, size: int = 8) -> str:
    return f'<font face="Courier" size="{size}">{escape_html(text)}</font>'


def _count_sev(severity_counts: Dict[str, int], *keys: str) -> int:
    targets = {k.lower() for k in keys}
    total = 0
    for raw, n in severity_counts.items():
        low = str(raw).strip().lower()
        if low in targets:
            total += int(n or 0)
    return total


def get_report_styles() -> Dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "DashTitle",
            parent=base["Heading1"],
            fontSize=18,
            textColor=COLOR_NAVY,
            spaceAfter=2,
            spaceBefore=0,
            fontName="Helvetica-Bold",
            leading=22,
        ),
        "kicker": ParagraphStyle(
            "DashKicker",
            parent=base["Normal"],
            fontSize=8,
            fontName="Helvetica-Bold",
            textColor=COLOR_SLATE,
            spaceAfter=2,
            leading=10,
        ),
        "subtitle": ParagraphStyle(
            "DashSubtitle",
            parent=base["Normal"],
            fontSize=9,
            textColor=COLOR_SLATE,
            spaceAfter=8,
            leading=12,
            fontName="Helvetica",
        ),
        "heading": ParagraphStyle(
            "DashHeading",
            parent=base["Heading2"],
            fontSize=11,
            textColor=COLOR_LABEL,
            spaceAfter=6,
            spaceBefore=8,
            fontName="Helvetica-Bold",
            leading=14,
        ),
        "panel_title": ParagraphStyle(
            "DashPanelTitle",
            parent=base["Normal"],
            fontSize=11,
            textColor=COLOR_NAVY,
            fontName="Helvetica-Bold",
            leading=14,
        ),
        "panel_meta": ParagraphStyle(
            "DashPanelMeta",
            parent=base["Normal"],
            fontSize=8,
            textColor=COLOR_SLATE,
            fontName="Courier",
            leading=10,
            alignment=TA_CENTER,
        ),
        "finding_title": ParagraphStyle(
            "DashFindingTitle",
            parent=base["Normal"],
            fontSize=9.5,
            textColor=COLOR_LABEL,
            spaceAfter=0,
            spaceBefore=0,
            fontName="Helvetica-Bold",
            leading=12,
        ),
        "section": ParagraphStyle(
            "DashSection",
            parent=base["Normal"],
            fontSize=7.5,
            fontName="Helvetica-Bold",
            textColor=COLOR_SLATE,
            spaceAfter=3,
            spaceBefore=0,
            leading=9,
        ),
        "body": ParagraphStyle(
            "DashBody",
            parent=base["Normal"],
            fontSize=8.5,
            spaceAfter=4,
            spaceBefore=0,
            leading=11.5,
            textColor=COLOR_BODY,
            fontName="Helvetica",
            alignment=TA_JUSTIFY,
        ),
        "muted": ParagraphStyle(
            "DashMuted",
            parent=base["Normal"],
            fontSize=8,
            spaceAfter=6,
            spaceBefore=0,
            leading=11,
            textColor=COLOR_SLATE,
            fontName="Helvetica",
        ),
        "table_cell": ParagraphStyle(
            "DashTableCell",
            parent=base["Normal"],
            fontSize=8,
            leading=10.5,
            textColor=COLOR_BODY,
            fontName="Helvetica",
        ),
        "table_header": ParagraphStyle(
            "DashTableHeader",
            parent=base["Normal"],
            fontSize=7.5,
            leading=9,
            textColor=COLOR_SLATE,
            fontName="Helvetica-Bold",
        ),
        "table_label": ParagraphStyle(
            "DashTableLabel",
            parent=base["Normal"],
            fontSize=8,
            leading=10.5,
            textColor=COLOR_LABEL,
            fontName="Helvetica-Bold",
        ),
        "mono_cell": ParagraphStyle(
            "DashMonoCell",
            parent=base["Normal"],
            fontSize=7.5,
            leading=10,
            textColor=COLOR_BODY,
            fontName="Courier",
        ),
        "badge": ParagraphStyle(
            "DashBadge",
            parent=base["Normal"],
            fontSize=6.5,
            leading=8,
            textColor=PILL_CRITICAL_FG,
            fontName="Helvetica-Bold",
            alignment=TA_CENTER,
        ),
        "kpi_label": ParagraphStyle(
            "DashKpiLabel",
            parent=base["Normal"],
            fontSize=8,
            textColor=COLOR_SLATE,
            fontName="Helvetica-Bold",
            leading=10,
        ),
        "kpi_value": ParagraphStyle(
            "DashKpiValue",
            parent=base["Normal"],
            fontSize=20,
            textColor=COLOR_NAVY,
            fontName="Helvetica-Bold",
            leading=24,
        ),
        "kpi_hint": ParagraphStyle(
            "DashKpiHint",
            parent=base["Normal"],
            fontSize=7,
            textColor=COLOR_SLATE,
            fontName="Helvetica",
            leading=9,
        ),
        "meta_label": ParagraphStyle(
            "DashMetaLabel",
            parent=base["Normal"],
            fontSize=6.5,
            textColor=COLOR_SLATE,
            fontName="Helvetica-Bold",
            leading=8,
        ),
        "meta_value": ParagraphStyle(
            "DashMetaValue",
            parent=base["Normal"],
            fontSize=8.5,
            textColor=COLOR_NAVY,
            fontName="Helvetica-Bold",
            leading=11,
        ),
        "code": ParagraphStyle(
            "DashCode",
            parent=base["Code"],
            fontSize=7.5,
            fontName="Courier",
            spaceAfter=0,
            spaceBefore=0,
            leftIndent=0,
            rightIndent=0,
            backColor=COLOR_CODE_BG,
            borderColor=COLOR_CODE_BG,
            borderWidth=0,
            borderPadding=6,
            textColor=COLOR_CODE_FG,
            leading=9.5,
        ),
        "section_kicker": ParagraphStyle(
            "DashSectionKicker",
            parent=base["Normal"],
            fontSize=7,
            fontName="Helvetica-Bold",
            textColor=COLOR_SLATE,
            spaceAfter=2,
            leading=9,
        ),
    }


# ---------------------------------------------------------------------------
# Cover / footer / page chrome  (HTML-like slate canvas — no classic title cover)
# ---------------------------------------------------------------------------


def draw_page_background(canvas_obj: canvas.Canvas, doc: SimpleDocTemplate) -> None:
    page_width, page_height = doc.pagesize
    canvas_obj.saveState()
    canvas_obj.setFillColor(COLOR_PAGE_BG)
    canvas_obj.rect(0, 0, page_width, page_height, fill=1, stroke=0)
    canvas_obj.restoreState()


def draw_page_header(
    canvas_obj: canvas.Canvas,
    doc: SimpleDocTemplate,
    *,
    report_key: str = "sast",
    ctx: Any = None,
) -> None:
    """Navy brand bar with Zero Shield logo + zeroshield.ai on every page.

    With a team logo (``ctx.branding``), the client logo sits after the Zero Shield text block,
    on a white chip unless the logo is light (then straight on navy), never reaching the label.
    """
    meta = REPORT_META.get(report_key, REPORT_META["sast"])
    page_width, page_height = doc.pagesize
    margin = 36
    bar_h = HEADER_HEIGHT
    y0 = page_height - bar_h

    canvas_obj.saveState()
    canvas_obj.setFillColor(BRAND_NAVY)
    canvas_obj.rect(0, y0, page_width, bar_h, fill=1, stroke=0)
    canvas_obj.setFillColor(BRAND_TEAL)
    canvas_obj.rect(0, y0 - 2.5, page_width, 2.5, fill=1, stroke=0)

    logo_w = _draw_logo(canvas_obj, margin, y0 + 9, max_height=24)
    text_x = margin + (logo_w + 8 if logo_w else 0)

    canvas_obj.setFillColor(COLOR_WHITE)
    canvas_obj.setFont("Helvetica-Bold", 10)
    canvas_obj.drawString(text_x, y0 + 22, BRAND_NAME.upper())
    canvas_obj.setFont("Helvetica", 7.5)
    canvas_obj.setFillColor(colors.HexColor("#99F6E4"))
    canvas_obj.drawString(text_x, y0 + 10, BRAND_URL)

    label_text = "CONFIDENTIAL" if ctx is None else ctx.label_text.upper()
    canvas_obj.setFillColor(COLOR_WHITE)
    canvas_obj.setFont("Helvetica-Bold", 8)
    canvas_obj.drawRightString(page_width - margin, y0 + 22, meta["footer_label"])
    if label_text:
        canvas_obj.setFont("Helvetica", 7)
        canvas_obj.setFillColor(colors.HexColor("#94A3B8"))
        canvas_obj.drawRightString(page_width - margin, y0 + 10, label_text)

    logo = _client_logo(ctx)
    if logo is not None:
        text_end = text_x + max(
            canvas_obj.stringWidth(BRAND_NAME.upper(), "Helvetica-Bold", 10),
            canvas_obj.stringWidth(BRAND_URL, "Helvetica", 7.5),
        )
        right_start = page_width - margin - max(
            canvas_obj.stringWidth(meta["footer_label"], "Helvetica-Bold", 8),
            canvas_obj.stringWidth(label_text, "Helvetica", 7) if label_text else 0.0,
        )
        x = text_end + 16
        landscape = page_width > page_height
        max_w = min(160.0 if landscape else 120.0, right_start - 12 - x)
        canvas_obj.setStrokeColor(colors.HexColor("#334E68"))
        canvas_obj.setLineWidth(0.6)
        canvas_obj.line(text_end + 8, y0 + 9, text_end + 8, y0 + bar_h - 9)
        # a transparent dark mark needs white behind it on navy; an opaque logo brings its own background
        chip = COLOR_WHITE if logo[4] and logo[3] != "light" else None
        _draw_client_logo_chip(canvas_obj, logo, x, y0 + bar_h / 2, max_w=max_w, max_h=28, chip=chip)
    canvas_obj.restoreState()


def draw_standard_footer(
    canvas_obj: canvas.Canvas,
    doc: SimpleDocTemplate,
    *,
    report_key: str = "sast",
    ctx: Any = None,
) -> None:
    """Footer with logo, zeroshield.ai, report label, page number."""
    meta = REPORT_META.get(report_key, REPORT_META["sast"])
    page_width, _ = doc.pagesize
    margin = 36

    canvas_obj.saveState()
    canvas_obj.setFillColor(COLOR_WHITE)
    canvas_obj.rect(0, 0, page_width, FOOTER_HEIGHT, fill=1, stroke=0)
    canvas_obj.setStrokeColor(COLOR_BORDER_STRONG)
    canvas_obj.setLineWidth(0.7)
    canvas_obj.line(margin, FOOTER_HEIGHT - 1, page_width - margin, FOOTER_HEIGHT - 1)

    logo_w = _draw_logo(canvas_obj, margin, 10, max_height=16)
    text_x = margin + (logo_w + 6 if logo_w else 0)

    canvas_obj.setFillColor(BRAND_NAVY)
    canvas_obj.setFont("Helvetica-Bold", 7)
    canvas_obj.drawString(text_x, 18, BRAND_NAME)
    canvas_obj.setFillColor(BRAND_TEAL)
    canvas_obj.setFont("Helvetica", 7)
    canvas_obj.drawString(text_x, 8, BRAND_URL_FULL)

    canvas_obj.setFillColor(COLOR_SLATE)
    canvas_obj.setFont("Helvetica", 7)
    if ctx is None:
        centre = f"{meta['footer_label']}  ·  Confidential"
    else:
        centre = meta["footer_label"] + ctx.footer_suffix()
        if ctx.label_text:
            centre += f"  ·  {ctx.label_text}"
    canvas_obj.drawCentredString(page_width / 2.0, 14, centre)

    canvas_obj.setFillColor(BRAND_NAVY)
    canvas_obj.setFont("Helvetica-Bold", 8)
    canvas_obj.drawRightString(page_width - margin, 14, f"Page {canvas_obj.getPageNumber()}")
    canvas_obj.restoreState()


def draw_enterprise_cover_page(
    canvas_obj: canvas.Canvas,
    doc: SimpleDocTemplate,
    *,
    report_key: str,
    generated_at: Optional[datetime] = None,
    ctx: Any = None,
) -> None:
    draw_page_background(canvas_obj, doc)
    draw_page_header(canvas_obj, doc, report_key=report_key, ctx=ctx)
    draw_standard_footer(canvas_obj, doc, report_key=report_key, ctx=ctx)


def make_cover_callback(report_key: str, ctx: Any = None):
    def _on_first_page(canvas_obj: canvas.Canvas, doc: SimpleDocTemplate) -> None:
        draw_enterprise_cover_page(canvas_obj, doc, report_key=report_key, ctx=ctx)

    return _on_first_page


def make_footer_callback(report_key: str, ctx: Any = None):
    def _on_later_pages(canvas_obj: canvas.Canvas, doc: SimpleDocTemplate) -> None:
        draw_page_background(canvas_obj, doc)
        draw_page_header(canvas_obj, doc, report_key=report_key, ctx=ctx)
        draw_standard_footer(canvas_obj, doc, report_key=report_key, ctx=ctx)

    return _on_later_pages


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------


def severity_badge(severity: str, styles: Dict[str, ParagraphStyle], *, width: float = 0.78 * inch) -> Table:
    """Soft pill badge — light background, dark text (HTML sample)."""
    label = severity_label(severity)
    bg, fg, bd = severity_pill_colors(severity)
    badge_style = ParagraphStyle(
        f"Pill_{label}",
        parent=styles["badge"],
        textColor=fg,
        fontSize=6.5,
        leading=8,
        alignment=TA_CENTER,
        fontName="Helvetica-Bold",
    )
    badge = Table(
        [[Paragraph(escape_html(label), badge_style)]],
        colWidths=[width],
        rowHeights=[15],
    )
    badge.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 0.6, bd),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("ROUNDEDCORNERS", [6, 6, 6, 6]),
            ]
        )
    )
    return badge


#: The tallest a table row may be, in points. A reportlab table splits between rows, never inside one, so a row taller
#: than the frame (672 pt on a letter page with these reports' margins) stops the whole PDF with a ``LayoutError``. A
#: row of at most a third of a page can always be placed; a longer one is split into continuation rows.
MAX_ROW_HEIGHT = 220.0
_TALL = 1_000_000.0


_SHAPED: Dict[str, bool] = {}
_WIDEST: Dict[str, float] = {}


def _shaped_font(name: str) -> bool:
    """A TrueType font: its text may be shaped (ligatures, kerning), so its widths are not its characters' widths."""
    if name not in _SHAPED:
        from reportlab.pdfbase.ttfonts import TTFont  # noqa: PLC0415

        font = pdfmetrics.getFont(name)
        _SHAPED[name] = isinstance(font, TTFont)
        if not _SHAPED[name]:  # the widest glyph of the font's encoding, in 1/1000 em
            _WIDEST[name] = float(max(font.widths))
    return _SHAPED[name]


def _paragraph_height_bound(para: Paragraph, width: float, exact: bool) -> Optional[float]:
    """At least the height ``para.wrap(width, ...)`` gives, computed from its text's width without breaking lines (review
    6131653658 m3: wrapping every cell and card once more only to test its height cost about 15% on large reports).

    ReportLab breaks lines greedily: a line ends only when the next word does not fit, so a line plus the first word
    of the next is wider than the line width less one space. Each character is counted at most twice that way, so a
    paragraph of total advance ``T`` in lines at least ``a`` wide less one space has at most ``ceil(2T / a)`` lines,
    plus one per explicit line break; its height is lines x leading. ``T`` is the characters' count times the font's
    widest glyph; with ``exact``, where that gives more than one line, also the text's ``stringWidth`` (the widths
    ReportLab breaks lines with), and the smaller count is kept. None (the
    caller wraps it) for what this does not model: a bullet, CJK wrapping, autoLeading, a TrueType run (it may be
    shaped). Text in the standard fonts is Windows-1252 here (``report_fonts`` moved the rest to TrueType faces)."""
    style = para.style
    auto = getattr(para, "autoLeading", getattr(style, "autoLeading", ""))
    if para.bulletText or style.wordWrap or auto not in ("", "off", None):
        return None
    rough = exact_total = 0.0
    breaks = 0
    widest_space = exact_space = 0.0
    texts = []
    for frag in para.frags:
        text = getattr(frag, "text", None)
        if text is None or hasattr(frag, "cbDefn") or _shaped_font(frag.fontName):
            return None
        if getattr(frag, "lineBreak", False):
            breaks += 1
        if text:
            widest = _WIDEST[frag.fontName] * frag.fontSize / 1000.0
            rough += len(text) * widest
            widest_space = max(widest_space, widest)
            texts.append((text, frag))
    base = width - style.leftIndent - style.rightIndent - max(style.firstLineIndent, 0.0)

    def lines(total: float, space: float) -> Optional[int]:
        line = base - space
        if line <= 1.0:
            return None
        return breaks + max(1, math.ceil(2.0 * total / line)) + (1 if breaks else 0)

    count = lines(rough, widest_space)
    least = breaks + 1 + (1 if breaks else 0)  # what lines() gives for any text: the rough bound cannot be beaten
    if exact and (count is None or count > least):  # the rough bound may be loose: measure the text
        for text, frag in texts:
            exact_total += pdfmetrics.stringWidth(text, frag.fontName, frag.fontSize)
            exact_space = max(exact_space, pdfmetrics.stringWidth(" ", frag.fontName, frag.fontSize))
        measured = lines(exact_total, exact_space)
        count = measured if count is None or (measured is not None and measured < count) else count
    return None if count is None else count * style.leading


def fits_within(flowable: Any, width: float, limit: float) -> bool:
    """``flowable`` is surely no taller than ``limit`` at ``width`` (``height_bound``). False means "not shown": the
    caller wraps it."""
    bound = height_bound(flowable, width)
    return bound is not None and bound <= limit


def height_bound(flowable: Any, width: float, *, exact: bool = True) -> Optional[float]:
    """At least the height ``flowable`` takes at ``width``, without laying out its text (``_paragraph_height_bound``):
    Paragraphs, Spacers, Preformatted text and Tables of fixed column widths made of them; None for anything else, or
    when a part has no bound (the caller then wraps it, as before)."""
    if type(flowable) is Paragraph:  # not XPreformatted (its own line rules)
        # kept on the paragraph per width: a card's cells were bounded at the same widths by bound_row_heights
        key = (width, exact)
        cached = flowable.__dict__.get("_zs_height_bound")
        if cached is not None and cached[0] == key:
            return cached[1]
        bound = _paragraph_height_bound(flowable, width, exact)
        flowable._zs_height_bound = (key, bound)
        return bound
    if isinstance(flowable, Spacer):
        return float(flowable.height)
    if isinstance(flowable, Preformatted):
        return flowable.style.leading * len(flowable.lines)
    if isinstance(flowable, Table):
        return _table_height_bound(flowable, exact)
    return None


def _table_height_bound(table: Table, exact: bool) -> Optional[float]:
    widths = table._argW
    if table._spanCmds or not widths or not all(isinstance(w, (int, float)) for w in widths):
        return None
    minimum = getattr(table, "_minRowHeights", None) or [0.0] * len(table._cellvalues)
    total = 0.0
    for i, (values, cell_styles) in enumerate(zip(table._cellvalues, table._cellStyles)):
        if table._argH[i] is not None:
            total += table._argH[i]
            continue
        tallest = 0.0
        for value, cell, w in zip(values, cell_styles, widths):
            if isinstance(value, (list, tuple, Flowable)):
                inner = w - cell.leftPadding - cell.rightPadding
                height = 0.0
                for part in (value if isinstance(value, (list, tuple)) else [value]):
                    bound = height_bound(part, inner, exact=exact)
                    if bound is None:
                        return None
                    height += bound + part.getSpaceBefore() + part.getSpaceAfter()
            else:
                lines = len((value is not None and str(value) or "").split("\n"))
                height = (cell.leading or 1.2 * cell.fontsize) * lines
            tallest = max(tallest, height + cell.topPadding + cell.bottomPadding)
        total += max(minimum[i], tallest)
    return total


def _paragraph_parts(cell: Paragraph, width: float, budget: float) -> List[Any]:
    """``cell`` cut, at line breaks, into pieces of at most ``budget`` points high (one piece when it fits)."""
    parts: List[Any] = []
    rest: Any = cell
    while rest.wrap(width, _TALL)[1] > budget:
        pieces = rest.split(width, budget)
        if len(pieces) < 2:  # not one line fits (cannot happen at these sizes): keep what is left whole
            break
        parts.append(pieces[0])
        rest = pieces[1]
    parts.append(rest)
    return parts


def bound_row_heights(
    rows: Sequence[Sequence[Any]],
    col_widths: Sequence[float],
    *,
    h_pad: float,
    v_pad: float,
    max_height: float = MAX_ROW_HEIGHT,
    continued_style: Optional[ParagraphStyle] = None,
    continued_suffix: str = "(continued)",
) -> List[List[Any]]:
    """``rows`` with every row whose text would be taller than ``max_height`` split into continuation rows.

    A long list in one cell (the model calls of every AI sub-project, every unreadable notebook) is cut at line breaks
    into consecutive rows of the same table, so the table continues on the next page under its repeated header and
    no text is lost or shrunk. Only ``Paragraph`` cells are cut; other cells (a badge, a nested table) stay on the
    first row. On a continuation row the first column at least an inch wide, when its own text is used up, repeats
    that text (shortened) followed by ``continued_suffix``: "Sources (continued)" in a key/value table, the finding's
    name with "(cont.)" in a catalog, so a row that starts a page says what it continues (a narrow "#" column stays
    blank). ``h_pad`` / ``v_pad`` are the table's left+right / top+bottom cell padding, each side. Rows that fit are
    returned as they are (the same objects)."""
    out: List[List[Any]] = []
    budget = max_height - 2 * v_pad
    for row in rows:
        cells = list(row)
        widths = [max(float(w) - 2 * h_pad, 1.0) for w in col_widths]
        heights = []  # wrapped only when the cheap bound cannot show the cell fits (review 6131653658 m3)
        for c, w in zip(cells, widths):
            if isinstance(c, Paragraph):
                heights.append(0.0 if fits_within(c, w, budget) else c.wrap(w, _TALL)[1])
        if not heights or max(heights) <= budget:
            out.append(row)  # type: ignore[arg-type]
            continue
        parts = [_paragraph_parts(c, w, budget) if isinstance(c, Paragraph) else [c] for c, w in zip(cells, widths)]
        named = next((i for i, w in enumerate(col_widths) if float(w) >= inch), None)  # a narrow "#" stays blank
        for k in range(max(len(p) for p in parts)):
            new_row: List[Any] = []
            for i, p in enumerate(parts):
                if k < len(p):
                    new_row.append(p[k])
                elif i == named and k > 0:
                    new_row.append(_continued_cell(cells[i], continued_style, continued_suffix))
                else:
                    new_row.append("")
            out.append(new_row)
    return out


#: how much of a cell's text a continuation row repeats before its "(continued)"
CONTINUED_NAME_MAX = 60


def _continued_cell(cell: Any, style: Optional[ParagraphStyle], suffix: str) -> Any:
    """The cell a continuation row shows under ``cell`` once ``cell``'s text is used up: its text (shortened), then
    ``suffix``, in ``cell``'s own style (the report's style, not the one ``report_fonts`` derived for its scripts)."""
    if isinstance(cell, Paragraph):
        name = " ".join("".join(getattr(f, "text", "") for f in cell.frags).split())
        style = style or base_style(cell.style)
    else:
        name = " ".join(str(cell or "").split())
    label = f"{clip_text(name, CONTINUED_NAME_MAX)} {suffix}" if name else suffix
    return Paragraph(escape_html(label), style) if style is not None else label


#: the longest masthead title printed (a repository or project name), in characters
TITLE_MAX = 160


def clip_text(text: Any, limit: int) -> str:
    """``text`` as a string of at most ``limit`` characters, shortened with an ellipsis."""
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


#: the most a single unsplittable block (a catalog panel, a finding card) may take: the 672 pt frame less a margin
BLOCK_MAX_HEIGHT = 600.0


def row_height(row: Sequence[Any], col_widths: Sequence[float], *, h_pad: float, v_pad: float) -> float:
    """The height a table row of ``row`` takes in columns of ``col_widths`` (cell padding ``h_pad`` / ``v_pad``)."""
    tallest = 0.0
    for cell, width in zip(row, col_widths):
        if isinstance(cell, Flowable):
            tallest = max(tallest, cell.wrap(max(float(width) - 2 * h_pad, 1.0), _TALL)[1])
    return tallest + 2 * v_pad


def _base_table_style() -> List[Any]:
    """Premium table: soft header, bottom borders only (HTML-like)."""
    return [
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_HEADER_SOFT),
        ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_SLATE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, COLOR_BORDER_STRONG),
        ("LINEBELOW", (0, 1), (-1, -2), 0.5, COLOR_BORDER),
        ("BACKGROUND", (0, 1), (-1, -1), COLOR_WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, COLOR_BORDER),
    ]


def key_value_table(
    rows: Sequence[Tuple[str, str]],
    *,
    styles: Dict[str, ParagraphStyle],
    mono_labels: Optional[Sequence[str]] = None,
    label_width: float = 1.55 * inch,
    value_width: float = 4.85 * inch,
) -> Table:
    mono_set = {m.lower() for m in (mono_labels or [])}
    data = []
    for label, value in rows:
        if not value:
            continue
        value_style = styles["mono_cell"] if label.lower() in mono_set else styles["table_cell"]
        data.append(
            [
                Paragraph(escape_html(label), styles["table_label"]),
                Paragraph(escape_html(str(value)), value_style),
            ]
        )
    if not data:
        data = [[Paragraph("—", styles["muted"]), Paragraph("—", styles["muted"])]]
    data = bound_row_heights(data, [label_width, value_width], h_pad=8, v_pad=5)
    table = Table(data, colWidths=[label_width, value_width])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), COLOR_HEADER_SOFT),
                ("BACKGROUND", (1, 0), (1, -1), COLOR_WHITE),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, COLOR_BORDER),
                ("BOX", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def styled_data_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    styles: Dict[str, ParagraphStyle],
    col_widths: Optional[List[float]] = None,
    severity_col: Optional[int] = None,
) -> Table:
    header_row = [Paragraph(escape_html(h).upper(), styles["table_header"]) for h in headers]
    body: List[List[Any]] = [header_row]
    for row in rows:
        cells: List[Any] = []
        for i, cell in enumerate(row):
            if isinstance(cell, (Paragraph, Table, Flowable)):
                cells.append(cell)
            elif severity_col is not None and i == severity_col and str(cell):  # a continuation row has no badge
                cells.append(severity_badge(str(cell), styles, width=0.72 * inch))
            else:
                cells.append(Paragraph(escape_html(str(cell)), styles["table_cell"]))
        body.append(cells)
    if col_widths:  # no row taller than MAX_ROW_HEIGHT (paddings: _base_table_style)
        body = [body[0], *bound_row_heights(body[1:], col_widths, h_pad=8, v_pad=7)]
    table = Table(body, colWidths=col_widths, repeatRows=1)
    style_cmds = _base_table_style()
    if severity_col is not None:
        style_cmds.append(("ALIGN", (severity_col, 1), (severity_col, -1), "CENTER"))
        style_cmds.append(("VALIGN", (severity_col, 1), (severity_col, -1), "MIDDLE"))
    table.setStyle(TableStyle(style_cmds))
    return table


def card_shell(inner: Flowable, *, severity: str = "", content_width: float = CONTENT_WIDTH) -> Table:
    accent_w = 3.0
    if severity:
        shell = Table(
            [["", inner]],
            colWidths=[accent_w, content_width - accent_w],
        )
        shell.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, 0), severity_color(severity)),
                    ("BACKGROUND", (1, 0), (1, 0), COLOR_CARD_BG),
                    ("BOX", (0, 0), (-1, -1), 0.7, COLOR_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROUNDEDCORNERS", [8, 8, 8, 8]),
                ]
            )
        )
        return shell

    shell = Table([[inner]], colWidths=[content_width])
    shell.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.7, COLOR_BORDER),
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_CARD_BG),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROUNDEDCORNERS", [8, 8, 8, 8]),
            ]
        )
    )
    return shell


def padded_block(flowables: Sequence[Any], *, pad: float = 8, width: float = CONTENT_WIDTH - 14) -> Table:
    rows = [[f] for f in flowables]
    wrap = Table(rows, colWidths=[width])
    wrap.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), pad),
                ("RIGHTPADDING", (0, 0), (-1, -1), pad),
                ("TOPPADDING", (0, 0), (0, 0), pad),
                ("BOTTOMPADDING", (0, -1), (0, -1), pad),
                ("TOPPADDING", (0, 1), (0, -2), 0),
                ("BOTTOMPADDING", (0, 0), (0, -2), 2),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return wrap


def severity_meaning(severity: str) -> str:
    return SEVERITY_MEANING.get(severity_label(severity), SEVERITY_MEANING["UNKNOWN"])


def _kpi_card(label: str, value: str, hint: str, accent: colors.Color, styles: Dict[str, ParagraphStyle], width: float) -> Table:
    inner = Table(
        [
            [Paragraph(escape_html(label), styles["kpi_label"])],
            [Paragraph(escape_html(value), styles["kpi_value"])],
            [Paragraph(escape_html(hint), styles["kpi_hint"])],
        ],
        colWidths=[width - 6],
    )
    inner.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (0, 0), 10),
                ("BOTTOMPADDING", (0, -1), (0, -1), 10),
                ("TOPPADDING", (0, 1), (0, 1), 4),
                ("BOTTOMPADDING", (0, 0), (0, 1), 0),
                ("TOPPADDING", (0, 2), (0, 2), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    card = Table([["", inner]], colWidths=[3.0, width - 3.0])
    card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), accent),
                ("BACKGROUND", (1, 0), (1, 0), COLOR_WHITE),
                ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#E5E7EB")),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROUNDEDCORNERS", [8, 8, 8, 8]),
            ]
        )
    )
    return card


NOT_ASSESSED_HEADLINE = "Not assessed"
# printed in place of the method line when there is no score to explain
NOT_ASSESSED_METHOD = (
    "Not assessed. {reason} A risk score and grade are given only when cryptographic assets were inventoried and "
    "their findings can be read: with nothing to judge, a 0 / A would be an assurance this report cannot give."
)


def grade_colors(grade: str, *, unverified: bool = False) -> Tuple[Any, Any]:
    """``(background, text)`` of the headline's grade letter: green A/B, amber C, red D/F, grey without a grade ("—":
    an incomplete or unscored scan or run, never the green of a good grade; review 6112258694 of #505). A grade that
    is only the worst case of unverified findings is amber, never the red of a confirmed Critical (QA round 3, N5)."""
    if unverified and grade not in ("A", "—"):
        return PILL_MEDIUM_BG, PILL_MEDIUM_FG
    if grade in ("D", "F"):
        return PILL_CRITICAL_BG, PILL_CRITICAL_FG
    if grade == "C":
        return PILL_MEDIUM_BG, PILL_MEDIUM_FG
    if grade not in ("A", "B"):
        return colors.HexColor("#F4F4F5"), colors.HexColor("#71717A")
    return colors.HexColor("#ECFDF5"), colors.HexColor("#047857")


def build_kpi_grid(
    *,
    total_issues: int,
    critical: int,
    high: int,
    scan_time: str,
    styles: Dict[str, ParagraphStyle],
    total_hint: str = "Across this scan",
    risk_score: Optional[int] = None,
    risk_grade: Optional[str] = None,
    risk_band: Optional[str] = None,
    time_hint: str = "Completed successfully",
    risk_not_assessed: Optional[str] = None,
    risk_unverified: bool = False,
) -> Table:
    """``risk_not_assessed``: the reason a CBOM has no risk score (nothing was inventoried to judge): the card prints
    "Not assessed" and the reason, with no grade letter and no band word (review 6108374811 of #505).
    ``risk_unverified``: the score is the worst case of unverified findings only (an SBOM's guessed-version matches):
    the grade letter is amber, never the red of a confirmed Critical (QA round 3, N5)."""
    gap = 6
    # Risk + 4 metrics — compress slightly when risk present
    if risk_score is not None or risk_not_assessed is not None:
        widths_ratio = [1.25, 0.95, 0.85, 0.85, 0.95]
        total_ratio = sum(widths_ratio)
        card_widths = [(CONTENT_WIDTH - 4 * gap) * (r / total_ratio) for r in widths_ratio]
        risk_inner_bits: List[Any] = []
        grade = risk_grade or "—"
        grade_bg, grade_fg = grade_colors(grade, unverified=risk_unverified)
        grade_cell = Table(
            # an unverified worst case has no confirmed grade letter: the words below name it (m4-11)
            [[Paragraph(escape_html("?" if risk_unverified and risk_score is not None else grade), ParagraphStyle("Grade", fontName="Helvetica-Bold", fontSize=16, textColor=grade_fg, alignment=TA_CENTER, leading=18))]],
            colWidths=[28],
            rowHeights=[28],
        )
        grade_cell.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), grade_bg),
                    ("BOX", (0, 0), (-1, -1), 0.5, grade_fg),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("ROUNDEDCORNERS", [6, 6, 6, 6]),
                ]
            )
        )
        value_cell = Paragraph(str(risk_score), styles["kpi_value"])
        band_text = risk_band or ""
        if risk_unverified and risk_score is not None:
            # the page's words (frontend riskCellText / riskCellHint): "Unverified · worst case F" as the headline and
            # the number under it, never a confirmed-looking "F 100" (staging QA round 4 q2 m4-11)
            value_cell = Paragraph(escape_html(unverified_headline(grade)),
                                   ParagraphStyle("RiskUnverified", parent=styles["kpi_value"], fontSize=12, leading=15))
            band_text = f"{risk_score} of 100 · worst case of the unverified findings"
        risk_text = Table(
            [
                [Paragraph("Risk score", styles["kpi_label"])],
                [value_cell],
                [Paragraph(escape_html(band_text), styles["kpi_hint"])],
            ],
            # inside the card (left padding 10, grade cell 32, gap 8, most of the right padding): a longer band
            # ("Incomplete run: ...", "Moderate risk (unverified)") wraps instead of running off the card (6112258694)
            colWidths=[card_widths[0] - 60],
        )
        risk_text.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        risk_row = Table([[grade_cell, risk_text]], colWidths=[32, card_widths[0] - 52])
        risk_row.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (1, 0), (1, 0), 0),
                    ("LEFTPADDING", (1, 0), (1, 0), 8),
                ]
            )
        )
        if risk_not_assessed is not None:
            # no grade letter, no number, no band word: the words and why
            said = ParagraphStyle("RiskNotAssessed", parent=styles["kpi_value"], fontSize=12, leading=15)
            risk_row = Table(
                [
                    [Paragraph("Risk score", styles["kpi_label"])],
                    [Paragraph(NOT_ASSESSED_HEADLINE, said)],
                    [Paragraph(escape_html(risk_not_assessed), styles["kpi_hint"])],
                ],
                colWidths=[card_widths[0] - 24],
            )
            risk_row.setStyle(
                TableStyle(
                    [
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                    ]
                )
            )
        # wrap risk as a fake kpi via accent card
        risk_pad = Table([[risk_row]], colWidths=[card_widths[0] - 6])
        risk_pad.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        risk_card = Table([["", risk_pad]], colWidths=[3.0, card_widths[0] - 3.0])
        risk_card.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, 0), KPI_ACCENT_TIME),
                    ("BACKGROUND", (1, 0), (1, 0), COLOR_WHITE),
                    ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#E4E4E7")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROUNDEDCORNERS", [8, 8, 8, 8]),
                ]
            )
        )
        cards = [
            risk_card,
            _kpi_card("Total Issues", str(total_issues), total_hint, KPI_ACCENT_TOTAL, styles, card_widths[1]),
            _kpi_card("Critical", str(critical), "Immediate remediation", KPI_ACCENT_CRITICAL, styles, card_widths[2]),
            _kpi_card("High", str(high), "Current sprint priority", KPI_ACCENT_HIGH, styles, card_widths[3]),
            _kpi_card("Scan Time", scan_time or "—", time_hint, KPI_ACCENT_TIME, styles, card_widths[4]),
        ]
        widths = card_widths
    else:
        card_w = (CONTENT_WIDTH - 3 * gap) / 4.0
        cards = [
            _kpi_card("Total Issues", str(total_issues), total_hint, KPI_ACCENT_TOTAL, styles, card_w),
            _kpi_card("Critical", str(critical), "Immediate remediation required", KPI_ACCENT_CRITICAL, styles, card_w),
            _kpi_card("High", str(high), "Prioritize in current sprint", KPI_ACCENT_HIGH, styles, card_w),
            _kpi_card("Scan Time", scan_time or "—", time_hint, KPI_ACCENT_TIME, styles, card_w),
        ]
        widths = [card_w] * 4

    row: List[Any] = []
    col_widths: List[float] = []
    for i, c in enumerate(cards):
        if i:
            row.append("")
            col_widths.append(gap)
        row.append(c)
        col_widths.append(widths[i])
    grid = Table([row], colWidths=col_widths)
    grid.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return grid


def compute_risk_score(critical: int, high: int, medium: int, low: int) -> Tuple[int, str, str]:
    """``(score, grade, words)`` of these counts: the shared posture (``compute_posture_risk_score``). It was the bare
    ``min(100, 4 x (10C + 5H + 2M + 1L))``: one Critical graded 40 / C and fifteen Highs 100 / F on the reports that
    still called it (the CBOM Board Report D14, the CBOM run PDF), against 70 / F and 69 / D everywhere else (review
    6065663183 of #505, 3). One score, so a caller can no longer pick the unbounded one."""
    return compute_posture_risk_score(critical, high, medium, low)


# The method of compute_posture_risk_score (aibom/src/aibom/score/posture.py), printed under the headline.
POSTURE_METHOD = (
    "0 to 100 = 4 x (10 per Critical + 5 per High + 2 per Medium + 1 per Low), at most 100, set by the worst "
    "severity found: any Critical scores at least 70 (F), any High at least 50 and at most 69 (D), any Medium at "
    "least 15 and at most 49 (B, C), Low only at most 14 (A). Grades: A under 15, B 15-29, C 30-49, D 50-69, F 70 or more."
)


def unverified_headline(grade: Any) -> str:
    """The words of a score that is only the worst case of unverified findings: "Unverified · worst case F" (QA round
    3, N5), the results page's words (frontend riskCellText), never "Critical risk"."""
    return f"Unverified · worst case {grade}"


# what "unverified" means, printed after the SBOM PDF's method (QA round 3, N5)
SBOM_UNVERIFIED_METHOD = (
    "Unverified: a vulnerability matched on a version guessed from a manifest range (for example >=1.2 with no lock "
    "file) is listed but not counted, because the installed version may not be affected. When such matches are the "
    "only vulnerabilities, the score is their worst case, shown as \"Unverified · worst case\" with its grade, not a "
    "confirmed grade; pin exact versions (a lock file) to confirm or clear them."
)


# The CBOM scan and run PDFs print this after the method (review 6066492618 of #505, 4): what the score leaves out.
CBOM_METHOD_NOTE = (
    "Findings in test, fixture or example code are listed but not scored; a setting no crypto call is proven to read "
    "is unverified: its worst case is the score, marked unverified, only when nothing else was found."
)


def compute_posture_risk_score(critical: int, high: int, medium: int, low: int) -> Tuple[int, str, str]:
    """The AI BOM grade: ``compute_risk_score`` kept in the worst severity's band (critical 70-100: F, high 50-69:
    D, medium 15-49: B/C, low 0-14: A, nothing: A). Computed by the engine's own function and table
    (``aibom/src/aibom/score/posture.py``, loaded by ``aibom_posture``), so the PDF and the dashboard band agree."""
    from backend.utilities.pdf.aibom_posture import posture_risk

    return posture_risk(critical, high, medium, low)


def compute_risk_score_band(score: int) -> Tuple[int, str, str]:
    """The grade and words of a 0-100 score, from the engine's one grade table (``POSTURE_GRADES``)."""
    from backend.utilities.pdf.aibom_posture import engine_posture

    engine = engine_posture()
    grade, band = engine.posture_grade(score)
    return score, str(grade), str(engine.posture_label(band))


def _prints_method(posture_method: Optional[bool], risk_score_fn: Any) -> bool:
    """Whether a headline is the shared posture and prints its method line: the explicit ``posture_method`` flag (a
    caller passing its own function over the posture, as the CBOM scan PDF with #500); unset, when the function is the
    shared posture or none (the default is the posture)."""
    if posture_method is not None:
        return bool(posture_method)
    return risk_score_fn is None or risk_score_fn is compute_posture_risk_score


def build_severity_bar(
    *,
    critical: int,
    high: int,
    medium: int,
    low: int,
    styles: Dict[str, ParagraphStyle],
    unknown: int = 0,
) -> Table:
    """CSS-flex-style stacked severity bar for PDF."""
    parts = [
        (critical, BAR_CRITICAL, "Critical"),
        (high, BAR_HIGH, "High"),
        (medium, BAR_MEDIUM, "Medium"),
        (low, BAR_LOW, "Low"),
    ]
    if unknown:
        parts.append((unknown, BAR_UNKNOWN, "Unknown"))
    total = sum(n for n, _, _ in parts) or 1
    seg_row: List[Any] = []
    seg_widths: List[float] = []
    usable = CONTENT_WIDTH - 24
    for n, color, _ in parts:
        if n <= 0:
            continue
        w = max(usable * (n / total), 8)
        cell = Table([[""]], colWidths=[w], rowHeights=[10])
        cell.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), color),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        seg_row.append(cell)
        seg_widths.append(w)
    if not seg_row:
        seg_row = [""]
        seg_widths = [usable]
    track = Table([seg_row], colWidths=seg_widths)
    track.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BOX", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
                ("ROUNDEDCORNERS", [6, 6, 6, 6]),
            ]
        )
    )
    legend_bits = []
    for n, color, label in parts:
        legend_bits.append(
            Paragraph(
                f'<font color="{color_to_hex(color)}"><b>■</b></font> {label} <b>{n}</b>',
                styles["kpi_hint"],
            )
        )
    col_w = CONTENT_WIDTH / float(len(legend_bits) or 1)
    legend = Table([legend_bits], colWidths=[col_w] * len(legend_bits))
    legend.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    head = Paragraph("Vulnerability breakdown", styles["panel_title"])
    inner = padded_block([head, Spacer(1, 8), track, legend], pad=12, width=CONTENT_WIDTH - 16)
    return card_shell(inner)


def build_meta_strip(
    chips: Sequence[Tuple[str, str]],
    *,
    styles: Dict[str, ParagraphStyle],
) -> Table:
    if not chips:
        return Table([[""]])
    n = len(chips)
    gap = 6
    chip_w = (CONTENT_WIDTH - gap * max(0, n - 1)) / float(n)
    cells: List[Any] = []
    widths: List[float] = []
    for i, (label, value) in enumerate(chips):
        if i:
            cells.append("")
            widths.append(gap)
        chip_inner = Table(
            [
                [Paragraph(escape_html(label).upper(), styles["meta_label"])],
                # a chip is one cell of a one-row strip: a long value (a project name) is shortened, never taller
                # than a page
                [Paragraph(escape_html(clip_text(value, TITLE_MAX)), styles["meta_value"])],
            ],
            colWidths=[chip_w - 2],
        )
        chip_inner.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (0, 0), 8),
                    ("BOTTOMPADDING", (0, -1), (0, -1), 8),
                    ("TOPPADDING", (0, 1), (0, 1), 2),
                    ("BOTTOMPADDING", (0, 0), (0, 0), 0),
                ]
            )
        )
        chip = Table([[chip_inner]], colWidths=[chip_w])
        chip.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_WHITE),
                    ("BOX", (0, 0), (-1, -1), 0.6, COLOR_BORDER),
                    ("ROUNDEDCORNERS", [6, 6, 6, 6]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        cells.append(chip)
        widths.append(chip_w)
    strip = Table([cells], colWidths=widths)
    strip.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return strip


def append_report_masthead(
    story: List[Any],
    *,
    report_key: str,
    project_name: str = "Security Scan",
    org_label: str = "Zero Shield",
    styles: Optional[Dict[str, ParagraphStyle]] = None,
    ctx: Any = None,
) -> None:
    """Dense title block under the canvas header (logo lives in header/footer).

    With a team logo or a "prepared for" name, the right column shows them (the cover of the
    report); with options that shape the content, a "Report scope" block follows.
    """
    styles = styles or get_report_styles()
    meta = REPORT_META.get(report_key, REPORT_META["sast"])
    options = getattr(ctx, "options", None)
    if options is not None and options.title:
        project_name = options.title
    brand_style = ParagraphStyle(
        "BrandUrl",
        parent=styles["muted"],
        fontSize=8,
        textColor=BRAND_TEAL,
        fontName="Helvetica-Bold",
        alignment=TA_RIGHT,
        leading=10,
    )
    left = Table(
        [
            [Paragraph(escape_html(f"{org_label} · {meta.get('kicker', 'Security Assessment')}").upper(), styles["kicker"])],
            [_title_paragraph(project_name, styles["title"])],
            [Paragraph(escape_html(meta["subtitle"]), styles["subtitle"])],
        ],
        colWidths=[CONTENT_WIDTH * 0.68],
    )
    left.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    right_rows: List[List[Any]] = [
        [Paragraph(BRAND_URL, brand_style)],
        [Paragraph(escape_html(meta["footer_label"]), styles["panel_meta"])],
    ]
    cover = masthead_cover_rows(ctx, width=CONTENT_WIDTH * 0.32, styles=styles)
    if cover:
        right_rows = cover + right_rows
    right = Table(
        right_rows,
        colWidths=[CONTENT_WIDTH * 0.32],
    )
    right.setStyle(
        TableStyle(
            [
                ("ALIGN", (0, 0), (-1, -1), "RIGHT"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    row = Table([[left, right]], colWidths=[CONTENT_WIDTH * 0.68, CONTENT_WIDTH * 0.32])
    row.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    story.append(row)
    story.append(Spacer(1, 0.06 * inch))
    append_scope_block(story, ctx, styles=styles)


def masthead_cover_rows(ctx: Any, *, width: float, styles: Dict[str, ParagraphStyle],
                        align: str = "RIGHT", max_h: float = 44.0) -> List[List[Any]]:
    """Rows for the cover's client block: the team logo and "Prepared for <name>".

    Empty without a logo and without a name, so the default cover is unchanged. A light logo
    gets a navy chip so it stays visible on the white page.
    """
    options = getattr(ctx, "options", None)
    logo = _client_logo(ctx)
    prepared = options.prepared_for if options is not None else None
    if logo is None and not prepared:
        return []
    rows: List[List[Any]] = []
    if logo is not None:
        _reader, iw, ih, tone, _alpha = logo
        w, h = _fit(iw, ih, min(150.0, width), max_h)
        image = PlatypusImage(io.BytesIO(ctx.branding.png), width=w, height=h, mask="auto")
        image.hAlign = align
        if tone == "light":
            chip = Table([[image]], colWidths=[w + 10], rowHeights=[h + 10])
            chip.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), BRAND_NAVY),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("ROUNDEDCORNERS", [4, 4, 4, 4]),
            ]))
            chip.hAlign = align
            rows.append([chip])
        else:
            rows.append([image])
    if prepared:
        style = ParagraphStyle(
            "PreparedFor",
            parent=styles["muted"],
            fontSize=8,
            leading=10,
            alignment=TA_RIGHT if align == "RIGHT" else TA_LEFT,
        )
        if needs_unicode_font(prepared):  # other scripts: Noto, shaped (Windows-1252 keeps the line below, unchanged)
            rows.append([unicode_paragraph(prepared, style, bold=True, before="Prepared for ")])
        else:
            rows.append([Paragraph(f"Prepared for <b>{escape_html(prepared)}</b>", style)])
    return rows


def _title_paragraph(title: str, style: ParagraphStyle) -> Paragraph:
    """The masthead title: Helvetica as before, or the Noto fonts for a title in another script. A title longer than
    ``TITLE_MAX`` characters is shortened with an ellipsis: the masthead is one table cell and cannot split."""
    title = clip_text(title, TITLE_MAX)
    if needs_unicode_font(title):
        return unicode_paragraph(title, style, bold=True)
    return Paragraph(escape_html(title), style)


def append_scope_block(story: List[Any], ctx: Any, *, styles: Optional[Dict[str, ParagraphStyle]] = None) -> None:
    """The 'Report scope' panel: printed only when options change what the report contains."""
    if ctx is None or not hasattr(ctx, "scope_lines"):
        return
    lines = ctx.scope_lines()
    if not lines:
        return
    styles = styles or get_report_styles()
    bits: List[Any] = [Paragraph("REPORT SCOPE", styles["section_kicker"])]
    bits.extend(Paragraph(escape_html(line), styles["muted"]) for line in lines)
    bits.append(Paragraph(
        "This is not the full report: findings or sections were left out on purpose. "
        "Export the Full report to see everything.",
        styles["muted"],
    ))
    story.append(card_shell(padded_block(bits, pad=8, width=CONTENT_WIDTH - 14), severity="Medium"))
    story.append(Spacer(1, 0.06 * inch))


def panel_wrap(title: str, meta: str, body: Flowable, *, styles: Dict[str, ParagraphStyle]) -> Table:
    head = Table(
        [
            [
                Paragraph(escape_html(title), styles["panel_title"]),
                Paragraph(escape_html(meta), styles["panel_meta"]),
            ]
        ],
        colWidths=[CONTENT_WIDTH * 0.72, CONTENT_WIDTH * 0.28],
    )
    head.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_WHITE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ("LINEBELOW", (0, 0), (-1, -1), 0.6, COLOR_BORDER),
                ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ]
        )
    )
    wrap = Table([[head], [body]], colWidths=[CONTENT_WIDTH])
    wrap.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.7, COLOR_BORDER),
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_WHITE),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("ROUNDEDCORNERS", [8, 8, 8, 8]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return wrap


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------


def append_executive_summary(
    story: List[Any],
    *,
    report_key: str,
    overview_rows: Sequence[Tuple[str, str]],
    severity_counts: Dict[str, int],
    styles: Optional[Dict[str, ParagraphStyle]] = None,
    extra_tables: Optional[Sequence[Tuple[str, Sequence[str], Sequence[Sequence[Any]], Optional[List[float]]]]] = None,
    project_name: Optional[str] = None,
    scan_time: Optional[str] = None,
    meta_chips: Optional[Sequence[Tuple[str, str]]] = None,
    scan_time_hint: str = "Completed successfully",
    ctx: Any = None,
    risk_score_fn: Optional[Callable[[int, int, int, int], Tuple[int, str, str]]] = None,
    unverified: int = 0,
    risk_override: Optional[Tuple[Any, str, str]] = None,
    posture_method: Optional[bool] = None,
    method_note: Optional[str] = None,
    not_assessed: Optional[str] = None,
    not_assessed_method: Optional[str] = None,
    risk_note: Optional[str] = None,
    risk_unverified: bool = False,
) -> None:
    """``unverified``: findings listed in the catalogue but left out of the counts and the grade (an SBOM match on
    a version read from a manifest range); the headline says how many, so it agrees with the catalogue.
    ``risk_override``: ``(score, grade, words)`` to print instead of ``risk_score_fn``'s: ``("—", "—", "Incomplete
    scan")`` for a scan that cannot be scored, or an SBOM's worst-case score over its unverified matches, its words
    marked "(unverified)" (``risk_scale`` statuses; review 6064315680 of #505).
    ``not_assessed``: the reason a CBOM scan or run has no risk score (the roll-up's ``scan_not_assessed``: no
    cryptographic asset inventoried, or only legacy rows without finding data). The headline card then prints "Not
    assessed" and the reason, with no grade letter, number or band word, as the Board Report's card does (review
    6108374811 of #505); it wins over ``risk_score_fn`` and ``risk_override``. ``not_assessed_method``: the method
    line printed under it (``{reason}`` filled in), when the CBOM's ``NOT_ASSESSED_METHOD`` does not fit the product
    (the AI BOM: no AI component; review 6114092591). ``risk_note``: the "Risk score:" line printed instead of the
    method when the headline has no number (a run that is incomplete or did not finish; review of #512, nit)."""
    styles = styles or get_report_styles()
    meta = REPORT_META.get(report_key, REPORT_META["sast"])
    shaped = ctx is not None and ctx.options.shapes_content

    # Derive project name from overview if not provided
    proj = project_name or "Security Scan"
    for label, value in overview_rows:
        if label.lower() in {"project", "application", "target", "scan type"} and value:
            if not project_name and label.lower() != "scan type":
                proj = str(value)
            break

    append_report_masthead(
        story,
        report_key=report_key,
        project_name=proj if project_name else meta["title"],
        styles=styles,
        ctx=ctx,
    )

    # Meta chips — denser: up to 4 + always surface platform URL when space
    chips: List[Tuple[str, str]] = list(meta_chips or [])
    if not chips:
        prefer = ("project", "scan type", "report generated", "scan duration", "scan timestamp", "engine version", "scan engine")
        used = set()
        for want in prefer:
            for label, value in overview_rows:
                if label.lower() == want and value and label.lower() not in used:
                    chips.append((label, str(value)))
                    used.add(label.lower())
                    break
        chips = chips[:3]
        chips.append(("Platform", BRAND_URL))
    if chips:
        story.append(build_meta_strip(chips[:4], styles=styles))
        story.append(Spacer(1, 0.06 * inch))

    critical = _count_sev(severity_counts, "Critical")
    high = _count_sev(severity_counts, "High", "ERROR")
    medium = _count_sev(severity_counts, "Medium", "WARNING")
    low = _count_sev(severity_counts, "Low", "INFO")
    unknown = _count_sev(severity_counts, "Unknown", "UNKNOWN")
    total = sum(int(v or 0) for v in severity_counts.values())
    if total == 0:
        total = critical + high + medium + low + unknown

    time_label = scan_time or "—"
    if not scan_time:
        for label, value in overview_rows:
            if "duration" in label.lower() or "scan time" in label.lower():
                time_label = str(value)
                break

    risk_score, risk_grade, risk_band = (risk_score_fn or compute_posture_risk_score)(critical, high, medium, low)
    if risk_override:
        risk_score, risk_grade, risk_band = risk_override

    story.append(
        build_kpi_grid(
            total_issues=total,
            critical=critical,
            high=high,
            scan_time=time_label,
            styles=styles,
            total_hint=(
                f"{critical} C · {high} H · {medium} M · {low} L · {unknown} U"
                if unknown
                else f"{critical} C · {high} H · {medium} M · {low} L"
            ) + (f" · {unverified} unverified (not counted)" if unverified else ""),
            risk_score=risk_score,
            risk_grade=risk_grade,
            risk_band=risk_band,
            time_hint=scan_time_hint,
            risk_not_assessed=not_assessed,
            risk_unverified=risk_unverified,
        )
    )
    story.append(Spacer(1, 0.06 * inch))
    story.append(
        build_severity_bar(
            critical=critical,
            high=high,
            medium=medium,
            low=low,
            unknown=unknown,
            styles=styles,
        )
    )
    story.append(Spacer(1, 0.05 * inch))

    # Dense guidance block: intro + how-to-read + severity meanings for present severities
    if shaped:
        subject = getattr(ctx, "subject", "scan")
        intro = (f"Summary of this {subject}. The counts above cover the whole {subject}; the Report scope "
                 "panel lists what the sections below leave out.")
        how_to_read = ("Use the counts for the whole picture, then the sections this report "
                       "includes for detail.")
    else:
        intro = meta["intro"]
        how_to_read = meta.get("how_to_read", "")
    guide_bits: List[Any] = [
        Paragraph(intro, styles["body"]),
        Paragraph(f"<b>How to read:</b> {escape_html(how_to_read)}", styles["muted"]),
        # the one 0-100 score's method, where the headline is it (every product's PDF but the CBOM board report)
        *([Paragraph(f"<b>Risk score:</b> "
                     f"{escape_html((not_assessed_method or NOT_ASSESSED_METHOD).format(reason=not_assessed))}",
                     styles["muted"])]
          if not_assessed is not None else
          [Paragraph(f"<b>Risk score:</b> {escape_html(POSTURE_METHOD)}"
                     + (f" {escape_html(method_note)}" if method_note else ""), styles["muted"])]
          if _prints_method(posture_method, risk_score_fn) else
          [Paragraph(f"<b>Risk score:</b> {escape_html(risk_note)}", styles["muted"])] if risk_note else []),
        Paragraph(
            f"<b>Platform:</b> {BRAND_NAME} · <font color='#0F766E'><b>{BRAND_URL}</b></font>",
            styles["muted"],
        ),
    ]
    present = []
    if critical:
        present.append(("Critical", severity_meaning("Critical")))
    if high:
        present.append(("High", severity_meaning("High")))
    if medium:
        present.append(("Medium", severity_meaning("Medium")))
    if low:
        present.append(("Low", severity_meaning("Low")))
    if present:
        guide_bits.append(Spacer(1, 3))
        guide_bits.append(Paragraph("SEVERITY GUIDANCE", styles["section_kicker"]))
        for label, meaning in present:
            guide_bits.append(
                Paragraph(
                    f"<b>{escape_html(label)}:</b> {escape_html(meaning)}",
                    styles["muted"],
                )
            )
    story.append(card_shell(padded_block(guide_bits, pad=8, width=CONTENT_WIDTH - 14)))
    story.append(Spacer(1, 0.06 * inch))

    p_critical, p_high = critical, high
    if ctx is not None and ctx.filtered:
        p_critical = ctx.shown_by_bucket.get("critical", 0)
        p_high = ctx.shown_by_bucket.get("high", 0)
    if p_critical or p_high:
        parts = []
        if p_critical:
            parts.append(f"{p_critical} Critical")
        if p_high:
            parts.append(f"{p_high} High")
        follow = "Full findings catalog and evidence follow."
        if shaped:
            follow = ("The findings this report includes follow."
                      if ctx.has("catalog") or ctx.has("details")
                      else "Export the Technical or Full report for the findings.")
        note = padded_block(
            [
                Paragraph(
                    f"<b>Priority action:</b>  {' · '.join(parts)}  — remediate these items first. "
                    f"{follow} More at {BRAND_URL}.",
                    styles["body"],
                )
            ],
            pad=8,
            width=CONTENT_WIDTH - 16,
        )
        story.append(card_shell(note, severity="High" if high or critical else ""))
        story.append(Spacer(1, 0.06 * inch))

    if extra_tables:
        for title, headers, rows, widths in extra_tables:
            if not rows:
                continue
            story.append(Paragraph(title, styles["heading"]))
            story.append(styled_data_table(headers, rows, styles=styles, col_widths=widths))


def append_findings_catalog(
    story: List[Any],
    *,
    catalog_rows: Sequence[Sequence[Any]],
    styles: Optional[Dict[str, ParagraphStyle]] = None,
    col_widths: Optional[List[float]] = None,
    panel_title: str = "Findings Catalog",
    chunk_size: int = 18,
    ctx: Any = None,
    empty_text: str = "No security findings were identified in this scan.",
    unverified: int = 0,
) -> None:
    """``unverified``: how many of ``catalog_rows`` are listed but not counted (see append_executive_summary)."""
    styles = styles or get_report_styles()
    filtered = ctx is not None and ctx.filtered and ctx.total
    if not catalog_rows:
        story.append(
            panel_wrap(
                panel_title,
                f"0 of {ctx.total} issues (filtered)" if filtered else "0 issues",
                padded_block([Paragraph(escape_html(ctx.empty_text(empty_text)) if ctx is not None else empty_text, styles["body"])], pad=14, width=CONTENT_WIDTH - 8),
                styles=styles,
            )
        )
        return

    normalized: List[List[Any]] = []
    for row in catalog_rows:
        cells = list(row)
        if len(cells) >= 4 and not isinstance(cells[3], Table):
            loc = cells[3]
            if not isinstance(loc, Paragraph):
                cells[3] = Paragraph(escape_html(str(loc)), styles["mono_cell"])
        normalized.append(cells)

    # Chunk so a single catalog panel never exceeds one page height
    # (ReportLab LayoutError when a wrapped table is taller than the frame).
    # (rows per panel: callers with tall rows pass fewer, e.g. the Sources run PDF)
    # "#" fits four digits on one line ("1000"): at 0.35 in a three-digit number wrapped, every row grew taller than
    # its estimate and a panel overflowed its page, leaving its title bar alone (staging QA round 3, N-Q2-8)
    widths = col_widths or [0.5 * inch, 0.85 * inch, 3.4 * inch, 2.25 * inch]
    # rows of a long finding title or location are split into continuation rows first (no row taller than
    # MAX_ROW_HEIGHT), then a panel takes at most ``chunk_size`` findings and never more than BLOCK_MAX_HEIGHT
    # (with long rows, 18 of them made a one-cell panel thousands of points high)
    for row in normalized:
        if len(row) > 1 and not isinstance(row[1], Flowable):
            row[1] = severity_badge(str(row[1]), styles, width=0.72 * inch)
        for i, cell in enumerate(row):
            if not isinstance(cell, Flowable) and str(cell):
                # measured as drawn: styled_data_table would make the text a Paragraph after the height budget
                # was spent, so an unmeasured cell that wraps could push a panel past its page
                row[i] = Paragraph(escape_html(str(cell)), styles["table_cell"])
    chunks: List[List[List[Any]]] = []  # rows per panel
    firsts: List[int] = []  # the number of the first finding each panel shows
    continued: List[bool] = []  # the panel starts with the rest of a finding the panel before began
    counts: List[int] = []  # findings each panel begins
    height, budget = 0.0, BLOCK_MAX_HEIGHT - 70  # less the panel's title bar and the table's header row
    for number, finding in enumerate(normalized, start=1):
        for k, row in enumerate(bound_row_heights([finding], widths, h_pad=8, v_pad=7, continued_suffix="(cont.)")):
            h = row_height(row, widths, h_pad=8, v_pad=7)
            if not chunks or height + h > budget or (k == 0 and counts[-1] >= chunk_size):
                chunks.append([])
                firsts.append(number)
                continued.append(k > 0)
                counts.append(0)
                height = 0.0
            chunks[-1].append(row)
            counts[-1] += 1 if k == 0 else 0
            height += h
    for index, chunk in enumerate(chunks):
        last = (firsts[index + 1] - (0 if continued[index + 1] else 1)) if index + 1 < len(chunks) else len(normalized)
        if index == 0:
            title = panel_title
            meta = f"{len(normalized)} of {ctx.total} issues (filtered)" if filtered else f"{len(normalized)} issues"
            if unverified:
                meta += f" · {unverified} unverified version, not counted"
        else:
            title = f"{panel_title} (cont.)"
            meta = f"{firsts[index]}–{last} of {len(normalized)}"
        table = styled_data_table(
            ["#", "Severity", "Finding", "Location"],
            chunk,
            styles=styles,
            col_widths=widths,
            severity_col=1,
        )
        # strip outer box from table — panel provides it
        table.setStyle(
            TableStyle(
                [
                    ("BOX", (0, 0), (-1, -1), 0, COLOR_WHITE),
                ]
            )
        )
        # a panel fits a page (BLOCK_MAX_HEIGHT): its title bar never stays behind at the foot of the page before
        story.append(KeepTogether([panel_wrap(title, meta, table, styles=styles)]))
        if index + 1 < len(chunks):
            story.append(Spacer(1, 0.08 * inch))


def _code_markup(text: str, style: ParagraphStyle) -> str:
    """XPreformatted markup of a code window whose text Courier (Windows-1252) cannot draw in full: each other
    character in the report's Noto Sans when it has the glyph (Turkish, Greek, Cyrillic comments), else written as a
    visible ``\\uXXXX`` escape, never a black box (staging QA Q2-10)."""
    from backend.utilities.pdf.report_options import is_cp1252

    noto, glyphs = _evidence_font()
    out: List[str] = []
    for ch in text:
        if ch in "\n\t" or is_cp1252(ch):
            out.append(escape_html(ch) if ch not in "\n\t" else ch)
        elif ord(ch) in glyphs and unicodedata.category(ch)[0] in "LNPSZ" and not 0x0900 <= ord(ch) <= 0x097F:
            out.append(f'<font face="{noto}">{escape_html(ch)}</font>')
        else:
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
    return "".join(out)


_EVIDENCE_FONT = "DssEvidenceNotoSans"


def _evidence_font() -> Tuple[str, Any]:
    """The font that draws non-cp1252 evidence: report_fonts' Latin face (vendored Noto Sans) when HarfBuzz is
    installed, as in production and CI; otherwise the same file as a plain TrueType font under its own name.

    Registering the plain font next to report_fonts' face (same file) broke report_fonts' registration in the same
    process (CI backend job: test_report_fonts), so the plain font is only the fallback where report_fonts cannot
    register at all. Returns (font name, its cmap)."""
    import importlib.util

    from reportlab.pdfbase import pdfmetrics

    from backend.utilities.pdf import report_fonts

    if importlib.util.find_spec("uharfbuzz") is not None:
        report_fonts.ensure_registered()
        name = report_fonts.FACES[(report_fonts.LATIN, False)]
        return name, pdfmetrics.getFont(name).face.charToGlyph
    from reportlab.pdfbase.ttfonts import TTFont

    if _EVIDENCE_FONT not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(_EVIDENCE_FONT, str(report_fonts.FONT_DIR / "NotoSans-Regular.ttf")))
    return _EVIDENCE_FONT, pdfmetrics.getFont(_EVIDENCE_FONT).face.charToGlyph


def evidence_flowable(code_text: str, style: ParagraphStyle) -> Flowable:
    """The evidence window: Preformatted (verbatim) when Courier draws every character, as before; otherwise an
    XPreformatted of ``_code_markup`` with the same style, so the code keeps its lines and indentation."""
    from backend.utilities.pdf.report_options import is_cp1252

    # a tab has no glyph in the PDF's fonts (drawn as a box, or nothing): expanded to spaces at 4-column stops, as an
    # editor shows Go / Makefile indentation (staging QA round 3, m-Q2-20)
    code_text = "\n".join(line.expandtabs(4) for line in code_text.split("\n"))
    if is_cp1252(code_text):
        return Preformatted(code_text, style, maxLineLength=90)
    from reportlab.platypus import XPreformatted

    lines = []
    for line in code_text.split("\n"):  # Preformatted's maxLineLength=90, kept
        while len(line) > 90:
            lines.append(line[:90])
            line = line[90:]
        lines.append(line)
    return XPreformatted(_code_markup("\n".join(lines), style), style)


#: a description or fix longer than this, in scripts Helvetica cannot draw, is set as consecutive paragraphs
LONG_TEXT_CHUNK = 2000
#: a chunk with no sentence end in its window ends after a comma or semicolon in its last this many characters
_CLAUSE_WINDOW = 200


def text_paragraphs(text: str, style: ParagraphStyle) -> List[Paragraph]:
    """``text`` as Paragraphs in ``style``: one, as always, unless it is long and not Windows-1252.

    ReportLab breaks a paragraph's lines again each time it continues on a new page, so the work grows with its
    length times its pages; for shaped, mixed-script text (one frag per script run, ReportLab's slow path) a 15,000-word
    description took 19 s (review 6136318080 m3). Such text is cut into paragraphs of at most ``LONG_TEXT_CHUNK``
    characters, with no space between them: the work is then linear in the length, and nothing is lost or reordered.

    Where a chunk ends: after a sentence where there is one in the second half of the window (the new paragraph reads
    as one); else after a clause (a comma or semicolon in the last ``_CLAUSE_WINDOW`` characters), so the chunk's short
    last line ends at a pause rather than on a stray word (review 6153300419 n3); else at the last space; else, a run
    with no space at all (Hindi or Tamil written without spaces), between two syllables (``report_fonts._syllables``):
    a cut at code point 2,000 split a conjunct over two paragraphs (review 6153300419 n1: "...क्" | "षे...")."""
    from backend.utilities.pdf.report_fonts import _syllables
    from backend.utilities.pdf.report_options import is_cp1252

    if len(text) <= 2 * LONG_TEXT_CHUNK or is_cp1252(text):
        return [Paragraph(escape_html(text), style)]
    pieces: List[str] = []
    rest = text
    while len(rest) > LONG_TEXT_CHUNK:
        window = rest[LONG_TEXT_CHUNK // 2:LONG_TEXT_CHUNK]
        end = max(window.rfind(mark) for mark in (". ", "। ", "。", "! ", "? "))
        clause = max(window.rfind(mark, len(window) - _CLAUSE_WINDOW) for mark in (", ", "; ", "，", "、", "；"))
        if end >= 0:
            cut = LONG_TEXT_CHUNK // 2 + end + (1 if window[end] in "。" else 2)
        elif clause >= 0:
            cut = LONG_TEXT_CHUNK // 2 + clause + (1 if window[clause] in "，、；" else 2)
        else:
            space = rest.rfind(" ", LONG_TEXT_CHUNK // 2, LONG_TEXT_CHUNK)
            if space > 0:
                cut = space
            else:  # the last syllable boundary that keeps the chunk within the limit
                cut = max((c for c in _syllables(rest[:LONG_TEXT_CHUNK + 1]) if c <= LONG_TEXT_CHUNK),
                          default=0) or LONG_TEXT_CHUNK
        pieces.append(rest[:cut].rstrip(" "))
        rest = rest[cut:].lstrip(" ")
    pieces.append(rest)
    middle = ParagraphStyle(f"{style.name}+cont", parent=style, spaceBefore=0, spaceAfter=0)
    first = ParagraphStyle(f"{style.name}+first", parent=style, spaceAfter=0)
    last = ParagraphStyle(f"{style.name}+last", parent=style, spaceBefore=0)
    return [Paragraph(escape_html(piece), first if i == 0 else last if i == len(pieces) - 1 else middle)
            for i, piece in enumerate(pieces)]


def build_finding_section(
    *,
    index: int,
    title: str,
    severity: str,
    detail_rows: Sequence[Tuple[str, str]],
    description: str = "",
    evidence: str = "",
    recommended_fix: str = "",
    standards_rows: Optional[Sequence[Sequence[str]]] = None,
    styles: Optional[Dict[str, ParagraphStyle]] = None,
    ctx: Any = None,
) -> KeepTogether:
    styles = styles or get_report_styles()
    blocks: List[Any] = []
    if ctx is not None:
        if ctx.options.hide_evidence:
            evidence = ""
        if not ctx.has("remediation"):
            recommended_fix = ""
        if not ctx.has("mappings"):
            standards_rows = None

    heading = f"#{index}  {title}" if index >= 1 else title
    header_widths = [0.82 * inch, CONTENT_WIDTH - 3.0 - 0.82 * inch - 22]
    header = Table(
        # a very long title continues on further rows (no row taller than MAX_ROW_HEIGHT)
        bound_row_heights([[severity_badge(severity, styles), Paragraph(escape_html(heading), styles["finding_title"])]],
                          header_widths, h_pad=2, v_pad=0),
        colWidths=header_widths,
    )
    header.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    blocks.append(header)
    blocks.append(Spacer(1, 6))

    details = list(detail_rows)
    if not any(k.lower() in {"severity", "cvss"} for k, _ in details):
        details.insert(0, ("Severity", severity_label(severity)))
    mono_labels = {
        "where it was found",
        "affected package(s)",
        "affected url",
        "cve ids",
        "rule / check",
        "file",
        "location",
        "packages",
        "url",
        "check id",
    }
    blocks.append(
        key_value_table(
            details,
            styles=styles,
            mono_labels=[k for k, _ in details if k.lower() in mono_labels],
            label_width=1.35 * inch,
            value_width=CONTENT_WIDTH - 3.0 - 1.35 * inch - 24,
        )
    )

    if description:
        blocks.append(Spacer(1, 6))
        blocks.append(Paragraph("DESCRIPTION", styles["section_kicker"]))
        blocks.extend(text_paragraphs(description, styles["body"]))

    if evidence:
        blocks.append(Spacer(1, 4))
        blocks.append(Paragraph("EVIDENCE", styles["section_kicker"]))
        code_text = evidence.strip()
        if len(code_text) > 700:
            code_text = code_text[:700] + "..."
        code_text = "\n".join(code_text.split("\n")[:14])
        code_box = Table(
            # Preformatted draws its text verbatim (no markup is parsed), so the evidence goes in as written: escaping
            # it printed "&lt;redacted:21&gt;" (review of #491 m1), and unescaped text cannot inject markup here
            [[evidence_flowable(code_text, styles["code"])]],
            colWidths=[CONTENT_WIDTH - 3.0 - 28],
        )
        code_box.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_CODE_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#1E293B")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("ROUNDEDCORNERS", [6, 6, 6, 6]),
                ]
            )
        )
        blocks.append(code_box)

    if recommended_fix:
        blocks.append(Spacer(1, 6))
        blocks.append(Paragraph("REMEDIATION", styles["section_kicker"]))
        blocks.extend(text_paragraphs(recommended_fix, styles["body"]))

    if standards_rows:
        blocks.append(Spacer(1, 6))
        blocks.append(Paragraph("MAPPINGS", styles["section_kicker"]))
        mapped: List[List[Any]] = []
        for row in standards_rows:
            if len(row) >= 2:
                mapped.append(
                    [
                        Paragraph(escape_html(str(row[0])), styles["table_label"]),
                        Paragraph(escape_html(str(row[1])), styles["mono_cell"]),
                    ]
                )
        if mapped:
            map_widths = [1.35 * inch, CONTENT_WIDTH - 3.0 - 1.35 * inch - 24]
            mapped = bound_row_heights(mapped, map_widths, h_pad=6, v_pad=4)
            map_table = Table(mapped, colWidths=map_widths)
            map_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), COLOR_HEADER_SOFT),
                        ("LINEBELOW", (0, 0), (-1, -2), 0.4, COLOR_BORDER),
                        ("BOX", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            blocks.append(map_table)

    inner = padded_block(blocks, pad=12, width=CONTENT_WIDTH - 18)
    card = card_shell(inner, severity=severity)
    # a card that surely fits is not wrapped once more only to measure it (review 6131653658 m3)
    if not fits_within(card, CONTENT_WIDTH, BLOCK_MAX_HEIGHT) and card.wrap(CONTENT_WIDTH, _TALL)[1] > BLOCK_MAX_HEIGHT:
        # a card is one table cell and cannot split: a finding with a very long description, fix or list would make
        # it taller than a page (LayoutError). Its blocks are laid out on their own instead, each of which splits
        # (paragraphs by line, tables by row), under a severity rule so the finding still reads as one.
        rule = Table([[""]], colWidths=[CONTENT_WIDTH], rowHeights=[3])
        rule.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), severity_color(severity))]))
        # maxHeight: a group taller than a page is not pushed to a new page (that left the section heading alone on an
        # almost blank page, review 6131653658 m1); it starts under the heading and splits block by block
        return KeepTogether([rule, Spacer(1, 6), *blocks, Spacer(1, 0.12 * inch)], maxHeight=_TALL)
    return KeepTogether([card, Spacer(1, 0.12 * inch)])


# ---------------------------------------------------------------------------
# Back-compat aliases
# ---------------------------------------------------------------------------


def styled_metric_table(rows: Sequence[Sequence[Any]], col_widths: Optional[List[float]] = None) -> Table:
    styles = get_report_styles()
    if not rows:
        return Table([[""]])
    headers = [str(c) for c in rows[0]]
    body = [list(r) for r in rows[1:]]
    return styled_data_table(headers, body, styles=styles, col_widths=col_widths)


def append_findings_index(
    story: List[Any],
    *,
    index_rows: Sequence[Sequence[Any]],
    styles: Optional[Dict[str, ParagraphStyle]] = None,
) -> None:
    rows = list(index_rows)
    catalog = rows[1:] if rows and str(rows[0][0]).strip() in {"#", "No."} else rows
    append_findings_catalog(story, catalog_rows=catalog, styles=styles)


def build_finding_card(
    *,
    index: int,
    title: str,
    severity: str,
    meta_items: Sequence[Tuple[str, str]],
    description: str = "",
    evidence: str = "",
    recommended_fix: str = "",
    secondary_lines: Optional[Sequence[str]] = None,
    styles: Optional[Dict[str, ParagraphStyle]] = None,
) -> KeepTogether:
    standards: List[List[str]] = []
    if secondary_lines:
        for line in secondary_lines:
            if ":" in line:
                left, right = line.split(":", 1)
                standards.append([left.strip(), right.strip()])
            elif line:
                standards.append(["Note", line])
    return build_finding_section(
        index=index,
        title=title,
        severity=severity,
        detail_rows=list(meta_items),
        description=description,
        evidence=evidence,
        recommended_fix=recommended_fix,
        standards_rows=standards or None,
        styles=styles,
    )


def priority_note(by_severity: Dict[str, int], styles: Dict[str, ParagraphStyle]) -> Optional[Paragraph]:
    critical = by_severity.get("Critical", 0) + by_severity.get("CRITICAL", 0)
    high = by_severity.get("High", 0) + by_severity.get("HIGH", 0) + by_severity.get("ERROR", 0)
    if not critical and not high:
        return None
    parts = []
    if critical:
        parts.append(f"{critical} Critical")
    if high:
        parts.append(f"{high} High")
    return Paragraph(f"<b>Priority:</b>  {' · '.join(parts)}", styles["body"])
