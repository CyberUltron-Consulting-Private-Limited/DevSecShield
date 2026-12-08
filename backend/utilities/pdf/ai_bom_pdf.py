"""
AI-BOM (AI Bill of Materials) Scan Results PDF Generator.
Human-readable enterprise report from AI-BOM scan results.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.platypus import CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer

from backend.utilities.compliance import aibom_applicability as APPLICABILITY
from backend.utilities.dashboard.aibom_license import (
    licence_words,
    resolve_aibom_license,
    unlicensed_reason,
)
from backend.utilities.dashboard.aibom_provider import (
    is_model_asset,
    is_service_asset,
    provider_label,
    resolve_aibom_provider,
)
from backend.utilities.dashboard.aibom_secret import remask, restore_secret_row
from backend.utilities.dashboard.rbi_posture import build_rbi_csf_rollup
from backend.utilities.pdf.report_context import ReportContext, details_note, join_parts
from backend.utilities.pdf import aibom_posture as AIBOM_POSTURE
from backend.utilities.pdf.report_branding import (
    report_generated,
    append_report_masthead,
    append_bom_compliance_sections,
    append_executive_summary,
    append_findings_catalog,
    build_finding_section,
    compute_posture_risk_score,
    enum_label,
    styled_data_table,
    wrap_at_separators,
    count_label,
    escape_html,
    finding_location,
    path_cell_markup,
    format_scan_duration,
    get_report_styles,
    make_cover_callback,
    make_footer_callback,
    mapping_rows,
    severity_color,
    split_scan_payload,
)

# The SOW AI BOM checks (CERT-In AIBOM, RBI FREE-AI, SEBI CSCRF, NIST AI RMF, EU AI Act Annex IV), in report
# order, keyed as the engine's compliance report (aibom.compliance) keys them. The healthcare frameworks follow only
# when the scan is in their scope.
SOW_FRAMEWORKS: tuple[tuple[str, str], ...] = (
    ("cert_in_aibom", "CERT-In AIBOM (Technical Guidelines v2.0, Table 10)"),
    ("rbi_free_ai", "RBI FREE-AI Framework (2025)"),
    ("sebi_cscrf_aibom", "SEBI CSCRF"),
    ("nist_rmf", "NIST AI RMF 1.0"),
    ("eu_ai_act_annexIV", "EU AI Act Annex IV"),
)
HEALTHCARE_FRAMEWORKS: tuple[tuple[str, str], ...] = (
    ("fda_524b", "FDA Section 524B"),
    ("hipaa", "HIPAA"),
    ("gmlp", "FDA GMLP"),
)
VERDICT_LABEL = {
    "pass": "Pass",
    "pass_with_evidence": "Pass (attested)",
    "fail": "Fail",
    "not_bom_evidenceable": "Needs evidence",
    "out_of_scope": "Out of scope",
    "na": "Not applicable",
}
#: a framework out of scope only because the scan found no AI component: nothing was assessed, which is not the same
#: as a framework that does not apply to the team (QA stg3 Q3-12)
NOT_ASSESSED_NO_COMPONENT = "Not assessed (no AI component)"


def _impact_color(impact: str):
    return severity_color(impact)


#: candidates named on a finding card before "and N more" (the page's collapsed list shows the same ten first)
CANDIDATES_SHOWN = 10


def candidates_text(v: dict) -> str | None:
    """"40 candidates: a (Ollama), b (OpenAI) … and 30 more" for a model chosen at run time (``model_candidates``,
    review 6066180782 of #498, R7-M1): one model, its candidates listed as evidence; None for any other row."""
    cands = v.get("model_candidates") if isinstance(v, dict) else None
    if not isinstance(cands, list) or not cands:
        return None
    items = [f"{c.get('name')} ({c.get('provider') or 'unknown'})" for c in cands if isinstance(c, dict)]
    rest = len(items) - CANDIDATES_SHOWN
    return f"{len(items)} candidates: " + ", ".join(items[:CANDIDATES_SHOWN]) + (
        f" and {rest} more" if rest > 0 else "")


def _asset_name(v: dict) -> str:
    """Tolerate both frontend (asset_name) and stored (component_name) field names."""
    return v.get("asset_name") or v.get("component_name") or ""


def _asset_type(v: dict) -> str:
    """Tolerate both frontend (asset_type) and stored (component_type) field names."""
    return v.get("asset_type") or v.get("component_type") or ""


def _provider(v: dict) -> str:
    """Concrete ModelProvider label (never unknown)."""
    return resolve_aibom_provider(v)


def _license_type(v: dict) -> str:
    """Concrete SPDX / LicenseRef label (never unknown)."""
    return resolve_aibom_license(v)


def _normalize_results(scan_results: Union[list, dict]) -> List[dict]:
    """Accept either a list of findings or a dict that contains them."""
    inner, _duration, _raw = split_scan_payload(scan_results)
    rows: list = []
    if isinstance(inner, list):
        rows = inner
    elif isinstance(inner, dict) and "results" in inner:
        rows = inner["results"] or []
    # a key stored before readable names: its label and the rotate / revoke fix (review 6235087631, m2)
    return [restore_secret_row(r) for r in rows]


def generate_pdf(scan_results: Union[dict, list], output_path: Optional[str] = None, *, ctx: Optional[ReportContext] = None) -> str:
    """
    Generate an AI-BOM scan results PDF.

    Args:
        scan_results: list of AI-BOM asset dicts produced by the worker agent.
        output_path:  file path for the PDF. Auto-generated when None.
    """
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = f"ai_bom_scan_report_{timestamp}.pdf"

    assets = _normalize_results(scan_results)
    _inner, duration, raw = split_scan_payload(scan_results)
    total = len(assets)

    by_impact: Dict[str, int] = {}
    by_provider: Dict[str, int] = {}
    by_type: Dict[str, int] = {}
    by_risk_category: Dict[str, int] = {}
    unlicensed = 0
    unlicensed_why: Dict[str, int] = {}

    for v in assets:
        impact_raw = (v.get("impact") or "unknown").strip().lower()
        impact = count_label(impact_raw)
        by_impact[impact] = by_impact.get(impact, 0) + 1

        provider = _provider(v).strip().lower()
        by_provider[provider] = by_provider.get(provider, 0) + 1

        asset_type = (_asset_type(v) or "unknown").strip().lower()
        by_type[asset_type] = by_type.get(asset_type, 0) + 1

        risk_cat = (v.get("risk_category") or "unknown").strip().lower()
        by_risk_category[risk_cat] = by_risk_category.get(risk_cat, 0) + 1

        # the results card's rule (aibom_license.unlicensed_reason; QA3 N4): a model or weight file without a declared
        # or determinable licence counts, with the reason, as a library without one; a serving surface never
        reason = unlicensed_reason(_license_type(v), model=is_model_asset(v), service=is_service_asset(asset_type))
        if reason:
            unlicensed += 1
            unlicensed_why[reason] = unlicensed_why.get(reason, 0) + 1

    # The one risk score (PR #500 takeover): the engine's posture function over the findings by severity, the same
    # number, grade and words as the headline tile (compute_posture_risk_score), never a second 0-10 average.
    # A scan a scanner did not finish has its grade withheld here as in the headline (review 6063080163 of #498).
    scope_payload = raw if raw else (scan_results if isinstance(scan_results, dict) else {})
    sev = {k.strip().lower(): n for k, n in by_impact.items()}
    # nothing to judge (no AI component, complete scan): "Not assessed" with the reason, as the list row, the card and
    # the tile, never "0 / 100 · grade A" (review 6114092591)
    not_assessed = _not_assessed(sev, scope_payload)
    risk_score, risk_grade, risk_label = _withheld(compute_posture_risk_score, scope_payload)(
        sev.get("critical", 0), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0))
    risk_text = (f"{AIBOM_POSTURE.NOT_ASSESSED_LABEL} · {not_assessed}" if not_assessed
                 else f"{risk_score} / 100 · grade {risk_grade} · {risk_label}")

    styles = get_report_styles()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=56,
        bottomMargin=52,
    )
    story: List[Any] = []

    extra_tables = []
    if by_type:
        extra_tables.append(
            (
                "Asset type distribution",
                ["Asset type", "Count"],
                # the results page's words, never the stored enum ("External_Provider"; QA3 Q2-10)
                [[enum_label(asset_type), str(cnt)] for asset_type, cnt in sorted(by_type.items(), key=lambda x: -x[1])],
                [4.0 * inch, 1.5 * inch],
            )
        )

    unlicensed_text = str(unlicensed) + (" (" + ", ".join(f"{n} {why}" for why, n in sorted(unlicensed_why.items()))
                                         + ")" if unlicensed_why else "")
    scope_rows = [
        ("Risk score", risk_text),
        # the results card's "Unlicensed" with why each counts (QA3 N4)
        ("Unlicensed assets", unlicensed_text),
        *_bom_scope_rows(scope_payload),
    ]

    overview = [
        ("Scan type", "AI Bill of Materials (AI BOM)"),
        ("Total AI assets", str(total)),
        ("Unlicensed assets", unlicensed_text),
        ("External providers", str(len(by_provider))),
        ("Risk score", risk_text),
        ("Report generated", report_generated(long=True)),
    ]
    ctx = ctx or ReportContext()
    impact_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_assets = sorted(
        assets,
        key=lambda v: (
            impact_order.get((v.get("impact") or "low").strip().lower(), 4),
            (_asset_name(v) or "").lower(),
        ),
    )
    # Stored rows (and statuses) follow the unsorted results list.
    raw_pos = {id(row): i for i, row in enumerate(assets)}
    shown = ctx.select(sorted_assets, lambda v: count_label(v.get("impact") or "Unknown"),
                       lambda _i, v: raw_pos.get(id(v)))

    summary: List[Any] = []
    if not ctx.has("summary"):
        append_report_masthead(summary, report_key="ai_bom", project_name="AI BOM Findings", styles=styles, ctx=ctx)
    else:
      append_executive_summary(
        summary,
        report_key="ai_bom",
        overview_rows=overview,
        severity_counts=by_impact,
        styles=styles,
        extra_tables=extra_tables or None,
        project_name="AI BOM Findings",
        scan_time=format_scan_duration(duration),
        # a scan a scanner did not finish is never "Completed successfully" on page 1 (QA stg3 Q3-12)
        scan_time_hint="Completed with gaps" if _partial(scope_payload) else "Completed successfully",
        # the grade never claims a worse posture than the worst severity found (same formula as the engine's score)
        risk_score_fn=_withheld(compute_posture_risk_score, scope_payload),
        not_assessed=not_assessed,
        not_assessed_method=AIBOM_NOT_ASSESSED_METHOD,
        meta_chips=[
            ("Scan type", "AI BOM"),
            ("Total assets", str(total)),
            ("Report generated", report_generated()),
            ("Unlicensed", str(unlicensed)),
        ],
        ctx=ctx,
      )

    catalog_part: List[Any] = []
    catalog: List[List[Any]] = []
    for idx, v in shown if ctx.has("catalog") else ():
        title = v.get("title") or _asset_name(v) or f"Finding #{idx}"
        impact = count_label(v.get("impact") or "Unknown")
        location = finding_location(v)
        catalog.append(
            [
                str(idx),
                impact,
                Paragraph(escape_html(str(title)), styles["table_cell"]),
                # wraps at "/" only, never inside a file name (QA stg4 q3 Q3-14)
                Paragraph(path_cell_markup(location), styles["mono_cell"]),
            ]
        )
    if ctx.has("catalog"):
        append_findings_catalog(catalog_part, catalog_rows=catalog, styles=styles, ctx=ctx)

    details: List[Any] = []
    if ctx.has("details"):
        details.append(Paragraph("Detailed Findings", styles["title"]))
        details.append(
            Paragraph(
                details_note(ctx, "Each card includes asset metadata, location, evidence, and remediation."),
                styles["muted"],
            )
        )
        details.append(Spacer(1, 0.1 * inch))

    if not ctx.has("details"):
        pass
    elif not shown:
        details.append(Paragraph(escape_html(ctx.empty_text("No AI assets were detected.")), styles["body"]))
    else:
        for idx, v in shown:
            title = v.get("title") or _asset_name(v) or f"Finding #{idx}"
            impact = count_label(v.get("impact") or "Unknown")
            standards: List[List[str]] = []
            standards.extend(mapping_rows(v.get("owasp_top_10"), label="OWASP Top 10"))
            standards.extend(mapping_rows(v.get("owasp_top_10_llm"), label="OWASP Top 10 LLM"))
            standards.extend(mapping_rows(v.get("compliance_controls"), label="Compliance"))
            details.append(
                build_finding_section(
                    index=idx,
                    title=str(title),
                    severity=impact,
                    detail_rows=[
                        ("Severity", impact),
                        ("Asset", _asset_name(v) or "—"),
                        # the results page's words, never the stored enum (QA3 Q2-10)
                        ("Type", enum_label(_asset_type(v))),
                        # a reader's words, never the stored id ("openai", "LicenseRef-not-declared"; QA stg3 Q3-08)
                        ("Provider", provider_label(_provider(v))),
                        ("License", licence_words(_license_type(v))),
                        ("Framework", str(v.get("framework") or "—")),
                        ("Version", str(v.get("version") or "—")),
                        ("Risk category", enum_label(v.get("risk_category"))),
                        ("Where it was found", finding_location(v)),
                        *([("Candidates", cands)] if (cands := candidates_text(v)) else []),
                    ],
                    # a stored mask keeps at most 4 characters of a key (QA stg3 Q3-07)
                    description=remask(v.get("description")),
                    evidence=str(v.get("snippet") or ""),
                    recommended_fix=str(v.get("suggested_fix") or ""),
                    standards_rows=standards or None,
                    styles=styles,
                    ctx=ctx,
                )
            )

    join_parts(story, [summary, catalog_part, details], PageBreak)
    if ctx.has("summary"):
        # what the AI BOM counted and left out, and the average on the dashboard's 0-10 scale; the heading never
        # sits alone at the foot of a page
        story.append(Spacer(1, 0.15 * inch))
        story.append(KeepTogether([
            Paragraph("What this AI BOM counts", styles["heading"]),
            styled_data_table(["Measure", "Value"], _scope_table_rows(scope_payload, scope_rows, styles),
                              styles=styles, col_widths=[4.0 * inch, 1.5 * inch]),
        ]))
    if ctx.has("compliance"):
        appendix_payload = raw if raw else (scan_results if isinstance(scan_results, dict) else {})
        if append_aibom_regulatory_checks(story, appendix_payload, styles):
            # every framework and requirement is listed above: only the RBI pillar rollup is new
            append_rbi_pillar_rollup(story, appendix_payload, styles)
        else:  # a stored scan without the engine's compliance report: the older appendix
            append_bom_compliance_sections(story, appendix_payload, styles)

    doc.build(
        story,
        onFirstPage=make_cover_callback("ai_bom", ctx),
        onLaterPages=make_footer_callback("ai_bom", ctx),
    )
    return output_path


def _bom_props(payload: Any) -> Dict[str, str]:
    bom = payload.get("ai_bom_json") if isinstance(payload, dict) else None
    meta = bom.get("metadata") if isinstance(bom, dict) else None
    props = meta.get("properties") if isinstance(meta, dict) else None
    return {str(p.get("name")): str(p.get("value")) for p in props or [] if isinstance(p, dict)}


def _bom_scope_rows(payload: Any) -> List[tuple]:
    """What the AI BOM counted and what it left out (catalog mentions, test-only references, non-AI dependencies)."""
    bom = payload.get("ai_bom_json") if isinstance(payload, dict) else None
    rows: List[tuple] = []
    if isinstance(bom, dict):
        comps = [c for c in bom.get("components") or [] if isinstance(c, dict)]
        kinds = [_model_kind(c) for c in comps if c.get("type") == "machine-learning-model"]
        # ONE model count (QA3 N3): the models the code uses and the weight files, as the results page's "Models"
        # card and the CycloneDX / SPDX files count them; a model name only in a catalog or a test is no model (the
        # rows below count those names). An older BOM that still lists such names as components: not counted here.
        in_use = kinds.count("model")
        weights = kinds.count("weights")
        unidentified = sum(1 for c in comps if c.get("type") == "machine-learning-model"
                           and _model_kind(c) == "model" and _model_props(c).get("model:identified") == "false")
        # "N identified + M not identified" (#498 round 4, m1): the same split as the results page
        parts = [f"{in_use} in use" + (f" ({in_use - unidentified} identified, {unidentified} not identified)"
                                       if unidentified else "")]
        if weights:
            parts.append(f"{weights} weight file{'' if weights == 1 else 's'}")
        rows.append(("Models", f"{in_use + weights} ({', '.join(parts)})"))
        unnamed = _bom_props(payload).get("aibom:model_unnamed_calls")
        if unnamed:
            # a call whose model is not named: the library default, or a model from configuration (#498 rounds 3-4)
            library = _bom_props(payload).get("aibom:model_unnamed_library", "")
            detail = _bom_props(payload).get("aibom:model_unnamed_detail", "")
            rows.append(("Model calls whose model is not identified (library default or configuration)",
                         f"{unnamed}" + (f" ({library})" if library else "") + (f": {detail}" if detail else "")))
        rows.append(("AI services and endpoints", str(len(bom.get("services") or []))))
    props = _bom_props(payload)
    # Scan completeness first: a scanner that did not finish, or notebooks read as raw text (R4-M2)
    if props.get("aibom:scanner_errors"):
        # customer wording, the technical detail as a footnote row (review 6063929550 of #498, nit)
        sentence, detail = AIBOM_POSTURE.scanners_not_finished(props["aibom:scanner_errors"])
        rows.insert(0, ("Scan completeness", f"Partial: grade withheld because {sentence}; compliance verdicts are "
                                             "based on an incomplete scan.¹"))
        rows.insert(1, ("¹ Technical detail (for support)", detail))
    if props.get("aibom:notebooks_unreadable"):
        rows.append(("Notebooks read as raw text (not valid notebooks)", props["aibom:notebooks_unreadable"]))
    coverage = props.get("aibom:licence_coverage", "")
    if "/" in coverage:  # unknown licences stated in aggregate (review 6037909737 of #498, M7)
        resolved, _, total = coverage.partition("/")
        unknown = props.get("aibom:licence_unknown")
        rows.append(("Library licences resolved", f"{resolved} of {total}" + (f", {unknown} unknown" if unknown else "")))
    for key, label in (
        ("aibom:model_mentions_catalog", "Model names only listed in catalogs (not counted)"),
        ("aibom:model_mentions_test", "Model names only in test code (not counted)"),
        ("aibom:dependencies_excluded_non_ai", "Non-AI dependencies (in the SBOM, not here)"),
        ("aibom:dependencies_excluded_dev_tools", "Development and test tools (not counted)"),
    ):
        if props.get(key):
            rows.append((label, props[key]))
    return rows


UNNAMED_CALLS_LABEL = "Model calls whose model is not identified (library default or configuration)"
NOTEBOOKS_LABEL = "Notebooks read as raw text (not valid notebooks)"
#: a list in "What this AI BOM counts" with more items than this is printed one item per row under its measure (the
#: 1.5 inch value column held the whole list: one cell about 780 pt high for 19 AI sub-projects, taller than a page)
SCOPE_LIST_INLINE = 3
#: items printed per list; the rest are counted, and the AI BOM JSON (its metadata property) keeps every one
SCOPE_LIST_SHOWN = 25


def notebook_paths(value: str) -> List[str]:
    """The notebook paths of ``aibom:notebooks_unreadable`` (the engine joins them with ", "). A path may itself hold
    a comma ("eval, v2.ipynb"), so pieces are joined until one ends in ``.ipynb``: such a path is one notebook, not two
    (review 6131653658 n4). A value with no ``.ipynb`` in it is split at each comma, as before."""
    pieces = value.split(",")
    if not any(p.strip().lower().endswith(".ipynb") for p in pieces):
        return [p.strip() for p in pieces if p.strip()]
    out: List[str] = []
    current: Optional[str] = None
    for piece in pieces:
        current = piece if current is None else f"{current},{piece}"
        if current.strip().lower().endswith(".ipynb"):
            out.append(current.strip())
            current = None
    if current is not None and current.strip():
        out.append(current.strip())
    return out


def _scope_lists(payload: Any) -> Dict[str, tuple]:
    """{measure label: (items, BOM metadata property, value printed beside the measure, items the BOM counted)} for
    the measures whose value is a list: the model calls whose model is not identified and the unreadable notebooks."""
    props = _bom_props(payload)
    out: Dict[str, tuple] = {}
    calls = [p.strip() for p in props.get("aibom:model_unnamed_detail", "").split(";") if p.strip()]
    unnamed = props.get("aibom:model_unnamed_calls")
    if unnamed and calls:
        library = props.get("aibom:model_unnamed_library", "")
        counted = int(unnamed) if str(unnamed).isdigit() else len(calls)
        out[UNNAMED_CALLS_LABEL] = (calls, "aibom:model_unnamed_detail",
                                    f"{unnamed}" + (f" ({library})" if library else ""), counted)
    notebooks = notebook_paths(props.get("aibom:notebooks_unreadable", ""))
    if notebooks:
        out[NOTEBOOKS_LABEL] = (notebooks, "aibom:notebooks_unreadable", f"{len(notebooks)}, listed below",
                                len(notebooks))
    return out


def _scope_table_rows(payload: Any, rows: List[tuple], styles: Dict[str, Any]) -> List[List[Any]]:
    """The "What this AI BOM counts" rows as table rows. A long list (one model call or notebook per AI sub-project)
    is printed one item per row in the wide measure column, at most ``SCOPE_LIST_SHOWN`` of them and the rest counted,
    so no cell grows taller than a page; a short list stays in its value cell as before."""
    lists = _scope_lists(payload)
    out: List[List[Any]] = []
    for label, value in rows:
        items, prop, head, counted = lists.get(label, ((), "", "", 0))
        if len(items) <= SCOPE_LIST_INLINE:
            out.append([label, value])
            continue
        out.append([label, head])
        shown = items[:SCOPE_LIST_SHOWN]
        out.extend([Paragraph("- " + escape_html(item), styles["table_cell"]), ""] for item in shown)
        more = counted - len(shown)
        if more > 0:
            if counted > len(items) > len(shown):
                # the BOM names more than are printed but counts more than it names: say only what its JSON holds
                # (review 6131653658 n1; "+375 more (see the AI BOM JSON)" claimed 370 calls it never named)
                note = f"+{more} more; the AI BOM names the first {len(items)} (metadata property {prop})"
            elif len(items) > len(shown):
                note = f"+{more} more (see the AI BOM JSON, metadata property {prop})"
            else:
                note = f"+{more} more (the AI BOM names the first {len(items)})"
            out.append([Paragraph(escape_html(note), styles["muted"]), ""])
    return out


def _partial(payload: Any) -> bool:
    """The page's rule (``aibom_posture.is_partial``): the stored scores say ``completeness: partial`` or the BOM's
    metadata carries ``aibom:scan_completeness=partial`` / ``aibom:scanner_errors`` (review 6114092591, m1)."""
    data = payload if isinstance(payload, dict) else {}
    return AIBOM_POSTURE.is_partial(data.get("ai_bom_scores"), data.get("ai_bom_json"))


def _withheld(score_fn: Any, payload: Any) -> Any:
    """The headline grade function, withholding the grade when a scanner did not finish (review 6063080163 of #498,
    R4-M2) by the rule the list row, the card and "Risk by Component" use (``_partial``; review 6114092591, m1): the
    score is printed as provisional and the grade cell reads "—", never a clean A."""
    if not _partial(payload):
        return score_fn

    def fn(critical: int, high: int, medium: int, low: int) -> tuple:
        score, _grade, _band = score_fn(critical, high, medium, low)
        return score, AIBOM_POSTURE.GRADE_WITHHELD, AIBOM_POSTURE.WITHHELD_LABEL

    return fn


#: the headline's method line for an AI BOM with nothing to judge (the CBOM's speaks of cryptographic assets)
AIBOM_NOT_ASSESSED_METHOD = (
    "Not assessed. {reason} A risk score and grade are given only when the scan found AI components to judge: with "
    "nothing to judge, a 0 / A would be an assurance this report cannot give."
)


def _not_assessed(severity_counts: Dict[str, int], payload: Any) -> str | None:
    """The reason this report prints "Not assessed" (a complete scan that found no AI component), or None: the rule
    of the list row, the card and the tile (``aibom_posture.nothing_to_judge``; review 6114092591). A partial scan
    keeps "grade withheld"."""
    if _partial(payload) or not AIBOM_POSTURE.nothing_to_judge(severity_counts):
        return None
    return AIBOM_POSTURE.NOTHING_TO_JUDGE_REASON


def _model_props(comp: dict) -> Dict[str, str]:
    return {str(p.get("name")): str(p.get("value")) for p in comp.get("properties") or [] if isinstance(p, dict)}


def _model_kind(comp: dict) -> str:
    """``model`` (a model the application uses), ``weights`` (a weight file) or ``mention`` (a model only named in a
    catalog, a document or a test: kept in the BOM, not counted)."""
    props = {str(p.get("name")): str(p.get("value")) for p in comp.get("properties") or [] if isinstance(p, dict)}
    if props.get("model:weight_file") == "true":
        return "weights"
    if props.get("model:reference_type") in ("catalog", "test"):
        return "mention"
    return "model"


_ID_COL = 1.45 * inch


def _breakable(text: str, style: Any, width: float = _ID_COL - 18) -> str:
    """A requirement id (T10-ML-Models-and-Algorithms) wrapped at its hyphens to fit the id column."""
    return wrap_at_separators(text, style, width, "-")


def _framework_rows(fw: dict, styles: Dict[str, Any], *, no_component: bool = False) -> List[List[Any]]:
    rows: List[List[str]] = []
    for req in fw.get("requirements") or []:
        if not isinstance(req, dict):
            continue
        verdict = str(req.get("verdict") or "")
        evidence = str(req.get("evidence") or "")
        if len(evidence) > 220:
            evidence = evidence[:217] + "..."
        rows.append([
            Paragraph(_breakable(str(req.get("id") or ""), styles["table_cell"]), styles["table_cell"]),
            str(req.get("title") or ""),
            NOT_ASSESSED_NO_COMPONENT if no_component and verdict == "out_of_scope"
            else VERDICT_LABEL.get(verdict, verdict or "—"),
            evidence or "—",
        ])
    return rows


def append_aibom_regulatory_checks(story: List[Any], payload: Any, styles: Dict[str, Any]) -> bool:
    """The SOW AI BOM regulatory checks, computed by the engine from the BOM's fields and graph: a summary per
    framework and every requirement with its verdict and evidence. Healthcare frameworks only when in scope.
    True when the section was written."""
    compliance = payload.get("ai_bom_compliance") if isinstance(payload, dict) else None
    if not isinstance(compliance, dict):
        return False
    # the frameworks that bind the team's regulatory profile (QA round 2, Q2-08): a bank gets no FDA / HIPAA / GMLP
    team = payload.get(APPLICABILITY.PROFILE_KEY)
    team = team if isinstance(team, dict) else None
    binding, not_applicable = APPLICABILITY.split(compliance, team)
    shown = [(k, label) for k, label in SOW_FRAMEWORKS + HEALTHCARE_FRAMEWORKS if k in binding]
    if not shown:
        return False
    story.append(CondPageBreak(3.5 * inch))  # a new page unless most of one is left (never a blank page)
    story.append(Spacer(1, 0.25 * inch))  # never flush under the counts table above (review 6037909737 nit)
    story.append(Paragraph("AI BOM regulatory checks", styles["title"]))
    story.append(Paragraph(
        "Each requirement is checked against the fields and relationships recorded in this AI BOM. Pass: the BOM "
        "shows it. Fail: the BOM shows it is missing. Needs evidence: an organisational control the BOM cannot show; "
        "attach an attestation on the results page. Coverage = pass / (pass + fail).", styles["muted"]))
    if team is not None and not_applicable:
        names = ", ".join(APPLICABILITY.LABELS.get(k, k) for k in not_applicable)
        story.append(Paragraph(escape_html(
            f"Frameworks shown for this team's regulatory profile ({APPLICABILITY.profile_sentence(team)}). "
            f"Not applicable to it: {names}."), styles["muted"]))
    elif team is None and isinstance(payload, dict) and APPLICABILITY.PROFILE_KEY in payload:
        # the team declared no regulated entity: no filter, and the report says so (review 6037909737 of #498, M4)
        story.append(Paragraph(escape_html(
            f"Team regulatory profile: {APPLICABILITY.UNDECLARED}. Every framework this AI BOM is in the scope of is "
            "shown; set the regulated entity in the CBOM settings to see only the frameworks that bind the team."),
            styles["muted"]))
    summary = []
    for key, label in shown:
        fw = compliance[key]
        cov = fw.get("coverage")
        summary.append([
            label,
            str(int(fw.get("pass") or 0) + int(fw.get("pass_with_evidence") or 0)),
            str(fw.get("fail") or 0),
            str(fw.get("not_bom_evidenceable") or 0),
            "n/a" if cov is None else f"{round(float(cov) * 100)}%",
        ])
    story.append(styled_data_table(["Framework", "Pass", "Fail", "Needs evidence", "Coverage"], summary,
                                   styles=styles, col_widths=[3.2 * inch, 0.8 * inch, 0.8 * inch, 1.1 * inch,
                                                              0.9 * inch]))
    # the results page's "Governance readiness" card: the same sums, the same basis (QA3 N4)
    ready = APPLICABILITY.readiness(compliance, team)
    score = "n/a" if ready["score"] is None else f"{ready['score']:g}%"
    story.append(Spacer(1, 0.06 * inch))
    story.append(Paragraph(escape_html(
        f"Governance readiness: {score} ({ready['pass']} pass, {ready['fail']} fail across the frameworks above; "
        f"{ready['needs_evidence']} need evidence and are not counted). The results page's Governance readiness "
        "card shows this number."), styles["muted"]))
    for key, label in shown:
        # a partial scan that found nothing was not fully read: its grade is withheld, never "not assessed"
        rows = _framework_rows(compliance[key], styles,
                               no_component=not _normalize_results(payload) and not _partial(payload))
        if not rows:
            continue
        story.append(Spacer(1, 0.12 * inch))
        story.append(CondPageBreak(1.3 * inch))  # a framework heading never sits alone at the foot of a page
        story.append(Paragraph(escape_html(label), styles["heading"]))
        story.append(styled_data_table(["Requirement", "Title", "Result", "Evidence"], rows, styles=styles,
                                       col_widths=[_ID_COL, 1.75 * inch, 0.9 * inch, 2.7 * inch]))
    disclaimer = compliance.get("disclaimer")
    if disclaimer:
        story.append(Spacer(1, 0.08 * inch))
        story.append(Paragraph(escape_html(disclaimer), styles["muted"]))
    return True


def append_rbi_pillar_rollup(story: List[Any], payload: Any, styles: Dict[str, Any]) -> None:
    """The RBI cyber-security framework pillars over the AI BOM's checks (the RBI appendix's one table the
    regulatory checks above do not already show)."""
    ai = payload.get("ai_bom_compliance") if isinstance(payload, dict) else None
    team = payload.get(APPLICABILITY.PROFILE_KEY) if isinstance(payload, dict) else None
    if isinstance(ai, dict) and isinstance(team, dict) and "rbi_free_ai" in ai and \
            not APPLICABILITY.binds("rbi_free_ai", ai["rbi_free_ai"], team):
        return  # RBI does not bind the team: no RBI pillar table either
    rollup = (payload.get("rbi_csf_rollup") if isinstance(payload, dict) else None) or build_rbi_csf_rollup(
        ai_bom_compliance=ai if isinstance(ai, dict) else None, cbom_compliance=None, sbom_compliance=None)
    pillars = rollup.get("rbi_csf_rollup") if isinstance(rollup, dict) else None
    if not isinstance(pillars, dict) or not pillars:
        return
    rows = []
    for name, data in pillars.items():
        if not isinstance(data, dict):
            continue
        cov = data.get("coverage")
        rows.append([str(name).replace("_", " ").capitalize(), str(data.get("pass", 0)), str(data.get("fail", 0)),
                     "n/a" if cov is None else f"{round(float(cov) * 100)}%"])
    if not rows:
        return
    story.append(Spacer(1, 0.15 * inch))
    story.append(KeepTogether([
        Paragraph("RBI cyber-security framework pillars", styles["heading"]),
        styled_data_table(["Pillar", "Pass", "Fail", "Coverage"], rows, styles=styles,
                          col_widths=[3.2 * inch, 0.8 * inch, 0.8 * inch, 0.9 * inch]),
    ]))


def create_title_page(canvas_obj, doc):
    from backend.utilities.pdf.report_branding import draw_enterprise_cover_page

    draw_enterprise_cover_page(canvas_obj, doc, report_key="ai_bom")


def create_header_footer(canvas_obj, doc):
    from backend.utilities.pdf.report_branding import draw_standard_footer

    draw_standard_footer(canvas_obj, doc, report_key="ai_bom")
