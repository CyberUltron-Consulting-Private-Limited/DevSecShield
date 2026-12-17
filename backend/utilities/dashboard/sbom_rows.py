"""Which SCA + SBOM result rows are vulnerabilities (#46).

The worker stores every package the inventory found (Syft, cdxgen) next to the vulnerability rows, each as a row
marked ``inventory_only`` with ``impact: Low`` and ``reachability: not_reachable``
(RabbitMQ/worker/helpers/tools/sca_sbom_agent/merge_inventory.py ``inventory_to_finding_rows``), and every row is
stored as a finding too (celery/create_findings.py). Those rows are the SBOM, not vulnerabilities: the vulnerability
metrics (totals, severities, reachability, license risk, average risk, remediation status, trends) leave them out by
this one rule. The findings table and the CycloneDX download still list them.
"""
from __future__ import annotations

from typing import Any, Iterable


def is_inventory_row(row: Any) -> bool:
    """A package the inventory found with no known vulnerability (stored ``inventory_only``)."""
    return isinstance(row, dict) and bool(row.get("inventory_only"))


def vulnerability_rows(rows: Iterable[Any] | None) -> list[dict[str, Any]]:
    """The result rows that are vulnerabilities: every row except the inventory rows."""
    return [row for row in rows or [] if isinstance(row, dict) and not is_inventory_row(row)]


def vulnerability_findings(findings: Iterable[Any] | None) -> list[Any]:
    """The stored findings (Mongo documents) that are vulnerabilities: their ``finding_data`` is not an inventory row."""
    return [f for f in findings or [] if not (isinstance(f, dict) and is_inventory_row(f.get("finding_data")))]


def is_unverified_version(row: Any) -> bool:
    """A vulnerability matched on a version guessed from a manifest range (``pillow>=10.0`` read as 10.0): the
    installed version is not known, so the match is possible, not confirmed (review 6028132826 M2). Such rows are
    shown as an "unverified version" count, never in the severity totals or the risk score."""
    return isinstance(row, dict) and not is_inventory_row(row) and bool(row.get("version_guessed_from"))


def severity_rows(rows: Iterable[Any] | None) -> list[dict[str, Any]]:
    """The vulnerability rows the severity totals, risk score and reachability count: confirmed versions only."""
    return [row for row in vulnerability_rows(rows) if not is_unverified_version(row)]


def unverified_version_rows(rows: Iterable[Any] | None) -> list[dict[str, Any]]:
    return [row for row in rows or [] if is_unverified_version(row)]


def severity_findings(findings: Iterable[Any] | None) -> list[Any]:
    """Stored findings for the severity trend: vulnerabilities on a confirmed version."""
    return [f for f in vulnerability_findings(findings)
            if not (isinstance(f, dict) and is_unverified_version(f.get("finding_data")))]


def component_licence_categories(scan_data: Any) -> list[str]:
    """One licence risk category per SBOM component (review 6028132826 M4: the licence chart and the high-risk count
    are over the components, not the vulnerability rows). The stored SBOM's licences are the ones the worker resolved
    once (registry_enrich.py) and ``/bom`` serves; a component without one falls back to the curated map, as ``/bom``
    does. A scan without a stored SBOM counts its rows, one per package."""
    from backend.utilities.compliance.spdx_license import licence_text
    from backend.utilities.dashboard.sbom_license import (
        LICENSE_NOT_DECLARED,
        resolve_sbom_license_category,
        spdx_to_license_category,
    )

    data = scan_data if isinstance(scan_data, dict) else {}
    comps = _components(data)
    out: list[str] = []
    if comps:
        # the served SBOM's components (staging QA round 4 q2 m4-2): one "declared licence" definition
        # (sbom_minimum_elements.declared_licence) for the chart, the chip, NTIA-9, the BOM's coverage and the PDF
        from backend.utilities.compliance.sbom_minimum_elements import declared_licence

        served = _served_components(data)
        for c in served if served is not None else comps:
            text = licence_text(c.get("licenses")) if declared_licence(c) else ""
            out.append(spdx_to_license_category(text) if text else LICENSE_NOT_DECLARED)
        return out
    seen: set[str] = set()
    for row in data.get("results") or []:
        if not isinstance(row, dict):
            continue
        key = str(row.get("purl") or row.get("dependency") or "").lower()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(resolve_sbom_license_category(row))
    return out



def _served_components(data: dict) -> list[dict[str, Any]] | None:
    """The components of the SBOM the scan serves (``/bom``), or None when it cannot be built."""
    try:
        from backend.utilities.compliance.certin_attest import served_sbom_unjudged

        bom = served_sbom_unjudged(data)
    except Exception:
        return None
    if not isinstance(bom, dict):
        return None
    return [c for c in bom.get("components") or [] if isinstance(c, dict) and str(c.get("name") or "").strip()]


def _components(data: dict) -> list[dict[str, Any]]:
    """The stored SBOM's package components (a file without a purl is not a package)."""
    bom = data.get("sbom_json") if isinstance(data.get("sbom_json"), dict) else {}
    return [c for c in bom.get("components") or [] if isinstance(c, dict) and str(c.get("name") or "").strip()
            and not (str(c.get("type") or "").lower() == "file" and not c.get("purl"))]


def is_incomplete(scan_data: Any) -> bool:
    """Whether a finished SBOM scan cannot be scored: it inventoried no package (no stored component and no result
    row: nothing was matched, so "no vulnerability" means nothing). Its risk score is "incomplete", never 0 / A. Matches
    on guessed versions are not incompleteness: they are scored as "unverified" (``unverified_counts``)."""
    data = scan_data if isinstance(scan_data, dict) else {}
    rows = [r for r in data.get("results") or [] if isinstance(r, dict)]
    return not _components(data) and not rows  # every row is a package (an inventory row or a vulnerable one)


def unverified_counts(scan_data: Any) -> dict[str, int]:
    """The matches on versions guessed from a range per severity (listed, not in the confirmed score, review
    6028132826 M2): the "unverified" note and the worst-case score of a scan that has nothing else."""
    data = scan_data if isinstance(scan_data, dict) else {}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for row in unverified_version_rows(data.get("results") or []):
        key = str(row.get("impact") or "").strip().lower()
        if key in counts:
            counts[key] += 1
    return counts

__all__ = ["component_licence_categories", "is_incomplete", "unverified_counts", "is_inventory_row", "is_unverified_version", "severity_findings", "severity_rows",
           "unverified_version_rows", "vulnerability_findings", "vulnerability_rows"]
