"""SBOM supply-chain frameworks — NTIA minimum elements + NIST SSDF.

Graph-only checks over projected ``sbom:*`` / component fields. Never reads
``result.flags``. Side-effect import from :mod:`aibom.sbom.compliance`.
"""

from __future__ import annotations

from aibom.compliance.base import (
    ADVISORY_DISCLAIMER,
    FAIL,
    NA,
    PASS,
    CheckResult,
    Requirement,
    register_applicability,
    register_check,
    register_manual,
)
from aibom.model.component import FrameworkComponent
from aibom.model.result import ScanResult

_HIGH_IMPACT = frozenset({"Critical", "critical", "High", "high"})
_REACHABLE = frozenset(
    {"reachable", "Reachable", "potentially_reachable", "Potentially Reachable"}
)


def _sbom_components(r: ScanResult) -> list[FrameworkComponent]:
    return [c for c in r.components if c.kind == "framework"]


def _bom_prop(r: ScanResult, key: str) -> str | None:
    val = (r.properties or {}).get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _prop(c: FrameworkComponent, key: str) -> str | None:
    val = (c.properties or {}).get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def has_unique_id(c: FrameworkComponent) -> bool:
    """NTIA "other unique identifiers": a purl, a CPE or a SWID tag id. A bom-ref
    only names the component inside one document (staging QA round 3, N-Q2-6)."""
    if c.purl and str(c.purl).strip():
        return True
    return bool(_prop(c, "sbom:purl") or _prop(c, "sbom:cpe") or _prop(c, "sbom:swid"))


def has_supplier(c: FrameworkComponent) -> bool:
    """The component's supplier as the SBOM states it. A purl is an identifier, not a
    supplier, and a registry name is no supplier either (m-Q2-15: the projection
    drops it)."""
    if _prop(c, "sbom:supplier"):
        return True
    return bool(c.publisher and str(c.publisher).strip())


# Licence placeholders: a component that carries one has no declared licence.
_NO_LICENSE = frozenset(
    {
        "", "unknown", "n/a", "none", "noassertion", "not_declared", "not declared",
        "licenseref-not-declared", "licenseref-unknown", "other",
    }
)


def has_license(c: FrameworkComponent) -> bool:
    """A declared licence on the component (the SBOM's ``licenses``), the same
    count the SBOM results page shows ("Licences n/N"). A finding row's licence
    *category* (``not_declared``, ``permissive``) is no licence of its own."""
    lic = _prop(c, "sbom:license")
    return bool(lic) and lic.lower() not in _NO_LICENSE


def partial_or_pass(
    what: str, comps: list[FrameworkComponent], ok: list[FrameworkComponent]
) -> CheckResult:
    """PASS when every component has ``what``; otherwise FAIL with the counts (a
    partial coverage is a gap the SBOM shows, never "not BOM-evidenceable")."""
    missing = [c for c in comps if c not in ok]
    if not missing:
        refs = [c.bom_ref for c in comps]
        return PASS(f"all {len(comps)} component(s) carry {what}", refs)
    label = "partial" if ok else "none"
    return FAIL(
        f"{label}: {len(ok)}/{len(comps)} component(s) carry {what}; "
        f"{len(missing)} do not",
        [c.bom_ref for c in missing],
    )


# ── NTIA Minimum Elements (EO 14028) ─────────────────────────────────────────

_FW_NTIA = "ntia_minimum_elements"
_SRC_NTIA = "NTIA Minimum Elements for a Software Bill of Materials (EO 14028)"


def _ntia(rid: str, title: str) -> Requirement:
    return Requirement(rid, _FW_NTIA, title, _SRC_NTIA)


register_applicability(
    _FW_NTIA,
    lambda r: bool(_sbom_components(r)),
    "no dependency components inventoried; NTIA minimum elements out of scope",
)

R_NTIA_SUPPLIER = _ntia("NTIA-1", "Supplier name")
R_NTIA_NAME = _ntia("NTIA-2", "Component name")
R_NTIA_VERSION = _ntia("NTIA-3", "Component version")
R_NTIA_UID = _ntia("NTIA-4", "Other unique identifiers")
R_NTIA_DEPS = _ntia("NTIA-5", "Dependency relationship")
R_NTIA_AUTHOR = _ntia("NTIA-6", "Author of SBOM data")
R_NTIA_TS = _ntia("NTIA-7", "Timestamp")
R_NTIA_HASH = _ntia("NTIA-8", "Component hash / checksum (recommended)")
R_NTIA_LICENSE = _ntia("NTIA-9", "Component license (recommended)")
R_NTIA_VULN = _ntia(
    "NTIA-10", "Vulnerability assessment linkage (not a minimum element)"
)


@register_check(R_NTIA_SUPPLIER)
def _ntia_supplier(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    ok = [c for c in comps if has_supplier(c)]
    return partial_or_pass("a supplier name", comps, ok)


@register_check(R_NTIA_NAME)
def _ntia_name(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    bad = [c.bom_ref for c in comps if not (c.name and str(c.name).strip())]
    if bad:
        return FAIL(f"{len(bad)}/{len(comps)} lack component name", bad)
    return PASS("all components named", [c.bom_ref for c in comps])


@register_check(R_NTIA_VERSION)
def _ntia_version(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    bad = [c.bom_ref for c in comps if not (c.version and str(c.version).strip())]
    if bad:
        return FAIL(f"{len(bad)}/{len(comps)} lack version", bad)
    return PASS("all components versioned", [c.bom_ref for c in comps])


@register_check(R_NTIA_UID)
def _ntia_uid(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    return partial_or_pass(
        "a unique identifier (purl, CPE or SWID)",
        comps,
        [c for c in comps if has_unique_id(c)],
    )


@register_check(R_NTIA_DEPS)
def _ntia_deps(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    if _bom_prop(r, "sbom:dependency_graph") is not None:
        # read off the CycloneDX document: a component counts when the subject reaches
        # it through `dependencies`
        missing = [
            c.bom_ref for c in comps if _prop(c, "sbom:in_dependency_graph") != "true"
        ]
        if (
            _bom_prop(r, "sbom:dependency_graph") != "complete"
            and _bom_prop(r, "sbom:dependency_graph_source") == "declared"
        ):
            # NTIA, "The Minimum Elements For a Software Bill of Materials" (July
            # 2021), section IV, Practices and Processes: Depth ("at a minimum, all
            # top-level dependencies must be listed") and Known Unknowns (an
            # incomplete graph is acceptable when the SBOM says where it is
            # incomplete). The SBOM says so (CycloneDX compositions: incomplete), so
            # the element is met when the subject lists its top-level dependencies,
            # and fails only when no relationship is declared at all (review
            # 6185634361 M5). CERT-In T5 dependencies keep fail-with-counts.
            reached = len(comps) - len(missing)
            if reached == 0:
                return FAIL(
                    f"no dependency relationship declared: 0/{len(comps)} component(s) "
                    "reachable from the subject",
                    missing,
                )
            flat = _bom_prop(r, "sbom:dependency_graph_flat") == "true"
            return PASS(
                f"top-level dependencies listed ({reached}/{len(comps)} component(s) "
                "reachable from the subject); the rest declared incomplete (CycloneDX "
                "compositions, NTIA known unknowns)"
                + (" — flat: no transitive relationships resolved" if flat else ""),
                [c.bom_ref for c in comps],
            )
        if missing:
            return FAIL(
                f"{len(missing)}/{len(comps)} component(s) not reachable from the "
                "subject in the SBOM's "
                "dependency graph",
                missing,
            )
        return PASS(
            f"all {len(comps)} component(s) reachable from the subject "
            f"({len(r.edges)} dependency edge(s))",
            [c.bom_ref for c in comps],
        )
    # Older scans with no SBOM document: the projected inventory is the relationship
    # set.
    if r.edges:
        return PASS(
            f"{len(comps)} dependenc(ies) with {len(r.edges)} relationship edge(s)",
            [c.bom_ref for c in comps],
        )
    return PASS(
        f"{len(comps)} dependenc(ies) inventoried (relationship set)",
        [c.bom_ref for c in comps],
    )


@register_check(R_NTIA_AUTHOR)
def _ntia_author(r: ScanResult, req: Requirement) -> CheckResult:
    if _bom_prop(r, "sbom:author"):
        return PASS("SBOM author present on scan metadata")
    return FAIL("SBOM author (sbom:author) missing")


@register_check(R_NTIA_TS)
def _ntia_timestamp(r: ScanResult, req: Requirement) -> CheckResult:
    if _bom_prop(r, "sbom:timestamp"):
        return PASS("SBOM timestamp present on scan metadata")
    return FAIL("SBOM timestamp (sbom:timestamp) missing")


def _recommended(what: str, comps: list[FrameworkComponent], ok: list) -> CheckResult:
    """A recommended data field, not a minimum element (NTIA, "The Minimum Elements For
    a Software Bill of Materials", July 2021, section VI, Recommended Data Fields: hash
    of the component, license information). Shown with its counts, outside the
    minimum elements' pass / fail and coverage (review 6185634361 M5); CERT-In T5
    lists both among its elements and keeps fail-with-counts."""
    missing = [c.bom_ref for c in comps if c not in ok]
    return NA(
        f"Recommended (not a minimum element): {len(ok)}/{len(comps)} component(s) "
        f"carry {what}",
        missing,
    )


@register_check(R_NTIA_HASH)
def _ntia_hash(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    return _recommended("a hash", comps, [c for c in comps if _prop(c, "sbom:hash")])


@register_check(R_NTIA_LICENSE)
def _ntia_license(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    ok = [c for c in comps if has_license(c)]
    return _recommended("a declared licence", comps, ok)


@register_check(R_NTIA_VULN)
def _ntia_vuln(r: ScanResult, req: Requirement) -> CheckResult:
    """Vulnerability linkage is no NTIA minimum element (July 2021, section VI lists it
    beyond the minimum: "vulnerability data ... separate from the SBOM"), so it is
    shown with what the SBOM carries, outside the minimum elements' pass / fail and
    coverage, as NTIA-8 / NTIA-9 are (staging QA round 4 q2 m4-3)."""
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    prefix = "Not a minimum element: "
    if _bom_prop(r, "sbom:vuln_scanner"):
        return NA(
            f"{prefix}vulnerability scanner stamped "
            f"({_bom_prop(r, 'sbom:vuln_scanner')})"
        )
    assessed = [
        c for c in comps if (c.properties or {}).get("sbom:vuln_assessed") == "true"
    ]
    if assessed:
        return NA(f"{prefix}{len(assessed)} component(s) marked vulnerability-assessed")
    return NA(
        f"{prefix}no vulnerability assessment tooling or vuln_assessed evidence on "
        "SBOM",
        [c.bom_ref for c in comps],
    )


# ── NIST SSDF (SP 800-218) — thin auto + manuals ─────────────────────────────

_FW_SSDF = "nist_ssdf"
_SRC_SSDF = "NIST SP 800-218 Secure Software Development Framework (SSDF)"


def _ssdf(rid: str, title: str) -> Requirement:
    return Requirement(rid, _FW_SSDF, title, _SRC_SSDF)


register_applicability(
    _FW_SSDF,
    lambda r: bool(_sbom_components(r)),
    "no dependency components inventoried; NIST SSDF out of scope for this scan",
)

R_SSDF_INV = _ssdf("SSDF-PW-4.4", "Produce SBOM / dependency inventory")
R_SSDF_VULN = _ssdf("SSDF-RV-1.1", "Identify and confirm vulnerabilities")
R_SSDF_REACH = _ssdf(
    "SSDF-RV-1.2", "No reachable critical/high vulnerabilities without triage"
)

R_SSDF_PO = _ssdf(
    "SSDF-PO-1.1", "Define security requirements for software development"
)
R_SSDF_PS = _ssdf("SSDF-PS-1.1", "Protect all forms of code from unauthorized access")
R_SSDF_PW = _ssdf("SSDF-PW-1.1", "Use well-secured design / architecture review")
R_SSDF_RV = _ssdf("SSDF-RV-3.1", "Analyze vulnerabilities to identify root causes")
R_SSDF_PO3 = _ssdf("SSDF-PO-3.2", "Implement roles for SDLC security")
R_SSDF_PW7 = _ssdf("SSDF-PW-7.1", "Review and/or analyze human-readable code")


@register_check(R_SSDF_INV)
def _ssdf_inventory(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    return PASS(
        f"SBOM inventory of {len(comps)} dependenc(ies) produced",
        [c.bom_ref for c in comps],
    )


@register_check(R_SSDF_VULN)
def _ssdf_vuln_id(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    if _bom_prop(r, "sbom:vuln_scanner"):
        return PASS(
            f"vuln identification via {_bom_prop(r, 'sbom:vuln_scanner')}",
            [c.bom_ref for c in comps],
        )
    assessed = any(
        (c.properties or {}).get("sbom:vuln_assessed") == "true" for c in comps
    )
    if assessed:
        return PASS("components carry vulnerability-assessed evidence")
    return FAIL("no vulnerability scanner / assessment evidence on SBOM scan")


@register_check(R_SSDF_REACH)
def _ssdf_reachable(r: ScanResult, req: Requirement) -> CheckResult:
    comps = _sbom_components(r)
    if not comps:
        return NA("no dependencies")
    bad = [
        c.bom_ref
        for c in comps
        if (c.properties or {}).get("sbom:impact") in _HIGH_IMPACT
        and (c.properties or {}).get("sbom:reachability") in _REACHABLE
        and (c.properties or {}).get("sbom:has_cves") == "true"
    ]
    if bad:
        return FAIL(
            f"{len(bad)} reachable critical/high CVE finding(s) need triage",
            bad,
        )
    return PASS("no reachable critical/high CVE findings")


_MANUAL_NOTE = (
    f"{ADVISORY_DISCLAIMER} Process / SDLC practice evidence is not visible "
    "in an SBOM inventory scan — organizational attestation required."
)

register_manual(R_SSDF_PO, _MANUAL_NOTE)
register_manual(R_SSDF_PS, _MANUAL_NOTE)
register_manual(R_SSDF_PW, _MANUAL_NOTE)
register_manual(R_SSDF_RV, _MANUAL_NOTE)
register_manual(R_SSDF_PO3, _MANUAL_NOTE)
register_manual(R_SSDF_PW7, _MANUAL_NOTE)
