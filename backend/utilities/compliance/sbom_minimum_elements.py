"""NTIA minimum elements and CERT-In SBOM fields, counted from the CycloneDX document itself (FIX-C1, SOW D4).

The SBOM PDF shows this table next to the framework results, so a reader can see how many components carry each
element in the very file they download (``/bom``), not a score derived from finding rows. Standard library only.

References: NTIA "The Minimum Elements For a Software Bill of Materials" (July 2021): supplier, component name,
version, other unique identifiers, dependency relationship, author of SBOM data, timestamp; CERT-In "Technical
Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM" v2.0 Table 5 (component fields incl. licence, checksums).
"""
from __future__ import annotations

from typing import Any, Callable

_UNKNOWN_LICENCE = {"", "noassertion", "none", "unknown", "not_declared", "licenseref-not-declared"}


# Package registries distribute components; they are not a component's supplier (staging QA round 3, m-Q2-15). The
# same rule as the engine's NTIA-1 / CERT-In supplier check (aibom.sbom.compliance.REGISTRY_NAMES), so the element
# table and the framework verdicts count the same components.
_REGISTRIES = frozenset({"pypi", "pypi.org", "npm", "npmjs", "maven", "maven central", "nuget", "crates.io", "go",
                         "rubygems", "hex", "packagist", "debian", "alpine", "rpm", "github"})


def _supplier(c: dict[str, Any]) -> bool:
    sup = c.get("supplier")
    name = (str(sup.get("name") or "").strip() if isinstance(sup, dict) else "") or str(c.get("publisher") or "").strip()
    if name.lower() == "github":  # GitHub supplies its own Actions only
        return str(c.get("purl") or "").partition("pkg:github/")[2].split("/", 1)[0].lower() in {"actions", "github"}
    return bool(name) and name.lower() not in _REGISTRIES


def _unique_id(c: dict[str, Any]) -> bool:
    return any(str(c.get(k) or "").strip() for k in ("purl", "cpe", "swid", "omniborId", "swhid"))


def _hash(c: dict[str, Any]) -> bool:
    return any(isinstance(h, dict) and str(h.get("content") or "").strip() for h in c.get("hashes") or [])


def _licence(c: dict[str, Any]) -> bool:
    """A declared licence (the one definition, staging QA round 4 q2 m4-2): a ``licenses`` entry whose id, name or
    expression is not empty and not an "unknown" placeholder (NOASSERTION, NONE, LicenseRef-not-declared, …). The BOM's
    ``dss:licence_coverage``, NTIA-9, CERT-In T5, the page's chip, note and table and the PDF all count this."""
    for item in c.get("licenses") or []:
        if not isinstance(item, dict):
            continue
        lic = item.get("license") if isinstance(item.get("license"), dict) else {}
        token = str(lic.get("id") or lic.get("name") or item.get("expression") or "").strip().lower()
        if token not in _UNKNOWN_LICENCE:
            return True
    return False


def _reachable(bom: dict[str, Any]) -> set[str]:
    root = str(((bom.get("metadata") or {}).get("component") or {}).get("bom-ref") or "")
    graph: dict[str, list[str]] = {}
    for d in bom.get("dependencies") or []:
        if isinstance(d, dict) and d.get("ref"):
            graph.setdefault(str(d["ref"]), []).extend(str(k) for k in d.get("dependsOn") or [])
    seen: set[str] = set()
    todo = [root] if root else []
    while todo:
        for kid in graph.get(todo.pop(), []):
            if kid not in seen:
                seen.add(kid)
                todo.append(kid)
    return seen


def flat_graph(root: str, refs: list[str], deps: list[dict[str, Any]]) -> bool:
    """A flat dependency graph (QA round 3, N20): more than one component, every edge from the subject, and no
    component with dependencies of its own. Every component is "reachable", yet the transitive relationships were
    never resolved (requirements.txt without a lock file): partial evidence of NTIA's dependency relationship, never
    a pass. A component with an entry of its own, even an empty one (CycloneDX: a component known to have no
    dependencies), does not make a graph flat; only components without one do."""
    if len(refs) < 2 or not root:
        return False
    if not any(isinstance(d, dict) and str(d.get("ref") or "") == root and d.get("dependsOn") for d in deps):
        return False  # no edge at all is no graph (missing), not a flat one
    own = [d for d in deps if isinstance(d, dict) and str(d.get("ref") or "") not in ("", root)]
    if any(d.get("dependsOn") for d in own):
        return False
    known_leaves = {str(d.get("ref")) for d in own}
    return any(r not in known_leaves for r in refs)


# (element, NTIA element, CERT-In Table 5 field, required: False = "when known" (hashes), per-component test)
_COMPONENT_ELEMENTS: list[tuple[str, str, str, bool, Callable[[dict[str, Any]], bool]]] = [
    ("Supplier name", "NTIA-1", "T5-Component-Supplier", True, _supplier),
    ("Component name", "NTIA-2", "T5-Component-Name", True, lambda c: bool(str(c.get("name") or "").strip())),
    ("Version", "NTIA-3", "T5-Component-Version", True, lambda c: bool(str(c.get("version") or "").strip())),
    ("Unique identifier (purl / CPE)", "NTIA-4", "T5-Unique-Identifier", True, _unique_id),
    ("Hash / checksum (when known)", "NTIA-8", "T5-Checksums-or-Hashes", False, _hash),
    ("Licence", "NTIA-9", "T5-Component-License", True, _licence),
]


# NTIA "The Minimum Elements For a Software Bill of Materials" (July 2021), section VI: recommended data fields
_NTIA_RECOMMENDED = frozenset({"NTIA-8", "NTIA-9"})
NTIA_RECOMMENDED_LABEL = "Recommended (not a minimum element)"


def minimum_elements(bom: dict[str, Any] | None) -> dict[str, Any]:
    """Rows ``{element, ntia, cert_in, present, total, status}``; status is pass / partial / missing (a "when
    known" element that is partly present is ``partial``, never a failure)."""
    bom = bom if isinstance(bom, dict) else {}
    comps = [c for c in bom.get("components") or [] if isinstance(c, dict) and str(c.get("name") or "").strip()]
    total = len(comps)
    rows: list[dict[str, Any]] = []

    def add(element: str, ntia: str, cert_in: str, present: int, of: int) -> None:
        status = "pass" if of and present == of else ("partial" if present else "missing")
        rows.append({"element": element, "ntia": ntia, "cert_in": cert_in, "present": present, "total": of,
                     "status": status})

    for element, ntia, cert_in, _required, test in _COMPONENT_ELEMENTS:
        add(element, ntia, cert_in, sum(1 for c in comps if test(c)), total)
        if ntia in _NTIA_RECOMMENDED:
            # NTIA lists it as a recommended data field, not a minimum element (the framework verdicts say so too,
            # QA round 4 q2); CERT-In Table 5 lists it among its fields, so its status stays with the counts
            rows[-1]["ntia_recommended"] = True
    reach = _reachable(bom)
    root = str(((bom.get("metadata") or {}).get("component") or {}).get("bom-ref") or "")
    deps = [d for d in bom.get("dependencies") or [] if isinstance(d, dict)]
    flat = flat_graph(root, [str(c.get("bom-ref") or "") for c in comps], deps)
    add("Dependency relationship (reachable from the subject)" + (
        "; flat: direct only, transitive relationships not resolved" if flat else ""),
        "NTIA-5", "T5-Component-Dependencies", sum(1 for c in comps if str(c.get("bom-ref") or "") in reach), total)
    if flat and rows[-1]["status"] == "pass":  # every component hangs off the subject: partial, never a pass (N20)
        rows[-1]["status"] = "partial"
        rows[-1]["flat"] = True
    meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    authors = [a for a in meta.get("authors") or [] if isinstance(a, dict) and str(a.get("name") or "").strip()]
    add("Author of SBOM data", "NTIA-6", "T5-Author-of-SBOM-Data", 1 if authors else 0, 1)
    add("Timestamp", "NTIA-7", "T5-Timestamp", 1 if str(meta.get("timestamp") or "").strip() else 0, 1)
    tools = meta.get("tools") if isinstance(meta.get("tools"), dict) else {}
    named = [t for t in tools.get("components") or [] if isinstance(t, dict) and t.get("name")]
    add("Generating tools named, with versions", "—", "T5-Inventory-Tools",
        sum(1 for t in named if t.get("version")), len(named) or 1)
    vulns = bom.get("vulnerabilities")
    add("Known vulnerabilities linked", "—", "T5-Vulnerabilities", 1 if isinstance(vulns, list) else 0, 1)
    return {
        "spec_version": str(bom.get("specVersion") or ""),
        "components": total,
        "vulnerabilities": len(vulns) if isinstance(vulns, list) else 0,
        "rows": rows,
    }


declared_licence = _licence
has_hash = _hash

__all__ = ["NTIA_RECOMMENDED_LABEL", "declared_licence", "flat_graph", "has_hash", "minimum_elements"]
