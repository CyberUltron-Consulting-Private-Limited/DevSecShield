"""DevSecShield adapter — enrich SBOM/SCA worker output with deterministic compliance."""

from __future__ import annotations

from typing import Any

from aibom.sbom.compliance import SBOM_COMPLIANCE_MODEL, run_sbom_compliance


def enrich_sbom_scan(
    results: list[dict[str, Any]],
    duration_of_scan: float,
    *,
    bom_properties: dict[str, str] | None = None,
    sbom_json: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Add ``sbom_compliance`` to the worker return dict (drop-in for scan_worker).

    Optional multi-engine metadata (Syft/cdxgen/Grype) rides in ``bom_properties``
    and into CERT-In Table-5 provenance checks. A CycloneDX blob proves automation.
    """
    props: dict[str, str] = dict(bom_properties or {})
    if sbom_json is not None:
        props.setdefault("sbom:automation_cyclonedx", "true")
        props.setdefault("sbom:multi_format_emit", "true")
    out: dict[str, Any] = {
        "results": results,
        "duration_of_scan": duration_of_scan,
        # checks read the CycloneDX document's own fields when there is one (FIX-C1, D4)
        "sbom_compliance": run_sbom_compliance(
            results, bom_properties=props, sbom_json=sbom_json
        ),
        # the rules these verdicts follow: a scan stored under older rules is
        # recomputed on read (Rule P, review 6185634361 M3)
        "sbom_compliance_model": SBOM_COMPLIANCE_MODEL,
    }
    if sbom_json is not None:
        from aibom.sbom.cyclonedx_export import overlay_sbom_document, stamp_component_compliance

        stamped = overlay_sbom_document(sbom_json, out["sbom_compliance"])
        stamped = stamp_component_compliance(stamped, results)
        out["sbom_json"] = stamped if stamped is not None else sbom_json
    return out


__all__ = ["enrich_sbom_scan"]
