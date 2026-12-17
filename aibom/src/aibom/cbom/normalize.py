"""CBOM normalizer (C8): a scored crypto ``ScanResult`` -> the API run-object.

The peer of :func:`aibom.integrations.devsecshield.normalize` for the crypto
lane. It shapes a scanned + scored + compliance-mapped CBOM ``ScanResult`` into
the dict the DevSecShield frontend renders on the CBOM results page, carrying
**through** — never flattening — the per-asset severity, the five chart
distributions (algorithm / weak-crypto / PQC readiness / certificate-expiry /
protocol-TLS), the crypto dependency graph (``cbom_graph``, the normalized peer
of the AIBOM ``ai_bom_graph``), the tri-state compliance breakdown, and the
scores.

Pure + deterministic for a given ``ScanResult`` (``duration_of_scan`` aside): it
reads the EXPIRED_CERTIFICATE flag the scanner already computed rather than
re-evaluating "now", so identical input -> identical output. Lane discipline: it
computes no scores and raises no flags; it only reads + reshapes.
"""

from __future__ import annotations

import json
import re
from typing import Any

from aibom.cbom.posture.assemble import build_posture_block
from aibom.cbom.posture.context import CbomScanResult
from aibom.cbom.posture.findings import POSTURE_CODES
from aibom.cbom.pqc import QUANTUM_VULNERABLE
from aibom.cbom.scorer import posture_scores
from aibom.cbom.weakness import (
    CERT_NEAR_EXPIRY,
    EXPIRED_CERTIFICATE,
    WEAK_CERT_KEY_SIZE,
    WEAK_CERT_SIGNATURE,
    WEAK_CRYPTO_CODES,
)
from aibom.emit import get_reporter
from aibom.emit.cyclonedx import crypto_provides
from aibom.graph_view import (
    COMPACT_MAX_NODES,
    EXPANDED_MAX_NODES,
    build_graph_view,
    compact_cbom_graph,
)
from aibom.model.component import AIComponent
from aibom.cbom.graph_detail import build_detailed
from aibom.model.result import ScanResult

# A crypto-asset weakness flag is any C5 weak-crypto code OR an expired cert.
# Code-scan weaknesses that are not an algorithm but still break the crypto (a library with a crypto CVE, TLS
# verification switched off, data stored unencrypted, plaintext transport): they count as weak too, so the
# Weak KPI, the strength chart and the weak-crypto chart agree with the High findings the table shows.
CONFIG_WEAKNESS_CODES = frozenset({
    "VULNERABLE_CRYPTO_LIBRARY", "TLS_VERIFICATION_DISABLED", "UNENCRYPTED_AT_REST", "AT_REST_ENCRYPTION_WEAK",
    "UNENCRYPTED_IN_TRANSIT", "PLAINTEXT_LISTENER", "KNOWN_TLS_VULNERABILITY", "DOWNGRADE_PROTECTION_MISSING",
})
_WEAKNESS_CODES = WEAK_CRYPTO_CODES | {EXPIRED_CERTIFICATE, "CUSTOM_CRYPTO"} | CONFIG_WEAKNESS_CODES

_SEVERITY_IMPACT = {"error": "High", "warning": "Medium", "note": "Low", "none": "Low"}


def _weakens(flag: Any) -> bool:
    """A finding that makes the asset weak (classically broken). A KDF cost above
    the NIST floor but below the OWASP minimum (WEAK_KDF_ITERATIONS at note, Low)
    asks for a higher cost; it does not make PBKDF2 / scrypt / Argon2 broken today."""
    if (
        flag.code in ("WEAK_KDF_ITERATIONS", "WEAK_KDF_COST")
        and flag.severity == "note"
    ):
        return False
    return flag.code in _WEAKNESS_CODES
_IMPACT_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _crypto_assets(result: ScanResult) -> list[AIComponent]:
    """The ``crypto_asset`` components — the CBOM inventory / risk-asset rows."""
    return [c for c in result.components if c.kind == "crypto_asset"]


def _impact_for(comp: AIComponent, result: ScanResult) -> str | None:
    """Stacked per-component severity (scorer) -> Impact, else the top flag's severity.

    A row with no finding code is clean inventory (an AES-GCM or Ed25519 a CBOM must list): it has no impact
    (None), so no dashboard, report or ticket counts it as a Low finding. A quantum-vulnerable row keeps its
    Medium impact and carries its QUANTUM_VULNERABLE code."""
    flags = result.flags_for(comp.bom_ref)
    if not flags:
        return None
    stacked = (result.scores or {}).get("component_severity", {}).get(comp.bom_ref)
    if stacked:
        return str(stacked).capitalize()
    return min(
        (_SEVERITY_IMPACT.get(f.severity, "Medium") for f in flags),
        key=lambda imp: _IMPACT_RANK[imp],
    )


def _risk_score_for(comp: AIComponent, result: ScanResult) -> float:
    """0–10 differentiated risk from stacked flag weight + impact floor."""
    impact = _impact_for(comp, result)
    if impact is None:
        return 0.0  # clean inventory: no finding, no risk
    base = {"Critical": 7.5, "High": 5.5, "Medium": 3.5, "Low": 1.2}.get(impact, 1.2)
    by_component = (result.scores or {}).get("by_component", {})
    raw = float(by_component.get(comp.bom_ref, 0.0) or 0.0)
    # raw weights typically land 0–16; fold into remaining headroom above the floor.
    score = base + raw * 0.25
    return round(min(10.0, max(0.0, score)), 1)


def _finding_description(comp: AIComponent, result: ScanResult) -> str:
    """Join flag messages for a component (HoverCard / finding Dialog copy)."""
    props = comp.properties or {}
    flags = result.flags_for(comp.bom_ref)
    return "; ".join(f.message for f in flags if f.message) or (
        f"Inventoried crypto asset ({props.get('crypto:assetType') or comp.kind})."
    )


def _pqc_suggested_fix(props: dict[str, Any]) -> str:
    """Remediation string for a quantum-vulnerable algorithm (mirrors adapter)."""
    target = props.get("crypto:pqcMigrationTarget")
    if props.get("crypto:quantumVulnerable") == "true" and target:
        return (
            "Plan migration to post-quantum cryptography "
            f"({target}); NIST deprecates quantum-vulnerable public-key "
            "cryptography after 2030 and disallows it after 2035."
        )
    return (
        "Keep this cryptographic asset in the organization's crypto inventory "
        "and post-quantum migration plan."
    )


def _risk_score_for(comp: AIComponent, result: ScanResult) -> float:
    """0–10 differentiated risk from stacked flag weight + impact floor."""
    impact = _impact_for(comp, result)
    base = {"Critical": 7.5, "High": 5.5, "Medium": 3.5, "Low": 1.2}.get(impact, 1.2)
    raw = float((result.scores or {}).get("by_component", {}).get(comp.bom_ref, 0.0) or 0.0)
    # raw weights typically land 0–16; fold into remaining headroom above the floor.
    score = base + raw * 0.25
    return round(min(10.0, max(0.0, score)), 1)


def _finding_description(comp: AIComponent, result: ScanResult) -> str:
    """Join flag messages for a component (HoverCard / finding Dialog copy)."""
    props = comp.properties or {}
    flags = result.flags_for(comp.bom_ref)
    return "; ".join(f.message for f in flags if f.message) or (
        f"Inventoried crypto asset ({props.get('crypto:assetType') or comp.kind})."
    )


def _pqc_suggested_fix(props: dict[str, Any]) -> str:
    """Remediation string for a quantum-vulnerable algorithm (mirrors adapter)."""
    target = props.get("crypto:pqcMigrationTarget")
    if props.get("crypto:quantumVulnerable") == "true" and target:
        return (
            "Plan migration to post-quantum cryptography "
            f"({target}); NIST deprecates quantum-vulnerable public-key "
            "cryptography after 2030 and disallows it after 2035."
        )
    return (
        "Keep this cryptographic asset in the organization's crypto inventory "
        "and post-quantum migration plan."
    )


def _finding(comp: AIComponent, result: ScanResult) -> dict[str, Any]:
    """One crypto asset -> a CBOM finding row (carries every chart field)."""
    props = comp.properties or {}
    flags = result.flags_for(comp.bom_ref)
    codes = sorted(f.code for f in flags)
    nqsl = props.get("crypto:nistQuantumSecurityLevel")
    ssb = props.get("crypto:securityStrengthBits")
    return {
        "title": comp.name,
        # Stable inventory identity — FE joins charts → findings via bom_ref
        # (Mongo ObjectId overwrites ``id`` after persist; bom_ref stays).
        "bom_ref": comp.bom_ref,
        "impact": _impact_for(comp, result),
        "asset_type": props.get("crypto:assetType"),
        "primitive": props.get("crypto:primitive"),
        "key_size": props.get("crypto:keySize"),
        "security_strength_bits": int(ssb) if ssb is not None else None,
        "mode": props.get("crypto:mode"),
        "curve": props.get("crypto:curve"),
        "protocol_version": props.get("crypto:protocolVersion"),
        "not_valid_after": props.get("crypto:notValidAfter"),
        "self_signed": props.get("crypto:selfSigned") == "true",
        "expired": EXPIRED_CERTIFICATE in codes,
        "material_kind": props.get("crypto:materialKind"),
        "container_format": props.get("crypto:containerFormat"),
        "parse_status": props.get("crypto:parseStatus"),
        "quantum_vulnerable": props.get("crypto:quantumVulnerable") == "true",
        "nist_quantum_security_level": int(nqsl) if nqsl is not None else None,
        "pqc_migration_target": props.get("crypto:pqcMigrationTarget"),
        "pqc_migration_roadmap": props.get("crypto:pqcMigrationRoadmap"),
        "parameter_set": props.get("crypto:parameterSet"),
        "hybrid": props.get("crypto:hybrid") == "true",
        "weak": any(_weakens(f) for f in result.flags_for(comp.bom_ref)),
        # a finding in test, fixture or example code: Low, labelled, still listed
        # (cbom.code_context)
        "code_context": props.get("crypto:codeContext"),
        # a settings value: its name, the crypto call that reads it, or low confidence
        "config_binding": props.get("crypto:configBinding"),
        "config_read_at": props.get("crypto:configReadAt"),
        "confidence": props.get("crypto:confidence"),
        # "unconfirmed": a setting no crypto call is proven to read (Low, not scored)
        "config_status": props.get("crypto:configStatus"),
        # an unconfirmed setting's severity if proven read: #505's worst case
        "unverified_severity": props.get("crypto:unverifiedSeverity"),
        "finding_codes": codes,
        "description": _finding_description(comp, result),
        "location": props.get("crypto:source") or props.get("discovery:source") or "",
        **_occurrence_fields(props),
        **_business_fields(props),
        **_advisory_fields(props),
        "risk_score": _risk_score_for(comp, result),
    }


def _advisory_fields(props: dict[str, Any]) -> dict[str, Any]:
    """A vulnerable library pin's advisory ids and the release that fixes all of them
    (absent -> nothing added): the row's CVE list and fix come from these, never from
    CVE ids an advisory's text mentions (staging QA round 4 q2 m4-9)."""
    raw = str(props.get("crypto:advisory") or "")
    ids = [a.strip() for a in raw.split(",") if a.strip()]
    if not ids:
        return {}
    out: dict[str, Any] = {"advisory_ids": ids}
    if props.get("crypto:fixedVersion"):
        out["fixed_version"] = props["crypto:fixedVersion"]
    return out


_BUSINESS_ROW = (("crypto:businessSystem", "application"), ("crypto:businessOwner", "owner"),
                 ("crypto:businessDataClassification", "data_classification"),
                 ("crypto:businessDataLifetime", "data_lifetime"), ("crypto:businessOwnerHint", "owner_hint"))


def _business_fields(props: dict[str, Any]) -> dict[str, Any]:
    """Owner, application, data classification / lifetime from cbom-mapping.yaml and CODEOWNERS
    (``posture_linkage_scan``); absent -> nothing added, so rows without a mapping are unchanged."""
    return {key: props[name] for name, key in _BUSINESS_ROW if props.get(name)}


def _occurrence_fields(props: dict[str, Any]) -> dict[str, Any]:
    """Line, every occurrence line, count and language from the occurrence pass (absent -> nothing added)."""
    out: dict[str, Any] = {}
    line = str(props.get("crypto:line") or "")
    if line.isdigit():
        out["line"] = int(line)
        occ = [int(x) for x in str(props.get("crypto:occurrences") or line).split(",") if x.strip().isdigit()]
        out["occurrences"] = occ
        count = str(props.get("crypto:occurrenceCount") or "")
        out["occurrence_count"] = int(count) if count.isdigit() else len(occ)
    if props.get("crypto:language"):
        out["language"] = props["crypto:language"]
    return out


def _algorithm_distribution(assets: list[AIComponent]) -> dict[str, int]:
    """Algorithm assets bucketed by primitive (block-cipher / hash / pke / ...)."""
    dist: dict[str, int] = {}
    for c in assets:
        props = c.properties or {}
        if props.get("crypto:assetType") != "algorithm":
            continue
        primitive = props.get("crypto:primitive") or "other"
        dist[primitive] = dist.get(primitive, 0) + 1
    return dict(sorted(dist.items()))


def _weakness_distribution(result: ScanResult) -> dict[str, int]:
    """Weak-crypto findings bucketed by flag code (WEAK_* + EXPIRED_CERTIFICATE)."""
    dist: dict[str, int] = {}
    for f in result.flags:
        if f.code in _WEAKNESS_CODES:
            dist[f.code] = dist.get(f.code, 0) + 1
    return dict(sorted(dist.items()))


def _weakness_impacts(result: ScanResult) -> dict[str, dict[str, int]]:
    """The same flags by code and by their own impact (High / Medium / Low): the
    weak-crypto chart colours each bar by
    severity from this (staging QA N2: every bar was red, a Low KDF cost and a Medium
    static salt included)."""
    out: dict[str, dict[str, int]] = {}
    for f in result.flags:
        if f.code in _WEAKNESS_CODES:
            impact = _SEVERITY_IMPACT.get(f.severity, "Medium")
            by = out.setdefault(f.code, {})
            by[impact] = by.get(impact, 0) + 1
    return {code: dict(sorted(by.items())) for code, by in sorted(out.items())}


def _pqc_migration_rows(
    assets: list[AIComponent], result: ScanResult
) -> list[dict[str, Any]]:
    """One migration row per quantum-vulnerable algorithm asset (F2).

    Carries the C7 grader's per-asset PQC targets — the unsized target family
    (``ML-KEM (FIPS 203) / ML-DSA (FIPS 204)``) and the parameter-sized roadmap
    (``ML-KEM-768 / ML-DSA-65``) matched to the asset's classical strength —
    already rendered into ``crypto:pqcMigrationTarget`` / ``crypto:pqcMigrationRoadmap``
    by the PQC scanner, so the F2 quantum-vulnerable list + migration-roadmap
    panel render the exact algorithm-by-algorithm plan without re-deriving it.

    Additive enrichment for the grouped UX (location + bom_ref + HoverCard
    detail): ``location`` / ``bom_ref`` / ``description`` / ``suggested_fix`` /
    ``finding_codes``. Instance count stays 1:1 with ``quantum_vulnerable``;
    grouping is presentation-only on the frontend.

    Deterministic: sorted by impact rank then name then bom_ref.
    """
    rows: list[dict[str, Any]] = []
    for c in assets:
        props = c.properties or {}
        if props.get("crypto:assetType") != "algorithm":
            continue
        if props.get("crypto:quantumVulnerable") != "true":
            continue
        flags = result.flags_for(c.bom_ref)
        nqsl = props.get("crypto:nistQuantumSecurityLevel")
        rows.append(
            {
                "name": c.name,
                "primitive": props.get("crypto:primitive"),
                "key_size": props.get("crypto:keySize"),
                "curve": props.get("crypto:curve"),
                "nist_quantum_security_level": (
                    int(nqsl) if nqsl is not None else None
                ),
                "migration_target": props.get("crypto:pqcMigrationTarget"),
                "migration_roadmap": props.get("crypto:pqcMigrationRoadmap"),
                "impact": _impact_for(c, result),
                "location": (
                    props.get("crypto:source")
                    or props.get("discovery:source")
                    or ""
                ),
                "bom_ref": c.bom_ref,
                "description": _finding_description(c, result),
                "suggested_fix": _pqc_suggested_fix(props),
                "finding_codes": sorted(f.code for f in flags),
            }
        )
    rows.sort(
        key=lambda r: (
            _IMPACT_RANK.get(str(r["impact"]), 9),
            str(r["name"]),
            str(r.get("bom_ref") or ""),
        )
    )
    return rows


def _pqc_readiness(
    assets: list[AIComponent], result: ScanResult
) -> dict[str, Any]:
    """PQC readiness over algorithm assets: quantum-vulnerable vs quantum-safe.

    Carries the C7 grading surface for the PQC gauge / roadmap panel (F2):
    hybrid-KEX count, the NIST quantum-security-level histogram (0 = no category met:
    quantum-vulnerable or broken today, 1-5 = quantum-safe category), and one
    ``migration`` row per quantum-vulnerable algorithm (its sized PQC target) for
    the quantum-vulnerable list + roadmap.
    """
    vulnerable = safe = broken = hybrid = 0
    level_dist: dict[str, int] = {}
    for c in assets:
        props = c.properties or {}
        if props.get("crypto:assetType") != "algorithm":
            continue
        if props.get("crypto:quantumVulnerable") == "true":
            vulnerable += 1
        elif any(_weakens(f) for f in result.flags_for(c.bom_ref)):
            # broken today (MD5, SHA-1, DES, RC4 ...): judged, and not quantum-safe, as
            # the results page, the PDF and the scan list count it (staging QA G-D3-6;
            # the row's ``weak`` and the backend's cbom_metrics.code_row_broken_today)
            broken += 1
        elif (
            props.get("crypto:primitive") == "unknown"
            and "crypto:quantumVulnerable" not in props
        ):
            pass  # not judged by the rule base: neither safe nor vulnerable (CB-18)
        else:
            safe += 1
        if props.get("crypto:hybrid") == "true":
            hybrid += 1
        level = props.get("crypto:nistQuantumSecurityLevel")
        if level is not None:
            level_dist[level] = level_dist.get(level, 0) + 1
    graded = vulnerable + safe + broken
    readiness = round(safe / graded * 100, 1) if graded else None
    return {
        "quantum_vulnerable": vulnerable,
        "quantum_safe": safe,
        "broken_today": broken,
        "hybrid": hybrid,
        "readiness_pct": readiness,
        "nist_level_distribution": dict(sorted(level_dist.items())),
        "migration": _pqc_migration_rows(assets, result),
    }


def _certificate_expiry(
    assets: list[AIComponent], result: ScanResult
) -> list[dict[str, Any]]:
    """Per-certificate rows: expiry + the C4 weakness catalog verdicts.

    Carries the depth the C4 certificate-weakness lane raises (weak signature
    hash, undersized key, near-expiry) as booleans alongside the base
    expiry/self-signed fields, so the CBOM results page can surface every cert
    verdict without re-deriving it. Reads the flags the scanner already computed.
    """
    rows = []
    for c in assets:
        if (c.properties or {}).get("crypto:assetType") != "certificate":
            continue
        codes = {f.code for f in result.flags_for(c.bom_ref)}
        rows.append(
            {
                "name": c.name,
                "not_valid_after": (c.properties or {}).get("crypto:notValidAfter"),
                "self_signed": (c.properties or {}).get("crypto:selfSigned") == "true",
                "expired": EXPIRED_CERTIFICATE in codes,
                "near_expiry": CERT_NEAR_EXPIRY in codes,
                "weak_signature": WEAK_CERT_SIGNATURE in codes,
                "weak_key_size": WEAK_CERT_KEY_SIZE in codes,
                "signature_algorithm": (c.properties or {}).get(
                    "crypto:signatureAlgorithm"
                ),
                "key_size": (c.properties or {}).get("crypto:keySize"),
                "location": (c.properties or {}).get("discovery:source"),
                "bom_ref": c.bom_ref,
            }
        )
    rows.sort(key=lambda r: str(r["name"]))
    return rows


# Material kinds shown on the Certificate expiry / related UI alongside X.509.
# Keys and opaque keystores (credential) — not IV/salt/nonce misuse material.
_KEY_MATERIAL_KINDS = frozenset(
    {"private-key", "public-key", "secret-key", "key", "credential"}
)


def _key_material_rows(assets: list[AIComponent]) -> list[dict[str, Any]]:
    """Related key / keystore rows for the Certificate expiry chart (harden).

    X.509 certificates carry ``notValidAfter``; PEM keys and opaque JKS/PKCS#12
    containers do not. Surfacing them as a sibling series stops the empty-expiry
    chart from looking like a miss when the scan found keys but no certs.
    """
    rows: list[dict[str, Any]] = []
    for c in assets:
        props = c.properties or {}
        if props.get("crypto:assetType") != "related-crypto-material":
            continue
        kind = props.get("crypto:materialKind") or "unknown"
        if kind not in _KEY_MATERIAL_KINDS:
            continue
        rows.append(
            {
                "name": c.name,
                "material_kind": kind,
                "container_format": props.get("crypto:containerFormat"),
                "parse_status": props.get("crypto:parseStatus"),
                "location": props.get("discovery:source"),
                "bom_ref": c.bom_ref,
            }
        )
    rows.sort(key=lambda r: (str(r["material_kind"]), str(r["name"])))
    return rows


def _protocol_distribution(assets: list[AIComponent]) -> dict[str, int]:
    """Protocol assets bucketed by display label (e.g. ``TLS 1.0``)."""
    dist: dict[str, int] = {}
    for c in assets:
        if (c.properties or {}).get("crypto:assetType") != "protocol":
            continue
        dist[c.name] = dist.get(c.name, 0) + 1
    return dict(sorted(dist.items()))


def _iter_crypto_refs(node: Any) -> Any:
    """Yield ``(rel, target_ref)`` for every crypto bom-ref link inside a
    CycloneDX ``cryptoProperties`` subtree.

    The C9 emitter links assets via CycloneDX 1.6 ``*Ref`` fields
    (``subjectPublicKeyRef`` / ``signatureAlgorithmRef`` / ``algorithmRef``) and
    ref arrays (protocol ``cryptoRefArray`` / cipher-suite ``algorithms``). A
    single recursive walk collects them all — and any future ``*Ref`` field —
    without re-implementing the emitter's resolution logic. The ``rel`` label is
    derived from the field name (e.g. ``subjectPublicKeyRef`` -> ``subjectPublicKey``).
    """
    if isinstance(node, dict):
        for key, val in node.items():
            if isinstance(val, str) and key.endswith("Ref"):
                yield key[:-3] or "ref", val
            elif key in ("cryptoRefArray", "algorithms") and isinstance(val, list):
                rel = "cipherSuite" if key == "algorithms" else "cryptoRef"
                for item in val:
                    if isinstance(item, str):
                        yield rel, item
            else:
                yield from _iter_crypto_refs(val)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_crypto_refs(item)


def _is_fact_component(component: AIComponent) -> bool:
    """An encryption fact (``infra`` + ``crypto:factId``), not a crypto asset."""
    if component.kind != "infra":
        return False
    return "crypto:factId" in (component.properties or {})


def _flagged_facts(result: ScanResult) -> list[AIComponent]:
    """Facts that carry a posture finding. Facts with no finding stay out of results."""
    found: list[AIComponent] = []
    for component in result.components:
        if not _is_fact_component(component):
            continue
        codes = {flag.code for flag in result.flags_for(component.bom_ref)}
        if codes & POSTURE_CODES:
            found.append(component)
    return found


#: Findings a library row (framework component) can carry: advisories, a version inside a published CVE range,
#: an end-of-life library branch, and an image's end-of-life base OS (the binary / image lane).
LIBRARY_FINDING_CODES = frozenset({"VULNERABLE_CRYPTO_LIBRARY", "LIBRARY_CVE_RANGE", "EOL_CRYPTO_LIBRARY",
                                   "EOL_BASE_IMAGE"})


def _flagged_libraries(result: ScanResult) -> list[AIComponent]:
    """Library components with a finding. Libraries without one stay out of the finding list."""
    found: list[AIComponent] = []
    for component in result.components:
        if component.kind != "framework":
            continue
        codes = {flag.code for flag in result.flags_for(component.bom_ref)}
        if codes & LIBRARY_FINDING_CODES:
            found.append(component)
    return found


def _crypto_graph(
    result: ScanResult, bom: dict[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    """The crypto dependency graph (nodes + edges) for the results-page viz (F1).

    The normalized peer of the AIBOM lane's ``ai_bom_graph``. The C9 dependency
    graph is emitted INTO ``cbom_json`` as CycloneDX 1.6 ``*Ref`` /
    ``cryptoRefArray`` links (a certificate -> its subject-public-key +
    signature-digest algorithm assets; a protocol -> its cipher-suite algorithm
    assets; related material -> the algorithm that produced it). This surfaces a
    flat, pre-joined nodes+edges projection of that graph — each node carrying
    its chart-relevant metadata (assetType / primitive / stacked severity /
    quantum-vulnerability / weakness) — so the frontend renders the dependency
    graph without re-walking the CycloneDX ``cryptoProperties`` structure.

    Nodes are the scanned inventory (``result.components``); edges are the
    ``bom``'s crypto refs whose endpoints BOTH resolve to inventory nodes (so no
    dangling refs to any emit-time-synthesized component), plus any native
    ``result.edges`` (empty today — the CBOM scanners link at emit time — but
    kept future-proof). Lane discipline: reads the scanned graph + the emitted
    BOM + the scorer's per-asset severity; computes no scores and raises no
    flags. Deterministic — nodes + edges are sorted — so identical input yields
    identical output.
    """
    nodes = [
        {
            "id": c.bom_ref,
            "label": c.name,
            "kind": c.kind,
            "asset_type": (c.properties or {}).get("crypto:assetType"),
            "primitive": (c.properties or {}).get("crypto:primitive"),
            "impact": _impact_for(c, result),
            "quantum_vulnerable": (c.properties or {}).get("crypto:quantumVulnerable")
            == "true",
            "weak": any(_weakens(f) for f in result.flags_for(c.bom_ref)),
            "location": (c.properties or {}).get("discovery:source")
            or (c.properties or {}).get("crypto:source"),
        }
        for c in result.components
        if not _is_fact_component(c)
    ]
    node_ids = {n["id"] for n in nodes}
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(src: str, rel: str, dst: str) -> None:
        if src == dst or src not in node_ids or dst not in node_ids:
            return
        key = (src, rel, dst)
        if key not in seen:
            seen.add(key)
            edges.append({"source": src, "target": dst, "rel": rel})

    for comp in bom.get("components", []):
        src = comp.get("bom-ref")
        cp = comp.get("cryptoProperties")
        if isinstance(src, str) and isinstance(cp, dict):
            for rel, target in _iter_crypto_refs(cp):
                _add(src, rel, target)
    for e in result.edges:  # native scanner edges (misuse used_by, certificate signed_by, ...)
        _add(e.src, e.rel, e.dst)
    # library -> algorithm "provides": the emitter's one rule (the library the algorithm's API call names, not every
    # library its file imports), so a merge of these edges into CycloneDX ``dependencies`` adds nothing it lacks
    for lib_id, algorithm in crypto_provides(result):
        _add(lib_id, "provides", algorithm)

    nodes.sort(key=lambda n: str(n["id"]))
    edges.sort(key=lambda e: (str(e["source"]), str(e["rel"]), str(e["target"])))
    return {"nodes": nodes, "edges": edges}


def _bom(result: ScanResult) -> dict[str, Any]:
    """Render the hand-built CycloneDX 1.6 CBOM to a dict (downloadable)."""
    return json.loads(get_reporter("cyclonedx").render(result))


def algid_oid(name: Any) -> str | None:
    """algid's OID for an algorithm name: its own, else (a key-size-suffixed name such
    as RSA-2048) its family's key
    algorithm OID. One function for the CycloneDX ``oid`` and the graph's ``crypto:oid``
    the CERT-In checks read."""
    from aibom.cbom import algid

    ident = algid.resolve(name)
    if ident is None:
        return None
    oid = ident.oid
    sized = rf"{re.escape(ident.family_label or '')}[-_ ]?\d+"
    if (
        not oid
        and ident.family_label
        and ident.name
        and re.fullmatch(sized, ident.name, re.IGNORECASE)
    ):
        family = algid.resolve(ident.family_label)
        oid = family.oid if family is not None else None
    return oid or None


def algorithm_identity_oid(name: str, props: dict[str, str]) -> str | None:
    """The OID of an algorithm asset as the CBOM states it: the emitter's table (name +
    parameters), else algid's."""
    from aibom.emit.crypto_oid import algorithm_oid

    raw = props.get("crypto:keySize")
    size = int(raw) if raw is not None and str(raw).isdigit() else None
    return algorithm_oid(
        name,
        props.get("crypto:primitive"),
        size,
        props.get("crypto:mode"),
        props.get("crypto:curve"),
        props.get("crypto:parameterSet"),
    ) or algid_oid(name)


# Algorithms that ARE their curve (RFC 8032 EdDSA, RFC 7748 XDH): algid family -> curve.
_OWN_CURVE_FAMILIES = frozenset({"ED25519", "ED448", "X25519", "X448"})


def own_curve(name: Any) -> tuple[str, str] | None:
    """(curve, OID) of an algorithm that is its own curve (Ed25519, Ed448, X25519,
    X448), from algid; None for any other algorithm."""
    from aibom.cbom import algid

    ident = algid.resolve(name) if isinstance(name, str) and name.strip() else None
    if ident is None or ident.family_label not in _OWN_CURVE_FAMILIES:
        return None
    family = algid.resolve(ident.family_label)
    if family is None or not family.name or not family.oid:
        return None
    return family.name, family.oid


def stamp_algorithm_oids(result: ScanResult) -> None:
    """Graph fact ``crypto:oid`` on every algorithm asset whose identity is known
    (staging QA Q2-04): the CERT-In
    Table 9 OID check reads the graph, and the CycloneDX ``cryptoProperties.oid`` is
    this same value.

    An algorithm that is its own curve (Ed25519 / Ed448 / X25519 / X448) takes its
    curve and OID from the algorithm (algid), whatever curve the source line also
    named: pyjwt's ``crv = "Ed25519" if ... else "Ed448"`` made Ed448 read curve
    Ed25519 and OID 1.3.101.112 (pre-staging QA 3, N1)."""
    for comp in result.components:
        props = comp.properties
        if (
            comp.kind != "crypto_asset"
            or not props
            or props.get("crypto:assetType") != "algorithm"
        ):
            continue
        own = own_curve(comp.name)
        if own is not None:
            props["crypto:curve"], props["crypto:oid"] = own
            continue
        if props.get("crypto:oid"):
            continue
        oid = algorithm_identity_oid(comp.name, props)
        if oid:
            props["crypto:oid"] = oid


def _algid_identities(bom: dict[str, Any]) -> None:
    """D11 / A-14: algid's identity on algorithms the emitter's OID table missed.

    algid is the single source of algorithm identities: an algorithm without
    ``oid`` gets the algorithm's own OID, else, for a key-size-suffixed name
    (RSA-2048), its family's key algorithm OID; a quantum-vulnerable algorithm
    without a level gets ``nistQuantumSecurityLevel`` 0. Nothing is overwritten.
    """
    from aibom.cbom import algid

    for comp in bom.get("components", []):
        cp = comp.get("cryptoProperties")
        if not isinstance(cp, dict) or cp.get("assetType") != "algorithm":
            continue
        ident = algid.resolve(comp.get("name"))
        if ident is None:
            continue
        oid = algid_oid(comp.get("name"))
        if oid and not cp.get("oid"):
            cp["oid"] = oid
        props = cp.setdefault("algorithmProperties", {})
        if "nistQuantumSecurityLevel" not in props:
            level = 0 if ident.quantum == "vulnerable" else ident.nist_category
            if level is not None:
                props["nistQuantumSecurityLevel"] = level


_USES_RELS = frozenset(
    {"subjectPublicKey", "signatureAlgorithm", "algorithm", "cipherSuite", "cryptoRef"}
)


def _crypto_dependencies(bom: dict[str, Any], graph: dict[str, Any]) -> None:
    """D11 / A-14 / C G-D3-3: CycloneDX 1.6 ``dependencies`` of the crypto graph.

    From ``_crypto_graph``: a certificate, key or protocol ``dependsOn`` (uses)
    what its ``*Ref`` fields name, and a crypto library ``provides`` (implements)
    the algorithms its files import. Merged into the emitter's own dependencies;
    only refs of components in the BOM.
    """
    refs = {c.get("bom-ref") for c in bom.get("components", []) if isinstance(c, dict)}
    uses: dict[str, set[str]] = {}
    provides: dict[str, set[str]] = {}
    for dep in bom.get("dependencies") or []:
        uses.setdefault(dep["ref"], set()).update(dep.get("dependsOn") or [])
        provides.setdefault(dep["ref"], set()).update(dep.get("provides") or [])
    for edge in graph.get("edges", []):
        src, dst, rel = edge["source"], edge["target"], edge["rel"]
        if src not in refs or dst not in refs:
            continue
        if rel == "provides":
            provides.setdefault(src, set()).add(dst)
        elif rel in _USES_RELS:
            uses.setdefault(src, set()).add(dst)
    out = []
    for ref in sorted(set(uses) | set(provides)):
        entry: dict[str, Any] = {"ref": ref}
        if uses.get(ref):
            entry["dependsOn"] = sorted(uses[ref])
        if provides.get(ref):
            entry["provides"] = sorted(provides[ref])
        out.append(entry)
    if out:
        bom["dependencies"] = out


def _is_export_row(comp: AIComponent) -> bool:
    """The components the results table lists: crypto assets, crypto libraries and posture facts."""
    if comp.kind == "crypto_asset" or _is_fact_component(comp):
        return True
    return comp.kind == "framework" and (comp.properties or {}).get("crypto:role") == "library"


def _annotate_findings(bom: dict[str, Any], result: ScanResult) -> None:
    """Carry what the product decided into the downloaded CycloneDX, like the node-run export does: one
    ``zs:finding_code`` property per finding code and ``zs:impact`` (``Info`` for clean inventory). The renderer
    stays flag-free (lane rule); this reads the flags and scores the same way the results rows do. Properties
    may repeat a name in CycloneDX 1.6, so each code is its own entry."""
    by_ref = {c.bom_ref: c for c in result.components}
    for entry in bom.get("components", []):
        comp = by_ref.get(entry.get("bom-ref"))
        if comp is None or not _is_export_row(comp):
            continue  # a derived (emit-synthesized) component has no finding of its own
        codes = sorted({f.code for f in result.flags_for(comp.bom_ref)})
        props = entry.setdefault("properties", [])
        props.extend({"name": "zs:finding_code", "value": code} for code in codes)
        props.append({"name": "zs:impact", "value": _impact_for(comp, result) or "Info"})


def gate_rows(result: ScanResult) -> list[dict[str, Any]]:
    """The finding rows the policy gate judges: the rows ``normalize_crypto`` puts
    in ``results`` (crypto assets, flagged facts and flagged libraries), without the
    graphs and charts. The offline ``aibom cbom`` gate uses them so its verdict
    matches the hosted gate's for the same tree and policy."""
    assets = _crypto_assets(result)
    extra = (*_flagged_facts(result), *_flagged_libraries(result))
    return [_finding(c, result) for c in (*assets, *extra)]


def _config_evidence(result: ScanResult) -> list[dict[str, Any]]:
    import json

    raw = (result.properties or {}).get("crypto:configEvidence")
    try:
        rows = json.loads(raw) if raw else []
    except ValueError:
        return []
    extra = {"confidence": "low", "kind": "mention"}
    return [{**r, **extra} for r in rows if isinstance(r, dict)]


def normalize_crypto(result: ScanResult, *, duration_of_scan: float) -> dict[str, Any]:
    """Normalize a scored CBOM ScanResult into the DevSecShield run-object.

    Carries the five CBOM chart distributions + the tri-state compliance + the
    scores through verbatim, so no chart can be starved by a flattened payload.
    """
    assets = _crypto_assets(result)
    findings = [
        _finding(c, result)
        for c in (*assets, *_flagged_facts(result), *_flagged_libraries(result))
    ]
    findings.sort(
        key=lambda f: (_IMPACT_RANK.get(f["impact"], 9), str(f["title"]))
    )
    bom = _bom(result)  # render once; cbom_json + cbom_graph share it
    _annotate_findings(bom, result)
    _algid_identities(bom)
    full_graph = _crypto_graph(result, bom)
    _crypto_dependencies(bom, full_graph)
    # Additive compact/expanded projections — full ``cbom_graph`` stays intact
    # for contracts; FE prefers compact for Card, expanded for Dialog.
    payload = {
        # --- inventory rows (every crypto asset, carrying its chart fields) ---
        "results": findings,
        # --- carried-through, never flattened ---
        "cbom_json": bom,
        "cbom_compliance": result.compliance or {},
        # the D3 risk score: the engine's posture function over these findings (Q2-01,
        # Rule P)
        "cbom_scores": posture_scores(result.scores or {}, findings),
        "cbom_graph": full_graph,
        # Detailed views (folders -> assets <- libraries, assets -> algorithm families) within a node budget;
        # the extra layers exist only in these pictures, never in the inventory graph or the CycloneDX file.
        "cbom_graph_compact": build_detailed(full_graph, max_nodes=COMPACT_MAX_NODES),
        "cbom_graph_expanded": build_detailed(full_graph, max_nodes=EXPANDED_MAX_NODES),
        # Alias used by scan_metadata / FE (nodes+edges+meta).
        "cbom_graph_view": build_graph_view(
            full_graph, lane="cbom", max_nodes=COMPACT_MAX_NODES
        ),
        "cbom_distributions": {
            "algorithms": _algorithm_distribution(assets),
            "weakness": _weakness_distribution(result),
            "weakness_impacts": _weakness_impacts(result),
            "pqc": _pqc_readiness(assets, result),
            "certificates": _certificate_expiry(assets, result),
            "key_material": _key_material_rows(assets),
            "protocols": _protocol_distribution(assets),
        },
        "quantum_vulnerable_count": sum(
            1 for f in result.flags if f.code == QUANTUM_VULNERABLE
        ),
        "duration_of_scan": duration_of_scan,
        # algorithm names in settings no crypto call reads (PR #500 takeover):
        # low-confidence evidence, outside the inventory and every total
        "config_evidence": _config_evidence(result),
        # every configuration mention found (the list above is capped)
        "config_evidence_total": int(
            (result.properties or {}).get("crypto:configEvidenceCount") or 0
        ),
    }
    if isinstance(result, CbomScanResult):
        payload["cbom_posture"] = build_posture_block(result)
    return payload


__all__ = [
    "algid_oid",
    "algorithm_identity_oid",
    "gate_rows",
    "normalize_crypto",
    "own_curve",
    "stamp_algorithm_oids",
]
