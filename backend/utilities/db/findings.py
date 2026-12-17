from backend.get_db import get_mongo_client_db
from backend.mongo_models import ScanFindings
from backend.new_models import scan_types
from backend.utilities.dashboard.aibom_license import resolve_aibom_license
from backend.utilities.dashboard.aibom_provider import resolve_aibom_provider
from backend.utilities.dashboard.sbom_license import (
    resolve_sbom_license_category,
    resolve_sbom_reachability,
)
from backend.utilities.dashboard.bom_risk_score import (
    aibom_finding_risk_score,
    cbom_finding_risk_score,
    sbom_finding_risk_score,
)
from backend.utilities.cvss.assess import attach_cvss
from backend.utilities.dast.remediation import remediation_text
from backend.utilities.dashboard.risk_scale import impact_risk
from backend.utilities.dashboard.sbom_rows import is_inventory_row

def is_ticketable_finding(scan_type: str | None, finding_data: dict | None) -> bool:
    """Whether a stored row is a FINDING (counted, listed, ticketed): not a clean inventory row, which CBOM (an AES-GCM)
    and SCA + SBOM (a package with no known vulnerability, #46) store next to their findings. A read-time rule."""
    if scan_type == "sbom_sca":
        return not is_inventory_row(finding_data)
    if scan_type != "cbom":
        return True
    from backend.utilities.cbom_sources.cbom_rows import is_finding
    return is_finding(finding_data if isinstance(finding_data, dict) else {})


def get_findings_for_scan_id(scan_id: int, scan_type: str | None = None) -> list[dict]:
    """Stored findings of a scan. With ``scan_type="cbom"`` clean inventory rows are left out (read-time filter)."""
    mongo_db = get_mongo_client_db()
    findings_collection = mongo_db["scan_findings"]

    findings = findings_collection.find({"scan_id": scan_id})

    findings_list = []
    for finding in findings:
        if scan_type is not None and not is_ticketable_finding(scan_type, finding.get("finding_data")):
            continue
        findings_list.append(finding)

    return findings_list

risk_score_map = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Kept for callers/tests that still reference the flat impact maps. Prefer
# bom_risk_score.*_finding_risk_score for differentiated 0–10 scores.
CBOM_RISK_SCORE_MAP = {
    "critical": 9,
    "high": 7,
    "medium": 5,
    "low": 2,
}


def _cbom_risk_score(impact) -> float:
    return CBOM_RISK_SCORE_MAP.get((impact or "").lower(), 0)


AI_BOM_RISK_SCORE_MAP = {
    "critical": 9,
    "high": 7,
    "medium": 5,
    "low": 2,
}


def _ai_bom_risk_score(impact) -> float:
    return AI_BOM_RISK_SCORE_MAP.get((impact or "").lower(), 0)


def _jira_issue_key(finding: dict) -> str | None:
    info = finding.get("info") if isinstance(finding.get("info"), dict) else {}
    key = info.get("jira_issue_key")
    if isinstance(key, str) and key.strip():
        return key.strip()
    return None


def get_findings_for_scan_type(scan_type: scan_types , scan_id: int) -> list[dict]:
    findings = []
    if scan_type == "sast":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": finding["finding_data"]["title"],
                "description": finding["finding_data"]["description"],
                "impact": finding["finding_data"]["impact"],
                "risk_score": risk_score_map[finding["finding_data"]["impact"].lower()],
                "status": finding["finding_status"],
                "compliance_controls": finding["finding_data"]["compliance_controls"],
                "owasp_top_10": finding["finding_data"]["owasp_top_10"],
                "suggested_fix": finding["finding_data"]["suggested_fix"],
                "location": finding["finding_data"]["location"],
                "snippet": finding["finding_data"]["snippet"],
                "cves": finding["finding_data"]["cves"],
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("sast", finding.get("finding_data"), findings[-1])

    elif scan_type == "iac":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": finding["finding_data"]["title"],
                "description": finding["finding_data"]["description"],
                "impact": finding["finding_data"]["impact"],
                "risk_score": impact_risk(finding["finding_data"]["impact"]),  # 0-10 like the filter tiers (#35)
                "status": finding["finding_status"],
                "compliance_controls": finding["finding_data"]["compliance_controls"],
                "owasp_top_10": finding["finding_data"]["owasp_top_10"],
                "suggested_fix": finding["finding_data"]["suggested_fix"],
                "location": finding["finding_data"]["location"],
                "snippet": finding["finding_data"]["snippet"],
                "cves": finding["finding_data"]["cves"],
                "category": finding["finding_data"]["category"],
                "resource": finding["finding_data"]["resource"],
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("iac", finding.get("finding_data"), findings[-1])

    elif scan_type == "sbom_sca":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id, scan_type="sbom_sca")  # no inventory rows (#46)
        for finding in findings_fetched:
            fd = finding.get("finding_data") or {}
            impact = (fd.get("impact") or "low")
            dep = str(fd.get("dependency") or "").strip()
            title = str(fd.get("title") or "").strip() or dep or "Untitled finding"
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": title,
                "description": fd.get("description") or "",
                "impact": impact,
                "risk_score": sbom_finding_risk_score(fd),
                "status": finding.get("finding_status") or "not_started",
                "compliance_controls": fd.get("compliance_controls") or [],
                "owasp_top_10": fd.get("owasp_top_10") or [],
                "suggested_fix": fd.get("suggested_fix") or "",
                "cves": fd.get("cves") or [],
                "dependency": fd.get("dependency"),
                "reachability": resolve_sbom_reachability(fd),
                "dependency_type": fd.get("dependency_type"),
                "license_type": resolve_sbom_license_category(fd),
                # a match on a version read from a manifest range (review 6032108510 m2): the table marks it unverified
                "version_guessed_from": fd.get("version_guessed_from") or None,
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("sbom_sca", fd, findings[-1])

    elif scan_type == "mcp":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": finding["finding_data"]["title"],
                "description": finding["finding_data"]["description"],
                "impact": finding["finding_data"]["impact"],
                "risk_score": impact_risk(finding["finding_data"]["impact"]),  # 0-10 like the filter tiers (#35)
                "status": finding["finding_status"],
                "owasp_top_10": finding["finding_data"]["owasp_top_10"],
                "owasp_top_10_llm": finding["finding_data"]["owasp_top_10_llm"],
                "compliance_controls": finding["finding_data"]["compliance_controls"],
                "suggested_fix": finding["finding_data"]["suggested_fix"],
                "type": finding["finding_data"]["type"],
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("mcp", finding.get("finding_data"), findings[-1])

    elif scan_type == "llm":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": finding["finding_data"]["title"],
                "description": finding["finding_data"]["description"],
                "impact": finding["finding_data"]["impact"],
                "status": finding["finding_status"],
                "vulnerability_predictions": finding["finding_data"]["vulnerability_predictions"],
                "owasp_top_10_llm": finding["finding_data"]["owasp_top_10_llm"],
                "compliance_controls": finding["finding_data"]["compliance_controls"],
                "suggested_fix": finding["finding_data"]["suggested_fix"],
                "remediation": finding.get("remediation", None),
            })
    
    elif scan_type == "dast":
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": finding["finding_data"]["title"],
                "url": finding["finding_data"].get("url","-"),
                "description": finding["finding_data"]["description"],
                "impact": finding["finding_data"]["impact"],
                "risk_score": impact_risk(finding["finding_data"]["impact"]),  # 0-10 like the filter tiers (#35)
                "status": finding["finding_status"],
                "compliance_controls": finding["finding_data"]["compliance_controls"],
                "owasp_top_10": finding["finding_data"]["owasp_top_10"],
                "suggested_fix": remediation_text(
                    finding["finding_data"].get("title"),
                    finding["finding_data"].get("description"),
                    finding["finding_data"].get("suggested_fix"),
                ),
                "category": finding["finding_data"]["category"],
                "confidence": finding["finding_data"]["confidence"],
                "cwe": finding["finding_data"].get("cwe") or [],
                "finding_codes": finding["finding_data"].get("finding_codes") or [],
                "verification_status": finding["finding_data"].get("verification_status") or None,
                "affected_urls": finding["finding_data"].get("affected_urls") or (
                    [finding["finding_data"]["url"]] if finding["finding_data"].get("url") else []
                ),
                "affected_url_count": finding["finding_data"].get("affected_url_count") or len(
                    finding["finding_data"].get("affected_urls") or (
                        [finding["finding_data"]["url"]] if finding["finding_data"].get("url") else []
                    )
                ),
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("dast", finding.get("finding_data"), findings[-1])

    elif scan_type == "cbom":
        from backend.utilities.cbom_sources.cbom_rows import display_row

        # findings only: clean inventory rows stay in the CycloneDX download and the inventory charts
        findings_fetched = get_findings_for_scan_id(scan_id=scan_id, scan_type="cbom")
        for finding in findings_fetched:
            fd = display_row(finding.get("finding_data", {}))
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                # Inventory bom_ref (additive; present on reconciled aibom rows)
                # — charts join "View finding" via bom_ref, not Mongo id.
                "bom_ref": fd.get("bom_ref") or None,
                "title": fd.get("title", ""),
                "description": fd.get("description", ""),
                "impact": fd.get("impact") or "low",  # a finding (legacy row) without an impact stays Low
                "risk_score": cbom_finding_risk_score(fd),
                "status": finding.get("finding_status", "open"),
                "compliance_controls": fd.get("compliance_controls") or [],
                "owasp_top_10": fd.get("owasp_top_10") or [],
                "suggested_fix": fd.get("suggested_fix", ""),
                "algorithm_name": fd.get("algorithm_name", ""),
                "algorithm_type": fd.get("algorithm_type", ""),
                "crypto_strength": fd.get("crypto_strength", ""),
                "key_size": fd.get("key_size"),
                "quantum_safe": fd.get("quantum_safe", False),
                # with quantum_safe false and a weak strength, false here means "Broken today" (MD5), not
                # quantum-vulnerable (G-D3-6); absent on rows stored before it
                "quantum_vulnerable": fd.get("quantum_vulnerable"),
                "location": fd.get("location", ""),
                "snippet": fd.get("snippet", ""),
                "remediation": finding.get("remediation", None),
                # knowledge-base references (code-scan rows from this release on; older rows have none)
                "finding_codes": fd.get("finding_codes") or [],
                "cwe": fd.get("cwe") or [],
                "cves": fd.get("cves") or [],
                "asset_type": fd.get("asset_type"),
                # where in the file (code scans from this release on): line, every occurrence, language and the
                # redacted code window the fix engine rewrites
                "line": fd.get("line"),
                "occurrences": fd.get("occurrences") or [],
                "occurrence_count": fd.get("occurrence_count"),
                "language": fd.get("language"),
                "snippet_start": fd.get("snippet_start"),
                "snippet_note": fd.get("snippet_note"),
                "weak": bool(fd.get("weak")),
            })
            attach_cvss("cbom", fd, findings[-1])

    elif scan_type == "ai_bom":
        from backend.utilities.cbom_sources.cbom_rows import display_row
        from backend.utilities.dashboard.aibom_secret import remask, restore_secret_row

        findings_fetched = get_findings_for_scan_id(scan_id=scan_id)
        for finding in findings_fetched:
            # a key stored before readable names: its label and the rotate / revoke fix (review 6235087631, m2)
            fd = restore_secret_row(display_row(finding.get("finding_data", {})))
            findings.append({
                "id": str(finding["_id"]),
                "jira_issue_key": _jira_issue_key(finding),
                "title": fd.get("title", ""),
                # a stored mask keeps at most 4 characters of a key (QA stg3 Q3-07)
                "description": remask(fd.get("description", "")),
                "impact": fd.get("impact") or "low",
                "risk_score": aibom_finding_risk_score(fd),
                "status": finding.get("finding_status", "open"),
                "compliance_controls": fd.get("compliance_controls", []),
                "owasp_top_10": fd.get("owasp_top_10", []),
                "owasp_top_10_llm": fd.get("owasp_top_10_llm", []),
                "suggested_fix": fd.get("suggested_fix", ""),
                "asset_name": fd.get("component_name", ""),
                # the engine's component id: "Risk by Component" names its bars by it (QA stg3 Q3-08)
                "bom_ref": fd.get("bom_ref"),
                "asset_type": fd.get("component_type", ""),
                # the engine kind: a provider-served model is external_provider and still a model (QA round 2)
                "asset_kind": fd.get("component_kind", ""),
                "provider": resolve_aibom_provider(fd),
                "framework": fd.get("framework", ""),
                "version": fd.get("version", ""),
                "license_type": resolve_aibom_license(fd),
                "license_status": fd.get("license_status", ""),
                # a model chosen at run time: its candidates, each with its provider (review 6066180782 of #498)
                "model_candidates": fd.get("model_candidates") or [],
                "risk_category": fd.get("risk_category", ""),
                "location": fd.get("location", ""),
                "snippet": fd.get("snippet", ""),
                "remediation": finding.get("remediation", None),
            })
            attach_cvss("ai_bom", fd, findings[-1])

    return findings