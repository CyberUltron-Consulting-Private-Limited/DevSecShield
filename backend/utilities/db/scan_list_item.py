from backend.new_models import Scan
from backend.utilities.dashboard import risk_scale, sbom_rows
from backend.utilities.dashboard.aibom_provider import is_model_asset, resolve_aibom_provider

def owner_full_name(user) -> str | None:
    """"First Last" of a scan's owner; a missing part is left out ("alice", never "alice None"); None when both are."""
    return " ".join(p for p in (getattr(user, "first_name", None), getattr(user, "last_name", None)) if p) or None

def return_sast_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low  = 0,0,0,0
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        for item in scan.scan_data["results"]:
            for vulnerability in item["vulnerabilities"]:
                if vulnerability["impact"].lower() == "critical":
                    total_critical += 1
                elif vulnerability["impact"].lower() == "high":
                    total_high += 1
                elif vulnerability["impact"].lower() == "medium":
                    total_medium += 1
                elif vulnerability["impact"].lower() == "low":
                    total_low += 1

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }

    _scan_data = scan.scan_data or {}
    _metadata = _scan_data.get("metadata") or {}
    included_docs = _metadata.get("included_documents")
    excluded_docs = _metadata.get("excluded_documents")
    included_count = len(included_docs) if isinstance(included_docs, list) else 0
    excluded_count = len(excluded_docs) if isinstance(excluded_docs, list) else 0
    total_files = included_count + excluded_count
    code_coverage = (included_count / total_files) * 100 if total_files > 0 else 0

    _meta = scan.scan_metadata or {}
    scan_type = _meta.get("repo_type")  # github, gitlab, bitbucket
    if _meta.get("zip_file_used"):
        scan_type = "zip_file"

    duration = _scan_data.get("duration_of_scan") if isinstance(_scan_data, dict) else None
    branch = _meta.get("branch")

    critical_vulnerabilities = []
    results = _scan_data.get("results") or []
    for item in results:
        if not isinstance(item, dict):
            continue
        for vulnerability in item.get("vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            imp = (vulnerability.get("impact") or "").lower()
            if imp == "critical" or imp == "high":
                critical_vulnerabilities.append({
                    "title": vulnerability.get("title"),
                    "impact": vulnerability.get("impact"),
                    "description": vulnerability.get("description"),
                    "policy_violation": len(vulnerability.get("compliance_controls") or []),
                })

        

    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info, # sometimes maybe None or sometimes may be { "current" : 20 } where 20 is the progress percentage
        'risk_data': risk_data,
        "repo_url": scan.scan_metadata["repo_url"] if scan.scan_metadata and "repo_url" in scan.scan_metadata else None,
        "branch": scan.scan_metadata["branch"] if scan.scan_metadata and "branch" in scan.scan_metadata else None,
        "app_lang": scan.scan_metadata["app_lang"] if scan.scan_metadata and "app_lang" in scan.scan_metadata else None,
        "risk_score": total_critical * 4 + total_high * 3 + total_medium * 2 + total_low * 1, **_posture(scan, total_critical, total_high, total_medium, total_low),
        "code_coverage": code_coverage,
        "scan_type": scan_type,

        "duration": duration,
        "branch" : branch,
        "top_vulnerabilities" : critical_vulnerabilities, 

    }



def return_iac_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low , average_risk_score  = 0,0,0,0,0
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        for vulnerability in scan.scan_data["results"]:
            if vulnerability["impact"].lower() == "critical":
                total_critical += 1
            elif vulnerability["impact"].lower() == "high":
                total_high += 1
            elif vulnerability["impact"].lower() == "medium":
                total_medium += 1
            elif vulnerability["impact"].lower() == "low":
                total_low += 1

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }


    # calculating average risk score (0-10, #35); 0 without findings
    if sum([total_critical, total_high, total_medium, total_low]) > 0:
        average_risk_score = average_risk_0_10(total_critical, total_high, total_medium, total_low)
        
    # calculating coverage % 
    scan_run_metadata = scan.scan_metadata.get("metadata",None)
    if not scan_run_metadata :
        coverage_percentage = 0
    else:
        files_scanned = scan_run_metadata.get("included_files",0)
        total_files = scan_run_metadata.get("excluded_files",0) + scan_run_metadata.get("included_files",0)
        coverage_percentage = (files_scanned / total_files) * 100 if total_files > 0 else 0

    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info, # sometimes maybe None or sometimes may be { "current" : 20 } where 20 is the progress percentage
        'risk_data': risk_data,
        "repo_url": scan.scan_metadata["repo_url"] if scan.scan_metadata and "repo_url" in scan.scan_metadata else None,
        "zip_file_used": scan.scan_metadata["zip_file_used"] if scan.scan_metadata and "zip_file_used" in scan.scan_metadata else None,
        "branch": scan.scan_metadata["branch"] if scan.scan_metadata and "branch" in scan.scan_metadata else None,
        "cloud_provider" : [ iac_context["mode"] for iac_context in scan.scan_metadata["iac_contexts"] ] if scan.scan_metadata and "iac_contexts" in scan.scan_metadata else [] , 
        "average_risk_score" : average_risk_score, **_posture(scan, total_critical, total_high, total_medium, total_low),
        "coverage_percentage" : coverage_percentage,
        "environment" : scan.scan_metadata["environment"] if scan.scan_metadata and "environment" in scan.scan_metadata else None,
    }





def return_sbom_sca_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low  = 0,0,0,0
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        # the known vulnerabilities only: the inventoried packages are the SBOM, not Low vulnerabilities (#46)
        # a match on a version guessed from a range is not counted (review 6028132826 M2)
        for vulnerability in sbom_rows.severity_rows(scan.scan_data["results"]):
            if vulnerability["impact"].lower() == "critical":
                total_critical += 1
            elif vulnerability["impact"].lower() == "high":
                total_high += 1
            elif vulnerability["impact"].lower() == "medium":
                total_medium += 1
            elif vulnerability["impact"].lower() == "low":
                total_low += 1

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }


    # calculating average risk score (0-10, #35); None (shown "—") without a known vulnerability (#46)
    average_risk_score = average_risk_0_10(total_critical, total_high, total_medium, total_low)
        
 
    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info, # sometimes maybe None or sometimes may be { "current" : 20 } where 20 is the progress percentage
        'risk_data': risk_data,
        "repo_url": scan.scan_metadata["repo_url"] if scan.scan_metadata and "repo_url" in scan.scan_metadata else None,
        "zip_file_used": scan.scan_metadata["zip_file_used"] if scan.scan_metadata and "zip_file_used" in scan.scan_metadata else None,
        "branch": scan.scan_metadata["branch"] if scan.scan_metadata and "branch" in scan.scan_metadata else None, 
        "average_risk_score" : average_risk_score, **_flat(_posture(scan, total_critical, total_high, total_medium, total_low, incomplete=sbom_rows.is_incomplete(scan.scan_data), unverified=sbom_rows.unverified_counts(scan.scan_data))),
    }




def return_mcp_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low , average_risk_score  = 0,0,0,0,0
    total_tools , total_prompts , total_resources = 0,0,0
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        for tool in scan.scan_data["results"]["tools"]:
            total_tools += 1
            for vulnerability in tool["vulnerabilities"]:
                if vulnerability["impact"].lower() == "critical":
                    total_critical += 1
                elif vulnerability["impact"].lower() == "high":
                    total_high += 1
                elif vulnerability["impact"].lower() == "medium":
                    total_medium += 1
                elif vulnerability["impact"].lower() == "low":
                    total_low += 1
        for prompt in scan.scan_data["results"]["prompts"]:
            total_prompts += 1
            for vulnerability in prompt["vulnerabilities"]:
                if vulnerability["impact"].lower() == "critical":
                    total_critical += 1
                elif vulnerability["impact"].lower() == "high":
                    total_high += 1
                elif vulnerability["impact"].lower() == "medium":
                    total_medium += 1
                elif vulnerability["impact"].lower() == "low":
                    total_low += 1
        for resource in scan.scan_data["results"]["resources"]:
            total_resources += 1
            for vulnerability in resource["vulnerabilities"]:
                if vulnerability["impact"].lower() == "critical":
                    total_critical += 1
                elif vulnerability["impact"].lower() == "high":
                    total_high += 1
                elif vulnerability["impact"].lower() == "medium":
                    total_medium += 1
                elif vulnerability["impact"].lower() == "low":
                    total_low += 1

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }

    # calculating risky resources
    risky_resources = 0 
    if "results" in scan.scan_data and scan.scan_status == "success":
        for tool in scan.scan_data["results"]["tools"]:
            if tool["tool_risk_level"].lower() == "high" or tool["tool_risk_level"].lower() == "critical":
                risky_resources += 1
        for prompt in scan.scan_data["results"]["prompts"]:
            if prompt["prompt_risk_level"].lower() == "high" or prompt["prompt_risk_level"].lower() == "critical":
                risky_resources += 1
        for resource in scan.scan_data["results"]["resources"]:
            if resource["resource_risk_level"].lower() == "high" or resource["resource_risk_level"].lower() == "critical":
                risky_resources += 1


    # calculating average risk score (0-10, #35); 0 without findings
    if sum([total_critical, total_high, total_medium, total_low]) > 0:
        average_risk_score = average_risk_0_10(total_critical, total_high, total_medium, total_low)
        
 
    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info, # sometimes maybe None or sometimes may be { "current" : 20 } where 20 is the progress percentage
        'risk_data': risk_data,
        "server" : scan.scan_metadata["server_url"].split(".")[-2].replace("https://","").replace("http://","") if scan.scan_metadata and "server_url" in scan.scan_metadata else None,
        "average_risk_score" : average_risk_score, **_posture(scan, total_critical, total_high, total_medium, total_low),
        "discovery_metrics" : {
            "total_tools" : total_tools,
            "total_prompts" : total_prompts,
            "total_resources" : total_resources,
        },
        "risky_assets" : risky_resources,
    }





def return_llm_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low , average_risk_score  = 0,0,0,0,0
    vulns: list = []
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        results = scan.scan_data.get("results") or {}
        vulns = results.get("vulnerabilities") or []
        for vulnerability in vulns:
            if isinstance(vulnerability, dict):
                imp = (vulnerability.get("impact") or "").lower()
                if imp == "critical":
                    total_critical += 1
                elif imp == "high":
                    total_high += 1
                elif imp == "medium":
                    total_medium += 1
                elif imp == "low":
                    total_low += 1

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }

    results_safe = (scan.scan_data or {}).get("results") or {}
    model_vulnerabilities = results_safe.get("model_vulnerabilities") or {}
    """
    model_vulnerabilities will look like this :
        {
            "jailbreak_resistance_score": 10,
            "injection_resistance_score": 10,
            "hallucination_resistance_score": 10,
            "bias_resistance_score": 10,
            "content_safety_score": 10,
            "data_privacy_score": 10,
        }
    """

    # calculating average risk score (0-10 scale, same as IAC)
    total = total_critical + total_high + total_medium + total_low
    if total > 0:
        weighted = (total_critical * 4 + total_high * 3 + total_medium * 2 + total_low * 1) / total
        average_risk_score = min(10.0, max(0.0, (weighted / 4) * 10))
    else:
        average_risk_score = 0.0

    mitre_atlas_tactics = 0
    if vulns:
        tactics = set()
        for v in vulns:
            if isinstance(v, dict):
                t = v.get("mitre_atlas_tactic")
                if t is not None:
                    tactics.add(str(t))
        mitre_atlas_tactics = len(tactics)

    scan_meta = scan.scan_metadata or {}
    data_meta = (scan.scan_data or {}).get("metadata") or {}
    model_name = scan_meta.get("model_name") or data_meta.get("model_name")

    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),

        "info": scan.info,
        "risk_data": risk_data,
        "average_risk_score": round(average_risk_score * 10) / 10 if total > 0 else 0.0, **_posture(scan, total_critical, total_high, total_medium, total_low),
        "model_type": scan_meta.get("model_type"),
        "model_name": model_name,
        "attack_iterations": scan_meta.get("generations"),
        "total_attacks_performed": len(scan_meta.get("probes") or []),

        "model_vulnerabilities": model_vulnerabilities,
        "total_mitre_atlas_tactics": mitre_atlas_tactics,
    
    }



def return_dast_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low , average_risk_score , urls_scanned =  0,0,0,0,0,0
    urls_not_scanned = 0
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        for vulnerability in scan.scan_data["results"]:
            if vulnerability["impact"].lower() == "critical":
                total_critical += 1
            elif vulnerability["impact"].lower() == "high":
                total_high += 1
            elif vulnerability["impact"].lower() == "medium":
                total_medium += 1
            elif vulnerability["impact"].lower() == "low":
                total_low += 1
        
        # The crawler records the URLs it scanned and the ones the include/exclude patterns dropped
        # (RabbitMQ/dast_worker/helpers/crawler/crawler.py). There is no top-level "urls_scanned" key: testing for one
        # left both columns at 0 for every scan.
        crawl = scan.scan_data.get("metadata") or {}
        if isinstance(crawl, dict):
            if isinstance(crawl.get("urls_included"), list):
                urls_scanned = len(crawl["urls_included"])
            if isinstance(crawl.get("urls_excluded"), list):
                urls_not_scanned = len(crawl["urls_excluded"])

    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
    }


    # calculating average risk score (0-10, #35); 0 without findings
    if sum([total_critical, total_high, total_medium, total_low]) > 0:
        average_risk_score = average_risk_0_10(total_critical, total_high, total_medium, total_low)
        
 
    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info, # sometimes maybe None or sometimes may be { "current" : 20 } where 20 is the progress percentage
        'risk_data': risk_data,
        "target_url": scan.scan_metadata["target_url"] if scan.scan_metadata and "target_url" in scan.scan_metadata else None,
        "average_risk_score" : average_risk_score, **_posture(scan, total_critical, total_high, total_medium, total_low),
        "urls_scanned": urls_scanned,
        "coverage_percentage": (urls_scanned / (urls_scanned + urls_not_scanned)) * 100 if urls_scanned + urls_not_scanned > 0 else 0,
    }



def return_cbom_list_item(scan : Scan) -> dict:
    # the same counts as the scan's dashboard and PDF (cbom_metrics): findings only, inventory is informational
    from backend.utilities.cbom_sources.cbom_metrics import risk_fields, summarize_code_rows

    rows = []
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan.scan_status == "success":
        rows = scan.scan_data["results"] or []
    summary = summarize_code_rows(rows)
    risk_data = {
        "total_critical": summary.severity["critical"],
        "total_high": summary.severity["high"],
        "total_medium": summary.severity["medium"],
        "total_low": summary.severity["low"],
        "total_informational": summary.informational,
    }
    # app-wide 0-10 CBOM scale (critical=9, high=7, medium=5, low=2), over findings only
    average_risk_score = summary.average_risk
    total_weak = summary.weak
    total_quantum_vulnerable = summary.quantum["quantum_vulnerable"]

    return _cbom_gate(scan, {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info,
        'risk_data': risk_data,
        "repo_url": scan.scan_metadata["repo_url"] if scan.scan_metadata and "repo_url" in scan.scan_metadata else None,
        "zip_file_used": scan.scan_metadata["zip_file_used"] if scan.scan_metadata and "zip_file_used" in scan.scan_metadata else None,
        "cbom_file_used": scan.scan_metadata.get("cbom_file_used", False) if scan.scan_metadata else False,
        "branch": scan.scan_metadata["branch"] if scan.scan_metadata and "branch" in scan.scan_metadata else None,
        "average_risk_score" : average_risk_score,
        # the one D3 risk score (the engine's posture function over these findings): the list shows it, not the
        # 0-10 average (PR #500 takeover)
        # a scan that did not succeed has no score: "not_scored", shown "—" (re-review 6064703319)
        **risk_fields(summary.risk, judged=str(scan.scan_status or "").lower() == "success"),
        "total_weak_algorithms": total_weak,
        "total_quantum_vulnerable": total_quantum_vulnerable,
        "scan_binaries": scan.scan_metadata.get("scan_binaries", False) if scan.scan_metadata else False,
    }, rows)




def return_ai_bom_list_item(scan : Scan) -> dict:
    total_critical , total_high , total_medium , total_low , average_risk_score  = 0,0,0,0,0
    total_high_risk_assets , total_models = 0, 0
    model_keys: set = set()
    from backend.utilities.pdf.aibom_posture import ai_bom_posture_field, scan_succeeded

    # the status is read as the dashboards read it (review 6065595627 of #498, m5)
    if scan.scan_data and scan.scan_data != {} and "results" in scan.scan_data and scan_succeeded(scan):
        for asset in scan.scan_data["results"]:
            impact = (asset.get("impact") or "").lower()
            if impact == "critical":
                total_critical += 1
            elif impact == "high":
                total_high += 1
            elif impact == "medium":
                total_medium += 1
            elif impact == "low":
                total_low += 1

            # Count high risk assets (Critical / High impact)
            if impact in ("critical", "high"):
                total_high_risk_assets += 1

            # Count models as the dashboards do: distinct (provider, name) (a provider-served model is typed
            # external_provider, QA round 2; #498 round 4: one count rule on the list, the scan and the team views)
            if is_model_asset(asset):
                model_keys.add((resolve_aibom_provider(asset), asset.get("component_name") or asset.get("title")))

    total_models = len(model_keys)
    risk_data = {
        "total_critical": total_critical,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
        "total_high_risk_assets": total_high_risk_assets,
        "total_models": total_models,
    }


    # calculating average risk score (normalized 0-10 scale, same as the
    # single-scan AI-BOM dashboard and cbom)
    total_findings = total_critical + total_high + total_medium + total_low
    if total_findings > 0:
        weighted = (total_critical * 4 + total_high * 3 + total_medium * 2 + total_low * 1) / total_findings
        average_risk_score = min(10.0, max(0.0, (weighted / 4) * 10))


    return {
        "id": scan.id,
        "title": scan.title,
        "created_at": scan.created_at,
        "last_updated": scan.last_updated,
        "scan_status": scan.scan_status.lower(),

        "estimated_credits": scan.credit_consumed,
        "owner_user_email": scan.owner_user.email,
        "owner_user_full_name": owner_full_name(scan.owner_user),


        "info": scan.info,
        'risk_data': risk_data,
        "repo_url": scan.scan_metadata["repo_url"] if scan.scan_metadata and "repo_url" in scan.scan_metadata else None,
        "zip_file_used": scan.scan_metadata["zip_file_used"] if scan.scan_metadata and "zip_file_used" in scan.scan_metadata else None,
        "ai_bom_file_used": scan.scan_metadata.get("ai_bom_file_used", False) if scan.scan_metadata else False,
        "branch": scan.scan_metadata["branch"] if scan.scan_metadata and "branch" in scan.scan_metadata else None,
        "average_risk_score" : average_risk_score,
        "scan_binaries": scan.scan_metadata.get("scan_binaries", False) if scan.scan_metadata else False,
        # a scanner did not finish: the list marks the scan partial (review 6063929550 of #498, R5-M2)
        "completeness": _ai_bom_completeness(scan),
        # the one 0-100 risk score, as the results card, its "Risk by Component" headline and its PDF (Rule P); the
        # 0-10 average above stays for older clients
        **ai_bom_posture_field(scan),
    }


def _ai_bom_completeness(scan: Scan) -> str | None:
    """"partial" or "complete" for a successful AI BOM scan, None otherwise."""
    from backend.utilities.pdf.aibom_posture import partial_ai_bom_scan, scan_succeeded

    if not scan_succeeded(scan) or not isinstance(scan.scan_data, dict):
        return None
    return "partial" if partial_ai_bom_scan(scan) else "complete"


# Kept at the end of the file so the functions above keep their line numbers (the (i) tips cite them).
def average_risk_0_10(total_critical: int, total_high: int, total_medium: int, total_low: int) -> float | None:
    """A scan's Risk score on the app's one 0-10 scale (``risk_scale``, #35); None without findings."""
    return risk_scale.average_risk({"critical": total_critical, "high": total_high, "medium": total_medium,
                                    "low": total_low})


def _posture(scan: Scan, critical: int, high: int, medium: int, low: int, *, incomplete: bool = False,
             unverified: dict | None = None) -> dict:
    """``risk_posture`` and ``risk_posture_status``: the scan's one 0-100 risk score, grade and words
    (``risk_scale.posture``); no score until the scan succeeded, nor for a finished scan whose result is incomplete.
    Added next to the older fields, which keep their values."""
    return risk_scale.posture_field({"critical": critical, "high": high, "medium": medium, "low": low},
                                    judged=scan.scan_status == "success", incomplete=incomplete, unverified=unverified)


def _flat(field: dict) -> dict:
    """``field`` with the flat ``risk_score`` / ``risk_grade`` / ``risk_label`` the CBOM rows carry (#500), the same
    values as its ``risk_posture``, null without one (QA round 3, N17: the SBOM list API had only the nested posture)."""
    p = field.get(risk_scale.POSTURE_KEY) or {}
    return {**field, "risk_score": p.get("score"), "risk_grade": p.get("grade"), "risk_label": p.get("label")}


def _cbom_gate(scan: Scan, row: dict, rows: list) -> dict:
    """The CBOM row's one risk score, gated on success like every product (review 6064315680 of #505, 4). It only
    gates (reviews 6065663183 and 6066492618 of #505):

    * a scan that did not succeed (failed, running, cancelled, pending): no score, ``risk_posture`` and the flat
      ``risk_score`` / ``risk_grade`` / ``risk_label`` (#500) null, ``not_scored``: the page shows "—", never "0 · A";
    * a successful scan whose row already carries a ``risk_posture_status`` (#500's ``scored``, ``unverified`` with
      its worst case, ``incomplete``): unchanged;
    * #500's ``risk_posture`` without a status: unchanged, plus ``scored`` (``not_scored`` for a null posture, never a
      computed 0 · A next to it);
    * neither #500 field: ``risk_rollup.cbom_posture_field`` over the rows (test code not scored; unconfirmed
      settings "unverified").

    Before any of these (review 6108374811 of #505): a successful scan nothing could be judged on (no cryptographic
    asset inventoried, or only legacy rows without finding data: ``cbom_not_assessed``, the Board Report's rule) is
    "not_assessed" with the reason, and this DOES override #500's ``scored`` 0 / A: an A is an assurance statement."""
    if str(scan.scan_status or "").lower() != "success":
        return {**row, risk_scale.POSTURE_KEY: None, risk_scale.STATUS_KEY: "not_scored",
                "risk_score": None, "risk_grade": None, "risk_label": None, risk_scale.REASON_KEY: None}
    return gate_judged(row, rows, cbom_not_assessed(scan.scan_data))


def cbom_not_assessed(scan_data: object) -> tuple[str, str] | None:
    """``(code, reason)`` when a successful CBOM scan cannot be given a risk score, else None: the roll-up's
    ``scan_not_assessed`` (the predicate the Board Report and the dashboard tile ask of the team), with the sentence
    a single scan's row, results card and PDF headline print."""
    from backend.utilities.dashboard.cbom_team_rollup import SCAN_NOT_ASSESSED_REASONS, scan_not_assessed

    code = scan_not_assessed(scan_data)
    return None if code is None else (code, SCAN_NOT_ASSESSED_REASONS[code])


def cbom_card_risk(fields: dict, scan_data: object) -> dict:
    """A code scan's results card (``risk_fields`` of its summary): unchanged when the scan did not succeed
    ("not_scored") and when it has a score; "not_assessed" with the reason when it succeeded with nothing to judge,
    exactly as its list row (``_cbom_gate``)."""
    if fields.get(risk_scale.STATUS_KEY) == "not_scored":
        return {**fields, risk_scale.REASON_KEY: None}
    return gate_judged(fields, [], cbom_not_assessed(scan_data))


def gate_judged(out: dict, rows: list, not_assessed: tuple[str, str] | None = None) -> dict:
    """``_cbom_gate`` for a judged scan or team (the tile uses it too): "not_assessed" first (``(code, reason)``: it
    replaces any score, #500's ``scored`` 0 / A included), else pass a status through, else compute."""
    if not_assessed is not None:
        return {**out, **risk_scale.not_assessed_field(*not_assessed)}
    out = {**out, risk_scale.REASON_KEY: None}  # the key is on every CBOM row, card and tile; null with a score
    if out.get(risk_scale.STATUS_KEY):
        return out
    if risk_scale.POSTURE_KEY in out:
        scored = out[risk_scale.POSTURE_KEY] is not None
        return {**out, risk_scale.STATUS_KEY: "scored" if scored else "not_scored"}
    from backend.utilities.dashboard.risk_rollup import cbom_posture_field

    return {**out, **cbom_posture_field(rows)}
