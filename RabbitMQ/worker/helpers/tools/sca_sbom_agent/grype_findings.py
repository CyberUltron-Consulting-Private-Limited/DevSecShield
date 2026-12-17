"""Deterministic SBOM vulnerability findings from Grype JSON (SOW D4, audit G-X-2).

Every finding row comes from a Grype match: one row per (advisory id, package, version). The same Grype document
always gives the same rows in the same order, so a scan's vulnerability list never depends on an LLM. The LLM
map-reduce in ``main.py`` is optional enrichment on top of these rows and can never add or drop a finding.

Standard library only (no worker package imports), so it is unit-testable on its own.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# The worker's Impact enum is Low / Medium / High / Critical (helpers/context/enums.py).
_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "negligible": "Low",
}
_IMPACT_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_OWASP_A06 = {"VULNERABLE_AND_OUTDATED_COMPONENTS": "A06:2021 - Vulnerable and Outdated Components"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_DESC_LIMIT = 1200


def _str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def impact_from_cvss(score: float | None) -> str | None:
    """CVSS v3 qualitative rating (FIRST CVSS v3.1 spec, section 5) for a base score."""
    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return None


def _best_cvss(entries: Iterable[Any]) -> tuple[float | None, str, str]:
    """(base score, vector, version) of the highest CVSS entry; on a tie a ``type: Primary`` entry (NVD's own) wins
    over a secondary one, else the first listed."""
    best: tuple[float | None, str, str] = (None, "", "")
    best_primary = False
    for entry in entries:
        entry = _dict(entry)
        metrics = _dict(entry.get("metrics"))
        try:
            score = float(metrics.get("baseScore"))
        except (TypeError, ValueError):
            continue
        primary = _str(entry.get("type")).lower() == "primary"
        if best[0] is None or score > best[0] or (score == best[0] and primary and not best_primary):
            best = (score, _str(entry.get("vector")), _str(entry.get("version")))
            best_primary = primary
    return best


def grype_db_info(document: dict[str, Any] | None) -> dict[str, str]:
    """``{built, schema}`` of the vulnerability database a Grype run used (Grype 0.8x ``descriptor.db.built``,
    0.9x+ ``descriptor.db.status.built``), so a scan's findings can be reproduced later (review 6028132826 m3)."""
    db = _dict(_dict(_dict(document).get("descriptor")).get("db"))
    status = _dict(db.get("status"))
    built = _str(db.get("built")) or _str(status.get("built"))
    schema = db.get("schemaVersion") or status.get("schemaVersion")
    out = {}
    if built:
        out["built"] = built
    if schema not in (None, ""):
        out["schema"] = str(schema)
    return out


def _cwes(vuln: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for item in _list(vuln.get("cwes")):
        cwe = _str(_dict(item).get("cwe"))
        if cwe and cwe not in out:
            out.append(cwe)
    return out


def _locations(artifact: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for loc in _list(artifact.get("locations")):
        path = _str(_dict(loc).get("path")) or _str(_dict(loc).get("accessPath"))
        if path and path not in out:
            out.append(path)
    return out


def _epss(vuln: dict[str, Any]) -> float | None:
    for item in _list(vuln.get("epss")):
        try:
            return float(_dict(item).get("epss"))
        except (TypeError, ValueError):
            continue
    return None


def _kev(vuln: dict[str, Any]) -> bool:
    return bool(_list(vuln.get("knownExploited")))


def _aliases(match: dict[str, Any], primary: str) -> list[str]:
    """Other advisory ids for the same issue (CVE ids from relatedVulnerabilities first)."""
    ids: list[str] = []
    for rel in _list(match.get("relatedVulnerabilities")):
        rid = _str(_dict(rel).get("id"))
        if rid and rid != primary and rid not in ids:
            ids.append(rid)
    return sorted(ids, key=lambda i: (not _CVE.match(i), i))


def _description(vuln: dict[str, Any], match: dict[str, Any]) -> str:
    text = _str(vuln.get("description"))
    if not text:
        for rel in _list(match.get("relatedVulnerabilities")):
            text = _str(_dict(rel).get("description"))
            if text:
                break
    return text[:_DESC_LIMIT]


def _suggested_fix(
    name: str, version: str, fix_state: str, fix_versions: list[str], guessed: bool, ref: bool = False
) -> str:
    if ref:
        target = f" (fixed in {', '.join(fix_versions[:3])})" if fix_versions else ""
        return (f"{name} is used at {version}, a branch or tag that moves: which release runs is not known, so the "
                f"advisory is unverified{target}. Pin it to a commit SHA or a fixed version and rescan.")
    if fix_versions:
        target = ", ".join(fix_versions[:3])
        text = f"Upgrade {name} from {version} to {target} or later."
    elif fix_state == "wont-fix":
        text = (f"The maintainers will not fix this in {name}; replace the package or apply a compensating control "
                "and record the exception.")
    else:
        text = (f"No fixed release of {name} is published yet; track the advisory, apply the vendor workaround if "
                "any, or record the exception.")
    if guessed:
        text += (" The version was read from a version range in the manifest (its lower bound); confirm the version "
                 "you install, pin it, and rescan.")
    return text


# A version that pins one release: dotted numbers (an optional ``v``, a pre-release or
# build suffix), or a commit SHA. A branch (``release/v1``, ``main``) or a moving tag
# alias (``v4``) of a GitHub Action names whatever its owner pushes there next, so a
# match on it is unverified, never a confirmed finding (staging QA round 3, N-Q2-4).
_EXACT_VERSION = re.compile(r"^v?\d+(?:\.\d+)+(?:[-+.~]?[0-9A-Za-z][0-9A-Za-z.+~-]*)?$")
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)
_SINGLE_NUMBER = re.compile(r"^v?\d+$")


_ACTION_PURLS = ("pkg:github/", "pkg:githubactions/")


def unpinned_ref(version: str, purl: str = "", artifact_type: str = "") -> bool:
    """Whether a GitHub Action is used at a ref that does not pin one release: a branch
    or a moving tag (``release/v1``, ``main``, ``v4``). Only Actions have refs: every
    other ecosystem's version is the installed release, however it is spelled (a Debian
    epoch ``1:9.2p1-2+deb12u2``, Alpine ``9.6_p1-r0``, ``tzdata 2023c``, Guava ``r09``),
    and its match stays confirmed (review 6185634361 M1)."""
    action = purl.lower().startswith(_ACTION_PURLS) or artifact_type.lower().startswith("github-action")
    v = (version or "").strip()
    if not action or not v or _EXACT_VERSION.match(v) or _COMMIT_SHA.match(v):
        return False
    return True


def unpinned_constraint(version: str) -> str:
    return f"ref {version} (a branch or tag, not a fixed version or commit SHA)"


def _component_key(name: str, version: str) -> str:
    return f"{re.sub(r'[-_.]+', '-', name.strip().lower())}@{version.strip()}"


def finding_rows(
    document: dict[str, Any] | None,
    *,
    licenses: dict[str, tuple[str, str]] | None = None,
    guessed_versions: dict[str, str] | None = None,
    dependency_types: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Finding rows for every Grype match, sorted by (severity desc, package, advisory id).

    ``licenses`` maps ``purl`` or ``name@version`` to ``(spdx_or_label, license_type)`` from the resolved SBOM;
    ``guessed_versions`` maps ``purl`` to the manifest's version constraint where the version was guessed from a
    range; ``dependency_types`` maps ``purl`` to direct / transitive from the declared graph (a package with no
    declared edge is "unknown", never "direct": review 6028132826 M1).
    """
    if not isinstance(document, dict):
        return []
    licenses = licenses or {}
    guessed_versions = guessed_versions or {}
    types = dependency_types or {}
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    for raw in _list(document.get("matches")):
        match = _dict(raw)
        vuln = _dict(match.get("vulnerability"))
        artifact = _dict(match.get("artifact"))
        vid = _str(vuln.get("id"))
        name = _str(artifact.get("name"))
        version = _str(artifact.get("version"))
        if not vid or not name:
            continue
        purl = _str(artifact.get("purl")).split("?", 1)[0]
        # grype can report one advisory twice for one package (two matchers); the purl tells two ecosystems'
        # packages of the same name and version apart (review 6028132826 m5)
        key = (vid, purl.lower() or f"{name.lower()}@{version}")
        if key in seen:
            continue
        seen.add(key)
        aliases = _aliases(match, vid)
        cves = [i for i in [vid, *aliases] if _CVE.match(i)]
        # the advisory's own CVSS (it is what grype's severity comes from); a related record's only when it has none
        score, vector, cvss_version = _best_cvss(_list(vuln.get("cvss")))
        if score is None:
            score, vector, cvss_version = _best_cvss(
                c for r in _list(match.get("relatedVulnerabilities")) for c in _list(_dict(r).get("cvss")))
        grype_severity = _str(vuln.get("severity"))
        impact = _SEVERITY.get(grype_severity.lower()) or impact_from_cvss(score) or "Medium"
        fix = _dict(vuln.get("fix"))
        fix_state = _str(fix.get("state")) or "unknown"
        fix_versions = [str(v) for v in _list(fix.get("versions")) if str(v).strip()]
        description = _description(vuln, match)
        constraint = guessed_versions.get(purl) or guessed_versions.get(_component_key(name, version))
        ref = unpinned_ref(version, purl, _str(artifact.get("type"))) and not constraint
        lic, lic_type = licenses.get(purl) or licenses.get(_component_key(name, version)) or ("LicenseRef-not-declared", "not_declared")
        ids_text = {i: (description or i)[:400] for i in [vid, *aliases]}
        if ref:
            title = f"{vid} in {name} @{version} - unverified version"
            dependency = f"{name}=={version}"
            constraint = unpinned_constraint(version)
        elif constraint and version:
            # review 6032108510 m2: a version guessed from a range never reads as a pin, in the Findings table, the
            # Jira ticket and the PDF catalogue alike (the purl keeps the guessed version for matching)
            shown = f"≥ {version} (range {constraint})"
            title = f"{vid} in {name} {shown} - unverified version"
            dependency = f"{name} (≥ {version}, range {constraint})"
        else:
            title = f"{vid} in {name} {version}".strip()
            dependency = f"{name}=={version}" if version else name
        row: dict[str, Any] = {
            "title": title,
            "description": description or f"{vid} affects {name} {version}.",
            "impact": impact,
            "dependency": dependency,
            "purl": purl or None,
            "reachability": "not_assessed",
            "dependency_type": types.get(purl, "unknown"),
            "license": lic or "LicenseRef-not-declared",
            "license_type": lic_type or "not_declared",
            "cves": ids_text,
            "owasp_top_10": dict(_OWASP_A06),
            "compliance_controls": {},
            "suggested_fix": _suggested_fix(name, version, fix_state, fix_versions, bool(constraint), ref),
            "vuln_id": vid,
            "vuln_aliases": aliases,
            "cve_ids": cves,
            "vuln_source": _str(vuln.get("namespace")),
            "vuln_url": _str(vuln.get("dataSource")),
            "grype_severity": grype_severity or "Unknown",
            "fix_state": fix_state,
            "fix_versions": fix_versions,
            "location": ", ".join(_locations(artifact)[:3]),
            "detected_by": "grype",
            "vuln_assessed": True,
            "inventory_only": False,
        }
        if score is not None:
            row["cvss_score"] = score
            row["cvss_vector"] = vector
            row["cvss_version"] = cvss_version
        cwes = _cwes(vuln)
        if cwes:
            row["cwes"] = cwes
        epss = _epss(vuln)
        if epss is not None:
            row["epss"] = epss
        if _kev(vuln):
            row["known_exploited"] = True
        if constraint:
            row["version_guessed_from"] = constraint
        rows.append({k: v for k, v in row.items() if v is not None})
    rows.sort(key=lambda r: (-_IMPACT_ORDER.get(r["impact"], 0), r["dependency"].lower(), r["vuln_id"]))
    return rows


def merge_llm_enrichment(rows: list[dict[str, Any]], enriched: list[dict[str, Any]]) -> int:
    """Copy LLM mappings onto deterministic rows of the same package; never adds, drops or re-rates a row.

    Fills only empty ``compliance_controls`` and adds OWASP keys; the LLM's prose goes to ``llm_summary``.
    Returns the number of rows that took something.
    """
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        pkg = re.split(r"==|@", str(row.get("dependency") or ""), maxsplit=1)[0].strip().lower()
        if pkg:
            by_pkg.setdefault(re.sub(r"[-_.]+", "-", pkg), []).append(row)
    touched = 0
    for item in enriched or []:
        if not isinstance(item, dict):
            continue
        pkg = re.split(r"==|@|\s", str(item.get("dependency") or "").strip(), maxsplit=1)[0].lower()
        targets = by_pkg.get(re.sub(r"[-_.]+", "-", pkg)) or []
        for row in targets:
            took = False
            controls = item.get("compliance_controls")
            if isinstance(controls, dict) and controls and not row.get("compliance_controls"):
                row["compliance_controls"] = dict(controls)
                took = True
            owasp = item.get("owasp_top_10")
            if isinstance(owasp, dict):
                for k, v in owasp.items():
                    if k not in row["owasp_top_10"]:
                        row["owasp_top_10"][k] = v
                        took = True
            summary = _str(item.get("description"))
            if summary and not row.get("llm_summary"):
                row["llm_summary"] = summary[:_DESC_LIMIT]
                took = True
            touched += int(took)
    return touched


__all__ = ["finding_rows", "grype_db_info", "impact_from_cvss", "merge_llm_enrichment"]
