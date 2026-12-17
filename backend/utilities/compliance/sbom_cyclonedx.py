"""Industry CycloneDX SBOM sanitizer — one advisory Pass/Fail field.

Strips Syft/tool noise and per-framework ``dss:compliance.*`` dumps so the
downloadable document matches CycloneDX/bom-examples. Detailed RBI/SEBI/CERT-In
coverage stays on the dashboard and PDF, not in this JSON.
"""
from __future__ import annotations

import copy
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from backend.utilities.compliance.sbom_identity import parse_pkg
from backend.utilities.compliance.sbom_minimum_elements import declared_licence, flat_graph, has_hash
from backend.utilities.compliance.sbom_supplier import counts_as_supplier, distro_supplier
from backend.utilities.compliance import sbom_advisory, sbom_registry
from backend.utilities.compliance.spdx_license import licence_choice, sanitize_licenses

_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_LICENSE_REF = re.compile(r"^LicenseRef-", re.I)
_HIGH_IMPACT = frozenset({"critical", "high"})
_HIGH_LICENSE = frozenset(
    {"strong_copyleft", "network_copyleft", "source_available"}
)
_HASH_ALG = {
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "md5": "MD5",
}
_PURL_SUPPLIER = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "nuget": "NuGet",
    "cargo": "crates.io",
    "golang": "Go",
    "gem": "RubyGems",
    "hex": "Hex",
    "composer": "Packagist",
    "deb": "Debian",
    "apk": "Alpine",
    "rpm": "RPM",
    "github": "GitHub",
}
_GIT_SHA = re.compile(r"^[0-9a-f]{40}$", re.I)
CDX_SCHEMA_16 = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_IMPACT_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_CVSS_METHOD = {"2.0": "CVSSv2", "3.0": "CVSSv3", "3.1": "CVSSv31", "4.0": "CVSSv4"}
# component properties a downloaded SBOM keeps (FIX-C1: a version guessed from a manifest range says so; the
# action tag a SHA-pinned GitHub Action was named by)
_KEEP_PROPS = frozenset({"declared:depends", "dss:version_source", "dss:version_constraint", "dss:version_tag"})
# metadata properties the worker writes and the download keeps (review 6028132826: graph state M1, registry M4,
# Grype database build date and coverage note m3, SPDX conversion M5)
_KEEP_META_PROPS = frozenset({"dss:inventory_tools", "dss:dependency_graph", "dss:registry", "dss:grype_db_built",
                              "dss:grype_db_schema", "dss:coverage_note", "dss:converted_from",
                              "dss:llm_enrichment", "dss:spdx_packages_without_id", "dss:spdx_invalid_entries",
                              "dss:licence_coverage", "dss:hash_coverage",
                              "dss:spdx_relationships_unmapped"})
_GUESSED = "range_lower_bound"
_SYFT_LOC = re.compile(r"^syft:location:\d+:path$")


def _canonical_purl(purl: str) -> str:
    """The package's identity: the purl without its qualifiers (``?arch=…``) and subpath (``#…``), for matching."""
    raw = (purl or "").strip()
    return raw.split("#", 1)[0].split("?", 1)[0] if raw else ""


# qualifiers a tool adds for its own bookkeeping, not part of the package's identity (Syft's ``package-id``)
_TOOL_QUALIFIERS = frozenset({"package-id"})


def _served_purl(raw: str, canonical: str) -> str:
    """The purl the served SBOM carries: the inventory's own, qualifiers (arch, distro, upstream, …) and subpath kept
    (staging QA round 4 q2 B3), when it names the same package as ``canonical``; else ``canonical``. A tool's own
    bookkeeping qualifier (Syft's ``package-id``) is not kept."""
    raw = (raw or "").strip()
    if not raw or not canonical or _canonical_purl(raw) != canonical:
        return canonical
    rest, hash_, subpath = raw.partition("#")
    _, _, query = rest.partition("?")
    kept = [q for q in query.split("&") if q and q.split("=", 1)[0].lower() not in _TOOL_QUALIFIERS]
    return canonical + (f"?{'&'.join(kept)}" if kept else "") + (f"#{subpath}" if hash_ and subpath else "")


def _identity_key(comp: dict[str, Any]) -> str:
    purl = _canonical_purl(str(comp.get("purl") or ""))
    if purl:
        return purl.lower()
    name = str(comp.get("name") or "").strip().lower()
    version = str(comp.get("version") or "").strip().lower()
    return f"{name}@{version}" if name else ""


def _syft_locations(comp: dict[str, Any]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict) or not _SYFT_LOC.match(str(prop.get("name") or "")):
            continue
        loc = str(prop.get("value") or "").strip()
        if loc and loc not in seen:
            seen.add(loc)
            out.append(loc)
    existing = (comp.get("evidence") or {}).get("occurrences") if isinstance(comp.get("evidence"), dict) else None
    if isinstance(existing, list):
        for item in existing:
            loc = str((item or {}).get("location") or "").strip() if isinstance(item, dict) else ""
            if loc and loc not in seen:
                seen.add(loc)
                out.append(loc)
    return out


# registry / ecosystem labels: distributors, never a component's supplier


def _github_org(purl: str) -> str | None:
    body = _canonical_purl(purl)
    if not body.startswith("pkg:github/"):
        return None
    rest = body[len("pkg:github/") :].split("@", 1)[0]
    org = rest.split("/")[0].strip()
    return org or None


def _curated_spdx(name: str) -> str | None:
    raw = (name or "").strip()
    if not raw:
        return None
    try:
        from backend.utilities.dashboard.sbom_license import resolve_package_spdx

        mapped = resolve_package_spdx(raw)
        if mapped:
            return mapped
        if "/" in raw:
            return resolve_package_spdx(raw.rsplit("/", 1)[-1])
    except Exception:
        return None
    return None


_COMPONENT_KEYS = (
    "type",
    "mime-type",
    "bom-ref",
    "author",
    "publisher",
    "group",
    "version",
    "description",
    "scope",
    "copyright",
    "cpe",
    "purl",
    "omniborId",
    "swhid",
    "swid",
    "pedigree",
    "externalReferences",
    "tags",
)


def overall_verdict(compliance: dict[str, Any] | None) -> str:
    if not isinstance(compliance, dict) or not compliance:
        return "unknown"
    fails = 0
    passes = 0
    for fw, block in compliance.items():
        if fw == "disclaimer" or not isinstance(block, dict):
            continue
        if int(block.get("fail") or 0) > 0:
            fails += 1
        elif int(block.get("pass") or 0) + int(block.get("pass_with_evidence") or 0) > 0:
            passes += 1
    if fails:
        return "fail"
    if passes:
        return "pass"
    return "unknown"


def component_verdict(row: dict[str, Any] | None) -> str:
    if not isinstance(row, dict):
        return "pass"
    impact = str(row.get("impact") or "").strip().lower()
    license_type = str(row.get("license_type") or "").strip().lower()
    if impact in _HIGH_IMPACT or license_type in _HIGH_LICENSE:
        return "fail"
    return "pass"


def _parse_name_version(dep: str) -> tuple[str, str]:
    ident = parse_pkg(dependency=dep)
    return ident.name, ident.version


def _index_findings(
    findings: list[Any] | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    by_purl: dict[str, dict[str, Any]] = {}
    by_nv: dict[str, dict[str, Any]] = {}
    by_name: dict[str, dict[str, Any]] = {}
    for row in findings or []:
        if not isinstance(row, dict):
            continue
        ident = parse_pkg(
            dependency=str(row.get("dependency") or row.get("package_name") or ""),
            purl=str(row.get("purl") or "") if isinstance(row.get("purl"), str) else "",
        )
        # one package can have several rows (one per advisory since FIX-C1): keep its worst one for the verdict
        if ident.purl:
            _keep_worst(by_purl, ident.purl.lower(), row)
        if ident.name:
            _keep_worst(by_name, ident.name.lower(), row)
            if ident.version:
                _keep_worst(by_nv, f"{ident.name.lower()}@{ident.version}", row)
    return by_purl, by_nv, by_name


def _keep_worst(index: dict[str, dict[str, Any]], key: str, row: dict[str, Any]) -> None:
    cur = index.get(key)
    rank = _IMPACT_RANK.get(str(row.get("impact") or "").strip().lower(), 0)
    if cur is None or rank >= _IMPACT_RANK.get(str(cur.get("impact") or "").strip().lower(), 0):
        index[key] = row


def _match_finding(
    comp: dict[str, Any],
    indexes: tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
    ],
) -> dict[str, Any] | None:
    by_purl, by_nv, by_name = indexes
    ident = parse_pkg(
        name=str(comp.get("name") or ""),
        version=str(comp.get("version") or ""),
        purl=str(comp.get("purl") or ""),
        dependency=str((comp.get("name") or "")),
    )
    name = ident.name.lower()
    version = ident.version
    purl = ident.purl.lower()
    return by_purl.get(purl) or by_nv.get(f"{name}@{version}") or by_name.get(name)


def keep_software_component(comp: dict[str, Any]) -> bool:
    name = str(comp.get("name") or "").strip()
    if not name:
        return False
    ctype = str(comp.get("type") or "library").lower()
    purl = str(comp.get("purl") or "").strip()
    if ctype == "file" and not purl:
        return False
    if name.startswith("/tmp/") and not purl:
        return False
    return True


_CLONE_DIR = re.compile(r"^repo_[a-z0-9_]{8}$")  # the worker's clone temp dir (scan_context.clone_repo)


def _clean_subject_name(name: str, subject: str | None) -> str:
    raw = (name or "").strip()
    if _CLONE_DIR.match(raw) or raw in {"", "."}:
        return subject or raw or ""
    if raw.startswith("/tmp/"):
        if subject:
            return subject
        base = raw.rstrip("/").rsplit("/", 1)[-1]
        if base.startswith("repo__"):
            return "application"
        return base or "application"
    return raw or (subject or "")


def _usable_license_list(existing: Any) -> list[dict[str, Any]] | None:
    if not isinstance(existing, list) or not existing:
        return None
    out: list[dict[str, Any]] = []
    for item in existing:
        if not isinstance(item, dict):
            continue
        lic = item.get("license") if isinstance(item.get("license"), dict) else None
        expr = str(item.get("expression") or "").strip()
        token = ""
        if lic:
            token = str(lic.get("id") or lic.get("name") or "").strip()
        elif expr:
            token = expr
        low = token.lower()
        if not token or low in {"noassertion", "none", "unknown", "not_declared"}:
            continue
        if _LICENSE_REF.match(token):
            continue
        out.append(copy.deepcopy(item))
    return sanitize_licenses(out) if out else None


def _license_objects(comp: dict[str, Any], row: dict[str, Any] | None) -> list[dict[str, Any]] | None:
    existing = _usable_license_list(comp.get("licenses"))
    if existing:
        return existing
    lic = str((row or {}).get("license") or "").strip()
    if lic and not _LICENSE_REF.match(lic) and lic.lower() not in {"not_declared", "noassertion", "none", "unknown"}:
        return licence_choice(lic)  # review 6028132826 B1: license.id only for a listed SPDX id
    mapped = _curated_spdx(str(comp.get("name") or ""))
    if mapped:
        return licence_choice(mapped)
    org = _github_org(str(comp.get("purl") or ""))
    if org in {"actions", "github", "pypa"}:
        return [{"license": {"id": "MIT"}}]
    return None


def _hashes(comp: dict[str, Any], row: dict[str, Any] | None) -> list[dict[str, str]] | None:
    existing = comp.get("hashes")
    if isinstance(existing, list) and existing:
        return copy.deepcopy(existing)
    raw = str((row or {}).get("hash") or "").strip()
    if raw:
        alg = "SHA-256"
        content = raw
        if ":" in raw:
            left, _, right = raw.partition(":")
            if right.strip():
                alg = left.strip()
                content = right.strip()
        alg = _HASH_ALG.get(alg.lower(), alg)
        if content:
            return [{"alg": alg, "content": content}]
    version = str(comp.get("version") or "").strip()
    if _GIT_SHA.match(version):
        return [{"alg": "SHA-1", "content": version.lower()}]
    return None


_DICT_REPR_NAME = re.compile(r"""^\{\s*['"]name['"]\s*:\s*['"](?P<name>[^'"]*)['"]""")


def _party_name(value: Any) -> str:
    """The name of a CycloneDX organizational entity (``supplier`` / ``manufacturer`` are objects, ``publisher`` a
    string). A string that is a Python dict's repr ("{'name': 'debian'}", what the worker stored for an uploaded
    SBOM's supplier object before QA round 4 q2 B2) gives its name, never the repr."""
    if isinstance(value, dict):
        return str(value.get("name") or "").strip()
    text = str(value or "").strip() if isinstance(value, str) else ""
    if text.startswith("{"):
        m = _DICT_REPR_NAME.match(text)
        return m.group("name").strip() if m else ""
    return text


def _maintainer(comp: dict[str, Any]) -> str:
    """A package's maintainer as an inventory tool records it (Syft: ``syft:metadata:maintainer``)."""
    for prop in comp.get("properties") or []:
        if isinstance(prop, dict) and str(prop.get("name") or "").lower().endswith(":maintainer"):
            return _party_name(str(prop.get("value") or "")).split("<", 1)[0].strip()
    return ""


def _supplier(comp: dict[str, Any], row: dict[str, Any] | None) -> dict[str, Any] | None:
    """Who supplies the component (NTIA "supplier name", one rule: ``sbom_supplier``): its declared supplier,
    publisher or maintainer, the owner of a GitHub Action, the distribution of a deb / apk / rpm package, an npm scope
    or a Maven group. A language registry (PyPI, npm, GitHub for a non-GitHub Action) only hosts packages: never the
    supplier (staging QA round 3, m-Q2-15; review 6235148256 of #559, ruling (a))."""
    purl = str(comp.get("purl") or "")
    org = _github_org(purl)
    if org:
        return {"name": "GitHub" if org.lower() in {"actions", "github"} else org}
    existing = comp.get("supplier")
    if isinstance(existing, dict) and counts_as_supplier(_party_name(existing), purl):
        return copy.deepcopy(existing)
    if isinstance(existing, str) and counts_as_supplier(_party_name(existing), purl):
        return {"name": _party_name(existing)}
    for declared in (_party_name(comp.get("publisher")), _maintainer(comp)):
        if counts_as_supplier(declared, purl):
            return {"name": declared}
    if isinstance(row, dict):
        s = _party_name(row.get("supplier"))
        if counts_as_supplier(s, purl):
            return {"name": s}
    distro = distro_supplier(purl)
    if distro:
        return {"name": distro}
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("@", 1)[0].split("?", 1)[0]
    ptype, _, rest = body.partition("/")
    key = ptype.lower()
    if key == "maven" and "/" in rest:
        return {"name": rest.rsplit("/", 1)[0]}
    if key in _PURL_SUPPLIER and "/" not in rest:
        return None  # an unscoped registry package: the registry is not its supplier
    parts = rest.split("/")
    if key == "golang" and len(parts) >= 3 and "." in parts[0]:
        return {"name": parts[1]}  # github.com/<owner>/<repo>: the owner, never the host
    if rest and "/" in rest:
        ns = rest.split("/")[0].replace("%40", "@")
        if ns:
            return {"name": ns}
    return None


def _author(comp: dict[str, Any]) -> str | None:
    org = _github_org(str(comp.get("purl") or ""))
    if org:
        return org
    for key in ("author", "publisher"):
        val = str(comp.get(key) or "").strip()
        if val and val.lower() != "devsecshield":
            return val
    return None


def _cve_ids(row: dict[str, Any] | None) -> list[str]:
    if not isinstance(row, dict):
        return []
    cves = row.get("cves")
    raw_ids: list[str] = []
    if isinstance(cves, dict):
        raw_ids.extend(str(k) for k in cves)
    elif isinstance(cves, list):
        for item in cves:
            if isinstance(item, str):
                raw_ids.append(item)
            elif isinstance(item, dict):
                raw_ids.append(str(item.get("id") or item.get("cve") or ""))
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_ids:
        m = _CVE_RE.search(raw)
        if not m:
            continue
        cve = m.group(0).upper()
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
    return out


def _cve_severity(row: dict[str, Any] | None, cve_id: str) -> str:
    impact = str((row or {}).get("impact") or "medium").lower()
    cves = (row or {}).get("cves") if isinstance(row, dict) else None
    if isinstance(cves, dict):
        info = cves.get(cve_id) or cves.get(cve_id.lower())
        if isinstance(info, dict) and info.get("severity"):
            impact = str(info["severity"]).lower()
    allowed = {"critical", "high", "medium", "low", "info", "none", "unknown"}
    return impact if impact in allowed else "medium"


def _clean_component(
    comp: dict[str, Any], row: dict[str, Any] | None, verdict: str
) -> dict[str, Any]:
    ident = parse_pkg(
        name=str(comp.get("name") or ""),
        version=str(comp.get("version") or ""),
        purl=str(comp.get("purl") or ""),
        dependency=str((row or {}).get("dependency") or ""),
    )
    out: dict[str, Any] = {
        "name": ident.name or str(comp.get("name") or "").strip(),
        "type": str(comp.get("type") or "library"),
    }
    for key in _COMPONENT_KEYS:
        if key in {"bom-ref", "purl", "author", "supplier", "version"}:
            continue
        if key in comp and comp[key] not in (None, "", [], {}):
            out[key] = copy.deepcopy(comp[key])
    if ident.version:
        out["version"] = ident.version
    elif comp.get("version"):
        out["version"] = str(comp["version"])
    purl = ident.purl or _canonical_purl(str(comp.get("purl") or ""))
    if purl:
        # the purl keeps the inventory's qualifiers; the bom-ref stays the package identity, so the dependency graph,
        # the de-duplication and every advisory / VEX link keep matching (B3)
        out["purl"] = _served_purl(str(comp.get("purl") or ""), purl)
        out["bom-ref"] = purl
    elif comp.get("bom-ref"):
        out["bom-ref"] = str(comp["bom-ref"]).split("?", 1)[0]
    licenses = _license_objects({**comp, "name": out["name"], "purl": out.get("purl")}, row)
    if licenses:
        out["licenses"] = licenses
    hashes = _hashes(comp, row)
    if hashes:
        out["hashes"] = hashes
    supplier = _supplier({**comp, "purl": out.get("purl") or ""}, row)
    if supplier:
        out["supplier"] = supplier
    author = _author({**comp, "purl": out.get("purl") or ""})
    if author:
        out["author"] = author
    locs = _syft_locations(comp)
    if locs:
        out["evidence"] = {"occurrences": [{"location": loc} for loc in locs]}
    props: list[dict[str, Any]] = [{"name": "dss:compliance", "value": verdict}]
    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        if str(prop.get("name") or "") in _KEEP_PROPS:
            props.append({"name": str(prop["name"]), "value": str(prop.get("value") or "")})
    out["properties"] = props
    return out


def _merge_component(dst: dict[str, Any], src: dict[str, Any]) -> None:
    for field in ("licenses", "hashes", "author", "supplier", "publisher"):
        if not dst.get(field) and src.get(field):
            dst[field] = copy.deepcopy(src[field])
    dst_locs = {
        str(o.get("location"))
        for o in ((dst.get("evidence") or {}).get("occurrences") or [])
        if isinstance(o, dict)
    }
    extra = []
    for o in ((src.get("evidence") or {}).get("occurrences") or []):
        if not isinstance(o, dict):
            continue
        loc = str(o.get("location") or "")
        if loc and loc not in dst_locs:
            dst_locs.add(loc)
            extra.append({"location": loc})
    if extra:
        occ = list(((dst.get("evidence") or {}).get("occurrences") or []))
        occ.extend(extra)
        dst["evidence"] = {"occurrences": occ}
    src_v = None
    for p in src.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == "dss:compliance":
            src_v = str(p.get("value") or "")
    if src_v == "fail":
        dst["properties"] = [{"name": "dss:compliance", "value": "fail"}]


def _dedupe_components(comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    passthrough: list[dict[str, Any]] = []
    for comp in comps:
        key = _identity_key(comp)
        if not key:
            passthrough.append(comp)
            continue
        if key not in merged:
            merged[key] = comp
            order.append(key)
        else:
            _merge_component(merged[key], comp)
    return [merged[k] for k in order] + passthrough


def _clean_metadata_component(raw: Any, subject: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        if subject:
            return {"type": "application", "name": subject}
        return None
    out: dict[str, Any] = {}
    for key in ("type", "name", "version", "bom-ref", "purl", "group"):
        if raw.get(key) not in (None, ""):
            out[key] = raw[key]
    raw_name = str(out.get("name") or "").strip()
    name = _clean_subject_name(raw_name, subject)
    if name:
        if raw_name and name != raw_name and raw_name in str(out.get("bom-ref") or ""):
            # the worker's clone directory never reaches the served document through the subject's ref either
            # (review 6032108510 m5); the old ref is mapped to this one in dependencies / compositions
            out["bom-ref"] = f"urn:dss:subject:{name}"
        out["name"] = name
    out.setdefault("type", "application")
    return out


def _clean_dependencies(
    deps: Any, valid_refs: set[str]
) -> list[dict[str, Any]] | None:
    if not isinstance(deps, list) or not deps:
        return None
    cleaned: list[dict[str, Any]] = []
    for item in deps:
        if not isinstance(item, dict):
            continue
        ref = str(item.get("ref") or "").split("?", 1)[0]
        kids = [
            str(x).split("?", 1)[0]
            for x in (item.get("dependsOn") or [])
            if str(x).split("?", 1)[0] in valid_refs
        ]
        if ref not in valid_refs and not kids:
            continue
        row: dict[str, Any] = {"ref": ref}
        if kids:
            row["dependsOn"] = kids
        cleaned.append(row)
    return cleaned or None


def _cve_mentions_package(row: dict[str, Any] | None, cve_id: str, package: str) -> bool:
    token = re.sub(r"[-_.]+", "-", (package or "").strip().lower()).strip("-")
    if len(token) < 3 or not isinstance(row, dict):
        return False
    cves = row.get("cves")
    desc = ""
    if isinstance(cves, dict):
        info = cves.get(cve_id) or cves.get(cve_id.lower())
        if isinstance(info, str):
            desc = info
        elif isinstance(info, dict):
            desc = str(info.get("description") or info.get("summary") or "")
    hay = desc.lower()
    alts = {token, token.replace("-", ""), token.replace("-", " ")}
    return any(a and a in hay for a in alts)


def _polluted_cves(findings: list[Any] | None) -> set[str]:
    rows = [r for r in findings or [] if isinstance(r, dict)]
    if len(rows) < 3:
        return set()
    counts: dict[str, int] = {}
    for row in rows:
        for cve in _cve_ids(row):
            counts[cve] = counts.get(cve, 0) + 1
    floor = max(3, int(0.8 * len(rows)))
    return {cve for cve, n in counts.items() if n >= floor}


def _declared_depends(comp: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for prop in comp.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "declared:depends":
            out.extend(part.strip() for part in str(prop.get("value") or "").split(",") if part.strip())
    return out


def _has_declared_prop(comp: dict[str, Any]) -> bool:
    return any(
        isinstance(p, dict) and p.get("name") == "declared:depends"
        for p in (comp.get("properties") or [])
    )


def _row_complete(comp: dict[str, Any]) -> bool:
    ver = str(comp.get("version") or "").strip()
    if not ver or "/" in ver:
        return False
    return bool(
        comp.get("author")
        and comp.get("hashes")
        and _usable_license_list(comp.get("licenses"))
        and _has_declared_prop(comp)
    )


def _lookup_name_version(comp: dict[str, Any]) -> tuple[str | None, str, str]:
    ident = parse_pkg(
        name=str(comp.get("name") or ""),
        version=str(comp.get("version") or ""),
        purl=str(comp.get("purl") or ""),
    )
    name = ident.name
    version = ident.version
    purl = ident.purl or str(comp.get("purl") or "")
    if "@" in purl:
        pver = purl.rsplit("@", 1)[-1]
        if "/" in pver:
            version = pver
    if ident.ecosystem == "github" and purl.startswith("pkg:github/"):
        name = purl[len("pkg:github/") :].split("@", 1)[0]
    return ident.ecosystem, name, version


def _needs_registry(comp: dict[str, Any]) -> bool:
    if _row_complete(comp):
        return False
    eco, name, _ver = _lookup_name_version(comp)
    return bool(eco in {"pypi", "npm", "github", "maven", "nuget", "cargo", "golang"} and name)


def _apply_registry(comp: dict[str, Any]) -> None:
    eco, name, version = _lookup_name_version(comp)
    meta = sbom_registry.lookup_package(eco, name, version)
    if not meta:
        return
    resolved = str(meta.get("version") or "").strip()
    cur = str(comp.get("version") or "").strip()
    if resolved and (not cur or "/" in version):
        comp["version"] = resolved
        purl = str(comp.get("purl") or "")
        if purl.startswith("pkg:") and "@" in purl:
            new_purl = f"{purl.rsplit('@', 1)[0]}@{resolved}"
            comp["purl"] = new_purl
            comp["bom-ref"] = new_purl
    if meta.get("author") and not comp.get("author"):
        comp["author"] = str(meta["author"])
    if meta.get("license") and not _usable_license_list(comp.get("licenses")):
        choice = licence_choice(str(meta["license"]))  # "LGPL" is not an SPDX id: license.name (B1)
        if choice:
            comp["licenses"] = choice
    hashed = meta.get("hash")
    if hashed and not comp.get("hashes") and not _is_guessed(comp):  # never a hash for a guessed version (B2)
        alg, content = hashed
        if content:
            comp["hashes"] = [{"alg": str(alg), "content": str(content)}]
    if "depends" in meta and not _has_declared_prop(comp):
        depends = [str(x).strip() for x in (meta.get("depends") or []) if str(x).strip()]
        props = list(comp.get("properties") or [])
        props.append({"name": "declared:depends", "value": ", ".join(depends)})
        comp["properties"] = props


def _is_guessed(comp: dict[str, Any]) -> bool:
    return any(isinstance(p, dict) and p.get("name") == "dss:version_source" and p.get("value") == _GUESSED
               for p in comp.get("properties") or [])


def _meta_prop(meta: dict[str, Any], name: str) -> str | None:
    for prop in meta.get("properties") or [] if isinstance(meta, dict) else []:
        if isinstance(prop, dict) and prop.get("name") == name:
            return str(prop.get("value") or "")
    return None


def _graph_completeness(root_ref: str, refs: list[str], deps: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """``(declared | partial | none, compositions)``: the subject's dependencies are ``incomplete`` when a component
    is not reachable through the edges the document holds, and a component with no entry has ``unknown`` ones. The
    worker's ``merge_inventory.graph_completeness`` writes the same for a new scan (review 6028132826 M1)."""
    graph = {str(d.get("ref")): [str(k) for k in d.get("dependsOn") or []] for d in deps if d.get("ref")}
    seen: set[str] = set()
    todo = [root_ref]
    while todo:
        for kid in graph.get(todo.pop(), []):
            if kid not in seen:
                seen.add(kid)
                todo.append(kid)
    if not refs:
        return "none", []
    reached = sum(1 for r in refs if r in seen)
    if reached == len(refs) and flat_graph(root_ref, refs, deps):
        # every component hangs off the subject and none has relationships of its own: the transitive graph was
        # never resolved, so the components' own dependencies are unknown (QA round 3, N20)
        return "flat", [{"aggregate": "unknown",
                         "dependencies": [r for r in refs if r not in {str(d.get("ref")) for d in deps}]}]
    if reached == len(refs):
        return "declared", []
    comps: list[dict[str, Any]] = [{"aggregate": "incomplete", "dependencies": [root_ref]}]
    unknown = [r for r in refs if r not in graph]
    if unknown:
        comps.append({"aggregate": "unknown", "dependencies": unknown})
    return ("partial" if reached else "none"), comps


def _graph_from_declared(comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_name: dict[str, dict[str, Any]] = {}
    for comp in comps:
        name = str(comp.get("name") or "").strip().lower()
        if name and name not in by_name:
            by_name[name] = comp
    out: list[dict[str, Any]] = []
    for comp in comps:
        ref = str(comp.get("bom-ref") or "")
        if not ref:
            continue
        kids: list[str] = []
        seen: set[str] = set()
        for dep_name in _declared_depends(comp):
            child = by_name.get(dep_name.lower())
            child_ref = str((child or {}).get("bom-ref") or "")
            if child_ref and child_ref not in seen and child_ref != ref:
                seen.add(child_ref)
                kids.append(child_ref)
        if kids:
            out.append({"ref": ref, "dependsOn": kids})
    return out


def _vulnerabilities(
    comps: list[dict[str, Any]],
    indexes: tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
    ],
    *,
    polluted: set[str] | None = None,
) -> list[dict[str, Any]]:
    skip = polluted or set()
    by_cve: dict[str, dict[str, Any]] = {}
    for comp in comps:
        row = _match_finding(comp, indexes)
        ref = str(comp.get("bom-ref") or comp.get("purl") or "")
        name = str(comp.get("name") or "")
        for cve in _cve_ids(row):
            if cve in skip and not _cve_mentions_package(row, cve, name):
                continue
            bucket = by_cve.setdefault(cve, {"refs": [], "severity": _cve_severity(row, cve)})
            if ref and ref not in bucket["refs"]:
                bucket["refs"].append(ref)
    out: list[dict[str, Any]] = []
    for cve in sorted(by_cve):
        info = by_cve[cve]
        item: dict[str, Any] = {
            "id": cve,
            "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"},
            "ratings": [{"severity": info["severity"], "method": "other"}],
        }
        if info["refs"]:
            item["affects"] = [{"ref": r} for r in info["refs"]]
        out.append(item)
    return out


def _devsecshield_tool(tools: Any) -> dict[str, Any]:
    """``metadata.tools`` in the 1.6 object form, with DevSecShield and its build version first."""
    from backend.utilities.build_info import build_version

    items: list[dict[str, Any]] = []
    if isinstance(tools, dict):
        items = [copy.deepcopy(t) for t in tools.get("components") or [] if isinstance(t, dict)]
    elif isinstance(tools, list):  # the 1.4 array form
        for t in tools:
            if isinstance(t, dict) and t.get("name"):
                entry = {"type": "application", "name": str(t["name"])}
                if t.get("version"):
                    entry["version"] = str(t["version"])
                if t.get("vendor"):
                    entry["publisher"] = str(t["vendor"])
                items.append(entry)
    for t in items:
        t.setdefault("type", "application")
    if not any(str(t.get("name") or "").lower() == "devsecshield" for t in items):
        items.insert(0, {"type": "application", "name": "DevSecShield", "version": build_version(),
                         "publisher": "DevSecShield"})
    return {"components": items}


def _remap_dependencies(deps: Any, ref_map: dict[str, str]) -> Any:
    if not isinstance(deps, list):
        return deps
    out = []
    for item in deps:
        if not isinstance(item, dict):
            continue
        ref = str(item.get("ref") or "").split("?", 1)[0]
        row: dict[str, Any] = {"ref": ref_map.get(ref, ref)}
        kids = [ref_map.get(k, k) for k in (str(x).split("?", 1)[0] for x in item.get("dependsOn") or [])]
        if kids or "dependsOn" in item:
            row["dependsOn"] = list(dict.fromkeys(kids))
        out.append(row)
    return out


def _advisory_source(vid: str, url: str = "") -> dict[str, str]:
    if vid.upper().startswith("CVE-"):
        return {"name": "NVD", "url": url or f"https://nvd.nist.gov/vuln/detail/{vid}"}
    if vid.upper().startswith("GHSA-"):
        return {"name": "GitHub Advisory Database", "url": url or f"https://github.com/advisories/{vid}"}
    return {"name": "OSV", "url": url or f"https://osv.dev/vulnerability/{vid}"}


def _grype_vulnerabilities(components: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """CycloneDX ``vulnerabilities`` from the scan's Grype rows: one entry per advisory id, its aliases as
    ``references``, CVSS rating, CWEs, fix recommendation, and the components it affects (by bom-ref)."""
    by_purl: dict[str, str] = {}
    by_nv: dict[str, str] = {}
    for comp in components:
        ref = str(comp.get("bom-ref") or "")
        if not ref:
            continue
        purl = _canonical_purl(str(comp.get("purl") or "")).lower()
        if purl:
            by_purl.setdefault(purl, ref)
        name = str(comp.get("name") or "").strip().lower()
        if name:
            by_nv.setdefault(f"{name}@{str(comp.get('version') or '').strip()}", ref)
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        vid = str(row.get("vuln_id") or "").strip()
        ident = parse_pkg(dependency=str(row.get("dependency") or ""), purl=str(row.get("purl") or ""))
        ref = by_purl.get(ident.purl.lower()) or by_nv.get(f"{ident.name.lower()}@{ident.version}")
        if not vid or not ref:
            continue
        item = out.get(vid)
        if item is None:
            impact = str(row.get("impact") or "unknown").lower()
            ratings: list[dict[str, Any]] = []
            source = _advisory_source(vid, str(row.get("vuln_url") or ""))
            score = row.get("cvss_score")
            if isinstance(score, (int, float)):
                rating: dict[str, Any] = {"source": {"name": source["name"]}, "score": float(score),
                                          "severity": impact if impact in _IMPACT_RANK else "unknown",
                                          "method": _CVSS_METHOD.get(str(row.get("cvss_version") or ""), "other")}
                if row.get("cvss_vector"):
                    rating["vector"] = str(row["cvss_vector"])
                ratings.append(rating)
            else:
                ratings.append({"severity": impact if impact in _IMPACT_RANK else "unknown", "method": "other"})
            item = {"bom-ref": f"vuln:{vid}", "id": vid, "source": source, "ratings": ratings, "affects": []}
            aliases = [str(a) for a in row.get("vuln_aliases") or [] if str(a).strip()]
            if aliases:
                item["references"] = [{"id": a, "source": _advisory_source(a)} for a in aliases]
            cwes = sorted({int(c.split("-", 1)[1]) for c in row.get("cwes") or []
                           if re.fullmatch(r"CWE-\d+", str(c))})
            if cwes:
                item["cwes"] = cwes
            if row.get("description"):
                item["description"] = str(row["description"])[:2000]
            if row.get("suggested_fix"):
                item["recommendation"] = str(row["suggested_fix"])
            props = [{"name": "dss:detected_by", "value": "grype"},
                     {"name": "dss:fix_state", "value": str(row.get("fix_state") or "unknown")}]
            if row.get("fix_versions"):
                props.append({"name": "dss:fixed_versions", "value": ", ".join(map(str, row["fix_versions"]))})
            if row.get("epss") is not None:
                props.append({"name": "dss:epss", "value": str(row["epss"])})
            if row.get("known_exploited"):
                props.append({"name": "dss:known_exploited", "value": "true"})
            if row.get("version_guessed_from"):
                props.append({"name": "dss:version_guessed_from", "value": str(row["version_guessed_from"])})
            item["properties"] = props
            out[vid] = item
        if all(a["ref"] != ref for a in item["affects"]):
            aff: dict[str, Any] = {"ref": ref}
            if ident.version:
                aff["versions"] = [{"version": ident.version, "status": "affected"}]
            item["affects"].append(aff)
    return [out[k] for k in sorted(out)]


def _matched_by_grype(meta: dict[str, Any]) -> bool:
    """The worker names Grype in ``metadata.tools`` once Grype matched the inventory (FIX-C1)."""
    tools = meta.get("tools") if isinstance(meta, dict) else None
    items = tools.get("components") if isinstance(tools, dict) else tools if isinstance(tools, list) else []
    return any(isinstance(t, dict) and str(t.get("name") or "").lower() == "grype" for t in items or [])


_GO_NOTE = re.compile(r"Go standard library advisories \(.*?\) are not matched: Grype reads module dependencies "
                      r"only\.?\s*")
_NO_LICENCE_SENTENCE = re.compile(r"\d+ of \d+ components have no licence and \d+ no hash")


def _restamp_coverage(meta: dict[str, Any], components: list[dict[str, Any]]) -> None:
    """The coverage the worker stamped, counted again on the served components (staging QA round 4 q2 m4-2: the BOM
    said 260/992 licences while the file it serves carries 261): ``dss:licence_coverage``, ``dss:hash_coverage`` and
    the note's "n of N components have no licence" read the served file, with the one "declared licence" definition
    (``sbom_minimum_elements.declared_licence``). The Go standard library caveat stays only when the SBOM has Go
    modules (m4-10). In place."""
    total = len(components)
    licensed = sum(1 for c in components if declared_licence(c))
    hashed = sum(1 for c in components if has_hash(c))
    has_go = any(str(c.get("purl") or "").lower().startswith("pkg:golang/") for c in components)
    kept: list[dict[str, Any]] = []
    for prop in meta.get("properties") or []:
        name = str(prop.get("name") or "")
        if name == "dss:licence_coverage":
            prop = {"name": name, "value": f"{licensed}/{total}"}
        elif name == "dss:hash_coverage":
            prop = {"name": name, "value": f"{hashed}/{total}"}
        elif name == "dss:coverage_note":
            text = str(prop.get("value") or "")
            if not has_go:
                text = _GO_NOTE.sub("", text)
            text = _NO_LICENCE_SENTENCE.sub(
                f"{total - licensed} of {total} components have no licence and {total - hashed} no hash", text)
            text = text.strip().lstrip(".").strip()
            if not text:
                continue
            prop = {"name": name, "value": text}
        kept.append(prop)
    meta["properties"] = kept


def sanitize_industry_sbom(
    bom: dict[str, Any] | None,
    *,
    compliance: dict[str, Any] | None = None,
    findings: list[Any] | None = None,
    subject_name: str | None = None,
) -> dict[str, Any]:
    """The downloadable SBOM: CycloneDX 1.6 (SOW 3.2; a stored 1.7 Syft document is re-emitted as 1.6), with
    DevSecShield in ``metadata.tools``, the dependency graph completed from the subject, and (FIX-C1) one
    vulnerability per Grype advisory."""
    src = copy.deepcopy(bom) if isinstance(bom, dict) else {}
    verdict = overall_verdict(compliance)
    indexes = _index_findings(findings)
    meta_in = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
    meta: dict[str, Any] = {}
    if meta_in.get("timestamp"):
        meta["timestamp"] = meta_in["timestamp"]
    else:
        meta["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(meta_in.get("lifecycles"), list) and meta_in["lifecycles"]:
        meta["lifecycles"] = copy.deepcopy(meta_in["lifecycles"])
    meta["tools"] = _devsecshield_tool(meta_in.get("tools"))
    if meta_in.get("authors"):
        meta["authors"] = copy.deepcopy(meta_in["authors"])
    else:
        meta["authors"] = [{"name": "DevSecShield"}]
    cleaned_subject = _clean_metadata_component(meta_in.get("component"), subject_name)
    if cleaned_subject:
        for key in ("externalReferences", "properties"):
            if isinstance((meta_in.get("component") or {}).get(key), list):
                cleaned_subject[key] = copy.deepcopy(meta_in["component"][key])
        if cleaned_subject.get("type") == "file":  # Syft's "." directory subject
            cleaned_subject["type"] = "application"
        cleaned_subject.setdefault("bom-ref", f"urn:dss:subject:{cleaned_subject.get('name') or 'application'}")
        meta["component"] = cleaned_subject
    meta["properties"] = [{"name": "dss:compliance", "value": verdict}] + [
        {"name": str(p["name"]), "value": str(p.get("value") or "")} for p in meta_in.get("properties") or []
        if isinstance(p, dict) and str(p.get("name") or "") in _KEEP_META_PROPS]
    # a scan the worker resolved (licences, authors, hashes once, review 6028132826 M4) is served as stored: no
    # registry lookup at download time, so /bom, the findings, the dashboard and the stored compliance agree
    worker_resolved = _meta_prop(meta_in, "dss:registry") is not None

    components: list[dict[str, Any]] = []
    renamed: list[tuple[str, dict[str, Any]]] = []
    for raw in src.get("components") or []:
        if not isinstance(raw, dict) or not keep_software_component(raw):
            continue
        row = _match_finding(raw, indexes)
        cleaned = _clean_component(raw, row, component_verdict(row) if row else "pass")
        components.append(cleaned)
        renamed.append((str(raw.get("bom-ref") or "").split("?", 1)[0], cleaned))

    components = _dedupe_components(components)
    need = [] if worker_resolved else [c for c in components if _needs_registry(c)]
    if need:
        workers = min(8, len(need))
        if workers == 1:
            _apply_registry(need[0])
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_apply_registry, need))
    _restamp_coverage(meta, components)
    key_to_ref = {_identity_key(c): str(c.get("bom-ref") or "") for c in components}
    ref_map = {old: key_to_ref.get(_identity_key(c)) or str(c.get("bom-ref") or "")
               for old, c in renamed if old}
    valid_refs = {str(c.get("bom-ref") or c.get("purl") or "") for c in components}
    valid_refs.discard("")
    if cleaned_subject and cleaned_subject.get("bom-ref"):
        valid_refs.add(str(cleaned_subject["bom-ref"]))
        old_root = str((meta_in.get("component") or {}).get("bom-ref") or "")
        if old_root:
            ref_map.setdefault(old_root, str(cleaned_subject["bom-ref"]))

    serial = str(src.get("serialNumber") or "")
    if not serial.startswith("urn:uuid:"):  # stable across downloads (the signature and VEX BOM-Links use it)
        seed = "dss-sbom|" + str(meta["timestamp"]) + "|" + "|".join(sorted(valid_refs))
        serial = f"urn:uuid:{uuid5(NAMESPACE_URL, seed)}"
    out: dict[str, Any] = {
        "$schema": CDX_SCHEMA_16,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": src.get("version") if isinstance(src.get("version"), int) and src.get("version") > 0 else 1,
        "metadata": meta,
        "components": components,
    }
    deps = _clean_dependencies(_remap_dependencies(src.get("dependencies"), ref_map), valid_refs) or []
    if not worker_resolved:
        # an older scan: edges from the packages' registry metadata, matched by name, marked as such (M1)
        seen_refs = {d.get("ref") for d in deps}
        inferred = 0
        for extra in _graph_from_declared(components):
            if extra.get("ref") not in seen_refs:
                deps.append(extra)
                seen_refs.add(extra.get("ref"))
                inferred += 1
        if inferred:
            meta["properties"].append({"name": "dss:dependency_edges_inferred",
                                       "value": f"{inferred} entries from package registry metadata (by name)"})
    # review 6028132826 M1: no edge is made up to reach a component; an incomplete graph says so (compositions)
    if deps:
        out["dependencies"] = deps
    if cleaned_subject and cleaned_subject.get("bom-ref"):
        state, compositions = _graph_completeness(
            str(cleaned_subject["bom-ref"]), [str(c.get("bom-ref")) for c in components if c.get("bom-ref")], deps)
        if compositions:
            out["compositions"] = compositions
        if _meta_prop(meta, "dss:dependency_graph") is None:
            meta["properties"].append({"name": "dss:dependency_graph", "value": state})
        elif state == "flat":  # the worker's "declared" read reachability only (QA3 N20): flat is what the file holds
            for prop in meta["properties"]:
                if isinstance(prop, dict) and prop.get("name") == "dss:dependency_graph":
                    prop["value"] = "flat"
    grype_rows = [r for r in findings or [] if isinstance(r, dict) and r.get("detected_by") == "grype"]
    if grype_rows or _matched_by_grype(meta_in):
        # the scan's own Grype result is the vulnerability list (also when empty): no lookup at download time, so
        # /bom, the findings, the PDF and the signature agree and the document does not change between downloads
        vulns = _grype_vulnerabilities(components, grype_rows)
    else:  # scans from before FIX-C1 (LLM rows) keep the earlier linkage
        vulns = sbom_advisory.merge_vulnerabilities(
            _vulnerabilities(components, indexes, polluted=_polluted_cves(findings)),
            sbom_advisory.attach_advisories(components),
        )
    if vulns or grype_rows or _matched_by_grype(meta_in) or any(
            isinstance(r, dict) and r.get("vuln_assessed") for r in findings or []):
        out["vulnerabilities"] = vulns  # present (maybe empty): the inventory was assessed
    return out


__all__ = [
    "component_verdict",
    "keep_software_component",
    "overall_verdict",
    "sanitize_industry_sbom",
]
