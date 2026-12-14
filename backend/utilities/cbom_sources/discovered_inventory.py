"""Complete discovered & reachable estate inventory across discovery sweeps, network TLS/SSH/IKE runs,
vCenter/AD collectors, cloud/identity connectors, and Fleet inventory (for the Discovered Inventory dashboard).
"""
from __future__ import annotations

import ipaddress
from typing import Any

from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionSource, CbomScanNode
from backend.utilities.cbom_sources.common import iso_z

_DB_PORT_ENGINE = {
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}
_SERVICE_LABEL = {
    "ssh": "SSH (22)",
    "rdp": "RDP (3389)",
    "tls": "HTTPS / TLS",
    "database": "Databases",
    "ldap": "Active Directory / LDAPS",
    "winrm_https": "WinRM HTTPS (5986)",
    "ike": "IPsec / IKE VPN",
    "kubernetes": "Kubernetes API (6443)",
}
_INVENTORY_ASSET_TYPES = (
    "open_port",
    "discovered_host",
    "ssh_endpoint",
    "tls_endpoint",
    "certificate",
    "database_tls",
    "database_config",
    "ike_endpoint",
    "identity_provider",
    "signing_key",
    "k8s_cluster",
    "ad_domain",
    "kms_key",
    "load_balancer_tls",
    "ot_endpoint",
)


def _clean_ip(text: str | None) -> str | None:
    if not text:
        return None
    s = str(text).strip()
    if s.startswith("[") and "]:" in s:
        s = s[1:].split("]:", 1)[0]
    elif ":" in s and s.count(":") == 1:
        s = s.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return None


def _port_from_loc(loc: str | None) -> int | None:
    if not loc or ":" not in loc:
        return None
    tail = loc.rsplit(":", 1)[-1].split("/", 1)[0]
    if tail.isdigit():
        p = int(tail)
        if 1 <= p <= 65535:
            return p
    return None


def _subnet_24(ip: str | None) -> str:
    if not ip:
        return "Unassigned"
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    except ValueError:
        pass
    return "Other"


def build_discovered_inventory(session: Session, team_id: int) -> dict[str, Any]:
    rows = session.exec(
        select(CbomCollectedAsset)
        .where(
            CbomCollectedAsset.team_id == team_id,
            CbomCollectedAsset.asset_type.in_(_INVENTORY_ASSET_TYPES),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectedAsset.id.desc())  # type: ignore[union-attr]
        .limit(20_000)
    ).all()

    nodes = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
    configured_sources = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)).all()

    hosts: dict[str, dict[str, Any]] = {}
    certs_seen: dict[str, dict[str, Any]] = {}
    tls_seen: set[str] = set()
    ssh_seen: set[str] = set()
    ike_seen: set[str] = set()
    k8s_seen: set[str] = set()
    idps_seen: dict[str, dict[str, Any]] = {}
    signing_keys_seen: set[str] = set()
    cloud_items: list[dict[str, Any]] = []

    def ensure_host(ip: str | None, hostname: str | None, source_tag: str, seen_at: Any) -> dict[str, Any] | None:
        key = (ip or (hostname or "").lower()).strip()
        if not key:
            return None
        rec = hosts.get(key)
        if rec is None:
            rec = {
                "key": key,
                "ip": ip,
                "hostname": hostname,
                "subnet": _subnet_24(ip),
                "os_family": "network",
                "os_name": None,
                "ports": set(),
                "services": set(),
                "databases": set(),
                "tls_versions": set(),
                "certificates": set(),
                "sources": set(),
                "ssh": False,
                "winrm_https": False,
                "rdp": False,
                "ike": False,
                "last_seen_at": iso_z(seen_at),
            }
            hosts[key] = rec
        if hostname and not rec["hostname"]:
            rec["hostname"] = hostname
        if ip and not rec["ip"]:
            rec["ip"] = ip
            rec["subnet"] = _subnet_24(ip)
        rec["sources"].add(source_tag)
        return rec

    for row in rows:
        facts = row.facts if isinstance(row.facts, dict) else {}
        atype = row.asset_type
        ip = _clean_ip(row.target) or _clean_ip(row.location) or _clean_ip(facts.get("ip"))
        hostname = str(facts.get("hostname") or "").strip() or None
        port = facts.get("port") if isinstance(facts.get("port"), int) else _port_from_loc(row.location)

        if atype == "open_port":
            rec = ensure_host(ip, hostname, "Network discovery", row.created_at)
            if rec is None:
                continue
            if port:
                rec["ports"].add(port)
            proto = str(facts.get("protocol") or row.protocol or "").lower()
            if port == 22 or proto == "ssh":
                rec["ssh"] = True
                rec["services"].add("ssh")
            if port == 5986:
                rec["winrm_https"] = True
                rec["services"].add("winrm_https")
            if port == 3389 or proto == "rdp":
                rec["rdp"] = True
                rec["services"].add("rdp")
            if port in _DB_PORT_ENGINE:
                rec["services"].add("database")
                rec["databases"].add(_DB_PORT_ENGINE[port])
            if port in (389, 636, 3268, 3269) or proto == "starttls-ldap":
                rec["services"].add("ldap")
            if port in (443, 8443) or proto == "tls":
                rec["services"].add("tls")
            if port == 6443:
                rec["services"].add("kubernetes")
                k8s_seen.add(row.location)
            if port in (500, 4500) or proto == "ike":
                rec["ike"] = True
                rec["services"].add("ike")

        elif atype == "discovered_host":
            src = str(facts.get("source") or "Discovery")
            label = {"vcenter": "VMware vCenter", "active_directory": "Active Directory"}.get(src, src)
            rec = ensure_host(ip, hostname, label, row.created_at)
            if rec is not None:
                fam = str(facts.get("os_family") or "").lower()
                if fam in ("linux", "windows"):
                    rec["os_family"] = fam
                if facts.get("os_name"):
                    rec["os_name"] = str(facts["os_name"])

        elif atype == "ssh_endpoint":
            ssh_seen.add(row.location or row.target or str(row.id))
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["ssh"] = True
                rec["services"].add("ssh")
                if port:
                    rec["ports"].add(port)

        elif atype in ("tls_endpoint", "load_balancer_tls", "database_tls"):
            tls_seen.add(row.location or str(row.id))
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["services"].add("tls")
                if port:
                    rec["ports"].add(port)
                    if port == 3389:
                        rec["rdp"] = True
                        rec["services"].add("rdp")
                    if port in _DB_PORT_ENGINE:
                        rec["services"].add("database")
                        rec["databases"].add(_DB_PORT_ENGINE[port])
                    if port in (389, 636, 3268, 3269):
                        rec["services"].add("ldap")
                ver = facts.get("negotiated_version")
                if isinstance(ver, str) and ver:
                    rec["tls_versions"].add(ver)

        elif atype == "certificate":
            fp = str(facts.get("fingerprint_sha256") or row.location or row.id)
            if fp not in certs_seen:
                certs_seen[fp] = {
                    "target": row.target or ip or "",
                    "location": row.location,
                    "subject": str(facts.get("subject") or row.name or ""),
                    "issuer": str(facts.get("issuer") or ""),
                    "algorithm": row.algorithm or facts.get("key_alg"),
                    "key_size": row.key_size or facts.get("key_size"),
                    "not_after": facts.get("not_after"),
                    "self_signed": bool(facts.get("self_signed")),
                }
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["certificates"].add(fp)
                rec["services"].add("tls")
                if port:
                    rec["ports"].add(port)

        elif atype == "ike_endpoint":
            ike_seen.add(row.location or str(row.id))
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["ike"] = True
                rec["services"].add("ike")
                if port:
                    rec["ports"].add(port)

        elif atype == "identity_provider":
            key = row.location or row.name or str(row.id)
            if key not in idps_seen:
                idps_seen[key] = {
                    "kind": "Identity Provider",
                    "name": row.name or key,
                    "location": row.location,
                    "provider": str(facts.get("provider") or row.protocol or "oidc"),
                    "details": str(facts.get("issuer") or facts.get("metadata_url") or row.location),
                }

        elif atype == "signing_key":
            signing_keys_seen.add(row.location or str(row.id))

        elif atype == "k8s_cluster":
            k8s_seen.add(row.location or row.name or str(row.id))

        elif atype == "kms_key":
            cloud_items.append({
                "kind": "Cloud KMS Key",
                "name": row.name or row.location,
                "location": row.location,
                "provider": str(facts.get("provider") or "cloud"),
                "details": f"{row.algorithm or ''} {row.key_size or ''}".strip(),
            })

    # Also fold any Fleet inventory targets not already present
    try:
        from backend.utilities.cbom_sources.fleet.models import CbomInventoryTarget

        ftargets = session.exec(
            select(CbomInventoryTarget).where(
                CbomInventoryTarget.team_id == team_id,
                CbomInventoryTarget.deleted_at.is_(None),  # type: ignore[union-attr]
            ).limit(10_000)
        ).all()
        for ft in ftargets:
            rec = ensure_host(_clean_ip(ft.address), ft.hostname, "Fleet inventory", ft.last_seen_at or ft.created_at)
            if rec is not None:
                if ft.kind == "linux_host" and rec["os_family"] == "network":
                    rec["os_family"] = "linux"
                elif ft.kind == "windows_host" and rec["os_family"] == "network":
                    rec["os_family"] = "windows"
                attrs = ft.attributes if isinstance(ft.attributes, dict) else {}
                for p in attrs.get("ports") or []:
                    if isinstance(p, int):
                        rec["ports"].add(p)
                for svc in attrs.get("services") or []:
                    if isinstance(svc, str):
                        rec["services"].add(svc)
    except Exception:
        pass

    # Finalize host list & compute summary + chart series
    host_list: list[dict[str, Any]] = []
    os_counts = {"linux": 0, "windows": 0, "mixed": 0, "network": 0}
    subnet_map: dict[str, dict[str, int]] = {}
    service_counts: dict[str, int] = {}
    db_hosts_count = 0
    named_hosts = 0
    winrm_ready = 0
    rdp_only = 0

    for rec in sorted(hosts.values(), key=lambda r: (r["subnet"], r["ip"] or "", r["hostname"] or "")):
        if rec["os_family"] == "network":
            has_win = rec["winrm_https"] or rec["rdp"]
            if rec["ssh"] and has_win:
                rec["os_family"] = "mixed"
            elif has_win:
                rec["os_family"] = "windows"
            elif rec["ssh"]:
                rec["os_family"] = "linux"
        fam = rec["os_family"]
        os_counts[fam] = os_counts.get(fam, 0) + 1
        if rec["hostname"]:
            named_hosts += 1
        if rec["databases"]:
            db_hosts_count += 1
        if fam in ("windows", "mixed"):
            if rec["winrm_https"]:
                winrm_ready += 1
            elif rec["rdp"]:
                rdp_only += 1
        sub = rec["subnet"]
        sb = subnet_map.setdefault(sub, {"total": 0, "linux": 0, "windows": 0, "mixed": 0, "network": 0})
        sb["total"] += 1
        sb[fam] = sb.get(fam, 0) + 1
        for svc in rec["services"]:
            service_counts[svc] = service_counts.get(svc, 0) + 1

        host_list.append({
            "key": rec["key"],
            "ip": rec["ip"],
            "hostname": rec["hostname"],
            "subnet": sub,
            "os_family": fam,
            "os_name": rec["os_name"],
            "ports": sorted(rec["ports"]),
            "services": sorted(rec["services"]),
            "databases": sorted(rec["databases"]),
            "tls_versions": sorted(rec["tls_versions"]),
            "certificates_count": len(rec["certificates"]),
            "winrm_https": rec["winrm_https"],
            "sources": sorted(rec["sources"]),
            "last_seen_at": rec["last_seen_at"],
        })

    summary = {
        "total_hosts": len(host_list),
        "linux_servers": os_counts["linux"],
        "windows_servers": os_counts["windows"],
        "mixed_servers": os_counts["mixed"],
        "network_devices": os_counts["network"],
        "named_hosts": named_hosts,
        "databases": db_hosts_count,
        "tls_endpoints": len(tls_seen),
        "certificates": len(certs_seen),
        "ssh_endpoints": len(ssh_seen),
        "ike_endpoints": len(ike_seen),
        "identity_providers": len(idps_seen),
        "signing_keys": len(signing_keys_seen),
        "kubernetes_clusters": len(k8s_seen),
        "subnets_discovered": len(subnet_map),
        "winrm_ready": winrm_ready,
        "rdp_only": rdp_only,
        "scan_nodes": len(nodes),
        "configured_sources": len(configured_sources),
    }

    by_category = [
        {"category": "Linux Servers", "count": os_counts["linux"]},
        {"category": "Windows Servers", "count": os_counts["windows"]},
        {"category": "Mixed OS", "count": os_counts["mixed"]},
        {"category": "Databases", "count": db_hosts_count},
        {"category": "SSH Endpoints", "count": len(ssh_seen)},
        {"category": "TLS Endpoints", "count": len(tls_seen)},
        {"category": "X.509 Certs", "count": len(certs_seen)},
        {"category": "Identity & Keys", "count": len(idps_seen) + len(signing_keys_seen)},
        {"category": "IKE / VPN", "count": len(ike_seen)},
        {"category": "Kubernetes", "count": len(k8s_seen)},
    ]
    by_os = [
        {"name": "Linux", "value": os_counts["linux"], "key": "linux"},
        {"name": "Windows", "value": os_counts["windows"], "key": "windows"},
        {"name": "Mixed", "value": os_counts["mixed"], "key": "mixed"},
        {"name": "Network / Other", "value": os_counts["network"], "key": "network"},
    ]
    by_subnet = [
        {"subnet": sub, **vals}
        for sub, vals in sorted(subnet_map.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    ]
    by_service = [
        {"service": _SERVICE_LABEL.get(k, k.upper()), "key": k, "count": v}
        for k, v in sorted(service_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return {
        "summary": summary,
        "charts": {
            "by_category": [c for c in by_category if c["count"] > 0] or by_category[:4],
            "by_os": [o for o in by_os if o["value"] > 0],
            "by_subnet": by_subnet,
            "by_service": by_service,
        },
        "hosts": host_list,
        "certificates": list(certs_seen.values())[:100],
        "identity_and_cloud": [*idps_seen.values(), *cloud_items[:50]],
    }
