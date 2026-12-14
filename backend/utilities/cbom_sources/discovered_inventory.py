"""Complete discovered & reachable estate inventory across discovery sweeps, network TLS/SSH/IKE runs,
vCenter/AD collectors, cloud/identity connectors, and Fleet inventory (for the Discovered Inventory dashboard).

Separates *discovered* (TCP port answered) from *scannable* (authenticated CBOM login configured and validated, or
network-only TLS/SSH CBOM collected), and surfaces exact protocol/credential blockers plus unreachable/silent hosts.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
from typing import Any

from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionJob, CbomCollectionSource, CbomScanNode
from backend.utilities.cbom_sources.common import iso_z, utcnow
from backend.utilities.cbom_sources.planning import ONLINE_SECONDS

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
_CRYPTO_NETWORK_TYPES = frozenset({"ssh_endpoint", "tls_endpoint", "certificate", "database_tls", "ike_endpoint", "load_balancer_tls"})
_FAILURE_STATUSES = frozenset({
    "unreachable", "refused", "timeout", "no_route", "auth_failed", "mfa_required",
    "host_key_changed", "host_key_mismatch", "identity_unverified", "kex_unsupported",
    "sudoers_missing", "rbac_denied", "error", "failed",
})
_UNREACHABLE_REASONS = {
    "unreachable": "No answer on listed ports (filtered, host down, or unassigned IP)",
    "no_route": "No network route from scan node to target",
    "timeout": "Connection timed out (firewall drop or slow host)",
    "refused": "TCP connection refused on scan port",
    "auth_failed": "Authentication failed (invalid or unauthorized credentials)",
    "mfa_required": "Interactive MFA required; non-interactive service account needed",
    "host_key_changed": "SSH host key changed since last pin",
    "host_key_mismatch": "TLS / host certificate verification failed",
    "identity_unverified": "Server TLS certificate could not be verified (missing internal CA)",
    "sudoers_missing": "Read-only sudoers policy missing on target",
    "rbac_denied": "Kubernetes RBAC read permission denied",
}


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


def _node_online(node: CbomScanNode, now: _dt.datetime) -> bool:
    hb = node.last_heartbeat_at
    if hb is None:
        return False
    hb_naive = hb.replace(tzinfo=None) if hb.tzinfo else hb
    now_naive = now.replace(tzinfo=None) if now.tzinfo else now
    return (now_naive - hb_naive).total_seconds() <= ONLINE_SECONDS


def _index_configured_sources(
    sources: list[CbomCollectionSource],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Map target IP/hostname (lowercased) -> configured non-network source summaries."""
    by_target: dict[str, list[dict[str, Any]]] = {}
    counts: dict[str, int] = {}

    for src in sources:
        counts[src.kind] = counts.get(src.kind, 0) + 1
        if src.kind == "network_range":
            continue
        cfg = src.config if isinstance(src.config, dict) else {}
        meta = {
            "id": src.id,
            "name": src.name,
            "kind": src.kind,
            "enabled": bool(src.enabled),
            "last_test_status": src.last_test_status or "never",
            "last_test_summary": src.last_test_summary,
        }
        raw_targets: list[str] = []
        if isinstance(cfg.get("targets"), list):
            raw_targets.extend(str(t).strip() for t in cfg["targets"] if t)
        if cfg.get("host"):
            raw_targets.append(str(cfg["host"]).strip())
        if cfg.get("api_url"):
            u = str(cfg["api_url"]).strip()
            for prefix in ("https://", "http://"):
                if u.startswith(prefix):
                    u = u[len(prefix):]
            raw_targets.append(u.split("/", 1)[0].split(":", 1)[0])
        for raw in raw_targets:
            ip = _clean_ip(raw)
            key = ip or raw.lower()
            if key:
                by_target.setdefault(key, []).append(meta)
    return by_target, counts


def _extract_job_outcomes(
    session: Session, team_id: int
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Read per-target probe outcomes from the most recent non-discovery jobs."""
    recent_jobs = session.exec(
        select(CbomCollectionJob)
        .where(
            CbomCollectionJob.team_id == team_id,
            CbomCollectionJob.kind.in_(("test_connection", "collect")),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectionJob.id.desc())  # type: ignore[union-attr]
        .limit(40)
    ).all()
    by_target: dict[str, dict[str, Any]] = {}
    failed_list: list[dict[str, Any]] = []
    seen_failed: set[tuple[str, str]] = set()

    for job in recent_jobs:
        res = job.result if isinstance(job.result, dict) else {}
        entries = res.get("targets") or res.get("outcomes") or []
        if not isinstance(entries, list):
            continue
        ts = iso_z(job.finished_at or job.created_at)
        for item in entries:
            if not isinstance(item, dict):
                continue
            raw_t = str(item.get("target") or item.get("address") or "").strip()
            if not raw_t:
                continue
            key = _clean_ip(raw_t) or raw_t.lower()
            status = str(item.get("status") or "").lower()
            err = str(item.get("error") or item.get("detail") or "").strip() or None
            if key not in by_target and status:
                by_target[key] = {"status": status, "error": err, "job_kind": job.kind, "at": ts}
            if status in _FAILURE_STATUSES:
                fk = (key, status)
                if fk not in seen_failed and len(failed_list) < 500:
                    seen_failed.add(fk)
                    failed_list.append({
                        "ip": _clean_ip(raw_t) or raw_t,
                        "subnet": _subnet_24(_clean_ip(raw_t)),
                        "status": status,
                        "reason": err or _UNREACHABLE_REASONS.get(status, status),
                        "source": f"{job.kind} job #{job.id}",
                        "seen_at": ts,
                    })
    return by_target, failed_list


def _classify_host_readiness(
    rec: dict[str, Any],
    matched_sources: list[dict[str, Any]],
    probe: dict[str, Any] | None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Compute (scan_status, scan_blockers, primary_source) for one discovered host."""
    fam = rec["os_family"]
    services = rec["services"]
    ports = rec["ports"]
    net_collected = bool(rec["network_cbom_collected"])
    blockers: list[str] = []

    has_ssh = rec["ssh"] or "ssh" in services or 22 in ports or fam in ("linux", "mixed")
    has_win = fam in ("windows", "mixed") or rec["winrm_https"] or rec["rdp"] or 3389 in ports or 5986 in ports
    has_db = bool(rec["databases"]) or "database" in services
    has_k8s = "kubernetes" in services or 6443 in ports
    has_ldap = "ldap" in services or bool(ports & {389, 636, 3268, 3269})

    def _find_src(kinds: tuple[str, ...]) -> dict[str, Any] | None:
        for m in matched_sources:
            if m["kind"] in kinds:
                return m
        return None

    primary_src = matched_sources[0] if matched_sources else None
    authenticated_ready = False

    if has_ssh:
        s_lin = _find_src(("linux_servers", "host_agent"))
        if s_lin:
            primary_src = s_lin
            st = s_lin["last_test_status"]
            if not s_lin["enabled"]:
                blockers.append(
                    f"SSH (22) open; assigned to '{s_lin['name']}' (disabled until read-only SSH key/login is authorized)"
                )
            elif st in ("passed", "ok"):
                authenticated_ready = True
            elif st == "pending":
                blockers.append(f"SSH (22) open; connection test on '{s_lin['name']}' is pending scan node pickup")
            elif st in ("failed", "error"):
                detail = f": {s_lin['last_test_summary']}" if s_lin.get("last_test_summary") else ""
                blockers.append(f"SSH (22) login test failed on '{s_lin['name']}'{detail}")
            else:
                blockers.append(f"SSH (22) open; '{s_lin['name']}' has not passed connection test yet")
        else:
            blockers.append("SSH (22) open; no read-only Linux SSH credential configured")

    if has_win:
        s_win = _find_src(("windows_servers", "active_directory"))
        if s_win:
            primary_src = primary_src or s_win
        if not rec["winrm_https"]:
            blockers.append("RDP (3389) open, but WinRM HTTPS (5986) did not answer; enable WinRM 5986 + CA cert for Windows CBOM")
        if not s_win:
            blockers.append("No read-only Windows credential configured")
        elif not s_win["enabled"]:
            blockers.append(f"Assigned to '{s_win['name']}' (disabled)")
        elif s_win["last_test_status"] in ("passed", "ok") and rec["winrm_https"]:
            authenticated_ready = True
        elif s_win["last_test_status"] in ("failed", "error"):
            blockers.append(f"Windows WinRM test failed on '{s_win['name']}'")

    if has_db:
        s_db = _find_src(("database",))
        engines = ", ".join(sorted(rec["databases"])) or "database"
        if not s_db:
            blockers.append(f"Database port open ({engines}); no read-only database login configured")
        elif s_db["last_test_status"] in ("passed", "ok") and s_db["enabled"]:
            authenticated_ready = True
        else:
            blockers.append(f"Database source '{s_db['name']}' not validated yet ({s_db['last_test_status']})")

    if has_k8s:
        s_k8s = _find_src(("kubernetes",))
        if not s_k8s:
            blockers.append("Kubernetes API (6443) open; no read-only kubeconfig configured")
        elif s_k8s["last_test_status"] in ("passed", "ok") and s_k8s["enabled"]:
            authenticated_ready = True
        else:
            blockers.append(f"Kubernetes source '{s_k8s['name']}' not validated yet ({s_k8s['last_test_status']})")

    if has_ldap:
        s_ad = _find_src(("active_directory",))
        if not s_ad:
            blockers.append("LDAP/LDAPS open; no read-only Active Directory bind configured")
        elif s_ad["last_test_status"] in ("passed", "ok") and s_ad["enabled"]:
            authenticated_ready = True

    if probe and probe.get("status") in _FAILURE_STATUSES:
        reason = probe.get("error") or _UNREACHABLE_REASONS.get(probe["status"], probe["status"])
        msg = f"Last probe ({probe['status']}): {reason}"
        if msg not in blockers:
            blockers.insert(0, msg)

    if authenticated_ready and not blockers:
        return "scannable", [], primary_src
    if net_collected:
        if not blockers:
            return "network_only", ["Network TLS/SSH/Certificate CBOM collected (no OS login required for TLS/SSH)"], primary_src
        return "network_only", blockers, primary_src
    if not blockers:
        blockers.append("Network port answered (discovered); queued for TLS/SSH certificate CBOM collection")
    return "not_scannable", blockers, primary_src


def build_discovered_inventory(session: Session, team_id: int) -> dict[str, Any]:
    now = utcnow()
    rows = session.exec(
        select(CbomCollectedAsset)
        .where(
            CbomCollectedAsset.team_id == team_id,
            CbomCollectedAsset.asset_type.in_(_INVENTORY_ASSET_TYPES),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectedAsset.id.desc())  # type: ignore[union-attr]
        .limit(50_000)
    ).all()

    cov_rows = session.exec(
        select(CbomCollectedAsset)
        .where(
            CbomCollectedAsset.team_id == team_id,
            CbomCollectedAsset.asset_type == "coverage",
        )
        .order_by(CbomCollectedAsset.id.desc())  # type: ignore[union-attr]
        .limit(2_000)
    ).all()

    nodes = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
    configured_sources = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)).all()
    sources_by_target, source_kind_counts = _index_configured_sources(configured_sources)
    job_outcomes, failed_outcomes = _extract_job_outcomes(session, team_id)

    # Latest discovery sweep progress
    latest_disc = session.exec(
        select(CbomCollectionJob)
        .where(CbomCollectionJob.team_id == team_id, CbomCollectionJob.kind == "discovery")
        .order_by(CbomCollectionJob.id.desc())  # type: ignore[union-attr]
        .limit(5)
    ).all()
    discovery_status: dict[str, Any] | None = None
    for dj in latest_disc:
        prog = (dj.result or {}).get("progress") if isinstance(dj.result, dict) else None
        if prog or dj.status in ("claimed", "pending", "success"):
            done = int((prog or {}).get("done") or 0)
            total = int((prog or {}).get("total") or 0)
            cidrs = [
                str(r.get("cidr"))
                for r in ((dj.params or {}).get("ranges") or [])
                if isinstance(r, dict) and r.get("cidr")
            ]
            # Prefer a job that already has progress over an empty queued duplicate
            if discovery_status is None or (done > 0 and discovery_status["done"] == 0):
                discovery_status = {
                    "job_id": dj.id,
                    "status": dj.status,
                    "done": done,
                    "total": total,
                    "remaining": max(total - done, 0) if total else 0,
                    "pct": round(100.0 * done / total, 1) if total > 0 else 0.0,
                    "updated_at": (prog or {}).get("at") or iso_z(dj.finished_at or dj.created_at),
                    "cidrs": cidrs,
                }
            if done > 0:
                break

    node_list: list[dict[str, Any]] = []
    nodes_online = 0
    for n in nodes:
        online = _node_online(n, now)
        if online:
            nodes_online += 1
        caps = n.capabilities if isinstance(n.capabilities, dict) else {}
        node_list.append({
            "id": n.id,
            "name": n.name,
            "hostname": n.hostname,
            "status": "online" if online else "offline",
            "source_ips": list(n.source_ips or []),
            "last_heartbeat_at": iso_z(n.last_heartbeat_at),
            "last_error": n.last_node_error,
            "local_subnets": list(caps.get("local_subnets") or []),
        })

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
                "network_cbom_collected": False,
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
                rec["network_cbom_collected"] = True
                if port:
                    rec["ports"].add(port)

        elif atype in ("tls_endpoint", "load_balancer_tls", "database_tls"):
            tls_seen.add(row.location or str(row.id))
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["services"].add("tls")
                rec["network_cbom_collected"] = True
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
                ver = facts.get("negotiated_version") or facts.get("protocol") or row.protocol
                if ver:
                    rec["tls_versions"].add(str(ver))

        elif atype == "certificate":
            fp = str(facts.get("fingerprint_sha256") or row.location or row.id)
            if fp not in certs_seen:
                certs_seen[fp] = {
                    "target": ip or row.target,
                    "location": row.location,
                    "subject": str(facts.get("subject") or row.name or ""),
                    "issuer": str(facts.get("issuer") or ""),
                    "algorithm": row.algorithm or facts.get("key_alg"),
                    "key_size": row.key_size or facts.get("key_size"),
                    "not_after": str(facts.get("not_after") or "") or None,
                    "self_signed": bool(facts.get("self_signed")),
                }
            rec = ensure_host(ip, hostname, "X.509 Certificate", row.created_at)
            if rec is not None:
                rec["certificates"].add(fp)
                rec["network_cbom_collected"] = True
                if port:
                    rec["ports"].add(port)
                    if port in (389, 636, 3268, 3269):
                        rec["services"].add("ldap")
                    elif port == 3389:
                        rec["rdp"] = True
                        rec["services"].add("rdp")
                    else:
                        rec["services"].add("tls")

        elif atype == "ike_endpoint":
            ike_seen.add(row.location or row.target or str(row.id))
            rec = ensure_host(ip, hostname, "IKE/VPN", row.created_at)
            if rec is not None:
                rec["ike"] = True
                rec["services"].add("ike")
                rec["network_cbom_collected"] = True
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
                    "scan_status": "scannable",
                    "reason": "Public OIDC/SAML metadata reachable & collected (signing keys & certificates)",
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
                "scan_status": "scannable",
                "reason": "Collected via cloud read-only API",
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

    # Unreachable / silent addresses from coverage rows + failed job outcomes
    unreachable_hosts: list[dict[str, Any]] = list(failed_outcomes)
    seen_unreach: set[str] = {u["ip"] for u in unreachable_hosts}
    for crow in cov_rows:
        cip = _clean_ip(crow.target)
        if not cip or cip in hosts or cip in seen_unreach:
            continue
        facts = crow.facts if isinstance(crow.facts, dict) else {}
        status = str(facts.get("status") or facts.get("reason") or "unreachable").lower()
        detail = str(facts.get("detail") or facts.get("message") or crow.name or _UNREACHABLE_REASONS.get(status, "Did not answer on listed ports"))
        seen_unreach.add(cip)
        if len(unreachable_hosts) < 500:
            unreachable_hosts.append({
                "ip": cip,
                "subnet": _subnet_24(cip),
                "status": status,
                "reason": detail,
                "source": "Network sweep coverage",
                "seen_at": iso_z(crow.created_at),
            })

    # Finalize host list & compute summary + chart series
    host_list: list[dict[str, Any]] = []
    os_counts = {"linux": 0, "windows": 0, "mixed": 0, "network": 0}
    subnet_map: dict[str, dict[str, int]] = {}
    service_counts: dict[str, int] = {}
    db_hosts_count = 0
    named_hosts = 0
    winrm_ready = 0
    rdp_only = 0
    scannable_hosts = 0
    network_only_hosts = 0
    not_scannable_hosts = 0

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

        matched_sources: list[dict[str, Any]] = []
        if rec["ip"] and rec["ip"] in sources_by_target:
            matched_sources.extend(sources_by_target[rec["ip"]])
        if rec["hostname"] and rec["hostname"].lower() in sources_by_target:
            for ms in sources_by_target[rec["hostname"].lower()]:
                if ms not in matched_sources:
                    matched_sources.append(ms)
        probe = (
            job_outcomes.get(rec["ip"]) if rec["ip"] else None
        ) or (
            job_outcomes.get(rec["hostname"].lower()) if rec["hostname"] else None
        )
        scan_status, scan_blockers, primary_src = _classify_host_readiness(rec, matched_sources, probe)
        if scan_status == "scannable":
            scannable_hosts += 1
        elif scan_status == "network_only":
            network_only_hosts += 1
        else:
            not_scannable_hosts += 1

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
            "network_cbom_collected": rec["network_cbom_collected"],
            "scan_status": scan_status,
            "scan_blockers": scan_blockers,
            "configured_source": primary_src,
            "last_probe_status": probe["status"] if probe else None,
            "last_probe_error": probe["error"] if probe else None,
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
        "nodes_online": nodes_online,
        "nodes_offline": len(nodes) - nodes_online,
        "configured_sources": len(configured_sources),
        "scannable_hosts": scannable_hosts,
        "network_only_hosts": network_only_hosts,
        "not_scannable_hosts": not_scannable_hosts,
        "unreachable_hosts": len(seen_unreach),
        "discovery_done": discovery_status["done"] if discovery_status else 0,
        "discovery_total": discovery_status["total"] if discovery_status else 0,
        "source_kind_counts": source_kind_counts,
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
        "nodes": node_list,
        "discovery_status": discovery_status,
        "charts": {
            "by_category": [c for c in by_category if c["count"] > 0] or by_category[:4],
            "by_os": [o for o in by_os if o["value"] > 0],
            "by_subnet": by_subnet,
            "by_service": by_service,
        },
        "hosts": host_list,
        "unreachable_hosts": unreachable_hosts,
        "certificates": list(certs_seen.values())[:200],
        "identity_and_cloud": [*idps_seen.values(), *cloud_items[:50]],
    }
