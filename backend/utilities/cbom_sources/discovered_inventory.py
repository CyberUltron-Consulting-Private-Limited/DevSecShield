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
    "k8s_certificate",
    "iam_certificate",
    "cloud_ca",
    "k8s_tls_secret",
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
    """Read per-target probe outcomes from the most recent non-discovery jobs (targets, outcomes, AND test samples)."""
    recent_jobs = session.exec(
        select(CbomCollectionJob)
        .where(
            CbomCollectionJob.team_id == team_id,
            CbomCollectionJob.kind.in_(("test_connection", "collect")),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectionJob.id.desc())  # type: ignore[union-attr]
        .limit(80)
    ).all()
    by_target: dict[str, dict[str, Any]] = {}
    failed_list: list[dict[str, Any]] = []
    seen_failed: set[tuple[str, str]] = set()

    for job in recent_jobs:
        res = job.result if isinstance(job.result, dict) else {}
        entries: list[Any] = []
        for field in ("samples", "targets", "outcomes"):
            val = res.get(field)
            if isinstance(val, list):
                entries.extend(val)
        if not entries:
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
            err = str(item.get("note") or item.get("error") or item.get("detail") or "").strip() or None
            if key not in by_target and status:
                by_target[key] = {
                    "status": status,
                    "error": err,
                    "reachable": item.get("reachable"),
                    "login": item.get("login"),
                    "job_kind": job.kind,
                    "job_id": job.id,
                    "at": ts,
                }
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


def _endpoint_key(ip: str | None, port: int | None, fallback: str | None) -> str:
    """Canonical deduplication key for TLS/SSH/IKE/K8s endpoints across repeated sweeps and runs."""
    if ip and port:
        return f"{ip}:{port}"
    return (fallback or ip or "").strip().lower()


def build_discovered_inventory(session: Session, team_id: int) -> dict[str, Any]:
    now = utcnow()
    rows = session.exec(
        select(CbomCollectedAsset)
        .where(
            CbomCollectedAsset.team_id == team_id,
            CbomCollectedAsset.asset_type.in_(_INVENTORY_ASSET_TYPES),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectedAsset.id.asc())  # type: ignore[union-attr]
        .limit(250_000)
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

    # Latest discovery sweep progress + all active running / pending jobs summary
    open_jobs = session.exec(
        select(CbomCollectionJob)
        .where(
            CbomCollectionJob.team_id == team_id,
            CbomCollectionJob.status.in_(("claimed", "pending")),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectionJob.id.asc())  # type: ignore[union-attr]
        .limit(200)
    ).all()
    active_jobs: list[dict[str, Any]] = []
    pending_counts: dict[str, int] = {}
    for oj in open_jobs:
        if oj.status == "claimed":
            prog = (oj.result or {}).get("progress") if isinstance(oj.result, dict) else None
            done = int((prog or {}).get("done") or 0)
            total = int((prog or {}).get("total") or 0)
            cidrs = [
                str(r.get("cidr"))
                for r in ((oj.params or {}).get("ranges") or [])
                if isinstance(r, dict) and r.get("cidr")
            ]
            label = ", ".join(cidrs[:4]) if cidrs else str((oj.params or {}).get("source_name") or f"source #{oj.source_id or oj.id}")
            active_jobs.append({
                "job_id": oj.id,
                "kind": oj.kind,
                "status": oj.status,
                "label": label,
                "done": done,
                "total": total,
                "remaining": max(total - done, 0) if total else 0,
                "pct": round(100.0 * done / total, 1) if total > 0 else 0.0,
                "updated_at": (prog or {}).get("at") or iso_z(oj.claimed_at or oj.created_at),
            })
        else:
            pending_counts[oj.kind] = pending_counts.get(oj.kind, 0) + 1

    latest_disc = session.exec(
        select(CbomCollectionJob)
        .where(
            CbomCollectionJob.team_id == team_id,
            CbomCollectionJob.kind == "discovery",
            CbomCollectionJob.status.in_(("claimed", "pending", "success")),  # type: ignore[attr-defined]
        )
        .order_by(CbomCollectionJob.id.desc())  # type: ignore[union-attr]
        .limit(1)
    ).all()
    discovery_status: dict[str, Any] | None = None
    for dj in latest_disc:
        # The newest live or finished sweep wins. Expired and cancelled jobs are not
        # in this query, so a leftover progress counter cannot become the banner.
        result = dj.result if isinstance(dj.result, dict) else {}
        prog = result.get("progress") if isinstance(result.get("progress"), dict) else None
        counts = result.get("counts") if isinstance(result.get("counts"), dict) else None
        if prog:
            done = int(prog.get("done") or 0)
            total = int(prog.get("total") or 0)
            updated = prog.get("at")
        elif dj.status == "success" and counts:
            done = int(counts.get("total") or 0)
            total = done
            updated = None
        else:
            done, total, updated = 0, 0, None
        cidrs = [
            str(r.get("cidr"))
            for r in ((dj.params or {}).get("ranges") or [])
            if isinstance(r, dict) and r.get("cidr")
        ]
        discovery_status = {
            "job_id": dj.id,
            "status": dj.status,
            "done": done,
            "total": total,
            "remaining": max(total - done, 0) if total else 0,
            "pct": round(100.0 * done / total, 1) if total > 0 else 0.0,
            "updated_at": updated or iso_z(dj.finished_at or dj.created_at),
            "cidrs": cidrs,
        }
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
    hostname_to_key: dict[str, str] = {}
    certs_seen: dict[str, dict[str, Any]] = {}
    tls_seen: set[str] = set()
    ssh_seen: set[str] = set()
    ike_seen: set[str] = set()
    k8s_seen: set[str] = set()
    idps_seen: dict[str, dict[str, Any]] = {}
    signing_keys_seen: set[str] = set()
    cloud_items: list[dict[str, Any]] = []

    def _merge_records(dst: dict[str, Any], src: dict[str, Any]) -> None:
        if src["hostname"] and not dst["hostname"]:
            dst["hostname"] = src["hostname"]
        if src["os_family"] != "network" and dst["os_family"] == "network":
            dst["os_family"] = src["os_family"]
        if src["os_name"] and not dst["os_name"]:
            dst["os_name"] = src["os_name"]
        dst["ports"] |= src["ports"]
        dst["services"] |= src["services"]
        dst["databases"] |= src["databases"]
        dst["tls_versions"] |= src["tls_versions"]
        dst["certificates"] |= src["certificates"]
        dst["sources"] |= src["sources"]
        dst["ssh"] = dst["ssh"] or src["ssh"]
        dst["winrm_https"] = dst["winrm_https"] or src["winrm_https"]
        dst["rdp"] = dst["rdp"] or src["rdp"]
        dst["ike"] = dst["ike"] or src["ike"]
        dst["network_cbom_collected"] = dst["network_cbom_collected"] or src["network_cbom_collected"]
        if src["last_seen_at"] and (not dst["last_seen_at"] or src["last_seen_at"] > dst["last_seen_at"]):
            dst["last_seen_at"] = src["last_seen_at"]

    def ensure_host(ip: str | None, hostname: str | None, source_tag: str, seen_at: Any) -> dict[str, Any] | None:
        host_norm = (hostname or "").strip().rstrip(".").lower() or None
        ip_norm = (ip or "").strip() or None
        if not ip_norm and not host_norm:
            return None

        # Deduplicate ONLY hostname-only records into IP records (never merge two distinct IPs sharing a PTR/LB hostname)
        rec: dict[str, Any] | None = None
        if ip_norm and ip_norm in hosts:
            rec = hosts[ip_norm]
            if host_norm and host_norm in hostname_to_key:
                old_key = hostname_to_key[host_norm]
                old_candidate = hosts.get(old_key)
                if old_key != ip_norm and old_candidate is not None and not old_candidate["ip"]:
                    hosts.pop(old_key, None)
                    _merge_records(rec, old_candidate)
                    hostname_to_key[host_norm] = ip_norm
        elif host_norm and host_norm in hostname_to_key:
            existing_key = hostname_to_key[host_norm]
            existing = hosts.get(existing_key)
            if existing is not None:
                if not ip_norm:
                    rec = existing
                elif not existing["ip"]:
                    # Upgrade hostname-only row to canonical IP key
                    hosts.pop(existing_key, None)
                    existing["key"] = ip_norm
                    existing["ip"] = ip_norm
                    existing["subnet"] = _subnet_24(ip_norm)
                    hosts[ip_norm] = existing
                    hostname_to_key[host_norm] = ip_norm
                    rec = existing

        if rec is None:
            key = ip_norm or host_norm or ""
            rec = {
                "key": key,
                "ip": ip_norm,
                "hostname": hostname.strip().rstrip(".") if hostname else None,
                "subnet": _subnet_24(ip_norm),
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
            rec["hostname"] = hostname.strip().rstrip(".")
        if host_norm:
            hostname_to_key[host_norm] = rec["key"]
        seen_iso = iso_z(seen_at)
        if seen_iso and (not rec["last_seen_at"] or seen_iso > rec["last_seen_at"]):
            rec["last_seen_at"] = seen_iso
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
                k8s_seen.add(_endpoint_key(ip, 6443, row.location))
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
            ssh_seen.add(_endpoint_key(ip, port or 22, row.location or row.target or str(row.id)))
            rec = ensure_host(ip, hostname, "Network TLS/SSH", row.created_at)
            if rec is not None:
                rec["ssh"] = True
                rec["services"].add("ssh")
                rec["network_cbom_collected"] = True
                if port:
                    rec["ports"].add(port)

        elif atype in ("tls_endpoint", "load_balancer_tls", "database_tls"):
            tls_seen.add(_endpoint_key(ip, port, row.location or str(row.id)))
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

        elif atype in ("certificate", "k8s_certificate", "iam_certificate", "cloud_ca", "k8s_tls_secret"):
            raw_fp = str(facts.get("fingerprint_sha256") or "").strip().lower()
            subj = str(facts.get("subject") or row.name or "").strip()
            iss = str(facts.get("issuer") or "").strip()
            na = str(facts.get("not_after") or "").strip()
            fp = raw_fp or f"{subj.lower()}|{iss.lower()}|{na}|{(row.location or '').strip().lower()}" or str(row.id)
            if fp not in certs_seen:
                certs_seen[fp] = {
                    "target": ip or row.target,
                    "location": row.location,
                    "subject": subj,
                    "issuer": iss,
                    "algorithm": row.algorithm or facts.get("key_alg"),
                    "key_size": row.key_size or facts.get("key_size"),
                    "not_after": na or None,
                    "self_signed": bool(facts.get("self_signed")),
                }
            # CT log certificates carry public hostnames (not internal IPs); keep them in certificates without inflating IP host table
            if ip:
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
            ike_seen.add(_endpoint_key(ip, port or 500, row.location or row.target or str(row.id)))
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

    # Unreachable / silent addresses from failed job outcomes + coverage rows
    # Keep specific probe failures (auth_failed / refused / timeout / error) FIRST before generic silent IPs
    unreachable_hosts: list[dict[str, Any]] = list(failed_outcomes)
    seen_unreach: set[str] = {f"{u['ip']}:{u['status']}" for u in unreachable_hosts}
    unreach_ips: set[str] = {u["ip"] for u in unreachable_hosts}
    for crow in cov_rows:
        cip = _clean_ip(crow.target)
        if not cip or cip in unreach_ips:
            continue
        facts = crow.facts if isinstance(crow.facts, dict) else {}
        status = str(facts.get("status") or facts.get("reason") or "unreachable").lower()
        # Keep silent/no-answer rows only for hosts that never answered; keep real error/timeout coverage even for live hosts
        if status == "unreachable" and cip in hosts:
            continue
        detail = str(facts.get("detail") or facts.get("message") or crow.name or _UNREACHABLE_REASONS.get(status, "Did not answer on listed ports"))
        uk = f"{cip}:{status}"
        if uk in seen_unreach:
            continue
        seen_unreach.add(uk)
        unreach_ips.add(cip)
        if len(unreachable_hosts) < 500:
            unreachable_hosts.append({
                "ip": cip,
                "subnet": _subnet_24(cip),
                "status": status,
                "reason": detail,
                "source": "Network sweep coverage",
                "seen_at": iso_z(crow.created_at),
            })

    _PRIORITY = {"auth_failed": 0, "mfa_required": 1, "host_key_changed": 2, "identity_unverified": 3,
                 "refused": 4, "timeout": 5, "no_route": 6, "error": 7, "failed": 8, "unreachable": 9}
    unreachable_hosts.sort(key=lambda u: (_PRIORITY.get(u["status"], 8), u["subnet"], u["ip"]))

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
        "unreachable_hosts": len(unreach_ips),
        "discovery_done": discovery_status["done"] if discovery_status else 0,
        "discovery_total": discovery_status["total"] if discovery_status else 0,
        "source_kind_counts": source_kind_counts,
        "pending_jobs": pending_counts,
    }

    # Build a crisp Non-Reachability & Blocker Breakdown so every failure vector is immediately visible on the dashboard
    breakdown_counts: dict[str, dict[str, Any]] = {}

    def _bump(code: str, label: str, category: str, detail: str, n: int = 1) -> None:
        if n <= 0:
            return
        entry = breakdown_counts.get(code)
        if entry is None:
            breakdown_counts[code] = {"code": code, "label": label, "category": category, "detail": detail, "count": n}
        else:
            entry["count"] += n

    for h in host_list:
        ps = h.get("last_probe_status")
        if ps == "auth_failed":
            _bump("auth_failed", "SSH / Login authentication failed", "auth", "Host reachable on TCP, but scan-node login/key was refused")
        elif ps == "timeout":
            _bump("probe_timeout", "Connection test timed out", "network", "No answer during active connection test probe")
        elif ps == "refused":
            _bump("probe_refused", "Connection refused / banner closed", "network", "Target closed connection before banner or handshake completed")
        elif ps in _FAILURE_STATUSES:
            _bump(f"probe_{ps}", f"Probe error: {ps}", "network", h.get("last_probe_error") or _UNREACHABLE_REASONS.get(ps, ps))

        if h["scan_status"] != "scannable":
            if h["os_family"] in ("linux", "mixed"):
                _bump("linux_no_ssh_auth", "Linux SSH: key/login not authorized", "credential", "Port 22 open; authorize scan-node SSH public key or read-only user")
            if h["os_family"] in ("windows", "mixed") and not h["winrm_https"]:
                _bump("windows_no_winrm", "Windows: WinRM HTTPS (5986) closed (RDP only)", "protocol", "Only RDP 3389 answered; enable WinRM HTTPS 5986 + enterprise CA cert")
            if h["os_family"] in ("windows", "mixed"):
                _bump("windows_no_cred", "Windows: no read-only login saved", "credential", "Provide read-only Windows service account or ARCON PAM vault path")
            if h["databases"]:
                _bump("db_no_cred", "Databases: read-only DB login missing", "credential", "DB port open (SQL Server/Postgres/MySQL/Redis/Oracle); read-only login needed")
            if "kubernetes" in h["services"]:
                _bump("k8s_no_kubeconfig", "Kubernetes: read-only kubeconfig missing", "credential", "Port 6443 open; upload read-only kubeconfig to inspect cluster secrets/TLS")
            if "ldap" in h["services"]:
                _bump("ad_no_bind", "Active Directory: read-only LDAPS bind missing", "credential", "LDAPS 636 / LDAP 389 open; add read-only AD bind account + CA cert")
            if h["scan_status"] == "not_scannable" and h["os_family"] == "network" and not h["databases"] and "kubernetes" not in h["services"] and "ldap" not in h["services"]:
                _bump("tls_probe_pending", "HTTPS / Network: TLS handshake probe pending", "network", "Port answered during sweep; queued for passwordless TLS/certificate probe")

    for u in unreachable_hosts:
        st = u["status"]
        if st == "unreachable":
            _bump("silent_no_answer", "Silent / Filtered / No answer", "network", "Did not answer on any listed TCP/UDP port (firewall drop, down, or unassigned)")
        elif st == "refused":
            _bump("net_refused", "TCP / SSH banner refused", "network", "Remote host closed the socket before completing handshake")
        elif st == "timeout":
            _bump("net_timeout", "Handshake / Port timeout", "network", "Connection timed out while probing target")
        elif st not in ("auth_failed",):
            _bump(f"unreach_{st}", f"Unreachable ({st})", "network", _UNREACHABLE_REASONS.get(st, st))

    non_reachability_breakdown = sorted(breakdown_counts.values(), key=lambda x: (-x["count"], x["label"]))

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
        "active_jobs": active_jobs,
        "pending_jobs": pending_counts,
        "non_reachability_breakdown": non_reachability_breakdown,
        "charts": {
            "by_category": [c for c in by_category if c["count"] > 0] or by_category[:4],
            "by_os": [o for o in by_os if o["value"] > 0],
            "by_subnet": by_subnet,
            "by_service": by_service,
        },
        "hosts": host_list,
        "unreachable_hosts": unreachable_hosts,
        "certificates": list(certs_seen.values())[:2_000],
        "identity_and_cloud": [*idps_seen.values(), *cloud_items[:200]],
    }


_ENGINE_LABEL_TO_KEY = {
    "SQL Server": ("mssql", 1433),
    "Oracle": ("oracle", 1521),
    "MySQL": ("mysql", 3306),
    "PostgreSQL": ("postgres", 5432),
    "Redis": ("redis", 6379),
    "MongoDB": ("mongodb", 27017),
}


def _unique_source_name(session: Session, team_id: int, base: str) -> str:
    clean = base.strip()[:60]
    taken = {
        str(n).lower()
        for n in session.exec(select(CbomCollectionSource.name).where(CbomCollectionSource.team_id == team_id)).all()
    }
    if clean.lower() not in taken:
        return clean
    for i in range(2, 500):
        cand = f"{clean[:55]}-{i}"
        if cand.lower() not in taken:
            return cand
    return f"{clean[:50]}-{int(utcnow().timestamp()) % 10000}"


def sync_discovered_draft_sources(
    session: Session, team_id: int, user_id: int, now: _dt.datetime
) -> dict[str, Any]:
    """Create or refresh disabled draft connections for every discovered asset category (Linux, Windows, AD,
    Databases, Kubernetes) plus active /24 network_range sources so every asset type shows on its own tab with
    exact reachability / blocker status without ever billing unconfigured drafts."""
    inv = build_discovered_inventory(session, team_id)
    hosts = inv["hosts"]

    nodes = [
        n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
        if (n.mode or "agentless") != "agent" and n.enrolled_at is not None
    ]
    online_nodes = [n for n in nodes if _node_online(n, now)]
    primary_node = (online_nodes or nodes)[0] if (online_nodes or nodes) else None

    existing = session.exec(
        select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)
    ).all()
    by_kind: dict[str, list[CbomCollectionSource]] = {}
    for s in existing:
        by_kind.setdefault(s.kind, []).append(s)

    created: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []

    if primary_node is None:
        return {"created": created, "updated": updated, "active_subnets": [], "inventory": inv}

    # 1. Linux discovered drafts (chunked by 1,000 targets so >1,000 hosts are never dropped; deduplicated)
    linux_ips = sorted({h["ip"] for h in hosts if h["os_family"] in ("linux", "mixed") and h.get("ip")})
    if linux_ips:
        existing_lin = [s for s in by_kind.get("linux_servers", []) if "discovered" in s.name.lower()]
        chunks = [linux_ips[i:i + 1000] for i in range(0, len(linux_ips), 1000)]
        for idx, chunk in enumerate(chunks):
            if idx < len(existing_lin):
                src = existing_lin[idx]
                cfg = dict(src.config or {})
                if cfg.get("targets") != chunk:
                    cfg["targets"] = chunk
                    src.config = cfg
                    src.last_updated = now
                    session.add(src)
                    updated.append({"id": src.id, "kind": "linux_servers", "name": src.name, "targets": len(chunk)})
            elif idx > 0 or not by_kind.get("linux_servers"):
                base_name = "Discovered Linux Servers" if idx == 0 else f"Discovered Linux Servers {idx + 1}"
                name = _unique_source_name(session, team_id, base_name)
                src = CbomCollectionSource(
                    team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                    kind="linux_servers", name=name, name_lower=name.lower(), node_id=primary_node.id,
                    enabled=False, secret_fields=[],
                    config={"targets": chunk, "port": 22, "login_user": "zs-cbom", "credential_type": "node_key",
                            "host_key_policy": "tofu", "tier": 1, "parallel": 8, "timeout_s": 300, "window": "network"},
                    last_test_status="never",
                    last_test_summary=f"{len(chunk)} Linux SSH host(s) discovered — authorize scan node SSH key to scan",
                    created_at=now, last_updated=now,
                )
                session.add(src)
                session.flush()
                created.append({"id": src.id, "kind": "linux_servers", "name": src.name, "targets": len(chunk)})

    # 2. Windows discovered drafts (chunked by 1,000 targets; disabled, pending WinRM 5986 + credentials)
    win_targets = sorted({
        (h.get("hostname") or h["ip"])
        for h in hosts
        if h["os_family"] in ("windows", "mixed") and (h.get("hostname") or h.get("ip"))
    })
    if win_targets:
        winrm_cnt = sum(1 for h in hosts if h["os_family"] in ("windows", "mixed") and h.get("winrm_https"))
        rdp_cnt = sum(1 for h in hosts if h["os_family"] in ("windows", "mixed") and not h.get("winrm_https"))
        existing_win = [s for s in by_kind.get("windows_servers", []) if "discovered" in s.name.lower()]
        w_chunks = [win_targets[i:i + 1000] for i in range(0, len(win_targets), 1000)]
        for idx, win_chunk in enumerate(w_chunks):
            win_summary = (
                f"{len(win_chunk)} Windows host(s) discovered ({winrm_cnt} WinRM 5986 ready, {rdp_cnt} RDP-only) — "
                "enable WinRM HTTPS 5986 & add read-only Windows credentials"
            )
            if idx < len(existing_win):
                src = existing_win[idx]
                cfg = dict(src.config or {})
                cfg["targets"] = win_chunk
                src.config = cfg
                if not src.enabled:
                    src.last_test_status = "failed"
                    src.last_test_summary = win_summary
                src.last_updated = now
                session.add(src)
                updated.append({"id": src.id, "kind": "windows_servers", "name": src.name, "targets": len(win_chunk)})
            elif idx > 0 or not by_kind.get("windows_servers"):
                base_name = "Discovered Windows Servers" if idx == 0 else f"Discovered Windows Servers {idx + 1}"
                name = _unique_source_name(session, team_id, base_name)
                src = CbomCollectionSource(
                    team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                    kind="windows_servers", name=name, name_lower=name.lower(), node_id=primary_node.id,
                    enabled=False, secret_fields=[],
                    config={"targets": win_chunk, "port": 5986, "login_user": "svc-zscbom", "credential_type": "password",
                            "host_key_policy": "tofu", "tier": 1, "parallel": 8, "timeout_s": 300, "window": "network"},
                    last_test_status="failed", last_test_at=now, last_test_summary=win_summary,
                    created_at=now, last_updated=now,
                )
                session.add(src)
                session.flush()
                created.append({"id": src.id, "kind": "windows_servers", "name": src.name, "targets": len(win_chunk)})

    # 3. Active Directory / LDAPS discovered draft
    ad_targets = sorted({
        (h.get("hostname") or h["ip"])
        for h in hosts
        if "ldap" in (h.get("services") or []) and (h.get("hostname") or h.get("ip"))
    })
    if ad_targets:
        ad_summary = (
            f"{len(ad_targets)} Active Directory / LDAPS endpoint(s) discovered — "
            "add read-only AD bind credentials & enterprise CA PEM"
        )
        existing_ad = next(
            (s for s in by_kind.get("active_directory", []) if "discovered" in s.name.lower()),
            None,
        )
        if existing_ad is not None:
            cfg = dict(existing_ad.config or {})
            cfg["targets"] = ad_targets[:100]
            existing_ad.config = cfg
            if not existing_ad.enabled:
                existing_ad.last_test_status = "failed"
                existing_ad.last_test_summary = ad_summary
            existing_ad.last_updated = now
            session.add(existing_ad)
            updated.append({"id": existing_ad.id, "kind": "active_directory", "name": existing_ad.name, "targets": len(ad_targets[:100])})
        elif not by_kind.get("active_directory"):
            name = _unique_source_name(session, team_id, "Discovered Active Directory")
            src = CbomCollectionSource(
                team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                kind="active_directory", name=name, name_lower=name.lower(), node_id=primary_node.id,
                enabled=False, secret_fields=[],
                config={"targets": ad_targets[:100], "port": 636, "login_user": "svc-zscbom", "credential_type": "password",
                        "host_key_policy": "tofu", "tier": 1, "parallel": 4, "timeout_s": 300, "window": "network"},
                last_test_status="failed", last_test_at=now, last_test_summary=ad_summary,
                created_at=now, last_updated=now,
            )
            session.add(src)
            session.flush()
            created.append({"id": src.id, "kind": "active_directory", "name": src.name, "targets": len(ad_targets[:100])})

    # 4. Discovered Databases (disabled draft per host+engine, deduplicated, up to 1,000)
    existing_db_keys = {
        (str((s.config or {}).get("host") or "").lower(), str((s.config or {}).get("engine") or "").lower())
        for s in by_kind.get("database", [])
    }
    db_created = 0
    for h in hosts:
        if db_created >= 1_000:
            break
        host_addr = h.get("ip") or h.get("hostname")
        if not host_addr:
            continue
        for label in h.get("databases") or []:
            mapped = _ENGINE_LABEL_TO_KEY.get(label)
            if not mapped:
                continue
            eng, default_port = mapped
            key = (host_addr.lower(), eng)
            if key in existing_db_keys:
                continue
            existing_db_keys.add(key)
            name = _unique_source_name(session, team_id, f"Discovered {label} {host_addr}")
            extra_hint = " & Oracle service name" if eng == "oracle" else ""
            summary_txt = f"Port {default_port} ({label}) open — add read-only database login{extra_hint} to scan"
            src = CbomCollectionSource(
                team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                kind="database", name=name, name_lower=name.lower(), node_id=primary_node.id,
                enabled=False, secret_fields=[],
                config={"engine": eng, "host": host_addr, "port": default_port, "login": "zs_cbom_ro",
                        "credential_type": "password", "require_tls": True,
                        "database_name": "ORCL" if eng == "oracle" else None},
                last_test_status="failed", last_test_at=now, last_test_summary=summary_txt,
                created_at=now, last_updated=now,
            )
            session.add(src)
            session.flush()
            created.append({"id": src.id, "kind": "database", "name": src.name, "host": host_addr, "engine": eng})
            db_created += 1

    # 5. Discovered Kubernetes API endpoints (disabled draft per host, deduplicated, up to 200)
    existing_k8s_urls = {
        str((s.config or {}).get("api_url") or "").lower().rstrip("/")
        for s in by_kind.get("kubernetes", [])
    }
    k8s_created = 0
    for h in hosts:
        if k8s_created >= 200:
            break
        if "kubernetes" not in (h.get("services") or []) and 6443 not in (h.get("ports") or []):
            continue
        host_addr = h.get("ip") or h.get("hostname")
        if not host_addr:
            continue
        api_url = f"https://{host_addr}:6443"
        if api_url.lower() in existing_k8s_urls:
            continue
        existing_k8s_urls.add(api_url.lower())
        name = _unique_source_name(session, team_id, f"Discovered K8s {host_addr}")
        src = CbomCollectionSource(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
            kind="kubernetes", name=name, name_lower=name.lower(), node_id=primary_node.id,
            enabled=False, secret_fields=[],
            config={"api_url": api_url, "credential_type": "kubeconfig", "tier": 1},
            last_test_status="failed", last_test_at=now,
            last_test_summary="Kubernetes API 6443 open — upload read-only kubeconfig to scan",
            created_at=now, last_updated=now,
        )
        session.add(src)
        session.flush()
        created.append({"id": src.id, "kind": "kubernetes", "name": src.name, "api_url": api_url})
        k8s_created += 1

    # 6. Active /24 network_range sources for passwordless TLS/Cert/SSH/DB-TLS/LDAPS/K8s-TLS/IKE probing
    existing_cidrs = {
        str((s.config or {}).get("cidr") or "").strip(): s
        for s in by_kind.get("network_range", [])
    }
    active_24_sources: list[CbomCollectionSource] = []
    seen_24: set[str] = set()
    for h in hosts:
        sub = h.get("subnet") or ""
        if not sub.endswith("/24") or sub in seen_24:
            continue
        seen_24.add(sub)
        if sub in existing_cidrs:
            active_24_sources.append(existing_cidrs[sub])
        else:
            name = _unique_source_name(session, team_id, f"discovered-{sub.replace('/', '-')}")
            src = CbomCollectionSource(
                team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                kind="network_range", name=name, name_lower=name.lower(), node_id=primary_node.id,
                enabled=True, secret_fields=[], config={"cidr": sub, "mode": "full"},
                last_test_status="never", created_at=now, last_updated=now,
            )
            session.add(src)
            session.flush()
            existing_cidrs[sub] = src
            active_24_sources.append(src)
            created.append({"id": src.id, "kind": "network_range", "name": src.name, "cidr": sub})

    return {
        "created": created,
        "updated": updated,
        "active_24_sources": active_24_sources,
        "primary_node": primary_node,
        "inventory": inv,
    }


# A reachability click asks the node to run at the hardware pace. These are not the saved
# team settings. The node spaces new connections 1/rate apart, and the operating system
# still refuses what it cannot open. No password is invented for a host that has none.
_REACH_RATE = {
    "connections_per_second": 100_000,
    "parallel_per_server": 256,
    "handshakes_per_endpoint": 200,
}


def _prefix_len(cidr: object) -> int | None:
    try:
        return ipaddress.ip_network(str(cidr), strict=False).prefixlen
    except (TypeError, ValueError):
        return None


def _host_reachability_counts(inv: dict[str, Any]) -> dict[str, Any]:
    hosts = inv.get("hosts") or []
    reachable = 0
    blocked = 0
    for host in hosts:
        if host.get("ports"):
            reachable += 1
        if host.get("scan_status") != "scannable" and (host.get("scan_blockers") or []):
            blocked += 1
    reasons = [
        {"code": row.get("code"), "label": row.get("label"), "count": row.get("count")}
        for row in (inv.get("non_reachability_breakdown") or [])
        if isinstance(row, dict)
    ]
    return {
        "hosts_checked": len(hosts),
        "hosts_reachable": reachable,
        "hosts_credential_blocked": blocked,
        "reason_counts": reasons,
    }


def queue_all_asset_reachability_tests(
    session: Session, team_id: int, user_id: int, now: _dt.datetime
) -> dict[str, Any]:
    """One click rechecks every discovered host and queues the wide sweep again.

    1. Refreshes disabled draft sources. Drafts stay disabled, so a missing login is not billed.
    2. Queues a passwordless handshake collect on every active /24, including ranges that
       succeeded in the last 6 hours. A pending collect is replaced. A saved password is
       never invented: Windows, database, and Kubernetes drafts are not login-tested.
    3. Queues one discovery sweep per node. A range wider than /24 (the /16) is the sweep.
       When the team has only /24 ranges, those are the sweep.
    4. Queues a real login test only where a credential already exists (a secret, the node
       SSH key, a vault, or an SSH CA). The sample list covers every target on that source.
    """
    from backend.utilities.cbom_sources import jobs as J
    from backend.utilities.cbom_sources.settings import get_or_create_settings

    synced = sync_discovered_draft_sources(session, team_id, user_id, now)
    settings = get_or_create_settings(session, team_id)
    exclusions = J._snapshot_exclusions(settings)
    counts = _host_reachability_counts(synced.get("inventory") or {})

    network_jobs_queued: list[dict[str, Any]] = []
    discovery_jobs_queued: list[dict[str, Any]] = []
    if not settings.stop_all_network:
        for src in synced.get("active_24_sources") or []:
            if not src.enabled or src.node_id is None or src.id is None:
                continue
            J.cancel_open_jobs(
                session, src, now, reason="Replaced by a new reachability check", kinds=("collect",),
            )
            job = CbomCollectionJob(
                team_id=team_id, source_id=src.id, node_id=src.node_id, kind="collect",
                params={
                    "exclusions": exclusions, "conn_v": J.connection_version(src), "source_name": src.name,
                    "rate_limits": dict(_REACH_RATE),
                },
                source_version=src.row_version, weight_c=0, created_by_user_id=user_id, created_at=now,
            )
            session.add(job)
            session.flush()
            network_jobs_queued.append({"job_id": job.id, "source_id": src.id, "cidr": (src.config or {}).get("cidr")})

        wide: list[CbomCollectionSource] = []
        narrow: list[CbomCollectionSource] = []
        ranges = session.exec(
            select(CbomCollectionSource).where(
                CbomCollectionSource.team_id == team_id,
                CbomCollectionSource.kind == "network_range",
                CbomCollectionSource.enabled == True,  # noqa: E712
            )
        ).all()
        for src in ranges:
            if src.node_id is None or src.id is None:
                continue
            prefix = _prefix_len((src.config or {}).get("cidr"))
            if prefix is None:
                continue
            (wide if prefix < 24 else narrow).append(src)
        chosen = wide or narrow
        by_node: dict[int, list[CbomCollectionSource]] = {}
        for src in chosen:
            by_node.setdefault(int(src.node_id), []).append(src)
        for node_id, items in sorted(by_node.items()):
            job = CbomCollectionJob(
                team_id=team_id, node_id=node_id, kind="discovery", created_by_user_id=user_id, created_at=now,
                params={
                    "ranges": [
                        {"source_id": s.id, "cidr": (s.config or {}).get("cidr"),
                         "mode": (s.config or {}).get("mode", "full")}
                        for s in items
                    ],
                    "exclusions": exclusions,
                    "rate_limits": dict(_REACH_RATE),
                },
            )
            session.add(job)
            session.flush()
            discovery_jobs_queued.append({
                "job_id": job.id,
                "node_id": node_id,
                "ranges": [str((s.config or {}).get("cidr") or "") for s in items],
            })

    all_sources = session.exec(
        select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)
    ).all()
    source_tests_queued: list[dict[str, Any]] = []
    idp_source_ids: list[int] = []
    for src in all_sources:
        if src.kind == "idp" and src.enabled and src.id is not None:
            idp_source_ids.append(src.id)
            continue
        if src.kind == "network_range" or src.node_id is None or src.id is None:
            continue
        cfg = src.config if isinstance(src.config, dict) else {}
        is_node_key_linux = src.kind == "linux_servers" and cfg.get("credential_type") == "node_key"
        has_creds = bool(src.secret_fields) or cfg.get("credential_type") in ("node_key", "vault", "ssh_ca")
        if not (is_node_key_linux or (src.enabled and has_creds)):
            continue
        job = J.create_test_job(session, src, settings, user_id, now, max_samples=10_000)
        source_tests_queued.append({"job_id": job.id, "source_id": src.id, "kind": src.kind, "name": src.name})

    return {
        "draft_sources_created": len(synced["created"]),
        "draft_sources_updated": len(synced["updated"]),
        "created_by_kind": _count_by_kind(synced["created"]),
        "network_subnets_queued": len(network_jobs_queued),
        "network_jobs": network_jobs_queued[:20],
        "discovery_jobs_queued": len(discovery_jobs_queued),
        "discovery_jobs": discovery_jobs_queued,
        "server_tests_queued": len(source_tests_queued),
        "server_test_jobs": source_tests_queued,
        "idp_source_ids": idp_source_ids,
        **counts,
    }


def _count_by_kind(items: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        k = str(item.get("kind") or "other")
        out[k] = out.get(k, 0) + 1
    return out

