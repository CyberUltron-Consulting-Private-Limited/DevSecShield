"""Turn discovered hosts from Network sweeps, VMware vCenter, or Active Directory into scan-ready Server sources
and/or Fleet inventory targets without ever billing dead CIDR addresses.

Supports three discovery asset feeds on any completed job:
* Network discovery sweeps (``asset_type == "open_port"``) — groups open ports per IP, reads PTR hostname and
  ``os_guess`` / ``winrm_https`` / ``rdp`` / ``services``.
* VMware vCenter (``asset_type == "discovered_host"``, ``facts.source == "vcenter"``) — VM name, FQDN, IPs, guest OS.
* Active Directory (``asset_type == "discovered_host"``, ``facts.source == "active_directory"``) — FQDN, OS, domain.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlmodel import Session, select

from backend.new_models import CbomCollectedAsset, CbomCollectionJob, CbomCollectionSource, CbomScanNode
from backend.utilities.cbom_sources import targets as T
from backend.utilities.cbom_sources import vault_support as VAULT_SUPPORT
from backend.utilities.cbom_sources.common import audit, log
from backend.utilities.cbom_sources.crypto import encrypt_secrets
from backend.utilities.cbom_sources.kinds import (
    KINDS,
    MAX_PEM_BYTES,
    MAX_SECRET_BYTES,
    ServersConfig,
    VaultRef,
    WindowsServersConfig,
    credential_target_problem,
)

_DB_PORTS = frozenset({1433, 1521, 3306, 5432, 6379, 27017})


class PromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    dry_run: bool = False
    node_id: int | None = Field(default=None, ge=1)
    include_linux: bool = True
    include_windows: bool = True
    include_rdp_only_windows: bool = True
    linux_source_name: str | None = Field(default=None, max_length=100)
    windows_source_name: str | None = Field(default=None, max_length=100)
    linux_login_user: str = Field(default="zs-cbom", max_length=64)
    linux_port: int = Field(default=22, ge=1, le=65535)
    linux_tier: Literal[1, 2] = 1
    linux_credential_type: Literal["node_key", "vault", "ssh_ca"] = "node_key"
    linux_vault: VaultRef | None = None
    windows_login_user: str = Field(default="svc-zscbom", max_length=64)
    windows_port: int = Field(default=5986, ge=1, le=65535)
    windows_credential_type: Literal["vault", "password"] = "vault"
    windows_vault: VaultRef | None = None
    windows_password: str | None = Field(default=None, max_length=MAX_SECRET_BYTES)
    windows_ca_pem: str | None = Field(default=None, max_length=MAX_PEM_BYTES)
    window: Literal["network", "any"] = "network"
    sync_to_fleet: bool = False
    reconcile_fleet: bool = True


def _clean_ip(text: str | None) -> str | None:
    if not text:
        return None
    s = str(text).strip()
    if s.startswith("[") and "]:" in s:
        s = s[1:].split("]:", 1)[0]
    elif ":" in s and s.count(":") == 1:  # ipv4:port
        s = s.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return None


def _existing_targets(session: Session, team_id: int) -> dict[str, set[str]]:
    """Canonical targets already covered by Linux or Windows server sources (lowercased)."""
    covered: dict[str, set[str]] = {"linux_servers": set(), "windows_servers": set()}
    rows = session.exec(
        select(CbomCollectionSource).where(
            CbomCollectionSource.team_id == team_id,
            CbomCollectionSource.kind.in_(("linux_servers", "windows_servers")),  # type: ignore[attr-defined]
        )
    ).all()
    for src in rows:
        lines = (src.config or {}).get("targets") or []
        for line in lines:
            text = str(line or "").strip().lower()
            if text:
                covered[src.kind].add(text)
    return covered


def extract_discovered_hosts(session: Session, job: CbomCollectionJob) -> dict[str, Any]:
    """Read a job's ``open_port`` and ``discovered_host`` assets and return normalized host inventory."""
    assets = session.exec(
        select(CbomCollectedAsset).where(
            CbomCollectedAsset.team_id == job.team_id,
            CbomCollectedAsset.job_id == job.id,
            CbomCollectedAsset.attempt == job.attempts,
            CbomCollectedAsset.asset_type.in_(("open_port", "discovered_host")),  # type: ignore[attr-defined]
        )
    ).all()
    if not assets and job.attempts > 1:
        # Fallback if assets were ingested under an earlier attempt
        assets = session.exec(
            select(CbomCollectedAsset).where(
                CbomCollectedAsset.team_id == job.team_id,
                CbomCollectedAsset.job_id == job.id,
                CbomCollectedAsset.asset_type.in_(("open_port", "discovered_host")),  # type: ignore[attr-defined]
            )
        ).all()

    covered = _existing_targets(session, job.team_id)
    hosts: dict[str, dict[str, Any]] = {}
    feed = "network_discovery" if job.kind == "discovery" else "discovery"

    for row in assets:
        facts = row.facts if isinstance(row.facts, dict) else {}
        if row.asset_type == "open_port":
            feed = "network_discovery"
            ip = _clean_ip(row.target) or _clean_ip(row.location)
            if not ip:
                continue
            rec = hosts.setdefault(ip, {
                "key": ip,
                "source": "network_discovery",
                "ip": ip,
                "addresses": [ip],
                "hostname": None,
                "os_family": "network",
                "os_name": None,
                "ports": [],
                "services": set(),
                "ssh": False,
                "winrm_https": False,
                "rdp": False,
                "metadata": {},
            })
            port = facts.get("port")
            if isinstance(port, int) and port not in rec["ports"]:
                rec["ports"].append(port)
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
            if port in _DB_PORTS or proto in ("starttls-postgres", "starttls-mysql", "tds"):
                rec["services"].add("database")
            if port == 6443:
                rec["services"].add("kubernetes")
            if port in (389, 636, 3268, 3269) or proto == "starttls-ldap":
                rec["services"].add("ldap")
            if proto == "tls" or port in (443, 8443):
                rec["services"].add("tls")
            for svc in facts.get("services") or []:
                if isinstance(svc, str):
                    rec["services"].add(svc)
            if not rec["hostname"] and isinstance(facts.get("hostname"), str) and facts["hostname"].strip():
                rec["hostname"] = facts["hostname"].strip()
        elif row.asset_type == "discovered_host":
            src_kind = str(facts.get("source") or "discovery")
            feed = src_kind
            hostname = str(facts.get("hostname") or "").strip() or None
            ip = _clean_ip(facts.get("ip"))
            raw_addrs = [a for a in (facts.get("addresses") or []) if _clean_ip(a)]
            if ip and ip not in raw_addrs:
                raw_addrs.insert(0, ip)
            if not ip and raw_addrs:
                ip = raw_addrs[0]
            key = (hostname or ip or str(facts.get("vm_id") or row.location)).lower()
            os_family = str(facts.get("os_family") or "other").lower()
            if os_family not in ("linux", "windows", "other"):
                os_family = "other"
            rec = hosts.setdefault(key, {
                "key": key,
                "source": src_kind,
                "ip": ip,
                "addresses": raw_addrs,
                "hostname": hostname,
                "os_family": os_family,
                "os_name": facts.get("os_name") or facts.get("guest_os"),
                "ports": [],
                "services": set(),
                "ssh": os_family == "linux",
                "winrm_https": os_family == "windows",
                "rdp": False,
                "metadata": {k: v for k, v in (
                    ("vm_id", facts.get("vm_id")),
                    ("vm_name", facts.get("vm_name")),
                    ("vcenter", facts.get("vcenter")),
                    ("power_state", facts.get("power_state")),
                    ("domain", facts.get("domain")),
                    ("account", facts.get("account")),
                ) if v is not None},
            })

    items: list[dict[str, Any]] = []
    counts = {"total": 0, "linux": 0, "windows": 0, "windows_winrm_ready": 0, "windows_rdp_only": 0,
              "mixed": 0, "other": 0, "already_covered": 0}
    for rec in sorted(hosts.values(), key=lambda r: (r["hostname"] or r["ip"] or r["key"]).lower()):
        if rec["source"] == "network_discovery":
            has_win = rec["winrm_https"] or rec["rdp"]
            if rec["ssh"] and has_win:
                rec["os_family"] = "mixed"
            elif has_win:
                rec["os_family"] = "windows"
            elif rec["ssh"]:
                rec["os_family"] = "linux"
            else:
                rec["os_family"] = "network"
        rec["ports"] = sorted(rec["ports"])
        rec["services"] = sorted(rec["services"])
        linux_target = rec["ip"] or rec["hostname"]
        # Windows WinRM validates TLS certs against the target name: prefer FQDN when available.
        windows_target = rec["hostname"] or rec["ip"]
        candidates = {c.lower() for c in (rec["ip"], rec["hostname"], *rec["addresses"]) if c}
        linux_cov = bool(candidates & covered["linux_servers"])
        win_cov = bool(candidates & covered["windows_servers"])
        rec["linux_target"] = linux_target
        rec["windows_target"] = windows_target
        rec["covered_linux"] = linux_cov
        rec["covered_windows"] = win_cov
        rec["already_covered"] = (
            (rec["os_family"] == "linux" and linux_cov)
            or (rec["os_family"] == "windows" and win_cov)
            or (rec["os_family"] == "mixed" and linux_cov and win_cov)
        )
        counts["total"] += 1
        if rec["os_family"] == "linux":
            counts["linux"] += 1
        elif rec["os_family"] == "windows":
            counts["windows"] += 1
            if rec["winrm_https"]:
                counts["windows_winrm_ready"] += 1
            elif rec["rdp"]:
                counts["windows_rdp_only"] += 1
        elif rec["os_family"] == "mixed":
            counts["mixed"] += 1
            counts["linux"] += 1
            counts["windows"] += 1
            if rec["winrm_https"]:
                counts["windows_winrm_ready"] += 1
            elif rec["rdp"]:
                counts["windows_rdp_only"] += 1
        else:
            counts["other"] += 1
        if rec["already_covered"]:
            counts["already_covered"] += 1
        items.append(rec)

    return {"job_id": job.id, "node_id": job.node_id, "feed": feed, "counts": counts, "hosts": items}


def _unique_name(session: Session, team_id: int, base: str) -> str:
    taken = {
        str(n).lower()
        for n in session.exec(select(CbomCollectionSource.name).where(CbomCollectionSource.team_id == team_id)).all()
    }
    name = base[:64]
    if name.lower() not in taken:
        return name
    i = 2
    while f"{base[:56]}-{i}".lower() in taken:
        i += 1
    return f"{base[:56]}-{i}"


def _sync_fleet(session: Session, team_id: int, user_id: int, feed: str, hosts: list[dict[str, Any]],
                reconcile: bool, now: _dt.datetime) -> dict[str, Any]:
    from backend.utilities.cbom_sources.fleet import evaluate as EVAL
    from backend.utilities.cbom_sources.fleet import flags as FFLAGS
    from backend.utilities.cbom_sources.fleet import materialize as MAT
    from backend.utilities.cbom_sources.fleet import store as FSTORE
    from backend.utilities.cbom_sources.fleet.inventory_sources import Target as InvTarget
    from backend.utilities.cbom_sources.fleet.models import CbomInventorySource
    from backend.utilities.cbom_sources.settings import get_or_create_settings

    label_map = {
        "network_discovery": "Network discovery",
        "vcenter": "VMware vCenter",
        "active_directory": "Active Directory",
    }
    src_name = label_map.get(feed, f"Discovery ({feed})")
    inv_source = session.exec(
        select(CbomInventorySource).where(
            CbomInventorySource.team_id == team_id,
            CbomInventorySource.deleted_at.is_(None),  # type: ignore[union-attr]
            CbomInventorySource.name == src_name,
        )
    ).first()
    if inv_source is None:
        inv_source = CbomInventorySource(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
            kind="api", name=src_name, config={"feed": feed}, created_at=now, last_updated=now,
        )
        session.add(inv_source)
        session.flush()

    inv_targets: list[InvTarget] = []
    for h in hosts:
        os_fam = h["os_family"]
        if os_fam == "linux":
            kind = "linux_host"
        elif os_fam in ("windows", "mixed"):
            kind = "windows_host" if os_fam == "windows" else "linux_host"
        else:
            kind = "other"
        addr = h["ip"]
        hostname = h["hostname"]
        if not addr and not hostname:
            continue
        ext_id = f"{feed}:{h['metadata'].get('vm_id') or hostname or addr}"
        tags = {"discovered_by": feed, "os_family": os_fam}
        if h["metadata"].get("vcenter"):
            tags["vcenter"] = str(h["metadata"]["vcenter"])
        if h["metadata"].get("domain"):
            tags["domain"] = str(h["metadata"]["domain"])
        if h["winrm_https"]:
            tags["winrm_https"] = "true"
        inv_targets.append(InvTarget(
            external_id=ext_id[:255],
            kind=kind,
            address=addr,
            addresses=tuple(h["addresses"]),
            hostname=hostname,
            tags=tags,
            account_id=None,
            region=None,
            platform=str(h["os_name"])[:64] if h.get("os_name") else os_fam,
            handles={},
            attributes={"ports": h["ports"], "services": h["services"], **h["metadata"]},
        ))

    engine = EVAL.inputs(session, team_id, now).engine
    up = FSTORE.upsert(session, team_id, inv_source, inv_targets, now, engine=engine, snapshot=False)
    inv_source.last_sync_at = now
    inv_source.last_sync_status = "ok"
    inv_source.last_sync_summary = up.public()
    inv_source.last_updated = now
    session.add(inv_source)
    reconciled = None
    if reconcile and FFLAGS.materialize_enabled():
        reconciled = MAT.reconcile(session, team_id, now, actor_id=user_id).public()
    return {"inventory_source_id": inv_source.id, "upsert": up.public(), "reconcile": reconciled}


def promote_discovered(session: Session, team_id: int, user_id: int, job: CbomCollectionJob,
                       body: PromoteRequest, now: _dt.datetime) -> dict[str, Any]:
    """Preview (``dry_run=True``) or create Linux/Windows Server sources and/or Fleet inventory from ``job``."""
    summary = extract_discovered_hosts(session, job)
    hosts = summary["hosts"]
    node_id = body.node_id or job.node_id
    if node_id is None:
        raise HTTPException(status_code=400, detail="Choose the scan node that reaches these discovered hosts")
    node = session.get(CbomScanNode, node_id)
    if node is None or node.team_id != team_id:
        raise HTTPException(status_code=400, detail="Scan node not found in this team")

    linux_targets: list[str] = []
    windows_targets: list[str] = []
    skipped_existing: list[str] = []
    warnings: list[str] = []

    for h in hosts:
        fam = h["os_family"]
        if body.include_linux and fam in ("linux", "mixed") and h["linux_target"]:
            if h["covered_linux"]:
                skipped_existing.append(f"linux:{h['linux_target']}")
            elif h["linux_target"] not in linux_targets:
                linux_targets.append(h["linux_target"])
        if body.include_windows and fam in ("windows", "mixed") and h["windows_target"]:
            if not h["winrm_https"] and not body.include_rdp_only_windows:
                continue
            if h["covered_windows"]:
                skipped_existing.append(f"windows:{h['windows_target']}")
            elif h["windows_target"] not in windows_targets:
                windows_targets.append(h["windows_target"])

    rdp_only_count = sum(1 for h in hosts if h["os_family"] in ("windows", "mixed") and not h["winrm_https"] and h["rdp"])
    if windows_targets and rdp_only_count > 0 and body.include_rdp_only_windows:
        warnings.append(
            f"{rdp_only_count} Windows host(s) answered RDP (3389) but not WinRM HTTPS (5986): enable WinRM HTTPS "
            "5986 before authenticated Windows collection."
        )
    raw_ip_windows = [t for t in windows_targets if _clean_ip(t) == t]
    if raw_ip_windows:
        warnings.append(
            f"{len(raw_ip_windows)} Windows target(s) had no DNS/FQDN name and use an IP address: WinRM HTTPS "
            "verifies the server certificate against the target name, so prefer DNS hostnames (via AD/vCenter/PTR)."
        )

    linux_cfg_dict: dict[str, Any] | None = None
    windows_cfg_dict: dict[str, Any] | None = None
    windows_secrets: dict[str, str] = {}

    if linux_targets:
        raw_linux: dict[str, Any] = {
            "targets": linux_targets,
            "port": body.linux_port,
            "login_user": body.linux_login_user,
            "host_key_policy": "tofu",
            "credential_type": body.linux_credential_type,
            "vault": body.linux_vault.model_dump() if body.linux_vault else None,
            "tier": body.linux_tier,
            "window": body.window,
        }
        try:
            lcfg = ServersConfig.model_validate(raw_linux)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=f"Linux config: {exc.errors()[0]['msg']}") from None
        vprob = VAULT_SUPPORT.config_problem(lcfg)
        if vprob:
            raise HTTPException(status_code=400, detail=vprob)
        cprob = credential_target_problem("linux_servers", lcfg, {})
        if cprob:
            raise HTTPException(status_code=400, detail=cprob)
        linux_cfg_dict = lcfg.model_dump(mode="json")

    if windows_targets:
        can_build_windows = (
            body.windows_credential_type == "vault" and body.windows_vault is not None
        ) or (
            body.windows_credential_type == "password" and bool(body.windows_password)
        )
        if not can_build_windows and not body.dry_run:
            raise HTTPException(
                status_code=400,
                detail="Windows targets need a vault reference (e.g. ARCON PAM / HashiCorp Vault) or a password",
            )
        if can_build_windows:
            raw_win: dict[str, Any] = {
                "targets": windows_targets,
                "port": body.windows_port,
                "login_user": body.windows_login_user,
                "host_key_policy": "tofu",
                "credential_type": body.windows_credential_type,
                "vault": body.windows_vault.model_dump() if body.windows_vault else None,
                "ca_pem": body.windows_ca_pem,
                "tier": 1,
                "window": body.window,
            }
            try:
                wcfg = WindowsServersConfig.model_validate(raw_win)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=f"Windows config: {exc.errors()[0]['msg']}") from None
            vprob = VAULT_SUPPORT.config_problem(wcfg)
            if vprob:
                raise HTTPException(status_code=400, detail=vprob)
            if body.windows_credential_type == "password" and body.windows_password:
                windows_secrets = {"password": body.windows_password}
            cprob = credential_target_problem("windows_servers", wcfg, windows_secrets)
            if cprob:
                raise HTTPException(status_code=400, detail=cprob)
            windows_cfg_dict = wcfg.model_dump(mode="json")

    plan = {
        "dry_run": body.dry_run,
        "job_id": job.id,
        "feed": summary["feed"],
        "node_id": node_id,
        "counts": summary["counts"],
        "linux_targets": linux_targets,
        "windows_targets": windows_targets,
        "skipped_existing": skipped_existing,
        "estimated_credits": round(0.2 * (len(linux_targets) + len(windows_targets)), 2),
        "warnings": warnings,
        "created_sources": [],
        "fleet": None,
    }
    if body.dry_run:
        return plan

    created: list[dict[str, Any]] = []
    prefix = f"discovered-{summary['feed'].replace('_', '-')}-job-{job.id}"
    if linux_cfg_dict is not None:
        lname = _unique_name(session, team_id, body.linux_source_name or f"{prefix}-linux")
        lsrc = CbomCollectionSource(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
            kind="linux_servers", name=lname, name_lower=lname.lower(), node_id=node_id, config=linux_cfg_dict,
            secret_fields=[], enabled=True, created_at=now, last_updated=now,
        )
        session.add(lsrc)
        session.flush()
        created.append({"id": lsrc.id, "kind": "linux_servers", "name": lsrc.name, "targets": len(linux_targets)})
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="discovery.promote.linux",
              object_type="source", object_id=lsrc.id, changed_fields=("targets",))

    if windows_cfg_dict is not None:
        wname = _unique_name(session, team_id, body.windows_source_name or f"{prefix}-windows")
        wsrc = CbomCollectionSource(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
            kind="windows_servers", name=wname, name_lower=wname.lower(), node_id=node_id, config=windows_cfg_dict,
            secret_encrypted=encrypt_secrets(windows_secrets) if windows_secrets else None,
            secret_fields=sorted(windows_secrets.keys()), enabled=True, created_at=now, last_updated=now,
        )
        session.add(wsrc)
        session.flush()
        created.append({"id": wsrc.id, "kind": "windows_servers", "name": wsrc.name, "targets": len(windows_targets)})
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="discovery.promote.windows",
              object_type="source", object_id=wsrc.id, changed_fields=("targets",))

    if body.sync_to_fleet:
        plan["fleet"] = _sync_fleet(session, team_id, user_id, summary["feed"], hosts, body.reconcile_fleet, now)

    plan["created_sources"] = created
    log("discovery promoted", team=team_id, job=job.id, linux=len(linux_targets), windows=len(windows_targets),
        fleet=bool(body.sync_to_fleet))
    return plan


class AutoSubnetsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    node_id: int | None = Field(default=None, ge=1)
    start_sweep: bool = True
    mode: Literal["full", "fragile"] = "full"


def _private_cidr(cidr_str: str) -> str | None:
    try:
        net = ipaddress.ip_network(str(cidr_str).strip(), strict=False)
    except ValueError:
        return None
    if net.version != 4 or net.prefixlen < 20 or net.prefixlen > 32:
        return None
    if not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast:
        return None
    return str(net)


def auto_subnets_from_nodes(session: Session, team_id: int, user_id: int, body: AutoSubnetsRequest,
                            now: _dt.datetime) -> dict[str, Any]:
    """Auto-register private RFC1918 subnets reported by enrolled agentless scan nodes as ``network_range`` sources
    (skipping duplicates) and optionally queue an immediate discovery sweep — zero manual CIDR entry."""
    from backend.utilities.cbom_sources import jobs as J
    from backend.utilities.cbom_sources.planning import node_status
    from backend.utilities.cbom_sources.settings import get_or_create_settings

    settings = get_or_create_settings(session, team_id)
    if body.start_sweep and settings.stop_all_network:
        raise HTTPException(status_code=400, detail="Network scanning is stopped; resume it first")

    query = select(CbomScanNode).where(CbomScanNode.team_id == team_id)
    if body.node_id is not None:
        query = query.where(CbomScanNode.id == body.node_id)
    nodes = [n for n in session.exec(query).all() if (n.mode or "agentless") != "agent"]
    if body.node_id is not None and not nodes:
        raise HTTPException(status_code=404, detail="Scan node not found in this team")
    online = [n for n in nodes if node_status(n, now) == "online"]
    picked = online or [n for n in nodes if n.enrolled_at is not None]
    if not picked:
        raise HTTPException(status_code=400, detail="Enroll an agentless scan node first so it can report local subnets")

    existing_cidrs = {
        str((s.config or {}).get("cidr") or "").strip()
        for s in session.exec(
            select(CbomCollectionSource).where(
                CbomCollectionSource.team_id == team_id, CbomCollectionSource.kind == "network_range",
            )
        ).all()
    }
    created_ranges: list[dict[str, Any]] = []
    skipped_cidrs: list[str] = []

    for node in picked:
        caps = node.capabilities if isinstance(node.capabilities, dict) else {}
        raw_subs = list(caps.get("local_subnets") or [])
        if not raw_subs:
            # Older scan node: fall back to /24 of private source_ips it already reported
            for ip in node.source_ips or []:
                try:
                    addr = ipaddress.ip_address(str(ip).strip())
                    if addr.version == 4 and addr.is_private and not addr.is_loopback:
                        raw_subs.append(str(ipaddress.ip_network(f"{addr}/24", strict=False)))
                except ValueError:
                    pass
        for raw in raw_subs:
            cidr = _private_cidr(raw)
            if not cidr:
                continue
            if cidr in existing_cidrs:
                skipped_cidrs.append(cidr)
                continue
            existing_cidrs.add(cidr)
            name = _unique_name(session, team_id, f"auto-{cidr.replace('/', '-')}")
            src = CbomCollectionSource(
                team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id,
                kind="network_range", name=name, name_lower=name.lower(), node_id=node.id,
                config={"cidr": cidr, "mode": body.mode}, secret_fields=[], enabled=True,
                created_at=now, last_updated=now,
            )
            session.add(src)
            session.flush()
            created_ranges.append({"id": src.id, "name": src.name, "cidr": cidr, "node_id": node.id})
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="network.auto_subnet",
                  object_type="source", object_id=src.id, changed_fields=("cidr",))

    jobs: list[CbomCollectionJob] = []
    if body.start_sweep:
        jobs = J.create_discovery_jobs(session, team_id, settings, user_id, now)
        if jobs:
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="network.discovery",
                  object_type="settings", object_id=settings.id)

    log("auto subnets registered", team=team_id, created=len(created_ranges), skipped=len(skipped_cidrs),
        jobs=len(jobs))
    return {
        "created_ranges": created_ranges,
        "skipped_cidrs": sorted(set(skipped_cidrs)),
        "jobs": jobs,
    }
