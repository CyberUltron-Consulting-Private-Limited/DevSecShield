"""End-to-end backend tests for Chola server auto-discovery & Fleet auto-onboarding:
* WinRM HTTPS 5986 in DEFAULT_PORTS
* VMware vCenter source CRUD, ARCON PAM vault provider, plain HTTP refusal, capability gate
* GET /jobs/{id}/discovered + POST /jobs/{id}/promote (Network sweep, vCenter, Active Directory)
  - Bills ONLY live hosts (0.20/server), never dead CIDR IPs
  - Prefers FQDN/PTR hostname for Windows WinRM TLS verification
  - Deduplicates already-covered hosts
* Fleet Windows auto-materialization (winrm transport + Windows credential + PolicyEngine + materialize.reconcile)
* Chola prod kit renders all 5 CBOM_FLEET_* / CBOM_SSH_CA flags
"""
from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path

from sqlmodel import Session, select

import test_cbom_sources_api as H

from backend.new_models import CbomCollectedAsset, CbomCollectionJob, CbomCollectionSource, CbomScanNode
from backend.utilities.cbom_sources import capabilities as CAPS
from backend.utilities.cbom_sources import settings as S
from backend.utilities.cbom_sources.fleet import credentials as FCRED
from backend.utilities.cbom_sources.fleet import flags as FFLAGS
from backend.utilities.cbom_sources.fleet import materialize as MAT
from backend.utilities.cbom_sources.fleet.models import CbomCredential, CbomFleetPolicy, CbomInventoryTarget

api, world = H.api, H.world


def _make_node(api, world, name="chola-scan-node") -> int:
    r = api("POST", "/1/cbom/sources/nodes", json={"name": name, "segment": "chola-dc"})
    assert r.status_code == 201, r.text
    nid = r.json()["node"]["id"]
    with Session(world[0]) as s:
        node = s.get(CbomScanNode, nid)
        node.node_token_hash = "enrolled-hash"
        node.enrolled_at = dt.datetime.utcnow()
        node.last_heartbeat_at = dt.datetime.utcnow()
        node.capabilities = {
            "collectors": ["linux_ssh", "windows_winrm", "ad_ldaps", "vcenter_api", "discovery"],
            "vault": True,
            "vault_providers": ["hashicorp", "aws_secrets_manager", "arcon_pam"],
            "vault_prefix": "cbom",
            "vault_setup": {"arcon_pam": "ready", "hashicorp": "ready", "aws_secrets_manager": "ready"},
        }
        s.add(node)
        s.commit()
    return nid


def _seed_job_assets(engine, team_id: int, node_id: int, kind: str, rows: list[dict]) -> int:
    now = dt.datetime.utcnow()
    with Session(engine) as s:
        job = CbomCollectionJob(
            team_id=team_id, node_id=node_id, kind=kind, status="success",
            attempts=1, created_at=now, finished_at=now,
        )
        s.add(job)
        s.flush()
        for idx, row in enumerate(rows):
            s.add(CbomCollectedAsset(
                team_id=team_id, job_id=job.id, attempt=1,
                asset_key=f"k-{idx}",
                asset_type=row["asset_type"],
                cdx_type="other",
                target=row.get("target"),
                location=row["location"],
                name=row.get("name"),
                protocol=row.get("protocol"),
                facts=row.get("facts") or {},
            ))
        s.commit()
        return int(job.id)


def test_default_ports_include_winrm_https_5986():
    ports = {(p["port"], p["protocol"]) for p in S.DEFAULT_PORTS}
    assert (5986, "tls") in ports
    assert (22, "ssh") in ports
    assert (3389, "rdp") in ports


def test_vcenter_source_crud_and_arcon_pam_vault(api, world):
    nid = _make_node(api, world)
    # Plain HTTP port 80 is refused
    bad = api("POST", "/1/cbom/sources/items", json={
        "kind": "vcenter", "name": "vc-bad", "node_id": nid,
        "config": {"targets": ["vcenter.chola.local"], "port": 80, "login_user": "zs-cbom@vsphere.local",
                   "credential_type": "vault", "vault": {"provider": "arcon_pam", "path": "cbom/vcenter/ro"}},
    })
    assert bad.status_code == 400, bad.text

    # Valid vCenter source backed by ARCON PAM runtime vault
    ok = api("POST", "/1/cbom/sources/items", json={
        "kind": "vcenter", "name": "chola-vcenter-prod", "node_id": nid,
        "config": {"targets": ["vcenter.chola.local"], "port": 443, "login_user": "zs-cbom@vsphere.local",
                   "credential_type": "vault", "vault": {"provider": "arcon_pam", "path": "cbom/vcenter/ro"}},
    })
    assert ok.status_code == 201, ok.text
    src = ok.json()["source"]
    assert src["kind"] == "vcenter"
    assert src["config"]["vault"]["provider"] == "arcon_pam"
    assert CAPS.required_capabilities("vcenter", src["config"]) == frozenset({"vcenter_api"})


def test_network_discovery_promote_live_hosts_only_and_dedup(api, world):
    nid = _make_node(api, world)
    jid = _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.20.11", "location": "10.9.20.11:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux", "ssh": True, "services": ["ssh"]}},
        {"asset_type": "open_port", "target": "10.9.20.22", "location": "10.9.20.22:5986", "protocol": "tls",
         "facts": {"port": 5986, "protocol": "tls", "os_guess": "windows", "winrm_https": True,
                   "hostname": "win-app01.chola.local", "services": ["winrm_https"]}},
        {"asset_type": "open_port", "target": "10.9.20.23", "location": "10.9.20.23:3389", "protocol": "rdp",
         "facts": {"port": 3389, "protocol": "rdp", "os_guess": "windows", "rdp": True, "services": ["rdp"]}},
    ])

    # 1. Inspect discovered inventory
    disc = api("GET", f"/1/cbom/sources/jobs/{jid}/discovered")
    assert disc.status_code == 200, disc.text
    d = disc.json()
    assert d["counts"]["total"] == 3
    assert d["counts"]["linux"] == 1
    assert d["counts"]["windows"] == 2
    assert d["counts"]["windows_winrm_ready"] == 1
    assert d["counts"]["windows_rdp_only"] == 1

    # 2. Dry-run preview bills ONLY the 3 live hosts (0.60 credits), NOT 51.20 for a /24
    prev = api("POST", f"/1/cbom/sources/discovery/{jid}/promote", json={
        "dry_run": True,
        "windows_credential_type": "vault",
        "windows_vault": {"provider": "arcon_pam", "path": "cbom/win/svc-zscbom"},
    })
    assert prev.status_code == 200, prev.text
    p = prev.json()
    assert p["linux_targets"] == ["10.9.20.11"]
    # Prefers PTR FQDN for WinRM TLS cert matching!
    assert sorted(p["windows_targets"]) == ["10.9.20.23", "win-app01.chola.local"]
    assert p["estimated_credits"] == 0.6
    assert any("3389" in w for w in p["warnings"])
    assert any("no DNS/FQDN" in w for w in p["warnings"])

    # 3. Apply promotion creates real linux_servers and windows_servers sources
    applied = api("POST", f"/1/cbom/sources/jobs/{jid}/promote", json={
        "dry_run": False,
        "linux_credential_type": "node_key",
        "windows_credential_type": "vault",
        "windows_vault": {"provider": "arcon_pam", "path": "cbom/win/svc-zscbom"},
    })
    assert applied.status_code == 200, applied.text
    created = applied.json()["created_sources"]
    assert {(c["kind"], c["targets"]) for c in created} == {("linux_servers", 1), ("windows_servers", 2)}

    # 4. Re-promoting the same job skips already-covered hosts
    again = api("POST", f"/1/cbom/sources/jobs/{jid}/promote", json={
        "dry_run": True,
        "windows_credential_type": "vault",
        "windows_vault": {"provider": "arcon_pam", "path": "cbom/win/svc-zscbom"},
    })
    assert again.status_code == 200
    assert again.json()["linux_targets"] == []
    assert again.json()["windows_targets"] == []
    assert len(again.json()["skipped_existing"]) == 3


def test_vcenter_and_ad_promote_into_fleet_materializes_linux_and_windows(api, world, monkeypatch):
    for var in ("CBOM_FLEET_INVENTORY", "CBOM_FLEET_POLICIES", "CBOM_FLEET_MATERIALIZE"):
        monkeypatch.setenv(var, "1")
    assert FFLAGS.materialize_enabled() is True

    nid = _make_node(api, world)
    now = dt.datetime.utcnow()

    # Create Linux SSH credential + Windows WinRM ARCON PAM credential + two Fleet policies
    with Session(world[0]) as s:
        lcred = CbomCredential(
            team_id=1, name="linux-node-key", credential_type="node_key",
            config=FCRED.check_config("node_key", {"login_user": "zs-cbom", "port": 22}),
            secret_fields=[], created_at=now, last_updated=now,
        )
        wcred = CbomCredential(
            team_id=1, name="win-arcon-winrm", credential_type="vault",
            config=FCRED.check_config("vault", {
                "login_user": "svc-zscbom", "port": 5986,
                "vault": {"provider": "arcon_pam", "path": "cbom/win/svc-zscbom"},
            }),
            secret_fields=[], created_at=now, last_updated=now,
        )
        s.add(lcred)
        s.add(wcred)
        s.flush()
        s.add(CbomFleetPolicy(
            team_id=1, name="auto-linux", enabled=True, priority=100,
            selector={"field": "kind", "op": "eq", "value": "linux_host"},
            action={"never_scan": False, "transport": "ssh", "credential_id": lcred.id, "node_id": nid, "tier": 2},
            created_at=now, last_updated=now,
        ))
        s.add(CbomFleetPolicy(
            team_id=1, name="auto-windows", enabled=True, priority=100,
            selector={"field": "kind", "op": "eq", "value": "windows_host"},
            action={"never_scan": False, "transport": "winrm", "credential_id": wcred.id, "node_id": nid, "tier": 1},
            created_at=now, last_updated=now,
        ))
        s.commit()

    # Seed vCenter + AD discovered_host assets
    vc_jid = _seed_job_assets(world[0], 1, nid, "collect", [
        {"asset_type": "discovered_host", "target": "vcenter.chola.local", "location": "vcenter:vcenter.chola.local/vm-1",
         "name": "kali-vc-01.chola.local", "facts": {
             "source": "vcenter", "vcenter": "vcenter.chola.local", "vm_id": "vm-1", "vm_name": "kali-vc-01",
             "hostname": "kali-vc-01.chola.local", "ip": "10.9.30.11", "addresses": ["10.9.30.11"],
             "os_family": "linux", "os_name": "Kali GNU/Linux", "power_state": "POWERED_ON",
         }},
        {"asset_type": "discovered_host", "target": "vcenter.chola.local", "location": "vcenter:vcenter.chola.local/vm-2",
         "name": "win-vc-01.chola.local", "facts": {
             "source": "vcenter", "vcenter": "vcenter.chola.local", "vm_id": "vm-2", "vm_name": "win-vc-01",
             "hostname": "win-vc-01.chola.local", "ip": "10.9.30.22", "addresses": ["10.9.30.22"],
             "os_family": "windows", "os_name": "Windows Server 2019", "power_state": "POWERED_ON",
         }},
    ])
    ad_jid = _seed_job_assets(world[0], 1, nid, "collect", [
        {"asset_type": "discovered_host", "target": "10.9.57.71", "location": "ad:cholamandalam.com/computer/app-win02.cholamandalam.com",
         "name": "app-win02.cholamandalam.com", "facts": {
             "source": "active_directory", "domain": "cholamandalam.com", "hostname": "app-win02.cholamandalam.com",
             "account": "APP-WIN02", "os_family": "windows", "os_name": "Windows Server 2019 Standard",
         }},
    ])

    # Sync both vCenter & AD discoveries into Fleet (with reconcile_fleet=True, direct source creation off)
    for jid in (vc_jid, ad_jid):
        r = api("POST", f"/1/cbom/sources/jobs/{jid}/promote", json={
            "include_linux": False, "include_windows": False,
            "sync_to_fleet": True, "reconcile_fleet": True,
        })
        assert r.status_code == 200, r.text
        assert r.json()["fleet"]["upsert"]["created"] >= 1

    with Session(world[0]) as s:
        inv = s.exec(select(CbomInventoryTarget).where(CbomInventoryTarget.team_id == 1)).all()
        assert len(inv) == 3
        managed = s.exec(select(CbomCollectionSource).where(
            CbomCollectionSource.team_id == 1,
            CbomCollectionSource.managed_by_policy_id.is_not(None),  # type: ignore[union-attr]
        )).all()
        by_kind = {m.kind: m for m in managed}
        assert set(by_kind.keys()) == {"linux_servers", "windows_servers"}
        assert by_kind["linux_servers"].config["targets"] == ["10.9.30.11"]
        # Windows managed source MUST use FQDN hostnames for WinRM HTTPS cert verification!
        assert sorted(by_kind["windows_servers"].config["targets"]) == [
            "app-win02.cholamandalam.com", "win-vc-01.chola.local",
        ]


def test_chola_prod_kit_enables_fleet_flags():
    repo = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("chola_kit_test", repo / "deploy" / "chola-prod" / "kit.py")
    kit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kit)  # type: ignore[union-attr]
    app = {k: kit.generate(v) for k, v in kit.GENERATED.items()}
    app.update(SMTP_USERNAME="u@example.com", SMTP_PASSWORD="p" * 20, MAIL_FROM="u@example.com")
    files, _ = kit.render_env(
        app, {"AWS_ACCESS_KEY_ID": "AKIA1", "AWS_SECRET_ACCESS_KEY": "S" * 30}, {},
        {"image_prefix": "p", "frontend_host": "chola.zeroshield.ai", "api_host": "chola-api.zeroshield.ai",
         "real_ip_from": "10.60.1.0/24", "region": "ap-south-1", "llm_model": "m",
         "smtp_host": "smtp.gmail.com", "smtp_port": "465", "smtp_security": "ssl"},
        "e4f71888e95a",
    )
    backend_env = kit.parse_dotenv(files["backend.env"])
    for key in ("CBOM_FLEET_INVENTORY", "CBOM_FLEET_POLICIES", "CBOM_FLEET_MATERIALIZE",
                "CBOM_FLEET_TRANSPORTS", "CBOM_SSH_CA"):
        assert backend_env.get(key) == "1", f"{key} missing in chola-prod backend.env"


def test_auto_subnets_from_scan_node_creates_ranges_and_queues_discovery(api, world):
    nid = _make_node(api, world)
    with Session(world[0]) as s:
        node = s.get(CbomScanNode, nid)
        node.capabilities = {
            **(node.capabilities or {}),
            "local_subnets": ["10.9.43.0/24", "10.9.57.0/24", "8.8.8.0/24"],  # public CIDR must be dropped
        }
        s.add(node)
        s.commit()

    r = api("POST", "/1/cbom/sources/discovery/auto-subnets", json={"start_sweep": True})
    assert r.status_code == 200, r.text
    data = r.json()
    assert sorted(x["cidr"] for x in data["created_ranges"]) == ["10.9.43.0/24", "10.9.57.0/24"]
    assert len(data["jobs"]) == 1
    assert data["jobs"][0]["kind"] == "discovery"

    # Calling a second time skips duplicates cleanly
    r2 = api("POST", "/1/cbom/sources/discovery/auto-subnets", json={"start_sweep": False})
    assert r2.status_code == 200, r2.text
    assert r2.json()["created_ranges"] == []
    assert sorted(r2.json()["skipped_cidrs"]) == ["10.9.43.0/24", "10.9.57.0/24"]


def test_discovered_inventory_dashboard_aggregates_hosts_certs_dbs_and_idp(api, world):
    nid = _make_node(api, world)
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.20.11", "location": "10.9.20.11:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux"}},
        {"asset_type": "open_port", "target": "10.9.43.12", "location": "10.9.43.12:3389", "protocol": "rdp",
         "facts": {"port": 3389, "protocol": "rdp", "os_guess": "windows", "hostname": "midcsec01.cholamandalam.com"}},
        {"asset_type": "open_port", "target": "10.9.43.12", "location": "10.9.43.12:1433", "protocol": "tds",
         "facts": {"port": 1433, "protocol": "tds", "os_guess": "windows", "hostname": "midcsec01.cholamandalam.com"}},
    ])
    _seed_job_assets(world[0], 1, nid, "collect", [
        {"asset_type": "certificate", "target": "10.9.57.71", "location": "10.9.57.71:636#0", "name": "CN=CIFCLDCDC05",
         "facts": {"fingerprint_sha256": "abc123", "subject": "CN=CIFCLDCDC05.cholamandalam.com", "key_alg": "RSA", "key_size": 2048}},
        {"asset_type": "tls_endpoint", "target": "10.9.57.71", "location": "10.9.57.71:636", "protocol": "tls",
         "facts": {"negotiated_version": "TLSv1.2"}},
        {"asset_type": "identity_provider", "target": "cholamandalam.com", "location": "oidc:cholamandalam.com",
         "name": "Chola Entra ID OIDC", "facts": {"provider": "oidc_discovery"}},
        {"asset_type": "signing_key", "target": "cholamandalam.com", "location": "oidc:cholamandalam.com#k1", "facts": {}},
    ])

    r = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["summary"]["total_hosts"] == 3
    assert d["summary"]["linux_servers"] == 1
    assert d["summary"]["windows_servers"] == 1
    assert d["summary"]["databases"] == 1
    assert d["summary"]["certificates"] == 1
    assert d["summary"]["tls_endpoints"] == 1
    assert d["summary"]["identity_providers"] == 1
    assert d["summary"]["signing_keys"] == 1
    assert len(d["charts"]["by_subnet"]) == 3
    assert len(d["identity_and_cloud"]) == 1
    # Reachability & scan readiness fields
    by_ip = {h["ip"]: h for h in d["hosts"]}
    assert by_ip["10.9.20.11"]["scan_status"] == "not_scannable"
    assert any("SSH (22)" in b for b in by_ip["10.9.20.11"]["scan_blockers"])
    assert by_ip["10.9.43.12"]["scan_status"] == "not_scannable"
    assert any("WinRM HTTPS (5986)" in b for b in by_ip["10.9.43.12"]["scan_blockers"])
    assert any("SQL Server" in b for b in by_ip["10.9.43.12"]["scan_blockers"])
    assert by_ip["10.9.57.71"]["scan_status"] == "network_only"
    assert by_ip["10.9.57.71"]["network_cbom_collected"] is True
    assert d["summary"]["scannable_hosts"] == 0
    assert d["summary"]["network_only_hosts"] == 1
    assert d["summary"]["not_scannable_hosts"] == 2
    assert len(d["nodes"]) == 1
    assert d["identity_and_cloud"][0]["scan_status"] == "scannable"


def test_discovered_inventory_tracks_unreachable_hosts_and_validated_source(api, world):
    from sqlmodel import Session
    from backend.new_models import CbomCollectionSource, CbomCollectionJob

    nid = _make_node(api, world)
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.20.15", "location": "10.9.20.15:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux"}},
        {"asset_type": "coverage", "target": "10.9.20.99", "location": "10.9.20.99", "name": "no answer",
         "facts": {"status": "unreachable", "detail": "10.9.20.99 did not answer on any listed port"}},
    ])
    with Session(world[0]) as s:
        s.add(CbomCollectionSource(
            team_id=1, owner_user_id=1, kind="linux_servers", name="Validated Linux", name_lower="validated linux",
            node_id=nid, enabled=True, config={"targets": ["10.9.20.15"]}, last_test_status="passed",
        ))
        s.add(CbomCollectionJob(
            team_id=1, node_id=nid, kind="discovery", status="pending",
            params={"ranges": [{"cidr": "10.9.0.0/16"}]},
            result={"progress": {"done": 20000, "total": 65534, "at": "2026-12-14T08:26:28Z"}},
        ))
        s.commit()

    r = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r.status_code == 200, r.text
    d = r.json()
    by_ip = {h["ip"]: h for h in d["hosts"]}
    assert by_ip["10.9.20.15"]["scan_status"] == "scannable"
    assert by_ip["10.9.20.15"]["scan_blockers"] == []
    assert by_ip["10.9.20.15"]["configured_source"]["name"] == "Validated Linux"
    assert d["summary"]["scannable_hosts"] == 1
    assert d["summary"]["unreachable_hosts"] == 1
    assert d["unreachable_hosts"][0]["ip"] == "10.9.20.99"
    assert d["discovery_status"]["done"] == 20000
    assert d["discovery_status"]["remaining"] == 45534


def test_finished_sweep_hides_older_expired_progress(api, world):
    """Production shape: job 96 expired at 7060/65535, job 99 success with counts and no progress."""
    from sqlmodel import Session
    from backend.new_models import CbomCollectionJob

    nid = _make_node(api, world)
    now = dt.datetime.utcnow()
    with Session(world[0]) as s:
        s.add(CbomCollectionJob(
            team_id=1, node_id=nid, kind="discovery", status="expired",
            created_at=now, finished_at=now,
            result={"progress": {"done": 7060, "total": 65535, "attempt": 1, "at": "2026-12-14T13:27:20Z"}},
        ))
        s.add(CbomCollectionJob(
            team_id=1, node_id=nid, kind="discovery", status="success",
            created_at=now, finished_at=now,
            result={"summary": "0 open endpoints", "counts": {"total": 65535, "ok": 65535, "failed": 0, "skipped": 0}},
        ))
        s.commit()
        finished_id = s.exec(
            select(CbomCollectionJob.id).where(CbomCollectionJob.status == "success")
        ).one()

    r = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r.status_code == 200, r.text
    disc = r.json()["discovery_status"]
    assert disc["job_id"] == finished_id
    assert disc["status"] == "success"
    assert disc["done"] == 65535
    assert disc["total"] == 65535
    assert disc["remaining"] == 0
    assert disc["pct"] == 100.0
    assert "7060" not in r.text


def test_inventory_test_all_creates_drafts_for_all_asset_types_and_queues_probes(api, world):
    from sqlmodel import Session, select
    from backend.new_models import CbomCollectionJob, CbomCollectionSource
    from backend.utilities.cbom_sources.planning import plan_run
    from backend.utilities.cbom_sources.settings import get_or_create_settings
    from backend.utilities.cbom_sources.common import utcnow

    nid = _make_node(api, world)
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.18.10", "location": "10.9.18.10:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux"}},
        {"asset_type": "open_port", "target": "10.9.18.20", "location": "10.9.18.20:3389", "protocol": "rdp",
         "facts": {"port": 3389, "protocol": "rdp", "os_guess": "windows", "hostname": "win01.chola.local"}},
        {"asset_type": "open_port", "target": "10.9.18.30", "location": "10.9.18.30:1433", "protocol": "tds",
         "facts": {"port": 1433, "protocol": "tds", "os_guess": "windows"}},
        {"asset_type": "open_port", "target": "10.9.18.40", "location": "10.9.18.40:6443", "protocol": "tls",
         "facts": {"port": 6443, "protocol": "tls", "os_guess": "network"}},
        {"asset_type": "open_port", "target": "10.9.57.71", "location": "10.9.57.71:636", "protocol": "tls",
         "facts": {"port": 636, "protocol": "tls", "os_guess": "network", "hostname": "dc05.chola.local"}},
    ])

    r = api("POST", "/1/cbom/sources/inventory/test-all")
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["draft_sources_created"] >= 6  # linux, windows, ad, db, k8s, 2 active /24 network ranges
    assert res["network_subnets_queued"] == 2  # 10.9.18.0/24 and 10.9.57.0/24
    assert res["server_tests_queued"] == 1     # linux node_key test queued
    assert res["hosts_checked"] == 5
    assert res["hosts_reachable"] == 5
    assert res["hosts_credential_blocked"] >= 1
    assert res["discovery_jobs_queued"] == 1

    with Session(world[0]) as s:
        sources = s.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == 1)).all()
        kinds = {x.kind for x in sources}
        assert {"linux_servers", "windows_servers", "active_directory", "database", "kubernetes", "network_range"} <= kinds
        # All discovered non-network drafts must be disabled so they are never billed
        for x in sources:
            if x.kind != "network_range":
                assert x.enabled is False, f"{x.kind}:{x.name} should stay disabled until credentials are added"
        # Plan run must not bill disabled drafts
        plan = plan_run(s, 1, get_or_create_settings(s, 1), utcnow())
        for item in plan.items:
            if item.kind != "network_range":
                assert item.credits_c == 0
        # Collect jobs queued with weight_c=0
        collect_jobs = s.exec(select(CbomCollectionJob).where(CbomCollectionJob.team_id == 1, CbomCollectionJob.kind == "collect")).all()
        assert len(collect_jobs) == 2
        assert all(j.weight_c == 0 for j in collect_jobs)
        assert all((j.params or {}).get("rate_limits", {}).get("connections_per_second") == 100_000 for j in collect_jobs)
        sweeps = s.exec(select(CbomCollectionJob).where(
            CbomCollectionJob.team_id == 1, CbomCollectionJob.kind == "discovery",
            CbomCollectionJob.status == "pending",
        )).all()
        assert len(sweeps) == 1
        assert (sweeps[0].params or {}).get("rate_limits", {}).get("parallel_per_server") == 256
        for job in collect_jobs:
            job.status = "success"
            job.finished_at = utcnow()
            s.add(job)
        s.commit()

    again = api("POST", "/1/cbom/sources/inventory/test-all")
    assert again.status_code == 200, again.text
    assert again.json()["network_subnets_queued"] == 2
    assert again.json()["discovery_jobs_queued"] == 1
    with Session(world[0]) as s:
        live = s.exec(select(CbomCollectionJob).where(
            CbomCollectionJob.team_id == 1, CbomCollectionJob.kind == "collect",
            CbomCollectionJob.status == "pending",
        )).all()
        assert len(live) == 2

    # Every created draft source must serialize cleanly through the public sources API (Servers, K8s & DBs tabs)
    for grp in ("servers", "databases", "kubernetes", "network"):
        rl = api("GET", f"/1/cbom/sources/items?group={grp}")
        assert rl.status_code == 200, rl.text
        assert len(rl.json()["sources"]) >= 1


def test_discovered_inventory_surfaces_test_connection_sample_errors_and_breakdown(api, world):
    from sqlmodel import Session
    from backend.new_models import CbomCollectionJob

    nid = _make_node(api, world)
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.3.81", "location": "10.9.3.81:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux"}},
        {"asset_type": "open_port", "target": "10.9.2.253", "location": "10.9.2.253:22", "protocol": "ssh",
         "facts": {"port": 22, "protocol": "ssh", "os_guess": "linux"}},
        {"asset_type": "coverage", "target": "10.9.2.200", "location": "10.9.2.200", "name": "no answer",
         "facts": {"status": "unreachable", "detail": "did not answer on any listed port"}},
    ])
    with Session(world[0]) as s:
        s.add(CbomCollectionJob(
            team_id=1, node_id=nid, kind="test_connection", status="success", outcome="ok",
            result={"samples": [
                {"target": "10.9.3.81", "status": "auth_failed", "reachable": True, "login": False,
                 "note": "login as zs-cbom was refused"},
                {"target": "10.9.2.253", "status": "timeout", "reachable": False, "login": False,
                 "note": "no answer from 10.9.2.253 on port 22"},
            ]},
        ))
        s.commit()

    r = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r.status_code == 200, r.text
    d = r.json()
    by_ip = {h["ip"]: h for h in d["hosts"]}
    assert by_ip["10.9.3.81"]["last_probe_status"] == "auth_failed"
    assert by_ip["10.9.3.81"]["last_probe_error"] == "login as zs-cbom was refused"
    assert by_ip["10.9.2.253"]["last_probe_status"] == "timeout"
    assert by_ip["10.9.2.253"]["last_probe_error"] == "no answer from 10.9.2.253 on port 22"
    # auth_failed & timeout MUST sort ahead of generic unreachable rows
    assert d["unreachable_hosts"][0]["status"] == "auth_failed"
    assert d["unreachable_hosts"][0]["reason"] == "login as zs-cbom was refused"
    codes = {b["code"]: b["count"] for b in d["non_reachability_breakdown"]}
    assert codes["auth_failed"] == 1
    assert codes["probe_timeout"] == 1
    assert codes["silent_no_answer"] == 1


def test_discovered_inventory_deduplicates_hosts_certs_and_endpoints_without_missing_any(api, world):
    nid = _make_node(api, world)
    # Seed the same server via hostname-only (AD), IP+hostname (sweep 1), IP-only (sweep 2), and repeated TLS/cert runs
    _seed_job_assets(world[0], 1, nid, "collect", [
        {"asset_type": "discovered_host", "target": "win01.cholamandalam.com", "location": "ad:win01",
         "facts": {"source": "active_directory", "hostname": "win01.cholamandalam.com", "os_family": "windows", "os_name": "Windows Server 2019"}},
        {"asset_type": "certificate", "target": "10.9.43.12", "location": "10.9.43.12:443#0", "name": "CN=win01",
         "facts": {"fingerprint_sha256": "AA:BB:CC", "subject": "CN=win01.cholamandalam.com", "key_alg": "RSA", "key_size": 2048}},
        {"asset_type": "tls_endpoint", "target": "10.9.43.12", "location": "10.9.43.12:443", "protocol": "tls",
         "facts": {"port": 443, "negotiated_version": "TLSv1.2"}},
        # Public CT certificate (no internal IP) must appear in certificates without creating a bogus IP host
        {"asset_type": "certificate", "target": "portal.cholamandalam.com", "location": "ct:portal.cholamandalam.com#1",
         "name": "CN=portal.cholamandalam.com",
         "facts": {"fingerprint_sha256": "dd:ee:ff", "subject": "CN=portal.cholamandalam.com", "key_alg": "ECDSA", "key_size": 256}},
    ])
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.43.12", "location": "10.9.43.12:3389", "protocol": "rdp",
         "facts": {"port": 3389, "protocol": "rdp", "hostname": "win01.cholamandalam.com"}},
        {"asset_type": "open_port", "target": "10.9.43.12", "location": "10.9.43.12:1433", "protocol": "tds",
         "facts": {"port": 1433, "protocol": "tds"}},
        # Second sweep repeats same cert fingerprint (lowercase) and same TLS endpoint
        {"asset_type": "certificate", "target": "10.9.43.12", "location": "10.9.43.12:443#leaf",
         "facts": {"fingerprint_sha256": "aa:bb:cc", "subject": "CN=win01.cholamandalam.com"}},
        {"asset_type": "tls_endpoint", "target": "10.9.43.12", "location": "10.9.43.12:443/tls", "protocol": "tls",
         "facts": {"port": 443, "negotiated_version": "TLSv1.3"}},
    ])

    r = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r.status_code == 200, r.text
    d = r.json()
    # Hostname-only AD row + IP rows MUST merge into EXACTLY ONE host with ALL ports, DB, OS, certs, TLS versions
    assert d["summary"]["total_hosts"] == 1
    h = d["hosts"][0]
    assert h["ip"] == "10.9.43.12"
    assert h["hostname"] == "win01.cholamandalam.com"
    assert h["os_family"] == "windows"
    assert h["os_name"] == "Windows Server 2019"
    assert set(h["ports"]) >= {443, 1433, 3389}
    assert "SQL Server" in h["databases"]
    assert set(h["tls_versions"]) == {"TLSv1.2", "TLSv1.3"}
    # Deduplicated endpoints & certificates: 1 TLS endpoint, 2 unique certs (1 internal + 1 CT public)
    assert d["summary"]["tls_endpoints"] == 1
    assert d["summary"]["certificates"] == 2
    assert len(d["certificates"]) == 2

    # Two DIFFERENT IPs sharing the same PTR/LB hostname must stay TWO distinct hosts (never drop an IP!)
    _seed_job_assets(world[0], 1, nid, "discovery", [
        {"asset_type": "open_port", "target": "10.9.8.14", "location": "10.9.8.14:443", "protocol": "tls",
         "facts": {"port": 443, "protocol": "tls", "hostname": "shared-vip.cholamandalam.com"}},
        {"asset_type": "open_port", "target": "10.9.8.15", "location": "10.9.8.15:443", "protocol": "tls",
         "facts": {"port": 443, "protocol": "tls", "hostname": "shared-vip.cholamandalam.com"}},
    ])
    r2 = api("GET", "/1/cbom/sources/inventory/discovered")
    assert r2.status_code == 200
    ips2 = {h["ip"] for h in r2.json()["hosts"]}
    assert {"10.9.43.12", "10.9.8.14", "10.9.8.15"} == ips2


def test_chola_prod_kit_enables_ct_discovery():
    kit_text = (Path(__file__).resolve().parents[2] / "deploy" / "chola-prod" / "kit.py").read_text()
    assert '"CBOM_CT_DISCOVERY"' in kit_text






