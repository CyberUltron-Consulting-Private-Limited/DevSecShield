"""End-to-end unit & TLS-stub tests for Chola auto-discovery features on the scan node:
* ARCON PAM runtime vault provider (bearer token, OAuth2 token exchange, 45-day rotation, private CA, trust_env=False)
* VMware vCenter / vSphere read-only REST collector (v7/8 /api + v6.7 /rest fallback, OS classification, TLS fail-closed)
* Active Directory computer enumeration (discovered_host emission, disabled account skip)
* Network discovery sweep enrichment (os_guess, winrm_https/rdp/ssh/database services, PTR hostname)
"""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from zs_scan_node import collectors as C
from zs_scan_node import vault as V
from zs_scan_node.collectors import ConfigError, network as N, vcenter as VC
from zs_scan_node.jobctx import JobContext
from zs_scan_node.netutil import NeverScan
from zs_scan_node.scrub import Scrubber


def _pki(tmp_path, cn="127.0.0.1"):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Chola Internal Root CA")])
    now = dt.datetime.now(dt.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
          .not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_p = tmp_path / "ca.pem"
    cert_p = tmp_path / "leaf.pem"
    key_p = tmp_path / "leaf.key"
    ca_p.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_p.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    return ca_p, cert_p, key_p


def _ctx(vault_prefix: str | None = None, kind: str = "collect", source_kind: str = "vcenter"):
    import time

    emitted: list[dict] = []
    ctx = JobContext(
        job_id=1, attempt=1, run_id=None, kind=kind, source_kind=source_kind,
        scrubber=Scrubber(), never_scan=NeverScan([]), deadline=time.monotonic() + 60.0,
        vault_prefix=vault_prefix,
    )
    orig_emit = ctx.emit

    def capture(asset_type, target, location, **kw):
        emitted.append({"asset_type": asset_type, "target": target, "location": location, **kw})
        return orig_emit(asset_type, target, location, **kw)

    ctx.emit = capture  # type: ignore[method-assign]
    return ctx, emitted


# ----------------------------------------------------------------------------- ARCON PAM Vault
def test_arcon_pam_oauth_rotation_private_ca_and_no_proxy(tmp_path, monkeypatch):
    ca, cert, key = _pki(tmp_path)
    state = {"password": "Day1-Password!", "auth_calls": 0, "secret_calls": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace")
            if self.path == "/arconToken":
                state["auth_calls"] += 1
                if "username=svc-arcon" in body and "password=arcon-secret" in body:
                    resp = json.dumps({"access_token": "tok-123"}).encode()
                    self.send_response(200)
                else:
                    resp = b"{}"
                    self.send_response(401)
            elif self.path == "/api/ServicePassword/GetTargetDevicePassword":
                state["secret_calls"] += 1
                if self.headers.get("Authorization") != "Bearer tok-123":
                    self.send_response(401)
                    self.end_headers()
                    return
                req = json.loads(body)
                if req.get("ServerIp") == "10.9.20.11" and req.get("UserName") == "svc-zscbom":
                    resp = json.dumps({"Result": {"Password": state["password"]}}).encode()
                    self.send_response(200)
                else:
                    resp = b"{}"
                    self.send_response(404)
            else:
                resp = b"{}"
                self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for k in ("ARCON_PAM_URL", "ARCON_PAM_TOKEN", "ARCON_PAM_USERNAME", "ARCON_PAM_PASSWORD",
                  "ARCON_PAM_CA_FILE", "ZS_VAULT_CA_FILE", "VAULT_CACERT", "VAULT_CAPATH"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("ARCON_PAM_URL", f"https://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("ARCON_PAM_USERNAME", "svc-arcon")
        monkeypatch.setenv("ARCON_PAM_PASSWORD", "arcon-secret")
        # Even with a broken corporate internet proxy configured, internal ARCON PAM MUST bypass it (trust_env=False)
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

        # 1. Fail-closed without CA
        with pytest.raises(ConfigError, match="ARCON PAM server certificate is not trusted"):
            V.fetch("arcon_pam", "cbom/10.9.20.11/svc-zscbom", "cbom")
        assert state["auth_calls"] == 0

        # 2. Prefix guard blocks paths outside cbom/
        monkeypatch.setenv("ARCON_PAM_CA_FILE", str(ca))
        with pytest.raises(ConfigError, match="outside the prefix"):
            V.fetch("arcon_pam", "other/10.9.20.11/svc-zscbom", "cbom")

        # 3. Initial fetch succeeds
        got1 = V.fetch("arcon_pam", "cbom/10.9.20.11/svc-zscbom", "cbom")
        assert got1["password"] == "Day1-Password!"
        assert V.setup_status("arcon_pam") == "ready"

        # 4. Simulate 45-day ARCON PAM password rotation -> zero changes needed in ZeroShield
        state["password"] = "Day45-Rotated-Password!"
        got2 = V.fetch("arcon_pam", "cbom/10.9.20.11/svc-zscbom", "cbom")
        assert got2["password"] == "Day45-Rotated-Password!"
    finally:
        srv.shutdown()
        srv.server_close()


# ----------------------------------------------------------------------------- VMware vCenter REST API
@pytest.mark.parametrize("legacy_rest", [False, True])
def test_vcenter_collector_discovers_linux_and_windows_vms_read_only(tmp_path, monkeypatch, legacy_rest):
    ca, cert, key = _pki(tmp_path)
    calls: list[tuple[str, str]] = []
    logged_out = []

    def wrap(obj):
        return {"value": obj} if legacy_rest else obj

    class VCHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            calls.append(("POST", self.path))
            expected = "/rest/com/vmware/cis/session" if legacy_rest else "/api/session"
            if self.path != expected:
                self._send(404, {})
                return
            auth = self.headers.get("Authorization") or ""
            want = "Basic " + base64.b64encode(b"zs-cbom@vsphere.local:vc-pass").decode()
            if auth != want:
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, wrap("vc-sid-999"))

        def do_DELETE(self):
            calls.append(("DELETE", self.path))
            if self.headers.get("vmware-api-session-id") == "vc-sid-999":
                logged_out.append(self.path)
            self._send(204, {})

        def do_GET(self):
            calls.append(("GET", self.path))
            if self.headers.get("vmware-api-session-id") != "vc-sid-999":
                self._send(401, {})
                return
            pfx = "/rest" if legacy_rest else "/api"
            if self.path == f"{pfx}/vcenter/vm":
                self._send(200, wrap([
                    {"vm": "vm-101", "name": "chola-kali-01", "power_state": "POWERED_ON", "guest_OS": "DEBIAN_12_64", "cpu_count": 4, "memory_size_MiB": 8192},
                    {"vm": "vm-102", "name": "chola-win-01", "power_state": "POWERED_ON", "guest_OS": "WINDOWS_2019_64", "cpu_count": 8, "memory_size_MiB": 16384},
                    {"vm": "vm-103", "name": "chola-off-01", "power_state": "POWERED_OFF", "guest_OS": "UBUNTU_64"},
                ]))
            elif self.path == f"{pfx}/vcenter/vm/vm-101/guest/identity":
                self._send(200, wrap({"host_name": "kali-01.chola.local", "ip_address": "10.9.20.15", "full_name": {"default_message": "Kali GNU/Linux Rolling"}}))
            elif self.path == f"{pfx}/vcenter/vm/vm-101/guest/networking/interfaces":
                self._send(200, wrap([{"ip": {"ip_addresses": [{"ip_address": "10.9.20.15"}, {"ip_address": "127.0.0.1"}]}}]))
            elif self.path == f"{pfx}/vcenter/vm/vm-102/guest/identity":
                self._send(200, wrap({"host_name": "win-app01.chola.local", "ip_address": "10.9.20.22", "full_name": "Microsoft Windows Server 2019 Standard"}))
            elif self.path == f"{pfx}/vcenter/vm/vm-102/guest/networking/interfaces":
                self._send(200, wrap([{"ip": {"ip_addresses": [{"ip_address": "10.9.20.22"}, {"ip_address": "10.9.40.22"}]}}]))
            else:
                self._send(404, {})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), VCHandler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        cfg = {
            "port": srv.server_port,
            "login_user": "zs-cbom@vsphere.local",
            "credential_type": "password",
            "ca_pem": ca.read_text(),
            "include_powered_off": False,
        }
        scope = {"targets": ["127.0.0.1"]}

        # 1. Without CA -> identity_unverified and NO auth POST reaches server
        ctx_bad, _ = _ctx()
        VC.test(ctx_bad, {**cfg, "ca_pem": None}, {"password": "vc-pass"}, scope)
        assert ctx_bad.samples[0]["status"] == "identity_unverified"
        assert not calls

        # 2. Save & Test with trusted CA
        ctx_t, _ = _ctx()
        summary = VC.test(ctx_t, cfg, {"password": "vc-pass"}, scope)
        assert "1 of 1 samples ready" in summary
        assert "3 VMs (2 powered on)" in ctx_t.samples[0]["note"]
        assert len(logged_out) == 1

        # 3. Full collect via dispatcher
        ctx_c, emitted = _ctx()
        status, err, _ = C.run_job(
            ctx_c, {"kind": "collect"}, scope,
            {"kind": "vcenter", "config": cfg, "secrets": {"password": "vc-pass"}},
        )
        assert (status, err) == ("success", None)
        assert len(emitted) == 2  # powered-off VM excluded by default
        by_vm = {e["facts"]["vm_id"]: e["facts"] for e in emitted}
        assert by_vm["vm-101"]["os_family"] == "linux"
        assert by_vm["vm-101"]["hostname"] == "kali-01.chola.local"
        assert by_vm["vm-101"]["ip"] == "10.9.20.15"
        assert by_vm["vm-102"]["os_family"] == "windows"
        assert by_vm["vm-102"]["hostname"] == "win-app01.chola.local"
        assert by_vm["vm-102"]["addresses"] == ["10.9.20.22", "10.9.40.22"]
        assert "vcenter_api" in C.CAPABILITIES
    finally:
        srv.shutdown()
        srv.server_close()


# ----------------------------------------------------------------------------- Network Discovery Enrichment
def test_network_discovery_enriches_os_services_and_ptr(monkeypatch):
    open_map = {
        ("10.9.20.10", 22): "open",
        ("10.9.20.10", 5432): "open",
        ("10.9.20.20", 5986): "open",
        ("10.9.20.20", 3389): "open",
        ("10.9.20.30", 22): "open",
        ("10.9.20.30", 5986): "open",
    }
    monkeypatch.setattr(N.NetworkScan, "tcp_open", lambda self, ip, port: open_map.get((ip, port), "silent"))
    monkeypatch.setattr(N, "_reverse_dns", lambda ip, timeout=0.5: "win-20.chola.local" if ip == "10.9.20.20" else None)

    ctx, emitted = _ctx()
    ctx.kind = "discovery"
    scope = {
        "ranges": [{"cidr": "10.9.20.10/32"}, {"cidr": "10.9.20.20/32"}, {"cidr": "10.9.20.30/32"}],
        "ports": [
            {"port": 22, "protocol": "ssh", "label": "SSH"},
            {"port": 5986, "protocol": "tls", "label": "WinRM HTTPS"},
            {"port": 3389, "protocol": "rdp", "label": "RDP"},
            {"port": 5432, "protocol": "starttls-postgres", "label": "PostgreSQL"},
        ],
    }
    N.run_network(ctx, scope, discovery_only=True)
    by_ip: dict[str, list[dict]] = {}
    for row in emitted:
        by_ip.setdefault(row["target"], []).append(row["facts"])
    assert by_ip["10.9.20.10"][0]["os_guess"] == "linux"
    assert set(by_ip["10.9.20.10"][0]["services"]) >= {"ssh", "database"}
    assert by_ip["10.9.20.20"][0]["os_guess"] == "windows"
    assert by_ip["10.9.20.20"][0]["winrm_https"] is True
    assert by_ip["10.9.20.20"][0]["hostname"] == "win-20.chola.local"
    assert by_ip["10.9.20.30"][0]["os_guess"] == "mixed"


# ----------------------------------------------------------------------------- Active Directory Computer Discovery
def test_active_directory_emits_active_computers_and_skips_disabled():
    from zs_scan_node.collectors import active_directory as AD

    class _FakeLdap:
        truncated = False

        def search(self, base, scope, filt, attrs, max_entries=1000):
            if "primaryGroupID=516" in filt and "!(primaryGroupID=516)" not in filt:
                return [("CN=CIFCLDCDC05,OU=Domain Controllers,DC=cholamandalam,DC=com", {
                    "sAMAccountName": [b"CIFCLDCDC05$"],
                    "dNSHostName": [b"CIFCLDCDC05.cholamandalam.com"],
                    "operatingSystem": [b"Windows Server 2019 Standard"],
                    "operatingSystemVersion": [b"10.0 (17763)"],
                    "userAccountControl": [b"532480"],
                    "msDS-SupportedEncryptionTypes": [b"24"],
                })]
            if "objectCategory=computer" in filt:
                return [
                    ("CN=APPWIN01,CN=Computers,DC=cholamandalam,DC=com", {
                        "sAMAccountName": [b"APPWIN01$"],
                        "dNSHostName": [b"appwin01.cholamandalam.com"],
                        "operatingSystem": [b"Windows Server 2019 Standard"],
                        "operatingSystemVersion": [b"10.0 (17763)"],
                        "userAccountControl": [b"4096"],
                    }),
                    ("CN=KALI01,CN=Computers,DC=cholamandalam,DC=com", {
                        "sAMAccountName": [b"KALI01$"],
                        "dNSHostName": [b"kali01.cholamandalam.com"],
                        "operatingSystem": [b"Kali GNU/Linux Rolling"],
                        "userAccountControl": [b"4096"],
                    }),
                    ("CN=OLDWIN,CN=Computers,DC=cholamandalam,DC=com", {
                        "sAMAccountName": [b"OLDWIN$"],
                        "dNSHostName": [b"oldwin.cholamandalam.com"],
                        "operatingSystem": [b"Windows Server 2012"],
                        "userAccountControl": [b"4098"],  # 0x2 = ACCOUNTDISABLE -> must be skipped
                    }),
                ]
            return []

    ctx, emitted = _ctx(source_kind="active_directory")
    dse = {"default_nc": "DC=cholamandalam,DC=com", "configuration_nc": None, "domain_functionality": 7}
    AD.read_domain(ctx, _FakeLdap(), dse, "10.9.57.71", discover_computers=True)
    discovered = [e for e in emitted if e["asset_type"] == "discovered_host"]
    by_host = {d["facts"]["hostname"]: d["facts"] for d in discovered}
    assert set(by_host.keys()) == {
        "CIFCLDCDC05.cholamandalam.com", "appwin01.cholamandalam.com", "kali01.cholamandalam.com",
    }
    assert "oldwin.cholamandalam.com" not in by_host
    assert by_host["appwin01.cholamandalam.com"]["os_family"] == "windows"
    assert by_host["kali01.cholamandalam.com"]["os_family"] == "linux"


def test_local_subnets_extracts_private_only_and_drops_public_docker_loopback():
    from zs_scan_node import netutil

    found: set[str] = set()
    netutil._subnets_from_text(
        "IPv4 Address: 10.9.43.132  DNS: 10.9.57.71  Proxy: 10.9.3.85  Bcast: 10.160.15.255  Net: 10.160.0.0  Public: 136.69.9.186  Loop: 127.0.0.1  Docker: 172.17.0.1",
        found,
    )
    assert found == {"10.9.43.0/24", "10.9.57.0/24", "10.9.3.0/24"}


