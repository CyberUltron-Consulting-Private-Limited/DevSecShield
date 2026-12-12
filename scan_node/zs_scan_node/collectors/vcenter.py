"""VMware vCenter / vSphere read-only inventory discovery collector (pure httpx, zero extra deps).

Connects directly inside the customer's network (``trust_env=False``: never through the outbound internet proxy),
verifies the vCenter TLS certificate against ``ca_pem`` (or the system store) before sending any credential, and
enumerates virtual machines (name, power state, guest OS family, VMware Tools FQDN, and NIC IP addresses) via the
vSphere Automation REST API:

* vCenter 7.0 U2+ / 8.x: ``POST /api/session``, ``GET /api/vcenter/vm``,
  ``GET /api/vcenter/vm/{vm}/guest/identity``, ``GET /api/vcenter/vm/{vm}/guest/networking/interfaces``,
  ``DELETE /api/session``;
* vCenter 6.7 / 7.0 fallback: ``POST /rest/com/vmware/cis/session``, ``GET /rest/vcenter/vm``, etc.

Only read-only endpoints are called; no VM power, console, or configuration endpoint is ever touched.
"""
from __future__ import annotations

import base64
import concurrent.futures as cf
import contextlib
import ipaddress
import os
import ssl
import tempfile
import time
from typing import Any

import httpx

from zs_scan_node import errtext, netutil
from zs_scan_node.collectors import ConfigError, skipped_never_scan, target_error
from zs_scan_node.jobctx import JobContext, LeaseLost, register_asset_types
from zs_scan_node.netutil import Blocked, Target, checked_ip, expand_targets, is_ip, resolve_checked
from zs_scan_node.scrub import printable

register_asset_types("discovered_host")

MAX_VMS = 10_000
MAX_GUEST_WORKERS = 8
CONNECT_TIMEOUT_S = 10.0
READ_TIMEOUT_S = 25.0

_WINDOWS_TOKENS = ("win", "windows")
_LINUX_TOKENS = (
    "linux", "ubuntu", "debian", "rhel", "centos", "fedora", "sles", "suse", "oracle", "kali",
    "alma", "rocky", "amazon", "photon", "freebsd", "unix", "opensuse", "coreos", "flatcar",
)


class _Fail(Exception):
    def __init__(self, status: str, error: str):
        super().__init__(error)
        self.status = status
        self.error = error


def classify_guest_os(guest_os: str | None, full_name: str | None = None) -> str:
    """Map vSphere GuestOS enum / guest identity full_name into ``linux`` | ``windows`` | ``other``."""
    hay = f"{guest_os or ''} {full_name or ''}".lower()
    if any(tok in hay for tok in _WINDOWS_TOKENS):
        return "windows"
    if any(tok in hay for tok in _LINUX_TOKENS):
        return "linux"
    return "other"


def _usable_ip(text: str | None) -> str | None:
    if not text:
        return None
    try:
        addr = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return None
    return str(addr)


def _password(ctx: JobContext, config: dict, secrets: dict) -> str:
    if config.get("credential_type") == "vault":
        from zs_scan_node import vault

        ref = config.get("vault") or {}
        creds = vault.fetch(str(ref.get("provider") or ""), str(ref.get("path") or ""), ctx.vault_prefix)
        pw = creds.get("password")
    else:
        pw = secrets.get("password")
    if not pw:
        raise ConfigError("no password is stored for this vCenter source")
    ctx.scrubber.add(pw)
    return pw


@contextlib.contextmanager
def _ca_file(config: dict):
    pem = (config.get("ca_pem") or "").strip()
    if not pem:
        yield None
        return
    fd, path = tempfile.mkstemp(prefix="zs-vcenter-ca-", suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(pem)
        yield path
    finally:
        with contextlib.suppress(OSError):
            os.unlink(path)


def _ssl_context(ca_path: str | None) -> ssl.SSLContext:
    try:
        return ssl.create_default_context(cafile=ca_path) if ca_path else ssl.create_default_context()
    except (OSError, ssl.SSLError) as exc:
        raise ConfigError(f"vCenter CA certificate cannot be loaded ({exc})") from None


def _check_target(ctx: JobContext, target: Target) -> str:
    if target.ip is None:
        raise _Fail("unreachable", target.error or "target could not be resolved")
    if is_ip(target.label):
        try:
            return checked_ip(target.ip, ctx.never_scan)
        except Blocked as exc:
            raise _Fail("skipped_never_scan", str(exc)) from None
    try:
        ip, _ = resolve_checked(target.label, ctx.never_scan)
        return ip
    except Blocked as exc:
        raise _Fail("skipped_never_scan", str(exc)) from None
    except OSError as exc:
        raise _Fail("unreachable", f"DNS lookup failed for {target.label} ({exc})") from None


def _unwrap(body: Any) -> Any:
    """vCenter 6.7/7.0 /rest API wraps payloads in ``{"value": ...}``; vCenter 7.0 U2+/8.x /api returns raw JSON."""
    if isinstance(body, dict) and set(body.keys()) == {"value"}:
        return body["value"]
    return body


def _http_error(exc: BaseException, host: str, port: int) -> _Fail:
    verify = errtext.tls_verify_problem(exc)
    if not verify and (isinstance(exc, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(exc) or "certificate verify failed" in str(exc).lower()):
        verify = str(exc)
    if verify:
        return _Fail("identity_unverified",
                     f"the vCenter TLS certificate is not trusted for {host} ({verify}): upload the CA certificate "
                     "that issued it, or list vCenter by the name in its certificate. The password was not sent")
    status, note = errtext.socket_problem(exc, host, port)
    return _Fail(status, note)


def _client_for(host: str, port: int, ssl_ctx: ssl.SSLContext) -> httpx.Client:
    # trust_env=False: internal vCenter never routes through the outbound internet proxy
    return httpx.Client(
        base_url=f"https://{host}:{port}",
        verify=ssl_ctx,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(READ_TIMEOUT_S, connect=CONNECT_TIMEOUT_S),
    )


def _open_session(client: httpx.Client, username: str, password: str, host: str, port: int) -> tuple[str, str]:
    """Authenticate and return ``(api_prefix, session_id)`` where ``api_prefix`` is ``/api`` or ``/rest``."""
    raw = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {raw}", "Accept": "application/json"}
    try:
        r = client.post("/api/session", headers=headers)
    except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
        raise _http_error(exc, host, port) from None
    if r.status_code in (200, 201):
        sid = _unwrap(r.json())
        if isinstance(sid, str) and sid:
            return "/api", sid
        raise _Fail("error", "vCenter /api/session returned no session id")
    if r.status_code in (401, 403):
        raise _Fail("auth_failed", f"vCenter refused credentials (HTTP {r.status_code})")
    if r.status_code == 404:
        # Fallback for vCenter 6.7 / early 7.0
        try:
            r2 = client.post("/rest/com/vmware/cis/session", headers=headers)
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            raise _http_error(exc, host, port) from None
        if r2.status_code in (200, 201):
            sid = _unwrap(r2.json())
            if isinstance(sid, str) and sid:
                return "/rest", sid
            raise _Fail("error", "vCenter /rest/com/vmware/cis/session returned no session id")
        if r2.status_code in (401, 403):
            raise _Fail("auth_failed", f"vCenter refused credentials (HTTP {r2.status_code})")
        raise _Fail("error", f"vCenter session endpoint answered HTTP {r2.status_code}")
    raise _Fail("error", f"vCenter session endpoint answered HTTP {r.status_code}")


def _close_session(client: httpx.Client, prefix: str, sid: str) -> None:
    path = "/api/session" if prefix == "/api" else "/rest/com/vmware/cis/session"
    with contextlib.suppress(Exception):
        client.delete(path, headers={"vmware-api-session-id": sid}, timeout=5.0)


def _list_vms(client: httpx.Client, prefix: str, sid: str, host: str, port: int) -> list[dict[str, Any]]:
    try:
        r = client.get(f"{prefix}/vcenter/vm", headers={"vmware-api-session-id": sid, "Accept": "application/json"})
    except httpx.HTTPError as exc:
        raise _http_error(exc, host, port) from None
    if r.status_code == 403:
        raise _Fail("rbac_denied", "vCenter account lacks read permission on /vcenter/vm (needs System.Read)")
    if r.status_code == 401:
        raise _Fail("auth_failed", "vCenter session was rejected")
    if r.status_code != 200:
        raise _Fail("error", f"vCenter VM listing answered HTTP {r.status_code}")
    data = _unwrap(r.json())
    if not isinstance(data, list):
        return []
    return [row for row in data if isinstance(row, dict)][:MAX_VMS]


def _guest_details(client: httpx.Client, prefix: str, sid: str, vm_id: str) -> dict[str, Any]:
    """Read VMware Tools guest identity (FQDN, IP, full OS name) and NIC IPs. Best-effort per VM."""
    headers = {"vmware-api-session-id": sid, "Accept": "application/json"}
    hostname: str | None = None
    primary_ip: str | None = None
    full_os: str | None = None
    ips: list[str] = []

    with contextlib.suppress(Exception):
        r = client.get(f"{prefix}/vcenter/vm/{vm_id}/guest/identity", headers=headers, timeout=8.0)
        if r.status_code == 200:
            ident = _unwrap(r.json())
            if isinstance(ident, dict):
                h = ident.get("host_name")
                if isinstance(h, str) and h.strip():
                    hostname = printable(h.strip().rstrip("."), 253)
                ip = _usable_ip(ident.get("ip_address"))
                if ip:
                    primary_ip = ip
                    ips.append(ip)
                fn = ident.get("full_name")
                if isinstance(fn, dict):
                    fn = fn.get("default_message") or fn.get("id")
                if isinstance(fn, str) and fn.strip():
                    full_os = printable(fn.strip(), 160)
                family = ident.get("family")
                if isinstance(family, str) and family.strip() and not full_os:
                    full_os = printable(family.strip(), 80)

    with contextlib.suppress(Exception):
        r = client.get(f"{prefix}/vcenter/vm/{vm_id}/guest/networking/interfaces", headers=headers, timeout=8.0)
        if r.status_code == 200:
            nics = _unwrap(r.json())
            if isinstance(nics, list):
                for nic in nics:
                    if not isinstance(nic, dict):
                        continue
                    ip_block = nic.get("ip")
                    addrs = ip_block.get("ip_addresses") if isinstance(ip_block, dict) else []
                    for entry in addrs or []:
                        raw_ip = entry.get("ip_address") if isinstance(entry, dict) else entry
                        ip = _usable_ip(raw_ip)
                        if ip and ip not in ips:
                            ips.append(ip)
                            if primary_ip is None:
                                primary_ip = ip

    return {"hostname": hostname, "ip": primary_ip, "addresses": ips[:16], "full_os": full_os}


def collect_target(ctx: JobContext, target: Target, config: dict, password: str, ssl_ctx: ssl.SSLContext) -> int:
    _check_target(ctx, target)
    port = int(config.get("port") or 443)
    username = str(config.get("login_user") or "")
    include_off = bool(config.get("include_powered_off", False))
    emitted = 0
    with _client_for(target.label, port, ssl_ctx) as client:
        prefix, sid = _open_session(client, username, password, target.label, port)
        try:
            vms = _list_vms(client, prefix, sid, target.label, port)
            selected = [vm for vm in vms if include_off or str(vm.get("power_state") or "").upper() == "POWERED_ON"]

            def read_one(vm: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
                if ctx.should_stop():
                    return vm, {}
                vm_id = str(vm.get("vm") or "")
                if not vm_id or str(vm.get("power_state") or "").upper() != "POWERED_ON":
                    return vm, {"hostname": None, "ip": None, "addresses": [], "full_os": None}
                return vm, _guest_details(client, prefix, sid, vm_id)

            workers = max(1, min(int(config.get("parallel") or 4), MAX_GUEST_WORKERS))
            with cf.ThreadPoolExecutor(max_workers=workers) as pool:
                for vm, guest in pool.map(read_one, selected):
                    if ctx.should_stop():
                        break
                    vm_id = str(vm.get("vm") or "")
                    vm_name = printable(str(vm.get("name") or vm_id or "vm"), 128)
                    power = str(vm.get("power_state") or "UNKNOWN").upper()
                    guest_os = str(vm.get("guest_OS") or "")
                    full_os = guest.get("full_os") or guest_os
                    os_family = classify_guest_os(guest_os, full_os)
                    hostname = guest.get("hostname")
                    ip = guest.get("ip")
                    addresses = guest.get("addresses") or ([ip] if ip else [])
                    facts = {
                        "source": "vcenter",
                        "vcenter": target.label,
                        "vm_id": vm_id,
                        "vm_name": vm_name,
                        "hostname": hostname,
                        "ip": ip,
                        "addresses": addresses,
                        "os_family": os_family,
                        "os_name": full_os or None,
                        "guest_os": guest_os or None,
                        "power_state": power,
                        "cpu_count": vm.get("cpu_count"),
                        "memory_size_mib": vm.get("memory_size_MiB"),
                    }
                    loc = f"vcenter:{target.label}/{vm_id or vm_name}"
                    ctx.emit("discovered_host", target.label, loc, name=hostname or vm_name, facts=facts)
                    emitted += 1
        finally:
            _close_session(client, prefix, sid)
    return emitted


def collect(ctx: JobContext, config: dict, secrets: dict, scope: dict) -> str | None:
    password = _password(ctx, config, secrets)
    reasons: dict[str, str] = {}
    targets, skipped = expand_targets(scope.get("targets") or [], ctx.never_scan, reasons=reasons)
    skipped_never_scan(ctx, skipped, reasons)

    with _ca_file(config) as ca_path:
        ssl_ctx = _ssl_context(ca_path)
        for target in targets:
            started = time.monotonic()
            stop = ctx.should_stop()
            if stop:
                ctx.outcome(target.label, stop, started=started)
                continue
            skip = ctx.login_gate()
            if skip:
                ctx.outcome(target.label, skip, ctx.credential_skip_note(skip), started=started)
                continue
            status = "error"
            try:
                n = collect_target(ctx, target, config, password, ssl_ctx)
                status = "ok"
                ctx.outcome(target.label, "ok", started=started, assets=n)
            except _Fail as fail:
                status = fail.status
                ctx.outcome(target.label, fail.status, fail.error, started=started)
            except LeaseLost:
                raise
            except Exception as exc:  # noqa: BLE001
                ctx.log("vcenter target error", target=target.label, error=exc.__class__.__name__, level="warn")
                ctx.outcome(target.label, "error", exc.__class__.__name__, started=started)
            finally:
                ctx.login_done(status)
    return None


def test(ctx: JobContext, config: dict, secrets: dict, scope: dict) -> str:
    try:
        password = _password(ctx, config, secrets)
    except ConfigError as exc:
        ctx.samples.append({"target": "-", "status": "error", "reachable": None, "login": False, "privilege": None,
                            "note": str(exc)})
        return str(exc)
    reasons: dict[str, str] = {}
    targets, skipped = expand_targets(scope.get("targets") or [], ctx.never_scan, reasons=reasons)
    skipped_never_scan(ctx, skipped, reasons, samples=True)
    port = int(config.get("port") or 443)
    username = str(config.get("login_user") or "")

    with _ca_file(config) as ca_path:
        ssl_ctx = _ssl_context(ca_path)
        for target in targets[:5]:
            sample: dict[str, Any] = {"target": target.label, "status": "ready", "reachable": False, "login": False,
                                      "privilege": None, "note": ""}
            skip = ctx.login_gate() if target.ip is not None else None
            if target.ip is None:
                sample.update(status="unreachable", note=target.error or "")
            elif skip:
                sample.update(status=skip, reachable=None, note=ctx.credential_skip_note(skip) or skip)
            else:
                status = "error"
                try:
                    _check_target(ctx, target)
                    with _client_for(target.label, port, ssl_ctx) as client:
                        prefix, sid = _open_session(client, username, password, target.label, port)
                        try:
                            vms = _list_vms(client, prefix, sid, target.label, port)
                        finally:
                            _close_session(client, prefix, sid)
                    powered = sum(1 for v in vms if str(v.get("power_state") or "").upper() == "POWERED_ON")
                    sample.update(
                        reachable=True, login=True, privilege=True,
                        note=f"vCenter reachable ({prefix}): {len(vms)} VMs ({powered} powered on)",
                    )
                    status = "ok"
                except _Fail as fail:
                    status = fail.status
                    sample.update(status=fail.status, reachable=fail.status not in ("unreachable", "timeout"),
                                  login=fail.status == "rbac_denied", note=fail.error)
                except LeaseLost:
                    raise
                except Exception as exc:  # noqa: BLE001
                    reachable, note = target_error(exc)
                    sample.update(status="error", reachable=reachable, login=False, note=ctx.scrubber.text(note))
                finally:
                    ctx.login_done(status)
            ctx.samples.append(sample)
    ready = sum(1 for s in ctx.samples if s["status"] == "ready")
    return f"{ready} of {len(ctx.samples)} samples ready"
