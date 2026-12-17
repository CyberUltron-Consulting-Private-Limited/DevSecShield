"""Linux servers over SSH: read-only commands, Tier 1 as the login user, Tier 2 through exact sudo lines.

Safety rules:
* Host keys: ``pinned`` checks the customer's known_hosts; ``tofu`` pins per (address, port, key type) in the
  node's state directory, and once a host is pinned only the pinned key types are offered, so a server (or a
  man in the middle) cannot dodge the pin by presenting another key type; ``host_ca`` (#59) offers only OpenSSH host
  certificate types and trusts a certificate from one of the source's host CAs (``zs_scan_node.hostcert``).  A
  mismatch stops that target before any credential is sent.
* Authentication is tried once.  Keyboard-interactive is answered only for a single password prompt; anything
  else (OTP, Duo, several prompts) is reported as ``mfa_required``.  No agent, no local key files.
* Every command is from ``zs_scan_node.commands``; file paths come only from the Tier 2 find or sshd's own HostKey
  and Include lines (#116), must be absolute without control characters, and are shell-quoted (an Include wildcard
  under /etc/ssh goes unquoted only within ``commands.include_allowed``).  Commands run without a PTY, with stdin closed, a timeout and
  an output cap.
* Private key material never leaves the host: only ``openssl pkey -pubout`` (public half) and
  ``ssh-keygen -l`` (fingerprint) are run on key files.
"""
from __future__ import annotations

import concurrent.futures as cf
import io
import json
import os
import re
import shlex
import threading
import time
from dataclasses import dataclass
from typing import Any

import paramiko

from zs_scan_node import commands as C
from zs_scan_node import linux_parsers as P
from zs_scan_node.certparse import public_key_facts_from_pem
from zs_scan_node.collectors import ConfigError, skipped_never_scan, target_error
from zs_scan_node.jobctx import JobContext, LeaseLost
from zs_scan_node import errtext, netutil
from zs_scan_node.netutil import Target, expand_targets

OUTPUT_CAP = 4 * 1024 * 1024
CMD_TIMEOUT = 60
FILE_CMD_TIMEOUT = 20
MAX_FILES = 2000
RSA_ALGS = ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")
EOF_GRACE_S = 2.0  # how long Session.run waits for EOF after exit-status (output may still be on its way)
_pin_lock = threading.Lock()


class TargetFail(Exception):
    def __init__(self, status: str, error: str = "") -> None:
        super().__init__(error or status)
        self.status = status
        self.error = error


class _MFA(Exception):
    pass


# ----------------------------------------------------------------------------- host key pins
def _pins_path(state_dir: str) -> str:
    return os.path.join(state_dir, "known_hosts.json")


def load_pins(state_dir: str) -> dict[str, dict[str, str]]:
    try:
        with open(_pins_path(state_dir), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_pin(state_dir: str, host_port: str, key_type: str, fingerprint: str) -> None:
    with _pin_lock:
        pins = load_pins(state_dir)
        pins.setdefault(host_port, {})[key_type] = fingerprint
        tmp = _pins_path(state_dir) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(pins, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _pins_path(state_dir))


def forget_pins(state_dir: str, host_port: str) -> None:
    """#150: drop every pin of ``host_port`` (an admin's "forget"); the next connection pins on first use again."""
    replace_pins(state_dir, host_port, None)


def replace_pins(state_dir: str, host_port: str, pins_for_host: dict[str, str] | None) -> None:
    """#150: set (or with None remove) all pins of ``host_port`` at once, atomically, other hosts unchanged."""
    with _pin_lock:
        pins = load_pins(state_dir)
        if pins_for_host:
            pins[host_port] = dict(pins_for_host)
        else:
            pins.pop(host_port, None)
        tmp = _pins_path(state_dir) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(pins, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _pins_path(state_dir))


def _resets_for(config: dict, target: Target, port: int) -> list[dict]:
    """#150: the admin decisions ZeroShield sent with this job for this target (by the name the outcome showed) and
    port.  Anything malformed is ignored: a decision can only ever loosen a pin as the admin asked."""
    out = []
    for r in config.get("host_key_resets") or []:
        if not isinstance(r, dict) or not isinstance(r.get("id"), int) or r.get("target") != target.label:
            continue
        try:
            if int(r.get("port") or 22) != port:
                continue
        except (TypeError, ValueError):
            continue
        if r.get("action") == "forget" or (r.get("action") == "accept" and isinstance(r.get("fingerprint"), str)
                                           and r["fingerprint"].startswith("SHA256:")):
            out.append(r)
    return out


def _fp(key: paramiko.PKey) -> str:
    import base64
    import hashlib

    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def _algs_for(key_types: list[str]) -> list[str]:
    out = []
    for kt in key_types:
        out.extend(RSA_ALGS if kt == "ssh-rsa" else (kt,))
    return out


def _pinned_known_hosts(text: str) -> paramiko.HostKeys:
    hk = paramiko.HostKeys()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(line)
        except Exception:
            continue
        if entry is None:
            continue
        for name in entry.hostnames:
            hk.add(name, entry.key.get_name(), entry.key)
    return hk


# ----------------------------------------------------------------------------- key exchange
def _accept_rfc8731_curve25519(transport: Any) -> None:
    """(``transport``: the paramiko Transport open_session made on its gated socket; nothing here connects.)
    paramiko implements curve25519-sha256 under its libssh name only (``curve25519-sha256@libssh.org``); RFC 8731
    gave the same algorithm the name ``curve25519-sha256``, and a server that lists only that name (with post-quantum
    hybrids, for example) refused every login (CB-13).  The class does not use the name, so it serves both."""
    try:
        from paramiko.kex_curve25519 import KexCurve25519

        if "curve25519-sha256" in transport._kex_info or not KexCurve25519.is_available():
            return
        transport._kex_info = {**transport._kex_info, "curve25519-sha256": KexCurve25519}  # this transport only
        opts = transport.get_security_options()
        opts.kex = ("curve25519-sha256",) + tuple(k for k in opts.kex if k != "curve25519-sha256")
    except (ImportError, AttributeError, TypeError, ValueError):  # a paramiko without these internals: its own list
        return


def _server_algorithms(ctx: JobContext, target: Target, port: int) -> dict[str, list[str]] | None:
    """The server's KEXINIT lists, read through the network gate with one more unauthenticated connection, to say
    which of them the login could not use."""
    from zs_scan_node import sshprobe

    try:
        sock = netutil.connect(target.ip, port, ctx.never_scan, 10)
    except (netutil.Blocked, OSError):
        return None
    try:
        return sshprobe.read_kexinit(sock, time.monotonic() + 10)["lists"]
    except (sshprobe.ServerRefused, sshprobe.T.ProbeError, OSError):
        return None
    finally:
        sock.close()


def _incompatible(ctx: JobContext, target: Target, port: int, message: str) -> TargetFail:
    """paramiko found nothing in common with the server: name what the server offers and what the login needs."""
    lists = _server_algorithms(ctx, target, port) or {}
    if "kex algorithm" in message:
        offered = ", ".join(k for k in lists.get("kex") or []  # RFC 8308 / strict-KEX markers are not key exchanges
                            if k not in ("ext-info-s", "kex-strict-s-v00@openssh.com")) or "not readable"
        needs = ", ".join(("curve25519-sha256",) + tuple(paramiko.Transport._preferred_kex))
        return TargetFail("kex_unsupported", f"the server offers only key exchanges the scan node's SSH login cannot "
                                             f"use ({offered}); the login needs one of: {needs}"[:900])
    what, key = next(((w, k) for w, k in (("host key", "host_key_algs"), ("ciphers", "ciphers_s2c"),
                                          ("macs", "macs_s2c"), ("compression", "compression_s2c"))
                      if w in message), ("algorithms", ""))
    offered = ", ".join(lists.get(key) or []) or "not readable"
    return TargetFail("not_supported", f"the scan node's SSH login cannot use the server's {what} ({offered})"[:900])


# ----------------------------------------------------------------------------- credentials
def _load_private_key(text: str) -> paramiko.PKey:
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except Exception:
            continue
    raise ConfigError("the private key could not be loaded (unsupported type or encrypted)")


def _credentials(ctx: JobContext, config: dict, secrets: dict) -> dict[str, Any]:
    ctype = config.get("credential_type") or "node_key"
    if ctype == "node_key":
        path = ctx.node_private_key_path or os.path.join(ctx.state_dir, "id_ed25519")
        try:
            return {"key": paramiko.Ed25519Key.from_private_key_file(path)}
        except Exception as exc:
            raise ConfigError(f"the scan node's own SSH key is not available ({exc.__class__.__name__})") from None
    if ctype == "ssh_cert":
        if not secrets.get("private_key"):
            raise ConfigError("the SSH certificate credential has no private key")
        key = _load_private_key(secrets["private_key"])
        if secrets.get("ssh_certificate"):
            try:
                key.load_certificate(secrets["ssh_certificate"].strip())
            except Exception as exc:
                raise ConfigError(f"the SSH certificate does not match the key ({exc.__class__.__name__})") from None
        return {"key": key}
    if ctype == "ssh_ca":  # F1.4: the node's own key, certified by the team's SSH CA for this job (zs_scan_node.sshca)
        from zs_scan_node.sshca import CertSource, CertUnavailable

        ca = config.get("ssh_ca") if isinstance(config.get("ssh_ca"), dict) else {}
        if ca.get("error"):
            raise ConfigError(f"SSH CA: {ca['error']}")
        path = ctx.node_private_key_path or os.path.join(ctx.state_dir, "id_ed25519")
        from zs_scan_node import sshca_node as SN

        # a node CA (#61): ZeroShield sends a grant (at the claim and on every renewal) and this node signs it with
        # the customer's CA key file, reports it, and only then uses it; the other CAs send the certificate itself
        refresh = SN.adapt_refresher(ctx.state_dir, path, ctx.cert_refresher, ctx.cert_reporter)
        first = secrets.get("ssh_certificate")
        if isinstance(ca.get("node_sign"), dict):
            first = SN.sign_and_report(SN.NodeSigner.from_state(ctx.state_dir), ca["node_sign"],
                                       SN.node_public_line(path), ctx.cert_reporter)
        try:
            source = CertSource(path, first, ca.get("expires_in_s"), ca.get("refresh_before_s") or 120, refresh,
                                backdated_s=ca.get("backdated_s"))
            source.key()  # a certificate now (the claim's, or one asked for here), or the job fails with the reason
        except CertUnavailable as exc:
            raise ConfigError(f"SSH CA: {exc}") from None
        return {"cert_source": source}
    if ctype == "password":
        if not secrets.get("password"):
            raise ConfigError("no password is stored for this source")
        return {"password": secrets["password"]}
    if ctype == "vault":
        from zs_scan_node import vault

        ref = config.get("vault") or {}
        creds = vault.fetch(str(ref.get("provider")), str(ref.get("path") or ""), ctx.vault_prefix)
        for value in creds.values():
            ctx.scrubber.add(value)
        if creds.get("private_key"):
            key = _load_private_key(creds["private_key"])
            if creds.get("ssh_certificate"):
                key.load_certificate(creds["ssh_certificate"].strip())
            return {"key": key}
        if creds.get("password"):
            return {"password": creds["password"]}
        raise ConfigError("the vault secret has neither 'password' nor 'private_key'")
    raise ConfigError(f"credential type {ctype} is not supported")


# ----------------------------------------------------------------------------- session
@dataclass
class Session:
    transport: paramiko.Transport
    host_key: dict[str, Any]

    def run(self, command: str, timeout: float = CMD_TIMEOUT, binary: bool = False) -> tuple[int | None, Any, str, bool]:
        """(exit status, stdout, stderr, timed_out).  stdout is bytes when ``binary`` else str."""
        chan = self.transport.open_session(timeout=10)
        try:
            chan.settimeout(1.0)
            chan.exec_command(command)
            chan.shutdown_write()
            out, err = bytearray(), bytearray()
            deadline = time.monotonic() + timeout
            timed_out = False
            drain_until = None  # exit-status can arrive before the last output: wait for EOF, briefly
            while True:
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                progressed = False
                if chan.recv_ready():
                    data = chan.recv(65536)
                    if len(out) < OUTPUT_CAP:
                        out += data[: OUTPUT_CAP - len(out)]
                    progressed = True
                if chan.recv_stderr_ready():
                    data = chan.recv_stderr(65536)
                    if len(err) < 65536:
                        err += data[: 65536 - len(err)]
                    progressed = True
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    # OpenSSH sends exit-status when it reaps the command, possibly before it has read the command's
                    # last stdout/stderr bytes; those follow, then EOF.  Stop at EOF (or close), or after a short
                    # grace for a server that never sends EOF.
                    if getattr(chan, "eof_received", 0) or getattr(chan, "closed", False):
                        break
                    drain_until = drain_until or time.monotonic() + EOF_GRACE_S
                    if time.monotonic() >= drain_until:
                        break
                if not progressed:
                    time.sleep(0.02)
            status = chan.recv_exit_status() if not timed_out else None
            stdout: Any = bytes(out) if binary else out.decode("utf-8", "replace")
            return status, stdout, err.decode("utf-8", "replace"), timed_out
        finally:
            chan.close()

    def close(self) -> None:
        try:
            self.transport.close()
        except Exception:
            pass


def _cert_login_key(ctx: JobContext, source: Any) -> paramiko.PKey:
    """F1.4: the certificate key for this login.  When ZeroShield says the job must stop (409 "Stop this job", a
    revoked node token), the job is cancelled at once (the remaining targets are skipped) instead of every target
    failing one by one."""
    from zs_scan_node.api import Unauthorized
    from zs_scan_node.jobctx import LeaseLost
    from zs_scan_node.sshca import CertUnavailable

    try:
        return source.key()
    except CertUnavailable as exc:
        raise TargetFail("auth_failed", str(exc)) from None
    except (LeaseLost, Unauthorized) as exc:
        detail = str(exc)[:300] or exc.__class__.__name__
        ctx.cancel_reason = f"Stopped by ZeroShield: {detail}"
        ctx.cancel.set()
        raise TargetFail("error", f"ZeroShield stopped this job ({detail})") from None


def verified_host_policy(policy: str) -> bool:
    """Host-key policies that prove the server before a password goes to it: pinned known_hosts, or a host
    certificate from a listed CA (#59).  Trust on first use proves nothing."""
    return policy in ("pinned", "host_ca")


def handshake_budget(ctx: JobContext, config: dict) -> float:
    """#152: the source's "Timeout per server" bounds the SSH connect, banner, key exchange and login too (they
    were fixed at 10, 15 and 20 s), and never outlives the job."""
    return max(0.5, min(float(config.get("timeout_s") or 300), max(ctx.time_left(), 0.5)))


def _secs(value: float) -> str:
    return f"{value:g}"


def open_session(ctx: JobContext, target: Target, config: dict, creds: dict) -> Session:
    port = int(config.get("port") or 22)
    user = str(config.get("login_user") or "zs-cbom")
    policy = config.get("host_key_policy") or "tofu"
    host_port = f"{target.ip}:{port}"
    try:  # a never-scan target is skipped before anything else is judged: a name by every address it resolved to
        netutil.checked_target(target, ctx.never_scan)
    except netutil.Blocked as exc:
        raise TargetFail("skipped_never_scan", str(exc)) from None
    if "password" in creds and "key" not in creds and not verified_host_policy(policy):
        # a first-seen host key proves nothing, so a password could go to an impostor (whole ranges make that
        # easy): passwords go only to hosts pinned in known_hosts or proven by a host CA.  Key logins never reveal
        # the key.
        raise TargetFail("identity_unverified", "password logins need a pinned host key (known_hosts) or a host CA; "
                         "the password was not sent")
    budget = handshake_budget(ctx, config)
    try:  # the network gate: never-scan at connect time
        sock = netutil.connect(target.ip, port, ctx.never_scan, min(10.0, budget))
    except netutil.Blocked:
        raise TargetFail("skipped_never_scan", f"{target.ip} is on the never-scan list") from None
    except OSError as exc:  # refused, no route, timeout ...: in words (#153)
        raise TargetFail(*errtext.socket_problem(exc, target.ip, port)) from None
    transport = None
    try:
        transport = paramiko.Transport(sock)
        return _login(ctx, target, config, creds, transport, port, user, policy, host_port)
    except BaseException:
        # any failure after connecting (a refusal, a pin file or key error) closes the connection: a Transport that
        # never started does not close its socket itself
        if transport is not None:
            transport.close()
        sock.close()
        raise


def _ssh_failure(step: str, exc: BaseException, target: Target, port: int) -> str:
    """#153: what broke during the SSH handshake or login, in words (never the exception class)."""
    if isinstance(exc, EOFError):
        return f"{target.ip}:{port} closed the connection during {step}"
    if isinstance(exc, OSError):
        return f"{step} failed: " + errtext.socket_problem(exc, target.ip, port)[1]
    text = " ".join(str(exc).split())[:160]
    return f"{step} failed" + (f": {text}" if text else "")


def _login(ctx: JobContext, target: Target, config: dict, creds: dict, transport: paramiko.Transport, port: int,
           user: str, policy: str, host_port: str) -> Session:
    """Handshake, host key check and login on a connected ``transport`` (open_session closes it on any raise)."""
    budget = handshake_budget(ctx, config)
    transport.banner_timeout = min(15.0, budget)
    transport.auth_timeout = min(20.0, budget)
    _accept_rfc8731_curve25519(transport)
    pinned_types: list[str] = []
    if policy == "host_ca":
        from zs_scan_node import hostcert

        try:  # host certificates only: a plain host key never satisfies host_ca, so it is not negotiated
            transport.get_security_options().key_types = hostcert.offered_key_types(transport._key_info)
        except Exception as exc:
            transport.close()
            raise TargetFail("error", f"this scan node cannot offer host certificates ({exc.__class__.__name__})") from None
    elif policy == "pinned":
        hk = _pinned_known_hosts(config.get("known_hosts") or "")
        names = [target.label, target.ip] if port == 22 else [f"[{target.label}]:{port}", f"[{target.ip}]:{port}"]
        entry = None
        for name in names:
            entry = hk.lookup(name)
            if entry:
                break
        if not entry:
            transport.close()
            raise TargetFail("host_key_changed", "this host is not in the pinned known_hosts")
        pinned_types = list(entry.keys())
    else:
        resets = _resets_for(config, target, port)
        for r in resets:
            if r["action"] == "forget":  # #150: an admin chose to forget this host's remembered keys
                forget_pins(ctx.state_dir, host_port)
                ctx.host_key_reset_applied(r["id"])
                ctx.log("host key pins forgotten", target=target.label, port=port, reset=r["id"])
        pins = load_pins(ctx.state_dir).get(host_port, {})
        pinned_types = list(pins.keys())
    if pinned_types:
        try:
            transport.get_security_options().key_types = tuple(a for a in _algs_for(pinned_types)
                                                               if a in transport._key_info)
        except Exception:
            pass
    try:
        # paramiko's start_client returns quietly when ITS timeout passes first: leave the banner timeout room to fire
        transport.start_client(timeout=min(20.0, budget) + 2)
    except paramiko.SSHException as exc:
        transport.close()
        if "protocol banner" in str(exc).lower():  # #152: accepted TCP, never spoke SSH within the budget
            raise TargetFail("timeout", f"no SSH banner from {target.ip} within {_secs(transport.banner_timeout)} s "
                             "(not an SSH server, or sshd is hung)") from None
        if policy == "host_ca" and "key" in str(exc).lower():
            raise TargetFail("host_key_mismatch", "the server offers no host certificate (host_ca trusts only "
                             "certificates from the listed host CAs); nothing was sent") from None
        if pinned_types and "key" in str(exc).lower():
            raise TargetFail("host_key_changed", "the server no longer offers the pinned host key type") from None
        if isinstance(exc, paramiko.IncompatiblePeer):
            raise _incompatible(ctx, target, port, str(exc)) from None
        raise TargetFail("error", _ssh_failure("SSH handshake", exc, target, port)) from None
    except (EOFError, OSError) as exc:
        transport.close()
        raise TargetFail("error", _ssh_failure("SSH handshake", exc, target, port)) from None
    try:
        key = transport.get_remote_server_key()
    except paramiko.SSHException:  # the key exchange did not finish in time (start_client gave up quietly)
        transport.close()
        raise TargetFail("timeout", f"the SSH handshake with {target.ip} did not finish within {_secs(budget)} s") from None
    ktype, fp = key.get_name(), _fp(key)
    host_key = {"key_type": ktype, "bits": key.get_bits(), "fingerprint": fp}
    if policy == "host_ca":
        from zs_scan_node import hostcert

        blob = getattr(key, "public_blob", None)
        try:
            host_key["certificate"] = hostcert.check_host_certificate(
                blob.key_type if blob else ktype, blob.key_blob if blob else key.asbytes(), key.asbytes(),
                list(config.get("host_ca_keys") or []), [target.label, target.ip])
        except hostcert.HostCertRefused as exc:
            transport.close()
            raise TargetFail("host_key_mismatch", f"{exc}; nothing was sent") from None
        host_key["key_type"] = transport.host_key_type or blob.key_type  # the certificate type negotiated
    elif policy == "pinned":
        expected = entry.get(ktype) if entry else None
        if expected is None or expected.asbytes() != key.asbytes():
            transport.close()
            raise TargetFail("host_key_changed", f"host key {fp} does not match the pinned known_hosts")
    else:
        pins = load_pins(ctx.state_dir).get(host_port, {})
        accepted = [r for r in resets if r["action"] == "accept" and r["fingerprint"] == fp]
        if ktype in pins and pins[ktype] != fp:
            if not accepted:  # an accepted fingerprint is the only way past a changed key: any other key still fails
                transport.close()
                raise TargetFail("host_key_changed", f"host key changed (pinned {pins[ktype]}, now {fp})")
            # #150: the admin reviewed exactly this key; it replaces every pin of the host (a rebuilt server
            # changed them all, and the node offers only pinned key types)
            replace_pins(ctx.state_dir, host_port, {ktype: fp})
            host_key["accepted"] = True
            ctx.log("changed host key accepted", target=target.label, port=port, fingerprint=fp,
                    reset=accepted[0]["id"])
        elif ktype not in pins:
            save_pin(ctx.state_dir, host_port, ktype, fp)
            host_key["first_use"] = True
        for r in accepted:  # also when the key already matched (applied before, or pinned anew): nothing left to do
            ctx.host_key_reset_applied(r["id"])
    # authenticate once
    try:
        if "cert_source" in creds:  # F1.4: a certificate good for this login (renewed before it runs out)
            try:
                cert_key = _cert_login_key(ctx, creds["cert_source"])
            except TargetFail:
                transport.close()
                raise
            more = transport.auth_publickey(user, cert_key)
        elif "key" in creds:
            more = transport.auth_publickey(user, creds["key"])
        else:
            pw = creds["password"]
            try:
                more = transport.auth_password(user, pw, fallback=False)
            except paramiko.BadAuthenticationType as bad:
                if "keyboard-interactive" not in (bad.allowed_types or []):
                    raise
                def handler(_title, _instructions, prompts):
                    if len(prompts) == 0:
                        return []
                    if len(prompts) == 1 and "password" in str(prompts[0][0]).lower():
                        return [pw]
                    raise _MFA()
                more = transport.auth_interactive(user, handler)
        if more:
            transport.close()
            raise TargetFail("mfa_required", "the server asks for a second factor after the credential")
    except _MFA:
        transport.close()
        raise TargetFail("mfa_required", "the server asks for a one-time code or several prompts") from None
    except paramiko.BadAuthenticationType as exc:
        transport.close()
        raise TargetFail("auth_failed", f"the server does not allow this credential type ({', '.join(exc.allowed_types or [])})") from None
    except paramiko.AuthenticationException:
        transport.close()
        if "cert_source" in creds:  # F1.4: SSH cannot say why; say what the server had to accept (serial kept)
            raise TargetFail("auth_failed", creds["cert_source"].refusal_detail(user)) from None
        raise TargetFail("auth_failed", f"login as {user} was refused") from None
    except (paramiko.SSHException, EOFError, OSError) as exc:
        transport.close()
        raise TargetFail("error", _ssh_failure("the login", exc, target, port)) from None
    if not transport.is_authenticated():
        transport.close()
        raise TargetFail("auth_failed", f"login as {user} was refused")
    return Session(transport, host_key)


# ----------------------------------------------------------------------------- tier 2
SUDO_PASSWORD = ("a password is required", "a terminal is required", "no tty present")
SUDO_NOT_ALLOWED = ("is not allowed to execute", "may not run sudo", "is not in the sudoers file",
                    "not allowed to run sudo", "is not allowed to run sudo")


def run_tier2(sess: Session, check: str, binary: bool = False, timeout: float = 120) -> tuple[str, Any, str]:
    """('ok'|'password'|'not_allowed'|'missing'|'no_sudo'|'timeout'|'error', stdout, detail)

    'missing': sudo allowed the exact line but the program is not on the server ("command not found").  sudo -n
    answers a line it does not allow with "a password is required" before it looks for the file (sudo 1.9 on
    Debian 12, local lab round 5), so this is a missing package (iproute2 for ss, dmsetup), not a missing sudoers file.
    """
    last = ("not_allowed", b"" if binary else "", "")
    for argv in C.TIER2[check]:
        status, out, err, timed_out = sess.run(C.sudo_line(argv), timeout=timeout, binary=binary)
        low = err.lower()
        if timed_out:
            return "timeout", out, "command timed out"
        if any(s in low for s in SUDO_PASSWORD):
            # sudo asks for a password for any line that is not in the NOPASSWD allowlist (old or missing file)
            last = ("password", out, err.strip()[:200])
            continue
        if "sudo: command not found" in low or (status == 127 and "sudo" in low and not out):
            return "no_sudo", out, "sudo is not installed"
        if any(s in low for s in SUDO_NOT_ALLOWED):
            last = ("not_allowed", out, err.strip()[:200])
            continue
        if "command not found" in low and not out:
            last = ("missing", out, err.strip()[:200])
            continue
        return "ok", out, err.strip()[:200]
    return last


# ----------------------------------------------------------------------------- collection per target
def _t1(sess: Session, command: str, timeout: float = CMD_TIMEOUT) -> tuple[int | None, str, str]:
    status, out, err, timed_out = sess.run(C.tier1_line(command), timeout=timeout)
    return (None if timed_out else status), out, err


def _file_cmd(template: str, path: str) -> str:
    return C.tier1_line(template.format(file=shlex.quote(path)))


def collect_target(ctx: JobContext, target: Target, config: dict, creds: dict) -> tuple[str, str | None, int]:
    t_deadline = time.monotonic() + min(float(config.get("timeout_s") or 300), max(ctx.time_left(), 1))
    sess = open_session(ctx, target, config, creds)
    return collect_on_session(ctx, sess, target.label, config, t_deadline)


def collect_on_session(ctx: JobContext, sess: Any, label: str, config: dict,
                       t_deadline: float | None = None) -> tuple[str, str | None, int]:
    """Collect one host through an open session and close it.  ``sess`` is an SSH ``Session`` or zs-collect's
    ``LocalSession`` (the same ``run()`` contract and ``host_key``), so both paths run exactly the same commands and
    build exactly the same assets; ``label`` becomes every asset's target."""
    tier = int(config.get("tier") or 1)
    if t_deadline is None:
        t_deadline = time.monotonic() + min(float(config.get("timeout_s") or 300), max(ctx.time_left(), 1))
    loc = label
    own_pids = frozenset(getattr(sess, "exclude_pids", ()) or ())  # zs-collect's own processes: never reported
    emitted = 0

    def emit(*args, **kwargs):
        nonlocal emitted
        ctx.emit(*args, **kwargs)
        emitted += 1

    tier2: dict[str, tuple[str, Any, str]] = {}
    try:
        facts: dict[str, Any] = {"host_key": sess.host_key, "tier": tier}
        _, text, _ = _t1(sess, C.OS_RELEASE)
        facts["os"] = P.os_release(text)
        _, text, _ = _t1(sess, C.KERNEL)
        facts["kernel"] = text.strip()[:100]
        status, text, _ = _t1(sess, C.PACKAGES_DPKG, 120)
        if status != 0 or not text.strip():
            status, text, _ = _t1(sess, C.PACKAGES_RPM, 120)
        pkgs = P.packages(text) if status == 0 else []
        if status != 0:
            ctx.coverage(loc, "package list", "error", "neither dpkg-query nor rpm answered")
        status, text, _ = _t1(sess, C.CRYPTO_POLICY)
        facts["crypto_policy"] = text.strip()[:60] if status == 0 else None
        status, text, _ = _t1(sess, C.FIPS)
        facts["fips_enabled"] = text.strip() == "1" if status == 0 else None
        status, text, _ = _t1(sess, C.OPENSSL_VERSION)
        facts["openssl"] = P.openssl_version(text) if status == 0 else None
        for pkg in pkgs:
            emit("crypto_library", loc, f"package:{pkg['name']}", name=pkg["name"], facts={**pkg, "source": "package"})
        processes: dict[int, str] = {}
        status, text, _ = _t1(sess, C.PROCESSES)
        if status == 0:
            processes = P.ps_processes(text)
        # tier 2
        if tier >= 2:
            for check in ("listening_sockets", "process_crypto_libraries", "process_executables",
                          "sshd_effective_config", "disk_encryption", "block_devices"):
                if time.monotonic() > t_deadline:
                    break
                tier2[check] = run_tier2(sess, check)
                if tier2[check][0] == "no_sudo":
                    break
            if time.monotonic() < t_deadline and any(v[0] == "ok" for v in tier2.values()):
                tier2["key_and_certificate_files"] = run_tier2(sess, "key_and_certificate_files", binary=True, timeout=300)
            for check, (state, _out, detail) in tier2.items():
                if state != "ok":
                    ctx.coverage(loc, check, "not_installed" if state == "missing"
                                 else "denied" if state in ("password", "not_allowed", "no_sudo") else "error",
                                 detail or state)
        # sshd
        state, out, _ = tier2.get("sshd_effective_config", ("skip", "", ""))
        host_key_values: list[str] | None = None  # HostKey values of sshd's configuration (None: it was not read)
        if state == "ok" and out.strip():
            emit("ssh_server_config", loc, "sshd -T", name="sshd effective configuration",
                 facts=P.sshd_config(out, effective=True))
            host_key_values = [v for _k, v in P.sshd_directives(out, ("hostkey",))]  # sshd -T resolved the Includes
        else:
            status, text, _ = _t1(sess, C.SSHD_CONFIG)
            if status == 0 and text.strip():
                emit("ssh_server_config", loc, "/etc/ssh/sshd_config", name="sshd configuration (file)",
                     facts=P.sshd_config(text, effective=False))
                host_key_values = _file_host_key_values(ctx, sess, loc, text, 0, set())
        _host_keys(ctx, sess, loc, host_key_values, emit)
        # processes -> crypto libraries
        maps = P.proc_maps(tier2.get("process_crypto_libraries", ("", "", ""))[1] or "")
        exes = P.proc_exe(tier2.get("process_executables", ("", "", ""))[1] or "")
        listen = P.ss_listen(tier2.get("listening_sockets", ("", "", ""))[1] or "")
        ports_by_pid: dict[int, list[int]] = {}
        for sock_ in listen:
            for proc in sock_["processes"]:
                ports_by_pid.setdefault(proc["pid"], []).append(sock_["port"])
        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for pid, libs in maps.items():
            if pid in own_pids:
                continue
            exe = exes.get(pid) or ""
            for lib, deleted in libs.items():
                g = grouped.setdefault((exe, lib), {"exe": exe, "lib": lib, "pids": [], "deleted": False, "ports": [],
                                                    "process": processes.get(pid) or os.path.basename(exe)})
                g["pids"].append(pid)
                g["deleted"] = g["deleted"] or deleted
                g["ports"] = sorted(set(g["ports"]) | set(ports_by_pid.get(pid, [])))
        for (_exe, lib), g in list(grouped.items())[:1000]:
            g["pids"] = g["pids"][:20]
            emit("process_library", loc, lib, name=g["process"] or lib.rsplit("/", 1)[-1], facts=g)
        if listen:
            facts["listening"] = [{"port": s["port"], "address": s["address"],
                                   "process": (s["processes"][0]["name"] if s["processes"] else None)} for s in listen][:200]
        # disks
        state, out, _ = tier2.get("disk_encryption", ("skip", "", ""))
        crypt_rows = P.dmsetup_crypt(out) if state == "ok" else []
        luks: dict[str, int] = {}
        if crypt_rows:
            st, lout, _e = _t1(sess, C.LUKS_VERSIONS)
            luks = P.luks_versions(lout) if st == 0 else {}
        for row in crypt_rows:
            if row.get("device") in luks:
                row = {**row, "luks_version": luks[row["device"]]}
            emit("disk_encryption", loc, f"/dev/mapper/{row['name']}", name=row["name"], algorithm=row["cipher"],
                 key_size=row["effective_key_bits"], facts=row)
        state, out, _ = tier2.get("block_devices", ("skip", "", ""))
        if state == "ok":
            blocks = P.lsblk(out)
            facts["block_devices"] = blocks
            for b in blocks:
                if b["fstype"] == "crypto_LUKS":
                    emit("disk_encryption", loc, f"/dev/{b['name']}", name=b["name"], algorithm="LUKS",
                         facts={**b, "container": True})
        emit("os_crypto_policy", loc, "os", name=(facts.get("os") or {}).get("pretty_name") or "operating system",
             facts=facts)
        _service_and_config_crypto(sess, loc, emit)
        # files
        state, out, _ = tier2.get("key_and_certificate_files", ("skip", b"", ""))
        if tier < 2:
            ctx.coverage(loc, "key and certificate files", "not_supported",
                         "Tier 1 does not search for key and certificate files; use Tier 2")
        elif state == "ok":
            paths, truncated = P.find_print0(out if isinstance(out, bytes) else out.encode(), MAX_FILES)
            if truncated:
                ctx.coverage(loc, "key and certificate files", "truncated", f"only the first {MAX_FILES} files were read")
            trust: dict[str, list[str]] = {}
            for path in paths:
                if _is_trust_store(path) and P.classify_file(path) in ("pem", "cert"):
                    trust.setdefault(path.rsplit("/", 1)[0], []).append(path)
            for directory, files in trust.items():
                if len(files) > 1:  # e.g. /etc/pki/ca-trust/extracted/pem/directory-hash: one summary row
                    n_rows, folded = _trust_dir(ctx, sess, loc, directory, files, t_deadline)
                    emitted += n_rows
                    paths = [p for p in paths if p not in set(folded)]  # leaf certificates are inspected below
            for path in paths:
                if time.monotonic() > t_deadline or ctx.should_stop():
                    ctx.coverage(loc, "key and certificate files", "truncated", "time limit reached while reading files")
                    break
                emitted += _inspect_file(ctx, sess, loc, path)
        states = [v[0] for v in tier2.values() if v[0] != "missing"]
        if tier >= 2 and states and all(s != "ok" for s in states):
            status = "sudo_denied" if all(s == "password" for s in states) else "sudoers_missing"
            raise TargetFail(status, f"Tier 2 commands were refused by sudo; {emitted} Tier 1 results were kept")
        return "ok", None, emitted
    finally:
        sess.close()


# ----------------------------------------------------------------------------- SSH host keys (#116)
SSHD_DIR = "/etc/ssh/"  # sshd resolves a relative Include against this directory
MAX_HOST_KEY_PATHS = 10
MAX_INCLUDES = 10  # Include files (or patterns) read per server
MAX_INCLUDE_DEPTH = 3
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _refusal(value: str) -> str | None:
    """Why a path from sshd's configuration must not be used in a command (None: it may, shell-quoted)."""
    if _CONTROL_CHARS.search(value):
        return "contains control characters"
    if not value.startswith("/"):
        return "is not an absolute path"
    if not P.safe_path(value):
        return "is not a usable path"
    return None


def _include_patterns(value: str) -> list[str]:
    """The paths/patterns of one Include line (several may be given, double-quoted when they hold spaces)."""
    try:
        return shlex.split(value, comments=False, posix=True)
    except ValueError:  # an unbalanced quote: split on blanks, each part is still validated before use
        return value.split()


def _file_host_key_values(ctx: JobContext, sess: Any, loc: str, text: str, depth: int, seen: set[str]) -> list[str]:
    """Tier 1: the HostKey values of an sshd_config text in sshd's order, with the files its Include lines name read
    in place (nested Includes followed up to MAX_INCLUDE_DEPTH, at most MAX_INCLUDES files or patterns per server).
    A refused or unreadable Include is a coverage note; one that matches nothing is ignored, as sshd does."""
    out: list[str] = []
    for keyword, value in P.sshd_directives(text, ("hostkey", "include")):
        if keyword == "hostkey":
            out.append(value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value)
            continue
        for pattern in _include_patterns(value):
            if not _CONTROL_CHARS.search(pattern) and not pattern.startswith("/"):
                pattern = SSHD_DIR + pattern
            if pattern in seen:
                continue
            seen.add(pattern)
            shown = P.printable(pattern, 200)
            why = _refusal(pattern)
            wildcard = any(c in pattern for c in "*?[")
            if why is None and not C.include_allowed(pattern):
                why = ("is outside /etc/ssh (Tier 2 reads it with sshd -T)" if not pattern.startswith(SSHD_DIR)
                       or ".." in pattern.split("/") else
                       "is a wildcard pattern with characters other than letters, digits and ._/*?+-")
            if why:
                ctx.coverage(loc, f"ssh host keys: Include {shown}", "refused",
                             f"sshd_config Include {shown} {why}; it was not read")
                continue
            if depth >= MAX_INCLUDE_DEPTH or len(seen) > MAX_INCLUDES:
                ctx.coverage(loc, "ssh host keys: Include", "truncated",
                             f"sshd_config Include {shown} was not read (at most {MAX_INCLUDES} Include files, "
                             f"nested {MAX_INCLUDE_DEPTH} deep, are read)")
                continue
            status, included, err = _t1(sess, C.SSHD_INCLUDE.format(file=pattern if wildcard else shlex.quote(pattern)))
            if status == 0:
                out.extend(_file_host_key_values(ctx, sess, loc, included, depth + 1, seen))
            elif "permission denied" in (err or "").lower():
                ctx.coverage(loc, f"ssh host keys: Include {shown}", "denied",
                             f"sshd_config Include {shown} is not readable by the login user; HostKey lines in it "
                             "were not read (Tier 2 reads them with sshd -T)")
    return out


def _host_keys(ctx: JobContext, sess: Any, loc: str, configured: list[str] | None, emit) -> None:
    """One ``ssh_host_key`` per key sshd's configuration names (``configured: true``, the ``.pub`` beside each
    HostKey path), then the default /etc/ssh paths it does not name (``configured: false`` when the configuration
    has HostKey lines; no flag when it has none or was not read, since sshd then uses the defaults)."""
    named: list[str] = []
    for value in configured or []:
        why = _refusal(value)
        if why:
            shown = P.printable(value, 200)
            ctx.coverage(loc, f"ssh host keys: HostKey {shown}", "refused",
                         f"HostKey {shown} {why}; it was not read")
        elif value not in named:
            named.append(value)
    if len(named) > MAX_HOST_KEY_PATHS:
        ctx.coverage(loc, "ssh host keys", "truncated",
                     f"sshd's configuration names {len(named)} HostKey paths; the first {MAX_HOST_KEY_PATHS} were "
                     f"read, {len(named) - MAX_HOST_KEY_PATHS} more were not")
        named = named[:MAX_HOST_KEY_PATHS]
    defaults = {f"/etc/ssh/ssh_host_{t}_key" for t in C.HOST_KEY_TYPES}
    for path in named:
        pub = path + ".pub"
        status, text, err, _t = sess.run(_file_cmd(C.SSH_KEY_FINGERPRINT, pub), FILE_CMD_TIMEOUT)
        keys = P.ssh_keygen_l(text) if status == 0 else []
        shown = P.printable(P.display_path(pub), 200)
        for k in keys[:1]:
            emit("ssh_host_key", loc, P.display_path(pub), name=f"{k['type']} host key", algorithm=k["type"],
                 key_size=k["bits"], facts={**k, "configured": True})
        low = (err or "").lower()
        if keys:
            continue
        if "permission denied" in low:
            ctx.coverage(loc, f"ssh host keys: {shown}", "denied",
                         f"{shown} (beside HostKey {P.printable(path, 200)}) is not readable by the login user")
        elif path not in defaults or "no such file" not in low:  # sshd -T lists every default path, present or not
            ctx.coverage(loc, f"ssh host keys: {shown}", "error",
                         f"{shown} (beside HostKey {P.printable(path, 200)}) could not be read: "
                         f"{P.printable(err or 'no key in the file', 160).strip()}")
    for ktype in C.HOST_KEY_TYPES:
        path = f"/etc/ssh/ssh_host_{ktype}_key"
        if path in named:
            continue
        status, text, _ = _t1(sess, C.SSH_KEY_FINGERPRINT.format(file=path + ".pub"))
        for k in P.ssh_keygen_l(text) if status == 0 else []:
            emit("ssh_host_key", loc, path + ".pub", name=f"{k['type']} host key", algorithm=k["type"],
                 key_size=k["bits"], facts={**k, "configured": False} if configured else k)


def _inspect_file(ctx: JobContext, sess: Session, loc: str, real_path: str) -> int:
    """Inspect one file.  ``real_path`` is used only shell-quoted; ``path`` (newline/tab made visible) is reported."""
    kind = P.classify_file(real_path)
    path = P.display_path(real_path)
    n = 0
    if kind in ("pem", "cert"):
        status, out, err, timed_out = sess.run(_file_cmd(C.CERTS_IN_FILE, real_path), FILE_CMD_TIMEOUT)
        certs = P.storeutl_certs(out) if status == 0 else []
        if len(certs) > 1 and (_is_trust_store(path) or P.is_ca_bundle(certs)):
            # a system CA bundle: one summary row for its CA certificates instead of 100+ certificate rows; a leaf
            # (server) certificate kept in it is its own row (findings, certificate calendar)
            anchors, leaves = P.split_trust_anchors(certs)
            if anchors:
                ctx.emit("certificate", loc, path, name=f"Trust store ({len(anchors)} CA certificates)",
                         facts={"path": path, **_trust_summary(anchors)})
                n += 1
            for i, c in leaves[:200]:
                ctx.emit("certificate", loc, f"{path}#{i}", name=c.get("subject", ""), algorithm=c.get("key_alg"),
                         key_size=c.get("key_size"), facts={**c, "path": path, "index": i})
                n += 1
            return n
        for i, c in enumerate(certs[:200]):
            ctx.emit("certificate", loc, path if len(certs) == 1 else f"{path}#{i}", name=c.get("subject", ""),
                     algorithm=c.get("key_alg"), key_size=c.get("key_size"), facts={**c, "path": path, "index": i})
            n += 1
        if kind == "pem":
            status2, out2, _e, _t = sess.run(_file_cmd(C.HAS_PRIVATE_KEY, real_path), FILE_CMD_TIMEOUT)
            if status2 == 0 and out2.strip().isdigit() and int(out2.strip()) > 0:
                n += _private_key(ctx, sess, loc, real_path)
            elif not certs:
                readable = "Permission denied" not in err
                ctx.emit("certificate", loc, path, name=path.rsplit("/", 1)[-1],
                         facts={"path": path, "readable": readable, "parsed": False,
                                "detail": "no certificate found" if readable else "not readable at Tier 1"})
                n += 1
        elif not certs:
            ctx.emit("certificate", loc, path, name=path.rsplit("/", 1)[-1],
                     facts={"path": path, "readable": "Permission denied" not in err, "parsed": False,
                            "detail": (err.strip()[:160] or "no certificate found") if not timed_out else "timed out"})
            n += 1
    elif kind == "key":
        n += _private_key(ctx, sess, loc, real_path)
    elif kind == "ssh_private_key":
        status, out, err, _t = sess.run(_file_cmd(C.SSH_KEY_FINGERPRINT, real_path), FILE_CMD_TIMEOUT)
        keys = P.ssh_keygen_l(out) if status == 0 else []
        k = keys[0] if keys else {}
        ctx.emit("private_key", loc, path, name=path.rsplit("/", 1)[-1], algorithm=k.get("type"), key_size=k.get("bits"),
                 facts={"path": path, "format": "openssh", **k, "readable": bool(keys) or "Permission denied" not in err,
                        "parsed": bool(keys)})
        n += 1
    elif kind == "authorized_keys":
        status, out, err, _t = sess.run(_file_cmd(C.SSH_KEY_FINGERPRINT, real_path), FILE_CMD_TIMEOUT)
        keys = P.ssh_keygen_l(out) if status == 0 else []
        if not keys:
            ctx.emit("public_key", loc, path, name="authorized_keys",
                     facts={"path": path, "readable": "Permission denied" not in err, "parsed": False})
            n += 1
        for i, k in enumerate(keys[:200]):
            ctx.emit("public_key", loc, path if len(keys) == 1 else f"{path}#{i}", name=k.get("comment") or "authorized key",
                     algorithm=k["type"], key_size=k["bits"], facts={"path": path, **k, "authorized_key": True})
            n += 1
    elif kind == "keystore":
        status, out, err, timed_out = sess.run(_file_cmd(C.KEYSTORE_LIST, real_path), FILE_CMD_TIMEOUT)
        text = (out or "") + "\n" + (err or "")
        facts: dict[str, Any] = {"path": path}
        if status == 0:
            facts.update(P.keytool_list(out))
            facts["listed"] = True
            if facts.get("store_type") == "PKCS12" and not facts.get("entries"):
                facts.update({"password_protected": True,
                              "detail": "PKCS#12 entries are encrypted with the store password"})
        elif "command not found" in text or status == 127:
            facts.update({"listed": False, "reason": "keytool is not installed on this server"})
        elif "password" in text.lower() or "tampered" in text.lower():
            facts.update({"listed": False, "password_protected": True})
        elif "Permission denied" in text or "AccessDenied" in text:
            facts.update({"listed": False, "readable": False})
        else:
            facts.update({"listed": False, "reason": ("timed out" if timed_out else text.strip()[:160])})
        entries = facts.get("entry_list") or []
        first = entries[0] if entries else {}
        ctx.emit("keystore", loc, path, name=path.rsplit("/", 1)[-1], algorithm=first.get("key_alg"),
                 key_size=first.get("key_size"), facts=facts)
        n += 1 + _keystore_entries(ctx, loc, path, facts, entries)
    return n


def _keystore_entries(ctx: JobContext, loc: str, path: str, facts: dict[str, Any], entries: list[dict]) -> int:
    """CB-17: every listed keystore entry's certificate is judged as a certificate of its own (expiry, key size,
    signature); a store whose entries could not be read is a coverage row, never a store that looks empty."""
    if facts.get("password_protected"):
        ctx.coverage(loc, f"keystore {path}", "incomplete", "the store's entries are encrypted with its password; "
                     "the file is listed, its certificates are not judged", scope=[path], incomplete=True)
    elif facts.get("listed") is False and "keytool" in str(facts.get("reason") or ""):
        ctx.coverage(loc, "keystores (keytool)", "not_installed", "keytool is not installed on this server: JKS and "
                     "PKCS#12 files are listed, their certificates are not judged")
    n = 0
    for e in entries:
        alias = str(e.get("alias") or "")
        if not alias or not (e.get("not_after") or e.get("key_alg") or e.get("sig_alg")):
            continue  # an entry without a certificate (a secret-key entry) has nothing to judge
        cert = {k: e[k] for k in ("subject", "issuer", "serial", "not_before", "not_after", "sig_alg", "key_alg",
                                  "key_size", "self_signed", "fingerprint_sha256") if e.get(k) is not None}
        ctx.emit("certificate", loc, f"{path}#{alias}", name=e.get("subject") or alias, algorithm=e.get("key_alg"),
                 key_size=e.get("key_size"), facts={**cert, "source": "keystore", "keystore": path, "alias": alias,
                                                    "entry_type": e.get("entry_type"),
                                                    "store_type": facts.get("store_type")})
        n += 1
    return n


TRUST_DIRS = ("/etc/ssl/certs/", "/etc/pki/tls/certs/", "/etc/pki/ca-trust/", "/usr/local/share/ca-certificates/",
              "/usr/share/ca-certificates/", "/etc/ca-certificates/")
TRUST_NAMES = ("ca-certificates.crt", "ca-bundle.crt", "tls-ca-bundle.pem", "ca-bundle.trust.crt")


def _is_trust_store(path: str) -> bool:
    return path.startswith(TRUST_DIRS) or path.rsplit("/", 1)[-1] in TRUST_NAMES


def _trust_summary(certs: list[dict]) -> dict:
    return {"trust_store": True, "count": len(certs),
            "sha1_signed": sum(1 for c in certs if "sha1" in str(c.get("sig_alg", "")).lower()),
            "md5_signed": sum(1 for c in certs if "md5" in str(c.get("sig_alg", "")).lower()),
            "rsa_under_2048": sum(1 for c in certs if c.get("key_alg") == "RSA" and (c.get("key_size") or 0) < 2048),
            "expired": sum(1 for c in certs if (c.get("not_after") or "9") < _today())}


def _trust_dir(ctx: JobContext, sess: Session, loc: str, directory: str, files: list[str],
               deadline: float) -> tuple[int, list[str]]:
    """One summary row for the directory's CA certificates; returns (rows emitted, files folded into it).

    A file holding a leaf (server) certificate is not folded: the caller inspects it as its own certificate row."""
    certs: list[dict] = []
    read = 0
    folded: list[str] = []
    for path in files:
        if time.monotonic() > deadline or ctx.should_stop():
            folded.append(path)  # not read: stays in the summary's file count, as before
            continue
        status, out, _err, _t = sess.run(_file_cmd(C.CERTS_IN_FILE, path), FILE_CMD_TIMEOUT)
        file_certs = P.storeutl_certs(out) if status == 0 else []
        if file_certs and not all(P.is_trust_anchor(c) for c in file_certs):
            continue
        folded.append(path)
        if status == 0:
            certs.extend(file_certs)
            read += 1
    if not folded:
        return 0, folded
    ctx.emit("certificate", loc, P.display_path(directory), name=f"Trust store directory ({len(folded)} files)",
             facts={"path": P.display_path(directory), "files": len(folded), "files_read": read,
                    **_trust_summary(certs)})
    return 1, folded


def _today() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _private_key(ctx: JobContext, sess: Session, loc: str, real_path: str) -> int:
    status, out, err, timed_out = sess.run(_file_cmd(C.PUBLIC_HALF_OF_KEY, real_path), FILE_CMD_TIMEOUT)
    path = P.display_path(real_path)
    facts: dict[str, Any] = {"path": path}
    pub = public_key_facts_from_pem(out) if status == 0 else None
    low = err.lower()
    if pub:
        facts.update(pub)
        # read by the login user without sudo: anyone with that much access can copy the key
        facts.update({"encrypted": False, "readable": True})
        st, mode_out, _e, _t = sess.run(_file_cmd(C.FILE_MODE, real_path), FILE_CMD_TIMEOUT)
        mode = P.file_mode(mode_out) if st == 0 else None
        if mode is not None:
            facts.update({"mode": format(mode, "04o"), "world_readable": bool(mode & 0o004)})
    elif "permission denied" in low:
        facts.update({"readable": False})
    elif any(s in low for s in ("bad decrypt", "bad password", "maybe wrong password", "pass phrase", "unable to load key",
                                "could not read private key")):
        facts.update({"encrypted": True, "detail": "passphrase-protected or not a PEM/PKCS#8 key"})
    else:
        facts.update({"parsed": False, "detail": "timed out" if timed_out else err.strip()[:160]})
    ctx.emit("private_key", loc, path, name=path.rsplit("/", 1)[-1], algorithm=facts.get("key_alg"),
             key_size=facts.get("key_size"), facts=facts)
    return 1


def _service_and_config_crypto(sess: Session, loc: str, emit) -> None:
    """Tier 1 (no sudo): keys in running services' Environment=, per-service OpenSSL / Java crypto overrides, openssl
    enc command lines in cron jobs and local scripts, and nginx / Apache TLS directives.  Secret values never leave
    the parsers (only name, length and encoding); passphrases on command lines are only noted as present."""
    status, text, _ = _t1(sess, C.SERVICES, 60)
    services = P.systemd_services(text) if status == 0 else []
    modes: dict[str, int | None] = {}

    def mode_of(path: str | None) -> int | None:
        if not path:
            return None
        if path not in modes:
            st, out, _e, _t = sess.run(_file_cmd(C.FILE_MODE, path), FILE_CMD_TIMEOUT)
            modes[path] = P.file_mode(out) if st == 0 else None
        return modes[path]

    overrides: dict[str, dict[str, Any]] = {}
    for svc in services[:500]:
        frag = svc.get("fragment")
        for sec in svc["secrets"]:
            m = mode_of(frag)
            where = f"{frag or svc['unit']}:Environment={sec['name']}"
            emit("host_secret", loc, where, name=sec["name"], key_size=sec.get("key_bits"),
                 facts={**sec, "store": "systemd unit Environment=", "unit": svc["unit"], "file": frag,
                        "file_mode": format(m, "04o") if m is not None else None,
                        "world_readable": bool(m & 0o004) if m is not None else None,
                        "readable_by_any_user_via_systemctl": True})
        for kind, path in (("openssl_conf", svc.get("openssl_conf")), ("java_security", svc.get("java_security"))):
            if path:
                o = overrides.setdefault(path, {"kind": kind, "used_by": []})
                o["used_by"].append(svc["unit"])
                if kind == "java_security":
                    o["replaces_master_file"] = svc.get("java_override_replaces")
    for path, o in list(overrides.items())[:200]:
        st, out, err, _t = sess.run(_file_cmd(C.CRYPTO_DIRECTIVES, path), FILE_CMD_TIMEOUT)
        directives = P.crypto_directives(out) if st in (0, 1) else {}
        readable = st in (0, 1) and "permission denied" not in err.lower() and "no such file" not in err.lower()
        emit("crypto_config", loc, path, name=path.rsplit("/", 1)[-1],
             facts={**o, "path": path, "readable": readable, "directives": directives})
    status, text, _ = _t1(sess, C.OPENSSL_CLI_USES, 60)
    for use in (P.openssl_cli_uses(text) if status in (0, 1, 2) else [])[:200]:
        emit("crypto_config", loc, f"{use['file']}:{use['line']}", name=use["command"], algorithm=use.get("cipher"),
             facts={"kind": "openssl_cli", **use})
    status, text, _ = _t1(sess, C.WEB_TLS, 60)
    for path, cfg in list((P.web_tls(text) if status in (0, 1, 2) else {}).items())[:200]:
        emit("crypto_config", loc, path, name=path.rsplit("/", 1)[-1], facts={"kind": cfg["server"], "path": path, **cfg})


# ----------------------------------------------------------------------------- entry points
def _targets(ctx: JobContext, scope: dict, samples: bool = False) -> list[Target]:
    """The targets to collect; each skipped one gets an outcome naming the address and entry that matched (and in a
    connection test, ``samples=True``, a sample)."""
    reasons: dict[str, str] = {}
    targets, skipped = expand_targets(scope.get("targets") or [], ctx.never_scan, reasons=reasons)
    skipped_never_scan(ctx, skipped, reasons, samples=samples)
    return targets


def collect(ctx: JobContext, config: dict, secrets: dict, scope: dict) -> str:
    creds = _credentials(ctx, config, secrets)
    targets = _targets(ctx, scope)
    parallel = max(1, min(int(config.get("parallel") or 8), 64))
    guarded = "password" in creds  # CB-10: a password counts toward the account's lockout; a refused key does not

    def one(target: Target):
        started = time.monotonic()
        stop = ctx.should_stop()
        if stop:
            ctx.outcome(target.label, stop, started=started)
            return
        if target.ip is None:
            ctx.outcome(target.label, "unreachable", target.error, started=started)
            return
        skip = ctx.login_gate() if guarded else None
        if skip:
            ctx.outcome(target.label, skip, ctx.credential_skip_note(skip), started=started)
            return
        status = "error"
        try:
            status, err, n = collect_target(ctx, target, config, creds)
            ctx.outcome(target.label, status, err, started=started, assets=n)
            ctx.log("target done", target=target.label, status=status, assets=n)
        except TargetFail as fail:
            status = fail.status
            ctx.outcome(target.label, fail.status, fail.error, started=started)
            ctx.log("target failed", target=target.label, status=fail.status)
        except Exception as exc:  # never let one host kill the job
            ctx.outcome(target.label, "error", exc.__class__.__name__, started=started)
            ctx.log("target error", target=target.label, error=exc.__class__.__name__)
        finally:
            if guarded:
                ctx.login_done(status)

    with cf.ThreadPoolExecutor(max_workers=parallel) as pool:
        list(pool.map(one, targets))
    return None  # default summary from counts


def test(ctx: JobContext, config: dict, secrets: dict, scope: dict) -> str:
    try:
        creds = _credentials(ctx, config, secrets)
    except ConfigError as exc:
        for line in scope.get("targets") or []:
            ctx.samples.append({"target": line, "status": "error", "reachable": None, "login": False,
                                "privilege": None, "note": str(exc)})
        return str(exc)
    tier = int(config.get("tier") or 1)
    targets = _targets(ctx, scope, samples=True)
    if not targets:
        return f"{sum(1 for s in ctx.samples if s['status'] == 'ready')} of {len(ctx.samples)} samples ready"
    guarded = "password" in creds
    want_parallel = max(1, int(config.get("parallel") or 32))
    workers = 1 if guarded else min(want_parallel, max(1, len(targets)), 64)

    def _one(target: Target) -> dict:
        sample = {"target": target.label, "status": "ready", "reachable": False, "login": False,
                  "privilege": None if tier < 2 else False, "note": ""}
        try:
            _test_target(ctx, target, config, creds, tier, sample)
        except LeaseLost:
            raise
        except Exception as exc:  # noqa: BLE001 - an SSH (or any) error on one server fails its sample, never the job
            ctx.log("test target error", target=target.label, error=exc.__class__.__name__, level="warn")
            reachable, note = target_error(exc)
            # after a login the server was reached, whatever broke later (a socket error mid-session included)
            sample.update(status="error", reachable=True if sample["login"] else reachable, note=ctx.scrubber.text(note))
        return sample

    if workers == 1:
        for target in targets:
            ctx.samples.append(_one(target))
    else:
        with cf.ThreadPoolExecutor(max_workers=workers) as pool:
            for sample in pool.map(_one, targets):
                ctx.samples.append(sample)
    ready = sum(1 for s in ctx.samples if s["status"] == "ready")
    return f"{ready} of {len(ctx.samples)} samples ready"


def _test_target(ctx: JobContext, target: Target, config: dict, creds: dict, tier: int, sample: dict) -> None:
    """Fill ``sample`` for one server: login, host key and (Tier 2) sudo.  Raises on an unexpected error."""
    if target.ip is None:
        sample.update(status="unreachable", note=target.error or "could not resolve")
        return
    guarded = "password" in creds  # CB-10: a password counts toward the account's lockout; a refused key does not
    skip = ctx.login_gate() if guarded else None
    if skip:
        sample.update(status=skip, reachable=None, note=ctx.credential_skip_note(skip) or skip)
        return
    status = "error"  # an unexpected error still gives the login back to the credential breaker
    try:
        sess = open_session(ctx, target, config, creds)
        status = "ok"
    except TargetFail as fail:
        status = fail.status
        sample["reachable"] = None if fail.status.startswith("skipped_") else \
            fail.status not in ("unreachable", "refused", "timeout", "no_route")
        sample.update(status=fail.status, note=fail.error)
        return
    finally:
        if guarded:
            ctx.login_done(status)
    sample.update(reachable=True, login=True)
    missing = ""
    try:
        if tier >= 2:
            state, _out, detail = run_tier2(sess, "listening_sockets")
            if state == "missing":
                # ss is not installed (iproute2): ask sudo with sshd -T, which every server we log in to has
                missing = "; ss is not installed (package iproute2), so listening sockets are not read"
                state, _out, detail = run_tier2(sess, "sshd_effective_config")
            if state == "ok":
                sample["privilege"] = True
            else:
                sample["status"] = "sudo_denied" if state == "password" else "sudoers_missing"
                sample["note"] = ("sudo asks for a password: install the zs-cbom sudoers file with NOPASSWD"
                                  if state == "password" else
                                  "the zs-cbom sudoers file is missing or does not match; this server runs at Tier 1")
        first = (" (host key pinned on first use)" if sess.host_key.get("first_use") else
                 " (new host key accepted by a ZeroShield admin)" if sess.host_key.get("accepted") else "")
        if sample["status"] == "ready":
            sample["note"] = f"{sess.host_key['key_type']} {sess.host_key['fingerprint']}{first}{missing}"
    finally:
        sess.close()
