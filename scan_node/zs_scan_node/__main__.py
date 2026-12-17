import os
import sys

from zs_scan_node.agent import main


def _syn_selftest() -> bool:
    """One-shot port check used to prove the compiled binary. Not used in normal enrollment."""
    raw = os.environ.get("ZS_SYN_TARGETS", "").strip()
    cidr = os.environ.get("ZS_SYN_CIDR", "").strip()
    if not raw and not cidr:
        return False
    from zs_scan_node.collectors.synscan import sweep

    pairs: list[tuple[str, int]] = []
    if cidr:
        import ipaddress

        ports = [int(item) for item in os.environ.get("ZS_SYN_PORTS", "443").split(",") if item]
        network = ipaddress.ip_network(cidr, strict=False)
        hosts = list(network.hosts()) if network.num_addresses > 2 else [network.network_address]
        pairs.extend((str(ip), port) for ip in hosts for port in ports)
    for item in filter(None, raw.split(",")):
        ip, port = item.rsplit(":", 1)
        pairs.append((ip, int(port)))
    canary = None
    raw_canary = os.environ.get("ZS_SYN_CANARY", "").strip()
    if raw_canary:
        ip, port = raw_canary.rsplit(":", 1)
        canary = (ip, int(port))
    states, rate = sweep(pairs, reply_wait=2.0, canary=canary)
    open_pairs = [(ip, port) for (ip, port), state in states.items() if state == "open"]
    print(f"pairs={len(pairs)} rate={rate} open={len(open_pairs)}", flush=True)
    for ip, port in sorted(open_pairs):
        print(f"{ip}:{port} open", flush=True)
    sys.exit(0 if open_pairs else 1)


def _ssh_selftest() -> bool:
    """One-shot parallel SSH test_connection proof (proves >5 targets with no [:5] cap)."""
    raw = os.environ.get("ZS_SSH_TEST_TARGETS", "").strip()
    if not raw:
        return False
    import tempfile
    import time
    from collections import Counter
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from zs_scan_node.collectors import linux_ssh
    from zs_scan_node.jobctx import JobContext, Scrubber
    from zs_scan_node.netutil import NeverScan

    targets = [item.strip() for item in raw.split(",") if item.strip()]
    port = int(os.environ.get("ZS_SSH_TEST_PORT", "22"))
    user = os.environ.get("ZS_SSH_TEST_USER", "zs-cbom")
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "id_ed25519")
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        with open(key_path, "wb") as fh:
            fh.write(pem)
        os.chmod(key_path, 0o600)
        ctx = JobContext(
            job_id=1, attempt=1, run_id=None, kind="test_connection", source_kind="linux_servers",
            scrubber=Scrubber([]), never_scan=NeverScan([]),
            deadline=time.monotonic() + 300.0, state_dir=tmp,
            node_private_key_path=key_path, poster=None,
        )
        cfg = {
            "targets": targets, "port": port, "login_user": user,
            "credential_type": "node_key", "host_key_policy": "tofu",
            "tier": 1, "parallel": 32, "timeout_s": 5,
        }
        summary = linux_ssh.test(ctx, cfg, {}, {"targets": targets})
    by_status = Counter(s.get("status") for s in ctx.samples)
    print(f"targets={len(targets)} samples={len(ctx.samples)} summary={summary}", flush=True)
    for st, cnt in sorted(by_status.items()):
        print(f"status:{st}={cnt}", flush=True)
    for sample in ctx.samples[:5]:
        print(f"sample:{sample.get('target')} status={sample.get('status')} reachable={sample.get('reachable')} note={sample.get('note')}", flush=True)
    sys.exit(0 if len(ctx.samples) == len(targets) else 1)


def _feature_selftest() -> bool:
    """Prove the compiled binary: reverse tunnel, or the five-try update with rollback.

    ZS_FEATURE_SELFTEST=tunnel keeps the tunnel up for ZS_FEATURE_HOLD seconds.
    ZS_FEATURE_SELFTEST=update-bad rejects a wrong sha256 and leaves the current file untouched.
    ZS_FEATURE_SELFTEST=update-rollback runs ZS_UPDATE_PROBE (commands split by |) and restores
    the previous file after five failures.
    """
    mode = (os.environ.get("ZS_FEATURE_SELFTEST") or "").strip()
    if not mode:
        return False
    if mode == "tunnel":
        import time

        from zs_scan_node.tunnel import start_tunnel

        thread = start_tunnel()
        if thread is None:
            print("TUNNEL_OFF", flush=True)
            sys.exit(1)
        time.sleep(float(os.environ.get("ZS_FEATURE_WAIT") or "4"))
        print("TUNNEL_STARTED", flush=True)
        time.sleep(float(os.environ.get("ZS_FEATURE_HOLD") or "25"))
        print("TUNNEL_HOLD_DONE", flush=True)
        sys.exit(0)
    if mode == "update-bad":
        from zs_scan_node.updater import apply_update

        try:
            apply_update(os.environ["ZS_UPDATE_CURRENT"], os.environ["ZS_UPDATE_NEW"], os.environ["ZS_UPDATE_SHA"])
        except ValueError as exc:
            print(f"UPDATE_REJECTED {exc}", flush=True)
            sys.exit(0)
        print("UPDATE_ACCEPTED", flush=True)
        sys.exit(1)
    if mode == "update-rollback":
        from zs_scan_node.updater import apply_update

        probe = [part for part in (os.environ.get("ZS_UPDATE_PROBE") or "").split("|") if part]
        err = apply_update(
            os.environ["ZS_UPDATE_CURRENT"], os.environ["ZS_UPDATE_NEW"], os.environ["ZS_UPDATE_SHA"], probe or None,
        )
        print(err or "UPDATE_OK", flush=True)
        sys.exit(0)
    print("UNKNOWN_FEATURE", flush=True)
    sys.exit(1)


if not _feature_selftest() and not _syn_selftest() and not _ssh_selftest():
    main()
