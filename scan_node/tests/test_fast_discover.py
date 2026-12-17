"""Non-blocking discovery sweep: an open port is found, a refused port is closed,
and the fan-out steps down when recorded."""
from __future__ import annotations

import socket
import time

from zs_scan_node.collectors.fast_discover import CAPS, lower_cap, run_fast_discovery, sweep_connects
from zs_scan_node.collectors.synscan import SRC_PORT, build_syn, checksum, lower_rate, parse_reply, RATES
from zs_scan_node.jobctx import JobContext
from zs_scan_node.netutil import NeverScan
from zs_scan_node.scrub import Scrubber


def test_syn_packet_parses_as_open_and_the_rate_steps_down():
    import socket
    import struct
    src = socket.inet_aton("10.8.0.2")
    dst = socket.inet_aton("10.8.0.9")
    packet = build_syn(src, dst, 443, 1)
    assert checksum(packet[:20]) == 0
    # Rewrite the captured SYN as the reply a server would send: swap addresses
    # and ports, set SYN+ACK. parse_reply must call that open.
    ip = bytearray(packet[:20])
    ip[12:16], ip[16:20] = packet[16:20], packet[12:16]
    tcp = bytearray(packet[20:40])
    tcp[0:2], tcp[2:4] = packet[22:24], struct.pack("!H", SRC_PORT)
    tcp[13] = 0x12
    reply = bytes(ip) + bytes(tcp)
    assert parse_reply(reply) == ("10.8.0.9", 443, "open")
    tcp[13] = 0x04
    assert parse_reply(bytes(ip) + bytes(tcp)) == ("10.8.0.9", 443, "closed")
    assert lower_rate(RATES[0]) == RATES[1]
    assert lower_rate(RATES[-1]) == RATES[-1]


def test_lower_cap_steps_down_the_ladder():
    assert lower_cap(CAPS[0]) == CAPS[1]
    assert lower_cap(CAPS[1]) == CAPS[2]
    assert lower_cap(CAPS[-1]) == CAPS[-1]


def test_sweep_sees_an_open_port_and_a_refused_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    try:
        states, cap = sweep_connects(
            [("127.0.0.1", port), ("127.0.0.1", 1)],
            timeout=0.5,
            cap=64,
        )
    finally:
        server.close()
    assert states[("127.0.0.1", port)] == "open"
    assert states[("127.0.0.1", 1)] == "closed"
    assert cap == 64


def test_fast_discovery_emits_the_open_port_and_can_skip_a_prefix():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    ctx = JobContext(
        job_id=1, attempt=2, run_id=None, kind="discovery", source_kind=None,
        scrubber=Scrubber(), never_scan=NeverScan([]), deadline=time.monotonic() + 30,
    )
    try:
        summary = run_fast_discovery(ctx, {
            "ranges": [{"cidr": "127.0.0.1/32", "mode": "full"}],
            "ports": [{"port": port, "protocol": "tls", "label": "local"}],
            "resume_done": 0,
        })
    finally:
        server.close()
    ctx.flush()
    assert summary == "1 open endpoints"
    assert any(item["type"] == "open_port" and item["target"] == "127.0.0.1" for item in ctx.collected)


def test_linux_ssh_test_has_no_five_sample_cap(monkeypatch, tmp_path):
    """test_connection must test every target in scope['targets'], not stop at 5."""
    import time
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from zs_scan_node.collectors import linux_ssh
    from zs_scan_node.jobctx import JobContext, Scrubber
    from zs_scan_node.netutil import NeverScan

    targets = [f"10.9.1.{i}" for i in range(1, 26)]
    seen: list[str] = []

    def fake_open_session(ctx, target, config, creds):
        seen.append(target.label)
        raise linux_ssh.TargetFail("auth_failed", "key refused")

    key_path = tmp_path / "id_ed25519"
    key_path.write_bytes(ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption(),
    ))
    key_path.chmod(0o600)
    monkeypatch.setattr(linux_ssh, "open_session", fake_open_session)
    ctx = JobContext(
        job_id=9, attempt=1, run_id=None, kind="test_connection", source_kind="linux_servers",
        scrubber=Scrubber([]), never_scan=NeverScan([]),
        deadline=time.monotonic() + 120.0, state_dir=str(tmp_path),
        node_private_key_path=str(key_path), poster=None,
    )
    summary = linux_ssh.test(
        ctx,
        {"targets": targets, "port": 22, "login_user": "zs-cbom", "credential_type": "node_key", "parallel": 16},
        {},
        {"targets": targets},
    )
    assert len(seen) == 25
    assert len(ctx.samples) == 25
    assert summary == "0 of 25 samples ready"
    assert [s["target"] for s in ctx.samples] == targets
    assert all(s["status"] == "auth_failed" and s["reachable"] is True for s in ctx.samples)


def test_sweep_windows_select_clamps_to_fd_setsize_and_sees_open_and_closed():
    from zs_scan_node.collectors.fast_discover import WIN_MAX_CAP

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    try:
        states, cap = sweep_connects(
            [("127.0.0.1", port), ("127.0.0.1", 1)],
            timeout=0.5,
            cap=16384,
            _use_win_select=True,
        )
    finally:
        server.close()
    assert cap == WIN_MAX_CAP
    assert states[("127.0.0.1", port)] == "open"
    assert states[("127.0.0.1", 1)] == "closed"
