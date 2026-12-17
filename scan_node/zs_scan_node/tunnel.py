"""Outbound SSH reverse tunnel. The node dials ZeroShield. Nothing listens on the customer network.

Operators reach the node, and one customer address, only through ports bound on the
ZeroShield host. The remote bind address stays 127.0.0.1 so the tunnel is not open on the public interface.
"""
from __future__ import annotations

import os
import subprocess
import threading


def tunnel_command(env: dict[str, str] | None = None) -> list[str] | None:
    """The ssh client command, or None when the tunnel is not configured."""
    env = os.environ if env is None else env
    host = (env.get("ZS_TUNNEL_HOST") or "").strip()
    user = (env.get("ZS_TUNNEL_USER") or "").strip()
    key = (env.get("ZS_TUNNEL_KEY") or "").strip()
    if not host or not user or not key:
        return None
    ssh_port = env.get("ZS_TUNNEL_PORT") or "22"
    remote_shell = env.get("ZS_TUNNEL_SHELL_PORT") or "2222"
    scan_target = (env.get("ZS_TUNNEL_SCAN_TARGET") or "").strip()
    scan_port = (env.get("ZS_TUNNEL_SCAN_PORT") or "").strip()
    cmd = [
        "ssh", "-N",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=15",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={env.get('ZS_TUNNEL_KNOWN_HOSTS') or os.path.join(os.path.dirname(key) or '.', 'tunnel_known_hosts')}",
        "-i", key,
        "-p", str(ssh_port),
        "-R", f"127.0.0.1:{remote_shell}:127.0.0.1:22",
    ]
    if scan_target and scan_port:
        cmd.extend(["-R", f"127.0.0.1:{scan_port}:{scan_target}"])
    cmd.append(f"{user}@{host}")
    return cmd


def start_tunnel(env: dict[str, str] | None = None) -> threading.Thread | None:
    """Keep the reverse tunnel up for the life of the process. Restarts ssh if it exits."""
    cmd = tunnel_command(env)
    if cmd is None:
        return None

    def loop() -> None:
        while True:
            try:
                subprocess.call(cmd)
            except OSError:
                pass
            import time
            time.sleep(5)

    thread = threading.Thread(target=loop, name="zs-tunnel", daemon=True)
    thread.start()
    return thread
