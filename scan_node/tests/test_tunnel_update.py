"""Reverse tunnel command and the five-try update with rollback."""
import os
import stat

from zs_scan_node.tunnel import tunnel_command
from zs_scan_node.updater import apply_update


def test_tunnel_command_binds_only_on_localhost():
    cmd = tunnel_command({
        "ZS_TUNNEL_HOST": "chola-api.zeroshield.ai",
        "ZS_TUNNEL_USER": "zs-operator",
        "ZS_TUNNEL_KEY": "/var/lib/zs-node/tunnel_key",
        "ZS_TUNNEL_SHELL_PORT": "2222",
        "ZS_TUNNEL_SCAN_TARGET": "10.8.0.2:22",
        "ZS_TUNNEL_SCAN_PORT": "10022",
    })
    assert cmd is not None
    text = " ".join(cmd)
    assert "ssh" in cmd[0]
    assert "-R" in cmd
    assert "127.0.0.1:2222:127.0.0.1:22" in text
    assert "127.0.0.1:10022:10.8.0.2:22" in text
    assert "0.0.0.0" not in text
    assert cmd[-1] == "zs-operator@chola-api.zeroshield.ai"


def test_tunnel_is_off_without_a_key():
    assert tunnel_command({"ZS_TUNNEL_HOST": "h", "ZS_TUNNEL_USER": "u"}) is None


def test_update_rejects_a_bad_sha(tmp_path):
    current = tmp_path / "node"
    current.write_text("old\n")
    new = tmp_path / "new"
    new.write_text("new\n")
    try:
        apply_update(str(current), str(new), "0" * 64, probe=["true"])
    except ValueError as exc:
        assert "sha256 mismatch" in str(exc)
    else:
        raise AssertionError("bad sha was accepted")
    assert current.read_text() == "old\n"


def test_update_rolls_back_after_five_failures(tmp_path):
    current = tmp_path / "node"
    current.write_text("#!/bin/sh\necho old\n")
    current.chmod(0o755)
    new = tmp_path / "new"
    new.write_text("#!/bin/sh\necho boom >&2\nexit 1\n")
    new.chmod(0o755)
    import hashlib
    sha = hashlib.sha256(new.read_bytes()).hexdigest()
    error = apply_update(str(current), str(new), sha, probe=["sh", str(current)])
    assert error is not None
    assert "attempt 5" in error
    assert "boom" in error
    assert current.read_text().startswith("#!/bin/sh")
    assert "old" in current.read_text()
    assert stat.S_IMODE(current.stat().st_mode) & 0o111


def test_update_keeps_a_binary_that_starts(tmp_path):
    current = tmp_path / "node"
    current.write_text("old\n")
    current.chmod(0o755)
    new = tmp_path / "new"
    new.write_text("new\n")
    import hashlib
    sha = hashlib.sha256(new.read_bytes()).hexdigest()
    assert apply_update(str(current), str(new), sha, probe=["true"]) is None
    assert current.read_text() == "new\n"
