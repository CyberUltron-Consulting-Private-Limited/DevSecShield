"""Replace this node when ZeroShield publishes a new build. The file is applied only when its SHA-256 matches.

A new build is tried five times. If it still does not stay up, the previous binary is restored and the
error text is returned so the caller can send it to ZeroShield.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import urllib.request

ATTEMPTS = 5


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_manifest(url: str, timeout: float = 15.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    if not isinstance(data, dict):
        raise ValueError("release manifest is not an object")
    return data


def download(url: str, dest: str, timeout: float = 120.0) -> None:
    with urllib.request.urlopen(url, timeout=timeout) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh)


def watch_update() -> None:
    """If ZS_UPDATE_URL is set, check it once and keep the result in the log. A mismatch is not installed."""
    url = (os.environ.get("ZS_UPDATE_URL") or "").strip()
    if not url:
        return
    try:
        manifest = fetch_manifest(url)
    except (OSError, ValueError) as exc:
        print(f"update check failed: {exc}", flush=True)
        return
    version = str(manifest.get("version") or "")
    current = (os.environ.get("ZS_NODE_VERSION") or "").strip()
    if not version or version == current:
        return
    print(f"update available: {version}", flush=True)


def apply_update(current: str, new_path: str, expected_sha: str, probe: list[str] | None = None) -> str | None:
    """Swap ``current`` for ``new_path`` when the hash matches. None means the new binary stayed up.

    A string is the error after five failed starts, and ``current`` is the previous binary again.
    """
    got = sha256_file(new_path)
    if got.lower() != expected_sha.lower():
        raise ValueError(f"sha256 mismatch: expected {expected_sha} got {got}")
    previous = current + ".previous"
    shutil.copy2(current, previous)
    last_error = "new binary did not stay up"
    for attempt in range(1, ATTEMPTS + 1):
        shutil.copy2(new_path, current)
        os.chmod(current, 0o755)
        command = probe if probe is not None else [current]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = f"attempt {attempt}: {exc}"
            continue
        if result.returncode == 0:
            return None
        detail = (result.stderr or result.stdout or "exit " + str(result.returncode)).strip()
        last_error = f"attempt {attempt}: {detail}"[:2000]
    shutil.copy2(previous, current)
    os.chmod(current, 0o755)
    return last_error
