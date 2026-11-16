"""Opt-in liveness heartbeat of the loop-only services, for a Docker health check.

A loop calls ``beat(name)`` after every iteration; nothing happens unless ``DSS_HEARTBEAT_DIR`` is set (the on-prem
compose file sets it), so other deployments are unchanged. The health check reads the file's age:
    python -m backend.workers.heartbeat check <name> --max-age <seconds>
exits 0 when the heartbeat is fresh, 1 when it is missing or stale (one line on stderr), 2 when DSS_HEARTBEAT_DIR is
unset or the name is invalid. Standard library only, so the check starts fast.
"""
from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import time

ENV = "DSS_HEARTBEAT_DIR"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
MIN_INTERVAL_S = 5.0

log = logging.getLogger("backend.workers.heartbeat")
_last: dict[str, float] = {}  # name -> time.monotonic() of the last attempt in this process
_warned: set[str] = set()  # names whose write already logged a warning


def _valid(name: str) -> bool:
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def beat(name: str) -> None:
    """Touch <DSS_HEARTBEAT_DIR>/<name>, at most once per MIN_INTERVAL_S per name. Never raises."""
    directory = os.environ.get(ENV, "").strip()
    if not directory:
        return
    now = time.monotonic()
    last = _last.get(name)
    if last is not None and now - last < MIN_INTERVAL_S:
        return
    _last[name] = now
    try:
        if not _valid(name):
            raise ValueError("invalid heartbeat name")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "a"):
            pass
        os.utime(path, None)
    except (OSError, ValueError) as exc:
        if name not in _warned:
            _warned.add(name)
            log.warning("heartbeat %r not written: %s", name, type(exc).__name__)


def check(name: str, max_age_s: float, directory: str) -> tuple[bool, str]:
    """(ok, reason): ok when <directory>/<name> was touched at most max_age_s seconds ago."""
    if not _valid(name):
        return False, "invalid heartbeat name"
    try:
        mtime = os.stat(os.path.join(directory, name)).st_mtime
    except FileNotFoundError:
        return False, "no heartbeat yet"
    except OSError as exc:
        return False, f"heartbeat unreadable: {type(exc).__name__}"
    age = max(0.0, time.time() - mtime)
    if age > max_age_s:
        return False, f"last heartbeat {int(age)} s ago, limit {max_age_s:g} s"
    return True, f"last heartbeat {int(age)} s ago"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.workers.heartbeat", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    check_cmd = commands.add_parser("check", help="exit 0 when the named heartbeat is fresh")
    check_cmd.add_argument("name")
    check_cmd.add_argument("--max-age", type=float, required=True, help="seconds")
    args = parser.parse_args(argv)
    directory = os.environ.get(ENV, "").strip()
    if not directory:
        print(f"{ENV} is not set", file=sys.stderr)
        return 2
    if not _valid(args.name) or not args.max_age > 0:
        print("invalid heartbeat name or --max-age", file=sys.stderr)
        return 2
    ok, reason = check(args.name, args.max_age, directory)
    if not ok:
        print(reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
