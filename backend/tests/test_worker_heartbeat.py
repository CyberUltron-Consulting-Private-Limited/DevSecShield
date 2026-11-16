"""Opt-in worker heartbeat (on-prem Docker health checks for the loop-only services).

Run:
    cd backend && PYTHONPATH=.. JWT_SECRET_KEY=t JWT_REFRESH_SECRET_KEY=r PG_USER=ci PG_USER_PASS=ci PG_DB=ci \
      python -m pytest tests/test_worker_heartbeat.py -q -p no:cacheprovider
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
os.environ.setdefault("JWT_SECRET_KEY", "heartbeat-test-access-secret")
os.environ.setdefault("JWT_REFRESH_SECRET_KEY", "heartbeat-test-refresh-secret")

from backend.workers import heartbeat  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_heartbeat_state(monkeypatch):
    monkeypatch.setattr(heartbeat, "_last", {})
    monkeypatch.setattr(heartbeat, "_warned", set())
    monkeypatch.delenv(heartbeat.ENV, raising=False)


def _cli(*args: str, env_dir: Path | None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != heartbeat.ENV}
    env["PYTHONPATH"] = str(_REPO_ROOT)
    if env_dir is not None:
        env[heartbeat.ENV] = str(env_dir)
    return subprocess.run([sys.executable, "-m", "backend.workers.heartbeat", *args], cwd=_REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=60)


def test_beat_is_a_noop_without_the_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    heartbeat.beat("cbom-scheduler")
    assert list(tmp_path.iterdir()) == []
    assert heartbeat._last == {}


def test_beat_creates_the_dir_and_touches_the_file(tmp_path, monkeypatch):
    target = tmp_path / "beats" / "nested"
    monkeypatch.setenv(heartbeat.ENV, str(target))
    heartbeat.beat("cbom-scheduler")
    path = target / "cbom-scheduler"
    assert path.is_file()
    assert time.time() - path.stat().st_mtime < 5


def test_beat_is_rate_limited_per_name(tmp_path, monkeypatch):
    monkeypatch.setenv(heartbeat.ENV, str(tmp_path))
    clock = [1000.0]
    monkeypatch.setattr(heartbeat.time, "monotonic", lambda: clock[0])
    heartbeat.beat("repo-sync")
    path = tmp_path / "repo-sync"
    os.utime(path, (1, 1))
    clock[0] += heartbeat.MIN_INTERVAL_S - 0.1
    heartbeat.beat("repo-sync")
    assert path.stat().st_mtime == 1  # within 5 s: not touched again
    heartbeat.beat("repo-queue")  # another name has its own budget
    assert (tmp_path / "repo-queue").is_file()
    clock[0] += 0.2
    heartbeat.beat("repo-sync")
    assert path.stat().st_mtime > 1


def test_unwritable_dir_never_raises_and_warns_once(tmp_path, monkeypatch, caplog):
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory")
    monkeypatch.setenv(heartbeat.ENV, str(blocker / "beats"))
    clock = [0.0]
    monkeypatch.setattr(heartbeat.time, "monotonic", lambda: clock[0])
    with caplog.at_level("WARNING", logger=heartbeat.log.name):
        for _ in range(3):
            heartbeat.beat("dast-scheduler")
            clock[0] += 10
    assert len([r for r in caplog.records if "dast-scheduler" in r.getMessage()]) == 1


def test_invalid_name_never_raises(tmp_path, monkeypatch):
    monkeypatch.setenv(heartbeat.ENV, str(tmp_path))
    heartbeat.beat("../escape")
    heartbeat.beat("Upper")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name,ok", [("x", True), ("cbom-cloud-worker", True), ("a" * 40, True), ("a" * 41, False),
                                     ("-x", False), ("X", False), ("a/b", False), ("x\n", False), ("", False)])
def test_name_rule(name, ok):
    assert bool(heartbeat.NAME_RE.fullmatch(name)) is ok


def test_check_missing_fresh_stale(tmp_path):
    ok, reason = heartbeat.check("x", 30, str(tmp_path))
    assert (ok, reason) == (False, "no heartbeat yet")
    (tmp_path / "x").touch()
    assert heartbeat.check("x", 30, str(tmp_path))[0] is True
    past = time.time() - 100
    os.utime(tmp_path / "x", (past, past))
    ok, reason = heartbeat.check("x", 30, str(tmp_path))
    assert ok is False
    assert reason.startswith("last heartbeat 10") and reason.endswith("s ago, limit 30 s")


def test_cli_exit_codes(tmp_path):
    no_env = _cli("check", "x", "--max-age", "5", env_dir=None)
    assert no_env.returncode == 2 and no_env.stdout == ""
    assert heartbeat.ENV in no_env.stderr
    bad_name = _cli("check", "../x", "--max-age", "5", env_dir=tmp_path)
    assert bad_name.returncode == 2
    missing = _cli("check", "x", "--max-age", "5", env_dir=tmp_path)
    assert missing.returncode == 1
    assert missing.stderr.strip() == "no heartbeat yet"
    os.environ[heartbeat.ENV] = str(tmp_path)
    try:
        heartbeat.beat("x")
    finally:
        del os.environ[heartbeat.ENV]
    fresh = _cli("check", "x", "--max-age", "5", env_dir=tmp_path)
    assert fresh.returncode == 0, fresh.stderr
    past = time.time() - 60
    os.utime(tmp_path / "x", (past, past))
    stale = _cli("check", "x", "--max-age", "5", env_dir=tmp_path)
    assert stale.returncode == 1
    assert len(stale.stderr.strip().splitlines()) == 1
    assert "limit 5 s" in stale.stderr


# --- each loop beats once per iteration, after the tick (success or failure), before the wait -----------------------

class _OneShot:
    """A stop Event that is set by the first wait."""

    def __init__(self, events: list):
        self._set = False
        self.events = events

    def is_set(self) -> bool:
        return self._set

    def set(self) -> None:
        self._set = True

    def wait(self, _timeout=None) -> bool:
        self.events.append("wait")
        self._set = True
        return True


def _tick(events: list, fails: bool):
    def tick(*_a, **_k):
        events.append("tick")
        if fails:
            raise RuntimeError("database hiccup")
        return {"fired": [], "drift_runs": 0}
    return tick


def _recorder(module, events: list, monkeypatch):
    monkeypatch.setattr(module, "beat", lambda name: events.append(f"beat:{name}"))


@pytest.mark.parametrize("fails", [False, True])
def test_cbom_scheduler_loop_beats(monkeypatch, fails):
    from backend.workers import cbom_scheduler as mod
    events: list = []
    monkeypatch.setattr(mod, "tick", _tick(events, fails))
    _recorder(mod, events, monkeypatch)
    mod.loop(object(), _OneShot(events))
    assert events == ["tick", "beat:cbom-scheduler", "wait"]


@pytest.mark.parametrize("fails", [False, True])
def test_integration_dispatcher_loop_beats(monkeypatch, fails):
    from backend.utilities.integrations import dispatch
    from backend.workers import integration_dispatcher as mod
    events: list = []
    monkeypatch.setattr(dispatch, "tick", _tick(events, fails))
    _recorder(mod, events, monkeypatch)
    mod.loop(object(), _OneShot(events))
    assert events == ["tick", "beat:integration-dispatcher", "wait"]


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("name,expected", [("repo sync", "repo-sync"), ("repo queue", "repo-queue")])
def test_repo_scheduler_loop_beats(monkeypatch, fails, name, expected):
    from backend.workers import repo_scheduler as mod
    events: list = []
    _recorder(mod, events, monkeypatch)
    mod._loop(name, _tick(events, fails), 5, object(), _OneShot(events))
    assert events == ["tick", f"beat:{expected}", "wait"]


@pytest.mark.parametrize("fails", [False, True])
def test_cbom_cloud_worker_main_loop_beats(monkeypatch, fails):
    from backend.workers import cbom_cloud_worker as mod
    from backend.workers import cbom_inventory_sync, cbom_scheduler, integration_dispatcher, repo_scheduler
    events: list = []
    monkeypatch.setattr(sys, "argv", ["cbom_cloud_worker"])
    monkeypatch.setattr(mod.signal, "signal", lambda *_a: None)
    monkeypatch.setattr(mod, "get_db", lambda: object())
    for side in (cbom_scheduler, repo_scheduler, integration_dispatcher, cbom_inventory_sync):
        monkeypatch.setattr(side, "start_thread", lambda _engine: None)
    monkeypatch.setattr(mod, "worker_loop", lambda *_a: None)
    monkeypatch.setattr(mod, "reap_all", lambda _engine: events.append("reap"))
    monkeypatch.setattr(mod, "log_queue", _tick(events, fails))  # the one step main() guards with try/except
    monkeypatch.setattr(mod, "log", lambda *_a, **_k: None)
    monkeypatch.setattr(mod, "_stop", _OneShot(events))
    _recorder(mod, events, monkeypatch)
    mod.main()
    assert events == ["reap", "tick", "beat:cbom-cloud-worker", "wait"]


class _StopLoop(Exception):
    pass


@pytest.mark.parametrize("fails", [False, True])
def test_dast_beat_main_loop_beats(monkeypatch, fails):
    from backend.utilities.dast import beat as mod
    events: list = []

    def sleep(_seconds):
        events.append("wait")
        raise _StopLoop

    monkeypatch.setattr(mod, "tick", _tick(events, fails))
    monkeypatch.setattr(mod.time, "sleep", sleep)
    monkeypatch.setattr(mod.console, "print", lambda *_a, **_k: None)
    _recorder(mod, events, monkeypatch)
    with pytest.raises(_StopLoop):
        mod.main()
    assert events == ["tick", "beat:dast-scheduler", "wait"]
