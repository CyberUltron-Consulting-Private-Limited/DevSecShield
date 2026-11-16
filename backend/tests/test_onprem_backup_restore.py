"""backup.sh, restore.sh and upgrade.sh of an on-prem install, with the fake docker of onprem_helpers (plan section e).

backup: the directory and file modes, checksums that `sha256sum -c` accepts, BACKUP_MANIFEST.json, --offline stopping
only the application services, the mongo password never in a command line. restore: a tampered backup or one from a
newer release is refused before anything is stopped; a good one brings back the backup's secrets before the data.
upgrade: an offline backup before the switch, then only the image and version lines of .env change; a database newer
than the bundle, or the running version without --reapply, is refused before anything stops.

Run: cd backend && python -m pytest tests/test_onprem_backup_restore.py -q -p no:cacheprovider
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onprem_helpers import HEAD, VERSION, Lab, build_bundle, default_state, images, ok  # noqa: E402

pytestmark = pytest.mark.skipif(any(shutil.which(t) is None for t in ("bash", "sha256sum", "openssl", "tar")),
                                reason="needs bash, sha256sum, openssl and tar")

BACKUP_FILES = ["postgres.dump", "mongo.archive.gz", "objects.tar.gz", "backend-data.tar.gz", "config.tar.gz",
                "BACKUP_MANIFEST.json"]
INFRA = {"postgres", "mongo", "rabbitmq", "minio", "mailpit"}


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def env_value(path: Path, key: str) -> str:
    return re.findall(rf"^{key}=(.*)$", path.read_text(), re.M)[-1]


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.fixture
def inst(lab, tmp_path):
    inst = tmp_path / "inst"
    ok(lab.install(build_bundle(tmp_path / "out"), inst))
    return inst


def backup(lab: Lab, inst: Path, *args: str) -> Path:
    proc = ok(lab.run(inst / "bin" / "backup.sh", *args))
    out = Path(proc.stdout.strip())
    assert out.is_dir(), proc.stdout
    return out


def compose_since(lab: Lab, mark: int) -> list[dict]:
    return lab.state["compose"][mark:]


def rewrite_sums(b: Path) -> None:
    (b / "SHA256SUMS").write_text("".join(f"{hashlib.sha256((b / n).read_bytes()).hexdigest()}  {n}\n"
                                          for n in BACKUP_FILES))


def test_a_backup_is_private_and_checksummed(lab, inst):
    b = backup(lab, inst)
    assert b.parent == (inst / "backups").resolve() and mode(b) == 0o700
    assert sorted(p.name for p in b.iterdir()) == sorted([*BACKUP_FILES, "SHA256SUMS"])
    for p in b.iterdir():
        assert mode(p) == 0o600, p.name
    check = subprocess.run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=b, capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr
    manifest = json.loads((b / "BACKUP_MANIFEST.json").read_text())
    assert manifest["schema"] == "devsecshield.onprem-backup/1"
    assert (manifest["bundle_version"], manifest["alembic_revision"], manifest["offline"]) == (VERSION, HEAD, False)
    assert {f["path"]: f["sha256"] for f in manifest["files"]} == {
        n: hashlib.sha256((b / n).read_bytes()).hexdigest() for n in BACKUP_FILES if n != "BACKUP_MANIFEST.json"}
    with tarfile.open(b / "config.tar.gz") as tf:
        names = set(tf.getnames())
    assert {".env", "backend.env", "tls/ca.key", "tls/privkey.pem", "tls/fullchain.pem"} <= names
    password = env_value(inst / ".env", "MONGO_INITDB_ROOT_PASSWORD")
    assert password not in "\n".join(lab.calls())  # mongodump reads it from a file inside the container


def test_an_offline_backup_stops_only_the_application_services(lab, inst):
    mark = len(lab.state["compose"])
    b = backup(lab, inst, "--offline")
    calls = compose_since(lab, mark)
    stops = [c for c in calls if c["sub"] == "stop"]
    assert len(stops) == 1
    stopped = set(stops[0]["opts"])
    assert {"backend", "nginx", "scan-worker", "cbom-scheduler", "frontend"} <= stopped
    assert not stopped & INFRA and not stopped & {"migrate", "minio-init"}
    later = calls[calls.index(stops[0]) + 1:]
    restarted = [c for c in later if c["sub"] == "up" and set(c["opts"]) >= stopped]
    assert restarted, later
    assert json.loads((b / "BACKUP_MANIFEST.json").read_text())["offline"] is True


def test_a_tampered_backup_is_refused_before_anything_is_stopped(lab, inst):
    b = backup(lab, inst)
    (b / "postgres.dump").write_bytes(b"not the dump that was saved\n")
    mark = len(lab.state["compose"])
    proc = lab.run(inst / "bin" / "restore.sh", str(b), "--yes")
    assert proc.returncode != 0 and "postgres.dump" in proc.stderr, proc.stderr
    assert [c["sub"] for c in compose_since(lab, mark)] == []


def test_a_backup_with_an_extra_file_is_refused(lab, inst):
    b = backup(lab, inst)
    (b / "extra.sql").write_text("DROP TABLE x;\n")
    mark = len(lab.state["compose"])
    proc = lab.run(inst / "bin" / "restore.sh", str(b), "--yes")
    assert proc.returncode != 0 and "extra.sql" in proc.stderr
    assert compose_since(lab, mark) == []


def test_a_backup_from_a_newer_release_is_refused(lab, inst):
    b = backup(lab, inst)
    manifest = b / "BACKUP_MANIFEST.json"
    manifest.write_text(manifest.read_text().replace(f'"alembic_revision": "{HEAD}"', '"alembic_revision": "rev9"'))
    rewrite_sums(b)  # a consistent backup: only the revision check can refuse it
    mark = len(lab.state["compose"])
    proc = lab.run(inst / "bin" / "restore.sh", str(b), "--yes")
    assert proc.returncode != 0 and "rev9" in proc.stderr and "newer release" in proc.stderr
    assert [c["sub"] for c in compose_since(lab, mark) if c["sub"] in ("stop", "down", "up", "run")] == []


def test_restore_brings_back_the_backups_secrets_then_the_data(lab, inst):
    b = backup(lab, inst)
    saved = {k: env_value(inst / ".env", k) for k in ("PG_USER_PASS", "AWS_SECRET_ACCESS_KEY")}
    saved_jwt = env_value(inst / "backend.env", "JWT_SECRET_KEY")
    saved_key = (inst / "tls" / "privkey.pem").read_bytes()
    # the install moved on since the backup (other secrets, another certificate)
    text = (inst / ".env").read_text().replace(saved["PG_USER_PASS"], "0" * 48)
    (inst / ".env").write_text(text)
    (inst / "backend.env").write_text((inst / "backend.env").read_text().replace(saved_jwt, "1" * 64))
    (inst / "tls" / "privkey.pem").write_text("another key\n")
    mark = len(lab.state["compose"])
    ok(lab.run(inst / "bin" / "restore.sh", str(b), "--yes"))
    assert env_value(inst / ".env", "PG_USER_PASS") == saved["PG_USER_PASS"]
    assert env_value(inst / ".env", "AWS_SECRET_ACCESS_KEY") == saved["AWS_SECRET_ACCESS_KEY"]
    assert env_value(inst / "backend.env", "JWT_SECRET_KEY") == saved_jwt
    assert (inst / "tls" / "privkey.pem").read_bytes() == saved_key and mode(inst / "tls" / "privkey.pem") == 0o600
    steps = [(c["sub"], c["opts"]) for c in compose_since(lab, mark)]
    subs = [s for s, _ in steps]
    assert subs[0] == "down" and "-v" in steps[0][1]
    first_up = subs.index("up")
    assert steps[first_up][1][-2:] == ["postgres", "mongo"]
    execs = [o for s, o in steps if s == "exec"]
    assert any("pg_restore" in o[-1] for o in execs) and any("mongorestore" in o[-1] for o in execs)
    tar_runs = [o for s, o in steps if s == "run" and "tar" in o]
    assert [o[o.index("tar") + 1] for o in tar_runs] == ["minio", "backend"]
    assert subs[-1] == "up" and not [x for x in steps[-1][1] if not x.startswith("-") and not x.isdigit()]
    restored = lab.state["restored"]
    assert restored["postgres"] > 0 and restored["mongo"] > 0 and restored["minio"] > 0 and restored["backend"] > 0
    assert "restore " in (inst / "state" / "history.log").read_text()


def test_restore_asks_unless_yes(lab, inst):
    b = backup(lab, inst)
    mark = len(lab.state["compose"])
    proc = lab.run(inst / "bin" / "restore.sh", str(b))  # stdin is not a terminal: nobody to ask
    assert proc.returncode != 0 and "--yes" in proc.stderr
    assert compose_since(lab, mark) == []


# ---------------------------------------------------------------------------------------------- upgrade.sh
V2 = "2026.12.01-0123456789ab"


def env_lines(path: Path) -> dict[str, str]:
    return dict(re.findall(r"^([A-Z][A-Z0-9_]*)=(.*)$", path.read_text(), re.M))


def new_bundle(lab: Lab, tmp_path: Path, version: str = V2) -> Path:
    """The next release's bundle; loading it yields that release's images."""
    lab.update(archive=default_state(tmp_path, version)["archive"])
    return build_bundle(tmp_path / f"out-{version}", version=version)


def test_upgrade_backs_up_first_then_changes_only_the_image_and_version_lines(lab, inst, tmp_path):
    env_before, backend_before = env_lines(inst / ".env"), (inst / "backend.env").read_text()
    b2 = new_bundle(lab, tmp_path)
    mark = len(lab.state["compose"])
    proc = ok(lab.run(b2 / "upgrade.sh", "--dir", str(inst), "--yes"))
    calls = compose_since(lab, mark)
    stop = next(i for i, c in enumerate(calls) if c["sub"] == "stop")
    switch = max(i for i, c in enumerate(calls) if c["sub"] == "up")
    assert stop < switch and "--remove-orphans" in calls[switch]["opts"]
    backups = list((inst / "backups").iterdir())
    assert len(backups) == 1 and str(backups[0].resolve()) in proc.stdout
    assert json.loads((backups[0] / "BACKUP_MANIFEST.json").read_text())["offline"] is True
    assert (inst / "releases" / VERSION / "files.tar.gz").is_file()
    env_after = env_lines(inst / ".env")
    changed = {k for k in env_before if env_before[k] != env_after.get(k)}
    assert changed == {f"DSS_IMAGE_{k}" for k in images()} | {"DSS_BUNDLE_VERSION"}
    img = images(V2)["BACKEND"]
    assert env_after["DSS_IMAGE_BACKEND"] == f"{img['tag']}@{img['digest']}" and env_after["DSS_BUNDLE_VERSION"] == V2
    assert (inst / "backend.env").read_text() == backend_before
    assert (inst / "state" / "VERSION").read_text().strip() == V2
    assert f"upgrade {VERSION} -> {V2} head {HEAD}" in (inst / "state" / "history.log").read_text()
    heals = [c["opts"] for c in calls if c["sub"] == "run"]
    assert any("backend.utilities.cbom_sources.estate" in o for o in heals)
    assert any("backend.utilities.cbom_sources.agility_store" in o for o in heals)


def test_upgrade_to_the_running_version_needs_reapply(lab, inst, tmp_path):
    again = build_bundle(tmp_path / "again")
    loads = len(lab.loads())
    proc = lab.run(again / "upgrade.sh", "--dir", str(inst), "--yes")
    assert proc.returncode != 0 and "--reapply" in proc.stderr
    assert len(lab.loads()) == loads and list((inst / "backups").iterdir()) == []


def test_upgrade_refuses_a_database_newer_than_the_bundle(lab, inst, tmp_path):
    lab.update(db=["rev9"])
    b2 = new_bundle(lab, tmp_path)
    mark = len(lab.state["compose"])
    proc = lab.run(b2 / "upgrade.sh", "--dir", str(inst), "--yes")
    assert proc.returncode != 0 and "rev9" in proc.stderr and "newer than this bundle" in proc.stderr
    calls = compose_since(lab, mark)
    assert not [c for c in calls if c["sub"] in ("stop", "down", "run")]
    assert all(c["opts"][-1] == "postgres" for c in calls if c["sub"] == "up")  # only db_revision's start of postgres
    assert list((inst / "backups").iterdir()) == []
    assert env_lines(inst / ".env")["DSS_BUNDLE_VERSION"] == VERSION
