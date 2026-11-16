"""Fakes for the on-prem kit tests (scripts/onprem): a fake docker and df on PATH, and an extracted bundle.

The bundle is what scripts/onprem/build-bundle.sh writes, minus real images: the host scripts and compose files of this
checkout, a small images archive, bundle.env with digest-pinned refs, MANIFEST.json and SHA256SUMS (hashlib).

The fake docker appends every call to a log (one line per call: its arguments joined by spaces) and models what the
scripts use: `info`, `compose version`, `load` (the archive's images appear with the digests the test chose),
`image inspect` / `image rm`, `run ... alembic heads|show` and `run ... tar`, `network` / `volume ls`, and `compose`
(up, run, exec, stop, start, down, ps, config). openssl, sha256sum, tar and gzip are the real ones.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ONPREM = ROOT / "scripts" / "onprem"
DEPLOY = ROOT / "deploy" / "onprem"
OVERLAY = ROOT / "compose" / "aibom-config-overlay"

VERSION = "2026.11.16-abcdef123456"
API_URL = "https://api.test:8443"
UI_HOST = "ui.test"
HEAD = "rev2"
PREFIX = "localhost/devsecshield-onprem"
LINK = "https://ui.test:8443/set_password#fake.first-link"
LINK2 = "https://ui.test:8443/set_password#fake.second-link"
HOST_SCRIPTS = ("install.sh", "upgrade.sh", "backup.sh", "restore.sh", "dss.sh")
SERVICES = ["postgres", "mongo", "rabbitmq", "minio", "minio-init", "mailpit", "migrate", "backend",
            "cbom-cloud-worker", "cbom-scheduler", "repo-scheduler", "integration-dispatcher", "dast-scheduler",
            "scan-worker", "cicd-worker", "dast-worker", "frontend", "nginx"]
VOLUMES = ["pgdata", "mongodata", "mongoconfig", "rabbitmq", "miniodata", "backend-data", "grype-db"]


def image_tags(version: str = VERSION, prefix: str = PREFIX) -> dict[str, str]:
    """bundle.env key -> image tag, as build-bundle.sh names them."""
    return {
        "POSTGRES": f"{prefix}/postgres:15-alpine-{version}",
        "MONGO": f"{prefix}/mongo:8.0.6-{version}",
        "RABBITMQ": f"{prefix}/rabbitmq:4.1-management-alpine-{version}",
        "MINIO": f"{prefix}/devsecshield-minio:{version}",
        "MAILPIT": f"{prefix}/mailpit:v1.33.1-{version}",
        "NGINX": f"{prefix}/nginx:1.27-alpine-{version}",
        "BACKEND": f"{prefix}/devsecshield-backend:{version}",
        "FRONTEND": f"{prefix}/devsecshield-frontend:{version}",
        "SCAN_WORKER": f"{prefix}/scan-worker:{version}",
        "DAST_WORKER": f"{prefix}/dast-worker:{version}",
    }


def digest_of(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def images(version: str = VERSION) -> dict[str, dict[str, str]]:
    """bundle.env key -> {tag, digest (manifest), config (config digest)}."""
    return {key: {"tag": tag, "digest": digest_of(f"manifest {tag}"), "config": digest_of(f"config {tag}")}
            for key, tag in image_tags(version).items()}


def bundle_env_text(version: str = VERSION, api_url: str = API_URL, head: str = HEAD) -> str:
    lines = [f"DSS_BUNDLE_VERSION={version}", f"DSS_API_URL={api_url}", f"DSS_ALEMBIC_HEAD={head}"]
    for key, img in images(version).items():
        lines.append(f"DSS_IMAGE_{key}={img['tag']}@{img['digest']}")
    for key, img in images(version).items():
        lines.append(f"DSS_CONFIG_{key}={img['config']}")
    return "\n".join(lines) + "\n"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def listed_files(bundle: Path) -> list[str]:
    """Every regular file of the bundle except MANIFEST.json and SHA256SUMS, bundle-relative, sorted."""
    return sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob("*")
                  if p.is_file() and not p.is_symlink() and p.relative_to(bundle).as_posix()
                  not in ("MANIFEST.json", "SHA256SUMS"))


def write_sums(bundle: Path, *, skip: tuple[str, ...] = ()) -> None:
    """SHA256SUMS of every file but itself (MANIFEST.json included), minus `skip`."""
    names = sorted([*listed_files(bundle), "MANIFEST.json"])
    (bundle / "SHA256SUMS").write_text("".join(f"{sha256_file(bundle / n)}  {n}\n" for n in names if n not in skip))


def write_manifest_and_sums(bundle: Path, version: str = VERSION) -> None:
    files = [{"path": n, "sha256": sha256_file(bundle / n), "size": (bundle / n).stat().st_size}
             for n in listed_files(bundle)]
    (bundle / "MANIFEST.json").write_text(json.dumps(
        {"schema": "devsecshield.onprem-bundle/1", "bundle_version": version, "files": files}, indent=2) + "\n")
    write_sums(bundle)


def _copy(src: Path, dst: Path, mode: int = 0o644) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    dst.chmod(mode)


def build_bundle(dest: Path, version: str = VERSION, api_url: str = API_URL, head: str = HEAD) -> Path:
    """An extracted bundle in dest/devsecshield-onprem-<version>/ (layout of plan section (f))."""
    b = dest / f"devsecshield-onprem-{version}"
    for name in HOST_SCRIPTS:
        _copy(ONPREM / name, b / name, 0o755)
    _copy(ONPREM / "lib" / "common.sh", b / "lib" / "common.sh")
    for name in ("docker-compose.yml", "docker-compose.intranet.yml", "env.template", "backend.env.template"):
        _copy(DEPLOY / name, b / "compose" / name)
    _copy(DEPLOY / "nginx" / "40-dss-site.sh", b / "compose" / "nginx" / "40-dss-site.sh", 0o755)
    _copy(DEPLOY / "nginx" / "https.conf.template", b / "compose" / "nginx" / "https.conf.template")
    for f in sorted(OVERLAY.iterdir()):
        _copy(f, b / "compose" / "aibom-config-overlay" / f.name)
    (b / "images").mkdir()
    (b / "images" / f"devsecshield-images-{version}.tar.gz").write_bytes(b"fake image archive\n")
    (b / "node-artifacts").mkdir()
    (b / "node-artifacts" / "manifest.json").write_text('{"version": "1.0.1"}\n')
    (b / "node-artifacts" / "scan-node-1.0.1.tar.gz").write_bytes(b"fake node image\n")
    (b / "offline-data").mkdir()
    (b / "offline-data" / "crypto_kb.json").write_text('{"kb_version": "2026.11.15.6"}\n')
    (b / "offline-data" / "osv_snapshot.json").write_text('{"snapshot_version": "2026.11.14.1"}\n')
    (b / "docs").mkdir()
    (b / "docs" / "INSTALL.md").write_text("# Install\n")
    (b / "bundle.env").write_text(bundle_env_text(version, api_url, head))
    write_manifest_and_sums(b, version)
    return b


FAKE_DF = r'''#!/usr/bin/env bash
# df -Pk <path>: one roomy filesystem (FAKE_DF_AVAIL_KIB free, default 1 TiB)
avail="${FAKE_DF_AVAIL_KIB:-1073741824}"
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf '/dev/fake %s 0 %s 1%% /\n' "${avail}" "${avail}"
'''

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

argv = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a", encoding="utf-8") as fh:
    fh.write(" ".join(argv) + "\n")
STATE = Path(os.environ["FAKE_DOCKER_STATE"])
st = json.loads(STATE.read_text())


def save():
    STATE.write_text(json.dumps(st))


def done(rc=0, out="", err=""):
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.exit(rc)


def value(args, *flags):
    for flag in flags:
        if flag in args:
            return args[args.index(flag) + 1]
    return None


def present(ref):
    tag, _, digest = ref.partition("@")
    img = st["images"].get(tag)
    if img is None:
        return False
    if digest:  # only the containerd image store resolves <tag>@<digest> for a loaded image
        return st["store"] == "containerd" and img["digest"] == digest
    return True


if argv[:1] == ["info"]:
    if st.get("daemon_down"):
        done(1, err="Cannot connect to the Docker daemon\n")
    fmt = value(argv, "-f", "--format") or ""
    if "DriverStatus" in fmt:
        done(0, "[[driver-type io.containerd.snapshotter.v1]]\n" if st["store"] == "containerd"
             else "[[Backing Filesystem extfs] [Supports d_type true]]\n")
    if "DockerRootDir" in fmt:
        done(0, st["root"] + "\n")
    if "NCPU" in fmt:
        done(0, f"{st['ncpu']} {st['mem']}\n")
    done(0, "29.0.0\n")

if argv[:2] == ["compose", "version"]:
    done(0, st["compose_version"] + "\n")

if argv[:1] == ["version"]:
    done(0, "29.0.0\n")

if argv[:1] == ["load"]:
    if st.get("load_rc"):
        done(st["load_rc"], err="Error processing tar file\n")
    for tag, meta in st["archive"].items():
        st["images"][tag] = meta
    save()
    done(0, "".join(f"Loaded image: {tag}\n" for tag in st["archive"]))

if argv[:2] == ["image", "inspect"]:
    rest = argv[2:]
    fmt = value(rest, "-f", "--format")
    refs = [a for a in rest if not a.startswith("-") and a != fmt]
    for ref in refs:
        if not present(ref):
            done(1, err=f"Error response from daemon: No such image: {ref}\n")
    if fmt:
        img = st["images"][refs[0].partition("@")[0]]
        if "Labels" in fmt:
            done(0, img.get("revision", "") + "\n")
        done(0, (img["digest"] if st["store"] == "containerd" else img["config"]) + "\n")
    done(0, "[]\n")

if argv[:2] == ["image", "rm"] or argv[:1] == ["rmi"]:
    for ref in [a for a in argv[(2 if argv[0] == "image" else 1):] if not a.startswith("-")]:
        st["images"].pop(ref.partition("@")[0], None)
        st.setdefault("removed", []).append(ref)
    save()
    done(0)

if argv[:2] == ["network", "ls"]:
    done(0, "".join(f"{n}\n" for n in st["networks"]))

if argv[:2] == ["network", "inspect"]:
    ids = [a for a in argv[2:] if not a.startswith("-") and "{{" not in a]
    done(0, "".join(" ".join(st["networks"][i]) + " \n" for i in ids))

if argv[:2] == ["volume", "ls"]:
    filters = [argv[i + 1] for i, a in enumerate(argv) if a == "--filter"]
    names = []
    for v in st["volumes"]:  # <project>_<volume>
        project, _, name = v.partition("_")
        labels = {f"label=com.docker.compose.project={project}", f"label=com.docker.compose.volume={name}"}
        if all(f in labels for f in filters):
            names.append(v)
    done(0, "".join(f"{n}\n" for n in names))

if argv[:1] == ["run"]:
    i, entrypoint = 1, None
    while i < len(argv) and argv[i].startswith("-"):
        if argv[i] in ("--network", "--entrypoint", "--user", "-u", "-v", "--volume", "--name", "-e", "--platform"):
            if argv[i] == "--entrypoint":
                entrypoint = argv[i + 1]
            i += 2
        else:
            i += 1
    ref, args = argv[i], argv[i + 1:]
    if not present(ref):
        done(125, err=f"Unable to find image '{ref}' locally\n")
    if "alembic" in args:
        sub = args[args.index("--config") + 2:]
        if sub[0] == "heads":
            done(0, "".join(f"{h} (head)\n" for h in st["heads"]))
        if sub[0] == "show":
            if sub[1] in st["revisions"]:
                done(0, f"Rev: {sub[1]}\n")
            done(255, err=f"FAILED: Can't locate revision identified by '{sub[1]}'\n")
    if entrypoint == "tar":
        sys.stdout.buffer.write(b"tar of a volume\n")
        sys.exit(0)
    done(0)

if argv[:1] == ["compose"]:
    args, i, opts_global = argv[1:], 0, {}
    files, profiles = [], []
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-f":
            files.append(args[i + 1])
        elif args[i] == "--profile":
            profiles.append(args[i + 1])
        else:
            opts_global[args[i]] = args[i + 1]
        i += 2
    sub, opts = args[i], args[i + 1:]
    project = opts_global.get("-p", "")
    st.setdefault("compose", []).append({"sub": sub, "opts": opts, "files": files, "profiles": profiles,
                                         "project": project})
    save()
    if sub == "config":
        done(0, "".join(f"{s}\n" for s in st["services"]))
    if sub == "up":
        if st.get("up_rc"):
            done(st["up_rc"], err="dependency failed to start: container backend is unhealthy\n")
        st["volumes"] = sorted(set(st["volumes"]) | {f"{project}_{v}" for v in st["volume_names"]})
        save()
        done(0)
    if sub == "run":
        if "backend.scripts.onprem_admin" in opts:
            what = opts[opts.index("backend.scripts.onprem_admin") + 1]
            if what == "create":
                rc = st.get("admin_rc", 0)
                if rc == 3:
                    done(3, err="an administrator already exists; use: link --email <address>\n")
                done(rc, st["link"] + "\n" if rc == 0 else "")
            done(st.get("link_rc", 0), st["link2"] + "\n" if not st.get("link_rc") else "",
                 "no account\n" if st.get("link_rc") else "")
        if "backend.utilities.cbom_sources.estate" in opts or "backend.utilities.cbom_sources.agility_store" in opts:
            done(0, "ok\n")
        if value(opts, "--entrypoint") == "tar":
            service = [o for o in opts if not o.startswith("-") and o not in ("tar",)][0]
            st.setdefault("restored", {})[service] = len(sys.stdin.buffer.read())
            save()
            done(0)
        done(0)
    if sub == "exec":
        script = opts[-1]
        service = [o for o in opts if not o.startswith("-")][0]
        if "psql" in script:
            sys.stdin.read()
            done(0, "".join(f"{r}\n" for r in st["db"]))
        if "pg_dump" in script:
            sys.stdout.buffer.write(b"PGDMP fake dump\n")
            sys.exit(0)
        if "mongodump" in script:
            sys.stdout.buffer.write(b"fake mongo archive\n")
            sys.exit(0)
        if "pg_restore" in script or "mongorestore" in script:
            st.setdefault("restored", {})[service] = len(sys.stdin.buffer.read())
            save()
            done(0)
        sys.stdin.read()
        done(0, "Subject: Your sign-in code\n\n123456\n")
    if sub == "ps":
        done(0, "".join(f"{s}\trunning\thealthy\n" for s in st["services"]))
    done(0)

if argv[:1] in (["pull"], ["tag"], ["buildx"], ["save"]):
    done(0)

done(4, err=f"fake docker: unhandled {argv}\n")
'''


def default_state(tmp: Path, version: str = VERSION) -> dict:
    return {
        "store": "containerd", "root": str(tmp / "docker-root"), "ncpu": 16, "mem": 64 * 2**30,
        "compose_version": "2.29.1", "networks": {"n1": ["172.17.0.0/16"], "n2": ["fd00::/64"]},
        "volumes": [], "volume_names": VOLUMES, "services": SERVICES,
        "archive": {img["tag"]: {"digest": img["digest"], "config": img["config"]} for img in images(version).values()},
        "images": {}, "heads": [HEAD], "revisions": ["rev1", HEAD], "db": [HEAD],
        "admin_rc": 0, "link": LINK, "link2": LINK2,
    }


class Lab:
    """A tmp directory with the fake docker and df first on PATH, and helpers to run the on-prem scripts."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir(parents=True, exist_ok=True)
        for name, text in (("docker", FAKE_DOCKER), ("df", FAKE_DF)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        (tmp / "home").mkdir(exist_ok=True)
        self.state_file = tmp / "docker-state.json"
        self.log_file = tmp / "docker.log"
        self.log_file.write_text("")
        self.state_file.write_text(json.dumps(default_state(tmp)))

    @property
    def state(self) -> dict:
        return json.loads(self.state_file.read_text())

    def update(self, **changes) -> None:
        st = self.state
        st.update(changes)
        self.state_file.write_text(json.dumps(st))

    def calls(self) -> list[str]:
        return self.log_file.read_text().splitlines()

    def loads(self) -> list[str]:
        return [c for c in self.calls() if c.split(" ", 1)[0] == "load"]

    def env(self, extra: dict | None = None) -> dict:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp / "home"), "LANG": "C",
               "TMPDIR": str(self.tmp), "FAKE_DOCKER_STATE": str(self.state_file),
               "FAKE_DOCKER_LOG": str(self.log_file), "DSS_CONTAINERD_ROOT": str(self.tmp / "containerd")}
        env.update(extra or {})
        return env

    def run(self, script: Path, *args: str, env: dict | None = None, stdin: str | None = None,
            timeout: int = 180) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(script), *args], env=self.env(env), input=stdin,
                              stdin=None if stdin is not None else subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, cwd=self.tmp)

    def install(self, bundle: Path, inst: Path, *extra: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return self.run(bundle / "install.sh", "--dir", str(inst), "--ui-host", UI_HOST, "--admin-email", "a@b.test",
                        "--yes", *extra, env=env)


def ok(proc: subprocess.CompletedProcess) -> subprocess.CompletedProcess:
    assert proc.returncode == 0, f"exit {proc.returncode}\n--- stdout\n{proc.stdout}\n--- stderr\n{proc.stderr}"
    return proc
