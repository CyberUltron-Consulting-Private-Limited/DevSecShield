"""scripts/onprem/build-bundle.sh refusals and scripts/onprem/lib/manifest.py (plan sections f and i).

manifest.py reads the image digests from a synthetic gzip'd OCI archive (what `docker save` writes on the containerd
image store) and writes bundle.env, MANIFEST.json and SHA256SUMS; MANIFEST files[] must equal SHA256SUMS, and the
result must pass the installer's own bundle check. build-bundle.sh is run in a throwaway git checkout with a fake
docker: each refusal happens before any image is built, pulled or saved.

Run: cd backend && python -m pytest tests/test_onprem_build_bundle.py -q -p no:cacheprovider
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onprem_helpers import ONPREM, ROOT, Lab  # noqa: E402

pytestmark = pytest.mark.skipif(any(shutil.which(t) is None for t in ("bash", "sha256sum", "git")),
                                reason="needs bash, sha256sum and git")

MANIFEST_PY = ONPREM / "lib" / "manifest.py"
KEYS = ["POSTGRES", "MONGO", "RABBITMQ", "MINIO", "MAILPIT", "NGINX", "BACKEND", "FRONTEND", "SCAN_WORKER",
        "DAST_WORKER"]
UPSTREAM = "postgres:15-alpine@sha256:aae6554de426ae1990f1a939ff183a0299146cf7142a6f4c379c3357af9cc2d8"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def oci_archive(path: Path, refs: dict[str, str], *, break_digest: str | None = None) -> dict[str, dict]:
    """A gzip'd `docker save` OCI layout holding one image per ref; returns KEY -> expected digests and size."""
    blobs: dict[str, bytes] = {}
    index, entries, expected = [], [], {}
    for key, ref in refs.items():
        layer = f"layer of {ref}".encode() * 50
        config = json.dumps({"architecture": "amd64", "os": "linux", "ref": ref}).encode()
        manifest = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{sha(config)}", "size": len(config)},
                               "layers": [{"digest": f"sha256:{sha(layer)}", "size": len(layer)}]}).encode()
        for data in (layer, config, manifest):
            blobs[sha(data)] = data
        digest = f"sha256:{sha(manifest)}"
        if key == break_digest:
            digest = f"sha256:{sha(b'another manifest')}"
        index.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest,
                      "size": len(manifest), "annotations": {"io.containerd.image.name": ref,
                                                             "org.opencontainers.image.ref.name": ref.rsplit(":", 1)[1]},
                      "platform": {"architecture": "amd64", "os": "linux"}})
        # an attestation manifest names no image: it must be ignored
        index.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": f"sha256:{sha(ref.encode())}",
                      "size": 10, "annotations": {"io.containerd.manifest.subject": digest}})
        entries.append({"Config": f"blobs/sha256/{sha(config)}", "RepoTags": [ref],
                        "Layers": [f"blobs/sha256/{sha(layer)}"]})
        expected[key] = {"digest": f"sha256:{sha(manifest)}", "config_digest": f"sha256:{sha(config)}",
                         "size": len(config) + len(layer)}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        members = [(f"blobs/sha256/{h}", d) for h, d in sorted(blobs.items())]
        members += [("index.json", json.dumps({"schemaVersion": 2, "manifests": index}).encode()),
                    ("manifest.json", json.dumps(entries).encode()), ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')]
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    path.write_bytes(gzip.compress(raw.getvalue(), compresslevel=1))
    return expected


def bundle_dir(tmp_path: Path, version: str = "2026.11.16-abcdef123456") -> tuple[Path, dict[str, str]]:
    b = tmp_path / f"devsecshield-onprem-{version}"
    for rel, text in (("install.sh", "#!/bin/sh\n"), ("lib/common.sh", "# lib\n"), ("compose/docker-compose.yml", "x\n"),
                      ("node-artifacts/manifest.json", "{}\n"), ("docs/INSTALL.md", "# install\n"),
                      ("offline-data/crypto_kb.json", '{"kb_version": "2026.11.15.6"}\n'),
                      ("offline-data/osv_snapshot.json",
                       '{"snapshot_version": "2026.11.14.1", "generated_at": "2026-11-14"}\n')):
        (b / rel).parent.mkdir(parents=True, exist_ok=True)
        (b / rel).write_text(text)
    refs = {k: f"localhost/devsecshield-onprem/{k.lower().replace('_', '-')}:{version}" for k in KEYS}
    (b / "images").mkdir()
    return b, refs


def run_manifest(b: Path, refs: dict[str, str], version: str = "2026.11.16-abcdef123456") -> subprocess.CompletedProcess:
    args = [sys.executable, "-I", str(MANIFEST_PY), "--bundle", str(b), "--archive",
            f"images/devsecshield-images-{version}.tar.gz", "--version", version, "--api-url", "https://api.test:8443",
            "--alembic-head", "rev2", "--build-sha", "a" * 40, "--build-ref", "dev", "--docker-version", "29.9.3",
            "--backend-version", version, "--scan-node-version", "1.0.1", "--upstream", f"POSTGRES={UPSTREAM}"]
    for key, ref in refs.items():
        args += ["--image", f"{key}={ref}"]
    return subprocess.run(args, capture_output=True, text=True, timeout=120)


def test_a_synthetic_oci_archive_yields_its_digests(tmp_path):
    b, refs = bundle_dir(tmp_path)
    expected = oci_archive(b / "images" / "devsecshield-images-2026.11.16-abcdef123456.tar.gz", refs)
    proc = run_manifest(b, refs)
    assert proc.returncode == 0, proc.stderr
    manifest = json.loads((b / "MANIFEST.json").read_text())
    assert manifest["schema"] == "devsecshield.onprem-bundle/1"
    got = {img["ref"]: img for img in manifest["images"]}
    for key, ref in refs.items():
        assert {k: got[ref][k] for k in ("digest", "config_digest", "size")} == expected[key], key
    assert got[refs["POSTGRES"]]["upstream"] == UPSTREAM and got[refs["BACKEND"]]["upstream"] is None
    assert manifest["components"] == {"backend_version": "2026.11.16-abcdef123456", "scan_node_version": "1.0.1",
                                      "crypto_kb_version": "2026.11.15.6", "osv_snapshot_version": "2026.11.14.1",
                                      "osv_generated_at": "2026-11-14", "alembic_head": "rev2"}
    assert manifest["build"] == {"sha": "a" * 40, "ref": "dev", "dirty": False, "docker_version": "29.9.3",
                                 "platform": "linux/amd64"}
    env = (b / "bundle.env").read_text().splitlines()
    assert f"DSS_IMAGE_BACKEND={refs['BACKEND']}@{expected['BACKEND']['digest']}" in env
    assert f"DSS_CONFIG_BACKEND={expected['BACKEND']['config_digest']}" in env
    assert env[:3] == ["DSS_BUNDLE_VERSION=2026.11.16-abcdef123456", "DSS_API_URL=https://api.test:8443",
                       "DSS_ALEMBIC_HEAD=rev2"]


def test_manifest_files_equal_sha256sums_and_pass_the_installers_check(tmp_path):
    b, refs = bundle_dir(tmp_path)
    oci_archive(b / "images" / "devsecshield-images-2026.11.16-abcdef123456.tar.gz", refs)
    assert run_manifest(b, refs).returncode == 0
    manifest = json.loads((b / "MANIFEST.json").read_text())
    sums = dict(reversed(line.split("  ", 1)) for line in (b / "SHA256SUMS").read_text().splitlines())
    assert sums.pop("MANIFEST.json") == sha((b / "MANIFEST.json").read_bytes())
    assert sums == {f["path"]: f["sha256"] for f in manifest["files"]}
    on_disk = sorted(p.relative_to(b).as_posix() for p in b.rglob("*") if p.is_file())
    assert sorted([*sums, "MANIFEST.json", "SHA256SUMS"]) == on_disk
    check = subprocess.run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=b, capture_output=True, text=True)
    assert check.returncode == 0, check.stdout
    verify = subprocess.run(["bash", "-c", f'. "{ONPREM / "lib" / "common.sh"}" && verify_bundle "$1"', "_", str(b)],
                            capture_output=True, text=True, timeout=60)
    assert verify.returncode == 0, verify.stderr


def test_a_manifest_digest_that_does_not_match_its_blob_is_refused(tmp_path):
    b, refs = bundle_dir(tmp_path)
    oci_archive(b / "images" / "devsecshield-images-2026.11.16-abcdef123456.tar.gz", refs, break_digest="FRONTEND")
    proc = run_manifest(b, refs)
    assert proc.returncode == 1 and refs["FRONTEND"] in proc.stderr
    assert not (b / "SHA256SUMS").exists()


# ---------------------------------------------------------------------------------------------- build-bundle.sh
@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.fixture
def checkout(tmp_path, lab):
    """A git checkout with the scripts build-bundle.sh reads before it builds anything, committed (a clean tree)."""
    repo = tmp_path / "repo"
    for rel in ("scripts/onprem/build-bundle.sh", "scripts/onprem/lib/common.sh", "scripts/onprem/lib/manifest.py",
                "deploy/onprem/images.lock", "scan_node/zs_scan_node/__init__.py"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    env = {**lab.env(), "GIT_CONFIG_NOSYSTEM": "1"}
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=t", "-c", "user.email=t@t.test", "-c", "commit.gpgsign=false", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True, env=env, capture_output=True)
    return repo


def build(lab: Lab, repo: Path, *args: str) -> subprocess.CompletedProcess:
    return lab.run(repo / "scripts" / "onprem" / "build-bundle.sh", *args, env={"GIT_CONFIG_NOSYSTEM": "1"})


def nothing_built(lab: Lab) -> None:
    for call in lab.calls():
        assert call.split(" ", 1)[0] not in ("buildx", "pull", "tag", "save", "load", "rmi"), call
        assert not call.startswith("image rm"), call


def test_a_plain_http_api_url_is_refused(lab, checkout, tmp_path):
    proc = build(lab, checkout, "--api-url", "http://api.test", "--out", str(tmp_path / "bundles"))
    assert proc.returncode != 0 and "https://" in proc.stderr
    nothing_built(lab)


def test_a_dirty_tree_is_refused(lab, checkout, tmp_path):
    (checkout / "untracked.txt").write_text("work in progress\n")
    proc = build(lab, checkout, "--api-url", "https://api.test", "--out", str(tmp_path / "bundles"))
    assert proc.returncode != 0 and "uncommitted" in proc.stderr and "--allow-dirty" in proc.stderr
    nothing_built(lab)


def test_an_existing_scan_node_tag_is_refused_and_kept(lab, checkout, tmp_path):
    node = "localhost/zeroshield/cbom-scan-node:1.0.1"
    lab.update(images={node: {"digest": "sha256:" + "1" * 64, "config": "sha256:" + "2" * 64}})
    proc = build(lab, checkout, "--api-url", "https://api.test", "--out", str(tmp_path / "bundles"))
    assert proc.returncode != 0 and node in proc.stderr and "already exists" in proc.stderr
    nothing_built(lab)
    assert node in lab.state["images"]


def test_out_inside_the_checkout_is_refused(lab, checkout):
    proc = build(lab, checkout, "--api-url", "https://api.test", "--out", str(checkout / "dist" / "onprem"))
    assert proc.returncode != 0 and "inside this checkout" in proc.stderr
    nothing_built(lab)
    assert not (checkout / "dist").exists()


def test_the_classic_image_store_is_refused_on_the_build_machine(lab, checkout, tmp_path):
    lab.update(store="classic")
    proc = build(lab, checkout, "--api-url", "https://api.test", "--out", str(tmp_path / "bundles"))
    assert proc.returncode != 0 and "containerd image store" in proc.stderr
    nothing_built(lab)


def test_a_non_localhost_image_prefix_is_refused(lab, checkout, tmp_path):
    proc = build(lab, checkout, "--api-url", "https://api.test", "--out", str(tmp_path / "bundles"),
                 "--image-prefix", "ghcr.io/someone")
    assert proc.returncode != 0 and "localhost/" in proc.stderr
    nothing_built(lab)
    assert not (tmp_path / "bundles").exists()
