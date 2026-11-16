"""install.sh refuses a bundle that is not exactly what build-bundle.sh wrote, before anything is loaded (plan (f)).

SHA256SUMS lists every file of the bundle (MANIFEST.json included) and nothing else may be there: no extra file, no
symlink, and every bundle.env value must match its strict pattern. The fake docker (onprem_helpers) logs every call:
for each tampered bundle install.sh must exit non-zero, name the bad file, and never reach `docker load`; the
untampered bundle does reach it.

Run: cd backend && python -m pytest tests/test_onprem_bundle_verify.py -q -p no:cacheprovider
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onprem_helpers import Lab, build_bundle, bundle_env_text, ok, write_sums  # noqa: E402

pytestmark = pytest.mark.skipif(any(shutil.which(t) is None for t in ("bash", "sha256sum", "openssl")),
                                reason="needs bash, sha256sum and openssl")


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.fixture
def bundle(tmp_path):
    return build_bundle(tmp_path / "out")


def refused(lab: Lab, bundle: Path, tmp_path: Path, name: str) -> str:
    proc = lab.install(bundle, tmp_path / "inst")
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert name in proc.stderr, proc.stderr
    assert not lab.loads(), lab.calls()
    assert not (tmp_path / "inst" / ".env").exists()
    return proc.stderr


def test_the_untampered_bundle_reaches_docker_load(lab, bundle, tmp_path):
    ok(lab.install(bundle, tmp_path / "inst"))
    assert len(lab.loads()) == 1, lab.calls()


def test_one_changed_byte_in_the_compose_file_is_refused(lab, bundle, tmp_path):
    f = bundle / "compose" / "docker-compose.yml"
    data = bytearray(f.read_bytes())
    data[100] ^= 0x01
    f.write_bytes(bytes(data))
    refused(lab, bundle, tmp_path, "compose/docker-compose.yml")


def test_a_deleted_listed_file_is_refused(lab, bundle, tmp_path):
    (bundle / "compose" / "env.template").unlink()
    refused(lab, bundle, tmp_path, "compose/env.template")


def test_an_extra_unlisted_file_is_refused(lab, bundle, tmp_path):
    (bundle / "compose" / "docker-compose.override.yml").write_text("services: {}\n")
    refused(lab, bundle, tmp_path, "compose/docker-compose.override.yml")


def test_manifest_json_missing_from_sha256sums_is_refused(lab, bundle, tmp_path):
    write_sums(bundle, skip=("MANIFEST.json",))
    refused(lab, bundle, tmp_path, "MANIFEST.json")


def test_a_symlink_in_the_bundle_is_refused(lab, bundle, tmp_path):
    # the link's target has the listed content, so only the file-type check can catch it
    target = bundle / "compose" / "docker-compose.intranet.yml"
    outside = tmp_path / "outside.yml"
    shutil.move(target, outside)
    target.symlink_to(outside)
    refused(lab, bundle, tmp_path, "compose/docker-compose.intranet.yml")


def test_a_malformed_image_ref_in_bundle_env_is_refused(lab, bundle, tmp_path):
    good = bundle_env_text()
    bad = "\n".join(line.split("@", 1)[0] if line.startswith("DSS_IMAGE_BACKEND=") else line
                    for line in good.splitlines()) + "\n"
    assert bad != good
    (bundle / "bundle.env").write_text(bad)
    write_sums(bundle)  # SHA256SUMS agrees with the new bundle.env: only the value check can refuse it
    err = refused(lab, bundle, tmp_path, "bundle.env")
    assert "DSS_IMAGE_BACKEND" in err
