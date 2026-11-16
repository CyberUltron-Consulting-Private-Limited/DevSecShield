"""install.sh with a fake docker (onprem_helpers) and the real openssl / sha256sum (plan sections c, d and f).

Modes of the generated files, fresh secrets of the right shape, a certificate that verifies for both host names, the
refusals that happen before anything is loaded (a second install, a customer certificate that does not fit, a subnet
in use, a short disk), the per-image check, and a stdout that holds the set-password link once and no secret.

Run: cd backend && python -m pytest tests/test_onprem_install.py -q -p no:cacheprovider
"""
from __future__ import annotations

import base64
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from onprem_helpers import (  # noqa: E402
    HEAD,
    LINK,
    LINK2,
    VERSION,
    Lab,
    build_bundle,
    digest_of,
    images,
    ok,
)

pytestmark = pytest.mark.skipif(any(shutil.which(t) is None for t in ("bash", "sha256sum", "openssl")),
                                reason="needs bash, sha256sum and openssl")

GENERATED_ENV = ("PG_USER_PASS", "MONGO_INITDB_ROOT_PASSWORD", "RABBIT_ADMIN_PASSWORD", "AWS_ACCESS_KEY_ID",
                 "AWS_SECRET_ACCESS_KEY")
GENERATED_BACKEND = ("JWT_SECRET_KEY", "JWT_REFRESH_SECRET_KEY", "ENCRYPTION_KEY", "CERTIN_HMAC_SECRET")


def env_values(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        m = re.match(r"^([A-Z][A-Z0-9_]*)=(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def openssl(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, cwd=cwd, timeout=60)


def self_signed(directory: Path, names: list[str]) -> tuple[Path, Path]:
    """A customer-style self-signed certificate for `names` (its own CA), with its key."""
    directory.mkdir(parents=True, exist_ok=True)
    cnf = directory / "req.cnf"
    cnf.write_text("[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3\n[dn]\nCN = customer\n[v3]\n"
                   "basicConstraints = critical,CA:TRUE\nsubjectAltName = "
                   + ",".join(f"DNS:{n}" for n in names) + "\n")
    cert, key = directory / "cert.pem", directory / "key.pem"
    proc = openssl("req", "-x509", "-new", "-config", str(cnf), "-newkey", "ec", "-pkeyopt",
                   "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "90")
    assert proc.returncode == 0, proc.stderr
    return cert, key


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.fixture
def bundle(tmp_path):
    return build_bundle(tmp_path / "out")


@pytest.fixture
def installed(lab, bundle, tmp_path):
    inst = tmp_path / "inst"
    return inst, ok(lab.install(bundle, inst))


def refused_before_load(lab: Lab, proc: subprocess.CompletedProcess, inst: Path, text: str) -> None:
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert text in proc.stderr, proc.stderr
    assert not lab.loads(), lab.calls()
    assert not (inst / ".env").exists()


def test_the_install_directory_and_its_modes(installed, bundle):
    inst, _ = installed
    assert mode(inst) == 0o750
    assert mode(inst / ".env") == 0o600 and mode(inst / "backend.env") == 0o600
    assert mode(inst / "tls") == 0o700
    assert mode(inst / "tls" / "ca.key") == 0o600 and mode(inst / "tls" / "privkey.pem") == 0o600
    assert mode(inst / "tls" / "ca.crt") == 0o644 and mode(inst / "tls" / "fullchain.pem") == 0o644
    assert mode(inst / "state") == 0o750 and mode(inst / "backups") == 0o700
    for name in ("upgrade.sh", "backup.sh", "restore.sh", "dss.sh"):
        assert mode(inst / "bin" / name) == 0o755, name
    assert (inst / "bin" / "lib" / "common.sh").is_file()
    assert mode(inst / "nginx" / "40-dss-site.sh") == 0o755
    for name in ("docker-compose.yml", "docker-compose.intranet.yml", "nginx/https.conf.template"):
        assert (inst / name).read_bytes() == (bundle / "compose" / name).read_bytes(), name
    assert (inst / "node-artifacts" / "manifest.json").is_file()
    assert (inst / "state" / "VERSION").read_text().strip() == VERSION
    assert (inst / "state" / "alembic-head").read_text().strip() == HEAD
    assert (inst / "state" / "MANIFEST.json").read_bytes() == (bundle / "MANIFEST.json").read_bytes()
    assert f"install {VERSION} head {HEAD}" in (inst / "state" / "history.log").read_text()


def test_every_secret_is_fresh_and_of_its_shape(lab, bundle, installed, tmp_path):
    inst, _ = installed
    env, backend = env_values(inst / ".env"), env_values(inst / "backend.env")
    assert "change-me" not in {**env, **backend}.values()
    assert not re.search(r"=\s*change-me", "".join(line for line in ((inst / ".env").read_text()
                                                                     + (inst / "backend.env").read_text()).splitlines(True)
                                                   if not line.startswith("#")))
    for key in ("PG_USER_PASS", "MONGO_INITDB_ROOT_PASSWORD", "RABBIT_ADMIN_PASSWORD"):
        assert re.fullmatch(r"[0-9a-f]{48}", env[key]), key
    assert re.fullmatch(r"[0-9a-f]{20}", env["AWS_ACCESS_KEY_ID"])
    assert re.fullmatch(r"[0-9a-f]{40}", env["AWS_SECRET_ACCESS_KEY"])
    for key in ("JWT_SECRET_KEY", "JWT_REFRESH_SECRET_KEY", "CERTIN_HMAC_SECRET"):
        assert re.fullmatch(r"[0-9a-f]{64}", backend[key]), key
    assert backend["JWT_SECRET_KEY"] != backend["JWT_REFRESH_SECRET_KEY"]
    fernet = backend["ENCRYPTION_KEY"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}=", fernet) and len(base64.urlsafe_b64decode(fernet)) == 32
    # a second install generates other values
    other = tmp_path / "inst2"
    ok(lab.install(bundle, other, "--project", "second"))
    assert env_values(other / "backend.env")["JWT_SECRET_KEY"] != backend["JWT_SECRET_KEY"]
    assert env_values(other / ".env")["PG_USER_PASS"] != env["PG_USER_PASS"]


def test_env_names_the_bundle_images_and_the_hosts(installed):
    inst, _ = installed
    env, backend = env_values(inst / ".env"), env_values(inst / "backend.env")
    for key, img in images().items():
        assert env[f"DSS_IMAGE_{key}"] == f"{img['tag']}@{img['digest']}", key
    assert env["DSS_BUNDLE_VERSION"] == VERSION
    assert (env["FRONTEND_HOST"], env["API_HOST"], env["HTTPS_PORT"], env["HTTP_PORT"]) == ("ui.test", "api.test",
                                                                                         "8443", "80")
    assert env["DSS_PROXY_IP"] == "172.30.240.10" and env["DSS_INTERNAL_IP_RANGE"] == "172.30.240.128/25"
    assert env["DSS_MAILPIT"] == "1" and env["DSS_INTRANET"] == "0"
    assert env["DSS_SBOM_REGISTRY"] == "0" and env["CBOM_CT_DISCOVERY"] == "0"
    assert backend["CBOM_PUBLIC_APP_URL"] == backend["CORS_ORIGINS"] == "https://ui.test:8443"
    assert (backend["SMTP_HOST"], backend["SMTP_PORT"], backend["SMTP_SECURITY"]) == ("mailpit", "1025", "none")
    assert backend["MAIL_FROM"] == "devsecshield@ui.test" and backend["CBOM_AI_PROVIDER"] == "off"


def test_the_generated_certificate_verifies_for_both_hosts(installed):
    inst, _ = installed
    tls = inst / "tls"
    verify = openssl("verify", "-CAfile", "ca.crt", "fullchain.pem", cwd=tls)
    assert verify.returncode == 0 and "fullchain.pem: OK" in verify.stdout, verify.stdout + verify.stderr
    leaf = openssl("x509", "-in", "fullchain.pem", "-noout", "-text", cwd=tls).stdout
    assert "DNS:ui.test" in leaf and "DNS:api.test" in leaf
    assert "CA:FALSE" in leaf and "TLS Web Server Authentication" in leaf and "prime256v1" in leaf
    assert "CA:TRUE" in openssl("x509", "-in", "ca.crt", "-noout", "-text", cwd=tls).stdout
    assert openssl("x509", "-in", "fullchain.pem", "-noout", "-checkend", str(396 * 86400), cwd=tls).returncode == 0
    assert openssl("x509", "-in", "fullchain.pem", "-noout", "-checkend", str(398 * 86400), cwd=tls).returncode != 0
    pub_cert = openssl("x509", "-in", "fullchain.pem", "-noout", "-pubkey", cwd=tls).stdout
    assert pub_cert == openssl("pkey", "-in", "privkey.pem", "-pubout", cwd=tls).stdout


def test_a_second_install_into_the_same_directory_is_refused(lab, bundle, installed):
    inst, _ = installed
    loads = len(lab.loads())
    proc = lab.install(bundle, inst)
    assert proc.returncode != 0
    assert ".env" in proc.stderr and "upgrade.sh" in proc.stderr
    assert len(lab.loads()) == loads


def test_a_customer_key_that_is_not_the_certificates_is_refused(lab, bundle, tmp_path):
    cert, _ = self_signed(tmp_path / "c1", ["ui.test", "api.test"])
    _, other_key = self_signed(tmp_path / "c2", ["ui.test", "api.test"])
    inst = tmp_path / "inst"
    proc = lab.install(bundle, inst, "--tls-cert", str(cert), "--tls-key", str(other_key))
    refused_before_load(lab, proc, inst, "does not belong to --tls-cert")


def test_a_customer_certificate_that_does_not_name_the_api_host_is_refused(lab, bundle, tmp_path):
    cert, key = self_signed(tmp_path / "c", ["ui.test"])
    inst = tmp_path / "inst"
    proc = lab.install(bundle, inst, "--tls-cert", str(cert), "--tls-key", str(key))
    refused_before_load(lab, proc, inst, "does not name api.test")


def test_a_customer_certificate_is_installed_instead_of_a_local_ca(lab, bundle, tmp_path):
    cert, key = self_signed(tmp_path / "c", ["*.test"])
    inst = tmp_path / "inst"
    proc = ok(lab.install(bundle, inst, "--tls-cert", str(cert), "--tls-key", str(key), "--tls-ca", str(cert)))
    tls = inst / "tls"
    assert (tls / "fullchain.pem").read_bytes() == cert.read_bytes()
    assert (tls / "privkey.pem").read_bytes() == key.read_bytes() and mode(tls / "privkey.pem") == 0o600
    assert (tls / "ca.crt").read_bytes() == cert.read_bytes()
    assert not (tls / "ca.key").exists()
    assert "your certificate" in proc.stdout


def test_stdout_holds_the_link_once_and_no_secret(lab, installed):
    inst, proc = installed
    assert proc.stdout.count(LINK) == 1 and LINK not in proc.stderr
    env, backend = env_values(inst / ".env"), env_values(inst / "backend.env")
    secrets = [env[k] for k in GENERATED_ENV] + [backend[k] for k in GENERATED_BACKEND]
    secrets += [(inst / "tls" / f).read_text().splitlines()[1] for f in ("ca.key", "privkey.pem")]
    calls = "\n".join(lab.calls())
    for value in secrets:
        assert value not in proc.stdout and value not in proc.stderr
        assert value not in calls  # never in a command line either
    real = inst.resolve()
    for text in ("https://ui.test:8443/", "https://api.test:8443", str(real / "tls" / "ca.crt"),
                 f"{real}/bin/dss.sh mail a@b.test"):
        assert text in proc.stdout, text


def test_the_first_administrator_is_created_with_the_backend_image(lab, installed):
    inst, _ = installed
    runs = [c for c in lab.state["compose"] if c["sub"] == "run"]
    assert len(runs) == 1
    opts = runs[0]["opts"]
    assert opts[:5] == ["--rm", "--no-deps", "-T", "--entrypoint", "/backend/.venv/bin/python"]
    assert opts[5:9] == ["migrate", "-m", "backend.scripts.onprem_admin", "create"]
    assert "a@b.test" in opts and "--first-name=Admin" in opts and "--credits" in opts
    up = [c for c in lab.state["compose"] if c["sub"] == "up"]
    assert up and up[0]["opts"][:4] == ["-d", "--wait", "--wait-timeout", "900"] and up[0]["profiles"] == ["mailpit"]
    assert up[0]["files"] == [str(inst.resolve() / "docker-compose.yml")]


def test_an_existing_administrator_gets_a_new_link(lab, bundle, tmp_path):
    lab.update(admin_rc=3)
    proc = ok(lab.install(bundle, tmp_path / "inst"))
    assert proc.stdout.count(LINK2) == 1 and LINK not in proc.stdout


def test_the_classic_image_store_uses_tags_and_warns(lab, bundle, tmp_path):
    lab.update(store="classic")
    inst = tmp_path / "inst"
    proc = ok(lab.install(bundle, inst))
    env = env_values(inst / ".env")
    for key, img in images().items():
        assert env[f"DSS_IMAGE_{key}"] == img["tag"], key
    assert "WARNING: classic image store" in proc.stderr


def test_a_loaded_image_with_another_digest_is_removed_and_refused(lab, bundle, tmp_path):
    archive = lab.state["archive"]
    tag = images()["BACKEND"]["tag"]
    archive[tag]["digest"] = digest_of("someone else's backend")
    lab.update(archive=archive)
    inst = tmp_path / "inst"
    proc = lab.install(bundle, inst)
    assert proc.returncode != 0 and tag in proc.stderr
    assert sorted(lab.state["removed"]) == sorted(img["tag"] for img in images().values())
    assert not (inst / ".env").exists()


def test_custom_subnets_give_nginx_the_10_and_containers_the_upper_half(lab, bundle, tmp_path):
    inst = tmp_path / "inst"
    ok(lab.install(bundle, inst, "--internal-subnet", "10.99.0.0/24", "--edge-subnet", "10.99.1.0/24",
                   "--bind", "127.0.0.1", "--http-port", "48080"))
    env = env_values(inst / ".env")
    assert (env["DSS_INTERNAL_SUBNET"], env["DSS_EDGE_SUBNET"]) == ("10.99.0.0/24", "10.99.1.0/24")
    assert (env["DSS_PROXY_IP"], env["DSS_INTERNAL_IP_RANGE"]) == ("10.99.0.10", "10.99.0.128/25")
    assert (env["DSS_BIND"], env["HTTP_PORT"]) == ("127.0.0.1", "48080")


def test_a_subnet_that_a_docker_network_uses_is_refused(lab, bundle, tmp_path):
    lab.update(networks={"n1": ["172.30.0.0/16"]})
    inst = tmp_path / "inst"
    refused_before_load(lab, lab.install(bundle, inst), inst, "overlaps the Docker network 172.30.0.0/16")


def test_too_little_disk_for_the_images_is_refused(lab, bundle, tmp_path):
    inst = tmp_path / "inst"
    proc = lab.install(bundle, inst, env={"FAKE_DF_AVAIL_KIB": str(10 * 1024 * 1024)})  # 10 GiB < 20 GiB reserve
    refused_before_load(lab, proc, inst, "not enough disk")


def test_a_mail_relay_replaces_mailpit_and_its_password_stays_in_backend_env(lab, bundle, tmp_path):
    password = tmp_path / "smtp-password"
    password.write_text("relay-Pass#1$x\n")
    inst = tmp_path / "inst"
    proc = ok(lab.install(bundle, inst, "--smtp-host", "smtp.corp.test", "--smtp-user", "dss",
                          "--smtp-password-file", str(password), "--intranet"))
    env, backend = env_values(inst / ".env"), env_values(inst / "backend.env")
    assert (backend["SMTP_HOST"], backend["SMTP_PORT"], backend["SMTP_SECURITY"], backend["SMTP_USERNAME"]) == (
        "smtp.corp.test", "587", "starttls", "dss")
    assert backend["SMTP_PASSWORD"] == "'relay-Pass#1$x'"  # single quotes: compose expands nothing in it
    assert env["DSS_MAILPIT"] == "0" and env["DSS_INTRANET"] == "1"
    up = [c for c in lab.state["compose"] if c["sub"] == "up"][0]
    real = inst.resolve()
    assert up["files"] == [str(real / "docker-compose.yml"), str(real / "docker-compose.intranet.yml")]
    assert up["profiles"] == []
    everything = proc.stdout + proc.stderr + "\n".join(lab.calls())
    assert "relay-Pass#1$x" not in everything
    assert "mailed through smtp.corp.test" in proc.stdout


def test_a_mail_relay_without_intranet_is_refused(lab, bundle, tmp_path):
    inst = tmp_path / "inst"
    refused_before_load(lab, lab.install(bundle, inst, "--smtp-host", "smtp.corp.test"), inst, "--intranet")
