"""deploy/onprem/docker-compose.yml (+ docker-compose.intranet.yml) as `docker compose config` renders it, and the nginx
site as nginx itself parses it (plan sections a, b and i).

Every service: an image pinned by digest that is never pulled, no-new-privileges, a memory and CPU limit, a restart
policy and (long-running ones) a health check. Only nginx publishes ports; every application service is on the
internal network only; the internal network has no route out and the edge network no masquerade. The offline
defaults reach the services; the intranet override adds `egress` to exactly six services. `docker compose config`
needs no daemon; the nginx check runs the pinned nginx image with --network none (skipped when it is not here).

Run: cd backend && python -m pytest tests/test_onprem_compose.py -q -p no:cacheprovider
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy" / "onprem"
DOCKER = shutil.which("docker")
pytestmark = pytest.mark.skipif(DOCKER is None, reason="docker CLI not installed")

ONESHOTS = {"migrate", "minio-init"}
BACKEND_IMAGE = {"minio-init", "migrate", "backend", "cbom-cloud-worker", "cbom-scheduler", "repo-scheduler",
                 "integration-dispatcher", "dast-scheduler"}
WORKERS = {"scan-worker", "cicd-worker", "dast-worker"}
HEARTBEATS = {"cbom-cloud-worker": "cbom-cloud-worker", "cbom-scheduler": "cbom-scheduler",
              "repo-scheduler": "repo-queue", "integration-dispatcher": "integration-dispatcher",
              "dast-scheduler": "dast-scheduler"}
INTRANET = {"backend", "cbom-cloud-worker", "integration-dispatcher", "scan-worker", "cicd-worker", "dast-worker"}
SAMPLE_SECRET = "sample-secret-0123456789abcdef"
WORKER_FLAGS = {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                "SYFT_CHECK_FOR_APP_UPDATE": "false", "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0", "ANONYMIZED_TELEMETRY": "False", "HF_HUB_OFFLINE": "1",
                "HF_HUB_DISABLE_TELEMETRY": "1", "TRANSFORMERS_OFFLINE": "1", "LANGCHAIN_TRACING_V2": "false",
                "LANGSMITH_TRACING": "false", "DO_NOT_TRACK": "1", "UV_NO_SYNC": "1", "UV_OFFLINE": "1"}
BACKEND_FLAGS = {"DSS_SBOM_REGISTRY": "0", "CBOM_CT_DISCOVERY": "0", "UV_NO_SYNC": "1", "UV_OFFLINE": "1"}


def sample_env() -> str:
    """env.template as install.sh fills it: placeholders replaced, images pinned by digest."""
    text = DEPLOY.joinpath("env.template").read_text().replace("=change-me", f"={SAMPLE_SECRET}")
    for key in ("POSTGRES", "MONGO", "RABBITMQ", "MINIO", "MAILPIT", "NGINX", "BACKEND", "FRONTEND", "SCAN_WORKER",
                "DAST_WORKER"):
        ref = f"localhost/devsecshield-onprem/{key.lower().replace('_', '-')}:v1@sha256:{'ab' * 32}"
        text = re.sub(rf"^DSS_IMAGE_{key}=$", f"DSS_IMAGE_{key}={ref}", text, flags=re.M)
    text = re.sub(r"^FRONTEND_HOST=$", "FRONTEND_HOST=ui.test", text, flags=re.M)
    text = re.sub(r"^API_HOST=$", "API_HOST=api.test", text, flags=re.M)
    return text


def render(tmp_path: Path, *, intranet: bool = False, mailpit: bool = True) -> dict:
    project = tmp_path / "install"
    project.mkdir(exist_ok=True)
    for name in ("docker-compose.yml", "docker-compose.intranet.yml"):
        shutil.copy(DEPLOY / name, project / name)
    (project / ".env").write_text(sample_env())
    (project / "backend.env").write_text(DEPLOY.joinpath("backend.env.template").read_text()
                                         .replace("=change-me", f"={SAMPLE_SECRET}"))
    cmd = [DOCKER, "compose", "--project-directory", str(project), "-p", "onprem-test", "--env-file",
           str(project / ".env"), "-f", str(project / "docker-compose.yml")]
    if intranet:
        cmd += ["-f", str(project / "docker-compose.intranet.yml")]
    if mailpit:
        cmd += ["--profile", "mailpit"]
    # the caller's environment would win over --env-file for ${...}: drop every key the sample sets
    keys = set(re.findall(r"^([A-Z][A-Z0-9_]*)=", sample_env(), re.M))
    env = {k: v for k, v in os.environ.items() if k not in keys and not k.startswith("COMPOSE_")}
    out = subprocess.run([*cmd, "config", "--format", "json"], capture_output=True, text=True, timeout=60, env=env)
    if out.returncode != 0 and "is not a docker command" in out.stderr:
        pytest.skip("docker compose v2 is not installed")
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.fixture(scope="module")
def config(tmp_path_factory):
    return render(tmp_path_factory.mktemp("compose"))


def test_every_service_is_pinned_limited_hardened_and_checked(config):
    services = config["services"]
    assert len(services) == 18
    for name, svc in services.items():
        assert svc["pull_policy"] == "never", name
        assert re.fullmatch(r"localhost/devsecshield-onprem/[a-z0-9-]+:v1@sha256:[0-9a-f]{64}", svc["image"]), name
        assert svc["security_opt"] == ["no-new-privileges:true"], name
        assert svc.get("mem_limit") and svc.get("cpus"), name
        assert svc["logging"]["driver"] == "json-file", name
        if name in ONESHOTS:
            assert svc["restart"] == "no", name
        else:
            assert svc["restart"] == "unless-stopped", name
            assert svc["healthcheck"]["test"], name
    for name in WORKERS:
        assert services[name]["pids_limit"] == 2048, name


def test_only_nginx_publishes_ports(config):
    published = {name for name, svc in config["services"].items() if svc.get("ports")}
    assert published == {"nginx"}
    ports = {(p["target"], p["published"], p["host_ip"]) for p in config["services"]["nginx"]["ports"]}
    assert ports == {(80, "80", "0.0.0.0"), (443, "443", "0.0.0.0")}


def test_application_services_are_on_the_internal_network_only(config):
    for name, svc in config["services"].items():
        if name == "nginx":
            assert set(svc["networks"]) == {"internal", "edge"}
            assert svc["networks"]["internal"]["ipv4_address"] == "172.30.240.10"
        else:
            assert set(svc["networks"]) == {"internal"}, name


def test_internal_has_no_route_out_and_edge_no_masquerade(config):
    nets = config["networks"]
    assert set(nets) == {"internal", "edge"}
    assert nets["internal"]["internal"] is True
    # dynamic addresses come from the upper half: nginx's fixed .10 is free whenever nginx starts (it starts last)
    assert nets["internal"]["ipam"]["config"] == [{"subnet": "172.30.240.0/24", "ip_range": "172.30.240.128/25"}]
    assert nets["edge"].get("internal") is not True
    assert nets["edge"]["driver_opts"] == {"com.docker.network.bridge.enable_ip_masquerade": "false"}
    assert nets["edge"]["ipam"]["config"] == [{"subnet": "172.30.241.0/24"}]


def test_the_offline_defaults_reach_the_services(config):
    services = config["services"]
    for name in BACKEND_IMAGE:
        env = services[name]["environment"]
        assert {k: env.get(k) for k in BACKEND_FLAGS} == BACKEND_FLAGS, name
    for name in WORKERS:
        env = services[name]["environment"]
        assert {k: env.get(k) for k in WORKER_FLAGS} == WORKER_FLAGS, name
    assert services["minio"]["environment"]["MINIO_UPDATE"] == "off"
    assert services["mailpit"]["environment"]["MP_DISABLE_VERSION_CHECK"] == "true"
    assert services["frontend"]["environment"]["NEXT_TELEMETRY_DISABLED"] == "1"


def test_loop_services_prove_liveness_with_a_heartbeat(config):
    services = config["services"]
    for name, beat in HEARTBEATS.items():
        svc = services[name]
        assert svc["environment"]["DSS_HEARTBEAT_DIR"] == "/run/dss-heartbeat", name
        assert "/run/dss-heartbeat" in svc["tmpfs"], name
        test = svc["healthcheck"]["test"]
        assert test[:5] == ["CMD", "/backend/.venv/bin/python", "-m", "backend.workers.heartbeat", "check"], name
        assert test[5] == beat and test[6] == "--max-age", name
    cloud = services["cbom-cloud-worker"]["environment"]
    assert (cloud["CBOM_SCHEDULER"], cloud["REPO_SCHEDULER"], cloud["INTEGRATION_DISPATCHER"]) == ("0", "0", "0")
    for name in ("cbom-scheduler", "repo-scheduler", "integration-dispatcher", "dast-scheduler"):
        assert "backend.workers.cbom_cloud_worker" not in services[name]["command"], name


def test_celery_health_checks_keep_the_broker_password_out_of_argv(config):
    for name in WORKERS:
        test = config["services"][name]["healthcheck"]["test"]
        assert test[0] == "CMD-SHELL", name
        assert "CELERY_BROKER_URL=" in test[1] and "RABBIT_ADMIN_PASSWORD}" in test[1], name
        assert "inspect ping -d" in test[1] and "celery@" in test[1], name
        assert SAMPLE_SECRET not in test[1], name
    command = config["services"]["scan-worker"]["command"]
    assert command[command.index("--concurrency") + 1] == "4"


def test_the_backend_trusts_only_nginx_and_serves_the_node_downloads(config):
    backend = config["services"]["backend"]
    assert backend["environment"]["FORWARDED_ALLOW_IPS"] == "172.30.240.10"
    assert backend["environment"]["CBOM_NODE_ARTIFACT_DIR"] == "/node-artifacts"
    mounts = {v["target"]: v for v in backend["volumes"]}
    assert mounts["/node-artifacts"]["read_only"] is True and mounts["/aibom/config"]["read_only"] is True
    for name in BACKEND_IMAGE:
        assert any(v["target"] == "/aibom/config" for v in config["services"][name]["volumes"]), name


def test_nginx_mounts_the_leaf_key_and_chain_only(config):
    nginx = config["services"]["nginx"]
    sources = {Path(v["source"]).name: v for v in nginx["volumes"]}
    assert set(sources) == {"40-dss-site.sh", "https.conf.template", "fullchain.pem", "privkey.pem"}
    assert all(v["read_only"] is True for v in sources.values())
    assert sources["privkey.pem"]["target"] == "/etc/nginx/certs/privkey.pem"
    assert (nginx["environment"]["FRONTEND_HOST"], nginx["environment"]["API_HOST"],
            nginx["environment"]["HTTPS_PORT"]) == ("ui.test", "api.test", "443")


def test_the_intranet_override_adds_egress_to_six_services_only(tmp_path):
    services = render(tmp_path, intranet=True)["services"]
    with_egress = {name for name, svc in services.items() if "egress" in svc["networks"]}
    assert with_egress == INTRANET
    for name in INTRANET:
        assert set(services[name]["networks"]) == {"internal", "egress"}, name


def test_without_the_mailpit_profile_there_is_no_mailpit(tmp_path):
    services = render(tmp_path, mailpit=False)["services"]
    assert "mailpit" not in services
    # the API's wait for mailpit is optional: compose ignores it without the profile
    assert services["backend"]["depends_on"]["mailpit"] == {"condition": "service_healthy", "required": False}


# ---------------------------------------------------------------------------------------------- nginx -t
def nginx_image() -> str:
    line = next(ln for ln in DEPLOY.joinpath("images.lock").read_text().splitlines() if ln.startswith("nginx "))
    upstream = line.split()[1]
    return f"{upstream.split(':', 1)[0]}@{upstream.rsplit('@', 1)[1]}"


@pytest.fixture(scope="module")
def pinned_nginx():
    image = nginx_image()
    if subprocess.run([DOCKER, "image", "inspect", image], capture_output=True, timeout=60).returncode != 0:
        pytest.skip(f"{image} is not on this machine")
    return image


def nginx_run(image: str, tmp_path: Path, *, certs: bool = True) -> subprocess.CompletedProcess:
    mounts = ["-v", f"{DEPLOY / 'nginx' / '40-dss-site.sh'}:/docker-entrypoint.d/40-dss-site.sh:ro",
              "-v", f"{DEPLOY / 'nginx' / 'https.conf.template'}:/etc/dss-nginx/https.conf.template:ro"]
    if certs:
        cnf = tmp_path / "req.cnf"
        cnf.write_text("[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3\n[dn]\nCN = ui.test\n[v3]\n"
                       "subjectAltName = DNS:ui.test,DNS:api.test\n")
        made = subprocess.run(["openssl", "req", "-x509", "-new", "-config", str(cnf), "-newkey", "ec", "-pkeyopt",
                               "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(tmp_path / "privkey.pem"), "-out",
                               str(tmp_path / "fullchain.pem"), "-days", "2"], capture_output=True, text=True)
        assert made.returncode == 0, made.stderr
        mounts += ["-v", f"{tmp_path / 'fullchain.pem'}:/etc/nginx/certs/fullchain.pem:ro",
                   "-v", f"{tmp_path / 'privkey.pem'}:/etc/nginx/certs/privkey.pem:ro"]
    return subprocess.run([DOCKER, "run", "--rm", "--network", "none", "-e", "FRONTEND_HOST=ui.test", "-e",
                           "API_HOST=api.test", "-e", "HTTPS_PORT=48443", *mounts, image, "sh", "-c",
                           "/docker-entrypoint.sh nginx -t && cat /etc/nginx/conf.d/default.conf"],
                          capture_output=True, text=True, timeout=120)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_nginx_accepts_the_rendered_site(pinned_nginx, tmp_path):
    proc = nginx_run(pinned_nginx, tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "test is successful" in proc.stderr
    site = proc.stdout
    assert "return 301 https://$host:48443$request_uri;" in site
    assert "server_name ui.test api.test;" in site and "server_name api.test;" in site
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in site and "client_max_body_size 64m;" in site
    assert "${" not in site  # every variable of the template was rendered


def test_nginx_does_not_start_without_a_certificate(pinned_nginx, tmp_path):
    proc = nginx_run(pinned_nginx, tmp_path, certs=False)
    assert proc.returncode != 0
    assert "fullchain.pem and /etc/nginx/certs/privkey.pem are required" in proc.stderr
