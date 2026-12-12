"""Fetch a source's credential from the customer's vault, inside the customer network.

A source's ``vault.path`` is typed by a ZeroShield user, while the vault token / IAM role belongs to the node.
Without a guard any team member could point the node at any secret it can read and send it to a host they
control.  So vault use is OFF unless the node operator sets ``ZS_VAULT_PATH_PREFIX``; only paths under that
prefix are read, and ``..``/empty segments are refused.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlsplit

from zs_scan_node.collectors import ConfigError

_SEGMENT = re.compile(r"^[A-Za-z0-9._@=+\-]{1,128}$")


def _segments(path: str) -> list[str]:
    parts = path.strip().strip("/").split("/")
    if not parts or any(p in ("", ".", "..") or not _SEGMENT.match(p) for p in parts):
        raise ConfigError("vault path has an empty, '.' or '..' segment or characters that are not allowed")
    return parts


# #364: what this scan node version can read. CyberArk and Azure Key Vault are offered by ZeroShield as "not available
# yet": no reader exists here, so a source that names them can never collect.
PROVIDERS = ("hashicorp", "aws_secrets_manager", "arcon_pam")
LABELS = {"hashicorp": "HashiCorp Vault", "aws_secrets_manager": "AWS Secrets Manager", "arcon_pam": "ARCON PAM",
          "cyberark": "CyberArk", "azure_key_vault": "Azure Key Vault"}
CA_ENV = ("ZS_VAULT_CA_FILE", "VAULT_CACERT")  # a PEM file: ours first, then Vault's own variable
ARCON_CA_ENV = ("ARCON_PAM_CA_FILE", "ZS_VAULT_CA_FILE", "VAULT_CACERT")
CA_HINT = "set ZS_VAULT_CA_FILE to the CA certificate that issued it"


def _logical(parts: list[str], provider: str) -> list[str]:
    """KV v2's API path ``mount/data/...`` is the same secret as ``mount/...`` (#365: for the prefix as for the path).
    HashiCorp only: an AWS Secrets Manager name is read as written."""
    if provider != "hashicorp":
        return parts
    return [p for i, p in enumerate(parts) if not (i == 1 and p == "data")]


def normalised_prefix(prefix: str | None, provider: str = "hashicorp") -> str | None:
    """The prefix as the node compares it (``secret/data/cbom`` -> ``secret/cbom``), or None when vault use is off or
    the prefix is malformed."""
    if not prefix:
        return None
    try:
        return "/".join(_logical(_segments(prefix), provider))
    except ConfigError:
        return None


def check_prefix(path: str, prefix: str | None, provider: str = "hashicorp") -> list[str]:
    if not prefix:
        raise ConfigError("vault credentials are disabled on this scan node (set ZS_VAULT_PATH_PREFIX to allow a path prefix)")
    logical = _logical(_segments(path), provider)
    want = _logical(_segments(prefix), provider)
    if logical[: len(want)] != want:
        shown = "/".join(want)
        both = f"{shown}/... or {want[0]}/data/{'/'.join(want[1:])}/..." if provider == "hashicorp" and len(want) > 1 \
            else f"{shown}/..."
        raise ConfigError(f"vault path is outside the prefix this scan node allows ({both})")
    return logical


def _vault_verify(ca_vars: tuple[str, ...] = CA_ENV):
    """#365: the trust for the Vault connection only: ZS_VAULT_CA_FILE (or VAULT_CACERT / ARCON_PAM_CA_FILE) a PEM
    file, VAULT_CAPATH a hashed directory; else the default trust. The ZeroShield API and the targets are not affected."""
    import ssl

    for name in ca_vars:
        path = os.environ.get(name, "").strip()
        if path:
            try:
                return ssl.create_default_context(cafile=path)
            except (OSError, ssl.SSLError) as exc:
                reason = getattr(exc, "strerror", None) or "not a PEM certificate"
                raise ConfigError(f"{name} cannot be read ({reason}); it must name the Vault's CA certificate "
                                  "(PEM)") from None
    capath = os.environ.get("VAULT_CAPATH", "").strip()
    if capath:
        try:
            return ssl.create_default_context(capath=capath)
        except (OSError, ssl.SSLError):
            raise ConfigError("VAULT_CAPATH cannot be read; it must name a directory of hashed CA certificates") from None
    return True


def _arcon_configured() -> tuple[str, str, str, str]:
    url = os.environ.get("ARCON_PAM_URL", "").strip().rstrip("/")
    token = os.environ.get("ARCON_PAM_TOKEN", "").strip()
    user = os.environ.get("ARCON_PAM_USERNAME", "").strip()
    pw = os.environ.get("ARCON_PAM_PASSWORD", "").strip()
    return url, token, user, pw


def setup_status(provider: str) -> str:
    """#364: whether this node is set up for ``provider``, for the heartbeat ("ready" or what is missing). Never a
    value: only whether variables are set and files readable."""
    if provider == "hashicorp":
        if not os.environ.get("VAULT_ADDR", "").strip() or not os.environ.get("VAULT_TOKEN", "").strip():
            return "VAULT_ADDR and VAULT_TOKEN are not set on this scan node"
        try:
            _vault_verify()
        except ConfigError as exc:
            return str(exc)
        return "ready"
    if provider == "aws_secrets_manager":
        return "ready"  # the node's own AWS credentials (IAM role); checked by the read itself
    if provider == "arcon_pam":
        url, token, user, pw = _arcon_configured()
        if not url or (not token and not (user and pw)):
            return "ARCON_PAM_URL and ARCON_PAM_TOKEN (or ARCON_PAM_USERNAME + ARCON_PAM_PASSWORD) are not set on this scan node"
        try:
            _vault_verify(ARCON_CA_ENV)
        except ConfigError as exc:
            return str(exc)
        return "ready"
    return f"{LABELS.get(provider, provider)} is not available yet on scan nodes"


def _extract_arcon_secret(payload: Any) -> dict[str, str]:
    """Normalise common ARCON PAM App-to-App JSON responses into ``{password|private_key|...}``."""
    if isinstance(payload, str) and payload:
        return {"password": payload}
    if not isinstance(payload, dict):
        return {}
    out: dict[str, str] = {}
    # Unwrap nested envelopes (Result / result / data / Data) while keeping top-level string fields
    sources: list[dict[str, Any]] = [payload]
    for key in ("Result", "result", "data", "Data"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            sources.append(nested)
        elif isinstance(nested, str) and nested and "password" not in out:
            out["password"] = nested
    key_map = {
        "password": "password", "Password": "password", "Secret": "password", "secret": "password",
        "ServicePassword": "password", "TargetPassword": "password",
        "private_key": "private_key", "PrivateKey": "private_key", "ssh_key": "private_key", "SshKey": "private_key",
        "ssh_certificate": "ssh_certificate", "SshCertificate": "ssh_certificate",
        "username": "username", "UserName": "username",
    }
    for src in sources:
        for k, v in src.items():
            if not isinstance(v, (str, int)) or str(v) == "":
                continue
            mapped = key_map.get(str(k))
            if mapped and mapped not in out:
                out[mapped] = str(v)
            elif str(k) not in out and isinstance(v, (str, int)):
                out[str(k)] = str(v)
    return out


def _fetch_arcon(logical: list[str], timeout: float) -> dict[str, str]:
    import httpx

    from zs_scan_node import errtext

    base_url, token, user, pw = _arcon_configured()
    if not base_url or (not token and not (user and pw)):
        raise ConfigError("ARCON_PAM_URL and ARCON_PAM_TOKEN (or ARCON_PAM_USERNAME + ARCON_PAM_PASSWORD) are not set "
                          "on this scan node")
    verify = _vault_verify(ARCON_CA_ENV)
    auth_path = "/" + os.environ.get("ARCON_PAM_AUTH_PATH", "/arconToken").lstrip("/")
    secret_path = "/" + os.environ.get("ARCON_PAM_SECRET_PATH", "/api/ServicePassword/GetTargetDevicePassword").lstrip("/")
    method = os.environ.get("ARCON_PAM_METHOD", "POST").strip().upper()
    if method not in ("GET", "POST"):
        raise ConfigError("ARCON_PAM_METHOD must be GET or POST")
    service_type = os.environ.get("ARCON_PAM_SERVICE_TYPE", "").strip()
    path_str = "/".join(logical)
    # Convention: <prefix>/<server>/<account> (or <prefix>/<secret_id>)
    server_ip = logical[-2] if len(logical) >= 2 else ""
    account = logical[-1] if logical else ""
    try:
        # trust_env=False: internal PAM never routes through the outbound internet proxy
        with httpx.Client(trust_env=False, verify=verify, timeout=timeout, follow_redirects=False) as client:
            bearer = token
            if not bearer:
                tr = client.post(
                    f"{base_url}{auth_path}",
                    data={"grant_type": "password", "username": user, "password": pw},
                    headers={"Accept": "application/json"},
                )
                if tr.status_code in (401, 403):
                    raise ConfigError(f"ARCON PAM refused authentication ({tr.status_code})")
                if tr.status_code != 200:
                    raise ConfigError(f"ARCON PAM auth endpoint answered {tr.status_code}")
                tdata = tr.json() if tr.content else {}
                bearer = str((tdata or {}).get("access_token") or (tdata or {}).get("token") or (tdata or {}).get("Token") or "")
                if not bearer:
                    raise ConfigError("ARCON PAM auth response contained no access_token")
            headers = {"Authorization": f"Bearer {bearer}", "Accept": "application/json"}
            if method == "GET":
                r = client.get(f"{base_url}{secret_path.rstrip('/')}/{path_str}", headers=headers)
            else:
                body: dict[str, Any] = {"Path": path_str, "ServerIp": server_ip, "UserName": account}
                if service_type:
                    body["ServiceType"] = service_type
                r = client.post(f"{base_url}{secret_path}", json=body, headers=headers)
    except ConfigError:
        raise
    except httpx.HTTPError as exc:
        verify_err = errtext.tls_verify_problem(exc)
        if verify_err:
            raise ConfigError(f"the ARCON PAM server certificate is not trusted ({verify_err}): {CA_HINT}") from None
        host = urlsplit(base_url).hostname or base_url
        raise ConfigError(f"ARCON PAM not reachable: {errtext.socket_problem(exc, host, urlsplit(base_url).port)[1]}") from None
    if r.status_code in (401, 403, 404):
        raise ConfigError(f"ARCON PAM refused the secret ({r.status_code})")
    if r.status_code != 200:
        raise ConfigError(f"ARCON PAM answered {r.status_code}")
    try:
        parsed = r.json()
    except ValueError:
        text = r.text.strip()
        return {"password": text} if text else {}
    out = _extract_arcon_secret(parsed)
    if not out:
        raise ConfigError("ARCON PAM returned an empty secret payload")
    return out


def capabilities(prefix: str | None) -> dict:
    """What the heartbeat says about vaults (#364): the providers this version reads, the prefix as compared, and
    per provider whether the node is set up.  ``vault`` (bool) is kept as older servers read it."""
    return {"vault": bool(prefix), "vault_providers": list(PROVIDERS), "vault_prefix": normalised_prefix(prefix),
            "vault_setup": {p: setup_status(p) for p in PROVIDERS} if prefix else {}}


def fetch(provider: str, path: str, prefix: str | None, timeout: float = 10.0) -> dict[str, str]:
    if provider not in PROVIDERS:
        raise ConfigError(f"{LABELS.get(provider, provider)} is not available yet on scan nodes: use HashiCorp Vault, "
                          "AWS Secrets Manager, or ARCON PAM for this credential")
    logical = check_prefix(path, prefix, provider)
    if provider == "arcon_pam":
        return _fetch_arcon(logical, timeout)
    if provider == "hashicorp":
        import httpx

        from zs_scan_node import errtext

        addr = os.environ.get("VAULT_ADDR", "").rstrip("/")
        token = os.environ.get("VAULT_TOKEN", "")
        if not addr or not token:
            raise ConfigError("VAULT_ADDR and VAULT_TOKEN are not set on this scan node")
        url = f"{addr}/v1/{logical[0]}/data/{'/'.join(logical[1:])}"
        try:
            r = httpx.get(url, headers={"X-Vault-Token": token}, timeout=timeout, follow_redirects=False,
                          verify=_vault_verify())
        except httpx.HTTPError as exc:
            verify = errtext.tls_verify_problem(exc)
            if verify:
                raise ConfigError(f"the Vault server certificate is not trusted ({verify}): {CA_HINT}") from None
            raise ConfigError(f"vault not reachable: {errtext.socket_problem(exc, urlsplit(addr).hostname or addr, urlsplit(addr).port)[1]}") from None
        if r.status_code in (403, 404):
            raise ConfigError(f"vault refused the secret ({r.status_code})")
        if r.status_code != 200:
            raise ConfigError(f"vault answered {r.status_code}")
        data = ((r.json() or {}).get("data") or {}).get("data") or {}
        return {str(k): str(v) for k, v in data.items() if isinstance(v, (str, int))}
    if provider == "aws_secrets_manager":
        import boto3
        from botocore.config import Config

        name = "/".join(logical)
        client = boto3.client("secretsmanager", config=Config(connect_timeout=5, read_timeout=timeout,
                                                              retries={"max_attempts": 2}))
        try:
            value = client.get_secret_value(SecretId=name).get("SecretString") or ""
        except Exception as exc:
            raise ConfigError(f"AWS Secrets Manager refused the secret ({exc.__class__.__name__})") from None
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
        except ValueError:
            pass
        return {"password": value}
    raise ConfigError(f"{LABELS.get(provider, provider)} is not available yet on scan nodes")
