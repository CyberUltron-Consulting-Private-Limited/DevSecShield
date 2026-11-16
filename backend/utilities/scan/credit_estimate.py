"""What a credit estimate measured, so /start never charges an estimate made for a different input.

The estimate route stores, in ONE conditional update with the credits, a digest of what it measured and the version
of the formula that priced it (``Scan.credit_estimate``). /start computes the digest of what it is about to scan;
when it differs (another zip, another repository or branch, other scan options), or the formula changed, or the
scan predates the digest, /start re-estimates inside its atomic claim before charging.

The digest covers:
* the scan type and its start payload, minus secrets (access tokens and passwords never enter it in plaintext);
* the secrets as ONE keyed fingerprint (``secrets_fingerprint``): they can change the price (MCP headers decide which
  tools, prompts and resources the server lists; a DAST login decides what is crawled), so an input whose secrets
  changed is a different input and is estimated again (PR #57 review). An input without secrets keeps its digest;
* an uploaded file's size and SHA-256 (the storage object key is not part of it: every upload gets a new one);
* for repositories, the URL and branch. The commit is resolved by the worker when it clones, so the API cannot
  include it: a branch that moves between the estimate and the start is charged at the estimate.

Minimum charge (decision D3): a CBOM code scan (repository or zip) costs at least ``CBOM_CODE_SCAN_MIN_CREDITS``;
analysing an uploaded CBOM file stays a flat 0.01. The worker applies the same minimum when it estimates.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from typing import Any

CBOM_CODE_SCAN_MIN_CREDITS = 1.0
CBOM_FILE_CREDITS = 0.01
# Bump a type's version whenever its pricing changes: estimates priced by an older formula are re-estimated at start.
# cbom-2026.11-min1-bin5: the scan option "scan binaries" adds images / binaries / firmware at 1 credit per 5 MB (WP8).
FORMULA_VERSIONS: dict[str, str] = {"cbom": "cbom-2026.11-min1-bin5"}
DEFAULT_FORMULA = "v1"
_SECRET_KEYS = {"pat", "password", "token", "api_key", "apikey", "secret", "client_secret", "auth", "authorization",
                "headers", "cookies", "cookie", "login_password", "bearer"}
_FINGERPRINT_CONTEXT = b"devsecshield/scan-input-secrets/v1"
# Without JWT_SECRET_KEY (never in a deployment: sign-in needs it) fingerprints only match within this process, so an
# input with secrets is estimated again more often, never less.
_PROCESS_KEY = secrets.token_bytes(32)


def formula_version(scan_type: str) -> str:
    return FORMULA_VERSIONS.get(scan_type, DEFAULT_FORMULA)


def payload_section(start_scan_payload: Any, scan_type: str) -> dict[str, Any]:
    """The part of a start payload a scan type reads, as JSON (what the digest and the minimum are computed on)."""
    section = getattr(start_scan_payload, scan_type, None)
    return section.model_dump(mode="json") if section is not None and hasattr(section, "model_dump") else {}


def _without_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_secrets(v) for k, v in sorted(value.items()) if str(k).lower() not in _SECRET_KEYS}
    if isinstance(value, list):
        return [_without_secrets(v) for v in value]
    return value


def without_secrets(value: Any) -> Any:
    """``value`` (a payload section, scan metadata) without the secret-bearing keys, to keep it where plaintext
    secrets must not go (the stored estimate)."""
    return _without_secrets(value)


def _secret_values(value: Any, path: tuple = ()) -> list[list[Any]]:
    """Every value ``without_secrets`` drops, with where it was: what the fingerprint covers. A secret key with no
    value (``headers: null``) holds no secret."""
    found: list[list[Any]] = []
    if isinstance(value, dict):
        for key, inner in sorted(value.items(), key=lambda item: str(item[0])):
            here = (*path, str(key))
            if str(key).lower() in _SECRET_KEYS:
                if inner is not None:
                    found.append([list(here), inner])
            else:
                found.extend(_secret_values(inner, here))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            found.extend(_secret_values(inner, (*path, index)))
    return found


def _fingerprint_key() -> bytes:
    secret = os.environ.get("JWT_SECRET_KEY") or ""
    if not secret:
        return _PROCESS_KEY
    return hmac.new(secret.encode("utf-8"), _FINGERPRINT_CONTEXT, hashlib.sha256).digest()


def secrets_fingerprint(payload_section: dict[str, Any] | None) -> str | None:
    """HMAC-SHA256, under a key derived from the server's JWT secret, of the secret-bearing values of a payload section
    (access tokens, passwords, API keys, HTTP headers), or None when it has none. The plaintext never enters the
    digest, the stored estimate or the ledger, and without the key a stored digest cannot be used to test a guess."""
    found = _secret_values(payload_section or {})
    if not found:
        return None
    blob = json.dumps(found, sort_keys=True, separators=(",", ":"), default=str)
    return hmac.new(_fingerprint_key(), blob.encode("utf-8"), hashlib.sha256).hexdigest()


def input_digest(scan_type: str, payload_section: dict[str, Any] | None, file_bytes: bytes | None) -> dict[str, Any]:
    """``{"digest", "formula", "file_size", "file_sha256"}`` of what an estimate for this input measures."""
    file_info = None
    if file_bytes is not None:
        file_info = {"size": len(file_bytes), "sha256": hashlib.sha256(file_bytes).hexdigest()}
    measured: dict[str, Any] = {"type": scan_type, "payload": _without_secrets(payload_section or {}),
                                "file": file_info}
    fingerprint = secrets_fingerprint(payload_section)
    if fingerprint is not None:  # an input without secrets keeps the digest it always had
        measured["secrets"] = fingerprint
    blob = json.dumps(measured, sort_keys=True, separators=(",", ":"), default=str)
    return {"digest": hashlib.sha256(blob.encode("utf-8")).hexdigest(), "formula": formula_version(scan_type),
            "file_size": file_info["size"] if file_info else None,
            "file_sha256": file_info["sha256"] if file_info else None}


def is_cbom_code_scan(scan_type: str, payload_section: dict[str, Any] | None) -> bool:
    return scan_type == "cbom" and not (payload_section or {}).get("cbom_file_used")


def minimum_credits(scan_type: str, payload_section: dict[str, Any] | None) -> float:
    """The least a scan of this kind is charged (0 when there is no minimum)."""
    return CBOM_CODE_SCAN_MIN_CREDITS if is_cbom_code_scan(scan_type, payload_section) else 0.0


def priced(scan_type: str, payload_section: dict[str, Any] | None, credits: float) -> float:
    """The estimate with the minimum charge applied, rounded to cents."""
    return round(max(float(credits), minimum_credits(scan_type, payload_section)), 2)


def needs_reestimate(stored: dict[str, Any] | None, current: dict[str, Any]) -> bool:
    """True when the stored estimate is not for this input or this formula (or predates the digest)."""
    if not isinstance(stored, dict):
        return True
    return stored.get("digest") != current.get("digest") or stored.get("formula") != current.get("formula")


__all__ = ["CBOM_CODE_SCAN_MIN_CREDITS", "CBOM_FILE_CREDITS", "formula_version", "input_digest", "is_cbom_code_scan",
           "minimum_credits", "needs_reestimate", "payload_section", "priced", "secrets_fingerprint",
           "without_secrets"]
