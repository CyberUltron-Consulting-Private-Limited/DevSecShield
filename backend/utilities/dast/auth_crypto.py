"""Encrypt / decrypt / redact DAST login credentials (password, session import, OTP form)."""
from __future__ import annotations

import logging
from typing import Any

from backend.utilities.db.encryption import decrypt_value, encrypt_value

logger = logging.getLogger(__name__)

# encrypt_value() wraps Fernet in an outer urlsafe-b64 layer → typically Z0FBQU…
# Older rows may store a raw Fernet token → gAAAAA…
_CIPHERTEXT_PREFIXES: tuple[str, ...] = ("Z0FBQU", "gAAAAA")


def _looks_like_ciphertext(value: str) -> bool:
    """True when value is shaped like our Fernet storage (not a short legacy plaintext)."""
    return len(value) >= 50 and value.startswith(_CIPHERTEXT_PREFIXES)

SECRET_AUTH_KEYS: tuple[str, ...] = (
    "password",
    "session_cookie",
    "auth_header_value",
    "local_storage_json",
    "session_storage_json",
    "otp_code",
    "totp_secret",
    "mpin",
)
_SECRET_SET = frozenset(SECRET_AUTH_KEYS)

PUBLIC_AUTH_KEYS: tuple[str, ...] = (
    "auth_type",
    "login_url",
    "xpath_of_username_field",
    "xpath_of_password_field",
    "username",
    "xpath_of_submit_button",
    "auth_header_name",
    "session_check_url",
    "logged_in_indicator",
    "xpath_of_send_otp_button",
    "xpath_of_otp_field",
    "otp_source",
    "xpath_of_mpin_field",
    "xpath_of_mpin_submit_button",
)

_LEGACY_KEYS: tuple[str, ...] = (
    "login_url",
    "xpath_of_username_field",
    "xpath_of_password_field",
    "username",
    "password",
    "xpath_of_submit_button",
)

_AUTH_KEYS: tuple[str, ...] = PUBLIC_AUTH_KEYS + SECRET_AUTH_KEYS


_SESSION_KEYS: tuple[str, ...] = (
    "auth_type",
    "session_cookie",
    "auth_header_name",
    "auth_header_value",
    "local_storage_json",
    "session_storage_json",
    "session_check_url",
    "logged_in_indicator",
)

_OTP_KEYS: tuple[str, ...] = (
    "auth_type",
    "login_url",
    "username",
    "xpath_of_username_field",
    "xpath_of_submit_button",
    "session_check_url",
    "logged_in_indicator",
    "xpath_of_send_otp_button",
    "xpath_of_otp_field",
    "otp_source",
    "otp_code",
    "totp_secret",
    "mpin",
    "xpath_of_mpin_field",
    "xpath_of_mpin_submit_button",
)


def _selected_keys(auth: dict[str, Any]) -> tuple[str, ...]:
    """Strict per-mode allowlist — never persist another auth_type's secrets as extras."""
    auth_type = auth.get("auth_type") or "password"
    if auth_type == "password":
        # Legacy password rows always store the core field set; optionally keep verification hints,
        # never OTP/session secrets.
        keys: list[str] = []
        if auth.get("auth_type") is not None:
            keys.append("auth_type")
        keys.extend(_LEGACY_KEYS)
        for opt_key in ("session_check_url", "logged_in_indicator"):
            if auth.get(opt_key) is not None:
                keys.append(opt_key)
        return tuple(keys)
    if auth_type == "session":
        return tuple(k for k in _SESSION_KEYS if k == "auth_type" or auth.get(k) is not None)
    if auth_type == "otp_form":
        src = (auth.get("otp_source") or "static").strip().lower()
        allowed = [k for k in _OTP_KEYS if k not in ("otp_code", "totp_secret")]
        # Mutual exclusivity: static stores otp_code only; totp stores totp_secret only; interactive stores neither.
        if src == "totp":
            allowed.append("totp_secret")
        elif src == "static":
            allowed.append("otp_code")
        return tuple(k for k in allowed if k == "auth_type" or auth.get(k) is not None)
    return tuple(k for k in _AUTH_KEYS if k == "auth_type" or auth.get(k) is not None)


def encrypt_auth(auth: dict[str, Any]) -> dict[str, Any]:
    out = {k: auth.get(k) for k in _selected_keys(auth)}
    for secret_key in SECRET_AUTH_KEYS:
        val = out.get(secret_key)
        if not val:
            continue
        text = str(val)
        if _looks_like_ciphertext(text):
            try:
                decrypt_value(text)
                continue
            except (ValueError, Exception):
                pass
        out[secret_key] = encrypt_value(text)
    return out


def decrypt_auth(auth: dict[str, Any]) -> dict[str, Any]:
    """Decrypt secret fields. Legacy plaintext is kept; undecryptable ciphertext is cleared.

    Fail-closed for Fernet-shaped blobs that cannot be decrypted (wrong key /
    corruption): never leave ciphertext in place for the worker to send as a
    cookie, Authorization header, or TOTP secret.
    """
    out = {k: auth.get(k) for k in _selected_keys(auth)}
    for secret_key in SECRET_AUTH_KEYS:
        val = out.get(secret_key)
        if not val:
            continue
        text = str(val)
        try:
            out[secret_key] = decrypt_value(text)
        except ValueError:
            if _looks_like_ciphertext(text):
                logger.warning(
                    "DAST auth decrypt failed for %s; clearing undecryptable ciphertext",
                    secret_key,
                )
                out[secret_key] = ""
            # else: short / non-Fernet value — treat as legacy plaintext
    return out


def redact_auth(auth: dict[str, Any] | None) -> dict[str, Any] | None:
    if not auth:
        return auth
    return {k: v for k, v in auth.items() if k not in _SECRET_SET}


def redact_scan_metadata(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    if not meta:
        return meta
    out = dict(meta)
    if isinstance(out.get("auth"), dict):
        out["auth"] = redact_auth(out["auth"])
    return out
