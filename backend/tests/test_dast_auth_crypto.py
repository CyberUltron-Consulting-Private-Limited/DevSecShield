"""Hermetic Fernet helpers for DAST profile auth (password never stored plaintext)."""
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

os.environ.setdefault("JWT_SECRET_KEY", "dast-auto-test-secret-not-for-prod")

from backend.utilities.dast.auth_crypto import (  # noqa: E402
    decrypt_auth,
    encrypt_auth,
    redact_auth,
)


_PLAIN = {
    "login_url": "https://demo.testfire.net/login.jsp",
    "xpath_of_username_field": "//input[@name='uid']",
    "xpath_of_password_field": "//input[@name='passw']",
    "username": "jsmith",
    "password": "demo123",
    "xpath_of_submit_button": "//input[@type='submit']",
}


def test_encrypt_auth_does_not_store_plaintext_password() -> None:
    stored = encrypt_auth(_PLAIN)
    assert stored["username"] == "jsmith"
    assert stored["password"] != "demo123"
    assert "demo123" not in str(stored)


def test_decrypt_auth_roundtrip() -> None:
    stored = encrypt_auth(_PLAIN)
    out = decrypt_auth(stored)
    assert out["password"] == "demo123"
    assert out["login_url"] == _PLAIN["login_url"]


def test_redact_auth_drops_password() -> None:
    redacted = redact_auth(_PLAIN)
    assert "password" not in redacted
    assert redacted["username"] == "jsmith"
    assert redacted["login_url"] == _PLAIN["login_url"]


def test_redact_encrypted_blob_never_exposes_password() -> None:
    stored = encrypt_auth(_PLAIN)
    redacted = redact_auth(stored)
    assert "password" not in redacted
    assert "demo123" not in str(redacted)


def test_decrypt_auth_keeps_legacy_plaintext_secrets() -> None:
    """Pre-encryption rows store plaintext; decrypt must not wipe them."""
    out = decrypt_auth(dict(_PLAIN))
    assert out["password"] == "demo123"


def test_decrypt_auth_clears_undecryptable_ciphertext() -> None:
    """Wrong-key / corrupt Fernet must not be forwarded to the worker as a cookie."""
    from backend.utilities.db.encryption import encrypt_value

    good = encrypt_auth(_PLAIN)
    # Corrupt the stored password token while keeping a Fernet-shaped prefix.
    bad = dict(good)
    cipher = str(bad["password"])
    assert len(cipher) >= 50
    # Flip last char so decrypt fails but prefix still looks like ciphertext.
    flipped = cipher[:-1] + ("A" if cipher[-1] != "A" else "B")
    bad["password"] = flipped
    out = decrypt_auth(bad)
    assert out["password"] == ""
    assert out["username"] == "jsmith"
    # Sanity: a valid encrypt_value blob still looks like ciphertext to the helper.
    assert encrypt_value("x")[:6] in ("Z0FBQU", "gAAAAA")


def test_encrypt_auth_password_strips_cross_mode_secrets() -> None:
    """password auth_type must never persist OTP/session secrets as encrypt extras."""
    polluted = {
        **_PLAIN,
        "auth_type": "password",
        "otp_code": "918273",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "mpin": "456789",
        "session_cookie": "sid=leak",
        "auth_header_value": "Bearer leak",
    }
    stored = encrypt_auth(polluted)
    for leaked in ("otp_code", "totp_secret", "mpin", "session_cookie", "auth_header_value"):
        assert leaked not in stored
    assert decrypt_auth(stored)["password"] == "demo123"


def test_encrypt_auth_otp_source_exclusivity() -> None:
    """static → otp_code only; totp → totp_secret only."""
    both = {
        "auth_type": "otp_form",
        "login_url": "https://portal.example/login",
        "username": "7011554991",
        "xpath_of_username_field": "//u",
        "xpath_of_otp_field": "//o",
        "xpath_of_submit_button": "//b",
        "otp_source": "static",
        "otp_code": "123456",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "logged_in_indicator": "Dashboard",
    }
    static_stored = encrypt_auth(both)
    assert "otp_code" in static_stored
    assert "totp_secret" not in static_stored
    totp_stored = encrypt_auth({**both, "otp_source": "totp"})
    assert "totp_secret" in totp_stored
    assert "otp_code" not in totp_stored
