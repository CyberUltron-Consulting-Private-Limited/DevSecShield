"""Deterministic header findings that do not depend on a model."""

from helpers.checks.security_headers import deterministic_header_findings


CHOLA_STYLE = {
    "content-security-policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' https://www.gstatic.com; "
        "connect-src 'self' https://sandbox.cashfree.com https://stgcdgw.chola.murugappa.com "
        "https://d2c-comdigilocker-uat.chola.murugappa.com; "
        "frame-src 'self' https://payments-test.cashfree.com"
    ),
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-frame-options": "SAMEORIGIN",
    "x-content-type-options": "nosniff",
    "set-cookie": "chola_one_sid=redacted; Path=/",
}


def test_cholaone_headers_the_model_pass_did_not_prove():
    findings = deterministic_header_findings(CHOLA_STYLE)
    titles = {item.title for item in findings}
    categories = {item.category.value for item in findings}
    assert "Referrer-Policy header is missing" in titles
    assert "Cross-Origin-Opener-Policy header is missing" in titles
    assert "Content-Security-Policy allows unsafe script execution" in titles
    assert "Production Content-Security-Policy trusts non-production hosts" in titles
    assert any("Session cookie is missing" in title for title in titles)
    assert "xss_and_client_side" in categories
    assert "security_headers_and_hardening" in categories
    assert "session_and_state" in categories
    nonprod = next(item for item in findings if "non-production" in item.title)
    assert "sandbox.cashfree.com" in nonprod.description
    assert "stgcdgw.chola.murugappa.com" in nonprod.description
    assert "payments-test.cashfree.com" in nonprod.description


def test_locked_down_headers_add_no_findings():
    findings = deterministic_header_findings(
        {
            "referrer-policy": "no-referrer",
            "cross-origin-opener-policy": "same-origin",
            "content-security-policy": "default-src 'self'; script-src 'self'",
            "set-cookie": "sid=redacted; Secure; HttpOnly; SameSite=Lax",
        }
    )
    assert findings == []
