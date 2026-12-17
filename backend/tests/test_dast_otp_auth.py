"""Unit and API tests for DAST OTP form and Session Import authentication."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import types

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

os.environ.setdefault("JWT_SECRET_KEY", "dast-otp-test-secret-not-for-prod")
os.environ.setdefault("JWT_REFRESH_SECRET_KEY", "dast-otp-test-refresh-not-for-prod")

from backend.main import app  # noqa: E402
from backend.new_models import Team, TeamMembership, User  # noqa: E402
from backend.utilities.celery.task_reprs import redact_task_reprs  # noqa: E402
from backend.utilities.dashboard.scan_metadata import get_scan_metadata  # noqa: E402
from backend.utilities.dast import ssrf  # noqa: E402
from backend.utilities.dast.auth_crypto import (  # noqa: E402
    decrypt_auth,
    encrypt_auth,
    redact_auth,
)
from backend.utilities.db.metadata import get_scan_metadata_for_type  # noqa: E402
from backend.utilities.db.schemas import (  # noqa: E402
    AuthRequirements,
    StartDASTScanData,
    StartScanPayload,
)
from backend.utilities.log_redaction import safe_repr  # noqa: E402
from backend.utilities.scan.format_input import format_input_for_scan  # noqa: E402

CANARY_COOKIE = "sid=canary-cookie-val-991"
CANARY_BEARER = "Bearer canary-jwt-token-882"
CANARY_LS = json.dumps({"access_token": "canary-ls-tok-773"})
CANARY_SS = json.dumps({"session_key": "canary-ss-tok-664"})
CANARY_OTP = "918273"
CANARY_TOTP = "JBSWY3DPEHPK3PXP"
CANARY_MPIN = "456789"


def _session_auth(**overrides):
    base = {
        "auth_type": "session",
        "session_cookie": CANARY_COOKIE,
        "auth_header_name": "Authorization",
        "auth_header_value": CANARY_BEARER,
        "local_storage_json": CANARY_LS,
        "session_storage_json": CANARY_SS,
        "session_check_url": "https://portal.example/dashboard",
        "logged_in_indicator": "My Loans",
    }
    base.update(overrides)
    return base


def _otp_auth(**overrides):
    base = {
        "auth_type": "otp_form",
        "login_url": "https://portal.example/login",
        "username": "7011554991",
        "xpath_of_username_field": "//input[@name='mobile']",
        "xpath_of_send_otp_button": "//button[@id='send-otp']",
        "xpath_of_otp_field": "//input[@name='otp']",
        "xpath_of_submit_button": "//button[@id='verify']",
        "otp_source": "static",
        "otp_code": CANARY_OTP,
        "mpin": CANARY_MPIN,
        "xpath_of_mpin_field": "//input[@name='mpin']",
        "xpath_of_mpin_submit_button": "//button[@id='mpin-go']",
        "session_check_url": "https://portal.example/dashboard",
        "logged_in_indicator": "Dashboard",
    }
    base.update(overrides)
    return base


def test_session_and_otp_auth_validation_happy_paths() -> None:
    s = AuthRequirements.model_validate(_session_auth())
    assert s.auth_type == "session"
    assert CANARY_COOKIE not in repr(s)
    assert CANARY_BEARER not in repr(s)
    assert "canary-ls-tok-773" not in repr(s)

    o = AuthRequirements.model_validate(_otp_auth())
    assert o.auth_type == "otp_form"
    assert CANARY_OTP not in repr(o)
    assert CANARY_MPIN not in repr(o)

    t = AuthRequirements.model_validate(_otp_auth(otp_source="totp", otp_code=None, totp_secret=CANARY_TOTP))
    assert t.otp_source == "totp"
    assert CANARY_TOTP not in repr(t)


@pytest.mark.parametrize(
    "bad, match",
    [
        ({"auth_type": "session"}, "at least one"),
        (_session_auth(logged_in_indicator=""), "logged_in_indicator"),
        (_session_auth(logged_in_indicator=None), "logged_in_indicator"),
        (_session_auth(session_cookie="a=1\r\nX-Injected: 2"), "newline"),
        (_session_auth(auth_header_value="Bearer x\nEvil: 1"), "newline"),
        (_session_auth(auth_header_name="Host"), "Invalid auth_header_name"),
        (_session_auth(auth_header_name="Bad Header"), "Invalid auth_header_name"),
        (_session_auth(local_storage_json="not-json"), "valid JSON"),
        (_session_auth(local_storage_json='["list"]'), "JSON object"),
        (_otp_auth(logged_in_indicator=""), "logged_in_indicator"),
        (_otp_auth(otp_code=""), "otp_code is required"),
        (_otp_auth(otp_source="totp", otp_code=None, totp_secret="not!!base32"), "Base32"),
        (_otp_auth(xpath_of_mpin_field=None), "xpath_of_mpin_field"),
        (_otp_auth(xpath_of_otp_field=None), "xpath_of_otp_field"),
    ],
)
def test_invalid_session_and_otp_auth_rejected(bad: dict, match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        AuthRequirements.model_validate(bad)


def test_encrypt_decrypt_redact_for_session_and_otp() -> None:
    for plain, canaries in (
        (_session_auth(), (CANARY_COOKIE, CANARY_BEARER, "canary-ls-tok-773", "canary-ss-tok-664")),
        (_otp_auth(), (CANARY_OTP, CANARY_MPIN)),
        (_otp_auth(otp_source="totp", otp_code=None, totp_secret=CANARY_TOTP), (CANARY_TOTP, CANARY_MPIN)),
    ):
        stored = encrypt_auth(plain)
        blob = json.dumps(stored)
        for secret in canaries:
            assert secret not in blob
        restored = decrypt_auth(stored)
        for k, v in plain.items():
            assert restored.get(k) == v
        redacted = redact_auth(stored)
        redacted_blob = json.dumps(redacted)
        for secret in canaries:
            assert secret not in redacted_blob


def test_metadata_and_celery_task_reprs_never_leak_otp_or_session_secrets() -> None:
    for auth_dict, canaries in (
        (_session_auth(), (CANARY_COOKIE, CANARY_BEARER, "canary-ls-tok-773", "canary-ss-tok-664")),
        (_otp_auth(), (CANARY_OTP, CANARY_MPIN)),
        (_otp_auth(otp_source="totp", otp_code=None, totp_secret=CANARY_TOTP), (CANARY_TOTP, CANARY_MPIN)),
    ):
        payload = StartScanPayload(
            dast=StartDASTScanData(target_url="https://portal.example", auth=AuthRequirements.model_validate(auth_dict))
        )
        stored = get_scan_metadata_for_type("dast", payload)
        served = get_scan_metadata("dast", types.SimpleNamespace(scan_metadata=stored, scan_data={}))
        assert served["auth"]["auth_type"] == auth_dict["auth_type"]
        for blob in (json.dumps(stored), json.dumps(served), safe_repr(payload.dast.model_dump())):
            for secret in canaries:
                assert secret not in blob

        headers = {"argsrepr": "()", "kwargsrepr": "raw"}
        redact_task_reprs(headers=headers, body=((), {"dast_dict_context": payload.dast.model_dump()}, {}))
        for secret in canaries:
            assert secret not in headers["kwargsrepr"]


def test_session_check_url_is_ssrf_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DAST_ALLOWED_PRIVATE", raising=False)
    monkeypatch.setattr(ssrf, "_resolve_ips", lambda host: ["93.184.216.34"] if host == "portal.example" else ["10.0.0.5"])

    ok_payload = StartScanPayload(
        dast=StartDASTScanData(target_url="https://portal.example", auth=AuthRequirements.model_validate(_session_auth()))
    )
    out = asyncio.run(format_input_for_scan("dast", ok_payload))
    assert out["dast_dict_context"]["auth"]["auth_type"] == "session"

    bad_payload = StartScanPayload(
        dast=StartDASTScanData(
            target_url="https://portal.example",
            auth=AuthRequirements.model_validate(_session_auth(session_check_url="http://169.254.169.254/latest/meta-data/")),
        )
    )
    with pytest.raises(HTTPException) as err:
        asyncio.run(format_input_for_scan("dast", bad_payload))
    assert err.value.status_code == 400

    off_host = StartScanPayload(
        dast=StartDASTScanData(
            target_url="https://portal.example",
            auth=AuthRequirements.model_validate(_session_auth(session_check_url="https://evil.example/check")),
        )
    )
    with pytest.raises(HTTPException) as err2:
        asyncio.run(format_input_for_scan("dast", off_host))
    assert err2.value.status_code == 400 and "not in allowlist" in err2.value.detail


def test_dast_profiles_crud_with_otp_and_session(monkeypatch: pytest.MonkeyPatch) -> None:
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SQLModel.metadata.create_all(eng)
    monkeypatch.setattr("backend.get_db.get_db", lambda: eng)
    monkeypatch.setattr("backend.routers.dast_profiles.get_db", lambda: eng)
    monkeypatch.setattr("backend.routers.dast_profiles.check_if_user_is_in_team", lambda *_a, **_k: None)
    monkeypatch.setattr("backend.utilities.dast.ssrf._resolve_ips", lambda _host: ["93.184.216.34"])

    with Session(eng) as session:
        team = Team(name="otp-team", credit_balance=20.0)
        session.add(team)
        session.commit()
        session.refresh(team)
        user = User(email="otp@example.com", password="x", first_name="o", last_name="t", default_team_id=team.id, session_active=True)
        session.add(user)
        session.commit()
        session.refresh(user)
        session.add(TeamMembership(team_id=team.id, user_id=user.id, role="admin"))
        session.commit()
        tid = team.id

    from backend.utilities.auth.auth_utils import create_access_token

    headers = {"Authorization": f"Bearer {create_access_token('otp@example.com', version=0)}"}
    client = TestClient(app)

    # Create OTP profile
    r = client.post(
        f"/{tid}/dast/profiles",
        headers=headers,
        json={
            "title": "Chola UAT OTP",
            "target_url": "https://portal.example",
            "auth": _otp_auth(),
            "scan_speed": "fast",
            "max_urls": 5,
            "consent_ok": True,
        },
    )
    assert r.status_code == 200, r.text
    prof = r.json()
    assert prof["auth"]["auth_type"] == "otp_form"
    assert prof["auth"]["username"] == "7011554991"
    assert CANARY_OTP not in r.text and CANARY_MPIN not in r.text

    # Update profile leaving secrets blank preserves stored encrypted OTP + MPIN
    pid = prof["id"]
    r2 = client.put(
        f"/{tid}/dast/profiles/{pid}",
        headers=headers,
        json={"auth": _otp_auth(otp_code="", mpin=""), "title": "Chola UAT OTP v2"},
    )
    assert r2.status_code == 200, r2.text
    assert r2.json()["title"] == "Chola UAT OTP v2"

    # Switching to session mode with no secrets / no logged-in indicator must fail
    # (422 from DastAuthWrite schema, or 400 from merge-time require_secrets check)
    r3 = client.put(
        f"/{tid}/dast/profiles/{pid}",
        headers=headers,
        json={"auth": {"auth_type": "session"}},
    )
    assert r3.status_code in (400, 422), r3.text

    # Switching to session mode with cookie succeeds and redacts cookie
    r4 = client.put(
        f"/{tid}/dast/profiles/{pid}",
        headers=headers,
        json={"auth": _session_auth()},
    )
    assert r4.status_code == 200, r4.text
    assert r4.json()["auth"]["auth_type"] == "session"
    assert CANARY_COOKIE not in r4.text and CANARY_BEARER not in r4.text


def test_dast_input_digest_includes_auth_type_excludes_secrets() -> None:
    """Estimate/start digest must change with auth_type; secrets must never enter the blob."""
    from backend.utilities.scan.credit_estimate import _without_secrets, input_digest

    base = {
        "target_url": "https://app.example.com/",
        "max_urls": 50,
        "auth": {
            "auth_type": "password",
            "login_url": "https://app.example.com/login",
            "username": "user",
            "password": "super-secret-pw",
            "xpath_of_username_field": "//input[@name='user']",
            "xpath_of_password_field": "//input[@name='pass']",
            "xpath_of_submit_button": "//button[@type='submit']",
        },
    }
    otp = {
        **base,
        "auth": {
            "auth_type": "otp_form",
            "login_url": "https://app.example.com/login",
            "username": "9999999999",
            "otp_code": CANARY_OTP,
            "totp_secret": CANARY_TOTP,
            "mpin": CANARY_MPIN,
            "logged_in_indicator": "Welcome",
            "xpath_of_username_field": "//input[@name='mobile']",
            "xpath_of_otp_field": "//input[@name='otp']",
            "xpath_of_submit_button": "//button[@type='submit']",
        },
    }
    session = {
        **base,
        "auth": {
            "auth_type": "session",
            "session_cookie": CANARY_COOKIE,
            "auth_header_value": CANARY_BEARER,
            "logged_in_indicator": "Welcome",
        },
    }

    digests = {
        "password": input_digest("dast", base, None)["digest"],
        "otp_form": input_digest("dast", otp, None)["digest"],
        "session": input_digest("dast", session, None)["digest"],
    }
    assert len(set(digests.values())) == 3, digests

    scrubbed = _without_secrets(otp)
    blob = json.dumps(scrubbed)
    assert scrubbed["auth"]["auth_type"] == "otp_form"
    assert "logged_in_indicator" in scrubbed["auth"]
    for secret in (CANARY_OTP, CANARY_TOTP, CANARY_MPIN, "super-secret-pw", CANARY_COOKIE, CANARY_BEARER):
        assert secret not in blob
    assert "otp_code" not in scrubbed["auth"]
    assert "totp_secret" not in scrubbed["auth"]
    assert "mpin" not in scrubbed["auth"]
    assert "password" not in scrubbed["auth"]


def test_password_auth_allows_optional_xpaths_and_verification_hints() -> None:
    """Password mode allows omitting XPaths (auto-detect) and preserves optional verify fields."""
    pw_auth = AuthRequirements.model_validate(
        {
            "auth_type": "password",
            "login_url": "https://portal.example/csr/mpts/auth/tokenlogin?0",
            "username": "Infosec",
            "password": "R@nd0m:Pass#1",
            "session_check_url": "https://portal.example/csr/mpts/home",
            "logged_in_indicator": "CSR Dashboard",
        }
    )
    assert pw_auth.auth_type == "password"
    assert pw_auth.xpath_of_username_field is None
    assert pw_auth.logged_in_indicator == "CSR Dashboard"

    stored = encrypt_auth(pw_auth.model_dump())
    assert "R@nd0m:Pass#1" not in json.dumps(stored)
    assert stored["session_check_url"] == "https://portal.example/csr/mpts/home"
    assert stored["logged_in_indicator"] == "CSR Dashboard"
    restored = decrypt_auth(stored)
    assert restored["password"] == "R@nd0m:Pass#1"
    assert restored["logged_in_indicator"] == "CSR Dashboard"


def test_dast_dashboard_includes_all_twelve_categories_and_extra_categories() -> None:
    """Category distribution and security assessment charts must never hide non-five categories."""
    from backend.utilities.dashboard.scan import DAST_CHART_CATEGORIES, generate_scan_dashboard

    fake_scan = types.SimpleNamespace(
        id=999,
        scan_status="success",
        scan_data={
            "results": [
                {"title": "CSP weak", "impact": "High", "category": "security_headers_and_hardening", "confidence": "High"},
                {"title": "Leak", "impact": "High", "category": "information_disclosure", "confidence": "High"},
                {"title": "Path traversal", "impact": "Medium", "category": "file_and_resource", "confidence": "Medium"},
            ],
            "metadata": {"urls_included": ["https://portal.example/home"], "urls_excluded": []},
        },
    )
    dash = generate_scan_dashboard(scan_type="dast", scan_id=None, scan_object=fake_scan)
    for cat in ("security_headers_and_hardening", "information_disclosure", "file_and_resource", "server_side_execution", "denial_of_service"):
        assert cat in DAST_CHART_CATEGORIES
    dist = dash["vulnerability_category_issues_distribution"]
    assess = dash["security_category_assessment"]
    assert dist["security_headers_and_hardening"] == 1
    assert dist["information_disclosure"] == 1
    assert dist["file_and_resource"] == 1
    assert assess["security_headers_and_hardening"] > 0
    assert assess["information_disclosure"] > 0
    assert assess["file_and_resource"] > 0


def test_dast_dashboard_severity_follows_the_cvss_rating_the_table_shows() -> None:
    """A scanner label of Critical must not count as Critical when CVSS rates the row Medium/High."""
    from backend.utilities.dashboard.scan import generate_scan_dashboard

    fake_scan = types.SimpleNamespace(
        id=1000,
        scan_status="success",
        scan_data={
            "results": [
                {
                    "title": "CSRF token in the URL",
                    "impact": "Critical",
                    "category": "authorization",
                    "confidence": "High",
                    "cwe": ["CWE-352"],
                }
            ],
            "metadata": {"urls_included": ["https://portal.example/home"], "urls_excluded": []},
        },
    )
    dash = generate_scan_dashboard(scan_type="dast", scan_id=None, scan_object=fake_scan)
    counts = dash["severity_distribution"]
    assert counts["critical"] == 0
    assert counts["medium"] == 1
    assert dash["card_data"]["total_critical_issues"] == 0
    assert dash["card_data"]["total_medium_issues"] == 1


def test_dast_cvss_calibration_matches_triage_verdict(tmp_path) -> None:
    """The 4 real deduplicated scan-149 findings (1 Medium Weak CSP + 3 Low) must score 20 · B."""
    import base64
    import re
    import zlib
    from backend.utilities.dashboard.scan import generate_scan_dashboard
    from backend.utilities.pdf.dast_pdf import generate_pdf

    urls = [f"https://qar-agentportal.creditpluspinelabs.com/p{i}.action" for i in range(1, 8)]
    rows = [
        {
            "title": "Content-Security-Policy allows unsafe script execution",
            "url": urls[0],
            "affected_urls": urls,
            "affected_url_count": 7,
            "impact": "Medium",
            "category": "xss_and_client_side",
            "confidence": "High",
            "cwe": ["CWE-693"],
            "finding_codes": ["DAST_WEAK_CSP"],
            "verification_status": "observed",
            "description": "script-src contains 'unsafe-inline', 'unsafe-eval'.",
            "suggested_fix": "Remove 'unsafe-inline' and 'unsafe-eval'.",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {"NIST": "NIST 800-53 - SC"},
        },
        {
            "title": "Anti-CSRF or session token exposed in URL query parameters",
            "url": urls[0],
            "affected_urls": urls,
            "affected_url_count": 7,
            "impact": "Low",
            "category": "session_and_state",
            "confidence": "High",
            "cwe": ["CWE-598"],
            "finding_codes": ["DAST_TOKEN_IN_URL"],
            "verification_status": "observed",
            "description": "Token parameter exposed in action URL query strings.",
            "suggested_fix": "Send tokens in POST body or headers.",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {},
        },
        {
            "title": "Referrer-Policy header is missing",
            "url": urls[0],
            "affected_urls": urls,
            "affected_url_count": 7,
            "impact": "Low",
            "category": "security_headers_and_hardening",
            "confidence": "High",
            "cwe": ["CWE-200"],
            "finding_codes": ["DAST_MISSING_REFERRER_POLICY"],
            "verification_status": "observed",
            "description": "The response does not set Referrer-Policy.",
            "suggested_fix": "Send Referrer-Policy: strict-origin-when-cross-origin.",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {},
        },
        {
            "title": "Cross-Origin-Opener-Policy header is missing",
            "url": urls[0],
            "affected_urls": urls,
            "affected_url_count": 7,
            "impact": "Low",
            "category": "security_headers_and_hardening",
            "confidence": "High",
            "cwe": ["CWE-1021"],
            "finding_codes": ["DAST_MISSING_COOP"],
            "verification_status": "observed",
            "description": "The response does not set Cross-Origin-Opener-Policy.",
            "suggested_fix": "Send Cross-Origin-Opener-Policy: same-origin.",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {},
        },
    ]

    fake_scan = types.SimpleNamespace(
        id=1001,
        scan_status="success",
        scan_data={"results": rows, "duration_of_scan": 30.0, "metadata": {"urls_included": urls, "urls_excluded": []}},
    )
    dash = generate_scan_dashboard(scan_type="dast", scan_id=None, scan_object=fake_scan)
    assert dash["severity_distribution"] == {"critical": 0, "high": 0, "medium": 1, "low": 3}
    assert dash["card_data"]["risk_posture"]["score"] == 20
    assert dash["card_data"]["risk_posture"]["grade"] == "B"

    out_pdf = tmp_path / "triage_aligned.pdf"
    generate_pdf(fake_scan.scan_data, str(out_pdf))
    raw = out_pdf.read_bytes()
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL):
        body = m.group(1).strip()
        a85 = body[:-2] if body.endswith(b"~>") else body
        try:
            chunks.append(zlib.decompress(base64.a85decode(a85, adobe=False)).decode("latin1", errors="ignore"))
        except Exception:
            pass
    text = "\n".join(chunks).replace(r"\(", "(").replace(r"\)", ")")
    assert "Affected URLs (7)" in text
    assert "CWE-693" in text and "CWE-598" in text
    assert text.find("4.2") < text.find("3.1")


def test_dast_pdf_sorts_by_cvss_severity_and_replaces_duplicate_header_remediation(tmp_path) -> None:
    """PDF findings are ordered highest severity/CVSS first, never repeat description as fix, and preserve status filtering."""
    import base64
    import re
    import zlib
    from backend.utilities.pdf.dast_pdf import generate_pdf
    from backend.utilities.pdf.report_context import ReportContext
    from backend.utilities.pdf.report_options import ReportOptions

    def _pdf_text(path) -> str:
        raw = path.read_bytes()
        chunks: list[str] = []
        for match in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL):
            body = match.group(1).strip()
            a85_body = body[:-2] if body.endswith(b"~>") else body
            decoded = None
            for fn in (
                lambda b: zlib.decompress(base64.a85decode(b, adobe=False)),
                lambda b: zlib.decompress(body),
            ):
                try:
                    decoded = fn(a85_body)
                    break
                except Exception:
                    continue
            if decoded:
                chunks.append(decoded.decode("latin1", errors="ignore"))
        return "\n".join(chunks)

    coop_desc = "The response does not set Cross-Origin-Opener-Policy, so a popup can keep a reference to this window."
    rows = [
        {
            "title": "Cross-Origin-Opener-Policy header is missing",
            "url": "https://portal.example/a",
            "impact": "Low",
            "confidence": "High",
            "category": "security_headers_and_hardening",
            "description": coop_desc,
            "suggested_fix": coop_desc,
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {},
        },
        {
            "title": "Referrer-Policy header is missing",
            "url": "https://portal.example/b",
            "impact": "Medium",
            "confidence": "High",
            "category": "security_headers_and_hardening",
            "description": "The response does not set Referrer-Policy, so the browser may send the full URL to other sites.",
            "suggested_fix": "The response does not set Referrer-Policy, so the browser may send the full URL to other sites.",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {},
        },
        {
            "title": "Cross-Site Request Forgery (CSRF) via Token in URL Parameters",
            "url": "https://portal.example/c",
            "impact": "Critical",
            "confidence": "High",
            "category": "authorization",
            "cwe": ["CWE-352"],
            "description": "```html\n<a href='x'>go</a>\n```\n**Workflow:** token in URL.",
            "suggested_fix": "Send the CSRF token in POST body or header.",
            "owasp_top_10": {"A01": "A01:2021 - Broken Access Control"},
            "compliance_controls": {},
        },
    ]

    full_pdf = tmp_path / "dast_full.pdf"
    generate_pdf({"results": rows, "duration_of_scan": 12.0, "metadata": {"urls_included": ["https://portal.example/a"], "urls_excluded": []}}, str(full_pdf))
    text = _pdf_text(full_pdf)

    # Sorted order: CSRF (8.1 High) before Referrer-Policy (4.8 Medium) before COOP (3.7 Low).
    pos_csrf = text.find("Cross-Site Request Forgery")
    pos_ref = text.find("Referrer-Policy header is missing")
    pos_coop = text.find("Cross-Origin-Opener-Policy header is missing")
    assert 0 <= pos_csrf < pos_ref < pos_coop

    # Real remediation text is present, not just the repeated description.
    assert "Send Cross-Origin-Opener-Policy: same-origin" in text
    assert "Send Referrer-Policy: strict-origin-when-cross-origin" in text
    assert "```html" not in text

    # Status filtering still maps back to raw row indices after sorting (index 0 = COOP is 'fixed').
    filtered_pdf = tmp_path / "dast_filtered.pdf"
    ctx = ReportContext(
        options=ReportOptions(statuses=("fixed",)),
        row_statuses=["fixed", "not_started", "not_started"],
    )
    generate_pdf({"results": rows, "duration_of_scan": 12.0}, str(filtered_pdf), ctx=ctx)
    assert ctx.shown == 1
    filtered_text = _pdf_text(filtered_pdf)
    assert "Cross-Origin-Opener-Policy header is missing" in filtered_text
    assert "Cross-Site Request Forgery" not in filtered_text

