"""Deterministic header, passive HTML, index.md filter, dedup, and session-loss tests."""

from pathlib import Path
from langchain_core.documents import Document

from helpers.agent.agent_graph import _documents_look_logged_out
from helpers.agent.context import AuthRequirements, StartDASTScanData
from helpers.agent.main import DASTAgent, deduplicate_findings
from helpers.agent.session_auth import CapturedSession
from helpers.checks.page_analysis import analyze_page_html
from helpers.checks.security_headers import (
    HeaderSessionLostError,
    SecurityHeadersCheck,
    check_static_asset_headers,
    deterministic_header_findings,
    extract_same_origin_static_assets,
    fetch_http_headers,
    is_non_production_target,
)
from helpers.crawler.native_crawler import canonical_crawl_key, crawl as native_crawl
from helpers.general.dir_load import load_dir_to_documents
from helpers.schema import FinalVulnResponse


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
    findings = deterministic_header_findings(CHOLA_STYLE, url="https://www.cholaone.com/")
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
    # Every deterministic header finding carries CWE and stable finding code
    for item in findings:
        assert item.cwe, f"missing CWE on {item.title}"
        assert item.finding_codes, f"missing finding_codes on {item.title}"
        assert item.verification_status == "observed"


def test_locked_down_headers_add_no_findings():
    findings = deterministic_header_findings(
        {
            "referrer-policy": "no-referrer",
            "cross-origin-opener-policy": "same-origin",
            "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "set-cookie": "sid=redacted; Secure; HttpOnly; SameSite=Lax",
        },
        url="https://app.example.com/",
    )
    assert findings == []


def test_nonprod_target_suppresses_production_csp_rule():
    qa_url = "https://qar-agentportal.creditpluspinelabs.com/integratedIssuing-agentPortal//mpts/eis/app/Home.action"
    assert is_non_production_target(qa_url, "auto") is True
    assert is_non_production_target(qa_url, "production") is False
    assert is_non_production_target("https://portal.creditpluspinelabs.com/", "non_production") is True
    assert is_non_production_target("https://portal.creditpluspinelabs.com/", "auto") is False

    qa_findings = deterministic_header_findings(CHOLA_STYLE, url=qa_url, target_environment="auto")
    assert not any("non-production hosts" in f.title for f in qa_findings)

    # Explicit override to production re-enables the rule
    forced_prod = deterministic_header_findings(CHOLA_STYLE, url=qa_url, target_environment="production")
    assert any("non-production hosts" in f.title for f in forced_prod)


def test_security_headers_check_is_100_percent_deterministic(monkeypatch):
    check = SecurityHeadersCheck(
        url="https://qar-agentportal.creditpluspinelabs.com/Home.action",
        vulnerability_model=FinalVulnResponse,
        known_headers={
            "content-security-policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://uat-agent.example.com",
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
        },
        target_environment="auto",
    )

    def _boom(*args, **kwargs):
        raise AssertionError("SecurityHeadersCheck must never invoke an LLM")

    monkeypatch.setattr(check, "generate_structured_response", _boom)
    out = check.run()
    titles = {v.title for v in out.vulnerabilities}
    assert titles == {
        "Content-Security-Policy allows unsafe script execution",
        "Referrer-Policy header is missing",
        "Cross-Origin-Opener-Policy header is missing",
    }


def test_dir_load_filters_nuclei_index_md(tmp_path: Path):
    (tmp_path / "index.md").write_text(
        "| Hostname/IP | Finding | Severity |\n|---|---|---|\n",
        encoding="utf-8",
    )
    (tmp_path / "stub.md").write_text(
        "| Hostname/IP | Finding | Severity |\n| --- | --- | --- |\n",
        encoding="utf-8",
    )
    (tmp_path / "real_finding.md").write_text(
        "### Confirmed Reflected XSS\nPayload reflected unescaped in response body.",
        encoding="utf-8",
    )
    docs = load_dir_to_documents(str(tmp_path))
    assert len(docs) == 1
    assert "Confirmed Reflected XSS" in docs[0].page_content


def test_passive_html_analysis_detects_token_in_url_without_speculative_xss():
    html = """
    <html><body>
      <label>Viman</label>
      <a href="javascript:callAjax();" onclick="post('ChangePin.action?struts.token.name=token&token=SECRETVALUE1234567890ABCDEF');">Change PIN</a>
      <a href="Home.action?struts.token.name=token&token=SECRETVALUE1234567890ABCDEF">Home</a>
      <script>function ClickHereToPrint(){ var x = document.getElementById('PrintContent').innerHTML; }</script>
    </body></html>
    """
    vulns = analyze_page_html(html, "https://qar-agentportal.creditpluspinelabs.com/Home.action")
    assert len(vulns) == 1
    v = vulns[0]
    assert v.cwe == ["CWE-598"]
    assert v.finding_codes == ["DAST_TOKEN_IN_URL"]
    assert v.impact.value == "Low"
    assert "SECRETVALUE1234567890ABCDEF" not in v.description
    assert "ChangePin.action" in v.description


def test_uncaptured_rendered_headers_never_becomes_missing_headers():
    ctx = StartDASTScanData(
        target_url="https://qar-agentportal.creditpluspinelabs.com/Home.action",
        auth=AuthRequirements(
            auth_type="password",
            login_url="https://qar-agentportal.creditpluspinelabs.com/app",
            username="Viman",
            password="secret",
        ),
    )
    agent = DASTAgent(dast_context=ctx)
    url = "https://qar-agentportal.creditpluspinelabs.com/Home.action"
    agent.captured_session = CapturedSession(
        origin="https://qar-agentportal.creditpluspinelabs.com",
        cookie_header="JSESSIONID=abc",
        rendered_html={url: "<html><body>Home</body></html>"},
        rendered_headers={},  # Home.action headers were NOT captured
    )
    findings = agent._run_headers(url)
    assert findings == []
    assert agent.headers_not_captured == [url]


def test_deduplicate_findings_merges_site_wide_repeats():
    rows = [
        {
            "title": "Referrer-Policy header is missing",
            "url": f"https://portal.example/page{i}.action",
            "category": "security_headers_and_hardening",
            "confidence": "High",
            "cwe": ["CWE-200"],
            "finding_codes": ["DAST_MISSING_REFERRER_POLICY"],
            "description": "Missing Referrer-Policy",
            "suggested_fix": "Send Referrer-Policy: strict-origin-when-cross-origin",
            "owasp_top_10": {"A05": "A05:2021 - Security Misconfiguration"},
            "compliance_controls": {"NIST": "NIST 800-53 - SC"},
        }
        for i in range(1, 8)
    ]
    merged = deduplicate_findings(rows)
    assert len(merged) == 1
    assert merged[0]["affected_url_count"] == 7
    assert len(merged[0]["affected_urls"]) == 7
    assert merged[0]["url"] == "https://portal.example/page1.action"


def test_active_probe_session_loss_detector():
    login_doc = Document(page_content="<form><input type='password' name='pwd'></form>")
    expired_doc = Document(page_content="<div>Your session expired. Please log in again.</div>")
    tomcat_404 = Document(page_content="<!doctype html><html><head><title>HTTP Status 404 – Not Found</title></head><body><h1>HTTP Status 404 – Not Found</h1></body></html>")
    auth_redir = Document(page_content="<html><body>Redirected</body></html>", metadata={"source": "https://qar-customer.creditpluspinelabs.com/auth"})
    app_doc = Document(page_content="<div>Welcome Viman</div>")
    assert _documents_look_logged_out([login_doc]) is True
    assert _documents_look_logged_out([expired_doc]) is True
    assert _documents_look_logged_out([tomcat_404]) is True
    assert _documents_look_logged_out([auth_redir]) is True
    assert _documents_look_logged_out([app_doc]) is False


def test_csr_multi_set_cookie_ignores_blank_and_max_age_zero_cookies():
    csr_headers = {
        "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "set-cookie": [
            "JSESSIONID=redacted; Path=/csr; Secure; HttpOnly; SameSite=Lax",
            "=secure; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/csr",
            "=httpOnly; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/csr",
        ],
    }
    findings = deterministic_header_findings(
        csr_headers,
        url="https://qar-customer.creditpluspinelabs.com/csr/mpts/app/InstitutionSelection",
        target_environment="auto",
    )
    titles = {f.title for f in findings}
    assert not any("Session cookie" in t for t in titles)
    assert titles == {
        "Content-Security-Policy allows unsafe script execution",
        "Referrer-Policy header is missing",
        "Cross-Origin-Opener-Policy header is missing",
    }

    # A real insecure cookie alongside a hardened one IS still caught
    mixed_headers = dict(csr_headers)
    mixed_headers["set-cookie"] = [
        "JSESSIONID=redacted; Path=/csr; Secure; HttpOnly; SameSite=Lax",
        "session_extra=abc123; Path=/csr",
    ]
    mixed_findings = deterministic_header_findings(
        mixed_headers,
        url="https://qar-customer.creditpluspinelabs.com/csr/mpts/app/InstitutionSelection",
    )
    assert any("Session cookie is missing" in f.title for f in mixed_findings)


def test_header_fetch_redirect_to_auth_404_raises_session_lost_and_skips_grading():
    from email.message import Message
    from urllib.error import HTTPError
    import pytest

    class _FakeEgress:
        def urlopen(self, req, timeout=15):
            hdrs = Message()
            raise HTTPError(
                url="https://qar-customer.creditpluspinelabs.com/auth",
                code=404,
                msg="Not Found",
                hdrs=hdrs,
                fp=None,
            )

    target = "https://qar-customer.creditpluspinelabs.com/csr/mpts/app/InstitutionSelection"
    with pytest.raises(HeaderSessionLostError):
        fetch_http_headers(target, timeout=5, egress=_FakeEgress(), extra_headers={"Cookie": "JSESSIONID=x"})

    ctx = StartDASTScanData(
        target_url=target,
        auth=AuthRequirements(
            auth_type="password",
            login_url="https://qar-customer.creditpluspinelabs.com/csr/mpts/auth/tokenlogin?0",
            username="Infosec",
            password="secret",
        ),
    )
    agent = DASTAgent(dast_context=ctx)
    agent.egress = _FakeEgress()
    assert agent._run_headers(target) == []
    assert target in agent.headers_not_captured
    assert target in agent.active_probes_session_blocked


def test_wicket_page_versions_collapse_to_one_url_in_crawler(monkeypatch):
    base = "https://qar-customer.creditpluspinelabs.com/csr/mpts/app/InstitutionSelection"
    assert canonical_crawl_key(base) == canonical_crawl_key(f"{base}?1")
    assert canonical_crawl_key(base) == canonical_crawl_key(f"{base}?1-3.IFormSubmitListener-institutionSelectPanel-modelForm")
    # Normal app query params stay distinct
    assert canonical_crawl_key(f"{base}?tab=a") != canonical_crawl_key(f"{base}?tab=b")

    html = (
        f'<a href="{base}?1">Same page</a>'
        f'<form action="{base}?1-3.IFormSubmitListener-institutionSelectPanel-modelForm"></form>'
        f'<a href="{base}?1-3.ILinkListener-signout">Sign Out</a>'
        f'<a href="https://qar-customer.creditpluspinelabs.com/csr/mpts/app/Welcome">Welcome</a>'
    )
    fetched: list[str] = []

    def _fake_fetch(url, egress, timeout=10, extra_headers=None):
        fetched.append(url)
        return html if "InstitutionSelection" in url else "<html><body>Welcome</body></html>"

    monkeypatch.setattr("helpers.crawler.native_crawler.fetch", _fake_fetch)
    urls = native_crawl(base, max_urls=10, egress=object(), extra_headers={"Cookie": "JSESSIONID=x"})
    assert len(urls) == 2
    assert any("InstitutionSelection" in u for u in urls)
    assert any("Welcome" in u for u in urls)
    assert not any("signout" in u.lower() for u in fetched)


def test_legacy_wicket_and_outdated_js_fingerprinting():
    csr_login_html = """
    <html><head>
      <script src="..//./scripts/jquery-3.5.1.min.js"></script>
      <script src="../.././scripts/encryption.js"></script>
    </head><body>
      <form action="./tokenlogin?0-1.IFormSubmitListener-loginFrm">
        <a href="./tokenlogin?0-1.ILinkListener-loginFrm-forgotToken">Forgot</a>
      </form>
    </body></html>
    """
    vulns = analyze_page_html(csr_login_html, "https://qar-customer.creditpluspinelabs.com/csr/mpts/auth/tokenlogin?0")
    codes = {v.finding_codes[0] for v in vulns}
    assert "DAST_OUTDATED_FRAMEWORK" in codes
    # jQuery 3.5.1 is NOT vulnerable to the 2020 <3.5.0 CVEs -> must NOT false-positive
    assert "DAST_OUTDATED_JS_LIBRARY" not in codes

    old_js_html = '<script src="/static/jquery-3.4.1.min.js"></script><script src="/static/angular-1.7.9.min.js"></script>'
    old_vulns = analyze_page_html(old_js_html, "https://app.example.com/login")
    assert any(v.finding_codes == ["DAST_OUTDATED_JS_LIBRARY"] and "3.4.1" in v.description for v in old_vulns)


def test_invalid_wildcard_cors_header_and_static_asset_check():
    from email.message import Message

    hdrs = {
        "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'self'",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "cross-origin-opener-policy": "same-origin",
        "access-control-allow-origin": "uat-customer-*.creditpluspinelabs.com; customer-*.creditpluspinelabs.com",
    }
    vulns = deterministic_header_findings(hdrs, url="https://qar-customer.creditpluspinelabs.com/csr/mpts/auth/tokenlogin")
    assert [v.finding_codes for v in vulns] == [["DAST_INVALID_CORS_HEADER"]]
    assert vulns[0].impact.value == "Low"

    class _FakeResp:
        def __init__(self):
            self.headers = Message()
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    class _FakeEgress:
        def urlopen(self, req, timeout=10):
            return _FakeResp()

    assets = extract_same_origin_static_assets(
        '<script src="/scripts/app.js"></script><script src="https://cdn.other.com/x.js"></script><link rel="stylesheet" href="/css/site.css">',
        "https://qar-customer.creditpluspinelabs.com/csr/mpts/auth/tokenlogin",
    )
    assert assets == [
        "https://qar-customer.creditpluspinelabs.com/scripts/app.js",
        "https://qar-customer.creditpluspinelabs.com/css/site.css",
    ]
    static_vulns = check_static_asset_headers(assets, egress=_FakeEgress())
    assert len(static_vulns) == 1
    assert static_vulns[0].finding_codes == ["DAST_STATIC_ASSET_MISSING_HEADERS"]
    assert static_vulns[0].impact.value == "Low"
    assert static_vulns[0].affected_url_count == 2
