"""Unit tests for Flutter SPA authenticated route preservation (C4), CanvasKit CDN egress
policy (C6), empty page fetch handling (H5), and dast_estimation browser reaping (H7).
"""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

import helpers.agent.main as agent_main
from helpers.agent.context import AuthRequirements, StartDASTScanData
from helpers.agent.session_auth import CapturedSession, DastAuthError
from helpers.net.address_rule import OperatorAllowlist, parse_allowlist
from helpers.net.egress import (
    AUTH_LOGIN_CDN_HOSTS,
    AUTH_TRACKING_CDN_HOSTS,
    EgressRefused,
    FLUTTER_CANVASKIT_CDN_HOSTS,
    ScanEgress,
)
from helpers.schema import FinalVulnResponse


class _HeadersStub:
    def __init__(self, **kw):
        self.url = kw.get("url")

    def run(self):
        return FinalVulnResponse(vulnerabilities=[])


def _make_context(
    target_url: str = "https://www.cholaone.com/",
    *,
    max_urls: int = 5,
    auth: AuthRequirements | None = None,
    additional_urls: list[str] | None = None,
    include_patterns: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
) -> StartDASTScanData:
    if auth is None:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url="https://www.cholaone.com/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//button[@id='verify']",
            otp_source="static",
            otp_code="123456",
            logged_in_indicator="Welcome",
        )
    return StartDASTScanData(
        target_url=target_url,
        max_urls=max_urls,
        additional_urls_to_scan=additional_urls or [],
        include_url_patterns=include_patterns or [],
        exclude_url_patterns=exclude_patterns or [],
        auth=auth,
        scan_speed="fast",
    )


def _stub_egress_factory(resolver=None):
    def _resolve(host: str) -> list[str]:
        if resolver is not None:
            return resolver(host)
        return ["93.184.216.34"] if "cholaone" in host or "example" in host else ["93.184.216.35"]

    return lambda urls: ScanEgress(urls, rules=OperatorAllowlist(()), resolve=_resolve)


# --------------------------------------------------------------------------- C4
def test_c4_post_login_hash_route_and_discovered_spa_urls_survive_crawler_fallback(monkeypatch):
    """When native_crawler discards hash-routed seed_urls and returns only '/', DASTAgent._run()
    must keep session.post_login_url and discovered SPA hash routes as priority scan targets."""
    fetched_urls: list[str] = []
    page_urls: list[str] = []
    xss_urls: list[str] = []
    sqli_urls: list[str] = []

    session = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        verified=True,
        post_login_url="https://www.cholaone.com/#/dashboard",
    )

    class _FallbackOnlyCrawler:
        def __init__(self, **kw):
            self.seed_urls = kw.get("seed_urls")
            self.metadata = {"urls_included": ["https://www.cholaone.com/"], "urls_excluded": []}

        def crawl(self):
            # Mimics urllib-based native_crawler dropping hash routes and falling back to root '/'
            return ["https://www.cholaone.com/"]

    class _PageStub:
        def __init__(self, url, auth):
            self.url = url

        def run(self, **kw):
            page_urls.append(self.url)
            return []

    class _XSSStub:
        def __init__(self, target_url, **kw):
            self.target_url = target_url

        def run_xss_agent_graph(self):
            xss_urls.append(self.target_url)
            return []

    class _SQLiStub:
        def __init__(self, target_url, **kw):
            self.target_url = target_url

        def run_sqli_agent_graph(self):
            sqli_urls.append(self.target_url)
            return []

    def _fake_fetch(url, auth, **kw):
        fetched_urls.append(url)
        return "<html><body>Dashboard</body></html>", []

    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _FallbackOnlyCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "PageAnalysisCheck", _PageStub)
    monkeypatch.setattr(agent_main, "XSSAgent", _XSSStub)
    monkeypatch.setattr(agent_main, "SQLiAgent", _SQLiStub)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", _fake_fetch)
    monkeypatch.setattr(agent_main, "get_auth_login_template", lambda url, auth, session=None: "")
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)
    monkeypatch.setattr(agent_main, "establish_session", lambda *a, **k: session)
    monkeypatch.setattr(
        agent_main,
        "discover_authenticated_urls",
        lambda *a, **k: [
            "https://www.cholaone.com/#/loans",
            "https://www.cholaone.com/#/profile",
        ],
    )

    agent = agent_main.DASTAgent(_make_context(max_urls=5))
    vulns, metadata = agent.run()

    assert vulns == []
    assert agent.urls == [
        "https://www.cholaone.com/#/dashboard",
        "https://www.cholaone.com/#/loans",
        "https://www.cholaone.com/#/profile",
        "https://www.cholaone.com/",
    ]
    assert metadata["urls_included"] == agent.urls
    assert set(fetched_urls) == set(agent.urls)
    assert set(page_urls) == set(agent.urls)
    assert set(xss_urls) == set(agent.urls)
    assert set(sqli_urls) == set(agent.urls)


def test_c4_max_urls_1_prioritizes_authenticated_spa_route_over_unauthenticated_root():
    """With max_urls=1, post_login_url (/#/dashboard) must win over unauthenticated '/'."""
    agent = agent_main.DASTAgent(_make_context(max_urls=1))
    agent.captured_session = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        post_login_url="https://www.cholaone.com/#/dashboard",
    )
    priority = agent._collect_priority_auth_urls(["https://www.cholaone.com/#/loans"])
    merged = agent._merge_priority_auth_urls(["https://www.cholaone.com/"], priority)
    assert merged == ["https://www.cholaone.com/#/dashboard"]


def test_c4_cross_origin_and_pattern_filters_and_additional_urls_respected():
    """Cross-origin URLs are rejected, exclude/include patterns apply, and additional_urls stay intact."""
    agent = agent_main.DASTAgent(
        _make_context(
            target_url="http://app.example.com/",
            max_urls=2,
            additional_urls=["http://app.example.com/custom"],
            exclude_patterns=["*/logout*"],
            auth=AuthRequirements(
                auth_type="session",
                local_storage_json='{"tok":"abc"}',
                logged_in_indicator="Welcome",
            ),
        )
    )
    agent.captured_session = CapturedSession(
        origin="https://app.example.com",
        local_storage={"tok": "abc"},
        # HTTP -> HTTPS upgrade during login is allowed
        post_login_url="https://app.example.com/#/dashboard",
    )
    priority = agent._collect_priority_auth_urls([
        "https://evil.example.com/#/steal",
        "javascript:alert(1)",
        "https://app.example.com/#/logout",
        "https://app.example.com/#/loans",
    ])
    assert priority == [
        "https://app.example.com/#/dashboard",
        "https://app.example.com/#/loans",
    ]
    merged = agent._merge_priority_auth_urls(
        ["http://app.example.com/", "http://app.example.com/custom"],
        priority,
    )
    assert merged == [
        "https://app.example.com/#/dashboard",
        "https://app.example.com/#/loans",
        "http://app.example.com/custom",
    ]


# --------------------------------------------------------------------------- C6
def test_c6_cdn_host_sets_partition_auth_login_cdn_hosts():
    """FLUTTER_CANVASKIT_CDN_HOSTS + AUTH_TRACKING_CDN_HOSTS cleanly partition AUTH_LOGIN_CDN_HOSTS."""
    assert {"www.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com"} <= FLUTTER_CANVASKIT_CDN_HOSTS
    assert {"sdk.consent.in", "collector.consent.in", "api-gateway.consent.in"} <= AUTH_TRACKING_CDN_HOSTS
    assert AUTH_TRACKING_CDN_HOSTS.isdisjoint(FLUTTER_CANVASKIT_CDN_HOSTS)
    assert AUTH_TRACKING_CDN_HOSTS | FLUTTER_CANVASKIT_CDN_HOSTS == AUTH_LOGIN_CDN_HOSTS


def test_c6_storage_only_session_keeps_canvaskit_pinned_and_unpins_tracking(monkeypatch):
    """Storage-only sessions emit NO Nuclei setheader, so CanvasKit CDNs stay pinned while
    tracking/consent/Firebase hosts are unpinned before Nuclei runs."""
    observed_egress: dict[str, ScanEgress] = {}

    session = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        session_storage={"tab": "1"},
        verified=True,
        post_login_url="https://www.cholaone.com/#/dashboard",
    )

    def _fake_establish(target_url, auth, *, egress=None, **kw):
        assert egress is not None
        egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)
        observed_egress["egress"] = egress
        return session

    class _StaticCrawler:
        def __init__(self, **kw):
            self.metadata = {"urls_included": ["https://www.cholaone.com/#/dashboard"]}

        def crawl(self):
            return ["https://www.cholaone.com/#/dashboard"]

    class _NoopCheck:
        def __init__(self, *a, **kw):
            pass

        def run(self, *a, **kw):
            return []

        run_xss_agent_graph = run_sqli_agent_graph = run

    def _fake_fetch(url, auth, **kw):
        eg = observed_egress["egress"]
        # During scan phase: CanvasKit CDNs remain reachable; tracking CDNs are refused!
        for host in FLUTTER_CANVASKIT_CDN_HOSTS:
            assert eg.addresses_for(host) == ("93.184.216.35",)
        for host in AUTH_TRACKING_CDN_HOSTS:
            with pytest.raises(EgressRefused):
                eg.addresses_for(host)
        return "<html><body>Flutter CanvasKit OK</body></html>", []

    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _StaticCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "PageAnalysisCheck", _NoopCheck)
    monkeypatch.setattr(agent_main, "XSSAgent", _NoopCheck)
    monkeypatch.setattr(agent_main, "SQLiAgent", _NoopCheck)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", _fake_fetch)
    monkeypatch.setattr(agent_main, "get_auth_login_template", lambda url, auth, session=None: "")
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)
    monkeypatch.setattr(agent_main, "establish_session", _fake_establish)
    monkeypatch.setattr(agent_main, "discover_authenticated_urls", lambda *a, **k: [])

    agent = agent_main.DASTAgent(_make_context(max_urls=1))
    vulns, _meta = agent.run()
    assert vulns == []


@pytest.mark.parametrize(
    "session_kwargs",
    [
        {"cookie_header": "sid=super-secret-cookie"},
        {"extra_headers": {"Authorization": "Bearer super-secret-jwt"}},
        {"cookie_header": "sid=c1", "local_storage": {"flutter.LoggedIn": "true"}},
    ],
)
def test_c6_cookie_or_header_session_unpins_all_cdn_hosts_to_prevent_credential_leak(
    monkeypatch, session_kwargs
):
    """Whenever Nuclei emits non-origin-scoped setheader (Cookie/Authorization), ALL
    AUTH_LOGIN_CDN_HOSTS including www.gstatic.com MUST be unpinned before Nuclei runs."""
    observed_egress: dict[str, ScanEgress] = {}

    session = CapturedSession(
        origin="https://www.cholaone.com",
        verified=True,
        post_login_url="https://www.cholaone.com/#/dashboard",
        **session_kwargs,
    )

    def _fake_establish(target_url, auth, *, egress=None, **kw):
        assert egress is not None
        egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)
        observed_egress["egress"] = egress
        return session

    class _StaticCrawler:
        def __init__(self, **kw):
            self.metadata = {"urls_included": ["https://www.cholaone.com/#/dashboard"]}

        def crawl(self):
            return ["https://www.cholaone.com/#/dashboard"]

    class _NoopCheck:
        def __init__(self, *a, **kw):
            pass

        def run(self, *a, **kw):
            return []

        run_xss_agent_graph = run_sqli_agent_graph = run

    def _fake_fetch(url, auth, **kw):
        eg = observed_egress["egress"]
        # Target remains pinned; EVERY third-party CDN host (including gstatic) is refused!
        assert eg.addresses_for("www.cholaone.com") == ("93.184.216.34",)
        for host in AUTH_LOGIN_CDN_HOSTS:
            with pytest.raises(EgressRefused):
                eg.addresses_for(host)
        return "<html><body>Authed</body></html>", []

    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _StaticCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "PageAnalysisCheck", _NoopCheck)
    monkeypatch.setattr(agent_main, "XSSAgent", _NoopCheck)
    monkeypatch.setattr(agent_main, "SQLiAgent", _NoopCheck)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", _fake_fetch)
    monkeypatch.setattr(agent_main, "get_auth_login_template", lambda url, auth, session=None: "")
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)
    monkeypatch.setattr(agent_main, "establish_session", _fake_establish)
    monkeypatch.setattr(agent_main, "discover_authenticated_urls", lambda *a, **k: [])

    agent = agent_main.DASTAgent(_make_context(max_urls=1))
    vulns, _meta = agent.run()
    assert vulns == []


def test_c6_session_uses_nuclei_setheader_fails_closed_and_detects_origin_scoped_templates(monkeypatch):
    """_session_uses_nuclei_setheader fails closed on template errors and returns False when a
    cookie session's template injects only origin-scoped JS (no setheader action)."""
    sess_cookie = CapturedSession(origin="https://app.example.com", cookie_header="sid=tok123")
    # Default template uses setheader -> True
    assert agent_main._session_uses_nuclei_setheader(sess_cookie) is True

    # Storage-only -> False without even building template
    sess_storage = CapturedSession(origin="https://app.example.com", local_storage={"k": "v"})
    assert agent_main._session_uses_nuclei_setheader(sess_storage) is False

    # Fail closed if template builder raises
    monkeypatch.setattr(
        agent_main,
        "build_session_nuclei_template",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    assert agent_main._session_uses_nuclei_setheader(sess_cookie) is True

    # Origin-scoped template without setheader -> False
    monkeypatch.setattr(
        agent_main,
        "build_session_nuclei_template",
        lambda *a, **k: (
            "id: t\ninfo:\n  name: t\n  author: a\n  severity: high\n"
            "headless:\n  - steps:\n      - action: navigate\n        args:\n          url: https://app.example.com\n"
            "      - action: script\n        args:\n          code: \"() => { document.cookie = 'sid=1'; }\"\n"
        ),
    )
    assert agent_main._session_uses_nuclei_setheader(sess_cookie) is False


# --------------------------------------------------------------------------- H5
@pytest.mark.parametrize("empty_html", ["", "   \n\t  "])
def test_h5_empty_fetch_page_skips_llm_agents_and_raises_dast_checks_did_not_run(monkeypatch, empty_html):
    """When _fetch_page returns empty/whitespace HTML on every URL, XSSAgent/SQLiAgent/PageAnalysisCheck
    must NOT be called (0 wasted LLM tokens) and the scan must raise DastChecksDidNotRun."""
    llm_calls = {"page": 0, "xss": 0, "sqli": 0}
    urls = ["https://app.example.com/", "https://app.example.com/dashboard"]

    class _StaticCrawler:
        def __init__(self, **kw):
            self.metadata = {"urls_included": list(urls)}

        def crawl(self):
            return list(urls)

    class _TrackingPage:
        def __init__(self, *a, **kw):
            llm_calls["page"] += 1

        def run(self, *a, **kw):
            return []

    class _TrackingXSS:
        def __init__(self, *a, **kw):
            llm_calls["xss"] += 1

        def run_xss_agent_graph(self):
            return []

    class _TrackingSQLi:
        def __init__(self, *a, **kw):
            llm_calls["sqli"] += 1

        def run_sqli_agent_graph(self):
            return []

    auth = AuthRequirements(
        login_url="https://app.example.com/login",
        username="u",
        password="p",
        xpath_of_username_field="//a",
        xpath_of_password_field="//b",
        xpath_of_submit_button="//c",
    )
    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _StaticCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "PageAnalysisCheck", _TrackingPage)
    monkeypatch.setattr(agent_main, "XSSAgent", _TrackingXSS)
    monkeypatch.setattr(agent_main, "SQLiAgent", _TrackingSQLi)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", lambda *a, **k: (empty_html, []))
    monkeypatch.setattr(agent_main, "get_auth_login_template", lambda *a, **k: "")
    monkeypatch.setattr(agent_main, "establish_session", lambda *a, **k: None)
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)

    agent = agent_main.DASTAgent(_make_context(target_url=urls[0], auth=auth))
    with pytest.raises(agent_main.DastChecksDidNotRun) as exc_info:
        agent.run()

    assert llm_calls == {"page": 0, "xss": 0, "sqli": 0}
    assert agent.metadata["page_fetch_errors"] == {"urls_scanned": 2, "failed_urls": 2}
    msg = str(exc_info.value)
    assert "page analysis" in msg and "XSS" in msg and "SQL injection" in msg
    assert "empty HTML" in msg


def test_h5_fetch_page_exception_scrubs_secrets_skips_llm_and_raises(monkeypatch):
    """When fetch_authenticated_page raises an exception containing session secrets, secrets are
    scrubbed, LLM agents are skipped, and DastChecksDidNotRun is raised."""
    llm_calls = {"xss": 0, "sqli": 0}
    secret = "Bearer super_secret_token_999888"
    session = CapturedSession(
        origin="https://app.example.com",
        extra_headers={"Authorization": secret},
        verified=True,
    )

    class _StaticCrawler:
        def __init__(self, **kw):
            self.metadata = {"urls_included": ["https://app.example.com/"]}

        def crawl(self):
            return ["https://app.example.com/"]

    class _TrackingXSS:
        def __init__(self, *a, **kw):
            llm_calls["xss"] += 1

    class _TrackingSQLi:
        def __init__(self, *a, **kw):
            llm_calls["sqli"] += 1

    def _boom(*a, **k):
        raise RuntimeError(f"nuclei crashed with {secret}")

    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _StaticCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "XSSAgent", _TrackingXSS)
    monkeypatch.setattr(agent_main, "SQLiAgent", _TrackingSQLi)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", _boom)
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)
    monkeypatch.setattr(agent_main, "establish_session", lambda *a, **k: session)
    monkeypatch.setattr(agent_main, "discover_authenticated_urls", lambda *a, **k: [])

    auth = AuthRequirements(auth_type="session", auth_header_value=secret, logged_in_indicator="Welcome")
    agent = agent_main.DASTAgent(_make_context(target_url="https://app.example.com/", auth=auth))
    with pytest.raises(agent_main.DastChecksDidNotRun) as exc_info:
        agent.run()

    assert llm_calls == {"xss": 0, "sqli": 0}
    assert "super_secret_token_999888" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_h5_partial_fetch_failure_skips_failed_url_only_and_finishes(monkeypatch):
    """When 1 of 2 URLs fails to fetch HTML, only the successful URL runs LLM checks and the scan
    completes with partial failure metadata."""
    called_urls: dict[str, list[str]] = {"page": [], "xss": [], "sqli": []}
    urls = ["https://app.example.com/ok", "https://app.example.com/empty"]

    class _StaticCrawler:
        def __init__(self, **kw):
            self.metadata = {"urls_included": list(urls)}

        def crawl(self):
            return list(urls)

    class _PageStub:
        def __init__(self, url, auth):
            self.url = url

        def run(self, **kw):
            called_urls["page"].append(self.url)
            return []

    class _XSSStub:
        def __init__(self, target_url, **kw):
            self.target_url = target_url

        def run_xss_agent_graph(self):
            called_urls["xss"].append(self.target_url)
            return []

    class _SQLiStub:
        def __init__(self, target_url, **kw):
            self.target_url = target_url

        def run_sqli_agent_graph(self):
            called_urls["sqli"].append(self.target_url)
            return []

    def _fake_fetch(url, auth, **kw):
        if url.endswith("/empty"):
            return "", []
        return "<html><body>OK</body></html>", []

    auth = AuthRequirements(
        login_url="https://app.example.com/login",
        username="u",
        password="p",
        xpath_of_username_field="//a",
        xpath_of_password_field="//b",
        xpath_of_submit_button="//c",
    )
    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())
    monkeypatch.setattr(agent_main, "Crawler", _StaticCrawler)
    monkeypatch.setattr(agent_main, "SecurityHeadersCheck", _HeadersStub)
    monkeypatch.setattr(agent_main, "PageAnalysisCheck", _PageStub)
    monkeypatch.setattr(agent_main, "XSSAgent", _XSSStub)
    monkeypatch.setattr(agent_main, "SQLiAgent", _SQLiStub)
    monkeypatch.setattr(agent_main, "fetch_authenticated_page", _fake_fetch)
    monkeypatch.setattr(agent_main, "get_auth_login_template", lambda *a, **k: "")
    monkeypatch.setattr(agent_main, "establish_session", lambda *a, **k: None)
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: None)

    agent = agent_main.DASTAgent(_make_context(target_url=urls[0], auth=auth))
    vulns, metadata = agent.run()

    assert vulns == []
    assert called_urls == {
        "page": ["https://app.example.com/ok"],
        "xss": ["https://app.example.com/ok"],
        "sqli": ["https://app.example.com/ok"],
    }
    assert metadata["page_fetch_errors"] == {"urls_scanned": 2, "failed_urls": 1}
    assert metadata["check_errors"] == {
        "urls_scanned": 2,
        "failed_urls_per_check": {"page": 1, "xss": 1, "sqli": 1},
    }


def test_h5_direct_run_xss_and_sqli_reject_empty_or_whitespace_html(monkeypatch):
    """Direct calls to _run_xss/_run_sqli with empty/whitespace/None HTML never instantiate agents."""
    instantiated = []
    monkeypatch.setattr(agent_main, "XSSAgent", lambda *a, **k: instantiated.append("xss"))
    monkeypatch.setattr(agent_main, "SQLiAgent", lambda *a, **k: instantiated.append("sqli"))

    agent = agent_main.DASTAgent(_make_context())
    assert agent._run_xss("https://app.example.com/a", "", "") == []
    assert agent._run_xss("https://app.example.com/b", "   \n", "") == []
    assert agent._run_sqli("https://app.example.com/a", "", "") == []
    assert agent._run_sqli("https://app.example.com/b", None, "") == []  # type: ignore[arg-type]

    assert instantiated == []
    assert len(agent.check_errors["xss"]) == 2
    assert len(agent.check_errors["sqli"]) == 2


# --------------------------------------------------------------------------- H7
def test_h7_dast_estimation_task_reaps_orphan_browsers_in_finally():
    """dast_worker.dast_estimation must call reap_orphan_browsers() in a finally block."""
    worker_file = Path(__file__).resolve().parents[2] / "dast_worker.py"
    tree = ast.parse(worker_file.read_text(encoding="utf-8"))

    target_funcs = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name in {"dast", "dast_estimation"}
    }
    assert set(target_funcs) == {"dast", "dast_estimation"}

    for fn_name, fn_node in target_funcs.items():
        try_nodes = [n for n in fn_node.body if isinstance(n, ast.Try)]
        assert try_nodes, f"{fn_name} must contain a top-level try/finally"
        reap_in_finally = any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "reap_orphan_browsers"
            for t in try_nodes
            for stmt in t.finalbody
            for call in ast.walk(stmt)
        )
        assert reap_in_finally, f"{fn_name} must call reap_orphan_browsers() in finally:"


def test_h7_estimate_credits_reaps_orphan_browsers_on_success_and_error(monkeypatch):
    """DASTAgent.estimate_credits() calls reap_orphan_browsers() on both success and auth failure."""
    reap_calls: list[int] = []
    monkeypatch.setattr(agent_main, "reap_orphan_browsers", lambda: reap_calls.append(1))
    monkeypatch.setattr(agent_main, "ScanEgress", _stub_egress_factory())

    # 1) Session Import success path (also tests C4 in estimate_credits)
    session = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        verified=True,
        post_login_url="https://www.cholaone.com/#/dashboard",
    )

    class _FallbackCrawler:
        def __init__(self, **kw):
            self.metadata = {}

        def crawl(self):
            return ["https://www.cholaone.com/"]

    monkeypatch.setattr(agent_main, "Crawler", _FallbackCrawler)
    monkeypatch.setattr(agent_main, "establish_session", lambda *a, **k: session)
    monkeypatch.setattr(
        agent_main,
        "discover_authenticated_urls",
        lambda *a, **k: ["https://www.cholaone.com/#/loans"],
    )

    auth = AuthRequirements(
        auth_type="session",
        local_storage_json='{"flutter.LoggedIn":"true"}',
        logged_in_indicator="Welcome",
    )
    agent = agent_main.DASTAgent(_make_context(max_urls=5, auth=auth))
    credits = agent.estimate_credits()
    assert credits == pytest.approx(3 * 0.08)
    assert agent.urls[0] == "https://www.cholaone.com/#/dashboard"
    assert len(reap_calls) == 1

    # 2) Session Import auth failure path must STILL reap orphan browsers
    monkeypatch.setattr(
        agent_main,
        "establish_session",
        lambda *a, **k: (_ for _ in ()).throw(DastAuthError("expired")),
    )
    agent2 = agent_main.DASTAgent(_make_context(max_urls=5, auth=auth))
    with pytest.raises(DastAuthError):
        agent2.estimate_credits()
    assert len(reap_calls) == 2
