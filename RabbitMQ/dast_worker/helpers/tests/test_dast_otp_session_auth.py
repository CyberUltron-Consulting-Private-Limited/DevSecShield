"""Tests for DAST Session Import and 2-Step Mobile/OTP Form authentication."""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse

import pytest
import yaml

from helpers.agent.context import AuthRequirements, StartDASTScanData
from helpers.agent.main import DASTAgent
from helpers.agent.session_auth import (
    COOKIE_PLACEHOLDER,
    CapturedSession,
    DastAuthError,
    _bounding_box_actionable,
    _click_locator_resilient,
    _click_xpath_resilient,
    _cookie_scope_urls,
    _fill_otp_or_pin,
    _wait_for_otp_field,
    build_session_nuclei_template,
    enable_assistive_login_surface,
    establish_session,
    generate_totp,
    login_with_otp_form,
    materialize_session_template,
    page_has_logged_in_indicator,
    _route_looks_like_logout,
    session_from_import,
)
from helpers.agent.utils import get_auth_login_template
from helpers.checks.nuclei.yaml_validate import validate_nuclei_yaml
from helpers.checks.security_headers import fetch_http_headers
from helpers.crawler.crawler import Crawler
from helpers.net.address_rule import parse_allowlist
from helpers.net.egress import AUTH_LOGIN_CDN_HOSTS, EgressProxy, ScanEgress


def _make_otp_server():
    """Local HTTP server implementing cookie+Bearer session auth AND a 2-step Mobile -> OTP -> MPIN login."""
    valid_cookie = "sid=valid-session-991"
    valid_bearer = "Bearer valid-jwt-882"
    state = {"otp_sent": 0, "headers_seen": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _is_authed(self) -> bool:
            cookie = self.headers.get("Cookie", "")
            auth = self.headers.get("Authorization", "")
            return valid_cookie in cookie or auth == valid_bearer

        def do_GET(self):
            state["headers_seen"].append((self.path, dict(self.headers.items())))
            path = urllib.parse.urlparse(self.path).path
            if path == "/flutter-login":
                # Mimics Flutter web: aria-label mobile field is absent until
                # "Enable accessibility" (flt-semantics-placeholder) is clicked.
                # Consent banner covers the a11y control until dismissed.
                html = b"""<!doctype html><html><body>
                <div id="consent" role="dialog" style="position:fixed;inset:0;background:#fff;z-index:9">
                  <p>We use cookies</p>
                  <button type="button" id="accept-all">Accept all</button>
                </div>
                <flt-semantics-placeholder role="button" tabindex="0" id="enable-a11y"
                  aria-label="Enable accessibility">Enable accessibility</flt-semantics-placeholder>
                <div id="a11y-form" style="display:none">
                  <input aria-label="Please enter your Mobile Number" id="mobile" type="text" />
                  <button id="send-otp" type="button">Get OTP</button>
                </div>
                <div id="step2" style="display:none">
                  <div id="otp-boxes">
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                  </div>
                  <button id="verify-otp" type="button">Verify OTP</button>
                </div>
                <script>
                document.getElementById('accept-all').onclick = function () {
                  document.getElementById('consent').remove();
                };
                document.getElementById('enable-a11y').onclick = function () {
                  this.remove();
                  document.getElementById('a11y-form').style.display = 'block';
                };
                document.getElementById('send-otp').onclick = function () {
                  fetch('/api/send-otp', {method: 'POST'}).then(function () {
                    document.getElementById('step2').style.display = 'block';
                  });
                };
                document.getElementById('verify-otp').onclick = function () {
                  var code = Array.from(document.querySelectorAll('.otp')).map(function (i) {
                    return i.value;
                  }).join('');
                  fetch('/api/verify-otp', {method: 'POST', body: JSON.stringify({otp: code})})
                    .then(function (r) { return r.json(); })
                    .then(function (d) {
                      if (d.ok) {
                        localStorage.setItem('portal_token', 'jwt-from-flutter');
                        document.cookie = 'sid=valid-session-991; Path=/';
                        window.location.href = '/dashboard';
                      }
                    });
                };
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/flutter-offbox":
                # QA: Enable accessibility present with box {x:-1,y:-1,w:1,h:1};
                # Playwright click times out; JS el.click() unlocks mobile.
                html = b"""<!doctype html><html><body>
                <flt-semantics-placeholder role="button" tabindex="0" id="enable-a11y"
                  aria-label="Enable accessibility"
                  style="position:fixed;left:-1px;top:-1px;width:1px;height:1px;opacity:0.01;overflow:hidden">
                  Enable accessibility
                </flt-semantics-placeholder>
                <div id="a11y-form" style="display:none">
                  <input aria-label="Please enter your Mobile Number" id="mobile" type="text" />
                </div>
                <script>
                document.getElementById('enable-a11y').addEventListener('click', function () {
                  this.remove();
                  document.getElementById('a11y-form').style.display = 'block';
                });
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/flutter-verify-offbox":
                # P0 staging QA: otp_form Verify is flt-semantics with off-box geometry;
                # plain locator.click() times out 60s; JS el.click() (Session Import) works.
                html = b"""<!doctype html><html><body>
                <flt-semantics role="button" tabindex="0" id="verify"
                  style="position:fixed;left:-1px;top:-1px;width:1px;height:1px;opacity:0.01;overflow:hidden">
                  Verify
                </flt-semantics>
                <div id="status">idle</div>
                <script>
                window.__verifyClicks = 0;
                document.getElementById('verify').addEventListener('click', function () {
                  window.__verifyClicks += 1;
                  document.getElementById('status').textContent = 'verified';
                });
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/flutter-otp-semantics":
                # Chola One: after Get OTP, OTP aria is on flt-semantics role=group
                # "Please enter OTP…", not on <input>. Configured //input[…] must fall back.
                html = b"""<!doctype html><html><body>
                <flt-semantics-placeholder role="button" tabindex="0" id="enable-a11y"
                  aria-label="Enable accessibility">Enable accessibility</flt-semantics-placeholder>
                <div id="a11y-form" style="display:none">
                  <input aria-label="Please enter your Mobile Number" id="mobile" type="text" />
                  <button id="send-otp" type="button">Get OTP</button>
                </div>
                <div id="step2" style="display:none">
                  <flt-semantics role="group" tabindex="0" id="otp-group"
                    aria-label="Please enter OTP">Please enter OTP</flt-semantics>
                  <button id="verify-otp" type="button">Verify OTP</button>
                </div>
                <script>
                window.__otpTyped = '';
                document.getElementById('enable-a11y').onclick = function () {
                  this.remove();
                  document.getElementById('a11y-form').style.display = 'block';
                };
                document.getElementById('send-otp').onclick = function () {
                  fetch('/api/send-otp', {method: 'POST'}).then(function () {
                    document.getElementById('step2').style.display = 'block';
                    var g = document.getElementById('otp-group');
                    g.addEventListener('keydown', function (ev) {
                      if (ev.key && ev.key.length === 1) window.__otpTyped += ev.key;
                    });
                    g.focus();
                  });
                };
                document.getElementById('verify-otp').onclick = function () {
                  fetch('/api/verify-otp', {
                    method: 'POST',
                    body: JSON.stringify({otp: window.__otpTyped || ''})
                  }).then(function (r) { return r.json(); }).then(function (d) {
                    if (d.ok) {
                      localStorage.setItem('portal_token', 'jwt-from-flutter-sem');
                      document.cookie = 'sid=valid-session-991; Path=/';
                      window.location.href = '/dashboard';
                    }
                  });
                };
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/cmp-frame":
                html = b"""<!doctype html><html><body>
                <button type="button" id="allow-all">Allow All</button>
                <script>
                document.getElementById('allow-all').onclick = function () {
                  parent.postMessage({type: 'cmp-allow-all'}, '*');
                };
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/flutter-iframe-consent":
                # Consent CTA lives only inside an iframe (collector.consent.in shape).
                # Main frame also has a trap "Accept all terms…" that must NOT be clicked.
                html = b"""<!doctype html><html><body>
                <button type="button" id="terms-trap">Accept all terms and conditions</button>
                <div id="overlay" style="position:fixed;inset:0;background:#fff;z-index:9">
                  <iframe id="cmp" src="/cmp-frame" title="consent" style="width:100%;height:120px;border:0"></iframe>
                </div>
                <flt-semantics-placeholder role="button" tabindex="0" id="enable-a11y"
                  aria-label="Enable accessibility">Enable accessibility</flt-semantics-placeholder>
                <div id="a11y-form" style="display:none">
                  <input aria-label="Please enter your Mobile Number" id="mobile" type="text" />
                </div>
                <script>
                window.__termsTrapClicks = 0;
                document.getElementById('terms-trap').onclick = function () {
                  window.__termsTrapClicks += 1;
                };
                window.addEventListener('message', function (ev) {
                  if (ev.data && ev.data.type === 'cmp-allow-all') {
                    document.getElementById('overlay').remove();
                  }
                });
                document.getElementById('enable-a11y').onclick = function () {
                  this.remove();
                  document.getElementById('a11y-form').style.display = 'block';
                };
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/main-terms-only":
                # Negative: main-frame "Accept all terms…" alone must not be treated as CMP.
                html = b"""<!doctype html><html><body>
                <button type="button" id="terms-trap">Accept all terms and conditions</button>
                <flt-semantics-placeholder role="button" tabindex="0" id="enable-a11y"
                  aria-label="Enable accessibility">Enable accessibility</flt-semantics-placeholder>
                <div id="a11y-form" style="display:none">
                  <input aria-label="Please enter your Mobile Number" id="mobile" type="text" />
                </div>
                <script>
                window.__termsTrapClicks = 0;
                document.getElementById('terms-trap').onclick = function () {
                  window.__termsTrapClicks += 1;
                };
                document.getElementById('enable-a11y').onclick = function () {
                  this.remove();
                  document.getElementById('a11y-form').style.display = 'block';
                };
                </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/login":
                html = b"""<!doctype html><html><body>
                <h1>Portal Login</h1>
                <div id="step1">
                  <input id="mobile" name="mobile" type="text" />
                  <button id="send-otp" type="button" onclick="
                    fetch('/api/send-otp', {method:'POST'}).then(() => {
                      document.getElementById('step2').style.display='block';
                    });
                  ">Send OTP</button>
                </div>
                <div id="step2" style="display:none">
                  <div id="otp-boxes">
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                    <input class="otp" maxlength="1" /><input class="otp" maxlength="1" />
                  </div>
                  <button id="verify-otp" type="button" onclick="
                    const code = Array.from(document.querySelectorAll('.otp')).map(i => i.value).join('');
                    fetch('/api/verify-otp', {method:'POST', body: JSON.stringify({otp: code})})
                      .then(r => r.json()).then(d => {
                        if (d.ok) document.getElementById('step3').style.display='block';
                      });
                  ">Verify OTP</button>
                </div>
                <div id="step3" style="display:none">
                  <input id="mpin" name="mpin" type="password" />
                  <button id="verify-mpin" type="button" onclick="
                    const pin = document.getElementById('mpin').value;
                    fetch('/api/verify-mpin', {method:'POST', body: JSON.stringify({mpin: pin})})
                      .then(r => r.json()).then(d => {
                        if (d.ok) {
                          localStorage.setItem('portal_token', d.token);
                          window.location.href = '/dashboard';
                        }
                      });
                  ">Confirm MPIN</button>
                </div>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/redirect-login":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return

            if path in ("/", "/dashboard"):
                if not self._is_authed():
                    self.send_response(401)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>Unauthorized</body></html>")
                    return
                body = b"""<html><body>
                  <h1>Welcome Authenticated User</h1>
                  <a href="/loans">My Loans</a>
                  <a href="/profile">My Profile</a>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(body)
                return

            if path in ("/loans", "/profile"):
                if not self._is_authed():
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(f"<html><body>Protected {path}</body></html>".encode())
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8") or "{}")
            if self.path == "/api/send-otp":
                state["otp_sent"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"sent":true}')
                return
            if self.path == "/api/verify-otp":
                ok = data.get("otp") == "123456"
                self.send_response(200 if ok else 401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": ok}).encode())
                return
            if self.path == "/api/verify-mpin":
                ok = data.get("mpin") == "4321"
                self.send_response(200 if ok else 401)
                self.send_header("Content-Type", "application/json")
                if ok:
                    self.send_header("Set-Cookie", f"{valid_cookie}; Path=/")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": ok, "token": "jwt-from-mpin"}).encode())
                return
            self.send_response(404)
            self.end_headers()

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = Server(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port, state, valid_cookie, valid_bearer


def test_generate_totp_matches_rfc6238_vector() -> None:
    # RFC 6238 Appendix B SHA1 secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    secret = "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"
    assert generate_totp(secret, timestamp=59, digits=8) == "94287082"
    assert generate_totp(secret, timestamp=59, digits=6) == "287082"
    with pytest.raises(DastAuthError, match="Base32"):
        generate_totp("!!!not-base32!!!")


def test_session_import_verifies_crawls_and_fails_fast_when_expired(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    srv, port, _state, valid_cookie, valid_bearer = _make_otp_server()
    try:
        base = f"http://127.0.0.1:{port}"
        egress = ScanEgress([f"{base}/dashboard", f"{base}/redirect-login"])

        # Valid cookie + indicator passes verification and crawls authenticated pages
        good_auth = AuthRequirements(
            auth_type="session",
            session_cookie=valid_cookie,
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        sess = establish_session(f"{base}/dashboard", good_auth, egress=egress)
        assert sess is not None and sess.verified is True

        crawler = Crawler(url=f"{base}/dashboard", max_urls=10, egress=egress, extra_headers=sess.http_headers())
        urls = crawler.crawl()
        assert f"{base}/loans" in urls and f"{base}/profile" in urls

        hdrs = fetch_http_headers(f"{base}/dashboard", timeout=5, egress=egress, extra_headers=sess.http_headers())
        assert hdrs.get("X-Frame-Options") == "DENY"

        # Valid Bearer header alone also passes
        bearer_auth = AuthRequirements(
            auth_type="session",
            auth_header_name="Authorization",
            auth_header_value=valid_bearer,
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        sess2 = establish_session(f"{base}/dashboard", bearer_auth, egress=egress)
        assert sess2 is not None and sess2.verified is True

        # Expired/wrong cookie fails fast with 401 DastAuthError
        bad_auth = AuthRequirements(
            auth_type="session",
            session_cookie="sid=expired-000",
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        with pytest.raises(DastAuthError, match="401"):
            establish_session(f"{base}/dashboard", bad_auth, egress=egress)

        # Redirect to /login fails fast
        redir_auth = AuthRequirements(
            auth_type="session",
            session_cookie=valid_cookie,
            login_url=f"{base}/login",
            session_check_url=f"{base}/redirect-login",
            logged_in_indicator="Welcome Authenticated User",
        )
        with pytest.raises(DastAuthError, match="redirected to login"):
            establish_session(f"{base}/dashboard", redir_auth, egress=egress)

        # Wrong logged_in_indicator fails fast
        miss_auth = AuthRequirements(
            auth_type="session",
            session_cookie=valid_cookie,
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Not On This Page",
        )
        with pytest.raises(DastAuthError, match="Not On This Page"):
            establish_session(f"{base}/dashboard", miss_auth, egress=egress)
    finally:
        srv.shutdown()
        srv.server_close()


def test_nuclei_session_template_never_exposes_secrets_to_llm_and_materializes_safely() -> None:
    sess = CapturedSession(
        origin="https://portal.example",
        cookie_header="sid=super-secret-cookie",
        extra_headers={"Authorization": "Bearer super-secret-jwt"},
        local_storage={"token": "super-secret-ls"},
    )
    auth = AuthRequirements(auth_type="session", session_cookie="sid=super-secret-cookie")

    # Placeholder template sent to LLM must NEVER contain real secrets
    llm_tpl = get_auth_login_template("https://portal.example/loans", auth, session=sess)
    assert "super-secret-cookie" not in llm_tpl
    assert "super-secret-jwt" not in llm_tpl
    assert "super-secret-ls" not in llm_tpl
    assert COOKIE_PLACEHOLDER in llm_tpl

    # Materializing replaces placeholders cleanly and yields valid Nuclei YAML
    full_yaml = materialize_session_template(llm_tpl.replace("\n<ADD_YOUR_EXPLOIT_ACTIONS_HERE>", ""), sess)
    ok, reason = validate_nuclei_yaml(full_yaml)
    assert ok, reason
    assert "super-secret-cookie" in full_yaml
    assert "super-secret-jwt" in full_yaml
    assert "super-secret-ls" in full_yaml

    # Even if an LLM drops the session steps completely, materialize_session_template re-injects them
    stripped = yaml.safe_dump(
        {
            "id": "xss_probe",
            "info": {"name": "xss_probe", "author": "pdteam", "severity": "high"},
            "headless": [{"steps": [{"action": "navigate", "args": {"url": "https://portal.example/loans"}}]}],
        },
        sort_keys=False,
    )
    reinjected = materialize_session_template(stripped, sess)
    ok2, reason2 = validate_nuclei_yaml(reinjected)
    assert ok2, reason2
    parsed = yaml.safe_load(reinjected)
    actions = [s["action"] for s in parsed["headless"][0]["steps"]]
    assert actions[:2] == ["setheader", "setheader"]
    assert "script" in actions

    # Direct fetch template (extract_html=True) also validates
    fetch_tpl = build_session_nuclei_template(sess, "https://portal.example/loans", extract_html=True)
    ok3, reason3 = validate_nuclei_yaml(fetch_tpl)
    assert ok3, reason3


def test_dast_agent_accepts_session_and_otp_auth_and_fails_fast_on_bad_session(monkeypatch: pytest.MonkeyPatch) -> None:
    from helpers.agent import main as agent_main

    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    monkeypatch.setattr(agent_main, "ScanEgress", ScanEgress)
    srv, port, _state, _valid_cookie, _valid_bearer = _make_otp_server()
    try:
        ctx = StartDASTScanData(
            target_url=f"http://127.0.0.1:{port}/dashboard",
            auth=AuthRequirements(
                auth_type="session",
                session_cookie="sid=expired-token",
                session_check_url=f"http://127.0.0.1:{port}/dashboard",
                logged_in_indicator="Welcome Authenticated User",
            ),
            scan_speed="fast",
            max_urls=5,
        )
        agent = DASTAgent(dast_context=ctx)
        assert f"http://127.0.0.1:{port}/dashboard" in agent.scan_urls()
        with pytest.raises(DastAuthError, match="401"):
            agent.run()
    finally:
        srv.shutdown()
        srv.server_close()


def test_otp_form_end_to_end_with_split_boxes_and_mpin_in_playwright(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real Playwright Chromium 2-step Mobile -> Split 6-box OTP -> MPIN login through EgressProxy."""
    playwright = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    srv, port, state, valid_cookie, _valid_bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/login", f"{base}/dashboard"])
    proxy = EgressProxy(egress)
    try:
        # Skip cleanly only if Chromium browser binary is not installed in this unit-test environment
        import os

        launch_kw = {"headless": True}
        override = (os.environ.get("DAST_CHROMIUM_PATH") or "").strip()
        if override and os.path.isfile(override):
            launch_kw["executable_path"] = override
        try:
            with playwright.sync_playwright() as p:
                b = p.chromium.launch(**launch_kw)
                b.close()
        except Exception as exc:
            pytest.skip(f"Playwright Chromium browser binary unavailable in this environment: {exc}")

        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"{base}/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send-otp']",
            xpath_of_otp_field="//div[@id='otp-boxes']",
            xpath_of_submit_button="//button[@id='verify-otp']",
            otp_source="static",
            otp_code="123456",
            mpin="4321",
            xpath_of_mpin_field="//input[@id='mpin']",
            xpath_of_mpin_submit_button="//button[@id='verify-mpin']",
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        sess = login_with_otp_form(f"{base}/dashboard", auth, egress_proxy=proxy.url, timeout_seconds=30)
        assert state["otp_sent"] == 1
        assert valid_cookie in sess.cookie_header
        assert sess.local_storage.get("portal_token") == "jwt-from-mpin"

        verified = establish_session(f"{base}/dashboard", auth, egress=egress, egress_proxy=proxy.url, timeout_seconds=30)
        assert verified is not None and verified.verified is True
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_session_from_import_rejects_header_injection() -> None:
    with pytest.raises(DastAuthError, match="newline"):
        session_from_import(
            "https://portal.example",
            AuthRequirements(auth_type="session", session_cookie="a=1\r\nX-Bad: 2"),
        )


def test_verify_session_fails_closed_on_empty_material(monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty CapturedSession must never verify-pass (unauthenticated crawl risk)."""
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    srv, port, _state, _cookie, _bearer = _make_otp_server()
    try:
        base = f"http://127.0.0.1:{port}"
        empty = CapturedSession(origin=base)
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"{base}/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_otp_field="//div[@id='otp-boxes']",
            xpath_of_submit_button="//button[@id='verify-otp']",
            otp_code="123456",
            session_check_url=f"{base}/",  # public 200 without auth when empty
            logged_in_indicator="Welcome Authenticated User",
        )
        # Force a public 200 landing so a missing fail-closed check would previously pass
        from helpers.agent import session_auth as sa

        egress = ScanEgress([f"{base}/", f"{base}/login"])
        with pytest.raises(DastAuthError, match="no cookie"):
            sa.verify_session(empty, auth, f"{base}/", egress=egress)

        # Material present but no logged_in_indicator must also fail closed (public 200 false-verify)
        with_material = CapturedSession(origin=base, cookie_header=_cookie)
        bare = AuthRequirements(
            auth_type="session",
            session_cookie=_cookie,
            session_check_url=f"{base}/",
        )
        with pytest.raises(DastAuthError, match="logged_in_indicator"):
            sa.verify_session(with_material, bare, f"{base}/", egress=egress)
    finally:
        srv.shutdown()
        srv.server_close()


def test_totp_generated_after_send_otp_in_login_source() -> None:
    """Regression lock: TOTP is resolved after Send-OTP wait, immediately before fill (not at launch)."""
    import inspect

    from helpers.agent import session_auth as sa

    src = inspect.getsource(sa.login_with_otp_form)
    send_idx = src.index("xpath_of_send_otp_button")
    totp_idx = src.index("generate_totp(auth.totp_secret")
    fill_idx = src.index("_fill_otp_or_pin(page, auth.xpath_of_otp_field")
    assert send_idx < totp_idx < fill_idx


def test_password_auth_requires_login_url() -> None:
    from helpers.agent.context import validate_auth_for_worker

    with pytest.raises(Exception, match="login_url"):
        validate_auth_for_worker(
            AuthRequirements(
                auth_type="password",
                username="u",
                password="p",
                xpath_of_username_field="//u",
                xpath_of_password_field="//p",
                xpath_of_submit_button="//b",
            )
        )


def test_session_and_otp_require_logged_in_indicator() -> None:
    from helpers.agent.context import validate_auth_for_worker

    with pytest.raises(Exception, match="logged_in_indicator"):
        validate_auth_for_worker(
            AuthRequirements(auth_type="session", session_cookie="sid=abc")
        )
    with pytest.raises(Exception, match="logged_in_indicator"):
        validate_auth_for_worker(
            AuthRequirements(
                auth_type="otp_form",
                login_url="https://portal.example/login",
                username="7011554991",
                xpath_of_username_field="//u",
                xpath_of_otp_field="//o",
                xpath_of_submit_button="//b",
                otp_code="123456",
            )
        )


def test_same_origin_header_routing_blocks_downgrade_and_third_party_and_dedupes() -> None:
    from helpers.agent.session_auth import _install_same_origin_headers

    captured_handler: list = []

    class _FakeContext:
        def route(self, pattern, handler):
            assert pattern == "**/*"
            captured_handler.append(handler)

    _install_same_origin_headers(
        _FakeContext(),
        "https://app.example.com",
        {"Authorization": "Bearer secret-jwt-123"},
    )
    handler = captured_handler[0]

    def _run(url: str, req_headers: dict[str, str]):
        sent: dict = {}

        class _Req:
            def __init__(self):
                self.url = url
                self.headers = req_headers

        class _Route:
            def __init__(self):
                self.request = _Req()

            def continue_(self, headers=None):
                sent["headers"] = headers

        handler(_Route())
        return sent["headers"]

    # Exact same origin (including explicit default port :443) injects & deduplicates case-insensitively
    h1 = _run("https://app.example.com:443/api/me", {"authorization": "Bearer old", "accept": "*/*"})
    assert h1 == {"accept": "*/*", "Authorization": "Bearer secret-jwt-123"}

    # HTTPS -> HTTP downgrade on same host MUST NOT receive Authorization header
    assert _run("http://app.example.com/pixel.gif", {"accept": "*/*"}) is None

    # Third-party CDN / analytics MUST NOT receive Authorization header
    assert _run("https://cdn.thirdparty.example/app.js", {"accept": "*/*"}) is None


def test_record_check_error_scrubs_before_slice() -> None:
    """Slice-before-scrub truncates a long JWT so scrub_text cannot match; scrub must run first."""
    from helpers.agent.context import StartDASTScanData
    from helpers.agent.main import DASTAgent

    long_jwt = "Bearer " + ("a" * 400)
    sess = CapturedSession(
        origin="https://app.example.com",
        extra_headers={"Authorization": long_jwt},
    )
    agent = DASTAgent(
        dast_context=StartDASTScanData(
            target_url="https://app.example.com",
            max_urls=1,
            auth=AuthRequirements(
                auth_type="session",
                session_cookie="sid=abc",
                logged_in_indicator="Logout",
            ),
        )
    )
    agent.captured_session = sess
    # Error text: short prefix + full JWT — after scrub, JWT gone; after naive [:300] first, JWT prefix remains.
    err = RuntimeError(f"probe failed Authorization={long_jwt}")
    agent._record_check_error("xss", "https://app.example.com/", err)
    stored = agent.check_errors["xss"]["https://app.example.com/"]
    assert "aaaaaaa" not in stored
    assert "[REDACTED]" in stored
    assert len(stored) <= 300


def test_otp_login_captures_target_origin_cookies_only() -> None:
    """Dual-origin cookie merge must not rebind login-host cookies onto the target origin."""
    import inspect

    from helpers.agent import session_auth as sa

    src = inspect.getsource(sa.login_with_otp_form)
    assert "context.cookies(_cookie_scope_urls(page, [origin]))" in src
    assert "context.cookies(cookie_urls)" not in src


def test_otp_login_enables_assistive_surface_before_username_fill() -> None:
    """Regression lock (DOLH-5): Flutter a11y prep must run before the mobile xpath wait."""
    import inspect

    from helpers.agent import session_auth as sa

    src = inspect.getsource(sa.login_with_otp_form)
    prep_idx = src.index("enable_assistive_login_surface(")
    user_wait_idx = src.index("xpath_of_username_field")
    assert prep_idx < user_wait_idx
    assert "Enable accessibility" in inspect.getsource(sa.enable_assistive_login_surface)
    assert "flt-semantics-placeholder" in inspect.getsource(sa)


def test_consent_selectors_never_match_generic_agree_ctas() -> None:
    """Main-frame consent stays dialog/cookie/consent-scoped; bare Allow All is iframe-only."""
    from helpers.agent import session_auth as sa

    scoped = "\n".join(sa._CONSENT_SCOPED_SELECTORS).lower()
    bare = "\n".join(sa._CONSENT_FRAME_BARE_SELECTORS).lower()
    assert "i agree" not in scoped
    assert "i agree" not in bare
    assert "allow all" in bare  # Chola One collector.consent.in CTA (iframe-only)
    for sel in sa._CONSENT_SCOPED_SELECTORS:
        assert "button:has-text" not in sel
        low = sel.lower()
        assert "cookie" in low or "consent" in low or "dialog" in low
    for sel in sa._CONSENT_FRAME_BARE_SELECTORS:
        assert "button:has-text" not in sel
        assert "allow all" in sel.lower() or "accept all" in sel.lower()


def test_bounding_box_actionable_rejects_flutter_offbox_geometry() -> None:
    assert _bounding_box_actionable({"x": 10, "y": 10, "width": 40, "height": 20}) is True
    assert _bounding_box_actionable({"x": -1, "y": -1, "width": 1, "height": 1}) is False
    assert _bounding_box_actionable(None) is False


def test_otp_login_verify_uses_resilient_click_not_plain_locator_click() -> None:
    """P0 lock: otp_form Verify/Get OTP/MPIN must not bare-call locator.click() (Chola flt-semantics)."""
    import inspect

    from helpers.agent import session_auth as sa

    src = inspect.getsource(sa.login_with_otp_form)
    assert "_click_xpath_resilient(" in src
    assert src.count("_click_xpath_resilient(") >= 3  # send OTP + Verify + MPIN submit
    # No leftover plain wait+click on the three CTA xpaths inside login_with_otp_form.
    assert "submit_btn.click()" not in src
    assert "send_btn.click()" not in src
    assert "mpin_btn.click()" not in src


def test_click_locator_resilient_falls_back_to_js_when_click_fails() -> None:
    """Unit (C1): off-box controls invoke JS el.click() FIRST (before force=True); actionable boxes fall back to JS."""

    class _OffBoxJsFirst:
        def __init__(self) -> None:
            self.clicks: list[str] = []

        def bounding_box(self) -> dict[str, float]:
            return {"x": -1, "y": -1, "width": 1, "height": 1}

        def click(self, *args: object, **kwargs: object) -> None:
            self.clicks.append("click")

        def evaluate(self, script: str) -> None:
            self.clicks.append("evaluate")
            assert "el.click" in script

    loc_off = _OffBoxJsFirst()
    assert _click_locator_resilient(loc_off, budget_ms=200) is True
    # Bad/1x1 off-screen box (e.g. Flutter flt-semantics-placeholder): JS el.click() runs FIRST!
    assert loc_off.clicks == ["evaluate"]

    class _OffBoxJsFailsFallbackForce:
        def __init__(self) -> None:
            self.clicks: list[str] = []

        def bounding_box(self) -> dict[str, float]:
            return {"x": -1, "y": -1, "width": 1, "height": 1}

        def evaluate(self, script: str) -> None:
            self.clicks.append("evaluate")
            raise RuntimeError("detached")

        def click(self, *args: object, **kwargs: object) -> None:
            self.clicks.append("click_force" if kwargs.get("force") else "click")

    loc_fb = _OffBoxJsFailsFallbackForce()
    assert _click_locator_resilient(loc_fb, budget_ms=200) is True
    assert loc_fb.clicks == ["evaluate", "click_force"]

    class _ActionableFallbackJs:
        def __init__(self) -> None:
            self.clicks: list[str] = []

        def bounding_box(self) -> dict[str, float]:
            return {"x": 20, "y": 20, "width": 100, "height": 40}

        def click(self, *args: object, **kwargs: object) -> None:
            self.clicks.append("click_force" if kwargs.get("force") else "click")
            raise TimeoutError("Locator.click: timeout 60000ms")

        def evaluate(self, script: str) -> None:
            self.clicks.append("evaluate")
            assert "el.click" in script

    loc_act = _ActionableFallbackJs()
    assert _click_locator_resilient(loc_act, budget_ms=200) is True
    assert loc_act.clicks == ["click", "click_force", "evaluate"]


def test_click_xpath_resilient_js_clicks_offbox_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Playwright: off-box flt-semantics Verify is clicked via resilient JS fallback."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/flutter-verify-offbox", wait_until="domcontentloaded")
                loc = page.locator("xpath=//*[@role='button' and contains(., 'Verify')]").first
                box = loc.bounding_box()
                assert box is not None
                assert _bounding_box_actionable(box) is False
                _click_xpath_resilient(
                    page,
                    "//*[@role='button' and contains(., 'Verify')]",
                    timeout_ms=5_000,
                )
                assert page.evaluate("window.__verifyClicks") == 1
                assert page.locator("#status").inner_text() == "verified"
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_auth_login_cdn_hosts_cover_consent_and_gstatic() -> None:
    assert "sdk.consent.in" in AUTH_LOGIN_CDN_HOSTS
    assert "collector.consent.in" in AUTH_LOGIN_CDN_HOSTS
    assert "api-gateway.consent.in" in AUTH_LOGIN_CDN_HOSTS
    assert "www.gstatic.com" in AUTH_LOGIN_CDN_HOSTS
    assert "www.googletagmanager.com" in AUTH_LOGIN_CDN_HOSTS
    assert "firebase.googleapis.com" in AUTH_LOGIN_CDN_HOSTS
    assert "firebaseinstallations.googleapis.com" in AUTH_LOGIN_CDN_HOSTS


def test_scan_egress_allow_hosts_pins_auth_cdn() -> None:
    egress = ScanEgress(
        ["https://app.example/"],
        rules=parse_allowlist(""),
        resolve=lambda _h: ["93.184.216.34"],
    )
    added = egress.allow_hosts(
        ["sdk.consent.in", "api-gateway.consent.in", "firebase.googleapis.com", "www.gstatic.com"]
    )
    assert "sdk.consent.in" in added
    assert "api-gateway.consent.in" in added
    assert "firebase.googleapis.com" in added
    assert egress.addresses_for("sdk.consent.in") == ("93.184.216.34",)
    assert egress.addresses_for("api-gateway.consent.in") == ("93.184.216.34",)
    assert egress.addresses_for("firebase.googleapis.com") == ("93.184.216.34",)
    assert egress.addresses_for("www.gstatic.com") == ("93.184.216.34",)


def test_scan_egress_allow_hosts_soft_skips_unresolvable() -> None:
    def resolve(host: str) -> list[str]:
        if host == "sdk.consent.in":
            raise OSError("dns fail")
        return ["93.184.216.34"]

    egress = ScanEgress(
        ["https://app.example/"],
        rules=parse_allowlist(""),
        resolve=resolve,
    )
    added = egress.allow_hosts(["sdk.consent.in", "fonts.gstatic.com"])
    assert "sdk.consent.in" not in added
    assert "fonts.gstatic.com" in added


def _chromium_available(playwright, monkeypatch: pytest.MonkeyPatch) -> bool:
    import os

    launch_kw = {"headless": True}
    override = (os.environ.get("DAST_CHROMIUM_PATH") or "").strip()
    if override and os.path.isfile(override):
        launch_kw["executable_path"] = override
    try:
        with playwright.sync_playwright() as p:
            b = p.chromium.launch(**launch_kw)
            b.close()
        return True
    except Exception:
        return False


def test_flutter_a11y_and_consent_gate_before_otp_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """Playwright: consent + Enable accessibility unlock aria-label mobile before Get OTP."""
    playwright = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, state, valid_cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/flutter-login", f"{base}/dashboard"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"{base}/flutter-login",
            username="7011554991",
            xpath_of_username_field='//*[@aria-label="Please enter your Mobile Number"]',
            xpath_of_send_otp_button="//button[@id='send-otp']",
            xpath_of_otp_field="//div[@id='otp-boxes']",
            xpath_of_submit_button="//button[@id='verify-otp']",
            otp_source="static",
            otp_code="123456",
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        sess = login_with_otp_form(f"{base}/dashboard", auth, egress_proxy=proxy.url, timeout_seconds=30)
        assert state["otp_sent"] == 1
        assert valid_cookie in sess.cookie_header
        assert sess.local_storage.get("portal_token") == "jwt-from-flutter"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_otp_username_missing_after_a11y_prep_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail-closed: a11y prep is best-effort; missing username xpath still raises DastAuthError."""
    playwright = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/flutter-login", f"{base}/dashboard"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"{base}/flutter-login",
            username="7011554991",
            # Intentionally wrong — even after Enable accessibility this never appears.
            xpath_of_username_field='//*[@aria-label="This Field Does Not Exist"]',
            xpath_of_send_otp_button="//button[@id='send-otp']",
            xpath_of_otp_field="//div[@id='otp-boxes']",
            xpath_of_submit_button="//button[@id='verify-otp']",
            otp_source="static",
            otp_code="123456",
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        with pytest.raises(DastAuthError, match="username field not visible|OTP login failed"):
            login_with_otp_form(f"{base}/dashboard", auth, egress_proxy=proxy.url, timeout_seconds=8)
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_enable_assistive_login_surface_clicks_flutter_control(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit-level: enable_assistive_login_surface clicks flt-semantics-placeholder."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/flutter-login", wait_until="domcontentloaded")
                assert page.locator("#mobile").is_visible() is False
                clicked = enable_assistive_login_surface(page, timeout_ms=3_000)
                assert clicked is True
                page.locator("#mobile").wait_for(state="visible", timeout=3_000)
                assert page.locator(
                    'xpath=//*[@aria-label="Please enter your Mobile Number"]'
                ).is_visible()
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_enable_assistive_unlocks_invalid_bounding_box_a11y(monkeypatch: pytest.MonkeyPatch) -> None:
    """Off-viewport 1x1 Flutter placeholder must unlock via force/JS fallback (DOLH-5 round 2)."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/flutter-offbox", wait_until="domcontentloaded")
                assert page.locator("#mobile").count() == 1
                assert page.locator("#mobile").is_visible() is False
                box = page.locator("#enable-a11y").bounding_box()
                assert box is not None
                assert _bounding_box_actionable(box) is False
                clicked = enable_assistive_login_surface(page, timeout_ms=4_000)
                assert clicked is True
                page.locator("#mobile").wait_for(state="visible", timeout=3_000)
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_enable_assistive_clicks_allow_all_inside_iframe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow All in iframe dismisses overlay; main-frame Accept-all-terms trap must stay unclicked."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/flutter-iframe-consent", wait_until="domcontentloaded")
                page.wait_for_selector("iframe#cmp")
                assert page.locator("#overlay").count() == 1
                clicked = enable_assistive_login_surface(page, timeout_ms=5_000)
                assert clicked is True
                page.locator("#mobile").wait_for(state="visible", timeout=4_000)
                assert page.locator("#overlay").count() == 0
                assert page.evaluate("window.__termsTrapClicks") == 0
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_main_frame_accept_all_terms_is_not_consent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bare Accept-all-terms on the main frame must not be clicked as CMP."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/main-terms-only", wait_until="domcontentloaded")
                clicked = enable_assistive_login_surface(page, timeout_ms=4_000)
                assert clicked is True  # a11y still runs
                page.locator("#mobile").wait_for(state="visible", timeout=3_000)
                assert page.evaluate("window.__termsTrapClicks") == 0
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_establish_session_pins_auth_cdn_before_otp(monkeypatch: pytest.MonkeyPatch) -> None:
    """otp_form establish_session must call egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)."""
    calls: list[object] = []

    class _FakeEgress:
        def allow_hosts(self, hosts):
            calls.append(set(hosts))
            return list(hosts)

    monkeypatch.setattr(
        "helpers.agent.session_auth.login_with_otp_form",
        lambda *a, **k: CapturedSession(origin="https://app.example", cookie_header="sid=x", verified=False),
    )
    monkeypatch.setattr("helpers.agent.session_auth.verify_session", lambda *a, **k: None)
    auth = AuthRequirements(
        auth_type="otp_form",
        login_url="https://app.example/login",
        username="7011554991",
        xpath_of_username_field="//input",
        xpath_of_send_otp_button="//button",
        xpath_of_otp_field="//input",
        xpath_of_submit_button="//button",
        otp_source="static",
        otp_code="123456",
    )
    establish_session(
        "https://app.example/",
        auth,
        egress=_FakeEgress(),  # type: ignore[arg-type]
        egress_proxy="socks5://127.0.0.1:9",
        timeout_seconds=5,
    )
    assert calls and calls[0] == set(AUTH_LOGIN_CDN_HOSTS)


def test_establish_session_pins_auth_cdn_for_session_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """Session Import verify also pins AUTH_LOGIN_CDN_HOSTS (gstatic/consent during reload)."""
    calls: list[object] = []

    class _FakeEgress:
        def allow_hosts(self, hosts):
            calls.append(set(hosts))
            return list(hosts)

    monkeypatch.setattr(
        "helpers.agent.session_auth.session_from_import",
        lambda *a, **k: CapturedSession(
            origin="https://app.example",
            cookie_header="sid=x",
            local_storage={"flutter.LoggedIn": "true"},
            verified=False,
        ),
    )
    monkeypatch.setattr("helpers.agent.session_auth.verify_session", lambda *a, **k: None)
    auth = AuthRequirements(
        auth_type="session",
        session_cookie="sid=x",
        session_check_url="https://app.example/",
        logged_in_indicator="Welcome",
    )
    establish_session(
        "https://app.example/",
        auth,
        egress=_FakeEgress(),  # type: ignore[arg-type]
        egress_proxy="socks5://127.0.0.1:9",
        timeout_seconds=5,
    )
    assert calls and calls[0] == set(AUTH_LOGIN_CDN_HOSTS)


def test_page_has_logged_in_indicator_uses_inner_text_not_only_html() -> None:
    """Flutter Welcome can be absent from page.content() HTML but present in inner_text/a11y."""

    class _FakeLocator:
        def __init__(self, n: int) -> None:
            self._n = n

        def count(self) -> int:
            return self._n

    class _FakeA11y:
        def snapshot(self):
            return {"role": "WebArea", "name": "", "children": [{"role": "text", "name": "Welcome !"}]}

    class _FakePageHtmlOnlyMiss:
        def content(self) -> str:
            # Canvas shell — no Welcome string in HTML serialization.
            return "<html><body><canvas id='app'></canvas></body></html>"

        def inner_text(self, sel: str) -> str:
            if sel == "body":
                return "Chennai\nWelcome !\nEMI Calculator"
            return ""

        def get_by_text(self, text: str, exact: bool = False):
            return _FakeLocator(1 if "Welcome" in text else 0)

        @property
        def accessibility(self):
            return _FakeA11y()

    class _FakePageMissing:
        def content(self) -> str:
            return "<html><body><canvas></canvas></body></html>"

        def inner_text(self, sel: str) -> str:
            return "Please sign in"

        def get_by_text(self, text: str, exact: bool = False):
            return _FakeLocator(0)

        @property
        def accessibility(self):
            return type("A", (), {"snapshot": staticmethod(lambda: {"name": "Please sign in", "children": []})})()

    assert page_has_logged_in_indicator(_FakePageHtmlOnlyMiss(), "Welcome") is True
    assert page_has_logged_in_indicator(_FakePageMissing(), "Welcome") is False


def test_wait_for_otp_field_finds_flutter_semantics_group(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configured //input[OTP] xpath misses; Flutter role=group aria-label still resolves."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, _state, _cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(f"{base}/flutter-otp-semantics", wait_until="domcontentloaded")
                enable_assistive_login_surface(page, timeout_ms=3_000)
                page.locator("#mobile").fill("7011554991")
                page.locator("#send-otp").click()
                page.locator("#otp-group").wait_for(state="attached", timeout=5_000)
                assert page.locator("xpath=//input[contains(@aria-label,'OTP')]").count() == 0
                loc = _wait_for_otp_field(
                    page,
                    "//input[contains(@aria-label,'OTP') or contains(@placeholder,'OTP')]",
                    timeout_ms=5_000,
                )
                assert loc.first.get_attribute("aria-label") == "Please enter OTP"
                _fill_otp_or_pin(
                    page,
                    "//input[contains(@aria-label,'OTP')]",
                    "123456",
                    timeout_ms=5_000,
                )
                assert page.evaluate("window.__otpTyped") == "123456"
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_flutter_semantics_otp_login_with_input_xpath(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end: otp_form succeeds when OTP is a Flutter semantics group, not an <input>."""
    playwright = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    srv, port, state, valid_cookie, _bearer = _make_otp_server()
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/flutter-otp-semantics", f"{base}/dashboard"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"{base}/flutter-otp-semantics",
            username="7011554991",
            xpath_of_username_field='//*[@aria-label="Please enter your Mobile Number"]',
            xpath_of_send_otp_button="//button[@id='send-otp']",
            # Same shape as staging QA config — requires <input>, which Flutter does not emit.
            xpath_of_otp_field="//input[contains(@aria-label,'OTP') or contains(@placeholder,'OTP')]",
            xpath_of_submit_button="//button[@id='verify-otp']",
            otp_source="static",
            otp_code="123456",
            session_check_url=f"{base}/dashboard",
            logged_in_indicator="Welcome Authenticated User",
        )
        sess = login_with_otp_form(f"{base}/dashboard", auth, egress_proxy=proxy.url, timeout_seconds=30)
        assert state["otp_sent"] == 1
        assert valid_cookie in sess.cookie_header
        assert sess.local_storage.get("portal_token") == "jwt-from-flutter-sem"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_estimate_credits_avoids_otp_burn_and_reraises_auth_ssrf() -> None:
    """Estimate must verify session import, skip OTP burn for otp_form, and re-raise DastAuthError/DastSsrfError."""
    import inspect

    from helpers.agent import main as agent_main

    src = inspect.getsource(agent_main.DASTAgent.estimate_credits)
    assert 'auth_type == "otp_form"' in src
    assert 'auth_type in ("session", "password")' in src
    assert "establish_session(" in src
    assert "discover_authenticated_urls(" in src
    assert "except (DastAuthError, DastSsrfError):" in src


def test_error_scrubbing_handles_long_secrets_and_suppresses_cause() -> None:
    from helpers.agent.session_auth import _scrub_secrets, verify_session

    long_jwt = "Bearer " + ("a" * 260)
    raw = f"network failure with header {long_jwt} and storage_secret=topsecret_ls_99"
    scrubbed = _scrub_secrets(raw, long_jwt, "topsecret_ls_99")[:200]
    assert "aaaaaaa" not in scrubbed
    assert "topsecret_ls_99" not in scrubbed
    assert "[REDACTED]" in scrubbed

    class _FailingEgress:
        called = False

        def urlopen(self, _req, timeout=10):
            self.called = True
            raise RuntimeError(f"boom {long_jwt} and topsecret_ls_99 and bare_cookie_val_888")

    egress = _FailingEgress()
    sess = CapturedSession(
        origin="https://app.example.com",
        cookie_header="a=1; sid=bare_cookie_val_888",
        extra_headers={"Authorization": long_jwt},
        local_storage={"tok": "topsecret_ls_99"},
    )
    # Include logged_in_indicator so verify_session actually invokes _FailingEgress.urlopen()!
    auth = AuthRequirements(
        auth_type="session",
        auth_header_value=long_jwt,
        logged_in_indicator="Welcome",
    )
    with pytest.raises(DastAuthError) as exc_info:
        verify_session(sess, auth, "https://app.example.com/dashboard", egress=egress)  # type: ignore[arg-type]
    assert egress.called is True
    assert exc_info.value.__cause__ is None
    assert "aaaaaaa" not in str(exc_info.value)
    assert "topsecret_ls_99" not in str(exc_info.value)
    assert "bare_cookie_val_888" not in str(exc_info.value)


def test_captured_session_repr_and_nuclei_doc_scrubbing_and_yaml_fail_closed() -> None:
    from langchain_core.documents import Document

    sess = CapturedSession(
        origin="https://app.example.com",
        cookie_header="sid=super_secret_cookie_val",
        extra_headers={"Authorization": "Bearer jwt_secret_token_999"},
        local_storage={"token": "ls_secret_val_777"},
        session_storage={"skey": "ss_secret_val_888"},
    )
    # repr() must never expose any session secret (prevents LangSmith/traceback leakage)
    rep = repr(sess)
    for secret in ("super_secret_cookie_val", "jwt_secret_token_999", "ls_secret_val_777", "ss_secret_val_888"):
        assert secret not in rep

    # Nuclei -me document scrubbing must strip every secret before LLM prompts see it
    docs = [
        Document(
            page_content=(
                "GET /dashboard HTTP/1.1\n"
                "Cookie: sid=super_secret_cookie_val\n"
                "Authorization: Bearer jwt_secret_token_999\n"
                "localStorage token=ls_secret_val_777 skey=ss_secret_val_888\n"
                "<html>Dashboard</html>"
            ),
            metadata={"source": "req_jwt_secret_token_999.md"},
        )
    ]
    scrubbed = sess.scrub_documents(docs)
    assert len(scrubbed) == 1
    for secret in ("super_secret_cookie_val", "jwt_secret_token_999", "ls_secret_val_777", "ss_secret_val_888"):
        assert secret not in scrubbed[0].page_content
        assert secret not in str(scrubbed[0].metadata)
    assert "<html>Dashboard</html>" in scrubbed[0].page_content

    # materialize_session_template must fail closed on invalid or non-headless YAML
    with pytest.raises(ValueError, match="invalid YAML"):
        materialize_session_template(":::not:valid:yaml: [", sess)
    with pytest.raises(ValueError, match="non-headless"):
        materialize_session_template("id: x\nhttp:\n  - method: GET\n", sess)


def test_egress_redirect_handler_strips_auth_headers_on_origin_or_scheme_change() -> None:
    import urllib.request
    from helpers.net.egress import _SameOriginHeaderRedirectHandler

    handler = _SameOriginHeaderRedirectHandler()
    orig_req = urllib.request.Request(
        "https://app.example.com/start",
        headers={
            "Cookie": "sid=secret_cookie",
            "Authorization": "Bearer secret_jwt",
            "X-API-Key": "secret_key",
            "User-Agent": "TestUA",
        },
    )

    # Same-origin redirect keeps auth headers
    same = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://app.example.com:443/next")
    assert same is not None
    same_hdrs = {k.lower(): v for k, v in same.header_items()}
    assert same_hdrs.get("cookie") == "sid=secret_cookie"
    assert same_hdrs.get("authorization") == "Bearer secret_jwt"

    # HTTPS -> HTTP downgrade strips Cookie, Authorization, X-API-Key
    downgraded = handler.redirect_request(orig_req, None, 302, "Found", {}, "http://app.example.com/next")
    assert downgraded is not None
    down_hdrs = {k.lower(): v for k, v in downgraded.header_items()}
    assert "cookie" not in down_hdrs
    assert "authorization" not in down_hdrs
    assert "x-api-key" not in down_hdrs
    assert down_hdrs.get("user-agent") == "TestUA"

    # Cross-host redirect strips Cookie, Authorization, X-API-Key
    cross = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://other.example.com/next")
    assert cross is not None
    cross_hdrs = {k.lower(): v for k, v in cross.header_items()}
    assert "cookie" not in cross_hdrs
    assert "authorization" not in cross_hdrs
    assert "x-api-key" not in cross_hdrs


def test_totp_accepts_otpauth_uri_and_base32_padding() -> None:
    expected = generate_totp("JBSWY3DPEHPK3PXP", timestamp=1_700_000_000)
    assert generate_totp("JBSWY3DPEHPK3PXP====", timestamp=1_700_000_000) == expected
    assert generate_totp("jbsw-y3dp ehpk 3pxp==", timestamp=1_700_000_000) == expected
    assert (
        generate_totp(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            timestamp=1_700_000_000,
        )
        == expected
    )


def test_is_login_redirect_handles_flutter_hash_routes() -> None:
    from helpers.agent.session_auth import _is_login_redirect

    assert _is_login_redirect(
        "https://www.cholaone.com/",
        "https://www.cholaone.com/#/login",
        "https://www.cholaone.com/#/login",
    ) is True
    assert _is_login_redirect(
        "https://www.cholaone.com/#/dashboard",
        "https://www.cholaone.com/#/login",
        "https://www.cholaone.com/#/login",
    ) is True
    assert _is_login_redirect(
        "https://www.cholaone.com/#/dashboard",
        "https://www.cholaone.com/#/dashboard",
        "https://www.cholaone.com/#/login",
    ) is False
    assert _is_login_redirect(
        "https://www.cholaone.com/",
        "https://www.cholaone.com/#/home",
        "https://www.cholaone.com/#/login",
    ) is False


def test_page_has_logged_in_indicator_works_without_playwright_accessibility_api() -> None:
    from helpers.agent.session_auth import page_has_logged_in_indicator

    class _NoCount:
        def count(self) -> int:
            return 0

    class _FakePage158:
        """Simulates Playwright 1.58 where page.accessibility attribute does not exist."""

        def content(self) -> str:
            return "<html><body><flt-glass-pane></flt-glass-pane></body></html>"

        def inner_text(self, _sel: str) -> str:
            return ""

        def get_by_text(self, _needle: str, exact: bool = False) -> _NoCount:
            return _NoCount()

        def evaluate(self, _js: str) -> str:
            return "Welcome back, Ansh\nPay EMI"

    assert page_has_logged_in_indicator(_FakePage158(), "Welcome back") is True
    assert page_has_logged_in_indicator(_FakePage158(), "Missing Banner") is False


def test_egress_unpin_hosts_removes_only_extra_cdn_hosts() -> None:
    from helpers.net.address_rule import OperatorAllowlist
    from helpers.net.egress import AUTH_LOGIN_CDN_HOSTS, EgressRefused, ScanEgress

    def _resolve(host: str) -> list[str]:
        return ["93.184.216.34"] if host == "app.example.com" else ["93.184.216.35"]

    egress = ScanEgress(["https://app.example.com/"], rules=OperatorAllowlist(()), resolve=_resolve)
    added = egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)
    assert "www.gstatic.com" in added
    assert "fonts.googleapis.com" in added
    assert egress.addresses_for("www.gstatic.com") == ("93.184.216.35",)

    removed = egress.unpin_hosts(AUTH_LOGIN_CDN_HOSTS | {"app.example.com"})
    assert "www.gstatic.com" in removed
    assert "app.example.com" not in removed
    # Target host stays pinned; CDN host is now refused!
    assert egress.addresses_for("app.example.com") == ("93.184.216.34",)
    with pytest.raises(EgressRefused):
        egress.addresses_for("www.gstatic.com")


def test_mpin_wait_does_not_include_otp_fallbacks() -> None:
    from helpers.agent.session_auth import _otp_locator_candidates

    class _DummyPage:
        def __init__(self) -> None:
            self.seen: list[str] = []

        def locator(self, sel: str) -> str:
            self.seen.append(sel)
            return sel

    p_otp = _DummyPage()
    c_otp = _otp_locator_candidates(p_otp, "//input[@name='otp']", allow_otp_fallbacks=True)
    assert len(c_otp) > 1

    p_mpin = _DummyPage()
    c_mpin = _otp_locator_candidates(p_mpin, "//input[@name='mpin']", allow_otp_fallbacks=False)
    assert c_mpin == ["xpath=//input[@name='mpin']"]


def test_materialize_session_template_injects_into_all_headless_blocks() -> None:
    sess = CapturedSession(
        origin="https://app.example.com",
        cookie_header="sid=tok_multi_block_99",
        extra_headers={"Authorization": "Bearer jwt_multi_99"},
    )
    raw = (
        "id: multi\n"
        "info:\n  name: multi\n  author: t\n  severity: high\n"
        "headless:\n"
        "  - steps:\n"
        "      - action: navigate\n        args:\n          url: https://app.example.com/a\n"
        "  - steps:\n"
        "      - action: navigate\n        args:\n          url: https://app.example.com/b\n"
    )
    out = yaml.safe_load(materialize_session_template(raw, sess))
    assert len(out["headless"]) == 2
    for block in out["headless"]:
        keys = [s["args"]["key"] for s in block["steps"] if s.get("action") == "setheader"]
        assert "Cookie" in keys
        assert "Authorization" in keys


def test_native_crawler_filters_static_assets_and_keeps_start_url_fallback() -> None:
    from helpers.crawler.native_crawler import _is_static_asset_url, crawl
    from helpers.net.address_rule import OperatorAllowlist
    from helpers.net.egress import ScanEgress

    assert _is_static_asset_url("https://www.cholaone.com/favicon.png") is True
    assert _is_static_asset_url("https://www.cholaone.com/flutter.js") is True
    assert _is_static_asset_url("https://www.cholaone.com/manifest.json") is True
    assert _is_static_asset_url("https://www.cholaone.com/dashboard") is False

    class _FakeResp:
        def __init__(self, ct: str, body: bytes) -> None:
            self.headers = {"Content-Type": ct}
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _FakeEgress(ScanEgress):
        def __init__(self) -> None:
            super().__init__(
                ["https://spa.example.com/"],
                rules=OperatorAllowlist(()),
                resolve=lambda _h: ["93.184.216.34"],
            )

        def urlopen(self, req, timeout=15):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("/"):
                return _FakeResp(
                    "text/html",
                    b'<link href="/favicon.png"><script src="/flutter.js"></script><a href="/about">a</a>',
                )
            if url.endswith("/about"):
                return _FakeResp("text/html", b"<html>about</html>")
            return _FakeResp("application/octet-stream", b"bin")

    urls = crawl("https://spa.example.com/", max_urls=10, egress=_FakeEgress())
    assert urls == ["https://spa.example.com/", "https://spa.example.com/about"]


def test_authenticated_crawl_skips_login_and_signout_urls() -> None:
    """A cookie-bearing GET of the login or sign-out URL must not be sent.

    On a stateful portal that GET drops the page the login landed on, and the
    following request is HTTP 404.
    """
    from helpers.crawler.native_crawler import _authenticated_fetch_would_end_session, crawl
    from helpers.net.address_rule import OperatorAllowlist
    from helpers.net.egress import ScanEgress

    login = "https://bank.example/csr/mpts/auth/tokenlogin?0"
    app = "https://bank.example/csr/mpts/app/InstitutionSelection?1"
    signout = "https://bank.example/csr/mpts/app/InstitutionSelection?1-3.ILinkListener-signout"
    bookmark_login = "https://bank.example/csr/mpts/app/bookmarkable/com.epms.web.page.Login"
    assert _authenticated_fetch_would_end_session(login) is True
    assert _authenticated_fetch_would_end_session(signout) is True
    assert _authenticated_fetch_would_end_session(bookmark_login) is True
    assert _authenticated_fetch_would_end_session(app) is False

    fetched: list[str] = []

    class _FakeResp:
        headers = {"Content-Type": "text/html"}

        def read(self) -> bytes:
            return b'<a href="/csr/mpts/auth/tokenlogin?0">login</a>'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _FakeEgress(ScanEgress):
        def __init__(self) -> None:
            super().__init__(
                [app],
                rules=OperatorAllowlist(()),
                resolve=lambda _h: ["93.184.216.34"],
            )

        def urlopen(self, req, timeout=15):
            fetched.append(req.full_url)
            return _FakeResp()

    urls = crawl(
        app,
        max_urls=10,
        egress=_FakeEgress(),
        extra_headers={"Cookie": "JSESSIONID=session"},
        seed_urls=[login, signout, bookmark_login],
        skip_urls=[login],
    )
    assert urls == [app]
    assert fetched == [app]


def test_otp_challenge_store_lifecycle_atomic_consume_and_redelivery_guard() -> None:
    from helpers.agent.otp_challenge import OtpChallengeStore, mask_identifier

    assert mask_identifier("7011554991") == "***4991"
    assert mask_identifier("alice@example.com") == "a***@example.com"

    class _InMemCollection:
        def __init__(self) -> None:
            self.docs: dict[str, dict] = {}

        def create_index(self, *a, **kw) -> None:
            pass

        def insert_one(self, doc: dict) -> None:
            self.docs[doc["_id"]] = dict(doc)

        def find_one(self, query: dict, _proj=None):
            for doc in self.docs.values():
                if self._matches(doc, query):
                    return dict(doc)
            return None

        def update_many(self, query: dict, update: dict) -> None:
            for doc in self.docs.values():
                if self._matches(doc, query):
                    doc.update(update.get("$set", {}))

        def update_one(self, query: dict, update: dict):
            matched = 0
            for doc in self.docs.values():
                if self._matches(doc, query):
                    doc.update(update.get("$set", {}))
                    for k in update.get("$unset", {}):
                        doc.pop(k, None)
                    matched = 1
                    break

            class _Res:
                matched_count = matched

            return _Res()

        def find_one_and_update(self, query: dict, update: dict, **_kw):
            for doc in self.docs.values():
                if self._matches(doc, query):
                    before = dict(doc)
                    doc.update(update.get("$set", {}))
                    for k in update.get("$unset", {}):
                        doc.pop(k, None)
                    return before
            return None

        @staticmethod
        def _matches(doc: dict, query: dict) -> bool:
            for k, v in query.items():
                if isinstance(v, dict) and "$in" in v:
                    if doc.get(k) not in v["$in"]:
                        return False
                elif doc.get(k) != v:
                    return False
            return True

    col = _InMemCollection()
    store = OtpChallengeStore(collection=col)
    assert store.has_existing_challenge(42, "task-1") is False

    meta = store.create_challenge(42, 2, "task-1", "Enter OTP sent to ***4991", ttl_seconds=60)
    cid = meta["challenge_id"]
    assert store.has_existing_challenge(42, "task-1") is True

    # Simulate backend POST /otp setting status=submitted + otp_value
    col.docs[cid]["status"] = "submitted"
    col.docs[cid]["otp_value"] = "654321"

    got = store.wait_for_otp(cid, timeout_seconds=5, poll_interval=0.02)
    assert got == "654321"
    # Atomic consume MUST have wiped otp_value and marked consumed!
    assert col.docs[cid]["status"] == "consumed"
    assert "otp_value" not in col.docs[cid]

    # Timeout marks expired atomically
    meta2 = store.create_challenge(43, 2, "task-2", "Enter OTP", ttl_seconds=60)
    cid2 = meta2["challenge_id"]
    with pytest.raises(DastAuthError, match="timed out"):
        store.wait_for_otp(cid2, timeout_seconds=0.05, poll_interval=0.02)
    assert col.docs[cid2]["status"] == "expired"


def test_fill_username_resilient_passes_budget_ms_not_timeout_ms() -> None:
    from helpers.agent.session_auth import _fill_username_resilient

    events: list[str] = []

    class _FakeLoc:
        @property
        def first(self):
            return self

        def wait_for(self, state: str = "visible", timeout: int = 1000) -> None:
            events.append(f"wait:{state}")

        def bounding_box(self) -> dict[str, float]:
            return {"x": 10.0, "y": 10.0, "width": 120.0, "height": 32.0}

        def click(self, timeout: int = 1000, force: bool = False) -> None:
            events.append(f"click:{force}")

        def fill(self, val: str) -> None:
            events.append(f"fill:{val}")

    class _FakePage:
        def locator(self, _sel: str) -> _FakeLoc:
            return _FakeLoc()

    _fill_username_resilient(_FakePage(), "//input[@id='mobile']", "7011554991", timeout_ms=10_000)
    assert events == ["wait:visible", "click:False", "fill:7011554991"]


def test_page_has_logged_in_indicator_skips_missing_flutter_selectors_fast() -> None:
    from helpers.agent.session_auth import page_has_logged_in_indicator

    inner_text_calls: list[tuple[str, int | None]] = []

    class _Loc:
        def __init__(self, sel: str) -> None:
            self.sel = sel

        def count(self) -> int:
            return 1 if self.sel in ("body", "html") else 0

    class _NoCount:
        def count(self) -> int:
            return 0

    class _PlainHtmlPage:
        def content(self) -> str:
            return "<html><body>Login failed</body></html>"

        def locator(self, sel: str) -> _Loc:
            return _Loc(sel)

        def inner_text(self, sel: str, timeout: int | None = None) -> str:
            inner_text_calls.append((sel, timeout))
            return "Login failed"

        def get_by_text(self, _needle: str, exact: bool = False) -> _NoCount:
            return _NoCount()

        def evaluate(self, _js: str) -> str:
            return ""

    assert page_has_logged_in_indicator(_PlainHtmlPage(), "Welcome") is False
    # Absent Flutter selectors must be skipped without calling inner_text; present ones use 500ms timeout.
    assert inner_text_calls == [("body", 500), ("html", 500)]


def test_click_locator_resilient_bounds_timeouts_and_skips_detached() -> None:
    """Detached controls exit immediately; attached controls pass bounded timeouts to bounding_box & evaluate."""

    class _DetachedLoc:
        def count(self) -> int:
            return 0

        def bounding_box(self, timeout: int | None = None) -> dict[str, float]:
            raise AssertionError("must not wait on detached locator")

    assert _click_locator_resilient(_DetachedLoc(), budget_ms=10_000) is False

    seen_timeouts: dict[str, int | None] = {}

    class _BoundedLoc:
        def count(self) -> int:
            return 1

        def bounding_box(self, timeout: int | None = None) -> dict[str, float]:
            seen_timeouts["bounding_box"] = timeout
            return {"x": -1.0, "y": -1.0, "width": 1.0, "height": 1.0}

        def click(self, *args: object, **kwargs: object) -> None:
            raise TimeoutError("click failed")

        def evaluate(self, _script: str, timeout: int | None = None) -> None:
            seen_timeouts["evaluate"] = timeout

    assert _click_locator_resilient(_BoundedLoc(), budget_ms=10_000) is True
    assert seen_timeouts == {"bounding_box": 2_000, "evaluate": 2_000}


def test_otp_auto_submitted_detects_navigation_indicator_and_rejects_still_on_login() -> None:
    from helpers.agent.session_auth import _otp_auto_submitted

    class _FakeLoc:
        def __init__(self, n: int) -> None:
            self._n = n

        @property
        def first(self):
            return self

        def count(self) -> int:
            return self._n

    class _FakePage:
        def __init__(self, url: str, html: str, counts: dict[str, int]) -> None:
            self.url = url
            self._html = html
            self._counts = counts

        def content(self) -> str:
            return self._html

        def locator(self, sel: str) -> _FakeLoc:
            return _FakeLoc(self._counts.get(sel, 0))

        def inner_text(self, _sel: str, timeout: int | None = None) -> str:
            return self._html

        def get_by_text(self, _t: str, exact: bool = False) -> _FakeLoc:
            return _FakeLoc(0)

        def evaluate(self, _js: str) -> object:
            return {}

    class _FakeCtx:
        def __init__(self, cookies: list[dict[str, str]]) -> None:
            self._cookies = cookies

        def cookies(self, _origins: list[str]) -> list[dict[str, str]]:
            return self._cookies

    # Case 1: navigated off #/login to #/home after 6th digit (CholaOne auto-submit)
    p_nav = _FakePage("https://app.example.com/#/home", "<html>Dashboard</html>", {})
    assert _otp_auto_submitted(
        p_nav,
        _FakeCtx([]),
        origin="https://app.example.com",
        target_url="https://app.example.com/",
        login_url="https://app.example.com/#/login",
        pre_otp_url="https://app.example.com/#/login",
        indicator="Welcome",
        pre_cookies="",
        pre_ls={},
        pre_headers={},
        observed_auth_headers={},
        otp_xpath="//input[@id='otp']",
        submit_xpath="//button[@id='verify']",
    ) is True

    # Case 2: still on #/login with no state change and no indicator -> NOT auto-submitted
    p_stay = _FakePage("https://app.example.com/#/login", "<html>Enter OTP</html>", {"xpath=//input[@id='otp']": 1})
    assert _otp_auto_submitted(
        p_stay,
        _FakeCtx([]),
        origin="https://app.example.com",
        target_url="https://app.example.com/",
        login_url="https://app.example.com/#/login",
        pre_otp_url="https://app.example.com/#/login",
        indicator="Welcome",
        pre_cookies="",
        pre_ls={},
        pre_headers={},
        observed_auth_headers={},
        otp_xpath="//input[@id='otp']",
        submit_xpath="//button[@id='verify']",
    ) is False


def test_otp_login_auto_submit_detaches_verify_button_and_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Playwright: typing the 6th OTP digit auto-submits and detaches Verify (CholaOne flow)."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            html = """<!doctype html><html><body>
            <div id="app">
              <input id="mobile" aria-label="Mobile" />
              <button id="send" onclick="showOtp()">Get OTP</button>
              <div id="otp-wrap" style="display:none">
                <input id="otp" aria-label="Enter OTP" />
                <button id="verify" role="button">Verify</button>
              </div>
            </div>
            <script>
              function showOtp() {
                document.getElementById('otp-wrap').style.display = 'block';
                document.getElementById('otp').addEventListener('input', function(e) {
                  if (e.target.value === '202089') {
                    // Auto-submit on 6th digit: remove Verify immediately and switch to dashboard!
                    document.cookie = 'chola_sid=auto_ok_999; path=/';
                    window.localStorage.setItem('flutter.token', 'tok_auto_999');
                    window.location.hash = '#/home';
                    document.getElementById('app').innerHTML = '<h1>Welcome Customer</h1>';
                  }
                });
              }
            </script></body></html>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//*[@role='button' and contains(., 'Verify')]",
            otp_source="static",
            otp_code="202089",
            logged_in_indicator="Welcome Customer",
        )
        session = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert "chola_sid=auto_ok_999" in session.cookie_header
        assert session.local_storage.get("flutter.token") == "tok_auto_999"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_otp_login_missing_verify_without_auto_submit_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Negative control: if Verify is missing and form did NOT auto-submit, raise DastAuthError."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            html = """<!doctype html><html><body>
              <input id="mobile" />
              <button id="send" onclick="document.getElementById('otp').style.display='block'">Get OTP</button>
              <input id="otp" style="display:none" />
            </body></html>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//*[@role='button' and contains(., 'Verify')]",
            otp_source="static",
            otp_code="202089",
            logged_in_indicator="Welcome Customer",
        )
        with pytest.raises(DastAuthError):
            login_with_otp_form(
                f"http://127.0.0.1:{port}/",
                auth,
                egress_proxy=proxy.url,
                timeout_seconds=10,
            )
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_otp_diag_summary_scrubs_secrets() -> None:
    """Diagnostic summary must never leak submitted OTP codes or bearer tokens."""
    from helpers.agent.session_auth import _otp_diag_summary

    class _FakePage:
        url = "https://www.cholaone.com/#/otp?otp=898596"

        def locator(self, _sel: str) -> object:
            class _L:
                first = None

                def count(self) -> int:
                    return 0

            loc = _L()
            loc.first = loc
            return loc

        def evaluate(self, _js: str) -> list[str]:
            return ["Invalid OTP 898596", "Bearer super-secret-jwt", "OK"]

    summary = _otp_diag_summary(
        _FakePage(),
        otp_xpath="//input[@id='otp']",
        submit_xpath="//button[@id='verify']",
        secrets=["898596", "Bearer super-secret-jwt"],
    )
    assert "898596" not in summary
    assert "super-secret-jwt" not in summary
    assert "OK" in summary


def test_otp_login_async_auto_submit_with_loading_modal_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Playwright: CholaOne-style async auto-submit detaches Verify for 1.5s while verifying."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    import time as _time

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            html = """<!doctype html><html><body>
            <div id="app">
              <input id="mobile" aria-label="Mobile" />
              <button id="send" onclick="showOtp()">Get OTP</button>
              <div id="otp-wrap" style="display:none">
                <input id="otp" aria-label="Enter OTP" />
                <button id="verify" role="button">Verify</button>
              </div>
            </div>
            <script>
              function showOtp() {
                window.location.hash = '#/otp';
                document.getElementById('otp-wrap').style.display = 'block';
                document.getElementById('otp').addEventListener('input', function(e) {
                  if (e.target.value === '654321') {
                    // Immediately unmount Verify and show "Verifying OTP..." modal (CholaOne behavior)
                    const v = document.getElementById('verify');
                    if (v) v.remove();
                    const modal = document.createElement('div');
                    modal.setAttribute('role', 'dialog');
                    modal.textContent = 'Verifying OTP...';
                    document.body.appendChild(modal);
                    // Complete async /auth/login -> /userCheck -> /dashboard after 1.5s
                    setTimeout(function() {
                      modal.remove();
                      document.cookie = 'chola_sid=async_ok_777; path=/';
                      window.localStorage.setItem('flutter.LoggedIn', 'true');
                      window.location.hash = '#/dashboard';
                      document.getElementById('app').innerHTML = '<h1>Welcome Customer</h1>';
                    }, 1500);
                  }
                });
              }
            </script></body></html>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//*[@role='button' and contains(., 'Verify')]",
            otp_source="static",
            otp_code="654321",
            logged_in_indicator="Welcome Customer",
        )
        t0 = _time.monotonic()
        session = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        elapsed = _time.monotonic() - t0
        assert "chola_sid=async_ok_777" in session.cookie_header
        assert session.local_storage.get("flutter.LoggedIn") == "true"
        # Must NOT burn 20s waiting on the detached Verify button!
        assert elapsed < 10.0, f"Async auto-submit took too long: {elapsed:.1f}s"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_otp_login_async_auto_submit_rejected_retries_attempt_2(monkeypatch: pytest.MonkeyPatch) -> None:
    """Playwright: interactive Attempt 1 rejected on auto-submit with error modal retries Attempt 2 cleanly."""
    playwright = pytest.importorskip("playwright.sync_api")
    if not _chromium_available(playwright, monkeypatch):
        pytest.skip("Playwright Chromium browser binary unavailable in this environment")

    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            html = """<!doctype html><html><body>
            <div id="app">
              <input id="mobile" aria-label="Mobile" />
              <button id="send" onclick="showOtp()">Get OTP</button>
              <div id="otp-wrap" style="display:none">
                <input id="otp" aria-label="Enter OTP" />
                <button id="verify" role="button">Verify</button>
              </div>
            </div>
            <script>
              function showOtp() {
                window.location.hash = '#/otp';
                document.getElementById('otp-wrap').style.display = 'block';
                document.getElementById('otp').addEventListener('input', function(e) {
                  const val = e.target.value;
                  if (val.length !== 6) return;
                  const v = document.getElementById('verify');
                  if (v) v.style.display = 'none';
                  if (val === '111111') {
                    // Reject Attempt 1 and show error modal while Verify stays hidden
                    const modal = document.createElement('div');
                    modal.id = 'err-modal';
                    modal.setAttribute('role', 'dialog');
                    modal.innerHTML = '<span>Invalid OTP</span><button id="err-ok" role="button">OK</button>';
                    document.body.appendChild(modal);
                    document.getElementById('err-ok').addEventListener('click', function() {
                      modal.remove();
                      document.getElementById('otp').value = '';
                      if (v) v.style.display = 'inline-block';
                    });
                  } else if (val === '222222') {
                    setTimeout(function() {
                      document.cookie = 'chola_sid=retry_ok_888; path=/';
                      window.localStorage.setItem('flutter.LoggedIn', 'true');
                      window.location.hash = '#/dashboard';
                      document.getElementById('app').innerHTML = '<h1>Welcome Customer</h1>';
                    }, 600);
                  }
                });
              }
            </script></body></html>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _FakeOtpStore:
        def __init__(self) -> None:
            self.attempts: list[int] = []
            self.results: list[tuple[str, str, str]] = []
            self._codes = ["111111", "222222"]

        def has_existing_challenge(self, scan_id: object, task_id: object) -> bool:
            return False

        def create_challenge(self, **kwargs: object) -> dict[str, object]:
            att = int(kwargs.get("attempt", 1))
            self.attempts.append(att)
            return {
                "challenge_id": f"chg-{att}",
                "status": "pending",
                "attempt": att,
                "max_attempts": int(kwargs.get("max_attempts", 2)),
                "prompt_hint": str(kwargs.get("prompt_hint", "")),
            }

        def wait_for_otp(self, challenge_id: str, **kwargs: object) -> str:
            idx = 0 if challenge_id == "chg-1" else 1
            return self._codes[idx]

        def mark_result(self, challenge_id: str, status: str, reason: str = "") -> None:
            self.results.append((challenge_id, status, reason))

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    store = _FakeOtpStore()
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//*[@role='button' and contains(., 'Verify')]",
            otp_source="interactive",
            logged_in_indicator="Welcome Customer",
        )
        session = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=5,
            otp_store=store,
            scan_id=999,
            team_id=2,
            task_id="task-retry-test",
            interactive_timeout_seconds=15,
        )
        assert store.attempts == [1, 2]
        assert ("chg-1", "failed", "OTP not accepted") in store.results
        assert "chola_sid=retry_ok_888" in session.cookie_header
        assert session.local_storage.get("flutter.LoggedIn") == "true"
        assert (session.post_login_url or "").endswith("/#/dashboard")
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_select_session_check_url_prefers_post_login_for_spa_root():
    """Root/shell target URLs verify against captured post_login_url; explicit check_url & subpages win."""
    from helpers.agent.session_auth import _select_session_check_url

    base_auth = AuthRequirements(
        auth_type="otp_form",
        login_url="https://www.cholaone.com/#/login",
        logged_in_indicator="Welcome",
    )
    sess = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        post_login_url="https://www.cholaone.com/#/dashboard",
    )
    # Bare root target falls through to post_login_url so splash '/' -> '/#/login' doesn't false-fail
    assert _select_session_check_url("https://www.cholaone.com/", base_auth, sess) == "https://www.cholaone.com/#/dashboard"

    # Explicit session_check_url ALWAYS takes precedence
    explicit_auth = base_auth.model_copy(update={"session_check_url": "https://www.cholaone.com/#/my-loans"})
    assert _select_session_check_url("https://www.cholaone.com/", explicit_auth, sess) == "https://www.cholaone.com/#/my-loans"

    # Non-root subpath shell + hash-route child also promotes to post_login_url
    sub_sess = CapturedSession(
        origin="https://app.example.com",
        local_storage={"tok": "1"},
        post_login_url="https://app.example.com/portal/#/dashboard",
    )
    assert _select_session_check_url("https://app.example.com/portal/", base_auth, sub_sess) == "https://app.example.com/portal/#/dashboard"

    # Specific protected subpage target is NEVER silently bypassed in favour of a different post_login_url
    protected_sess = CapturedSession(
        origin="https://app.example.com",
        local_storage={"tok": "1"},
        post_login_url="https://app.example.com/home",
    )
    assert _select_session_check_url("https://app.example.com/admin", base_auth, protected_sess) == "https://app.example.com/admin"

    # Query-routed protected target is NEVER silently bypassed
    assert _select_session_check_url("https://www.cholaone.com/?page=admin", base_auth, sess) == "https://www.cholaone.com/?page=admin"

    # HTTP -> HTTPS upgrade during login still promotes post_login_url
    assert _select_session_check_url("http://www.cholaone.com/", base_auth, sess) == "https://www.cholaone.com/#/dashboard"

    # Cross-origin or login-page post_login_url is rejected
    xorig = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"tok": "1"},
        post_login_url="https://evil.example.com/#/dashboard",
    )
    assert _select_session_check_url("https://www.cholaone.com/", base_auth, xorig) == "https://www.cholaone.com/"

    on_login = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"tok": "1"},
        post_login_url="https://www.cholaone.com/#/login",
    )
    assert _select_session_check_url("https://www.cholaone.com/", base_auth, on_login) == "https://www.cholaone.com/"


def test_storage_state_init_js_and_url_redaction():
    """localStorage uses native storage_state; sessionStorage uses origin+route-guarded init script;
    IPv6 & HTTP->HTTPS upgrades are handled cleanly; URLs/repr never leak query or fragment tokens."""
    from helpers.agent.session_auth import (
        _origin_init_storage_js,
        _playwright_storage_state,
        _sanitize_url_for_log,
    )

    empty = CapturedSession(origin="https://www.cholaone.com")
    assert _playwright_storage_state(empty) is None
    assert _origin_init_storage_js(empty) == ""

    # localStorage goes to native storage_state (never shipped to third-party iframe JS contexts)
    ls_only = CapturedSession(
        origin="https://www.cholaone.com:443",
        local_storage={"flutter.LoggedIn": "true"},
    )
    state = _playwright_storage_state(ls_only)
    assert state == {
        "cookies": [],
        "origins": [
            {
                "origin": "https://www.cholaone.com",
                "localStorage": [{"name": "flutter.LoggedIn", "value": "true"}],
            }
        ],
    }
    assert _origin_init_storage_js(ls_only) == ""

    # HTTP origin allows HTTPS upgrade; HTTPS never downgrades to HTTP
    http_sess = CapturedSession(origin="http://app.example.com", local_storage={"k": "v"})
    http_origins = [o["origin"] for o in _playwright_storage_state(http_sess)["origins"]]
    assert http_origins == ["http://app.example.com", "https://app.example.com"]

    # IPv6 literal hosts stay bracketed
    v6_sess = CapturedSession(
        origin="http://[::1]:8080",
        local_storage={"k": "v"},
        session_storage={"sid": "abc"},
    )
    assert _playwright_storage_state(v6_sess)["origins"][0]["origin"] == "http://[::1]:8080"
    v6_js = _origin_init_storage_js(v6_sess)
    assert '"http://[::1]:8080"' in v6_js
    assert "sessionStorage.setItem" in v6_js
    assert "localStorage.setItem" not in v6_js
    assert "login|signin|sign-in|otp" in v6_js

    # URL sanitization & repr hide query and fragment secrets
    assert _sanitize_url_for_log("https://app.example.com/#/dashboard?token=SECRET123") == "https://app.example.com/#/dashboard"
    assert _sanitize_url_for_log("https://app.example.com/#access_token=SECRET123") == "https://app.example.com/"
    assert _sanitize_url_for_log("https://app.example.com/cb?code=SECRET123") == "https://app.example.com/cb"
    s = CapturedSession(
        origin="https://app.example.com",
        verify_url="https://app.example.com/#/dashboard?token=SECRET_VERIFY",
        post_login_url="https://app.example.com/#/dashboard?token=SECRET_POST",
    )
    assert "SECRET_VERIFY" not in repr(s)
    assert "SECRET_POST" not in repr(s)
    # Hash route wins over the /login shell path, so /login#/dashboard still seeds sessionStorage.
    hash_sess = CapturedSession(
        origin="https://www.cholaone.com",
        session_storage={"bff_csrf": "csrf-1"},
    )
    hash_js = _origin_init_storage_js(hash_sess)
    assert "hash.startsWith('#/')" in hash_js
    assert "hashRoute" in hash_js


def test_merge_refreshed_storage_keeps_one_shot_flutter_flags() -> None:
    """Verify-browser intro/consent flags must not replace the login-time values."""
    from helpers.agent.session_auth import _merge_refreshed_storage

    dest = {
        "flutter.csrfToken": "old-csrf",
        "flutter.user_seen_intro": "false",
        "flutter.LoggedIn": "true",
        "chola_active_tab": "tab-a",
    }
    _merge_refreshed_storage(
        dest,
        {
            "flutter.csrfToken": "new-csrf",
            "flutter.user_seen_intro": "true",
            "flutter.LoggedIn": "true",
            "flutter.userDeviceId": "device-from-verify",
            "consent_category_map_abc": "all",
            "chola_active_tab": "tab-b",
            "flutter.authToken": "rotated-token",
        },
    )
    assert dest["flutter.csrfToken"] == "new-csrf"
    assert dest["flutter.authToken"] == "rotated-token"
    assert dest["flutter.LoggedIn"] == "true"
    assert dest["flutter.user_seen_intro"] == "false"
    assert "flutter.userDeviceId" not in dest
    assert "consent_category_map_abc" not in dest
    assert dest["chola_active_tab"] == "tab-a"


def test_expired_storage_logout_clear_fails_fast_and_json_verify_still_discovers_links(monkeypatch):
    """Playwright E2E:
    1) Expired localStorage that triggers localStorage.clear() + redirect to /login fails fast
       with DastAuthError (never re-injected into a redirect loop).
    2) When verify_url is a JSON API endpoint (/api/me), discover_authenticated_urls falls back
       to target_url and discovers HTML links.
    """
    pytest.importorskip("playwright.sync_api")
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from helpers.agent.session_auth import _verify_session_browser, discover_authenticated_urls

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/me":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user":"alice","status":"ok"}')
                return
            if self.path == "/login":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                # If localStorage were mistakenly re-injected on /login, this would bounce back to /dashboard!
                self.wfile.write(b"""<!doctype html><html><body><script>
                  if (localStorage.getItem('tok')) { window.location.href = '/dashboard'; }
                </script><h1>Sign In</h1></body></html>""")
                return
            if self.path == "/dashboard":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                # App detects expired token, clears storage, redirects to /login
                self.wfile.write(b"""<!doctype html><html><body><script>
                  if (localStorage.getItem('tok') === 'expired') {
                    localStorage.clear();
                    window.location.href = '/login';
                  }
                </script><h1>Dashboard</h1></body></html>""")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<!doctype html><html><body><a href="/reports">Reports</a></body></html>')

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        expired_sess = CapturedSession(
            origin=f"http://127.0.0.1:{port}",
            local_storage={"tok": "expired"},
        )
        with pytest.raises(DastAuthError, match="redirected to login"):
            _verify_session_browser(
                expired_sess,
                f"http://127.0.0.1:{port}/dashboard",
                f"http://127.0.0.1:{port}/login",
                "Welcome",
                egress_proxy=proxy.url,
                timeout_seconds=10,
            )

        json_sess = CapturedSession(
            origin=f"http://127.0.0.1:{port}",
            cookie_header="sid=ok",
            verify_url=f"http://127.0.0.1:{port}/api/me",
        )
        urls = discover_authenticated_urls(
            f"http://127.0.0.1:{port}/",
            json_sess,
            egress_proxy=proxy.url,
            timeout_seconds=10,
        )
        assert f"http://127.0.0.1:{port}/reports" in urls
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_establish_session_verifies_spa_whose_root_always_redirects_to_login(monkeypatch):
    """Playwright E2E: SPA where '/' unconditionally redirects to '/#/login' (like Flutter CholaOne)
    still verifies cleanly via captured post_login_url + native storage_state pre-boot seeding,
    and discover_authenticated_urls seeds from the verified authenticated route.
    """
    pytest.importorskip("playwright.sync_api")
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from helpers.agent.session_auth import discover_authenticated_urls, establish_session

    html = """<!doctype html>
<html><body>
<div id="app"></div>
<script>
const app = document.getElementById('app');
function render() {
  const hash = window.location.hash || '';
  if (!hash || hash === '#' || hash === '#/') {
    // Mimics Flutter CholaOne performNavigationForWeb: root '/' ALWAYS redirects to '/#/login'
    window.location.hash = '#/login';
    return;
  }
  if (hash === '#/dashboard') {
    // Synchronous boot-time storage check (fails if storage_state didn't seed pre-boot)
    if (window.localStorage.getItem('flutter.LoggedIn') !== 'true') {
      window.location.hash = '#/login';
      return;
    }
    app.innerHTML = '<h1>Welcome Customer</h1><a href="/loans">My Loans</a><a href="/profile">Profile</a>';
    return;
  }
  app.innerHTML = `
    <input id="mobile" type="tel" />
    <button id="send" type="button">Get OTP</button>
    <div id="otp-wrap" style="display:none">
      <input id="otp" maxlength="6" />
      <div id="verify" role="button">Verify</div>
    </div>`;
  document.getElementById('send').onclick = () => {
    document.getElementById('otp-wrap').style.display = 'block';
  };
  document.getElementById('otp').oninput = (e) => {
    if (e.target.value === '654321') {
      document.cookie = 'chola_sid=spa_verify_ok; path=/';
      window.localStorage.setItem('flutter.LoggedIn', 'true');
      window.localStorage.setItem('chola_active_tab', 'tab-01');
      window.location.hash = '#/dashboard';
      render();
    }
  };
}
window.addEventListener('hashchange', render);
render();
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//*[@role='button' and contains(., 'Verify')]",
            otp_source="static",
            otp_code="654321",
            logged_in_indicator="Welcome Customer",
            # Explicitly omitted: must verify via post_login_url instead of root '/'
            session_check_url=None,
        )
        session = establish_session(
            f"http://127.0.0.1:{port}/",
            auth,
            egress=egress,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert session is not None
        assert session.verified is True
        assert (session.post_login_url or "").endswith("/#/dashboard")
        assert (session.verify_url or "").endswith("/#/dashboard")

        urls = discover_authenticated_urls(
            f"http://127.0.0.1:{port}/",
            session,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert f"http://127.0.0.1:{port}/loans" in urls
        assert f"http://127.0.0.1:{port}/profile" in urls
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_c1_verify_session_browser_retriggers_flutter_a11y_and_honors_full_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """C1 Playwright E2E: delayed Flutter CanvasKit boot (>3s) mounts flt-semantics-placeholder
    after initial check; _verify_session_browser periodically re-invokes enable_assistive_login_surface
    and activates a11y via JS el.click() without capping poll budget at 12s."""
    pytest.importorskip("playwright.sync_api")
    import inspect
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from helpers.agent.session_auth import _verify_session_browser

    # Ensure poll deadline honors full timeout_ms (no 12s ceiling)
    src = inspect.getsource(_verify_session_browser)
    assert "min(timeout_ms / 1000.0, 12.0)" not in src

    html = """<!doctype html>
<html><body>
<div id="root">Loading CanvasKit...</div>
<script>
// Simulate Flutter CanvasKit taking 3.5s to mount its 1x1 off-screen semantics placeholder.
setTimeout(() => {
  const ph = document.createElement('flt-semantics-placeholder');
  ph.setAttribute('role', 'button');
  ph.setAttribute('aria-label', 'Enable accessibility');
  ph.style.cssText = 'position:fixed;left:-1px;top:-1px;width:1px;height:1px;';
  ph.addEventListener('click', () => {
    ph.remove();
    const sem = document.createElement('flt-semantics');
    sem.setAttribute('aria-label', 'Welcome Customer Dashboard');
    document.body.appendChild(sem);
  });
  document.body.appendChild(ph);
}, 3500);
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        sess = CapturedSession(
            origin=f"http://127.0.0.1:{port}",
            local_storage={"flutter.LoggedIn": "true"},
        )
        _verify_session_browser(
            sess,
            f"http://127.0.0.1:{port}/#/dashboard",
            f"http://127.0.0.1:{port}/#/login",
            "Welcome Customer",
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_c2_post_otp_slow_hydration_captures_dashboard_and_storage(monkeypatch: pytest.MonkeyPatch) -> None:
    """C2 Playwright E2E: slow post-OTP hydration (2.5s async /verify_otp + /session/init)
    finishes writing storage and navigating to /#/dashboard before login_with_otp_form captures state."""
    pytest.importorskip("playwright.sync_api")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    html = """<!doctype html>
<html><body>
<div id="app"></div>
<script>
const app = document.getElementById('app');
function render() {
  if (window.location.hash === '#/dashboard') {
    app.innerHTML = '<h1>Welcome Hydrated User</h1>';
    return;
  }
  app.innerHTML = `
    <input id="mobile" type="tel" />
    <button id="send" type="button">Send OTP</button>
    <div id="otp-wrap" style="display:none">
      <input id="otp" maxlength="6" />
      <button id="verify" type="button">Verify</button>
    </div>`;
  document.getElementById('send').onclick = () => {
    document.getElementById('otp-wrap').style.display = 'block';
  };
  document.getElementById('verify').onclick = () => {
    document.getElementById('verify').remove();
    // Simulate slow /verify_otp + /bff_api/session/init (~2.5s) before setting storage & hash
    setTimeout(() => {
      document.cookie = 'chola_sid=hydrated_cookie_99; path=/';
      window.localStorage.setItem('flutter.LoggedIn', 'true');
      window.sessionStorage.setItem('bff_token', 'sess_tok_hydrated');
      window.location.hash = '#/dashboard';
      render();
    }, 2500);
  };
}
window.addEventListener('hashchange', render);
render();
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//button[@id='verify']",
            otp_source="static",
            otp_code="123456",
            logged_in_indicator="Welcome Hydrated User",
        )
        sess = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert (sess.post_login_url or "").endswith("/#/dashboard")
        assert sess.local_storage.get("flutter.LoggedIn") == "true"
        assert sess.session_storage.get("bff_token") == "sess_tok_hydrated"
        assert "chola_sid=hydrated_cookie_99" in sess.cookie_header
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_c3_single_tab_lock_stripped_and_verify_refreshes_rotated_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    """C3 Unit + Playwright E2E:
    1) Ephemeral single-tab coordination keys (chola_active_tab, chola_tab_replaced, case-insensitive)
       are omitted from _playwright_storage_state, _origin_init_storage_js, and storage_init_js.
    2) _verify_session_browser avoids single-tab kickout and merges refreshed localStorage,
       sessionStorage, and same-origin rotated Authorization header back onto session."""
    pytest.importorskip("playwright.sync_api")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from helpers.agent.session_auth import (
        _origin_init_storage_js,
        _playwright_storage_state,
        _verify_session_browser,
    )

    unit_sess = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={
            "flutter.LoggedIn": "true",
            "chola_active_tab": "old-tab-123",
            "CHOLA_TAB_REPLACED": "true",
        },
        session_storage={
            "csrf_tok": "abc",
            "Chola_Active_Tab": "tab-999",
        },
    )
    st = _playwright_storage_state(unit_sess)
    assert st is not None
    ls_names = {item["name"] for item in st["origins"][0]["localStorage"]}
    assert ls_names == {"flutter.LoggedIn"}
    ss_js = _origin_init_storage_js(unit_sess)
    assert "csrf_tok" in ss_js
    assert "Chola_Active_Tab" not in ss_js
    full_js = unit_sess.storage_init_js()
    assert "flutter.LoggedIn" in full_js
    assert "chola_active_tab" not in full_js.lower()
    assert "chola_tab_replaced" not in full_js.lower()

    html = """<!doctype html>
<html><body>
<div id="app">Booting...</div>
<script>
// Kick out if stale single-tab lock key was mistakenly seeded into this fresh browser!
if (localStorage.getItem('chola_active_tab') || localStorage.getItem('chola_tab_replaced')) {
  window.location.href = '/#/login';
} else {
  // Simulate /bff_api/session/init rotating tokens and sending a fresh same-origin Authorization header
  fetch('/bff_api/session/init', {
    headers: { 'Authorization': 'Bearer rotated_same_origin_jwt_v2' }
  }).then(() => {
    localStorage.setItem('flutter.authToken', 'rotated_ls_token_v2');
    localStorage.setItem('chola_active_tab', 'verify-browser-tab');
    sessionStorage.setItem('bff_csrf', 'rotated_ss_csrf_v2');
    document.getElementById('app').innerHTML = '<h1>Welcome Rotated Session</h1>';
  });
}
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/bff_api/session/init":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        sess = CapturedSession(
            origin=f"http://127.0.0.1:{port}",
            local_storage={
                "flutter.LoggedIn": "true",
                "flutter.authToken": "old_ls_token_v1",
                "chola_active_tab": "browser-1-lock",
                "chola_tab_replaced": "1",
            },
            session_storage={"bff_csrf": "old_ss_csrf_v1"},
            extra_headers={"Authorization": "Bearer old_jwt_v1"},
        )
        _verify_session_browser(
            sess,
            f"http://127.0.0.1:{port}/#/dashboard",
            f"http://127.0.0.1:{port}/#/login",
            "Welcome Rotated Session",
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert sess.local_storage.get("flutter.authToken") == "rotated_ls_token_v2"
        assert sess.session_storage.get("bff_csrf") == "rotated_ss_csrf_v2"
        assert sess.extra_headers.get("Authorization") == "Bearer rotated_same_origin_jwt_v2"
        # Newly created verify-browser tab lock must NOT overwrite/contaminate seedable storage
        assert sess.local_storage.get("chola_active_tab") != "verify-browser-tab"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_c4_discover_authenticated_urls_preserves_hash_routes_and_seeds_canvaskit_spa(monkeypatch: pytest.MonkeyPatch) -> None:
    """C4 Playwright E2E:
    1) Flutter CanvasKit SPA with ZERO <a> tags still returns sanitized post_login_url (#/dashboard).
    2) Safe hash routes (#/loans, #/profile?token=SECRET -> #/profile) are preserved while
       OAuth token fragments (#access_token=LEAK) and non-route anchors (#section) are stripped.
    3) JSON verify_url (/api/me) and login URLs are never injected as HTML seeds."""
    pytest.importorskip("playwright.sync_api")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from helpers.agent.session_auth import discover_authenticated_urls

    mode = {"page": "canvaskit"}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/me":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user":"alice"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if mode["page"] == "canvaskit":
                # Zero <a> or <form> tags — pure canvas SPA
                self.wfile.write(b"<!doctype html><html><body><canvas id='flt'></canvas></body></html>")
            else:
                self.wfile.write(
                    b"""<!doctype html><html><body>
                    <a href="#/loans">Loans</a>
                    <a href="#/profile?token=SECRET_FRAG_TOKEN">Profile</a>
                    <a href="#access_token=LEAKED_OAUTH">Bad Fragment</a>
                    <a href="#section-top">Anchor</a>
                    </body></html>"""
                )

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    base = f"http://127.0.0.1:{port}"
    try:
        # 1) Pure CanvasKit SPA with 0 links -> must still return sanitized post_login_url!
        canvas_sess = CapturedSession(
            origin=base,
            cookie_header="sid=ok",
            post_login_url=f"{base}/#/dashboard?jwt=SECRET_QUERY",
            verify_url=f"{base}/api/me",
        )
        urls_canvas = discover_authenticated_urls(f"{base}/", canvas_sess, egress_proxy=proxy.url, timeout_seconds=10)
        assert f"{base}/#/dashboard" in urls_canvas
        assert all("SECRET_QUERY" not in u for u in urls_canvas)
        assert f"{base}/api/me" not in urls_canvas

        # 2) SPA with hash links -> safe hash routes preserved, token/anchor fragments stripped
        mode["page"] = "hash_links"
        hash_sess = CapturedSession(
            origin=base,
            cookie_header="sid=ok",
            post_login_url=f"{base}/#/dashboard",
            verify_url=f"{base}/#/home",
        )
        urls_hash = discover_authenticated_urls(f"{base}/", hash_sess, egress_proxy=proxy.url, timeout_seconds=10)
        assert f"{base}/#/dashboard" in urls_hash
        assert f"{base}/#/home" in urls_hash
        assert f"{base}/#/loans" in urls_hash
        assert f"{base}/#/profile" in urls_hash
        assert all("SECRET_FRAG_TOKEN" not in u for u in urls_hash)
        assert all("LEAKED_OAUTH" not in u for u in urls_hash)
        assert all("#section-top" not in u for u in urls_hash)
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_c5_nuclei_template_storage_seed_path_a11y_click_and_case_insensitive_headers() -> None:
    """C5 + D3 Unit:
    1) Storage injection navigates to lightweight same-origin /robots.txt (NOT about:blank, which
       Nuclei v3.4.x rejects with -32000 Cannot navigate to invalid URL /about:blank) -> waitload ->
       script (no single-tab lock keys) -> target_url -> waitload so Chromium loads SPA from frame 0.
    2) Targeting /robots.txt itself switches seed path to /favicon.ico so target_url still reloads.
    3) extract_html=True runs a safe flt-semantics-placeholder click script right before extract_html.
    4) materialize_session_template checks headers case-insensitively and preserves all security invariants."""
    sess = CapturedSession(
        origin="https://www.cholaone.com",
        cookie_header="chola_sid=secret_cookie_123",
        extra_headers={"Authorization": "Bearer secret_jwt_456"},
        local_storage={
            "flutter.LoggedIn": "true",
            "chola_active_tab": "stale_tab_lock",
            "chola_tab_replaced": "true",
        },
    )
    tpl = build_session_nuclei_template(
        sess,
        "https://www.cholaone.com/login#/dashboard",
        extract_html=True,
        placeholder=False,
    )
    ok, reason = validate_nuclei_yaml(tpl)
    assert ok, reason
    parsed = yaml.safe_load(tpl)
    steps = parsed["headless"][0]["steps"]

    nav_urls = [s["args"]["url"] for s in steps if s.get("action") == "navigate"]
    assert nav_urls == [
        "https://www.cholaone.com/robots.txt",
        "https://www.cholaone.com/login#/dashboard",
    ]
    assert "about:blank" not in nav_urls

    # Targeting /robots.txt switches seed URL to /favicon.ico
    tpl_robots = yaml.safe_load(
        build_session_nuclei_template(sess, "https://www.cholaone.com/robots.txt", extract_html=False)
    )
    robots_navs = [s["args"]["url"] for s in tpl_robots["headless"][0]["steps"] if s.get("action") == "navigate"]
    assert robots_navs == [
        "https://www.cholaone.com/favicon.ico",
        "https://www.cholaone.com/robots.txt",
    ]

    # Storage script runs BEFORE target_url navigation and omits tab lock keys
    storage_scripts = [
        s["args"]["code"]
        for s in steps
        if s.get("action") == "script" and "localStorage.setItem" in (s.get("args", {}).get("code") or "")
    ]
    assert len(storage_scripts) == 1
    assert "flutter.LoggedIn" in storage_scripts[0]
    assert "chola_active_tab" not in storage_scripts[0]
    assert "chola_tab_replaced" not in storage_scripts[0]

    # Flutter a11y click script runs right before extract_html
    script_names = [s.get("name") for s in steps if s.get("action") == "script" and s.get("name")]
    assert script_names == ["enable_flutter_a11y", "extract_html"]
    a11y_step = next(s for s in steps if s.get("name") == "enable_flutter_a11y")
    assert "flt-semantics-placeholder" in a11y_step["args"]["code"]
    extract_step = next(s for s in steps if s.get("name") == "extract_html")
    assert "dast-a11y-text" in extract_step["args"]["code"]
    assert "shadowRoot" in extract_step["args"]["code"]

    # Case-insensitive header deduplication in materialize_session_template
    from helpers.agent.session_auth import _header_placeholder

    llm_lowercase_hdr = yaml.safe_dump(
        {
            "id": "probe",
            "info": {"name": "probe", "author": "pdteam", "severity": "high"},
            "headless": [
                {
                    "steps": [
                        {"action": "setheader", "args": {"part": "request", "key": "cookie", "value": COOKIE_PLACEHOLDER}},
                        {"action": "setheader", "args": {"part": "request", "key": "authorization", "value": _header_placeholder("Authorization")}},
                        {"action": "navigate", "args": {"url": "https://www.cholaone.com/login#/dashboard"}},
                    ]
                }
            ],
        },
        sort_keys=False,
    )
    mat = yaml.safe_load(materialize_session_template(llm_lowercase_hdr, sess))
    mat_steps = mat["headless"][0]["steps"]
    auth_hdrs = [
        s for s in mat_steps
        if s.get("action") == "setheader" and str(s["args"].get("key", "")).lower() == "authorization"
    ]
    assert len(auth_hdrs) == 1
    assert auth_hdrs[0]["args"]["value"] == "Bearer secret_jwt_456"
    # Re-injected storage seeds via /robots.txt (never about:blank) before target_url
    mat_navs = [s["args"]["url"] for s in mat_steps if s.get("action") == "navigate"]
    assert "about:blank" not in mat_navs
    assert "https://www.cholaone.com/robots.txt" in mat_navs
    assert mat_navs.index("https://www.cholaone.com/robots.txt") < mat_navs.index(
        "https://www.cholaone.com/login#/dashboard"
    )


def test_d1_d2_hash_routed_login_shell_path_not_treated_as_login_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """D1 + D2 Unit:
    - Hash-routed SPAs served at /login (e.g. CholaOne https://www.cholaone.com/login#/dashboard)
      must NOT be classified as login redirects by _is_login_redirect or _route_looks_like_login.
    - /login#/login and /login#/otp MUST still be classified as login routes.
    - verify_session falls back from bare root session_check_url to non-login post_login_url when
      root redirects to /#/login, while still failing closed if post_login_url fails."""
    from helpers.agent import session_auth as sa

    login_url = "https://www.cholaone.com/login#/login"
    # Authenticated hash route under /login shell path -> NOT login!
    assert sa._is_login_redirect("https://www.cholaone.com/", "https://www.cholaone.com/login#/dashboard", login_url) is False
    assert sa._is_login_redirect("https://www.cholaone.com/login#/dashboard", "https://www.cholaone.com/login#/dashboard", login_url) is False
    assert sa._route_looks_like_login("https://www.cholaone.com/login#/dashboard") is False

    # Actual login/OTP hash routes -> STILL login!
    assert sa._is_login_redirect("https://www.cholaone.com/", "https://www.cholaone.com/login#/login", login_url) is True
    assert sa._is_login_redirect("https://www.cholaone.com/", "https://www.cholaone.com/login#/otp", login_url) is True
    assert sa._is_login_redirect("https://www.cholaone.com/", "https://www.cholaone.com/#/login", login_url) is True
    assert sa._route_looks_like_login("https://www.cholaone.com/login#/login") is True
    assert sa._route_looks_like_login("https://www.cholaone.com/login#/otp") is True
    # Non-hash-route /login or /login#anchor -> STILL login!
    assert sa._is_login_redirect("https://www.cholaone.com/", "https://www.cholaone.com/login", None) is True
    assert sa._route_looks_like_login("https://www.cholaone.com/login#top") is True

    # D2: bare-root session_check_url fallback to post_login_url
    calls: list[str] = []

    def fake_verify_browser(sess, chk_url, l_url, ind, *, egress_proxy, timeout_seconds=25):
        calls.append(chk_url)
        if chk_url == "https://www.cholaone.com/":
            raise DastAuthError("Session verification failed: https://www.cholaone.com/ redirected to login (https://www.cholaone.com/#/login).")

    monkeypatch.setattr(sa, "_verify_session_browser", fake_verify_browser)
    sess = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        post_login_url="https://www.cholaone.com/login#/dashboard",
    )
    auth = AuthRequirements(
        auth_type="otp_form",
        otp_source="interactive",
        login_url=login_url,
        session_check_url="https://www.cholaone.com/",
        logged_in_indicator="Welcome",
    )
    sa.verify_session(sess, auth, "https://www.cholaone.com/", egress=None, egress_proxy="socks5://127.0.0.1:9999")  # type: ignore[arg-type]
    assert calls == ["https://www.cholaone.com/", "https://www.cholaone.com/login#/dashboard"]
    assert sess.verified is True
    assert sess.verify_url == "https://www.cholaone.com/login#/dashboard"


def test_h1_h4_h7_noise_cookies_totp_rollover_and_apex_www_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    """H1/H4/H7 Unit:
    - H1: _auth_state_changed ignores analytics cookies (_ga, _gid, _fbp, AWSALB) and non-auth storage noise.
    - H4: generate_totp waits when remaining window <= 8.0s and skips waiting when > 8.0s.
    - H7: _allowed_origin_keys and _select_session_check_url accept apex <-> www. same-site redirects."""
    from helpers.agent import session_auth as sa

    # H1: analytics cookies and non-auth localStorage keys do NOT count as auth state change
    assert sa._auth_state_changed(
        pre_cookies="existing=1",
        post_cookies="existing=1; _ga=GA1.1.123; _gid=GA1.1.456; _fbp=fb.1; AWSALB=lb1",
        pre_ls={"theme": "light"},
        post_ls={"theme": "dark", "chola_active_tab": "t2"},
        pre_ss={},
        post_ss={"ui_step": "2"},
        pre_headers={},
        post_headers={},
        auth_storage_keys_only=True,
    ) is False

    # Real auth cookie / token storage DOES count as auth state change
    assert sa._auth_state_changed(
        pre_cookies="",
        post_cookies="chola_sid=real_session_cookie",
        pre_ls={},
        post_ls={},
        pre_ss={},
        post_ss={},
        pre_headers={},
        post_headers={},
        auth_storage_keys_only=True,
    ) is True
    assert sa._auth_state_changed(
        pre_cookies="",
        post_cookies="",
        pre_ls={},
        post_ls={"flutter.LoggedIn": "true"},
        pre_ss={},
        post_ss={},
        pre_headers={},
        post_headers={},
        auth_storage_keys_only=True,
    ) is True

    # H4: TOTP 8.0s rollover safety margin
    slept: list[float] = []
    # t = 23.0 -> remaining = 7.0s (<= 8.0s) -> must sleep!
    monkeypatch.setattr(sa.time, "time", lambda: 23.0)
    monkeypatch.setattr(sa.time, "sleep", lambda s: slept.append(s))
    code1 = generate_totp("JBSWY3DPEHPK3PXP")
    assert len(code1) == 6 and code1.isdigit()
    assert len(slept) == 1 and slept[0] >= 7.0

    # t = 15.0 -> remaining = 15.0s (> 8.0s) -> no sleep!
    slept.clear()
    monkeypatch.setattr(sa.time, "time", lambda: 15.0)
    code2 = generate_totp("JBSWY3DPEHPK3PXP")
    assert len(code2) == 6 and code2.isdigit()
    assert slept == []

    # H7: apex <-> www. same-site origin matching
    apex_keys = sa._allowed_origin_keys("https://cholaone.com/", None)
    assert ("https", "cholaone.com", 443) in apex_keys
    assert ("https", "www.cholaone.com", 443) in apex_keys
    www_keys = sa._allowed_origin_keys("https://www.cholaone.com/", None)
    assert ("https", "cholaone.com", 443) in www_keys

    auth = AuthRequirements(
        auth_type="otp_form",
        login_url="https://cholaone.com/#/login",
        logged_in_indicator="Welcome",
    )
    www_sess = CapturedSession(
        origin="https://www.cholaone.com",
        local_storage={"flutter.LoggedIn": "true"},
        post_login_url="https://www.cholaone.com/#/dashboard",
    )
    assert sa._select_session_check_url("https://cholaone.com/", auth, www_sess) == "https://www.cholaone.com/#/dashboard"


def test_h1_h2_h7_interactive_retry_with_mpin_resend_and_deferred_mark_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    """H1/H2/H7 Playwright E2E:
    - H1: analytics cookies written during wait_for_otp do not mask a rejected OTP.
    - H2: interactive mode retries Attempt 2 EVEN WHEN has_mpin=True and clicks Resend OTP.
    - H7: mark_result(..., 'verified') is NOT called inside login_with_otp_form; it is called
          ONLY after verify_session succeeds in establish_session (and marked 'failed' if verify fails)."""
    pytest.importorskip("playwright.sync_api")
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from helpers.agent.session_auth import establish_session

    state = {"resend_clicks": 0, "verify_fail": False}

    html = """<!doctype html>
<html><body>
<div id="app"></div>
<script>
const app = document.getElementById('app');
function render() {
  if (window.location.hash === '#/dashboard') {
    app.innerHTML = '<h1>Welcome MPIN User</h1>';
    return;
  }
  app.innerHTML = `
    <input id="mobile" type="tel" />
    <button id="send" type="button">Send OTP</button>
    <div id="otp-wrap" style="display:none">
      <input id="otp" maxlength="6" />
      <button id="verify" type="button">Verify OTP</button>
      <button id="resend" type="button" style="display:none">Resend OTP</button>
      <div id="err"></div>
    </div>
    <div id="mpin-wrap" style="display:none">
      <input id="mpin" maxlength="4" />
      <button id="mpin-submit" type="button">Login MPIN</button>
    </div>`;
  document.getElementById('send').onclick = () => {
    document.getElementById('otp-wrap').style.display = 'block';
    // Simulate analytics cookie arriving while waiting for live OTP
    setTimeout(() => { document.cookie = '_ga=GA1.2.999999; path=/'; document.cookie = 'AWSALB=lb999; path=/'; }, 200);
  };
  document.getElementById('resend').onclick = () => {
    fetch('/resend-ping');
  };
  document.getElementById('verify').onclick = () => {
    const code = document.getElementById('otp').value;
    if (code === '888888') {
      document.getElementById('otp-wrap').style.display = 'none';
      document.getElementById('mpin-wrap').style.display = 'block';
    } else {
      document.getElementById('err').textContent = 'Invalid OTP';
      document.getElementById('resend').style.display = 'inline-block';
    }
  };
  document.getElementById('mpin-submit').onclick = () => {
    if (document.getElementById('mpin').value === '4321') {
      document.cookie = 'chola_sid=mpin_retry_ok; path=/';
      window.localStorage.setItem('flutter.LoggedIn', 'true');
      window.location.hash = '#/dashboard';
      render();
    }
  };
}
window.addEventListener('hashchange', render);
render();
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/resend-ping":
                state["resend_clicks"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if state["verify_fail"] and self.path == "/verify-fail":
                self.wfile.write(b"<!doctype html><html><body>No indicator here</body></html>")
                return
            self.wfile.write(html.encode())

        def log_message(self, *args: object) -> None:
            pass

    class _Store:
        def __init__(self, codes: list[str]) -> None:
            self._codes = codes
            self.attempts: list[int] = []
            self.results: list[tuple[str, str, str]] = []

        def has_existing_challenge(self, scan_id: object, task_id: object) -> bool:
            return False

        def create_challenge(self, **kwargs: object) -> dict[str, object]:
            att = int(kwargs.get("attempt", 1))
            self.attempts.append(att)
            return {"challenge_id": f"chg-{att}", "status": "pending", "attempt": att, "max_attempts": 2}

        def wait_for_otp(self, challenge_id: str, **kwargs: object) -> str:
            time.sleep(0.35)
            return self._codes[0 if challenge_id == "chg-1" else 1]

        def mark_result(self, challenge_id: str, status: str, reason: str = "") -> None:
            self.results.append((challenge_id, status, reason))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@id='otp']",
            xpath_of_submit_button="//button[@id='verify']",
            xpath_of_mpin_field="//input[@id='mpin']",
            xpath_of_mpin_submit_button="//button[@id='mpin-submit']",
            mpin="4321",
            otp_source="interactive",
            logged_in_indicator="Welcome MPIN User",
        )
        # 1) login_with_otp_form retries Attempt 2 despite has_mpin=True & analytics cookies,
        #    clicks Resend OTP, succeeds, and does NOT prematurely call mark_result('verified')!
        store1 = _Store(["111111", "888888"])
        sess1 = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=12,
            otp_store=store1,
            scan_id=101,
            team_id=1,
            task_id="t1",
            interactive_timeout_seconds=15,
        )
        assert store1.attempts == [1, 2]
        assert state["resend_clicks"] >= 1
        assert ("chg-1", "failed", "OTP not accepted") in store1.results
        assert not any(st == "verified" for _, st, _ in store1.results)
        assert sess1.challenge_id == "chg-2"

        # 2) establish_session marks 'verified' ONLY after verify_session succeeds
        store2 = _Store(["111111", "888888"])
        sess2 = establish_session(
            f"http://127.0.0.1:{port}/",
            auth,
            egress=egress,
            egress_proxy=proxy.url,
            timeout_seconds=12,
            otp_store=store2,
            scan_id=102,
            team_id=1,
            task_id="t2",
            interactive_timeout_seconds=15,
        )
        assert sess2 is not None and sess2.verified is True
        assert ("chg-2", "verified", "") in store2.results

        # 3) If verify_session fails, establish_session marks challenge 'failed' (never 'verified')
        state["verify_fail"] = True
        store3 = _Store(["111111", "888888"])
        bad_verify_auth = auth.model_copy(
            update={"session_check_url": f"http://127.0.0.1:{port}/verify-fail"}
        )
        with pytest.raises(DastAuthError):
            establish_session(
                f"http://127.0.0.1:{port}/",
                bad_verify_auth,
                egress=egress,
                egress_proxy=proxy.url,
                timeout_seconds=10,
                otp_store=store3,
                scan_id=103,
                team_id=1,
                task_id="t3",
                interactive_timeout_seconds=15,
            )
        assert not any(st == "verified" for _, st, _ in store3.results)
        assert any(cid == "chg-2" and st == "failed" for cid, st, _ in store3.results)
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_h3_h4_disabled_verify_auto_submit_and_split_otp_boxes(monkeypatch: pytest.MonkeyPatch) -> None:
    """H3/H4 Playwright E2E: split 6-box OTP auto-submits on digit 6 while disabling Verify
    button during a 1.1s async check (within 1.5s grace_deadline); Verify is NEVER force-clicked."""
    pytest.importorskip("playwright.sync_api")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    verify_clicks = {"count": 0}

    html = """<!doctype html>
<html><body>
<div id="app"></div>
<script>
const app = document.getElementById('app');
function render() {
  if (window.location.hash === '#/dashboard') {
    app.innerHTML = '<h1>Welcome Split AutoSubmit</h1>';
    return;
  }
  app.innerHTML = `
    <input id="mobile" type="tel" />
    <button id="send" type="button">Send OTP</button>
    <div id="otp-wrap" style="display:none">
      <div class="otp-boxes">
        <input class="otp-digit" maxlength="1" />
        <input class="otp-digit" maxlength="1" />
        <input class="otp-digit" maxlength="1" />
        <input class="otp-digit" maxlength="1" />
        <input class="otp-digit" maxlength="1" />
        <input class="otp-digit" maxlength="1" />
      </div>
      <button id="verify" type="button">Verify</button>
    </div>`;
  document.getElementById('send').onclick = () => {
    document.getElementById('otp-wrap').style.display = 'block';
  };
  const btn = document.getElementById('verify');
  btn.onclick = () => {
    fetch('/verify-clicked');
  };
  const boxes = Array.from(document.querySelectorAll('.otp-digit'));
  boxes.forEach((box) => {
    box.addEventListener('input', () => {
      const val = boxes.map(b => b.value).join('');
      if (val === '246810') {
        btn.disabled = true;
        btn.setAttribute('aria-disabled', 'true');
        btn.setAttribute('aria-busy', 'true');
        setTimeout(() => {
          document.cookie = 'chola_sid=split_autosubmit_ok; path=/';
          window.localStorage.setItem('flutter.LoggedIn', 'true');
          window.location.hash = '#/dashboard';
          render();
        }, 1100);
      }
    });
  });
}
window.addEventListener('hashchange', render);
render();
</script>
</body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/verify-clicked":
                verify_clicks["count"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    egress = ScanEgress([f"http://127.0.0.1:{port}/"])
    proxy = EgressProxy(egress)
    try:
        auth = AuthRequirements(
            auth_type="otp_form",
            login_url=f"http://127.0.0.1:{port}/#/login",
            username="7011554991",
            xpath_of_username_field="//input[@id='mobile']",
            xpath_of_send_otp_button="//button[@id='send']",
            xpath_of_otp_field="//input[@class='otp-digit']",
            xpath_of_submit_button="//button[@id='verify']",
            otp_source="static",
            otp_code="246810",
            logged_in_indicator="Welcome Split AutoSubmit",
        )
        sess = login_with_otp_form(
            f"http://127.0.0.1:{port}/",
            auth,
            egress_proxy=proxy.url,
            timeout_seconds=15,
        )
        assert "chola_sid=split_autosubmit_ok" in sess.cookie_header
        assert (sess.post_login_url or "").endswith("/#/dashboard")
        assert verify_clicks["count"] == 0
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_password_form_autodetect_stateful_tokenlogin_and_double_slash_portal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unified password login:
    1) Auto-detects username/password/submit fields when XPaths are omitted on an Apache-Wicket-style
       stateful ``/csr/mpts/auth/tokenlogin?0`` form with hidden CSRF token + JSESSIONID cookie.
    2) Preserves double-slash paths (``/integratedIssuing-agentPortal//mpts/eis/app``) and handles
       special-character passwords (``:``, ``#``, quotes) safely in both Playwright and YAML templates.
    3) Fails closed on wrong password and never leaks the password in error messages.
    """
    pytest.importorskip("playwright.sync_api")
    import threading
    import urllib.parse
    import yaml
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from helpers.agent.session_auth import discover_authenticated_urls, establish_session
    from helpers.checks.nuclei.construct_temp import construct_login_template

    special_pw = 'R@nd0m:Pass#1"\' '

    class _PortalHandler(BaseHTTPRequestHandler):
        def _has_cookie(self, name: str, val: str) -> bool:
            return f"{name}={val}" in (self.headers.get("Cookie") or "")

        def do_GET(self) -> None:
            if self.path.startswith("/csr/mpts/auth/tokenlogin"):
                html = """<!doctype html><html><body>
                <h2>CSR Token Login</h2>
                <form method="POST" action="/csr/mpts/auth/tokenlogin?0-1.IFormSubmitListener-loginForm">
                  <input type="hidden" name="csrf_tok" value="wicket_csrf_99"/>
                  <input type="text" name="userId" placeholder="User ID"/>
                  <input type="password" name="password" placeholder="Password"/>
                  <button type="submit">Log In</button>
                </form></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html.encode())
                return

            if self.path.startswith("/csr/mpts/home"):
                if not self._has_cookie("JSESSIONID", "csr_sess_ok"):
                    self.send_response(302)
                    self.send_header("Location", "/csr/mpts/auth/tokenlogin?1")
                    self.end_headers()
                    return
                html = """<!doctype html><html><body>
                <h1>CSR Dashboard</h1>
                <a href="/csr/mpts/customers?2">Customers</a>
                <a href="/csr/mpts/cards?2">Cards</a>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html.encode())
                return

            if self.path == "/integratedIssuing-agentPortal//mpts/eis/app":
                if self._has_cookie("AGT_SID", "agt_sess_ok"):
                    html = """<!doctype html><html><body>
                    <h1>Agent Portal Home</h1>
                    <a href="/integratedIssuing-agentPortal//mpts/eis/issuance">Issuance</a>
                    </body></html>"""
                else:
                    html = """<!doctype html><html><body>
                    <h2>Agent Login</h2>
                    <form method="POST" action="/integratedIssuing-agentPortal//mpts/eis/login">
                      <input type="text" id="agt_user" name="uid"/>
                      <input type="password" id="agt_pass" name="pwd"/>
                      <button type="submit" id="agt_btn">Sign In</button>
                    </form></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html.encode())
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(n).decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(body, keep_blank_values=True)
            if self.path.startswith("/csr/mpts/auth/tokenlogin"):
                uid = (form.get("userId") or [""])[0]
                pw = (form.get("password") or [""])[0]
                csrf = (form.get("csrf_tok") or [""])[0]
                if uid == "Infosec" and pw == special_pw and csrf == "wicket_csrf_99":
                    self.send_response(302)
                    self.send_header("Set-Cookie", "JSESSIONID=csr_sess_ok; Path=/; HttpOnly")
                    self.send_header("Location", "/csr/mpts/home?1")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/csr/mpts/auth/tokenlogin?1")
                self.end_headers()
                return

            if self.path == "/integratedIssuing-agentPortal//mpts/eis/login":
                uid = (form.get("uid") or [""])[0]
                pw = (form.get("pwd") or [""])[0]
                if uid == "Viman" and pw == special_pw:
                    self.send_response(302)
                    self.send_header("Set-Cookie", "AGT_SID=agt_sess_ok; Path=/")
                    self.send_header("Location", "/integratedIssuing-agentPortal//mpts/eis/app")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/integratedIssuing-agentPortal//mpts/eis/app")
                self.end_headers()
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _PortalHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/"])
    proxy = EgressProxy(egress)
    try:
        # 1) Stateful ?0 tokenlogin with BLANK XPaths (auto-detect) and optional indicator omitted
        csr_auth = AuthRequirements(
            auth_type="password",
            login_url=f"{base}/csr/mpts/auth/tokenlogin?0",
            username="Infosec",
            password=special_pw,
        )
        csr_sess = establish_session(
            f"{base}/csr/mpts/auth/tokenlogin?0",
            csr_auth,
            egress=egress,
            egress_proxy=proxy.url,
            timeout_seconds=20,
        )
        assert csr_sess is not None and csr_sess.verified
        assert "JSESSIONID=csr_sess_ok" in csr_sess.cookie_header
        assert (csr_sess.post_login_url or "").startswith(f"{base}/csr/mpts/home")
        csr_urls = discover_authenticated_urls(f"{base}/csr/mpts/home?1", csr_sess, egress_proxy=proxy.url, timeout_seconds=15)
        assert any("/csr/mpts/customers" in u for u in csr_urls)

        # 2) Double-slash portal path with explicit XPaths + optional logged_in_indicator
        agt_auth = AuthRequirements(
            auth_type="password",
            login_url=f"{base}/integratedIssuing-agentPortal//mpts/eis/app",
            username="Viman",
            password=special_pw,
            xpath_of_username_field="//*[@id='agt_user']",
            xpath_of_password_field="//*[@id='agt_pass']",
            xpath_of_submit_button="//*[@id='agt_btn']",
            logged_in_indicator="Agent Portal Home",
        )
        agt_sess = establish_session(
            f"{base}/integratedIssuing-agentPortal//mpts/eis/app",
            agt_auth,
            egress=egress,
            egress_proxy=proxy.url,
            timeout_seconds=20,
        )
        assert agt_sess is not None and agt_sess.verified
        assert "AGT_SID=agt_sess_ok" in agt_sess.cookie_header

        # 3) Wrong password fails closed and never leaks password
        bad_pw = "WrongSecretPass:999#!"
        bad_auth = AuthRequirements(
            auth_type="password",
            login_url=f"{base}/csr/mpts/auth/tokenlogin?0",
            username="Infosec",
            password=bad_pw,
        )
        with pytest.raises(DastAuthError) as exc_info:
            establish_session(
                f"{base}/csr/mpts/auth/tokenlogin?0",
                bad_auth,
                egress=egress,
                egress_proxy=proxy.url,
                timeout_seconds=15,
            )
        assert bad_pw not in str(exc_info.value)

        # 4) Legacy YAML builder stays valid YAML even with special characters
        rendered = construct_login_template(agt_auth)
        parsed_yaml = yaml.safe_load(rendered)
        assert isinstance(parsed_yaml, dict)
        assert parsed_yaml["headless"][0]["steps"][0]["args"]["url"] == agt_auth.login_url
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_password_login_adopts_the_application_popup(monkeypatch: pytest.MonkeyPatch) -> None:
    """A portal that opens the authenticated UI in a second window is scanned there.

    The parent tab only says the application is in the popup. The session and
    post-login URL must come from that window.
    """
    pytest.importorskip("playwright.sync_api")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from helpers.agent.session_auth import login_with_password_form

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/login"):
                body = b"""<!doctype html><html><body>
                <form method="POST" action="/login">
                  <input type="text" id="useralias" name="useralias"/>
                  <input type="password" id="passcode" name="passcode"/>
                  <button type="submit" id="auth_common_button_label_login">Login</button>
                </form></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/app"):
                if "SID=popup_ok" not in (self.headers.get("Cookie") or ""):
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.end_headers()
                    return
                body = b"""<!doctype html><html><body>
                <h1>Welcome! Viman</h1><a href="/app/reports">Reports</a>
                <a href="/logout">Signout</a></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            self.rfile.read(n)
            body = b"""<!doctype html><html><body>
            <p>You have successfully logged-in. The application is available in the popup window.</p>
            <script>window.open('/app', '_blank');</script>
            </body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "SID=popup_ok; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("DAST_ALLOWED_PRIVATE", "127.0.0.1")
    base = f"http://127.0.0.1:{port}"
    egress = ScanEgress([f"{base}/"])
    proxy = EgressProxy(egress)
    try:
        session = login_with_password_form(
            f"{base}/login",
            AuthRequirements(
                auth_type="password",
                login_url=f"{base}/login",
                username="Viman",
                password="popup-secret",
                logged_in_indicator="Welcome! Viman",
            ),
            egress_proxy=proxy.url,
            timeout_seconds=20,
        )
        assert "SID=popup_ok" in session.cookie_header
        assert (session.post_login_url or "").startswith(f"{base}/app")
        assert any(body for body in session.rendered_html.values() if "Welcome! Viman" in body)
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()


def test_cookie_scope_keeps_path_scoped_session_and_logout_is_not_success() -> None:
    """JSESSIONID Path=/csr must be queried with the live page URL, not the bare origin."""

    class _Page:
        url = "https://bank.example/csr/mpts/app/InstitutionSelection?1"

    urls = _cookie_scope_urls(_Page(), ["https://bank.example"])
    assert urls[0] == "https://bank.example"
    assert urls[-1] == _Page.url
    assert _route_looks_like_logout(
        "https://bank.example/integratedIssuing-agentPortal//mpts/eis/app/logoutformsubmit"
    )
    assert not _route_looks_like_logout(
        "https://bank.example/csr/mpts/app/InstitutionSelection?1"
    )





