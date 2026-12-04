"""PR #548 review M2 (SSRF): a Jira call never follows a redirect.

A Jira URL that answers ``307 Location: http://169.254.169.254/latest/meta-data/iam/`` made ``requests`` send the
request (and its body) to the metadata service. Every call in ``utilities/integrations/jira.py`` now sets
``allow_redirects=False`` and treats a 3xx as a final failure with a clear message; the test ticket and the run
tickets never retry it. A local HTTP server records every request; ``validate_jira_url`` is stubbed so the server
on 127.0.0.1 can stand in for a public Jira (the save / send address checks have their own tests).
"""
from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.utilities.integrations import jira as JIRA  # noqa: E402
from backend.utilities.integrations import jira_test as JT  # noqa: E402

METADATA = "http://169.254.169.254/latest/meta-data/iam/"


@pytest.fixture()
def server(monkeypatch):
    hits: list[tuple[str, str]] = []
    target = {"location": METADATA}

    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            hits.append((self.command, self.path))
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if self.path.startswith("/followed"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"key": "SEC-9", "issues": [{"key": "SEC-9"}], "transitions": []}')
                return
            self.send_response(307)
            self.send_header("Location", target["location"])
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _answer

        def log_message(self, *args) -> None:  # quiet
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(JIRA, "validate_jira_url", lambda url: True)
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        yield base, hits, target
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_307_to_the_metadata_service_is_a_final_failure_and_sends_nothing_there(server):
    base, hits, _target = server
    result = JT.raise_test_ticket(base, "qa@example.com", "t0ken", "SEC", "Task", 1,
                                  "11111111-2222-3333-4444-555555555555", search_first=True)
    assert result.status == "failed" and "redirect" in result.message, result
    assert [h[0] for h in hits] == ["POST"]  # the search only: nothing after the redirect, no create
    with pytest.raises(JIRA.JiraError) as info:
        JIRA.create_issue_in_project(jira_url=base, jira_token="t0ken", project_id="10000", summary="s",
                                     description="d", jira_email="qa@example.com")
    assert info.value.kind == "redirect"
    assert JT.connection_test(base, "qa@example.com", "t0ken", "SEC").status == "failed"


def test_no_jira_call_follows_a_redirect(server):
    base, hits, target = server
    target["location"] = base + "/followed"  # a redirect that WOULD answer: it is never requested
    calls = (
        lambda: JIRA.list_projects(base, "t0ken", "qa@example.com"),
        lambda: JIRA.create_issue_in_project(jira_url=base, jira_token="t0ken", project_id="10000", summary="s",
                                             description="d", jira_email="qa@example.com"),
        lambda: JIRA.find_issue_by_label(base, "t0ken", "zs-test-1", jira_email="qa@example.com"),
        lambda: JIRA.list_issue_transitions(base, "t0ken", "SEC-1", jira_email="qa@example.com"),
        lambda: JIRA.transition_issue(base, "t0ken", "SEC-1", "31", jira_email="qa@example.com"),
    )
    for call in calls:
        with pytest.raises(JIRA.JiraError) as info:
            call()
        assert info.value.kind == "redirect"
    assert len(hits) == len(calls) and not any(path.startswith("/followed") for _m, path in hits), hits


def test_a_jira_429_is_retried_with_the_lookup_first_like_servicenow(monkeypatch):
    def throttled(*args, **kwargs):
        raise JIRA.JiraError("throttled", "Jira answered HTTP 429")

    monkeypatch.setattr(JIRA, "create_issue_in_project", throttled)
    out = JT.raise_test_ticket("https://bank.atlassian.net", "qa@example.com", "t0ken", "SEC", "Task", 1,
                               "11111111-2222-3333-4444-555555555555", search_first=False)
    assert out.status == "uncertain"
    resp = type("R", (), {"status_code": 429, "json": lambda self: {}})()
    assert JIRA._http_error(resp).kind == "throttled"
