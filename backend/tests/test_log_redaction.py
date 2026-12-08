"""The credential redaction log filter formats the record first and redacts the finished text; it never raises.

Found in S2 (round 5): "login: password change required before a session user_id=%s" had its TEMPLATE rewritten
to "... user_id=[REDACTED]" while the arg stayed, so formatting raised TypeError in every handler, and under a
handler that re-raises logging errors the sign-in itself failed with a 500.
"""
import logging
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.utilities.log_redaction import UNREDACTABLE, CredentialRedactionFilter, redact  # noqa: E402


class Raising(logging.Handler):
    """Like pytest's capture handler: a logging error is raised, not printed."""

    def __init__(self):
        super().__init__()
        self.lines: list[str] = []
        self.addFilter(CredentialRedactionFilter())

    def emit(self, record):
        self.lines.append(self.format(record))

    def handleError(self, record):  # noqa: N802
        raise


@pytest.fixture()
def log():
    logger = logging.getLogger("test.redaction")
    logger.propagate = False
    handler = Raising()
    logger.handlers = [handler]
    logger.setLevel(logging.DEBUG)
    yield logger, handler.lines
    logger.handlers = []


def test_a_password_template_with_args_formats_and_redacts(log):
    logger, lines = log
    logger.info("login: password change required before a session user_id=%s", 5)  # raised TypeError before
    logger.info("password=%s user=%s", "hunter2-secret", "ana")
    logger.info("reset for %s with password: %s", "ana@x.test", "S3cr3t!pw")
    assert lines[0] == "login: password change required before a session user_id=[REDACTED]"
    assert "hunter2" not in lines[1] and lines[1].startswith("password=[REDACTED]")
    assert "S3cr3t" not in lines[2] and "ana@x.test" in lines[2]


def test_a_dict_arg_is_formatted_then_redacted(log):
    logger, lines = log
    logger.info("user %(user)s password=%(pw)s count=%(n)d", {"user": "ana", "pw": "pa55word-x", "n": 3})
    assert "pa55word" not in lines[0] and lines[0].startswith("user ana password=[REDACTED]")


def test_a_str_format_message_is_redacted(log):
    logger, lines = log
    logger.warning("connect postgres://app:pw@db:5432/x token Bearer abc.def secret: {}".format("verysecretvalue"))
    logger.info(f"api_key={'A' * 20} done")
    assert "app:pw" not in lines[0] and "abc.def" not in lines[0] and "verysecretvalue" not in lines[0]
    assert "AAAAAAAAAAAAAAAAAAAA" not in lines[1]


def test_args_that_do_not_match_never_raise(log):
    logger, lines = log
    logger.info("two %s %s", "only-one")
    logger.info("no placeholders password=%s")  # no args: a literal %s stays
    assert lines[0].startswith("two %s %s") and "dropped" in lines[0]
    assert lines[1] == "no placeholders password=[REDACTED]"


def test_the_filter_never_raises_even_when_the_message_cannot_be_turned_into_text():
    class Hostile:
        def __str__(self):
            raise RuntimeError("no")

    record = logging.LogRecord("x", logging.INFO, __file__, 1, Hostile(), None, None)
    assert CredentialRedactionFilter().filter(record) is True
    assert record.getMessage() == UNREDACTABLE


def test_the_app_installs_this_filter():
    import backend.main as main

    assert main.CredentialRedactionFilter is CredentialRedactionFilter
    assert any(isinstance(f, CredentialRedactionFilter) for f in logging.getLogger().filters)
    assert redact("password=abc") == "password=[REDACTED]"


def test_redact_totp_secret_handles_spaced_base32_quoted_and_unquoted():
    cases = [
        ('totp_secret="JBSW Y3DP EHPK 3PXP" next=ok', "next=ok"),
        ("totp_secret='JBSW Y3DP EHPK 3PXP', ok=1", ", ok=1"),
        ("totp_secret=JBSW Y3DP EHPK 3PXP, user=alice", ", user=alice"),
        ("totp_secret=JBSW Y3DP EHPK 3PXP}", "}"),
        ("totp_secret=JBSW Y3DP EHPK 3PXP\nnext_line=1", "\nnext_line=1"),
        ('{"totp_secret": "JBSW Y3DP EHPK 3PXP", "user": "alice"}', '"user": "alice"'),
        # First chunk >= 8 chars must not be half-redacted by generic `secret` pattern
        ('totp_secret="JBSWY3DP EHPK3PXP" keep=1', "keep=1"),
    ]
    for raw, must_keep in cases:
        out = redact(raw)
        for frag in ("JBSW", "Y3DP", "EHPK", "3PXP"):
            assert frag not in out, f"leaked {frag!r} in {out!r} (from {raw!r})"
        assert must_keep in out, f"lost {must_keep!r} in {out!r}"


def test_redact_storage_json_handles_escaped_and_nested_braces():
    import json

    escaped_raw = r'local_storage_json={"auth":"{\"jwt\":\"topsecretjwt\"}"} after=ok'
    out1 = redact(escaped_raw)
    assert "topsecretjwt" not in out1 and "jwt" not in out1
    assert out1 == "local_storage_json=[REDACTED] after=ok"

    nested_raw = 'session_storage_json={"outer":{"inner":{"token":"deepsecret"}}} after=ok'
    out2 = redact(nested_raw)
    assert "deepsecret" not in out2 and "inner" not in out2
    assert out2 == "session_storage_json=[REDACTED] after=ok"

    single_quoted = """'local_storage_json': '{"auth":"{\\"jwt\\":\\"topsecretjwt\\"}"}', 'other': 'ok'"""
    out3 = redact(single_quoted)
    assert "topsecretjwt" not in out3
    assert "'other': 'ok'" in out3

    json_dumped = json.dumps(
        {
            "local_storage_json": '{"auth":"{\\"jwt\\":\\"topsecretjwt\\"}"}',
            "session_storage_json": '{"nested":{"k":"sesssecret"}}',
            "other": "ok",
        }
    )
    out4 = redact(json_dumped)
    assert "topsecretjwt" not in out4 and "sesssecret" not in out4
    assert '"other": "ok"' in out4

    brace_in_str = 'local_storage_json={"a":"x}y}z","tok":"secret999"} after=ok'
    out5 = redact(brace_in_str)
    assert "secret999" not in out5
    assert out5 == "local_storage_json=[REDACTED] after=ok"

    truncated = 'local_storage_json={"auth":"truncated_secret'
    out6 = redact(truncated)
    assert "truncated_secret" not in out6


def test_console_print_exceptions_redacted_in_scan_and_celery_helpers(monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from fastapi import HTTPException

    from backend.utilities.celery import celery_connection
    from backend.utilities.scan import estimate_scan, start_scan

    secret_msg = 'boom totp_secret="JBSW Y3DP EHPK 3PXP" local_storage_json={"auth":"{\\"jwt\\":\\"secret999\\"}"}'
    printed: list[str] = []

    class _CapConsole:
        def print(self, *args, **_kwargs):
            printed.append(" ".join(str(a) for a in args))

    # 1. estimate_scan.poll_for_estimated_credits
    monkeypatch.setattr(estimate_scan, "console", _CapConsole())

    class _ExplodingApp:
        def AsyncResult(self, _tid):
            raise RuntimeError(secret_msg)

    with pytest.raises(HTTPException):
        asyncio.run(estimate_scan.poll_for_estimated_credits("tid-1", _ExplodingApp(), scan_type="dast"))

    # 2. estimate_scan.estimate_credits
    async def _boom_format(**_kw):
        raise RuntimeError(secret_msg)

    monkeypatch.setattr(estimate_scan, "get_celery_app", lambda: SimpleNamespace())
    monkeypatch.setattr(estimate_scan, "format_input_for_scan", _boom_format)
    with pytest.raises(HTTPException):
        asyncio.run(estimate_scan.estimate_credits("dast", None, None))

    # 3. start_scan.start_scan_and_update_db
    monkeypatch.setattr(start_scan, "console", _CapConsole())
    monkeypatch.setattr(start_scan, "get_celery_app", lambda: SimpleNamespace())
    monkeypatch.setattr(start_scan, "format_input_for_scan", _boom_format)
    with pytest.raises(HTTPException):
        asyncio.run(start_scan.start_scan_and_update_db("dast", None, 1, 1, None))

    # 4. celery_connection.get_status_and_update_db outer exception handler
    monkeypatch.setattr(celery_connection, "console", _CapConsole())
    monkeypatch.setattr(celery_connection, "get_celery_app", lambda: _ExplodingApp())
    with pytest.raises(HTTPException):
        celery_connection.get_status_and_update_db(1, "tid-1", SimpleNamespace(), None)

    assert len(printed) >= 4
    joined = "\n".join(printed)
    for leak in ("JBSW", "Y3DP", "EHPK", "3PXP", "secret999"):
        assert leak not in joined, f"leaked {leak!r} in console output: {joined!r}"
