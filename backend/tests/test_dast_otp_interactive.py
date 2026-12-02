"""Backend tests for interactive live DAST OTP, estimation 400 mapping, redaction, and dispatch hardening."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from sqlmodel import Session, SQLModel, create_engine

from backend.new_models import DastScanProfile, Team, TeamMembership, User
from backend.utilities.dast.auth_crypto import encrypt_auth
from backend.utilities.dast.dispatch import clear_inflight_for_scan, run_dast_from_profile
from backend.utilities.dast.otp_challenge import (
    COLLECTION_NAME,
    clean_otp_submission,
    get_live_otp_challenge,
    sanitize_otp_challenge_meta,
    submit_otp_challenge,
)
from backend.utilities.dast.schemas import DastAuthWrite, validate_totp_secret
from backend.utilities.db.schemas import AuthRequirements
from backend.utilities.log_redaction import redact, safe_repr
from backend.utilities.scan.estimate_scan import _estimation_failure


class _InMemCollection:
    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}

    def insert_one(self, doc: dict) -> None:
        self.docs[doc["_id"]] = dict(doc)

    def find_one(self, query: dict, proj: dict | None = None):
        for doc in self.docs.values():
            if self._matches(doc, query):
                out = dict(doc)
                if proj:
                    for k, v in proj.items():
                        if v == 0:
                            out.pop(k, None)
                return out
        return None

    def find(self, query: dict, proj: dict | None = None):
        matched = []
        for doc in self.docs.values():
            if self._matches(doc, query):
                out = dict(doc)
                if proj:
                    for k, v in proj.items():
                        if v == 0:
                            out.pop(k, None)
                matched.append(out)

        class _Cursor(list):
            def sort(self, key: str, direction: int):
                super().sort(key=lambda d: d.get(key) or datetime.min.replace(tzinfo=timezone.utc), reverse=(direction < 0))
                return self

            def limit(self, n: int):
                return _Cursor(self[:n])

        return _Cursor(matched)

    def find_one_and_update(self, query: dict, update: dict):
        for doc in self.docs.values():
            if self._matches(doc, query):
                before = dict(doc)
                doc.update(update.get("$set", {}))
                return before
        return None

    @staticmethod
    def _matches(doc: dict, query: dict) -> bool:
        for k, v in query.items():
            if isinstance(v, dict) and "$gt" in v:
                cur = doc.get(k)
                if cur is None or cur <= v["$gt"]:
                    return False
            elif doc.get(k) != v:
                return False
        return True


def test_interactive_otp_allowed_on_manual_scan_but_rejected_on_profiles() -> None:
    # Manual scan AuthRequirements allows otp_source='interactive' without otp_code/totp_secret
    auth = AuthRequirements(
        auth_type="otp_form",
        login_url="https://www.cholaone.com/#/login",
        username="7011554991",
        xpath_of_username_field="//input[@aria-label='Mobile']",
        xpath_of_send_otp_button="//*[@role='button' and contains(.,'Get OTP')]",
        xpath_of_otp_field="//*[@role='group' and contains(@aria-label,'OTP')]",
        xpath_of_submit_button="//*[@role='button' and contains(.,'Verify')]",
        logged_in_indicator="Welcome",
        otp_source="interactive",
    )
    assert auth.otp_source == "interactive"

    # Saved profiles reject interactive OTP (scheduled/CI runs are unattended)
    with pytest.raises(ValueError, match="Interactive live SMS OTP is only supported for manual scans"):
        DastAuthWrite(
            auth_type="otp_form",
            login_url="https://www.cholaone.com/#/login",
            username="7011554991",
            xpath_of_username_field="//input",
            xpath_of_otp_field="//input",
            xpath_of_submit_button="//button",
            logged_in_indicator="Welcome",
            otp_source="interactive",
        )


def test_totp_secret_validation_accepts_padding_and_otpauth_uri() -> None:
    validate_totp_secret("JBSWY3DPEHPK3PXP====")
    validate_totp_secret("jbsw-y3dp ehpk 3pxp")
    validate_totp_secret("otpauth://totp/App:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=App")
    with pytest.raises(ValueError):
        validate_totp_secret("SHORT")


def test_otp_challenge_submit_atomic_and_conflicts() -> None:
    col = _InMemCollection()
    mongo_db = {COLLECTION_NAME: col}
    now = datetime.now(timezone.utc)
    col.insert_one(
        {
            "_id": "ch-1",
            "scan_id": 44,
            "team_id": 2,
            "status": "waiting",
            "prompt_hint": "Enter the OTP sent to ***4991",
            "attempt": 1,
            "max_attempts": 2,
            "otp_value": None,
            "created_at": now,
            "expires_at": now + timedelta(seconds=120),
        }
    )

    # First submission succeeds
    res = submit_otp_challenge(mongo_db, scan_id=44, team_id=2, challenge_id="ch-1", otp_code="654321")
    assert res == {"status": "submitted", "challenge_id": "ch-1"}
    assert col.docs["ch-1"]["status"] == "submitted"
    assert col.docs["ch-1"]["otp_value"] == "654321"

    # Second submission (e.g. second tab) gets structured 409 otp_already_submitted
    dup = submit_otp_challenge(mongo_db, scan_id=44, team_id=2, challenge_id="ch-1", otp_code="654321")
    assert isinstance(dup, JSONResponse)
    assert dup.status_code == 409
    assert b"otp_already_submitted" in dup.body

    # Live read helper NEVER exposes otp_value
    live = get_live_otp_challenge(mongo_db, scan_id=44, team_id=2, challenge_id="ch-1")
    assert live is not None
    assert live["status"] == "submitted"
    assert "otp_value" not in live

    # Expired challenge returns 409 otp_expired
    col.insert_one(
        {
            "_id": "ch-exp",
            "scan_id": 44,
            "team_id": 2,
            "status": "waiting",
            "prompt_hint": "Enter OTP",
            "created_at": now - timedelta(seconds=200),
            "expires_at": now - timedelta(seconds=10),
        }
    )
    exp = submit_otp_challenge(mongo_db, scan_id=44, team_id=2, challenge_id="ch-exp", otp_code="111111")
    assert isinstance(exp, JSONResponse)
    assert exp.status_code == 409
    assert b"otp_expired" in exp.body

    # Unknown challenge returns 404
    with pytest.raises(HTTPException) as exc_info:
        submit_otp_challenge(mongo_db, scan_id=44, team_id=2, challenge_id="ch-missing", otp_code="111111")
    assert exc_info.value.status_code == 404


def test_clean_otp_submission_strips_spaces_and_never_echoes_secret() -> None:
    assert clean_otp_submission(" 123 456 ") == "123456"
    with pytest.raises(ValueError) as exc_info:
        clean_otp_submission("123456\r\nInjected: yes")
    assert "123456" not in str(exc_info.value)


def test_estimation_failure_maps_dynamic_celery_dast_errors_to_400() -> None:
    DastAuthError = type("DastAuthError", (Exception,), {"__module__": "celery.exceptions"})
    DastSsrfError = type("DastSsrfError", (Exception,), {"__module__": "celery.exceptions"})

    exc1 = _estimation_failure(
        SimpleNamespace(result=DastAuthError("Session verification failed (HTTP 401) Cookie: sid=secret123")),
        scan_type="dast",
    )
    assert exc1.status_code == 400
    assert "Session verification failed" in str(exc1.detail)
    assert "secret123" not in str(exc1.detail)

    exc2 = _estimation_failure(
        SimpleNamespace(result=DastSsrfError("Host app.internal resolves to 169.254.169.254 metadata/link-local")),
        scan_type="dast",
    )
    assert exc2.status_code == 400
    assert "metadata" in str(exc2.detail)


def test_log_redaction_covers_dast_otp_and_session_patterns() -> None:
    assert "654321" not in redact("otp_code=654321 otp=654321 mpin=9876")
    assert "9876" not in redact("mpin=9876")
    assert "JSESSIONID=abc123" not in redact("Cookie: JSESSIONID=abc123")
    assert "supersecretval" not in redact('local_storage_json={"accessToken":"supersecretval"}')
    rep = safe_repr({"otp": "654321", "code": "998877", "pin": "1234", "otp_value": "445566"})
    for s in ("654321", "998877", "1234", "445566"):
        assert s not in rep


def test_encrypt_auth_does_not_emit_decrypt_error_logs_for_plaintext(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR):
        enc = encrypt_auth(
            {
                "auth_type": "otp_form",
                "login_url": "https://app.example.com/login",
                "username": "7011554991",
                "xpath_of_username_field": "//input",
                "xpath_of_otp_field": "//input",
                "xpath_of_submit_button": "//button",
                "logged_in_indicator": "Welcome",
                "otp_source": "static",
                "otp_code": "123456",
            }
        )
    assert enc["otp_code"] != "123456"
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_dispatch_rejects_corrupted_decrypted_credentials_before_charging(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = create_engine("sqlite:///:memory:")
    SQLModel.metadata.create_all(engine)

    with Session(engine) as session:
        user = User(email="u@example.com", password="x", first_name="U")
        session.add(user)
        team = Team(name="T", credit_balance=10.0)
        session.add(team)
        session.commit()
        session.refresh(user)
        session.refresh(team)
        session.add(TeamMembership(team_id=team.id, user_id=user.id, role="admin"))
        prof = DastScanProfile(
            team_id=team.id,
            owner_user_id=user.id,
            title="Corrupted",
            target_url="https://app.example.com",
            allowed_hosts=["app.example.com"],
            consent_ok=True,
            max_urls=5,
            scan_speed="medium",
            # Corrupted Fernet-shaped ciphertext -> decrypt_auth clears to ""
            auth_encrypted={
                "auth_type": "session",
                "session_cookie": "gAAAAA" + ("x" * 80),
                "logged_in_indicator": "Welcome",
            },
        )
        session.add(prof)
        session.commit()
        session.refresh(prof)
        prof_id = prof.id

    charged = False

    def _fake_deduct(**_kw):
        nonlocal charged
        charged = True

    monkeypatch.setattr("backend.utilities.dast.dispatch.deduct_credits_from_team", _fake_deduct)
    monkeypatch.setattr("backend.utilities.dast.ssrf._resolve_ips", lambda _h: ["93.184.216.34"])

    with pytest.raises(HTTPException) as exc_info:
        run_dast_from_profile(prof_id, trigger="manual", engine=engine)
    assert exc_info.value.status_code == 400
    assert charged is False


def test_clear_inflight_for_scan_returns_true_and_persists_on_commit() -> None:
    engine = create_engine("sqlite:///:memory:")
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        prof = DastScanProfile(
            team_id=1,
            owner_user_id=1,
            title="P",
            target_url="https://app.example.com",
            allowed_hosts=["app.example.com"],
            consent_ok=True,
            inflight_scan_id=99,
            auth_encrypted={},
        )
        session.add(prof)
        session.commit()
        pid = prof.id

    with Session(engine) as session:
        assert clear_inflight_for_scan(session, 99) is True
        session.commit()

    with Session(engine) as session:
        reloaded = session.get(DastScanProfile, pid)
        assert reloaded is not None
        assert reloaded.inflight_scan_id is None


def test_sanitize_otp_challenge_meta_never_exposes_secret_fields() -> None:
    out = sanitize_otp_challenge_meta(
        {
            "_id": "cid-1",
            "status": "waiting",
            "prompt_hint": "Enter OTP sent to ***4991",
            "otp_value": "999999",
            "attempt": 1,
            "max_attempts": 2,
        }
    )
    assert out is not None
    assert out["challenge_id"] == "cid-1"
    assert "otp_value" not in out
