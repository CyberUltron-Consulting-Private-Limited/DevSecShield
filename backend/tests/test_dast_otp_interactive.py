"""Backend tests for interactive live DAST OTP, estimation 400 mapping, redaction, and dispatch hardening."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from sqlmodel import Session, SQLModel, create_engine

from backend.new_models import DastScanProfile, Team, TeamMembership, User
from backend.utilities.dast.auth_crypto import encrypt_auth
from backend.utilities.dast.dispatch import (
    clear_inflight_for_scan,
    run_dast_from_profile,
)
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


def _make_dast_api_client(monkeypatch: pytest.MonkeyPatch):
    """Build an in-memory SQLite + in-memory Mongo TestClient for DAST scan GET/POST OTP endpoints."""
    import os

    from fastapi.testclient import TestClient
    from sqlalchemy.pool import StaticPool

    os.environ.setdefault("JWT_SECRET_KEY", "dast-otp-interactive-test-secret")
    os.environ.setdefault("JWT_REFRESH_SECRET_KEY", "dast-otp-interactive-test-refresh")

    from backend.main import app
    from backend.new_models import Scan
    from backend.utilities.auth.auth_utils import create_access_token

    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SQLModel.metadata.create_all(eng)
    col = _InMemCollection()
    mongo_db = {COLLECTION_NAME: col}

    monkeypatch.setattr("backend.get_db.get_db", lambda: eng)
    monkeypatch.setattr("backend.routers.scans.get_db", lambda: eng)
    monkeypatch.setattr("backend.routers.scans.get_mongo_client_db", lambda: mongo_db)
    monkeypatch.setattr("backend.routers.scans.check_if_user_is_in_team", lambda *_a, **_k: None)
    monkeypatch.setattr("backend.routers.scans.get_messages_from_scan", lambda **_k: [])
    monkeypatch.setattr("backend.routers.scans.get_findings_for_scan_type", lambda **_k: [])
    monkeypatch.setattr("backend.routers.scans.generate_scan_dashboard", lambda **_k: None)

    with Session(eng) as session:
        team = Team(name="otp-live-team", credit_balance=20.0)
        session.add(team)
        session.commit()
        session.refresh(team)
        user = User(
            email="live-otp@example.com",
            password="x",
            first_name="Live",
            last_name="Otp",
            default_team_id=team.id,
            session_active=True,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        session.add(TeamMembership(team_id=team.id, user_id=user.id, role="admin"))
        session.commit()
        tid, uid = team.id, user.id

    headers = {"Authorization": f"Bearer {create_access_token('live-otp@example.com', version=0)}"}
    return TestClient(app), eng, col, tid, uid, headers, Scan


def test_get_scan_preserves_expired_and_failed_otp_challenge_and_overlays_during_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, eng, col, tid, uid, headers, Scan = _make_dast_api_client(monkeypatch)
    now = datetime.now(timezone.utc)

    def _create_scan(scan_status: str, info: dict | None = None) -> int:
        with Session(eng) as session:
            sc = Scan(
                title="DAST OTP test",
                team_id=tid,
                owner_user_id=uid,
                scan_type="dast",
                scan_status=scan_status,
                task_id=None,
                scan_data={},
                info=info,
            )
            session.add(sc)
            session.commit()
            session.refresh(sc)
            return sc.id

    # 1. Active `started` scan with `expired` challenge -> kept in info.otp_challenge (not popped)
    s_exp = _create_scan("started", {"current": 5})
    col.insert_one(
        {
            "_id": "ch-exp-1",
            "scan_id": s_exp,
            "team_id": tid,
            "status": "expired",
            "prompt_hint": "Enter OTP",
            "created_at": now,
            "expires_at": now - timedelta(seconds=5),
        }
    )
    r_exp = client.get(f"/{tid}/dast/scan/{s_exp}", headers=headers)
    assert r_exp.status_code == 200, r_exp.text
    assert r_exp.json()["info"]["otp_challenge"]["status"] == "expired"
    assert r_exp.json()["info"]["otp_challenge"]["challenge_id"] == "ch-exp-1"

    # 2. Active `started` scan with `failed` challenge -> kept in info.otp_challenge (not popped)
    s_fail = _create_scan("started", {"current": 5})
    col.insert_one(
        {
            "_id": "ch-fail-1",
            "scan_id": s_fail,
            "team_id": tid,
            "status": "failed",
            "prompt_hint": "Enter OTP",
            "created_at": now,
            "expires_at": now + timedelta(seconds=60),
        }
    )
    r_fail = client.get(f"/{tid}/dast/scan/{s_fail}", headers=headers)
    assert r_fail.status_code == 200, r_fail.text
    assert r_fail.json()["info"]["otp_challenge"]["status"] == "failed"

    # 3. `pending` scan with live `waiting` challenge in Mongo -> overlaid immediately (Bug #4)
    s_pend = _create_scan("pending", None)
    col.insert_one(
        {
            "_id": "ch-pend-1",
            "scan_id": s_pend,
            "team_id": tid,
            "status": "waiting",
            "prompt_hint": "Enter SMS OTP",
            "created_at": now,
            "expires_at": now + timedelta(seconds=120),
        }
    )
    r_pend = client.get(f"/{tid}/dast/scan/{s_pend}", headers=headers)
    assert r_pend.status_code == 200, r_pend.text
    assert r_pend.json()["info"]["otp_challenge"]["status"] == "waiting"
    assert r_pend.json()["info"]["otp_challenge"]["challenge_id"] == "ch-pend-1"

    # 4. `failure` teardown scan with `expired` challenge -> keeps both error and otp_challenge
    s_teardown = _create_scan("failure", {"error": "OTP timed out"})
    col.insert_one(
        {
            "_id": "ch-td-1",
            "scan_id": s_teardown,
            "team_id": tid,
            "status": "expired",
            "prompt_hint": "Enter OTP",
            "created_at": now,
            "expires_at": now - timedelta(seconds=5),
        }
    )
    r_td = client.get(f"/{tid}/dast/scan/{s_teardown}", headers=headers)
    assert r_td.status_code == 200, r_td.text
    assert r_td.json()["info"]["error"] == "OTP timed out"
    assert r_td.json()["info"]["otp_challenge"]["status"] == "expired"

    # 5. Terminal `success` scan -> omits otp_challenge even if Mongo doc / stale info exists
    s_ok = _create_scan("success", {"otp_challenge": {"challenge_id": "stale", "status": "waiting"}})
    col.insert_one(
        {
            "_id": "ch-ok-1",
            "scan_id": s_ok,
            "team_id": tid,
            "status": "verified",
            "created_at": now,
            "expires_at": now + timedelta(seconds=60),
        }
    )
    r_ok = client.get(f"/{tid}/dast/scan/{s_ok}", headers=headers)
    assert r_ok.status_code == 200, r_ok.text
    info_ok = r_ok.json().get("info")
    assert not (isinstance(info_ok, dict) and "otp_challenge" in info_ok)


def test_post_otp_accepts_pending_scan_when_mongo_challenge_waiting_and_rejects_otherwise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, eng, col, tid, uid, headers, Scan = _make_dast_api_client(monkeypatch)
    now = datetime.now(timezone.utc)

    def _create_scan(scan_status: str) -> int:
        with Session(eng) as session:
            sc = Scan(
                title="DAST OTP submit",
                team_id=tid,
                owner_user_id=uid,
                scan_type="dast",
                scan_status=scan_status,
                task_id=None,
                scan_data={},
            )
            session.add(sc)
            session.commit()
            session.refresh(sc)
            return sc.id

    # 1. Postgres still `pending`, but worker already created `waiting` challenge in Mongo -> 200 accepted!
    s_pend_ok = _create_scan("pending")
    col.insert_one(
        {
            "_id": "ch-pend-ok",
            "scan_id": s_pend_ok,
            "team_id": tid,
            "status": "waiting",
            "prompt_hint": "Enter OTP",
            "otp_value": None,
            "created_at": now,
            "expires_at": now + timedelta(seconds=120),
        }
    )
    r1 = client.post(
        f"/{tid}/dast/scan/{s_pend_ok}/otp",
        headers=headers,
        json={"challenge_id": "ch-pend-ok", "otp_code": "123456"},
    )
    assert r1.status_code == 200, r1.text
    assert r1.json() == {"status": "submitted", "challenge_id": "ch-pend-ok"}
    assert col.docs["ch-pend-ok"]["otp_value"] == "123456"

    # 2. Postgres `pending`, NO challenge in Mongo -> 409 otp_not_waiting
    s_pend_empty = _create_scan("pending")
    r2 = client.post(
        f"/{tid}/dast/scan/{s_pend_empty}/otp",
        headers=headers,
        json={"challenge_id": "ch-none", "otp_code": "123456"},
    )
    assert r2.status_code == 409, r2.text
    assert r2.json()["code"] == "otp_not_waiting"

    # 3. Terminal / unstarted scan statuses -> 409 otp_not_waiting even if Mongo has a doc
    for bad_status in ("success", "failure", "NOT_STARTED", "cancelled"):
        sid = _create_scan(bad_status)
        col.insert_one(
            {
                "_id": f"ch-{bad_status}",
                "scan_id": sid,
                "team_id": tid,
                "status": "waiting",
                "otp_value": None,
                "created_at": now,
                "expires_at": now + timedelta(seconds=120),
            }
        )
        resp = client.post(
            f"/{tid}/dast/scan/{sid}/otp",
            headers=headers,
            json={"challenge_id": f"ch-{bad_status}", "otp_code": "123456"},
        )
        assert resp.status_code == 409, f"expected 409 for {bad_status}, got {resp.status_code}"
        assert resp.json()["code"] == "otp_not_waiting"
