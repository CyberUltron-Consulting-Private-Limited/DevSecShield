"""Refresh one account's sign-in code from the environment.

Unset unless both DSS_PERMANENT_OTP_EMAIL and DSS_PERMANENT_OTP_CODE are set. Production sets those in its env
file; backend startup (backend/main.py) calls seed_permanent_otp after the retired-code purge, so every deploy
and every process start puts the code back. Sign-in accepts it again afterwards; password reset does not.

    python -m backend.utilities.auth.permanent_otp
"""
from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone

from sqlmodel import Session

from backend.new_models import VerificationCode

log = logging.getLogger("backend.auth")

# Long enough that the row is still live at the next deploy. Startup refreshes it anyway.
_LIFETIME = timedelta(days=3650)


def configured() -> tuple[str, str] | None:
    """(email, code) when both variables are set, else None. The code may contain spaces."""
    email = (os.getenv("DSS_PERMANENT_OTP_EMAIL") or "").strip().lower()
    code = "".join((os.getenv("DSS_PERMANENT_OTP_CODE") or "").split())
    if email and code:
        return email, code
    return None


def _insert(session: Session):
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        raise RuntimeError(f"unsupported database for the permanent sign-in code: {dialect}")
    return insert


def seed_permanent_otp(engine) -> bool:
    """Upsert the configured account's code. Returns False when the feature is not configured."""
    pair = configured()
    if pair is None:
        return False
    email, code = pair
    now = datetime.now(timezone.utc)
    fresh = dict(code=code, created_at=now, expires_at=now + _LIFETIME, attempts=0)
    with Session(engine) as session:
        insert = _insert(session)
        session.exec(
            insert(VerificationCode).values(email=email, **fresh)
            .on_conflict_do_update(index_elements=[VerificationCode.email], set_=fresh)
        )
        session.commit()
    log.warning("permanent sign-in code refreshed for the configured account")
    return True


def main() -> int:
    pair = configured()
    if pair is None:
        print("DSS_PERMANENT_OTP_EMAIL and DSS_PERMANENT_OTP_CODE must both be set", file=sys.stderr)
        return 1
    from backend.get_db import get_db
    seed_permanent_otp(get_db())
    print("permanent sign-in code refreshed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
