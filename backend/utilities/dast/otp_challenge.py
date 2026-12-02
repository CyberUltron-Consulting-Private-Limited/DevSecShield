"""Backend helpers for interactive DAST OTP challenges stored in MongoDB.

Both backend and dast-worker share ``new_devsecshield_backend_server_db.dast_otp_challenges``.
Plaintext OTP values are NEVER returned by any read helper; the worker atomically consumes and
wipes ``otp_value`` via ``$unset``, and a TTL index auto-expires completed/abandoned records.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from fastapi import HTTPException, status
from fastapi.responses import JSONResponse

COLLECTION_NAME = "dast_otp_challenges"
TTL_EXPIRE_AFTER_SECONDS = 300

_PUBLIC_CHALLENGE_KEYS: tuple[str, ...] = (
    "challenge_id",
    "status",
    "prompt_hint",
    "expires_at",
    "attempt",
    "max_attempts",
)


def sanitize_otp_challenge_meta(raw: Any) -> dict[str, Any] | None:
    """Allow-list non-secret challenge fields for Scan.info / API responses."""
    if not isinstance(raw, dict):
        return None
    cid = raw.get("challenge_id") or raw.get("_id")
    if not cid or not isinstance(cid, str):
        return None
    out: dict[str, Any] = {"challenge_id": cid}
    if isinstance(raw.get("status"), str):
        out["status"] = raw["status"]
    if isinstance(raw.get("prompt_hint"), str):
        out["prompt_hint"] = raw["prompt_hint"][:200]
    exp = raw.get("expires_at")
    if isinstance(exp, datetime):
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        out["expires_at"] = exp.isoformat()
    elif isinstance(exp, str) and exp.strip():
        out["expires_at"] = exp.strip()
    for int_key in ("attempt", "max_attempts"):
        val = raw.get(int_key)
        if isinstance(val, int) and not isinstance(val, bool):
            out[int_key] = val
    return out


def clean_otp_submission(raw: str) -> str:
    """Validate and normalize a submitted live OTP without echoing the secret in errors."""
    if not isinstance(raw, str):
        raise ValueError("OTP code must be a string")
    if "\r" in raw or "\n" in raw:
        raise ValueError("OTP code must not contain newline characters")
    cleaned = re.sub(r"\s+", "", raw)
    if not cleaned:
        raise ValueError("OTP code must not be empty")
    if len(cleaned) > 32:
        raise ValueError("OTP code is too long")
    return cleaned


def submit_otp_challenge(
    mongo_db: Any,
    *,
    scan_id: int,
    team_id: int,
    challenge_id: str,
    otp_code: str,
) -> dict[str, Any] | JSONResponse:
    """Atomically submit a live OTP for a waiting challenge (CAS waiting -> submitted)."""
    col = mongo_db[COLLECTION_NAME]
    now = datetime.now(timezone.utc)
    updated = col.find_one_and_update(
        {
            "_id": challenge_id,
            "scan_id": scan_id,
            "team_id": team_id,
            "status": "waiting",
            "expires_at": {"$gt": now},
        },
        {
            "$set": {
                "status": "submitted",
                "otp_value": otp_code,
                "submitted_at": now,
            }
        },
    )
    if updated is not None:
        return {"status": "submitted", "challenge_id": challenge_id}

    existing = col.find_one(
        {"_id": challenge_id, "scan_id": scan_id, "team_id": team_id},
        {"otp_value": 0},
    )
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="OTP challenge not found for this scan.",
        )

    st = str(existing.get("status") or "")
    exp = existing.get("expires_at")
    if isinstance(exp, datetime) and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    is_expired = st == "expired" or (isinstance(exp, datetime) and exp <= now)
    if st in ("submitted", "consumed", "verified"):
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "This OTP challenge has already been submitted.",
                "code": "otp_already_submitted",
            },
        )
    if is_expired:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "This OTP challenge has expired. Please re-run the scan.",
                "code": "otp_expired",
            },
        )
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={
            "detail": "This OTP challenge is no longer waiting for input.",
            "code": "otp_not_waiting",
        },
    )


def get_live_otp_challenge(
    mongo_db: Any,
    *,
    scan_id: int,
    team_id: int,
    challenge_id: str | None = None,
) -> dict[str, Any] | None:
    """Read authoritative non-secret challenge status from MongoDB (never returns otp_value)."""
    try:
        col = mongo_db[COLLECTION_NAME]
        query: dict[str, Any] = {"scan_id": scan_id, "team_id": team_id}
        if challenge_id:
            query["_id"] = challenge_id
            doc = col.find_one(query, {"otp_value": 0})
        else:
            cursor = col.find(query, {"otp_value": 0}).sort("created_at", -1).limit(1)
            docs = list(cursor)
            doc = docs[0] if docs else None
        if not isinstance(doc, dict):
            return None
        return sanitize_otp_challenge_meta(doc)
    except Exception:
        return None
