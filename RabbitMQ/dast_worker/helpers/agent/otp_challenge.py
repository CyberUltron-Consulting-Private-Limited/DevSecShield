"""MongoDB-backed interactive OTP challenge store for live DAST OTP submission.

Lazy MongoDB connection (never instantiated at import time) targeting the shared
``dast_otp_challenges`` collection in ``DAST_MONGO_DB`` (default
``new_devsecshield_backend_server_db``). OTP values are consumed and wiped
atomically via ``find_one_and_update`` so plaintext codes are never left at rest.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import threading
import time
from typing import Any, Callable
import uuid

from pymongo import MongoClient, ReturnDocument

COLLECTION_NAME = "dast_otp_challenges"
DEFAULT_MONGO_DB = "new_devsecshield_backend_server_db"
TTL_EXPIRE_AFTER_SECONDS = 300

_client_lock = threading.Lock()
_mongo_client: MongoClient | None = None
_ttl_index_ensured = False


def _build_mongo_url() -> str:
    """Resolve MongoDB URL using the same credential logic as dast_worker.py."""
    is_docker_container = os.getenv("IS_DOCKER_CONTAINER", "False") == "True"
    mongo_host = os.getenv("MONGO_HOST", "devsecshield-mongodb" if is_docker_container else "localhost")
    mongo_port = os.getenv("MONGO_PORT", "27017")
    mongo_url = os.getenv("RABBIT_MONGO_CONNECTION_URL")
    rest = (mongo_url or "").split("://", 1)[-1]
    has_userinfo = "@" in rest and ":" in rest.split("@", 1)[0]
    if not has_userinfo:
        mongo_username = os.getenv("MONGO_INITDB_ROOT_USERNAME")
        mongo_password = os.getenv("MONGO_INITDB_ROOT_PASSWORD")
        if mongo_username and mongo_password:
            mongo_url = f"mongodb://{mongo_username}:{mongo_password}@{mongo_host}:{mongo_port}/?authSource=admin"
        else:
            mongo_url = mongo_url or f"mongodb://{mongo_host}:{mongo_port}/"
    return mongo_url


def _get_default_collection() -> Any:
    """Lazily open the MongoDB client once per process and ensure the TTL index."""
    global _mongo_client, _ttl_index_ensured
    with _client_lock:
        if _mongo_client is None:
            _mongo_client = MongoClient(_build_mongo_url(), serverSelectionTimeoutMS=5000)
        db_name = os.getenv("DAST_MONGO_DB", DEFAULT_MONGO_DB)
        col = _mongo_client[db_name][COLLECTION_NAME]
        if not _ttl_index_ensured:
            try:
                col.create_index("expires_at", expireAfterSeconds=TTL_EXPIRE_AFTER_SECONDS)
            except Exception:
                pass
            _ttl_index_ensured = True
        return col


def mask_identifier(username: str) -> str:
    """Mask phone numbers and emails for UI prompts (e.g. '***4991', 'a***@b.com')."""
    raw = (username or "").strip()
    if not raw:
        return "***"
    if "@" in raw:
        local, domain = raw.split("@", 1)
        prefix = local[0] if local else ""
        return f"{prefix}***@{domain}"
    if len(raw) >= 5:
        return f"***{raw[-4:]}"
    if len(raw) >= 3:
        return f"***{raw[-2:]}"
    return "***"


class OtpChallengeStore:
    """Lifecycle manager for interactive DAST OTP challenges."""

    def __init__(self, collection: Any = None) -> None:
        self._collection = collection
        self._local_index_ensured = False

    def _col(self) -> Any:
        if self._collection is not None:
            if not self._local_index_ensured:
                try:
                    self._collection.create_index("expires_at", expireAfterSeconds=TTL_EXPIRE_AFTER_SECONDS)
                except Exception:
                    pass
                self._local_index_ensured = True
            return self._collection
        return _get_default_collection()

    def has_existing_challenge(self, scan_id: int | None, task_id: str | None) -> bool:
        """Detect worker crash/redelivery so we never send a duplicate SMS on task_acks_late."""
        if scan_id is None and not task_id:
            return False
        query: dict[str, Any] = {}
        if scan_id is not None:
            query["scan_id"] = scan_id
        if task_id:
            query["task_id"] = task_id
        elif scan_id is not None:
            query["status"] = {"$in": ["waiting", "submitted", "consumed", "verified"]}
        return self._col().find_one(query, {"_id": 1}) is not None

    def create_challenge(
        self,
        scan_id: int | None,
        team_id: int | None,
        task_id: str | None,
        prompt_hint: str,
        *,
        attempt: int = 1,
        max_attempts: int = 2,
        ttl_seconds: int = 180,
    ) -> dict[str, Any]:
        """Supersede any prior waiting challenge for scan_id and insert a fresh waiting record."""
        col = self._col()
        if scan_id is not None:
            col.update_many(
                {"scan_id": scan_id, "status": "waiting"},
                {"$set": {"status": "superseded"}},
            )
        challenge_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=max(1, int(ttl_seconds)))
        col.insert_one(
            {
                "_id": challenge_id,
                "scan_id": scan_id,
                "team_id": team_id,
                "task_id": task_id,
                "status": "waiting",
                "prompt_hint": prompt_hint,
                "attempt": int(attempt),
                "max_attempts": int(max_attempts),
                "otp_value": None,
                "created_at": now,
                "expires_at": expires_at,
            }
        )
        return {
            "challenge_id": challenge_id,
            "status": "waiting",
            "prompt_hint": prompt_hint,
            "expires_at": expires_at.isoformat(),
            "attempt": int(attempt),
            "max_attempts": int(max_attempts),
        }

    def wait_for_otp(
        self,
        challenge_id: str,
        *,
        timeout_seconds: float = 180,
        poll_interval: float = 1.0,
        is_cancelled: Callable[[], bool] | None = None,
        on_tick: Callable[[], None] | None = None,
    ) -> str:
        """Poll until OTP is submitted, atomically consuming & wiping otp_value on read."""
        from helpers.agent.session_auth import DastAuthError

        col = self._col()
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        interval = max(0.01, float(poll_interval))

        while True:
            if is_cancelled is not None and is_cancelled():
                try:
                    col.update_one(
                        {"_id": challenge_id, "status": {"$in": ["waiting", "submitted"]}},
                        {"$set": {"status": "expired"}, "$unset": {"otp_value": ""}},
                    )
                except Exception:
                    pass
                raise DastAuthError("Scan cancelled while waiting for OTP")

            now = datetime.now(timezone.utc)
            doc = col.find_one_and_update(
                {"_id": challenge_id, "status": "submitted"},
                {"$set": {"status": "consumed", "consumed_at": now}, "$unset": {"otp_value": ""}},
                return_document=ReturnDocument.BEFORE,
            )
            if doc is not None:
                otp = str(doc.get("otp_value") or "").strip()
                if otp:
                    return otp

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            sleep_for = min(interval, remaining)
            if on_tick is not None:
                try:
                    on_tick()
                except Exception:
                    time.sleep(sleep_for)
            else:
                time.sleep(sleep_for)

        # Atomic CAS on timeout: only mark expired if still "waiting".
        res = col.update_one(
            {"_id": challenge_id, "status": "waiting"},
            {"$set": {"status": "expired"}},
        )
        if getattr(res, "matched_count", 0) == 0:
            now = datetime.now(timezone.utc)
            doc = col.find_one_and_update(
                {"_id": challenge_id, "status": "submitted"},
                {"$set": {"status": "consumed", "consumed_at": now}, "$unset": {"otp_value": ""}},
                return_document=ReturnDocument.BEFORE,
            )
            if doc is not None:
                otp = str(doc.get("otp_value") or "").strip()
                if otp:
                    return otp

        raise DastAuthError("Live OTP timed out waiting for user submission")

    def mark_result(self, challenge_id: str, status: str, error: str | None = None) -> None:
        """Record final challenge outcome ('verified' | 'failed') and optional scrubbed error."""
        update: dict[str, Any] = {
            "status": status,
            "updated_at": datetime.now(timezone.utc),
        }
        if error is not None:
            update["error"] = str(error)[:300]
        self._col().update_one(
            {"_id": challenge_id},
            {"$set": update, "$unset": {"otp_value": ""}},
        )
