"""HTTP plumbing shared by the CBOM Sources routers: errors, limits, auth helpers, body caps.

* Validation errors become a 400 with one readable sentence and never echo the submitted value
  (FastAPI's default 422 includes ``input``, which would put a mistyped password in the response,
  and the frontend shows only "Validation error" for a 422).
* The handlers' own object-level refusals ("only the creator or a team admin") stay 400s.  Role refusals are 403s
  from the route policy (utilities/rbac); the frontend signs out only on "Session not active".
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from typing import Annotated, Any, Callable

from fastapi import HTTPException, Path, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.orm.attributes import set_committed_value
from sqlmodel import Session, select
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse, Response

from backend.get_db import get_db
from backend.new_models import CbomScanNode, TeamMembership
from backend.utilities.auth.auth_utils import get_user_from_header_or_raise_exception
from backend.utilities.cbom_sources import api_keys as API_KEYS
from backend.utilities.cbom_sources.common import frames, log, new_ref, sha256_hex
from backend.utilities.ratelimit import Key, RateLimiter, ip_key, user_key
from backend.utilities.team import check_if_user_is_in_team

MAX_TEAM_ID = 2_147_483_647
TeamId = Annotated[int, Path(ge=1, le=MAX_TEAM_ID, description="Team id")]
ObjectId = Annotated[int, Path(ge=1, le=MAX_TEAM_ID)]
PRIVATE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


# What the forms call a field, for the few names a plain "word word" spelling would get wrong.
_FIELD_LABELS = {
    "url": "URL", "uri": "URI", "ip": "IP address", "ips": "IP addresses", "cidr": "Network range",
    "cidrs": "Network ranges", "ca_pem": "CA certificate", "proxy_url": "Proxy URL", "proxy_ca_pem": "Proxy CA certificate", "proxy_user": "Proxy user",
    "api_key": "API key", "hec_token": "HEC token", "sni": "SNI", "tls": "TLS", "aws_source_id": "AWS account",
    "cloud_source_id": "Cloud account", "node_id": "Scan node", "kubeconfig": "Kubeconfig",
    "monthday": "Day of month", "time_of_day": "Time of day", "source_ids": "Sources", "host_ca_keys": "Host CA keys",
}


def field_label(name: str) -> str:
    """A field as the customer sees it ("ssh_port" -> "Ssh port", "url" -> "URL"), never a path like "config.url"
    (X1, Nov 11: source and integration errors said "config.hosts: ..." and "config.Line 1: ...")."""
    return _FIELD_LABELS.get(name) or name.replace("_", " ").strip().capitalize()


def format_errors(errors: list[dict[str, Any]]) -> str:
    first = errors[0] if errors else {}
    loc = [p for p in first.get("loc", ()) if p not in ("body", "query", "path", "config")]
    message = str(first.get("msg", "Invalid input"))
    for prefix in ("Value error, ", "Assertion failed, "):
        if message.startswith(prefix):
            message = message[len(prefix):]
    names = [p for p in loc if isinstance(p, str) and not p.startswith("function-")]
    # staging QA stg3 Q4-12: a validator that names its own field in the raw form ("time_of_day: use HH:MM") is
    # named once, by the label ("Time of day: use HH:MM"), never "Time of day: time_of_day: ..."
    raw = _RAW_FIELD.match(message)
    if raw and (not names or raw.group(1) == names[-1]):
        names, message = [raw.group(1)], message[raw.end():]
    field = field_label(names[-1]) if names else ""
    return f"{field}: {message}" if field and not message.startswith(field) else message


_RAW_FIELD = re.compile(r"^([a-z][a-z0-9]*(?:_[a-z0-9]+)*): ")


class CbomRoute(APIRoute):
    """Turn request validation errors into a 400 with a safe, readable message."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        async def route(request: Request) -> Response:
            context = API_KEYS.enter_request(request)  # which route an API key is being used on (api_keys.py)
            try:
                return await handler(request)
            except RequestValidationError as exc:
                return JSONResponse({"detail": format_errors(list(exc.errors()))}, status_code=400, headers=PRIVATE)
            finally:
                API_KEYS.leave_request(context)

        return route


def bad_request(exc: ValidationError | ValueError) -> HTTPException:
    if isinstance(exc, ValidationError):
        return HTTPException(status_code=400, detail=format_errors(list(exc.errors())))
    return HTTPException(status_code=400, detail=str(exc)[:500])


def client_ip(request: Request) -> str:
    """The client address as recorded on nodes.  ``request.client.host`` only: uvicorn has already applied
    ``X-Forwarded-For`` when (and only when) the proxy is in FORWARDED_ALLOW_IPS; the header itself is
    client-controlled and never read here."""
    return (request.client.host if request.client else "unknown")[:64]


def _node_id_for_token(token: str) -> int | None:
    with Session(get_db()) as session:
        return session.exec(select(CbomScanNode.id).where(CbomScanNode.node_token_hash == sha256_hex(token))).first()


# token SHA-256 -> (node id, monotonic expiry): which budget a node request is charged to, without a database round
# trip per request.  Positive answers only, so an unknown token still falls back to the address; it never
# authenticates anything (the route checks the token against the database itself).  The expiry SLIDES: every hit
# pushes it NODE_KEY_TTL_S further (DA E1, Nov 12): with an absolute 60 s expiry and nodes beating every 48-72 s on
# one of several workers, 85% of lookups missed (EC2) and each miss cost a threadpool hop, a checkout and a SELECT.
# A 401 ``node_token_revoked`` answer evicts the entry (``forget_node_token``, called by the node middleware), so
# after a Reset the old token's next request is charged to its address again.
_NODE_KEYS: "OrderedDict[str, tuple[int, float]]" = OrderedDict()
_NODE_KEYS_LOCK = threading.Lock()
NODE_KEY_TTL_S = 3600.0
NODE_KEY_MAX = 100_000


def _cached_node_id(digest: str) -> int | None:
    now = time.monotonic()
    with _NODE_KEYS_LOCK:
        hit = _NODE_KEYS.get(digest)
        if hit is None:
            return None
        if hit[1] < now:
            del _NODE_KEYS[digest]
            return None
        _NODE_KEYS[digest] = (hit[0], now + NODE_KEY_TTL_S)  # sliding expiry
        _NODE_KEYS.move_to_end(digest)
        return hit[0]


def _remember_node_id(digest: str, node_id: int) -> None:
    with _NODE_KEYS_LOCK:
        _NODE_KEYS[digest] = (node_id, time.monotonic() + NODE_KEY_TTL_S)
        _NODE_KEYS.move_to_end(digest)
        while len(_NODE_KEYS) > NODE_KEY_MAX:
            _NODE_KEYS.popitem(last=False)


def forget_node_token(digest: str) -> None:
    with _NODE_KEYS_LOCK:
        _NODE_KEYS.pop(digest, None)


async def node_key(request: Request) -> Key:
    """A verified scan node is charged by node id; an unknown token falls back to the address, so guessing
    tokens never buys fresh budgets."""
    from backend.utilities.cbom_sources import node_obs as OBS

    token = request.headers.get("x-zs-node-token") or ""
    if token.startswith("zsn_") and len(token) <= 128:
        digest = sha256_hex(token)
        node_id = _cached_node_id(digest)
        OBS.STATS.bump("limiter_lookups")
        if node_id is None:
            OBS.STATS.bump("limiter_miss")
            node_id = await OBS.to_node_thread(_node_id_for_token, token)
            if node_id is not None:
                _remember_node_id(digest, node_id)
        if node_id is not None:
            return ("node", str(node_id))
    return await ip_key(request)


# Team UI routes: by verified user (the CBOM Sources tabs poll every 6 to 30 s).  Vendor links and node
# enrollment: by client address (a per-token budget would let a guesser use a fresh budget per guess).
read_limiter = RateLimiter("cbom_sources.read", times=300, seconds=60, key_func=user_key)
write_limiter = RateLimiter("cbom_sources.write", times=60, seconds=60, key_func=user_key)
node_limiter = RateLimiter("cbom_sources.node", times=120, seconds=60, key_func=node_key)
enroll_limiter = RateLimiter("cbom_sources.enroll", times=20, seconds=60, key_func=ip_key)
vendor_limiter = RateLimiter("cbom_sources.vendor", times=20, seconds=60, key_func=ip_key)


async def authorize(team_id: int, authorization: str | None):
    """Bearer token -> user -> team membership (existing 403 for non-members).  Returns (engine, user).

    A ``zsk_`` API key is accepted instead of a session only on the routes ``api_keys.ROUTE_SCOPES`` lists, for the
    key's own team and scope; it then acts as the admin who created it (issue #226)."""
    engine = get_db()
    parts = (authorization or "").split(" ")
    if len(parts) == 2 and parts[0].lower() == "bearer" and API_KEYS.looks_like_key(parts[1]):
        user, key_id = (API_KEYS.verified_for(team_id, parts[1])
                        or await run_in_threadpool(API_KEYS.authenticate, engine, team_id, parts[1]))
        API_KEYS.mark_active(key_id)
        return engine, user
    user = await get_user_from_header_or_raise_exception(engine, authorization)
    await run_in_threadpool(check_if_user_is_in_team, user.id, team_id, engine)
    return engine, user


def is_team_admin(session: Session, user_id: int, team_id: int) -> bool:
    row = session.exec(
        select(TeamMembership).where(TeamMembership.user_id == user_id, TeamMembership.team_id == team_id)
    ).first()
    return bool(row and row.role in ("admin", "owner"))  # owners hold every admin right (utilities/rbac)


def require_owner_or_admin(session: Session, user_id: int, team_id: int, owner_user_id: int | None, what: str) -> None:
    if owner_user_id is not None and owner_user_id == user_id:
        return
    if is_team_admin(session, user_id, team_id):
        return
    raise HTTPException(status_code=400, detail=f"Only the person who added this {what} or a team admin can change it")


def require_admin(session: Session, user_id: int, team_id: int, what: str) -> None:
    if not is_team_admin(session, user_id, team_id):
        raise HTTPException(status_code=400, detail=f"Only a team admin can change {what}")


CHANGED_ELSEWHERE = "This was changed elsewhere. Reload to see the latest version."


def check_version(row: Any, expected: int | None) -> None:
    if expected is not None and getattr(row, "row_version", None) != expected:
        raise HTTPException(status_code=409, detail=CHANGED_ELSEWHERE)


def bump_version(session: Session, row: Any) -> None:
    """``row.row_version += 1`` as a compare-and-set on the version this request read (``UPDATE ... WHERE row_version =
    :read``), instead of an ORM read-modify-write: two edits that both passed ``check_version`` (READ COMMITTED lets
    them read the same version) cannot both be saved; the one that writes second gets the same 409.  Call it where the
    row is changed, before the commit (the transaction is rolled back with the 409)."""
    model = type(row)
    read = row.row_version
    won = session.exec(  # type: ignore[call-overload]
        update(model).where(model.id == row.id, model.row_version == read)
        .values(row_version=read + 1).execution_options(synchronize_session=False)
    ).rowcount
    if won != 1:
        raise HTTPException(status_code=409, detail=CHANGED_ELSEWHERE)
    set_committed_value(row, "row_version", read + 1)


async def read_capped_body(request: Request, limit: int) -> bytes:
    """Read the raw body with a hard cap (FastAPI would otherwise buffer it all).  Signed scan-node requests are
    verified on exactly these bytes before anything parses them."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail=f"Body larger than {limit // 1024} KB")
    total = 0
    chunks: list[bytes] = []
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > limit:
                raise HTTPException(status_code=413, detail=f"Body larger than {limit // 1024} KB")
            chunks.append(chunk)
    except ClientDisconnect:
        # the client gave up before its body arrived (an overloaded server: B1 bench, 3,286 of these): nobody reads
        # the answer, so end the request without the traceback Starlette would log for each one (that logging is
        # CPU an overloaded worker does not have)
        raise HTTPException(status_code=400, detail="The client disconnected before its request body arrived") from None
    return b"".join(chunks)


def parse_json(raw: bytes) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Body is not valid JSON") from exc


async def read_capped_json(request: Request, limit: int) -> Any:
    """Read the body with a hard cap before parsing it (FastAPI would otherwise buffer it all)."""
    return parse_json(await read_capped_body(request, limit))


def server_error(what: str, exc: BaseException, **fields: Any) -> HTTPException:
    ref = new_ref()
    # the traceback frames next to the ref (X3): where it failed, never the message or the locals
    log(f"{what} FAILED", ref=ref, error=type(exc).__name__, frames=frames(exc), **fields)
    return HTTPException(status_code=500, detail=f"Something went wrong; please try again (ref {ref})")
