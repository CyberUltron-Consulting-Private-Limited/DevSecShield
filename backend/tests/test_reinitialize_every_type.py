"""Reinitialize through the route, for every scan type it can send and every input context each one takes (#33; PR
#57 review, round 2, F5).

For each (type, context) of ``start_scan.SCAN_TASKS`` (SAST, IaC: repository, archive; SBOM/SCA, CBOM, AI BOM:
repository, archive, uploaded BOM file; MCP, LLM, DAST: their one context), a scan paid for a cheap input and queued as
``old-<id>``, then reinitialized:

* with the input it paid for: 200, 0 credits charged, no estimate; the type's task and queue get exactly the worker
  input a new scan's dispatch formats for it; the queued run is withdrawn (revoke, and the run gate: a worker skips
  it) and only the new run can start;
* with a costlier input: priced by the server's estimator (never by the client), the difference charged once with a
  keyed ledger line, the costlier input sent; no credential (PAT, MCP headers, API key, DAST password) is stored in
  the scan's estimate or the ledger;
* with a balance too small for the difference: 402, and the scan, its estimate, the balance and the gate unchanged,
  nothing sent;
* replayed (the client retries a reinitialize that succeeded): the second request is the paid input, charged 0;
* worker redelivery: a redelivered new run runs again (it is the paid run), the withdrawn one is skipped again.

Context transitions (a repository scan reinitialized with an archive, an archive with a BOM file...) are other
inputs: priced and charged the difference, the new context sent.

Hermetic: SQLite + TestClient, fake Celery (with the run gate's collection), fake S3, fake estimator that formats the
input like the real one (target checks, upload) and prices it from what it measures.
"""
from __future__ import annotations

import asyncio
import io
import itertools
import json
import os
import secrets
import sys
import types
import zipfile
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))  # generated: no key-shaped literal in the tree

from backend.new_models import Scan, Team, TeamMembership, User  # noqa: E402
from backend.utilities.db.schemas import StartScanPayload  # noqa: E402
from backend.utilities.scan import credit_estimate  # noqa: E402
from backend.utilities.scan.start_scan import SCAN_TASKS  # noqa: E402
from run_gate_fake import GateCollection, worker_begins  # noqa: E402

PAT = "-".join(("pat", "t5", secrets.token_hex(4)))  # generated at run time: no token-shaped literal
MCP_LOW, MCP_HIGH = "Bearer " + secrets.token_hex(8), "Bearer " + secrets.token_hex(8)
LLM_KEY = "k-" + secrets.token_hex(8)
DAST_PASSWORD = secrets.token_hex(6)
SECRETS = (PAT, MCP_LOW, MCP_HIGH, LLM_KEY, DAST_PASSWORD)
MCP_INVENTORY = {MCP_LOW: 4, MCP_HIGH: 48}  # the tools, prompts and resources each credential lists


def _zip(size: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr(zipfile.ZipInfo("src/a.txt", date_time=(2020, 1, 1, 0, 0, 0)), b"a" * size)
    return buf.getvalue()


def _bom(components: int) -> bytes:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                       "components": [{"type": "library", "name": f"c{i}"} for i in range(components)]}).encode()


def _repo(branch: str = "main") -> dict:
    return {"repo_context": {"mode": "github", "repo_url": "https://github.com/acme/app", "PAT": PAT,
                             "branch": branch}}


EXTRA = {"sast": {"app_lang": "python"}, "iac": {"iac_contexts": [{"mode": "terraform", "include_path_arrays": []}]}}
FILE_FLAG = {"sbom_sca": "sbom_file_used", "cbom": "cbom_file_used", "ai_bom": "ai_bom_file_used"}


def _payload(kind: str, context: str, size: str) -> tuple[str, bytes | None]:
    """(start payload JSON, uploaded file) of a cheap or costly input of this type and context."""
    costly = size == "costly"
    extra = EXTRA.get(kind, {})
    if context == "repo":
        return json.dumps({kind: {**_repo("release" if costly else "main"), **extra}}), None
    if context == "zip":
        return json.dumps({kind: {"zip_file_used": True, **extra}}), _zip(900 if costly else 150)
    if context == "file":
        return json.dumps({kind: {FILE_FLAG[kind]: True}}), _bom(30 if costly else 4)
    if kind == "mcp":
        return json.dumps({"mcp": {"server_url": "https://mcp.example/mcp", "server_mode": "httpstreamable",
                                   "headers": {"Authorization": MCP_HIGH if costly else MCP_LOW}}}), None
    if kind == "llm":
        return json.dumps({"llm": {"model_type": "openai", "model_name": "gpt-x", "generations": 8 if costly else 1,
                                   "api_key": LLM_KEY}}), None
    if kind == "dast":
        return json.dumps({"dast": {"target_url": "https://app.example/", "max_urls": 600 if costly else 50,
                                    "auth": {"login_url": "https://app.example/login", "xpath_of_username_field": "//u",
                                             "xpath_of_password_field": "//p", "username": "qa",
                                             "password": DAST_PASSWORD, "xpath_of_submit_button": "//b"}}}), None
    raise AssertionError((kind, context))


CONTEXTS = [(kind, context) for kind in sorted(SCAN_TASKS) for context in {
    "sast": ("repo", "zip"), "iac": ("repo", "zip"), "sbom_sca": ("repo", "zip", "file"),
    "cbom": ("repo", "zip", "file"), "ai_bom": ("repo", "zip", "file"),
    "mcp": ("server",), "llm": ("model",), "dast": ("target",)}[kind]]
TRANSITIONS = [("cbom", "repo", "zip"), ("cbom", "zip", "file"), ("cbom", "file", "repo"), ("sbom_sca", "repo", "file"),
               ("ai_bom", "zip", "repo"), ("sast", "repo", "zip"), ("iac", "zip", "repo")]


def test_the_matrix_covers_every_type_the_route_can_send():
    assert {kind for kind, _ in CONTEXTS} == set(SCAN_TASKS)


async def _fake_estimate(scan_type, engine, start_scan_payload, uploaded_file=None):
    """Formats the input as the real estimator does (the target checks, the upload), then prices what it measures."""
    from backend.utilities.scan import format_input

    await format_input.format_input_for_scan(scan_type=scan_type, start_scan_payload=start_scan_payload,
                                             uploaded_file=uploaded_file)
    WORLD["estimates"].append(scan_type)
    section = getattr(start_scan_payload, scan_type)
    if scan_type == "mcp":
        return MCP_INVENTORY.get((section.headers or {}).get("Authorization"), 0) * 0.25
    if scan_type == "llm":
        return section.generations * 1.5
    if scan_type == "dast":
        return section.max_urls * 0.08
    if uploaded_file is not None:
        await uploaded_file.seek(0)
        data = await uploaded_file.read()
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return zf.infolist()[0].file_size / 100
        return len(json.loads(data)["components"]) * 0.5
    return 2.0 if section.repo_context.branch == "main" else 5.0


WORLD: dict = {}


class FakeCelery:
    def __init__(self):
        self.sent: list[tuple[str, dict, str, str]] = []
        self.revoked: list[str] = []
        self.marks = types.SimpleNamespace(update_one=lambda flt, _u, upsert=False: None)
        self.gate = GateCollection()
        self.control = types.SimpleNamespace(revoke=lambda task_id, **_kw: self.revoked.append(task_id))
        self.backend = types.SimpleNamespace(database={"scan_cancellations": self.marks, "scan_run_gate": self.gate})

    def send_task(self, name, kwargs, queue, task_id=None):
        task_id = task_id or f"start-{len(self.sent) + 1}"
        self.sent.append((name, kwargs, queue, task_id))
        return types.SimpleNamespace(id=task_id)

    def AsyncResult(self, task_id):  # noqa: N802 (Celery's name)
        return types.SimpleNamespace(state="PENDING", result=None, info=None, traceback=None)


@pytest.fixture()
def world(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SQLModel.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(Team(id=1, name="one", credit_balance=100.0))
        s.add(User(id=1, email="u1@example.test", password="x", first_name="u", last_name="1", default_team_id=1))
        s.add(TeamMembership(team_id=1, user_id=1, role="admin"))
        s.commit()
    celery = FakeCelery()
    WORLD.clear()
    WORLD.update(estimates=[], uploads=[], deleted=[])

    from backend.routers import scans as scans_router
    from backend.utilities.celery import celery_connection as cc
    from backend.utilities.dast import ssrf
    from backend.utilities.db import s3_utils
    from backend.utilities.scan import claim_token, estimate_scan, format_input
    from backend.utilities.scan import start_scan as start_mod
    from backend.utilities.team import credits as credits_mod
    from backend.utilities.team import validation

    def fake_upload(fileobj, extension=".zip"):
        WORLD["uploads"].append(fileobj.getvalue())
        return {"bucket": "test-bucket", "object_name": f"obj-{len(WORLD['uploads'])}{extension}"}

    async def fake_user(_engine, authorization):
        return types.SimpleNamespace(id=1)

    ids = itertools.count(1)
    monkeypatch.delenv("DAST_ALLOWED_PRIVATE", raising=False)
    monkeypatch.delenv("GIT_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(ssrf, "_resolve_ips", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(scans_router, "get_db", lambda: engine)
    monkeypatch.setattr(scans_router, "get_user_from_header_or_raise_exception", fake_user)
    monkeypatch.setattr(scans_router, "check_if_user_is_in_team", validation.check_if_user_is_in_team)
    monkeypatch.setattr(estimate_scan, "estimate_credits", _fake_estimate)
    monkeypatch.setattr(credits_mod, "get_db", lambda: engine)
    monkeypatch.setattr(cc, "get_celery_app", lambda: celery)
    monkeypatch.setattr(start_mod, "get_celery_app", lambda: celery)
    monkeypatch.setattr(claim_token, "new_task_id", lambda: f"new-{next(ids)}")
    monkeypatch.setattr(format_input, "upload_file", fake_upload)
    monkeypatch.setattr(s3_utils, "delete_file", lambda bucket, key: WORLD["deleted"].append(key) or True)
    from backend.main import app

    return TestClient(app), engine, celery


def _seed(engine, scan_id: int, kind: str, context: str) -> float:
    """A scan of this type paid for the cheap input of this context and queued as old-<id>; returns its price."""
    payload, data = _payload(kind, context, "cheap")
    price = asyncio.run(_price(kind, payload, data))
    section = getattr(StartScanPayload.model_validate_json(payload), kind).model_dump(mode="json")
    estimate = {**credit_estimate.input_digest(kind, section, data),
                "minimum": credit_estimate.minimum_credits(kind, section), "credits": price}
    with Session(engine) as s:
        s.add(Scan(id=scan_id, team_id=1, owner_user_id=1, scan_type=kind, scan_status="pending",
                   task_id=f"old-{scan_id}", credit_consumed=price, credit_charged=price, credit_estimate=estimate))
        s.commit()
    return price


async def _price(kind: str, payload: str, data: bytes | None) -> float:
    """The server's price of an input (the fake estimator and the type's minimum), measured without side effects."""
    from fastapi import UploadFile

    saved = {k: list(v) for k, v in WORLD.items()}
    upload = UploadFile(file=io.BytesIO(data), filename="input") if data is not None else None
    raw = await _fake_estimate(kind, None, StartScanPayload.model_validate_json(payload), upload)
    WORLD.update(saved)
    section = getattr(StartScanPayload.model_validate_json(payload), kind).model_dump(mode="json")
    return credit_estimate.priced(kind, section, raw)


def _reinit(client, scan_id: int, kind: str, payload: str, data: bytes | None):
    files = {"uploaded_file": ("input", data, "application/octet-stream")} if data is not None else None
    return client.post(f"/1/{kind}/scan/{scan_id}/reinitialize", data={"start_scan_payload_string": payload},
                       files=files, headers={"Authorization": "Bearer 1"})


def _expected_kwargs(kind: str, payload: str, data: bytes | None) -> dict:
    """What a new scan's dispatch formats for this input (format_input_for_scan), with each upload as its bytes."""
    from fastapi import UploadFile

    from backend.utilities.scan import format_input

    saved = {k: list(v) for k, v in WORLD.items()}
    upload = UploadFile(file=io.BytesIO(data), filename="input") if data is not None else None
    kwargs = asyncio.run(format_input.format_input_for_scan(
        scan_type=kind, start_scan_payload=StartScanPayload.model_validate_json(payload), uploaded_file=upload))
    out = _with_upload_bytes(kwargs)
    WORLD.update(saved)
    return out


def _with_upload_bytes(kwargs: dict) -> dict:
    out = dict(kwargs)
    for key in ("zip_dict_context", "file_dict_context"):
        ctx = out.get(key)
        if isinstance(ctx, dict) and str(ctx.get("object_name", "")).startswith("obj-"):
            index = int(ctx["object_name"][4:].split(".")[0]) - 1
            out[key] = {"bytes": WORLD["uploads"][index], "suffix": Path(ctx["object_name"]).suffix}
    return out


def _balance(engine) -> float:
    with Session(engine) as s:
        return s.get(Team, 1).credit_balance


def _scan(engine, scan_id: int) -> Scan:
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        s.expunge(scan)
        return scan


def _ledger(engine) -> list[dict]:
    with engine.connect() as conn:
        rows = [dict(r._mapping) for r in conn.execute(sa.text("SELECT * FROM creditledger ORDER BY id"))]
    return [{**r, "detail": json.loads(r["detail"]) if isinstance(r["detail"], str) else r["detail"]} for r in rows]


def _worker(kind: str) -> str:
    return SCAN_TASKS[kind][0].split(".")[0]


def _no_secret_stored(engine, scan_id: int) -> None:
    stored = json.dumps(_scan(engine, scan_id).credit_estimate, default=str) + json.dumps(_ledger(engine), default=str)
    for secret in SECRETS:
        assert secret not in stored and secret.split()[-1] not in stored


@pytest.mark.parametrize("kind, context", CONTEXTS)
def test_the_paid_input_again_is_free_and_sends_exactly_that_input_to_the_types_task(world, kind, context):
    client, engine, celery = world
    paid = _seed(engine, 10, kind, context)
    payload, data = _payload(kind, context, "cheap")
    r = _reinit(client, 10, kind, payload, data)
    assert r.status_code == 200, r.text
    assert (r.json()["credits_charged"], r.json()["credits_total"]) == (0.0, paid)
    assert WORLD["estimates"] == [] and _balance(engine) == 100.0 and _ledger(engine) == []
    ((name, kwargs, queue, task),) = celery.sent
    assert (name, queue, task) == (*SCAN_TASKS[kind], "new-1")
    assert _with_upload_bytes(kwargs) == _expected_kwargs(kind, payload, data)
    assert celery.revoked == ["old-10"]
    assert (worker_begins(celery.gate, "old-10", _worker(kind)), worker_begins(celery.gate, "new-1", _worker(kind))) \
        == ("skip", "run")
    scan = _scan(engine, 10)
    assert (scan.scan_status, scan.task_id, scan.credit_charged) == ("pending", "new-1", paid)


@pytest.mark.parametrize("kind, context", CONTEXTS)
def test_a_costlier_input_is_priced_by_the_server_and_its_difference_charged_once(world, kind, context):
    client, engine, celery = world
    paid = _seed(engine, 11, kind, context)
    payload, data = _payload(kind, context, "costly")
    price = asyncio.run(_price(kind, payload, data))
    difference = round(price - paid, 2)
    assert difference > 0, (kind, context, paid, price)
    r = _reinit(client, 11, kind, payload, data)
    assert r.status_code == 200, r.text
    assert (r.json()["credits_charged"], r.json()["credits_total"], r.json()["credits_required"]) == \
        (difference, round(paid + difference, 4), price)
    assert WORLD["estimates"] == [kind]
    assert _balance(engine) == round(100.0 - difference, 4)
    (line,) = _ledger(engine)
    assert (line["reason"], line["delta_mc"], line["movement_key"], line["scan_id"]) == \
        ("scan_reinitialize_charge", -round(difference * 1000), "scan:11:reinit:new-1", 11)
    ((name, kwargs, queue, _task),) = celery.sent
    assert (name, queue) == SCAN_TASKS[kind]
    assert _with_upload_bytes(kwargs) == _expected_kwargs(kind, payload, data)  # the costlier input is what runs
    assert _scan(engine, 11).credit_charged == round(paid + difference, 4)
    _no_secret_stored(engine, 11)


@pytest.mark.parametrize("kind, context", CONTEXTS)
def test_a_balance_too_small_for_the_difference_changes_nothing(world, kind, context):
    client, engine, celery = world
    paid = _seed(engine, 12, kind, context)
    before = _scan(engine, 12)
    with Session(engine) as s:
        s.get(Team, 1).credit_balance = 0.0
        s.commit()
    payload, data = _payload(kind, context, "costly")
    r = _reinit(client, 12, kind, payload, data)
    assert r.status_code == 402 and r.json()["code"] == "insufficient_credits", r.text
    after = _scan(engine, 12)
    assert (after.scan_status, after.task_id, after.credit_charged, after.credit_estimate) == \
        ("pending", "old-12", paid, before.credit_estimate)
    assert _balance(engine) == 0.0 and _ledger(engine) == [] and celery.sent == [] and celery.revoked == []
    assert celery.gate.docs == {}  # the queued run was never withdrawn


@pytest.mark.parametrize("kind, context", CONTEXTS)
def test_a_replayed_reinitialize_is_charged_once_and_redeliveries_run_only_the_paid_run(world, kind, context):
    """The client retries a reinitialize that succeeded (a lost response): the second request is the input already
    paid for, so it is charged nothing and replaces the first one's queued run. A worker redelivering the scan's run
    (task_acks_late after a worker crash) runs it again; the withdrawn runs are skipped again."""
    client, engine, celery = world
    paid = _seed(engine, 13, kind, context)
    payload, data = _payload(kind, context, "costly")
    first = _reinit(client, 13, kind, payload, data)
    second = _reinit(client, 13, kind, payload, data)
    assert first.status_code == second.status_code == 200, (first.text, second.text)
    difference = first.json()["credits_charged"]
    assert difference > 0 and second.json()["credits_charged"] == 0.0
    assert _balance(engine) == round(100.0 - difference, 4) and len(_ledger(engine)) == 1
    assert _scan(engine, 13).credit_charged == round(paid + difference, 4)
    assert [t for *_x, t in celery.sent] == ["new-1", "new-2"] and celery.revoked == ["old-13", "new-1"]
    worker = _worker(kind)
    for _delivery in range(2):
        assert [worker_begins(celery.gate, t, worker) for t in ("old-13", "new-1", "new-2")] == ["skip", "skip", "run"]


@pytest.mark.parametrize("kind, start, then", TRANSITIONS)
def test_another_input_context_is_another_input(world, kind, start, then):
    client, engine, celery = world
    paid = _seed(engine, 14, kind, start)
    payload, data = _payload(kind, then, "costly")
    price = asyncio.run(_price(kind, payload, data))
    r = _reinit(client, 14, kind, payload, data)
    assert r.status_code == 200, r.text
    assert r.json()["credits_charged"] == round(max(0.0, price - paid), 2) and WORLD["estimates"] == [kind]
    ((_name, kwargs, _queue, _task),) = celery.sent
    assert _with_upload_bytes(kwargs) == _expected_kwargs(kind, payload, data)
    _no_secret_stored(engine, 14)
