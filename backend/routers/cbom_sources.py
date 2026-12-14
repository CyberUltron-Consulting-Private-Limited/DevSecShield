"""CBOM Sources: scan nodes, collection sources, settings, evidence and collection runs for a team.

All routes are ``/{team_id}/cbom/sources/...`` and need a member of that team (the existing 403 for
non-members stays).  Inside a team:

* a record of another team, or a missing record, is a 404;
* changing a source or node needs its creator or a team admin, otherwise a 400 (never a 403, which
  signs the user out of the frontend);
* team settings need an admin, except that any member may *switch on* the network stop;
* a stale form gets a 409 (``expected_version`` does not match ``row_version``).

Secrets are write-only: they are accepted in ``secrets`` on create/update, stored encrypted, and
never returned.  Responses carry ``secrets_set`` (names) instead.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import tempfile
from typing import IO, Annotated, Any, Iterator

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import String, cast, func, or_, update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.new_models import (
    SCAN_NODE_NAME_INDEX,
    CbomCollectedAsset,
    CbomCollectionAuditEvent,
    CbomCollectionJob,
    CbomCollectionRun,
    CbomCollectionSettings,
    CbomCollectionSource,
    CbomEvidenceArea,
    CbomEvidenceVendor,
    CbomScanNode,
    Scan,
    Team,
)
from backend.routers import cbom_node_artifacts as NODE_ARTIFACTS  # install links (one-paste node install)
from backend.utilities.cbom_sources import agility as AGILITY
from backend.utilities.cbom_sources.bom_signing import signature_headers
from backend.utilities.cbom_sources import agility_rollup as AGILITY_ROLLUP
from backend.utilities.cbom_sources import http as _cbom_http
from backend.utilities.rbac.policy import Access
from backend.utilities.cbom_sources import agents as AG
from backend.utilities.cbom_sources import limits as LIM
from backend.utilities.cbom_sources import pqc_targets as PQT
from backend.utilities.cbom_sources import held as HELD
from backend.utilities.cbom_sources import regulated_entity as REG_ENTITY
from backend.utilities.cbom_sources import host_key_resets as HKR  # #150
from backend.utilities.cbom_sources import jobs as J
from backend.utilities.cbom_sources import run_status as RUN_STATUS
from backend.utilities.cbom_sources import source_cap as SOURCE_CAP
from backend.utilities.cbom_sources import targets as T
from backend.utilities.cbom_sources import vault_support as VAULT_SUPPORT  # #364
from backend.utilities.cbom_sources.aws_validate import validate_aws_role
from backend.utilities.cbom_sources.common import audit, iso_z, log, new_ref, new_token, sha256_hex, utcnow
from backend.utilities.cbom_sources.crypto import decrypt_secrets, encrypt_secrets, scrub, warn_if_key_is_weak
from backend.utilities.cbom_sources import evidence as EVIDENCE
from backend.utilities.cbom_sources.evidence import AREAS, CONFIDENCE, VENDOR_LINK_DAYS, clean_answers
from backend.utilities.cbom_sources.sshca import sources as SSHCA_SOURCES  # F1.4
from backend.utilities.cbom_sources.http import (
    PRIVATE,
    CbomRoute,
    ObjectId,
    TeamId,
    authorize,
    bad_request,
    bump_version,
    check_version,
    is_team_admin,
    read_limiter,
    require_admin,
    require_owner_or_admin,
    server_error,
    write_limiter,
)
from backend.utilities.cbom_sources import cdx_xml as CDX_XML
from backend.utilities.cbom_sources import export_slots as EXPORT_SLOTS
from backend.utilities.pdf.report_http import busy_refusal
from backend.utilities.cbom_sources import inventory as INV
from backend.utilities.cbom_sources import posture as POSTURE
from backend.utilities.cbom_sources import q0register as Q0REG
from backend.utilities.cbom_sources import qgrade as QGRADE
from backend.utilities.cbom_sources import qgrade_store as QSTORE
from backend.utilities.cbom_sources import run_deliverables as RUN_DELIVERABLES
from backend.utilities.cbom_sources import run_list as RUN_LIST
from backend.utilities.cbom_sources import run_parity as RUN_PARITY
from backend.utilities.cbom_sources import run_results as RUN_RESULTS
from backend.utilities.cbom_sources import run_tickets as RUN_TICKETS
from backend.utilities.cbom_sources import runs as RUNS
from backend.utilities.cbom_sources import run_assets as RUN_ASSETS
from backend.utilities.cbom_sources import schedules as SCHED
from backend.utilities.cbom_sources.classify import ASSET_TYPES
from backend.utilities.cbom_sources.kinds import (KINDS, METADATA_FIELDS, credential_target_problem, ct_discovery_enabled,
                                                validate_secret_value)
from backend.utilities.cbom_sources.planning import RATES_C, RangeContext, credits, network_sweep_totals, node_status, \
    plan_run, source_targets
from backend.utilities.cbom_sources.schemas import (
    AreaUpdate,
    EstimateBody,
    NodeCreate,
    NodeUpdate,
    proxy_inspect_problem,
    RunCreate,
    SettingsUpdate,
    SourceCreate,
    SourceUpdate,
    StopAll,
    VendorCreate,
    VendorUpdate,
)
from backend.utilities.cbom_sources.node_release import server_release
from backend.utilities.cbom_sources.serialize import (
    last_collects,
    pca_reads,
    public_area,
    public_job,
    public_node,
    public_run,
    public_settings,
    public_source,
    public_vendor,
    schedule_names,
)
from backend.utilities.cbom_sources.settings import ensure_evidence_areas, get_or_create_settings
from backend.utilities.cbom_sources import oci_keys
from backend.utilities.cbom_sources.templates import (
    AWS_NOT_CONFIGURED, TEMPLATE_NAMES, aws_collection_configured, cloudformation_template, oci_stack_zip, template_text)

import os

router = APIRouter(tags=["cbom-sources"], route_class=CbomRoute)
access = Access(lambda: _cbom_http.get_db())  # route policies (utilities/rbac): the same database as authorize()
AuthHeader = Annotated[str | None, Header()]
READ = [Depends(read_limiter)]
WRITE = [Depends(write_limiter)]
BASE = "/{team_id}/cbom/sources"
REGISTRATION_TTL = _dt.timedelta(hours=24)
# Cap on agentless scan nodes: utilities/cbom_sources/limits.py (CBOM_MAX_AGENTLESS_NODES; F1.1, was 50 fixed here).
# the team's source cap: utilities/cbom_sources/source_cap.py (CBOM_MAX_SOURCES, per-team CBOM_MAX_SOURCES_TEAMS; #224)
MAX_VENDORS = 100

warn_if_key_is_weak()


async def _run(what: str, team_id: int, fn, *args) -> Any:
    try:
        return await run_in_threadpool(fn, *args)
    except HTTPException:
        raise
    except Exception as exc:
        raise server_error(f"cbom sources {what}", exc, team=team_id) from None


def _ok(payload: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status_code, headers=PRIVATE)


def _today(now: _dt.datetime) -> _dt.date:
    return now.date()


def _get_owned(session: Session, model, object_id: int, team_id: int, what: str):
    row = session.get(model, object_id)
    if row is None or row.team_id != team_id:
        raise HTTPException(status_code=404, detail=f"{what} not found")
    return row


def _team_node(session: Session, team_id: int, node_id: int | None) -> CbomScanNode | None:
    if node_id is None:
        return None
    node = session.get(CbomScanNode, node_id)
    if node is None or node.team_id != team_id:
        raise HTTPException(status_code=400, detail="node_id: scan node not found in this team")
    return node


def _node_counts(session: Session, team_id: int, settings: CbomCollectionSettings) -> dict[int, dict[str, int]]:
    counts: dict[int, dict[str, int]] = {}
    sources = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)).all()
    ctx = RangeContext.of_sources(list(sources), settings)  # once for every range (review of #273)
    for source in sources:
        if source.node_id is None:
            continue
        c = counts.setdefault(source.node_id, {"targets": 0, "sources": 0})
        c["sources"] += 1
        info = source_targets(source, settings, ctx)
        if KINDS.get(source.kind) and KINDS[source.kind].group in ("servers", "network"):
            c["targets"] += int(info["units"])
        else:
            c["targets"] += 1
    return counts


# ============================================================================ overview
def _overview(engine, team_id: int, user_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        J.safe_reap(session, now, team_id=team_id)
        nodes = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
        statuses = [node_status(n, now) for n in nodes]
        sources = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == team_id)).all()
        ctx = RangeContext.of_sources(list(sources), settings)  # once for every range (review of #273)
        groups: dict[str, dict[str, Any]] = {}
        for source in sources:
            spec = KINDS.get(source.kind)
            if spec is None:
                continue
            g = groups.setdefault(spec.group, {"sources": 0, "units": 0, "by_kind": {}, "failed_tests": 0})
            g["sources"] += 1
            g["units"] += int(source_targets(source, settings, ctx)["units"])
            g["by_kind"][source.kind] = g["by_kind"].get(source.kind, 0) + 1
            if source.last_test_status == "failed":
                g["failed_tests"] += 1
        everything = {"servers": True, "kubernetes": True, "databases": True, "cloud": True, "network": True}
        plan = plan_run(session, team_id, settings, now, include=everything)
        state = _evidence_state(session, team_id, now)
        skipped = plan.public()["skipped"]
        for node, status in zip(nodes, statuses):
            if status == "offline":
                skipped.append({"kind": "scan_node", "name": node.name, "node_id": node.id, "status": "waiting",
                                "reason": f"Scan node {node.name} is offline; its jobs wait until it reconnects"})
            elif status == "registration_expired":
                skipped.append({"kind": "scan_node", "name": node.name, "node_id": node.id, "status": "skipped",
                                "reason": f"Scan node {node.name}: registration token expired; generate a new one"})
        for gap in state["q0_gaps"]:  # one row per counted gap, with its own reason (FP-5, OB-3)
            if gap["counted"]:
                skipped.append({"kind": "evidence", "name": gap["title"], "area_key": gap["area_key"],
                                "vendor_id": gap["vendor_id"], "gap_id": gap["id"], "status": "gap",
                                "gap_reason": gap["reason"],
                                "reason": f"{gap['title']}: {gap['text']}. It will appear as a Q0 gap"})
        if settings.stop_all_network:
            skipped.append({"kind": "network", "name": "Network TLS", "status": "skipped",
                            "reason": "Network scanning is stopped"})
        code_scans = session.exec(
            select(func.count()).select_from(Scan).where(Scan.team_id == team_id, Scan.scan_type == "cbom")
        ).one()
        team = session.get(Team, team_id)
        return {
            "server_time": iso_z(now),
            "viewer": {"user_id": user_id, "is_admin": is_team_admin(session, user_id, team_id)},
            "credit_balance": round(float(team.credit_balance or 0), 2) if team else 0,
            "rates": {k: credits(v) for k, v in RATES_C.items()},
            "nodes": {"total": len(nodes), "online": statuses.count("online"), "offline": statuses.count("offline"),
                      "pending": statuses.count("pending_registration") + statuses.count("registration_expired")},
            "groups": groups,
            "plan": {**plan.public(), "skipped": skipped},
            "evidence": {"areas": len(state["areas"]), "answered": state["answered"],
                         "by_confidence": state["by_confidence"], "vendors": len(state["vendors"]),
                         "q0_gap_count": state["q0_gap_count"]},
            "code": {"cbom_scans": int(code_scans or 0)},
            "limits": {"sources": SOURCE_CAP.usage(session, team_id)},
            "settings": {k: v for k, v in public_settings(settings, now).items()
                         if k in ("stop_all_network", "next_window_start", "in_window_now", "window_timezone",
                                  "aws_external_id", "aws_collection_configured", "ct_discovery_enabled")} | {
                "network_exclusions": len(settings.network_exclusions or []),
                "ports": len(settings.ports or []), "sni_hostnames": len(settings.sni_hostnames or []),
                "cert_domains": len(settings.cert_domains or []),
            },
        }


@router.get(BASE + "/overview", dependencies=[*READ, access.team("cbom.read")], summary="Counts, skipped items and the estimate for every tab")
async def get_overview(team_id: TeamId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("overview", team_id, _overview, engine, team_id, user.id))


# ============================================================================ nodes
def _list_nodes(engine, team_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        counts = _node_counts(session, team_id, settings)
        rows = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id).order_by(CbomScanNode.id)).all()
        server = server_release()  # the shipped node build, read once per list (not per node)
        return {"server_time": iso_z(now), "nodes": [
            public_node(n, now, assigned_targets=counts.get(n.id, {}).get("targets", 0),
                        sources=counts.get(n.id, {}).get("sources", 0), server=server) for n in rows]}


@router.get(BASE + "/nodes", dependencies=[*READ, access.team("cbom.read")], summary="List scan nodes")
async def list_nodes(team_id: TeamId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("list nodes", team_id, _list_nodes, engine, team_id))


def _raise_if_name_taken(exc: IntegrityError, name: str) -> None:
    """409 when the unique (team, lower(name)) index refused the row (new_models.SCAN_NODE_NAME_INDEX)."""
    if SCAN_NODE_NAME_INDEX in str(exc.orig) or "cbomscannode.team_id, lower(name)" in str(exc.orig).lower():
        raise HTTPException(status_code=409, detail=f"A scan node named {name} already exists") from None


def _create_node(engine, team_id: int, user_id: int, body: NodeCreate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        existing = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
        # agent-mode nodes (one per Kubernetes node of a DaemonSet) have their own cap (CBOM_MAX_AGENT_NODES)
        cap = LIM.max_agentless_nodes()
        if sum(1 for n in existing if not AG.is_agent(n)) >= cap:
            raise HTTPException(status_code=400, detail=f"A team can have at most {cap} scan nodes "
                                                        "(CBOM_MAX_AGENTLESS_NODES)")
        if any(n.name.lower() == body.name.lower() for n in existing):
            raise HTTPException(status_code=409, detail=f"A scan node named {body.name} already exists")
        token = new_token("zsr_")
        node = CbomScanNode(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id, name=body.name, segment=body.segment,
            timezone=body.timezone, deployment=body.deployment, proxy_url=body.proxy_url,
            proxy_ca_pem=body.proxy_ca_pem, proxy_tls_inspect=body.proxy_tls_inspect, proxy_user=body.proxy_user,
            registration_token_hash=sha256_hex(token), registration_issued_at=now,
            registration_expires_at=now + REGISTRATION_TTL, created_at=now, last_updated=now,
        )
        try:
            session.add(node)
            session.flush()
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="node.create",
                  object_type="node", object_id=node.id, changed_fields=body.model_fields_set)
            session.commit()
        except IntegrityError as exc:  # a concurrent create with the same name won (the check above is not atomic)
            session.rollback()
            _raise_if_name_taken(exc, body.name)
            raise
        session.refresh(node)
        log("node created", team=team_id, node=node.id, by=user_id)
        return {"node": public_node(node, now), "registration_token": token,
                "install_links": NODE_ARTIFACTS.install_links(team_id, node)}


@router.post(BASE + "/nodes", dependencies=[*WRITE, access.team("cbom.write")], summary="Add a scan node; returns a one-time registration token")
async def create_node(team_id: TeamId, body: NodeCreate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("create node", team_id, _create_node, engine, team_id, user.id, body), 201)


def _get_node(engine, team_id: int, node_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        node = _get_owned(session, CbomScanNode, node_id, team_id, "Scan node")
        settings = get_or_create_settings(session, team_id)
        counts = _node_counts(session, team_id, settings).get(node.id, {})
        return {"node": public_node(node, now, assigned_targets=counts.get("targets", 0), sources=counts.get("sources", 0)),
                "server_time": iso_z(now)}


@router.get(BASE + "/nodes/{node_id}", dependencies=[*READ, access.team("cbom.read")], summary="Get a scan node")
async def get_node(team_id: TeamId, node_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("get node", team_id, _get_node, engine, team_id, node_id))


def _update_node(engine, team_id: int, user_id: int, node_id: int, body: NodeUpdate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        node = _get_owned(session, CbomScanNode, node_id, team_id, "Scan node")
        require_owner_or_admin(session, user_id, team_id, node.owner_user_id, "scan node")
        check_version(node, body.expected_version)
        changes = body.model_dump(exclude_unset=True, exclude={"expected_version"})
        if "name" in changes and changes["name"] and changes["name"].lower() != node.name.lower():
            clash = session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()
            if any(n.id != node.id and n.name.lower() == changes["name"].lower() for n in clash):
                raise HTTPException(status_code=409, detail=f"A scan node named {changes['name']} already exists")
        for key, value in changes.items():
            if key == "name" and not value:
                continue
            setattr(node, key, value)
        if {"proxy_url", "proxy_ca_pem", "proxy_tls_inspect"} & set(changes):
            # #202: a node whose proxy is removed has nothing left to inspect: inspection goes off with it (the edit
            # dialog has no inspection box); turning inspection on needs the proxy and its CA, as on create
            if node.proxy_tls_inspect and not (node.proxy_url or "").strip() and not changes.get("proxy_tls_inspect"):
                node.proxy_tls_inspect = False
                changes["proxy_tls_inspect"] = False
            problem = proxy_inspect_problem(node.proxy_tls_inspect, node.proxy_url, node.proxy_ca_pem)
            if problem:
                raise HTTPException(status_code=400, detail=problem)
        node.row_version += 1
        node.updated_by_user_id = user_id
        node.last_updated = now
        session.add(node)
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="node.update",
              object_type="node", object_id=node.id, changed_fields=changes.keys())
        try:
            session.commit()
        except IntegrityError as exc:  # a concurrent create or rename took the name
            session.rollback()
            _raise_if_name_taken(exc, changes.get("name") or node.name)
            raise
        session.refresh(node)
        log("node updated", team=team_id, node=node.id, by=user_id)
        return {"node": public_node(node, now)}


@router.patch(BASE + "/nodes/{node_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Edit a scan node")
async def update_node(team_id: TeamId, node_id: ObjectId, body: NodeUpdate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("update node", team_id, _update_node, engine, team_id, user.id, node_id, body))


POOL_NODE_NO_TOKEN = ("This node belongs to an agent pool: its pod enrolls again by itself with the pool token, so it "
                      "never needs a registration token. Use Reset if its credential may have leaked.")


def _new_registration(engine, team_id: int, user_id: int, node_id: int, reset: bool) -> dict:
    now = utcnow()
    with Session(engine) as session:
        node = _get_owned(session, CbomScanNode, node_id, team_id, "Scan node")
        require_owner_or_admin(session, user_id, team_id, node.owner_user_id, "scan node")
        # A node of an agent pool (a DaemonSet pod) takes itself back with the pool token once its credential is
        # revoked (agents.node_to_rebind), so a reset issues no registration token for it: one would only be shown
        # as a standalone install command for a pod (lab UI r1 N1) and be a second way to take the node.  A node
        # whose pool was deleted (pool_id set to NULL) is a standalone node again and gets a token as before.
        pooled = node.pool_id is not None
        if pooled and not reset:
            raise HTTPException(status_code=409, detail=POOL_NODE_NO_TOKEN)
        token = None if pooled else new_token("zsr_")
        values = dict(registration_token_hash=sha256_hex(token) if token else None,
                      registration_issued_at=now if token else None,
                      registration_expires_at=now + REGISTRATION_TTL if token else None,
                      row_version=node.row_version + 1, updated_by_user_id=user_id, last_updated=now)
        stmt = update(CbomScanNode).where(CbomScanNode.id == node.id, CbomScanNode.team_id == team_id)
        if reset:
            # the credential and its replay window go together (S1): the next enrollment starts a fresh window, and
            # a request signed before the Reset can no longer step it (the window UPDATE requires the old token)
            values.update(node_token_hash=None, enrolled_at=None, last_heartbeat_at=None, replay_hwm=0, replay_bits=0)
        else:
            stmt = stmt.where(CbomScanNode.enrolled_at.is_(None), CbomScanNode.node_token_hash.is_(None))  # type: ignore[union-attr]
        if session.exec(stmt.values(**values)).rowcount != 1:
            raise HTTPException(status_code=409, detail="This node has already registered. Use Reset to register it again.")
        if reset:
            # its claimed jobs go back to the queue: a pinned job keeps its node, a segment job goes back to its
            # segment (any signed node of it may take it; S6)
            session.exec(
                update(CbomCollectionJob)
                .where(CbomCollectionJob.node_id == node.id, CbomCollectionJob.status == "claimed")
                .values(status="pending", lease_id=None, lease_expires_at=None, node_id=J._requeue_node())
            )
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id,
              action="node.reset" if reset else "node.token", object_type="node", object_id=node.id)
        session.commit()
        session.refresh(node)
        log("node reset" if reset else "node token regenerated", team=team_id, node=node.id, by=user_id,
            pool=node.pool_id)
        # None for a pool node: nothing to copy, its pod enrolls again by itself (and no install links)
        return {"node": public_node(node, now), "registration_token": token,
                "install_links": NODE_ARTIFACTS.install_links(team_id, node) if token else None}


@router.post(BASE + "/nodes/{node_id}/registration-token", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Issue a new registration token for a node that has not registered")
async def regenerate_token(team_id: TeamId, node_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("node token", team_id, _new_registration, engine, team_id, user.id, node_id, False))


@router.post(BASE + "/nodes/{node_id}/reset", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Revoke the node's credential and issue a new registration token (none for an agent pool node)")
async def reset_node(team_id: TeamId, node_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("node reset", team_id, _new_registration, engine, team_id, user.id, node_id, True))


def _delete_node(engine, team_id: int, user_id: int, node_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        node = _get_owned(session, CbomScanNode, node_id, team_id, "Scan node")
        require_owner_or_admin(session, user_id, team_id, node.owner_user_id, "scan node")
        users = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.node_id == node.id)).all()
        if AG.is_agent(node):  # an agent node's own host source goes with it (it can serve no other node)
            for source in [s for s in users if s.kind == AG.HOST_KIND]:
                _remove_source(session, source, team_id, user_id, now)
            session.flush()
            users = [s for s in users if s.kind != AG.HOST_KIND]
        if users:
            names = ", ".join(s.name for s in users[:5]) + (" and more" if len(users) > 5 else "")
            raise HTTPException(status_code=400, detail=f"Move or delete the sources that use this node first: {names}")
        # Open jobs end with guarded UPDATEs (S6 + the S-6 race): a segment job goes back to its segment, a pinned
        # job is cancelled; a job a result ended meanwhile is left as it ended, and only the rows these UPDATEs
        # changed are marked refund-due (never a second refund, never a success overwritten).
        open_ids = list(session.exec(select(CbomCollectionJob.id).where(
            CbomCollectionJob.node_id == node.id, CbomCollectionJob.status.in_(J.OPEN))).all())  # type: ignore[attr-defined]
        cancelled: list[int] = []
        if open_ids:
            session.exec(
                update(CbomCollectionJob)
                .where(CbomCollectionJob.id.in_(open_ids), CbomCollectionJob.status.in_(J.OPEN),  # type: ignore[union-attr]
                       CbomCollectionJob.node_segment.is_not(None))  # type: ignore[union-attr]
                .values(status="pending", node_id=None, lease_id=None, lease_expires_at=None)
                .execution_options(synchronize_session=False))
            cancelled = [row[0] for row in session.exec(
                update(CbomCollectionJob)
                .where(CbomCollectionJob.id.in_(open_ids), CbomCollectionJob.status.in_(J.OPEN),  # type: ignore[union-attr]
                       CbomCollectionJob.node_segment.is_(None))  # type: ignore[union-attr]
                .values(status="cancelled", finished_at=now, error="Scan node deleted", lease_id=None,
                        lease_expires_at=None)
                .returning(CbomCollectionJob.id).execution_options(synchronize_session=False)).all()]
        session.expire_all()
        for job in session.exec(select(CbomCollectionJob).where(CbomCollectionJob.node_id == node.id)).all():
            if job.id in cancelled:
                if job.kind == "collect":
                    J.refund_job(session, job)
                J.touch_run(session, job.run_id)
                J.settle_after_commit(session, job.run_id)
            job.params = {**(job.params or {}), "node_name": node.name}
            job.node_id = None
            session.add(job)
        session.flush()
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="node.delete",
              object_type="node", object_id=node.id)
        session.delete(node)
        session.commit()
        log("node deleted", team=team_id, node=node_id, by=user_id)
        return {"deleted": node_id}


@router.delete(BASE + "/nodes/{node_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Delete a scan node with no sources")
async def delete_node(team_id: TeamId, node_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("delete node", team_id, _delete_node, engine, team_id, user.id, node_id))


# ============================================================================ sources
def _validate_config(kind: str, config: dict[str, Any]):
    spec = KINDS[kind]
    try:
        return spec.model.model_validate(config)
    except ValidationError as exc:
        err = bad_request(exc)
        raise err from None
    except ValueError as exc:
        raise bad_request(exc) from None


def _check_refs(session: Session, team_id: int, kind: str, cfg: Any) -> None:
    ref = getattr(cfg, "cloud_source_id", None) if kind == "kubernetes" else getattr(cfg, "aws_source_id", None) if kind == "ca_connector" else None
    if ref is None:
        return
    target = session.get(CbomCollectionSource, ref)
    wanted = ("aws_account", "azure_subscription", "gcp_project", "oci_tenancy") if kind == "kubernetes" else ("aws_account",)
    if target is None or target.team_id != team_id or target.kind not in wanted:
        raise HTTPException(status_code=400, detail="The linked cloud account was not found in this team")


def _merge_secrets(kind: str, cfg: Any, current: dict[str, str], provided: dict[str, str], *,
                   clear: list[str], reset: bool, where_changed: bool) -> dict[str, str]:
    spec = KINDS[kind]
    required = spec.secret_fields(cfg)
    allowed = required | set(spec.optional_secret_fields(cfg))
    result = {} if reset else {k: v for k, v in current.items() if k in allowed}
    for name in clear:
        result.pop(name, None)
    for name, value in provided.items():
        if value == "":
            continue
        if name not in allowed:
            raise HTTPException(status_code=400, detail=f"secrets.{name}: not used by this credential type")
        try:
            result[name] = validate_secret_value(name, value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"secrets.{exc}") from None
    missing = sorted(required - set(result))
    if missing:
        if where_changed and current:
            raise HTTPException(status_code=400, detail=f"secrets.{missing[0]}: re-enter it; stored credentials are cleared when the target or the way its identity is checked changes")
        raise HTTPException(status_code=400, detail=f"secrets.{missing[0]}: required for this credential type")
    return result


def _queue_test(session: Session, source: CbomCollectionSource, settings, user_id: int, now) -> dict | None:
    spec = KINDS[source.kind]
    cfg = spec.model.model_validate(source.config or {})
    if not (spec.needs_node(cfg) and spec.collectable(cfg)):
        return None
    if source.node_id is None:
        raise HTTPException(status_code=400, detail="Assign a scan node before testing")
    job = J.create_test_job(session, source, settings, user_id, now)
    return {"job_id": job.id}


CT_SOURCE_NAME = "Certificate Transparency"


def _ct_prepare(engine, team_id: int, body: SourceCreate) -> SourceCreate:
    """A ``ct_logs`` source: only when the server has CT discovery on; one per team (its fixed name, so the unique
    (team, kind, name) index enforces it); ``import_saved_domains`` adds the saved certificate domains."""
    if not ct_discovery_enabled():
        raise HTTPException(status_code=400, detail="Certificate Transparency discovery is not enabled on this server")
    config = dict(body.config or {})
    if body.import_saved_domains:
        with Session(engine) as session:
            saved = list(get_or_create_settings(session, team_id).cert_domains or [])
        config["domains"] = list(config.get("domains") or []) + [d for d in saved if isinstance(d, str)]
    return body.model_copy(update={"name": CT_SOURCE_NAME, "config": config})


def _refuse_unavailable_vault(cfg) -> None:
    """#364: a vault no scan node reads (CyberArk, Azure Key Vault) is listed as "not available yet" and never saved."""
    problem = VAULT_SUPPORT.config_problem(cfg)
    if problem:
        raise HTTPException(status_code=400, detail=problem)


def _create_source(engine, team_id: int, user_id: int, body: SourceCreate) -> dict:
    now = utcnow()
    spec = KINDS[body.kind]
    if body.kind == "ct_logs":
        body = _ct_prepare(engine, team_id, body)
    elif body.import_saved_domains:
        raise HTTPException(status_code=400, detail="import_saved_domains: only for a Certificate Transparency source")
    cfg = _validate_config(body.kind, body.config)
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        cap = SOURCE_CAP.usage(session, team_id)
        if cap["remaining"] < 1:
            raise HTTPException(status_code=400, detail=SOURCE_CAP.refusal(cap))
        needs_node = spec.needs_node(cfg)
        if needs_node and body.node_id is None:
            raise HTTPException(status_code=400, detail="node_id: choose the scan node that reaches these targets")
        node = _team_node(session, team_id, body.node_id if needs_node else None)
        AG.check_node_for_kind(node, body.kind)
        _check_refs(session, team_id, body.kind, cfg)
        if getattr(cfg, "credential_type", None) == "vault":
            _refuse_unavailable_vault(cfg)
            require_admin(session, user_id, team_id, "sources that read their credential from a vault")
        SSHCA_SOURCES.check_create(session, team_id, user_id, cfg)  # F1.4: ssh_ca sources are written by admins
        provided_new = body.secrets
        if body.kind == "oci_tenancy":  # a generated key pair is made here; its public half goes into the config
            provided_new = oci_keys.prepare_secrets(cfg.model_dump(mode="json"), {}, body.secrets, [], False)
        secrets_ = _merge_secrets(body.kind, cfg, {}, provided_new, clear=[], reset=True, where_changed=False)
        if body.kind == "oci_tenancy":
            cfg = oci_keys.with_public_facts(cfg, secrets_)
        problem = credential_target_problem(body.kind, cfg, secrets_)
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        source = CbomCollectionSource(
            team_id=team_id, owner_user_id=user_id, updated_by_user_id=user_id, kind=body.kind, name=body.name,
            name_lower=body.name.lower(), node_id=node.id if node else None, enabled=body.enabled,
            config=cfg.model_dump(mode="json"), secret_encrypted=encrypt_secrets(secrets_),
            secret_fields=sorted(secrets_), created_at=now, last_updated=now,
            last_test_status="never" if spec.collectable(cfg) or body.kind == "aws_account" else "not_available",
            # #153: say why there is no test (the Last test column showed "None")
            last_test_summary=None if spec.collectable(cfg) or body.kind == "aws_account" else NOT_AVAILABLE,
        )
        session.add(source)
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            if body.kind == "ct_logs":
                raise HTTPException(status_code=409, detail="This team already has a Certificate Transparency source; "
                                                            "edit its domains instead") from None
            raise HTTPException(status_code=409, detail=f"A {spec.label.lower()} named {body.name} already exists") from None
        test = None
        if body.test_after_save and body.kind not in _LIVE_TESTS:
            test = _queue_test(session, source, settings, user_id, now)
        if body.kind == "ct_logs" and body.import_saved_domains and settings.cert_domains:
            # one list: the saved domains now live in the source (same transaction as the source itself)
            settings.cert_domains = []
            settings.row_version = (settings.row_version or 1) + 1
            settings.updated_by_user_id, settings.last_updated = user_id, now
            session.add(settings)
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="settings.update",
                  object_type="settings", object_id=settings.id, changed_fields=["cert_domains:moved_to_source"])
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="source.create",
              object_type="source", object_id=source.id,
              changed_fields=["kind", "name", "config", "node_id"] + [f"secrets.{k}" for k in secrets_])
        session.commit()
        session.refresh(source)
        log("source created", team=team_id, source=source.id, kind=source.kind, by=user_id)
        return {"source": public_source(source, settings, node, now), "test": test}


@router.post(BASE + "/items", dependencies=[*WRITE, access.team("cbom.write")], summary="Add a source (secrets are write-only)")
async def create_source(team_id: TeamId, body: SourceCreate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    result = await _run("create source", team_id, _create_source, engine, team_id, user.id, body)
    if body.test_after_save and body.kind in _LIVE_TESTS:
        result["test"] = await _run("test source", team_id, _LIVE_TESTS[body.kind], engine, team_id, user.id, result["source"]["id"])
        result["source"] = (await _run("get source", team_id, _get_source, engine, team_id, result["source"]["id"]))["source"]
    return _ok(result, 201)


def _with_pca(item: dict[str, Any], pcas: dict[int, dict[str, Any] | None]) -> dict[str, Any]:
    """An AWS Private CA source carries ``pca_read`` (None until its account was collected); other sources do not."""
    if item["id"] in pcas:
        item["pca_read"] = pcas[item["id"]]
    return item


# #225: server-side search, filters and keyset paging for the source tables
NOT_AVAILABLE = "Validation for this source is not available yet"
SOURCE_STATUSES = ("enabled", "disabled", "never", "pending", "passed", "partial", "failed", "error", "not_available")
MAX_PAGE = 500


def _like(text: str) -> str:
    """A LIKE pattern that matches ``text`` literally (``%`` and ``_`` are not wildcards), lower-cased."""
    return "%" + text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _source_filters(query, team_id: int, kind: str | None, group: str | None, q: str | None, segment: str | None,
                    status: str | None, node_id: int | None):
    query = query.where(CbomCollectionSource.team_id == team_id)
    if kind:  # one kind, or several separated by commas (the Servers tab: every server kind but host agents)
        query = query.where(CbomCollectionSource.kind.in_(kind.split(",")))  # type: ignore[attr-defined]
    if group:
        query = query.where(CbomCollectionSource.kind.in_(  # type: ignore[attr-defined]
            [k for k, spec in KINDS.items() if spec.group == group] or ["-"]))
    if node_id is not None:
        query = query.where(CbomCollectionSource.node_id == node_id)
    if segment:
        in_segment = select(CbomScanNode.id).where(CbomScanNode.team_id == team_id,
                                                   func.lower(CbomScanNode.segment) == segment.strip().lower())
        query = query.where(CbomCollectionSource.node_id.in_(in_segment))  # type: ignore[union-attr]
    if status in ("enabled", "disabled"):
        query = query.where(CbomCollectionSource.enabled == (status == "enabled"))
    elif status:
        query = query.where(CbomCollectionSource.last_test_status == status)
    if q and q.strip():
        pattern = _like(q.strip())
        # the name, or anything in the config: targets, host, API URL, owner, application ... (never a secret: secrets
        # are encrypted in their own column)
        query = query.where(or_(CbomCollectionSource.name_lower.like(pattern, escape="\\"),  # type: ignore[union-attr]
                                func.lower(cast(CbomCollectionSource.config, String)).like(pattern, escape="\\")))
    return query


def _list_sources(engine, team_id: int, kind: str | None, group: str | None, q: str | None = None,
                  segment: str | None = None, status: str | None = None, node_id: int | None = None,
                  limit: int | None = None, after: int | None = None) -> dict:
    now = utcnow()
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        query = _source_filters(select(CbomCollectionSource), team_id, kind, group, q, segment, status, node_id)
        page: dict[str, Any] = {}
        if limit is not None:  # keyset paging on the id: stable while sources are added or deleted
            total = session.exec(_source_filters(select(func.count()).select_from(CbomCollectionSource), team_id, kind,
                                                 group, q, segment, status, node_id)).one()
            if after is not None:
                query = query.where(CbomCollectionSource.id > after)  # type: ignore[operator]
            rows = list(session.exec(query.order_by(CbomCollectionSource.id).limit(limit + 1)).all())
            more = len(rows) > limit
            rows = rows[:limit]
            page = {"total": int(total or 0), "next_after": rows[-1].id if more and rows else None, "limit": limit}
        else:
            rows = list(session.exec(query.order_by(CbomCollectionSource.id)).all())
        node_ids = {r.node_id for r in rows if r.node_id}
        nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(
            CbomScanNode.team_id == team_id, CbomScanNode.id.in_(node_ids or [-1]))).all()}  # type: ignore[union-attr]
        collects = last_collects(session, team_id, [r.id for r in rows])
        pcas = pca_reads(session, team_id, list(rows))  # #368: the account's ACM PCA read, on its Private CA sources
        # the team's network ranges, once: every range of the list is counted with the same skip map and never-scan
        # list (one query, one pass over the ranges, whatever the number of ranges; review of #273)
        ranges = session.exec(select(CbomCollectionSource).where(
            CbomCollectionSource.team_id == team_id, CbomCollectionSource.kind == "network_range")).all()
        ctx = RangeContext.of_sources(list(ranges), settings)
        out = {"server_time": iso_z(now),
               "sources": [_with_pca(public_source(r, settings, nodes.get(r.node_id), now, collects.get(r.id), ctx), pcas)
                           for r in rows],
               **page, "limits": {"sources": SOURCE_CAP.usage(session, team_id)}}
        if group in (None, "network") and kind in (None, "network_range"):
            out["network_totals"] = network_sweep_totals(list(ranges), settings, ctx)  # N7: unique, enabled ranges
        return out


@router.get(BASE + "/items", dependencies=[*READ, access.team("cbom.read")],
            summary="List sources: optional search (q), filters (kind, group, segment, status, node_id) and keyset "
                    "paging (limit, after = the previous page's next_after)")
async def list_sources(team_id: TeamId, kind: str | None = Query(default=None, max_length=256),
                       group: str | None = Query(default=None, max_length=32),
                       q: str | None = Query(default=None, max_length=128),
                       segment: str | None = Query(default=None, max_length=64),
                       status: str | None = Query(default=None, max_length=16),
                       node_id: int | None = Query(default=None, ge=1, le=2_147_483_647),
                       limit: int | None = Query(default=None, ge=1, le=MAX_PAGE),
                       after: int | None = Query(default=None, ge=0, le=2_147_483_647),
                       Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    if kind is not None and (not kind or any(k not in KINDS for k in kind.split(","))):
        raise HTTPException(status_code=400, detail="kind: unknown source kind")
    if status is not None and status not in SOURCE_STATUSES:
        raise HTTPException(status_code=400, detail="status: one of " + ", ".join(SOURCE_STATUSES))
    return _ok(await _run("list sources", team_id, _list_sources, engine, team_id, kind, group, q, segment, status,
                          node_id, limit, after))


def _get_source(engine, team_id: int, source_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        settings = get_or_create_settings(session, team_id)
        node = session.get(CbomScanNode, source.node_id) if source.node_id else None
        collect = last_collects(session, team_id, [source.id]).get(source.id)
        return {"source": _with_pca(public_source(source, settings, node, now, collect), pca_reads(session, team_id, [source])),
                "server_time": iso_z(now)}


@router.get(BASE + "/items/{source_id}", dependencies=[*READ, access.team("cbom.read")], summary="Get a source")
async def get_source(team_id: TeamId, source_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("get source", team_id, _get_source, engine, team_id, source_id))


def _update_source(engine, team_id: int, user_id: int, source_id: int, body: SourceUpdate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        check_version(source, body.expected_version)
        if body.kind is not None and body.kind != source.kind:
            raise HTTPException(status_code=400, detail="kind: a source's kind cannot be changed; add a new source")
        if source.kind == "ct_logs" and body.name is not None and body.name != source.name:
            raise HTTPException(status_code=400, detail="name: the Certificate Transparency source keeps its name")
        settings = get_or_create_settings(session, team_id)
        spec = KINDS[source.kind]
        old_cfg = _validate_config(source.kind, source.config or {}) if source.config else None
        incoming = body.config
        if isinstance(incoming, dict) and old_cfg is not None:
            # the source forms send their own fields only: keep the metadata set elsewhere (business criticality and
            # exposure on Review & Run, ...) unless the request names it (send null to clear)
            incoming = {**{f: getattr(old_cfg, f, None) for f in METADATA_FIELDS if f not in incoming}, **incoming}
        cfg = _validate_config(source.kind, incoming) if incoming is not None else old_cfg
        if cfg is None:
            raise HTTPException(status_code=400, detail="The source settings are required")
        changed: set[str] = set()
        new_node_id = source.node_id
        if body.clear_node:
            new_node_id = None
        elif "node_id" in body.model_fields_set and body.node_id is not None:
            new_node_id = _team_node(session, team_id, body.node_id).id  # type: ignore[union-attr]
        if not spec.needs_node(cfg):
            new_node_id = None
        elif new_node_id is None:
            raise HTTPException(status_code=400, detail="node_id: choose the scan node that reaches these targets")
        if new_node_id != source.node_id:
            AG.check_node_for_kind(session.get(CbomScanNode, new_node_id) if new_node_id else None, source.kind)
        _check_refs(session, team_id, source.kind, cfg)
        old_dump = old_cfg.model_dump(mode="json") if old_cfg else {}
        new_dump = cfg.model_dump(mode="json")
        conn_before = J.connection_version(source)
        where_changed = new_node_id != source.node_id or any(old_dump.get(f) != new_dump.get(f) for f in spec.where_fields)
        credential_changed = old_dump.get("credential_type") != new_dump.get("credential_type") or (
            old_cfg is not None and spec.secret_fields(old_cfg) != spec.secret_fields(cfg))
        current = decrypt_secrets(source.secret_encrypted)
        provided = {k: v for k, v in body.secrets.items() if v != ""}
        reset = credential_changed or (where_changed and bool(current))
        clear = list(body.clear_secrets)
        if source.kind == "oci_tenancy":
            # switching between a generated and an uploaded key never keeps the other kind's key under the new label:
            # generated makes a new pair, uploaded needs the customer's key (R-oci1)
            if old_dump.get("key_origin") != new_dump.get("key_origin") and not provided.get("api_signing_key"):
                clear.append("api_signing_key")
            # a generated key pair: kept, or made again when cleared / the tenancy changed
            provided = oci_keys.prepare_secrets(new_dump, current, provided, clear, reset)
        merged = _merge_secrets(source.kind, cfg, current, provided, clear=clear, reset=reset,
                                where_changed=where_changed)
        if source.kind == "oci_tenancy":  # fingerprint / public key from the stored key, never from the client
            cfg = oci_keys.with_public_facts(cfg, merged)
            new_dump = cfg.model_dump(mode="json")
        # Renaming or disabling never needs these checks, so a source saved before the rules can still be turned off.
        relevant = new_dump != old_dump or bool(provided) or new_node_id != source.node_id
        if relevant and new_dump.get("credential_type") == "vault":
            _refuse_unavailable_vault(new_dump)
            require_admin(session, user_id, team_id, "sources that read their credential from a vault")
        SSHCA_SOURCES.check_update(session, team_id, user_id, source, old_cfg, cfg, relevant=relevant,  # F1.4
                                   name=body.name, enabled=body.enabled)
        problem = credential_target_problem(source.kind, cfg, merged) if relevant else None
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        if merged != current:
            changed |= {f"secrets.{k}" for k in set(merged) | set(current)}
            source.secret_encrypted = encrypt_secrets(merged)
            source.secret_fields = sorted(merged)
        if new_dump != old_dump:
            changed |= {f"config.{k}" for k in set(new_dump) | set(old_dump) if new_dump.get(k) != old_dump.get(k)}
            source.config = new_dump
        if new_node_id != source.node_id:
            changed.add("node_id")
            source.node_id = new_node_id
        if body.name is not None and body.name != source.name:
            changed.add("name")
            source.name, source.name_lower = body.name, body.name.lower()
        if body.enabled is not None and body.enabled != source.enabled:
            changed.add("enabled")
            source.enabled = body.enabled
        changed |= SSHCA_SOURCES.approval(session, team_id, user_id, source, cfg)  # F1.4: an admin's save approves
        test = None
        if changed:
            source.updated_by_user_id = user_id
            source.last_updated = now
            # a rename or a metadata edit (criticality, exposure, ...) changes neither what a sweep may touch nor how it
            # connects, so queued and running jobs and the connection test are kept
            connection_changed = J.connection_version(source) != conn_before
            if connection_changed or "enabled" in changed:
                J.stop_discoveries_using(session, source, now, "A range in this discovery was changed")
            if connection_changed:
                J.cancel_open_jobs(session, source, now, reason="Source changed")
                source.last_test_status = "never" if spec.collectable(cfg) or source.kind == "aws_account" else "not_available"
                source.last_test_summary, source.last_test_at, source.last_test_job_id = None, None, None
                if source.last_test_status == "not_available":
                    source.last_test_summary = NOT_AVAILABLE  # #153: never "None" in the Last test column
                source.last_test_result = {}
            session.add(source)
            try:
                session.flush()
            except IntegrityError:
                session.rollback()
                raise HTTPException(status_code=409, detail=f"A {spec.label.lower()} named {body.name} already exists") from None
            # the edit version (optimistic locking; jobs check the connection version), after the flush above so a
            # duplicate name is still that 409, not an error inside this compare-and-set
            bump_version(session, source)
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="source.update",
                  object_type="source", object_id=source.id, changed_fields=changed)
        if body.test_after_save and source.kind not in _LIVE_TESTS:
            test = _queue_test(session, source, settings, user_id, now)
        session.commit()
        session.refresh(source)
        node = session.get(CbomScanNode, source.node_id) if source.node_id else None
        if changed:
            log("source updated", team=team_id, source=source.id, by=user_id, fields=len(changed))
        return {"source": public_source(source, settings, node, now), "test": test}


@router.patch(BASE + "/items/{source_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Edit a source (blank secrets keep the stored ones)")
async def update_source(team_id: TeamId, source_id: ObjectId, body: SourceUpdate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    result = await _run("update source", team_id, _update_source, engine, team_id, user.id, source_id, body)
    if body.test_after_save and result["source"]["kind"] in _LIVE_TESTS:
        result["test"] = await _run("test source", team_id, _LIVE_TESTS[result["source"]["kind"]], engine, team_id, user.id, source_id)
        result["source"] = (await _run("get source", team_id, _get_source, engine, team_id, source_id))["source"]
    return _ok(result)


def _delete_source(engine, team_id: int, user_id: int, source_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        _remove_source(session, source, team_id, user_id, now)
        session.flush()
        Q0REG.close_removed_sources_safely(session, team_id, now)  # CB-23: its open Q0 items close as "removed"
        session.commit()
        log("source deleted", team=team_id, source=source_id, by=user_id)
        return {"deleted": source_id}


def _remove_source(session: Session, source: CbomCollectionSource, team_id: int, user_id: int, now) -> None:
    """Delete a source in the caller's transaction: its open jobs end, its runs and assets stay (unlinked)."""
    from backend.utilities.cbom_sources.removal import remove_source  # shared with fleet managed sources (F1.2)

    remove_source(session, source, team_id, now, actor_type="user", actor_id=user_id)


@router.delete(BASE + "/items/{source_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Delete a source")
async def delete_source(team_id: TeamId, source_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("delete source", team_id, _delete_source, engine, team_id, user.id, source_id))


def _test_source(engine, team_id: int, user_id: int, source_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        settings = get_or_create_settings(session, team_id)
        spec = KINDS[source.kind]
        cfg = _validate_config(source.kind, source.config or {})
        if source.kind == "aws_account":
            return {"aws": True}
        if source.kind == "idp":
            return {"idp": True}
        if source.kind in ("azure_subscription", "gcp_project", "oci_tenancy"):
            return {"cloud_http": True}
        if not (spec.needs_node(cfg) and spec.collectable(cfg)):
            source.last_test_status = "not_available"
            source.last_test_summary = NOT_AVAILABLE
            source.last_test_at = now
            session.add(source)
            session.commit()
            return {"status": "not_available", "message": source.last_test_summary}
        job = J.create_test_job(session, source, settings, user_id, now)
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="source.test",
              object_type="source", object_id=source.id)
        session.commit()
        session.refresh(job)
        node = session.get(CbomScanNode, job.node_id) if job.node_id else None
        log("test queued", team=team_id, source=source.id, job=job.id, by=user_id)
        return {"status": "queued", "job": public_job(job, node, settings, now, source)}


def _save_live_test(engine, team_id: int, user_id: int, source_id: int, version: str, action: str, now,
                    status: str, summary: str, result: dict) -> bool:
    """Store a live test's result only while the source still connects the way it did when the test started (its
    connection version): a rename or a metadata save during the test keeps the result, a connection change (which
    reset the test) drops it.  The row is locked while it is checked and written (PostgreSQL), so that edit cannot
    commit in between and have its reset written over."""
    with Session(engine) as session:
        source = session.exec(select(CbomCollectionSource).where(CbomCollectionSource.id == source_id)
                              .with_for_update()).first()
        if source is None or J.connection_version(source) != version:
            return False
        source.last_test_status, source.last_test_summary, source.last_test_at = status, summary[:512], now
        source.last_test_result = result
        session.add(source)
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action=action, object_type="source",
              object_id=source_id)
        session.commit()
        return True


def _test_aws(engine, team_id: int, user_id: int, source_id: int) -> dict:
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        if source.kind != "aws_account":
            raise HTTPException(status_code=400, detail="Not an AWS account")
        settings = get_or_create_settings(session, team_id)
        cfg = dict(source.config or {})
        version, external_id = J.connection_version(source), settings.aws_external_id
        previous = dict(source.last_test_result or {})
    result = validate_aws_role(team_id, cfg.get("role_arn", ""), external_id, cfg.get("regions") or [], cfg.get("scope", "account"),
                               lambda_cmk=bool(cfg.get("decrypt_lambda_cmk")), read_glue=bool(cfg.get("read_glue")))
    now = utcnow()
    passed = sum(1 for c in result["checks"] if c["status"] == "pass")
    stored = {k: v for k, v in result.items() if k in ("checks", "member_accounts", "status")}
    if isinstance(result.get("member_accounts"), int):  # F1: what each run of this organisation is charged, and its change
        from backend.utilities.cbom_sources.planning import org_estimate

        before = previous.get("estimate") or ({"accounts": previous["member_accounts"]}
                                              if isinstance(previous.get("member_accounts"), int) else None)
        stored["estimate"] = org_estimate(result["member_accounts"], before, now)
        if (stored["estimate"].get("changed_at") or "") == now.replace(microsecond=0).isoformat() + "Z":
            log("aws org estimate changed", team=team_id, source=source_id, accounts=result["member_accounts"],
                previous=stored["estimate"]["changed_from"]["accounts"], by=user_id)
    elif isinstance(previous.get("estimate"), dict):  # a failed validation keeps the last estimate and its change
        stored["estimate"] = previous["estimate"]
    _save_live_test(engine, team_id, user_id, source_id, version, "source.validate", now, result["status"],
                    f"{passed} of {len(result['checks'])} checks passed", stored)
    lab = result.get("lab_mode")
    if lab:  # lab mode (lab_mode.py): every use is audited and logged
        with Session(engine) as session:
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="source.validate.lab_same_account",
                  object_type="source", object_id=source_id)
            session.commit()
    log("aws validated", team=team_id, source=source_id, status=result["status"], by=user_id, lab_mode=lab)
    return {"status": result["status"], "checks": result["checks"], "member_accounts": result.get("member_accounts"),
            "validated_at": iso_z(now), **({"lab_mode": lab} if lab else {}),
            **({"estimate": stored["estimate"]} if "estimate" in stored else {})}


def _test_idp(engine, team_id: int, user_id: int, source_id: int) -> dict:
    """Read the IdP's public metadata now (no job): it is what collection will read."""
    from backend.utilities.cbom_sources.idp_collect import collect_idp, idp_test_verdict

    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        cfg, version, name = dict(source.config or {}), J.connection_version(source), source.name
    out = collect_idp(cfg, name)
    keys = sum(1 for a in out["assets"] if a["type"] == "signing_key")
    # an unreadable certificate is never "passed, 0 keys": the verdict names the parser's error (C10b)
    status, summary = idp_test_verdict(out)
    now = utcnow()
    _save_live_test(engine, team_id, user_id, source_id, version, "source.test", now, status, summary,
                    {"targets": out["targets"], "signing_keys": keys})
    log("idp tested", team=team_id, source=source_id, status=status, keys=keys, by=user_id)
    return {"status": status, "message": summary, "targets": out["targets"], "tested_at": iso_z(now)}


def _test_cloud_http(engine, team_id: int, user_id: int, source_id: int) -> dict:
    """Azure / Google Cloud / Oracle Cloud: sign in and make the list calls now (no job); the same calls collection
    starts with."""
    from backend.utilities.cbom_sources.azure_collect import test_azure
    from backend.utilities.cbom_sources.gcp_collect import test_gcp
    from backend.utilities.cbom_sources.oci_collect import test_oci

    tests = {"azure_subscription": test_azure, "gcp_project": test_gcp, "oci_tenancy": test_oci}
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_owner_or_admin(session, user_id, team_id, source.owner_user_id, "source")
        if source.kind not in tests:
            raise HTTPException(status_code=400, detail="Not an Azure, Google Cloud or Oracle Cloud source")
        kind, cfg, version = source.kind, dict(source.config or {}), J.connection_version(source)
        secrets_ = decrypt_secrets(source.secret_encrypted)
    known = list(secrets_.values())
    try:
        out = tests[kind](cfg, secrets_)
    except Exception as exc:  # never a 500 for a provider answer we did not expect
        ref = new_ref()
        log("cloud test FAILED", ref=ref, team=team_id, source=source_id, error=type(exc).__name__)
        out = {"status": "error", "message": f"ZeroShield could not run the checks (ref {ref})", "checks": []}
    secrets_ = {}
    out["message"] = str(scrub(out.get("message") or "", known))[:512]
    out["checks"] = [{**c, "detail": str(scrub(c.get("detail") or "", known))[:300]} for c in out.get("checks") or []]
    now = utcnow()
    passed = sum(1 for c in out["checks"] if c["status"] == "pass")
    warned = sum(1 for c in out["checks"] if c["status"] == "warning")  # a grant to add: re-run the reader script
    _save_live_test(engine, team_id, user_id, source_id, version, "source.validate", now, out["status"],
                    (f"{passed} of {len(out['checks'])} checks passed" + (f", {warned} warning(s): re-run the reader script"
                                                                          if warned else "")) if out["checks"] else out["message"],
                    {"checks": out["checks"], "status": out["status"]})
    log("cloud source tested", team=team_id, source=source_id, kind=kind, status=out["status"], by=user_id)
    return {"status": out["status"], "message": out["message"], "checks": out["checks"], "validated_at": iso_z(now)}


# Sources whose test runs live from the API (no scan node job).
_LIVE_TESTS = {"aws_account": _test_aws, "azure_subscription": _test_cloud_http, "gcp_project": _test_cloud_http,
               "oci_tenancy": _test_cloud_http}


@router.post(BASE + "/items/{source_id}/test", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Test a source: a job for its scan node, live AWS / Azure / Google Cloud / Oracle Cloud checks, or a read of the IdP's public metadata")
async def test_source(team_id: TeamId, source_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    result = await _run("test source", team_id, _test_source, engine, team_id, user.id, source_id)
    if result.get("aws"):
        result = await _run("validate aws", team_id, _test_aws, engine, team_id, user.id, source_id)
    elif result.get("idp"):
        result = await _run("test idp", team_id, _test_idp, engine, team_id, user.id, source_id)
    elif result.get("cloud_http"):
        result = await _run("test cloud", team_id, _test_cloud_http, engine, team_id, user.id, source_id)
    return _ok(result)


# ---------------------------------------------------------------------------- host key decisions (#150)
def _host_key_reset(engine, team_id: int, user_id: int, source_id: int, body: Any) -> dict:
    now = utcnow()
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        require_admin(session, user_id, team_id, "a host key the scan node remembered")
        row = HKR.request(session, source, user_id, body if isinstance(body, dict) else {}, now)
        session.commit()
        return {"reset": HKR.as_dict(row),
                "warning": HKR.WARNING_ACCEPT if row.action == "accept" else HKR.WARNING_FORGET,
                "message": "The scan node applies this on its next job for this source. Run the connection test "
                           "again to apply it now."}


@router.post(BASE + "/items/{source_id}/host-key-resets", dependencies=[*WRITE, access.team("cbom.settings")],
             summary="Accept a changed host key, or forget the remembered one, on the scan node that reported it (admin)")
async def create_host_key_reset(team_id: TeamId, source_id: ObjectId, body: dict, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("host key reset", team_id, _host_key_reset, engine, team_id, user.id, source_id, body),
               status_code=201)


def _host_key_resets(engine, team_id: int, source_id: int) -> dict:
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        return {"resets": HKR.recent(session, source)}


@router.get(BASE + "/items/{source_id}/host-key-resets", dependencies=[*READ, access.team("cbom.read")],
            summary="Host key decisions for a source: pending, applied and superseded")
async def list_host_key_resets(team_id: TeamId, source_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("host key resets", team_id, _host_key_resets, engine, team_id, source_id))


def _count_targets(body: dict) -> dict:
    try:
        parsed = T.parse_targets(body.get("targets") or [], allow_empty=True)
        excl = T.parse_exclusions(body.get("exclusions") or [])
    except T.TargetError as exc:
        return {"valid": False, "error": str(exc), "count": None}
    return {"valid": True, "error": None, "count": T.count_in_scope(parsed, excl), "lines": len(parsed.normalized),
            "samples": T.sample_targets(parsed, excl, 5), "notes": parsed.notes + excl.notes}


@router.post(BASE + "/targets/count", dependencies=[*READ, access.team("cbom.read")], summary="Count targets after exclusions (no side effects)")
async def count_targets(team_id: TeamId, body: dict, Authorization: AuthHeader = None):
    await authorize(team_id, Authorization)
    if not isinstance(body.get("targets", []), (list, str)) or not isinstance(body.get("exclusions", []), (list, str)):
        raise HTTPException(status_code=400, detail="targets and exclusions must be lists of lines")
    return _ok(await _run("count targets", team_id, _count_targets, body))


# ============================================================================ jobs
def _get_job(engine, team_id: int, job_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        job = _get_owned(session, CbomCollectionJob, job_id, team_id, "Job")
        J.safe_reap(session, now, team_id=team_id)
        session.refresh(job)
        settings = get_or_create_settings(session, team_id)
        node = session.get(CbomScanNode, job.node_id) if job.node_id else None
        source = session.get(CbomCollectionSource, job.source_id) if job.source_id else None
        return {"job": public_job(job, node, settings, now, source)}


@router.get(BASE + "/jobs/{job_id}", dependencies=[*READ, access.team("cbom.read")], summary="Poll a job")
async def get_job(team_id: TeamId, job_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("get job", team_id, _get_job, engine, team_id, job_id))


# ============================================================================ settings
def _settings_body(session: Session, row: CbomCollectionSettings, now) -> dict:
    """The settings, with the never-scan host names a scan node cannot resolve (held there; held.never_scan_held)."""
    return {**public_settings(row, now), "never_scan_held": HELD.never_scan_held(session, row.team_id, row)}


def _get_settings(engine, team_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        return {"settings": _settings_body(session, get_or_create_settings(session, team_id), now)}


@router.get(BASE + "/settings", dependencies=[*READ, access.team("cbom.read")], summary="Network scope, safety, certificate domains, AWS external ID")
async def get_settings(team_id: TeamId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("get settings", team_id, _get_settings, engine, team_id))


def _norm_hostnames(values: list[str], what: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = value.strip()
        if not text:
            continue
        try:
            kind, name, _c = T.parse_line(text)
        except T.TargetError as exc:
            raise HTTPException(status_code=400, detail=f"{what}: {exc}") from None
        if kind != "host":
            raise HTTPException(status_code=400, detail=f"{what}: {text!r} is not a hostname")
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _update_settings(engine, team_id: int, user_id: int, body: SettingsUpdate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        require_admin(session, user_id, team_id, "network scope and team settings")
        row = get_or_create_settings(session, team_id)
        check_version(row, body.expected_version)
        changes = body.model_dump(exclude_unset=True, exclude={"expected_version"})
        if "network_exclusions" in changes:
            items = []
            seen: set[str] = set()
            for item in body.network_exclusions or []:
                try:
                    parsed = T.parse_exclusions([item.cidr])
                except T.TargetError as exc:
                    raise HTTPException(status_code=400, detail=f"network_exclusions: {exc}") from None
                # N2 (14 Nov 2026): a host name is stored as it is (normalized), next to the addresses and ranges, and
                # every node job and heartbeat carries it: the node resolves it (the same resolver it scans with) and
                # keeps every address it answers out of range sweeps, discovery and name targets.  Fail closed: while
                # the name has no address on the node, the node scans nothing (it cannot tell which one is the host);
                # the UI says so on the entry, and each job's result names the unresolved name.
                typo = next((h for h in parsed.hostnames if T.ADDRESS_TYPO.fullmatch(h)), None)
                if typo is not None:
                    raise HTTPException(status_code=400, detail=f"network_exclusions: {typo} is not a valid "
                                        "IP address or CIDR range (it reads as a mistyped address, not a host name)")
                # an entry holding several, separated by commas, keeps every one (#148), each with the entry's reason
                for canonical in parsed.normalized:
                    if canonical in seen:
                        continue
                    seen.add(canonical)
                    items.append({"cidr": canonical, "reason": item.reason})
            changes["network_exclusions"] = items
        entity = changes.pop("regulated_entity", None)  # stored in the risk_model JSON (regulated_entity.py)
        flags = {f: changes.pop(f) for f in REG_ENTITY.FLAGS if f in changes}
        flags = {f: bool(v) for f, v in flags.items() if v is not None}  # null leaves the flag as it is
        if "risk_model" in changes:
            # merge: a field the request leaves out keeps its value; an explicit null clears it; risk_model: null
            # clears all three (the regulatory profile stored beside them is not a Mosca input: it stays)
            profile_keys = (REG_ENTITY.SETTINGS_KEY, *REG_ENTITY.FLAGS)
            kept = {k: v for k, v in (row.risk_model or {}).items() if k in profile_keys}
            changes["risk_model"] = ({**(row.risk_model or {}), **body.risk_model.model_dump(exclude_unset=True)}
                                     if body.risk_model is not None else kept)
            # the wave windows in force after the merge (a stored value or the KB default fills a field not sent)
            order = PQT.window_order_error(PQT.fix_windows(changes["risk_model"]))
            if order:
                raise HTTPException(status_code=422, detail=order)
        if entity is not None:
            changes["risk_model"] = {**(changes.get("risk_model", row.risk_model) or {}),
                                     REG_ENTITY.SETTINGS_KEY: REG_ENTITY.normalise(entity)}
        if flags:
            changes["risk_model"] = {**(changes.get("risk_model", row.risk_model) or {}), **flags}
        if "require_signed_nodes" in changes and changes["require_signed_nodes"] is None:
            changes.pop("require_signed_nodes")  # null means "leave as is" (the column is NOT NULL)
        if "cert_domains" in changes:
            changes["cert_domains"] = _norm_hostnames(body.cert_domains or [], "cert_domains")
        if "sni_hostnames" in changes:
            changes["sni_hostnames"] = _norm_hostnames(body.sni_hostnames or [], "sni_hostnames")
        if "ports" in changes:
            ports, seen_ports = [], set()
            for item in body.ports or []:
                key = (item.port, item.protocol)
                if key not in seen_ports:
                    seen_ports.add(key)
                    ports.append(item.model_dump())
            changes["ports"] = ports
        zone_changed = "window_timezone" in changes and changes["window_timezone"] != row.window_timezone
        for key, value in changes.items():
            setattr(row, key, value)
        if changes:
            bump_version(session, row)
            row.updated_by_user_id = user_id
            row.last_updated = now
            session.add(row)
            # schedule slots are wall-clock times in this zone: their next runs move with it, in this transaction
            moved = SCHED.reschedule_team(session, team_id, row.window_timezone, now) if zone_changed else 0
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="settings.update",
                  object_type="settings", object_id=row.id, changed_fields=changes.keys())
            if "risk_model" in changes:  # CB-23: Mosca set -> the register's inputs item closes (cause inputs)
                Q0REG.close_mosca(session, team_id, row.risk_model, now)
            session.commit()
            session.refresh(row)
            log("settings updated", team=team_id, by=user_id, fields=len(changes), schedules_moved=moved or None)
            if "require_signed_nodes" in changes:
                log("signed scan nodes " + ("required" if changes["require_signed_nodes"] else "not required"),
                    team=team_id, by=user_id)
        return {"settings": _settings_body(session, row, now)}


@router.patch(BASE + "/settings", dependencies=[*WRITE, access.team("cbom.settings")], summary="Update team settings (admin; send only changed sections)")
async def update_settings(team_id: TeamId, body: SettingsUpdate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("update settings", team_id, _update_settings, engine, team_id, user.id, body))


def _stop_all(engine, team_id: int, user_id: int, on: bool) -> dict:
    now = utcnow()
    with Session(engine) as session:
        if not on:
            require_admin(session, user_id, team_id, "network scanning back on")
        row = get_or_create_settings(session, team_id)
        if row.stop_all_network != on:
            row.stop_all_network = on
            row.stop_all_changed_by = user_id
            row.stop_all_changed_at = now
            row.row_version += 1
            row.last_updated = now
            session.add(row)
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id,
                  action="network.stop" if on else "network.resume", object_type="settings", object_id=row.id)
            session.commit()
            session.refresh(row)
            log("network stop" if on else "network resume", team=team_id, by=user_id)
        return {"settings": _settings_body(session, row, now)}


@router.post(BASE + "/settings/stop-all", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Stop all network scanning (any member) or resume it (admin)")
async def stop_all(team_id: TeamId, body: StopAll, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("stop all", team_id, _stop_all, engine, team_id, user.id, body.on))


# ============================================================================ templates
def _aws_template(engine, team_id: int, scope: str, lambda_cmk: bool = False, glue: bool = False) -> str:
    if not aws_collection_configured():  # a template trusting the placeholder account could never work
        raise HTTPException(status_code=409, detail=AWS_NOT_CONFIGURED)
    with Session(engine) as session:
        return cloudformation_template(get_or_create_settings(session, team_id).aws_external_id, scope,
                                       read_lambda_cmk=lambda_cmk, read_glue=glue)


@router.get(BASE + "/aws/template", dependencies=[*READ, access.team("cbom.read")], summary="CloudFormation template for the read-only role")
async def aws_template(team_id: TeamId, scope: str = Query(default="account", pattern="^(account|organization)$"),
                       lambda_cmk: bool = Query(default=False, description="Default of DecryptCustomerKeyLambdaEnvironments"),
                       glue: bool = Query(default=False, description="Default of ReadGlueConnections"),
                       Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    text = await _run("aws template", team_id, _aws_template, engine, team_id, scope, lambda_cmk, glue)
    return Response(text, media_type="application/yaml", headers={
        **PRIVATE, "Content-Disposition": f'attachment; filename="zeroshield-cbom-reader-{scope}.yaml"'})


def _oci_stack(engine, team_id: int, source_id: int) -> bytes:
    with Session(engine) as session:
        source = _get_owned(session, CbomCollectionSource, source_id, team_id, "Source")
        if source.kind != "oci_tenancy":
            raise HTTPException(status_code=400, detail="Not an Oracle Cloud source")
        cfg = dict(source.config or {})
    if not cfg.get("public_key_pem") or not cfg.get("fingerprint"):
        raise HTTPException(status_code=409, detail="This source has no API key yet; save it first")
    return oci_stack_zip(str(cfg["public_key_pem"]), str(cfg["fingerprint"]))


@router.get(BASE + "/items/{source_id}/oci/stack", dependencies=[*READ, access.team("cbom.read")],
            summary="OCI Resource Manager stack: a read-only user with this source's public key as its API key")
async def oci_stack(team_id: TeamId, source_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    data = await _run("oci stack", team_id, _oci_stack, engine, team_id, source_id)
    return Response(data, media_type="application/zip", headers={
        **PRIVATE, "Content-Disposition": 'attachment; filename="zeroshield-cbom-oci-stack.zip"'})


@router.get(BASE + "/templates/{name}", dependencies=[*READ, access.team("cbom.read")], summary="Sudoers file, ClusterRoles and database grants")
async def get_template(team_id: TeamId, name: str, Authorization: AuthHeader = None):
    await authorize(team_id, Authorization)
    text = template_text(name)
    if text is None:
        raise HTTPException(status_code=404, detail="Template not found")
    media, filename = TEMPLATE_NAMES[name]
    return Response(text, media_type=media, headers={**PRIVATE, "Content-Disposition": f'attachment; filename="{filename}"'})


# ============================================================================ discovery
def _discovery(engine, team_id: int, user_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        require_admin(session, user_id, team_id, "the network discovery sweep")
        settings = get_or_create_settings(session, team_id)
        if settings.stop_all_network:
            raise HTTPException(status_code=400, detail="Network scanning is stopped; resume it first")
        jobs = J.create_discovery_jobs(session, team_id, settings, user_id, now)
        if not jobs:
            raise HTTPException(status_code=400, detail="Add an allowed network range with a scan node first")
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="network.discovery",
              object_type="settings", object_id=settings.id)
        session.commit()
        nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()}
        log("discovery queued", team=team_id, jobs=len(jobs), by=user_id)
        return {"jobs": [public_job(j, nodes.get(j.node_id), settings, now) for j in jobs]}


@router.post(BASE + "/discovery", dependencies=[*WRITE, access.team("cbom.settings")], summary="Queue a discovery sweep on every node with ranges (admin)")
async def discovery(team_id: TeamId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("discovery", team_id, _discovery, engine, team_id, user.id))


def _job_discovered(engine, team_id: int, job_id: int) -> dict:
    from backend.utilities.cbom_sources import discovery_promote as DP

    with Session(engine) as session:
        job = _get_owned(session, CbomCollectionJob, job_id, team_id, "Job")
        return DP.extract_discovered_hosts(session, job)


def _job_promote(engine, team_id: int, user_id: int, job_id: int, body: dict) -> dict:
    from backend.utilities.cbom_sources import discovery_promote as DP

    now = utcnow()
    try:
        req = DP.PromoteRequest.model_validate(body)
    except ValidationError as exc:
        raise bad_request(exc) from None
    with Session(engine) as session:
        require_admin(session, user_id, team_id, "promoting discovered hosts")
        job = _get_owned(session, CbomCollectionJob, job_id, team_id, "Job")
        result = DP.promote_discovered(session, team_id, user_id, job, req, now)
        if not req.dry_run:
            session.commit()
        return result


@router.get(BASE + "/jobs/{job_id}/discovered", dependencies=[*READ, access.team("cbom.read")],
            summary="Structured host inventory discovered by a network sweep, vCenter, or Active Directory job")
async def job_discovered(team_id: TeamId, job_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("job discovered", team_id, _job_discovered, engine, team_id, job_id))


@router.post(BASE + "/jobs/{job_id}/promote", dependencies=[*WRITE, access.team("cbom.settings")],
             summary="Promote discovered live hosts into Linux/Windows server sources or Fleet inventory (admin)")
async def job_promote(team_id: TeamId, job_id: ObjectId, request: Request, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    body = await _cbom_http.read_capped_json(request, 256 * 1024)
    return _ok(await _run("job promote", team_id, _job_promote, engine, team_id, user.id, job_id, body))


@router.post(BASE + "/discovery/{job_id}/promote", dependencies=[*WRITE, access.team("cbom.settings")],
             summary="Promote discovered live hosts from a network discovery sweep (admin)")
async def discovery_promote_alias(team_id: TeamId, job_id: ObjectId, request: Request, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    body = await _cbom_http.read_capped_json(request, 256 * 1024)
    return _ok(await _run("discovery promote", team_id, _job_promote, engine, team_id, user.id, job_id, body))


def _auto_subnets(engine, team_id: int, user_id: int, body: dict) -> dict:
    from backend.utilities.cbom_sources import discovery_promote as DP

    now = utcnow()
    try:
        req = DP.AutoSubnetsRequest.model_validate(body or {})
    except ValidationError as exc:
        raise bad_request(exc) from None
    with Session(engine) as session:
        require_admin(session, user_id, team_id, "auto-detecting subnets from scan nodes")
        res = DP.auto_subnets_from_nodes(session, team_id, user_id, req, now)
        settings = get_or_create_settings(session, team_id)
        session.commit()
        nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()}
        return {
            "created_ranges": res["created_ranges"],
            "skipped_cidrs": res["skipped_cidrs"],
            "jobs": [public_job(j, nodes.get(j.node_id), settings, now) for j in res["jobs"]],
        }


@router.post(BASE + "/discovery/auto-subnets", dependencies=[*WRITE, access.team("cbom.settings")],
             summary="Auto-register private subnets reported by online scan nodes and optionally start a discovery sweep (admin)")
async def discovery_auto_subnets(team_id: TeamId, request: Request, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    raw = await request.body()
    body = await _cbom_http.read_capped_json(request, 64 * 1024) if raw.strip() else {}
    return _ok(await _run("discovery auto subnets", team_id, _auto_subnets, engine, team_id, user.id, body))


def _discovered_inventory(engine, team_id: int) -> dict:
    from backend.utilities.cbom_sources.discovered_inventory import build_discovered_inventory

    with Session(engine) as session:
        return build_discovered_inventory(session, team_id)


@router.get(BASE + "/inventory/discovered", dependencies=[*READ, access.team("cbom.read")],
            summary="Complete discovered and reachable inventory across servers, databases, TLS, certificates, and identity")
async def discovered_inventory(team_id: TeamId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("discovered inventory", team_id, _discovered_inventory, engine, team_id))


def _inventory_test_all_queue(engine, team_id: int, user_id: int) -> dict:
    from backend.utilities.cbom_sources.discovered_inventory import queue_all_asset_reachability_tests

    now = utcnow()
    with Session(engine) as session:
        require_admin(session, user_id, team_id, "testing reachability across all discovered assets")
        res = queue_all_asset_reachability_tests(session, team_id, user_id, now)
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="inventory.test_all",
              object_type="team", object_id=team_id)
        session.commit()
        return res


@router.post(BASE + "/inventory/test-all", dependencies=[*WRITE, access.team("cbom.settings")],
             summary="Test reachability across ALL discovered assets (Linux, Windows, DBs, K8s, AD, TLS/Certs, Identity)")
async def inventory_test_all(team_id: TeamId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    res = await _run("inventory test all", team_id, _inventory_test_all_queue, engine, team_id, user.id)
    idp_results = []
    for sid in res.pop("idp_source_ids", []):
        try:
            r = await _run("test idp", team_id, _test_idp, engine, team_id, user.id, sid)
            idp_results.append({"source_id": sid, "status": r.get("status"), "message": r.get("message")})
        except Exception as exc:
            idp_results.append({"source_id": sid, "status": "error", "message": str(exc)[:200]})
    res["idp_tests"] = idp_results
    return _ok(res)


# ============================================================================ evidence
def _evidence_state(session: Session, team_id: int, now: _dt.datetime) -> dict:
    """Areas, vendors, levels and Q0 gaps as one state: the Evidence tab, the overview (Review & Run, the sidebar) and
    the run all read the same counts (CB-18 OB-3)."""
    areas = ensure_evidence_areas(session, team_id)
    vendors = session.exec(select(CbomEvidenceVendor).where(CbomEvidenceVendor.team_id == team_id)
                           .order_by(CbomEvidenceVendor.id)).all()
    vendor_rows = [public_vendor(v, now) for v in vendors]
    rows = [public_area(a, _today(now), [v["effective_confidence"] for v in vendor_rows]) for a in areas]
    by_q = {q: 0 for q in CONFIDENCE}
    for row in rows:
        by_q[row["effective_confidence"]] += 1
    gaps, count = EVIDENCE.q0_gaps(rows, vendor_rows, _today(now))
    return {"areas": rows, "vendors": vendor_rows, "by_confidence": by_q,
            "answered": sum(1 for r in rows if r["effective_confidence"] != "E0"), "q0_gaps": gaps,
            "q0_gap_count": count}


def _evidence(engine, team_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        state = _evidence_state(session, team_id, now)
        return {"server_time": iso_z(now), **state}


@router.get(BASE + "/evidence", dependencies=[*READ, access.team("cbom.read")], summary="Evidence areas and vendors")
async def get_evidence(team_id: TeamId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("evidence", team_id, _evidence, engine, team_id))


def _update_area(engine, team_id: int, user_id: int, area_key: str, body: AreaUpdate) -> dict:
    now = utcnow()
    if area_key not in AREAS:
        raise HTTPException(status_code=404, detail="Evidence area not found")
    with Session(engine) as session:
        ensure_evidence_areas(session, team_id)
        row = session.exec(select(CbomEvidenceArea).where(CbomEvidenceArea.team_id == team_id,
                                                          CbomEvidenceArea.area_key == area_key)).one()
        check_version(row, body.expected_version)
        changes = body.model_dump(exclude_unset=True, exclude={"expected_version"})
        if "answers" in changes:
            try:
                changes["answers"] = clean_answers(area_key, body.answers)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"answers.{exc}") from None
        if changes.get("evidence_date") and changes["evidence_date"] > (now.date() + _dt.timedelta(days=1)).isoformat():
            raise HTTPException(status_code=400, detail="evidence_date: cannot be in the future")
        for key, value in changes.items():
            setattr(row, key, value)
        if EVIDENCE.level(row.confidence) in EVIDENCE.DOCUMENTED and not (row.evidence_url or row.evidence_title):
            raise HTTPException(status_code=400, detail="confidence: Documented and Verified need an evidence document")
        if EVIDENCE.level(row.confidence) in EVIDENCE.DOCUMENTED and not row.evidence_date:
            raise HTTPException(status_code=400, detail="evidence_date: enter the date of the evidence document")
        if "confidence" in changes:
            row.confidence_set_by = user_id
        if changes:
            row.row_version += 1
            row.updated_by_user_id = user_id
            row.last_updated = now
            session.add(row)
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="evidence.update",
                  object_type="evidence", object_id=row.id, changed_fields=changes.keys())
            Q0REG.sync_evidence_safely(session, team_id, now)  # CB-23: gaps open / close with the write
            session.commit()
            session.refresh(row)
        vendors = session.exec(select(CbomEvidenceVendor).where(CbomEvidenceVendor.team_id == team_id)).all()
        levels = [EVIDENCE.vendor_level(v, now)[0] for v in vendors]
        area = public_area(row, _today(now), levels)
        if changes:  # the level it counts at and why, so an operator can tell E1 from E2 from the log (OB-5)
            log("evidence updated", team=team_id, area=area_key, by=user_id, level=area["effective_confidence"],
                set=area["confidence"], gap=(area["q0_gap"] or {}).get("reason"))
        return {"area": area}


@router.patch(BASE + "/evidence/{area_key}", dependencies=[*WRITE, access.team("cbom.write")], summary="Answer or update an evidence area")
async def update_area(team_id: TeamId, area_key: str, body: AreaUpdate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("update evidence", team_id, _update_area, engine, team_id, user.id, area_key, body))


def _create_vendor(engine, team_id: int, user_id: int, body: VendorCreate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        total = session.exec(select(func.count()).select_from(CbomEvidenceVendor)
                             .where(CbomEvidenceVendor.team_id == team_id)).one()
        if total >= MAX_VENDORS:
            raise HTTPException(status_code=400, detail=f"A team can have at most {MAX_VENDORS} vendors")
        row = CbomEvidenceVendor(team_id=team_id, name=body.name, contact_email=body.contact_email,
                                 created_by_user_id=user_id, created_at=now, last_updated=now)
        session.add(row)
        session.flush()
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="vendor.create",
              object_type="vendor", object_id=row.id)
        Q0REG.sync_evidence_safely(session, team_id, now)
        session.commit()
        session.refresh(row)
        log("vendor created", team=team_id, vendor=row.id, by=user_id)
        return {"vendor": public_vendor(row, now)}


@router.post(BASE + "/evidence/vendors", dependencies=[*WRITE, access.team("cbom.write")], summary="Add a vendor")
async def create_vendor(team_id: TeamId, body: VendorCreate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("create vendor", team_id, _create_vendor, engine, team_id, user.id, body), 201)


def _update_vendor(engine, team_id: int, user_id: int, vendor_id: int, body: VendorUpdate) -> dict:
    now = utcnow()
    with Session(engine) as session:
        row = _get_owned(session, CbomEvidenceVendor, vendor_id, team_id, "Vendor")
        check_version(row, body.expected_version)
        changes = body.model_dump(exclude_unset=True, exclude={"expected_version"})
        for key, value in changes.items():
            if key == "name" and not value:
                continue
            setattr(row, key, value)
        if changes:
            row.row_version += 1
            row.last_updated = now
            session.add(row)
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="vendor.update",
                  object_type="vendor", object_id=row.id, changed_fields=changes.keys())
            Q0REG.sync_evidence_safely(session, team_id, now)
            session.commit()
            session.refresh(row)
        out = public_vendor(row, now)
        if changes:
            log("vendor updated", team=team_id, vendor=row.id, by=user_id, level=out["effective_confidence"],
                set=out["confidence"], gap=(out["q0_gap"] or {}).get("reason"))
        return {"vendor": out}


@router.patch(BASE + "/evidence/vendors/{vendor_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Edit a vendor")
async def update_vendor(team_id: TeamId, vendor_id: ObjectId, body: VendorUpdate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("update vendor", team_id, _update_vendor, engine, team_id, user.id, vendor_id, body))


def _delete_vendor(engine, team_id: int, user_id: int, vendor_id: int) -> dict:
    with Session(engine) as session:
        row = _get_owned(session, CbomEvidenceVendor, vendor_id, team_id, "Vendor")
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="vendor.delete",
              object_type="vendor", object_id=row.id)
        session.delete(row)
        session.flush()
        Q0REG.sync_evidence_safely(session, team_id, utcnow())  # its open gap closes as "removed"
        session.commit()
        log("vendor deleted", team=team_id, vendor=vendor_id, by=user_id)
        return {"deleted": vendor_id}


@router.delete(BASE + "/evidence/vendors/{vendor_id}", dependencies=[*WRITE, access.team("cbom.write")], summary="Delete a vendor (its link stops working)")
async def delete_vendor(team_id: TeamId, vendor_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("delete vendor", team_id, _delete_vendor, engine, team_id, user.id, vendor_id))


def _vendor_link(engine, team_id: int, user_id: int, vendor_id: int) -> dict:
    now = utcnow()
    token = new_token("zsv_", 24)
    with Session(engine) as session:
        row = _get_owned(session, CbomEvidenceVendor, vendor_id, team_id, "Vendor")
        row.link_token_hash = sha256_hex(token)
        row.link_created_at = now
        row.link_expires_at = now + _dt.timedelta(days=VENDOR_LINK_DAYS)
        # a new link keeps an earlier answer and its level until the new answer replaces it (CB-18 EC-5): renewing
        # vendor evidence must not turn a vendor that answered into "did not respond"
        row.row_version += 1
        row.last_updated = now
        session.add(row)
        audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="vendor.link",
              object_type="vendor", object_id=row.id)
        Q0REG.sync_evidence_safely(session, team_id, now)
        session.commit()
        session.refresh(row)
        log("vendor link created", team=team_id, vendor=row.id, by=user_id, refresh=bool(row.answered_at))
        base = (os.environ.get("CBOM_PUBLIC_APP_URL") or "https://devsecshield.zeroshield.ai").rstrip("/")
        return {"vendor": public_vendor(row, now), "url": f"{base}/q/{token}", "path": f"/q/{token}"}


@router.post(BASE + "/evidence/vendors/{vendor_id}/link", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Create a single-use questionnaire link (replaces any previous link)")
async def vendor_link(team_id: TeamId, vendor_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("vendor link", team_id, _vendor_link, engine, team_id, user.id, vendor_id))


# ============================================================================ estimate and runs
def _estimate(engine, team_id: int, body: EstimateBody) -> dict:
    now = utcnow()
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        plan = plan_run(session, team_id, settings, now, include=body.include.model_dump(), source_ids=body.source_ids)
        team = session.get(Team, team_id)
        return {**plan.public(), "credit_balance": round(float(team.credit_balance or 0), 2) if team else 0,
                "server_time": iso_z(now)}


@router.post(BASE + "/estimate", dependencies=[*READ, access.team("cbom.read")], summary="Credits a run would charge, with skipped sources and reasons")
async def estimate(team_id: TeamId, body: EstimateBody, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("estimate", team_id, _estimate, engine, team_id, body))


def _run_detail(session: Session, run: CbomCollectionRun, settings, now) -> dict:
    jobs = session.exec(select(CbomCollectionJob).where(CbomCollectionJob.run_id == run.id)
                        .order_by(CbomCollectionJob.id)).all()
    nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == run.team_id)).all()}
    sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(CbomCollectionSource.team_id == run.team_id)).all()}
    names = schedule_names(session, run.team_id, [run.schedule_id])
    return public_run(run, [public_job(j, nodes.get(j.node_id), settings, now, sources.get(j.source_id)) for j in jobs],
                      settings.risk_model or {}, schedule_name=names.get(run.schedule_id or 0))


def _create_run(engine, team_id: int, user_id: int, body: RunCreate) -> tuple[dict, int]:
    now = utcnow()
    with Session(engine) as session:
        settings = get_or_create_settings(session, team_id)
        # one code path with the scheduler (plan, SOC acknowledgement, credits, idempotency): runs.queue_run
        run, replayed = RUNS.queue_run(session, team_id, user_id, body, settings, now)
        if replayed:
            return {"run": _run_detail(session, run, settings, now), "replayed": True}, 200
        session.commit()
        session.refresh(run)
        log("run created", team=team_id, run=run.id, credits=credits(run.credits_charged_c), by=user_id)
        return {"run": _run_detail(session, run, settings, now), "replayed": False}, 201


@router.post(BASE + "/runs", dependencies=[*WRITE, access.team("cbom.write")], summary="Start a collection run (charges credits; idempotent per client_request_id)")
async def create_run(team_id: TeamId, body: RunCreate, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    payload, code = await _run("create run", team_id, _create_run, engine, team_id, user.id, body)
    return _ok(payload, code)


def _schedule_name(session: Session, run: CbomCollectionRun) -> str | None:
    """The name of the live schedule that started ``run`` (None: started by hand, or the schedule was deleted)."""
    return schedule_names(session, run.team_id, [run.schedule_id]).get(run.schedule_id or 0)


def _list_wait_reason(session: Session, job: CbomCollectionJob, nodes: dict, team_id: int, now) -> str | None:
    """What ``status_reason`` reads of a pending node job in the run list: an offline node (with its expiry), or the
    scan window that holds it (staging QA2 Q1-12: a run waiting for the window had no reason)."""
    if job.status != "pending" or job.node_id not in nodes:
        return None
    node = nodes[job.node_id]
    if node_status(node, now) == "offline":
        return J.offline_wait_reason(job, node, now)
    source = session.get(CbomCollectionSource, job.source_id) if job.source_id else None
    reason = J.job_waiting_reason(job, node, get_or_create_settings(session, team_id), now, source)
    return reason if reason == RUN_STATUS.WINDOW_WAIT else None


def _list_runs(engine, team_id: int, scan_id: int | None) -> dict:
    now = utcnow()
    with Session(engine) as session:
        J.safe_reap(session, now, team_id=team_id)
        query = select(CbomCollectionRun).where(CbomCollectionRun.team_id == team_id)
        if scan_id is not None:
            query = query.where(CbomCollectionRun.scan_id == scan_id)
        runs = session.exec(query.order_by(CbomCollectionRun.id.desc()).limit(50)).all()  # type: ignore[union-attr]
        # issue #159 (Rule P): the asset count the Scans table shows too, from the one function, one query for the page
        assets = RUN_LIST.asset_counts(session, team_id, [int(run.id) for run in runs])
        # keyed by SOURCE id; kept apart from the schedule-name map below (both ids start at 1)
        source_names = dict(session.exec(select(CbomCollectionSource.id, CbomCollectionSource.name)
                                         .where(CbomCollectionSource.team_id == team_id)).all())
        nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()}
        # S4: the schedule's name for every run a live schedule started (one query for the page; null = deleted)
        # (named schedules_by_id, not names: #480 adds source names to this function, review 6030475121 trap C)
        schedules_by_id = schedule_names(session, team_id, (run.schedule_id for run in runs))
        out = []
        for run in runs:
            counts: dict[str, int] = {}
            rows = []
            for job in session.exec(select(CbomCollectionJob).where(CbomCollectionJob.run_id == run.id)).all():
                counts[job.status] = counts.get(job.status, 0) + 1
                rows.append({"id": job.id, "status": job.status, "outcome": job.outcome, "error": job.error,
                             "summary": (job.result or {}).get("summary"),
                             "source_name": source_names.get(job.source_id) or (job.params or {}).get("source_name"),
                             "waiting_reason": _list_wait_reason(session, job, nodes, team_id, now)})
            # FIX-B3: the list says why a run is partial or failed, as the run detail does
            reason = RUN_STATUS.status_reason(run.status, rows)
            out.append({**public_run(run, schedule_name=schedules_by_id.get(run.schedule_id or 0)), "job_counts": counts,
                        "asset_count": assets.get(int(run.id), 0), "status_reason": reason["status_reason"]})
        return {"runs": out, "server_time": iso_z(now)}


@router.get(BASE + "/runs", dependencies=[*READ, access.team("cbom.read")], summary="Recent collection runs")
async def list_runs(team_id: TeamId, scan_id: int | None = Query(default=None, ge=1, le=2_147_483_647),
                    Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("list runs", team_id, _list_runs, engine, team_id, scan_id))


def _get_run(engine, team_id: int, run_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        J.safe_reap(session, now, team_id=team_id)
        session.refresh(run)
        return {"run": _run_detail(session, run, get_or_create_settings(session, team_id), now), "server_time": iso_z(now)}


@router.get(BASE + "/runs/{run_id}", dependencies=[*READ, access.team("cbom.read")], summary="A run with its jobs")
async def get_run(team_id: TeamId, run_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("get run", team_id, _get_run, engine, team_id, run_id))


def _run_assets(engine, team_id: int, run_id: int, params: dict) -> dict:
    view, status, codes = params.pop("view", "all"), params.pop("status", None), params.pop("codes", None)
    asset_ids, pqc_group, clause = params.pop("asset_ids", None), params.pop("pqc_group", None), params.pop("clause", None)
    q_grade = params.pop("q_grade", None)
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        # CB-38: the inventory page plus the unified results table's fields (view, status, key, wave, risk score)
        try:
            out = RUN_ASSETS.list_run_assets(session, team_id=team_id, run=run, params=params, view=view,
                                             status=status, codes=codes, asset_ids=asset_ids, pqc_group=pqc_group,
                                             clause=clause, q_grade=q_grade)
        except QSTORE.Unavailable as exc:  # CB-19 PR-3: this run's grades were computed at view, never stored
            raise HTTPException(status_code=409, detail=f"The grade filter is not available for this run ({exc})") \
                from None
        RUN_TICKETS.add_ticket_fields(session, team_id, run, out["items"])  # CB-38 PR-4: ticket_key, ticket_url
        out["run"] = public_run(run, schedule_name=_schedule_name(session, run))
        return out


def _asset_params(type: str | None, impact: str | None, quantum: bool | None, q: str | None, source_id: int | None,
                  page: int, page_size: int) -> dict:
    if type is not None and type not in ASSET_TYPES:
        raise HTTPException(status_code=400, detail="type: unknown asset type")
    return {"asset_type": type, "impact": impact, "quantum": quantum, "text": (q or "").strip()[:100] or None,
            "source_id": source_id, "page": page, "page_size": page_size}


@router.get(BASE + "/runs/{run_id}/assets", dependencies=[*READ, access.team("cbom.read")], summary="What a run collected: paged assets, facets, per-target results")
async def run_assets(team_id: TeamId, run_id: ObjectId,
                     type: str | None = Query(default=None, max_length=32),
                     impact: str | None = Query(default=None, pattern="^(Critical|High|Medium|Low|none)$"),
                     quantum: bool | None = Query(default=None),
                     q: str | None = Query(default=None, max_length=100),
                     source_id: int | None = Query(default=None, ge=1, le=2_147_483_647),
                     page: int = Query(default=1, ge=1, le=10_000), page_size: int = Query(default=50, ge=1, le=200),
                     view: str = Query(default="all", pattern="^(all|findings)$"),
                     status: str | None = Query(default=None, pattern="^(not_started|in_progress|fixed|ignored)$"),
                     code: str | None = Query(default=None, max_length=3_300),
                     asset_id: str | None = Query(default=None, max_length=5_500),
                     pqc_group: str | None = Query(default=None, max_length=64),
                     clause: str | None = Query(default=None, max_length=300),
                     q_grade: str | None = Query(default=None, pattern="^(Q0|Q1|Q2|Q3|Q4|none)$"),
                     Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    try:  # #270: the compliance mapping's "N assets" (a clause's assets, a requirement's assets)
        codes, asset_ids = RUN_ASSETS.parse_codes(code), RUN_ASSETS.parse_ids(asset_id)
        group = RUN_ASSETS.parse_pqc_group(pqc_group)  # #271: the readiness card's "Show these N"
        clause_filter = RUN_ASSETS.parse_clause(clause)  # #289: the assets a clause counts, by the posture's rule
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    params = {**_asset_params(type, impact, quantum, q, source_id, page, page_size), "view": view, "status": status,
              "codes": codes, "asset_ids": asset_ids, "pqc_group": group, "clause": clause_filter,
              "q_grade": q_grade}
    return _ok(await _run("run assets", team_id, _run_assets, engine, team_id, run_id, params))


EXPORT_SPOOL_BYTES = 8 * 1024 * 1024  # an export up to this size stays in memory; a larger one goes to a temp file


def _run_cbom(engine, team_id: int, run_id: int, fmt: str = "json") -> tuple[IO[bytes], bytes]:
    """The run's CycloneDX document written to a temporary file (positioned at its start), checked first: 404 for
    another team's run; 429 with Retry-After when the run is large and every export slot is taken (export_slots).
    The document is written one component at a time (inventory.write_cyclonedx), so a 50,000-component export never
    holds the whole document, an XML tree or the encoded bytes in memory (review 5879114669 major 2)."""
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        rows = int(session.exec(select(func.count()).select_from(CbomCollectedAsset).where(
            CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id == run_id)).one())
        try:  # a large export holds one of a few host-wide slots while it is written
            with EXPORT_SLOTS.slot() if EXPORT_SLOTS.is_large(rows) else contextlib.nullcontext():
                out = tempfile.SpooledTemporaryFile(max_size=EXPORT_SPOOL_BYTES)
                try:
                    # inventory's document with a stable timestamp: the bytes GET .../signature signs (CB-38 PR-8);
                    # hashed while written, for the detached signature header (D11)
                    tee = RUN_DELIVERABLES.Digests(out)
                    RUN_DELIVERABLES.write_run_cbom(session, run, utcnow(), fmt, tee)
                    out.seek(0)
                except BaseException:
                    out.close()
                    raise
                return out, tee.sha.digest()
        except EXPORT_SLOTS.Busy:  # 429 + Retry-After: the UI's error handler already says "try again in N seconds"
            log("run cbom export busy", team=team_id, run=run_id, rows=rows, slots=EXPORT_SLOTS.SLOTS)
            raise busy_refusal("cbom") from None


def _chunks(out: IO[bytes], size: int = 1024 * 1024) -> Iterator[bytes]:
    try:
        while chunk := out.read(size):
            yield chunk
    finally:
        out.close()


@router.get(BASE + "/runs/{run_id}/cbom", dependencies=[*READ, access.team("cbom.read")],
            summary="CycloneDX 1.6 CBOM of what a run collected (format=json, or xml valid against the official XSD)")
async def run_cbom(team_id: TeamId, run_id: ObjectId, format: str = Query(default="json", pattern="^(json|xml)$"),
                   Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    out, digest = await _run("run cbom", team_id, _run_cbom, engine, team_id, run_id, format)
    length = out.seek(0, 2)
    out.seek(0)
    # D11: the JSON carries an embedded JSF signature; both formats get a detached ES256 signature of their exact
    # bytes in X-ZS-Signature (base64 DER, openssl-verifiable with the key at GET /{team}/bom-signing-keys)
    media, ext = (CDX_XML.XML_MEDIA_TYPE, "xml") if format == "xml" else ("application/json", "json")
    return StreamingResponse(_chunks(out), media_type=media, headers={
        **PRIVATE, "Content-Length": str(length), **signature_headers(digest),
        "Content-Disposition": f'attachment; filename="cbom-sources-run-{run_id}.cdx.{ext}"'})


def _run_posture(engine, team_id: int, run_id: int) -> dict:
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        settings = get_or_create_settings(session, team_id)
        return {"run": public_run(run, risk_model=settings.risk_model or {}, schedule_name=_schedule_name(session, run)),
                "posture": POSTURE.run_posture(session, team_id=team_id, run_id=run.id, risk_model=settings.risk_model)}


@router.get(BASE + "/runs/{run_id}/posture", dependencies=[*READ, access.team("cbom.read")],
            summary="Post-quantum readiness, harvest-now-decrypt-later exposure, Mosca verdict, top risks, compliance")
async def run_posture(team_id: TeamId, run_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("run posture", team_id, _run_posture, engine, team_id, run_id))


def _run_results(engine, team_id: int, run_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        J.safe_reap(session, now, team_id=team_id)
        session.refresh(run)
        settings = get_or_create_settings(session, team_id)
        detail = _run_detail(session, run, settings, now)
        return RUN_RESULTS.run_results(session, run, team_id=team_id, risk_model=settings.risk_model,
                                       run_detail=detail, now=now)


@router.get(BASE + "/runs/{run_id}/results", dependencies=[*READ, access.team("cbom.read")],
            summary="A run in the code-scan results page's shapes: dashboard, crypto charts, compliance, top risks, "
                    "orphaned and unmanaged certificates, provenance")
async def run_results(team_id: TeamId, run_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("run results", team_id, _run_results, engine, team_id, run_id))


def _run_parity(engine, team_id: int, run_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        J.safe_reap(session, now, team_id=team_id)
        session.refresh(run)
        settings = get_or_create_settings(session, team_id)
        return RUN_PARITY.run_parity(session, run, team_id=team_id, risk_model=settings.risk_model, now=now)


@router.get(BASE + "/runs/{run_id}/parity", dependencies=[*READ, access.team("cbom.read")],
            summary="A run's code-page scan_metadata sections: tri-state crypto compliance, RBI CSF and CERT-In "
                    "roll-ups, crypto dependency graph, what the run covered")
async def run_parity(team_id: TeamId, run_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("run parity", team_id, _run_parity, engine, team_id, run_id))


def _run_asset_remediation(engine, team_id: int, run_id: int, asset_id: int) -> dict:
    from backend.utilities.cbom_sources.classify import shown
    from backend.utilities.cbom_sources.kb_remediation import remediation

    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        row = _get_owned(session, CbomCollectedAsset, asset_id, team_id, "Asset")
        if row.run_id != run.id or row.asset_type == "coverage":
            raise HTTPException(status_code=404, detail="Asset not found")
        view = shown(row, utcnow())
        finding = {"finding_codes": [c for c in view.get("finding_codes") or [] if not str(c).startswith("COVERAGE_")],
                   "description": view.get("finding") or "", "title": row.algorithm or row.name or row.location,
                   "algorithm_name": row.algorithm or row.name, "location": row.location,
                   "asset_type": row.asset_type, "target": row.target}
        team = REG_ENTITY.team_profile(session, team_id)  # the clauses that bind the team (SOW audit A-11)
    return remediation(finding, "node", team=team)


@router.get(BASE + "/runs/{run_id}/assets/{asset_id}/remediation", dependencies=[*READ, access.team("cbom.read")],
            summary="The code page's finding remediation (KB fix, steps, exploit demo, standards) for one run asset")
async def run_asset_remediation(team_id: TeamId, run_id: ObjectId, asset_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("run asset remediation", team_id, _run_asset_remediation, engine, team_id, run_id, asset_id))


def _asset_detail(engine, team_id: int, asset_id: int) -> dict:
    with Session(engine) as session:
        row = _get_owned(session, CbomCollectedAsset, asset_id, team_id, "Asset")
        source = session.get(CbomCollectionSource, row.source_id) if row.source_id else None
        if source is not None and source.team_id != team_id:
            source = None
        job = session.get(CbomCollectionJob, row.job_id) if row.job_id else None
        node = session.get(CbomScanNode, source.node_id) if source is not None and source.node_id else None
        if node is not None and node.team_id != team_id:
            node = None
        asset = POSTURE.asset_detail(row, source, job=job if job and job.team_id == team_id else None, node=node,
                                     session=session)
        # the quantum risk grade, from the same context loader as the run's list and posture (CB-19)
        grading = QGRADE.load_context(session, team_id=team_id, run_id=row.run_id, job_id=row.job_id)
        graded = grading.grade_row(row, asset["finding_codes"], cls=asset["pqc_class"])
        # PR-2: the grade with the team's inputs now, when they differ from the run's snapshot (the drawer's "with
        # current inputs"); the record above never changes
        current = (get_or_create_settings(session, team_id).risk_model or {}) if grading.inputs_source == "snapshot" \
            else None
        q_now = None
        if current is not None and grading.inputs_changed(current):
            now_grade = grading.with_inputs(current).grade_row(row, asset["finding_codes"], explain=False,
                                                               cls=asset["pqc_class"])
            q_now = {"q_grade": now_grade.q_grade, "q_label": now_grade.q_label, "q_reason": now_grade.q_reason}
        # the run's findings-table row of this asset (type label, strength, risk score, status, wave, fix class,
        # ticket, job ...), from the same functions as GET /runs/{id}/assets: a dialog opened from top risks or a
        # certificate (an asset not on the table's page) renders the table's row, not a bare id (staging QA B7)
        row_item: dict = {}
        run = session.get(CbomCollectionRun, row.run_id) if row.run_id is not None else None
        if run is not None and run.team_id == team_id:
            row_item = RUN_ASSETS.run_item(session, team_id, run, row, grade=graded.fields(),
                                           pqc=(asset["pqc_class"], asset["pqc_class_basis"]))
            RUN_TICKETS.add_ticket_fields(session, team_id, run, [row_item])
        out = {**row_item, **asset, **graded.fields(), "q_explain": graded.explain, "q_now": q_now}
        # the code page's dialog fields, from the same function as the run's /assets items (CB-38 W2b): a dialog
        # opened from top risks or a certificate shows the same OWASP / controls / fix as one opened from the table
        RUN_ASSETS.add_code_page_fields(out)
        # engine step 3: the estate asset this row is, its owners / applications / data classification and the code
        # and SBOM components that use it (None until the estate store has written the row's run)
        from backend.utilities.cbom_sources import estate_links as LINKS

        key = LINKS.estate_key_of_row(session, team_id, row)
        out["correlation"] = ({"estate_key": key, **LINKS.correlation(session, team_id, [key])[key]}
                              if key else None)
        return {"asset": out}


@router.get(BASE + "/grade-model", dependencies=[*READ, access.team("cbom.read")],
            summary="The quantum risk grade model (qg-1): signed text, its sha256, grades and reason codes")
async def grade_model(team_id: TeamId, Authorization: AuthHeader = None):
    await authorize(team_id, Authorization)
    return _ok(QGRADE.model_payload())


@router.get(BASE + "/assets/{asset_id}", dependencies=[*READ, access.team("cbom.read")],
            summary="One collected asset explained: CWE, OWASP, CVEs, remediation and read-only proof commands")
async def asset_detail(team_id: TeamId, asset_id: ObjectId, Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("asset detail", team_id, _asset_detail, engine, team_id, asset_id))


@router.get(BASE + "/agility-model", dependencies=[*READ, access.team("cbom.read")],
            summary="Crypto-agility fix classes, their order and text, and the rules that decide them (CB-24)")
async def agility_model(team_id: TeamId, Authorization: AuthHeader = None):
    await authorize(team_id, Authorization)
    return _ok(AGILITY.model())


# ---------------------------------------------------------------------------------- agility baseline (CB-25 PR-A)
FIX_VALUE = "^(configurable|code-fixed|vendor-fixed|hardware-fixed|unknown|none)$"


def _agility_baseline(engine, team_id: int, what: str, params: dict) -> dict:
    with Session(engine) as session:
        if what == "history":
            from backend.utilities.cbom_sources import agility_store as AGILITY_STORE

            return {"items": AGILITY_STORE.history(session, team_id, **params)}
        rollup = AGILITY_ROLLUP.cached(session, team_id)
        session.commit()  # the estate store's stale classes healed on the way (agility_store.heal)
        return rollup.summary(**params) if what == "summary" else rollup.subjects_page(**params, session=session)


def _cursor_or_400(after: str | None) -> None:
    try:
        AGILITY_ROLLUP.decode_cursor(after)
    except ValueError as exc:
        raise bad_request(exc) from None


@router.get("/{team_id}/cbom/agility", dependencies=[*READ, access.team("cbom.read")],
            summary="Crypto-agility baseline of the team's current estate: enterprise counts per fix class and the "
                    "per-system table (CB-25)")
async def agility_baseline(team_id: TeamId,
                           after: str | None = Query(default=None, max_length=512),
                           limit: int = Query(default=100, ge=1, le=AGILITY_ROLLUP.MAX_LIMIT),
                           fix_class: str | None = Query(default=None, pattern=FIX_VALUE),
                           kind: str | None = Query(default=None, pattern="^(application|source|repository|evidence)$"),
                           Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    _cursor_or_400(after)
    return _ok(await _run("agility baseline", team_id, _agility_baseline, engine, team_id, "summary",
                          {"after": after, "limit": limit, "fix_class": fix_class, "kind": kind}))


@router.get("/{team_id}/cbom/agility/subjects", dependencies=[*READ, access.team("cbom.read")],
            summary="Drill-down of the agility baseline: the assets of one fix class and/or one system, keyset-paged")
async def agility_subjects(team_id: TeamId,
                           fix_class: str | None = Query(default=None, pattern=FIX_VALUE),
                           system: str | None = Query(default=None, max_length=512),
                           view: str = Query(default="all", pattern="^(all|excl_pq)$"),
                           after: str | None = Query(default=None, max_length=512),
                           limit: int = Query(default=100, ge=1, le=AGILITY_ROLLUP.MAX_LIMIT),
                           Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    _cursor_or_400(after)
    return _ok(await _run("agility subjects", team_id, _agility_baseline, engine, team_id, "subjects",
                          {"fix_class": fix_class, "system": system, "excl_pq": view == "excl_pq", "after": after,
                           "limit": limit}))


@router.get("/{team_id}/cbom/agility/history", dependencies=[*READ, access.team("cbom.read")],
            summary="The team's crypto-agility baseline written at each run (newest first, CB-25)")
async def agility_history(team_id: TeamId, limit: int = Query(default=50, ge=1, le=500),
                          Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("agility history", team_id, _agility_baseline, engine, team_id, "history",
                          {"limit": limit}))


def _job_assets(engine, team_id: int, job_id: int, params: dict) -> dict:
    with Session(engine) as session:
        job = _get_owned(session, CbomCollectionJob, job_id, team_id, "Job")
        return INV.list_assets(session, team_id=team_id, job_id=job.id, **params)


@router.get(BASE + "/jobs/{job_id}/assets", dependencies=[*READ, access.team("cbom.read")], summary="What one job collected (e.g. a discovery sweep)")
async def job_assets(team_id: TeamId, job_id: ObjectId,
                     type: str | None = Query(default=None, max_length=32),
                     page: int = Query(default=1, ge=1, le=10_000), page_size: int = Query(default=50, ge=1, le=200),
                     Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    params = _asset_params(type, None, None, None, None, page, page_size)
    return _ok(await _run("job assets", team_id, _job_assets, engine, team_id, job_id, params))


def _cancel_run(engine, team_id: int, user_id: int, run_id: int) -> dict:
    now = utcnow()
    with Session(engine) as session:
        run = _get_owned(session, CbomCollectionRun, run_id, team_id, "Run")
        require_owner_or_admin(session, user_id, team_id, run.owner_user_id, "run")
        refunded = J.cancel_run(session, run, user_id, now)
        if refunded or run.cancelled_at == now:
            audit(session, team_id=team_id, actor_type="user", actor_id=user_id, action="run.cancel",
                  object_type="run", object_id=run.id)
        session.commit()
        session.refresh(run)
        if refunded:
            log("run cancelled", team=team_id, run=run.id, refunded=credits(refunded), by=user_id)
        return {"run": _run_detail(session, run, get_or_create_settings(session, team_id), now),
                "refunded": credits(refunded)}


@router.post(BASE + "/runs/{run_id}/cancel", dependencies=[*WRITE, access.team("cbom.write")],
             summary="Cancel jobs not yet picked up and refund them; jobs already running finish")
async def cancel_run(team_id: TeamId, run_id: ObjectId, Authorization: AuthHeader = None):
    engine, user = await authorize(team_id, Authorization)
    return _ok(await _run("cancel run", team_id, _cancel_run, engine, team_id, user.id, run_id))


# ============================================================================ audit
# readable labels of the system and documented-exception actions (review 6060527885 n3); a user's change keeps its
# action name, which the page words itself
AUDIT_ACTION_LABELS = {
    "register_model_regrade": "Risk register re-graded under a new grade model",
    "deliverable_issued": "Board report issued",
}


def _audit_list(engine, team_id: int, limit: int) -> dict:
    with Session(engine) as session:
        rows = session.exec(select(CbomCollectionAuditEvent).where(CbomCollectionAuditEvent.team_id == team_id)
                            .order_by(CbomCollectionAuditEvent.id.desc()).limit(limit)).all()  # type: ignore[union-attr]
        return {"events": [{"id": r.id, "at": iso_z(r.at), "actor_type": r.actor_type, "actor_id": r.actor_id,
                            "action": r.action, "label": AUDIT_ACTION_LABELS.get(r.action, r.action),
                            "object_type": r.object_type, "object_id": r.object_id,
                            "changed_fields": r.changed_fields or []} for r in rows]}


@router.get(BASE + "/audit", dependencies=[*READ, access.team("cbom.read")], summary="Recent changes to CBOM Sources (who, what, when)")
async def audit_list(team_id: TeamId, limit: int = Query(default=100, ge=1, le=500), Authorization: AuthHeader = None):
    engine, _user = await authorize(team_id, Authorization)
    return _ok(await _run("audit", team_id, _audit_list, engine, team_id, limit))
