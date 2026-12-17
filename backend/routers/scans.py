import contextlib
import json
import os
import tempfile
import time
from typing import Annotated

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Form, UploadFile
from fastapi import BackgroundTasks, Depends, HTTPException, Header, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from backend.utilities.ratelimit import RateLimiter
from backend.utilities.rbac.policy import Access
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import update
from sqlmodel import Session, select

from backend.get_db import get_db, get_mongo_client_db
from backend.mongo_models import ActiveContextLog, MessageLog
from backend.new_models import Scan
from backend.utilities.dashboard.scan_metadata import get_scan_metadata
from backend.utilities.compliance import bom_applicability
from backend.utilities.dashboard import risk_scale
from backend.utilities.auth.auth_utils import get_user_from_header_or_raise_exception
# from backend.utilities.celery.celery_connection import get_status_and_update_db
from backend.utilities.db.functions import get_messages_from_scan, return_scan_list_for_type, update_status_of_scan_in_main_db 
from backend.utilities.db.metadata import get_scan_metadata_for_type
from backend.utilities.db.findings import get_findings_for_scan_type, is_ticketable_finding
from backend.utilities.pdf import UnsupportedPdfExport, prepare_pdf_export_payload, write_scan_pdf
from backend.utilities.pdf.report_context import ReportContext
from backend.utilities.pdf.report_options import TYPE_SECTIONS
from backend.utilities.pdf.report_http import (
    LARGE_PDF_ROWS,
    OPTIONS_BODY_RESPONSES,
    busy_refusal,
    failure_outcome,
    finished_outcome,
    log_export,
    options_body_openapi,
    report_headers,
    request_options,
    status_join_error,
)
from backend.utilities.db.finding_rows import StatusesUnavailable, StatusStoreDown, read_statuses, row_count
from backend.utilities.team.branding import load_report_branding
from backend.utilities.cbom_sources import export_slots as EXPORT_SLOTS
from backend.utilities.team import (
    check_if_user_is_admin_of_team,
    check_if_user_is_in_team,
)
from backend.utilities.integrations.jira import create_issue_in_project as create_issue_in_jira
from backend.utilities.dashboard.scan import generate_scan_dashboard
from backend.utilities.dashboard.aibom_license import resolve_aibom_license
from backend.utilities.dashboard.bom_risk_score import aibom_finding_risk_score
from backend.utilities.dashboard.aibom_secret import remask, restore_secret_row
from backend.utilities.dashboard.aibom_provider import resolve_aibom_provider
from backend.utilities.dashboard.sbom_license import (
    resolve_sbom_license_fields,
    resolve_sbom_reachability,
)
from backend.utilities.scan.start_scan import start_scan_and_update_db
from backend.utilities.scan.cancel_scan import CancelRefused, cancel_scan, refunded_credits
from backend.utilities.scan.reinitialize import ReinitializeRefused, reinitialize_scan as reinitialize_with_payload
from backend.utilities.scan.estimate_scan import estimate_credits
from backend.utilities.scan import credit_estimate
from backend.utilities.team.credits import check_if_team_has_enough_credits , deduct_credits_from_team , update_scan_credit_consumed , refund_credits_to_team
from backend.utilities.log_redaction import redact, safe_repr
from backend.utilities.scan.format_input import require_public_targets
from backend.utilities.db.schemas import * 
from backend.utilities.celery.celery_connection import get_status_and_update_db
from backend.utilities.db.encryption import decrypt_if_encrypted
from backend.new_models import scan_types, Team
from rich.console import Console
from backend.utilities.dashboard.scan_list import generate_dashboard_data_for_scan_list
from datetime import datetime, timezone


router = APIRouter( tags=["scans"])
access = Access(lambda: get_db())  # route policies (utilities/rbac), bound to this module's get_db (tests replace it)
console = Console()
# Per verified user, per worker (backend/utilities/ratelimit.py).  Reads cover the 6-second status polling of
# every open scan tab; finding toggles are high because bulk actions send one request per selected finding.
read_limiter = RateLimiter("scans.read", times=120, seconds=60)
write_limiter = RateLimiter("scans.write", times=30, seconds=60)
start_limiter = RateLimiter("scans.start", times=10, seconds=60)  # start, re-run, estimate, AI remediation
finding_limiter = RateLimiter("scans.finding", times=600, seconds=60)
# A CBOM finding's remediation is the offline knowledge base (no AI, no credits) and the results page asks for it each
# time a finding opens: reviewing findings is read-like, so it has its own budget and never spends the one that
# estimates and starts scans. AI remediation (every other scan type) is also charged to start_limiter.
remediate_limiter = RateLimiter("scans.remediate", times=120, seconds=60)
    
# revamped ✅
@router.get("/{team_id}/{type}/scans",summary="List all scans for a team", dependencies=[Depends(read_limiter), access.team("scan.read")])
async def list_scans(
    team_id: int, 
    type: scan_types, 
    background_tasks: BackgroundTasks, 
    Authorization: Annotated[str | None, Header()] = None ,
    runs_before: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
    ):
    """
    List all scans for a team.  CBOM: also the team's Sources runs (``runs_list_data``, newest 200, ``runs_before``).
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes
        
        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : =========== get the scans from the main db ======================
        with Session(engine) as session:
            scans = None
            scans = session.exec(select(Scan).where(Scan.team_id == team_id).where(Scan.scan_type == type).order_by(Scan.created_at.desc())).all()
            if scans==None :
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No scans found")
            console.print(f"{len(scans)} {type} scans found for team: {team_id}" ,style="bold green")
            scans_list_data,scans_list_to_update = return_scan_list_for_type(sequence=scans) # ✅ done for sast , iac , sbom_sca , mcp , llm 

            if len(scans_list_to_update) > 0:
                background_tasks.add_task(update_status_of_scan_in_main_db, scans = scans_list_to_update, engine = engine)
                console.print(f"Background task added to update statuses of scans: {scans_list_to_update}" ,style="bold green")
            
            
            sources = None
            if type == "cbom":  # a completed CBOM Sources collection is a CBOM result too (collections_view)
                from backend.utilities.cbom_sources.collections_view import load_sources_result

                sources = load_sources_result(session, team_id)
            extra = {}
            if type == "cbom":  # the population reconciliation reads the register summary (SOW audit A-09, QA2 M4)
                from backend.utilities.cbom_sources import risk_register as REG

                extra = {"team_id": team_id}
                try:
                    extra["register_summary"] = REG.summary(session, team_id,
                                                            datetime.now(timezone.utc).replace(tzinfo=None))
                except Exception as exc:  # noqa: BLE001  # the block then says the register was not loaded; the cards stand
                    console.print(f"CBOM register summary not read: {exc.__class__.__name__}", style="bold red")
            if type == "ai_bom":  # governance readiness over the frameworks that bind the team, as its PDFs (QA3 N4)
                from backend.utilities.cbom_sources.regulated_entity import declared_team_profile

                extra = {"aibom_profile": declared_team_profile(session, team_id)}
            dashboard_data = generate_dashboard_data_for_scan_list(scans=scans,scan_type=type, sources=sources, **extra)  # ✅ done for sast , iac , sbom_sca , mcp , llm
            body = {
                "scans_list_data": scans_list_data,
                "dashboard_data": dashboard_data, #dashboard data will look different for different scan types
            }
            if sources is not None:
                body["sources_runs"] = [
                    {"run_id": c.run_id, "job_id": c.job_id, "source_name": c.source_name, "source_kind": c.source_kind,
                     "finished_at": c.observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "asset_count": c.asset_count,
                     "endpoints_probed": c.endpoints_probed}
                    for c in sources.collections
                ]  # deprecated (CB-38): runs_list_data lists every run
                from fastapi.concurrency import run_in_threadpool

                from backend.utilities.cbom_sources.run_list import runs_for_scan_list

                # its own session in a worker thread: the runs build never blocks the event loop
                body.update(await run_in_threadpool(runs_for_scan_list, engine, team_id, runs_before))
            return body

    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in listing {type} scans for team {team_id}: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in listing scans , please try again later")

    
# revamped ✅
@router.post("/{team_id}/{type}/scan",summary="Create a new scan", dependencies=[Depends(write_limiter), access.team("scan.create")])
async def create_scan( 
    team_id: int,
    data: CreateScanData, 
    type: scan_types, 
    Authorization: Annotated[str | None, Header()] = None ,
    ):
    """
    Create a new scan.
    return the scan id
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes
        
        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)
        
        # STEP [ 2 ] : =========== create a new scan in the main database ======================
        with Session(engine) as session:
            new_scan = Scan(
                team_id=team_id, 
                owner_user_id=user.id,
                scan_type=type,
                title=data.title,
            )
            session.add(new_scan)
            session.commit()
            session.refresh(new_scan)
            console.print(f"New scan id: {new_scan.id} added to main database" ,style="bold green")
            return {
                "scan_id": new_scan.id,
                }
    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in creating {type} scan for team {team_id}: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in creating scan , please try again later")


# revamped ✅
@router.post("/{team_id}/{type}/scan/{scan_id}/message",summary="Send a message to a scan", dependencies=[Depends(write_limiter), access.team("scan.update")])
async def send_message_to_scan(
    team_id: int, 
    type: scan_types, 
    data: SendMessageToScanData,
    scan_id: int, 
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Send a message to a scan.
    Note : 
        Inserting any message into Messages log or Active context log must be done by associating it with : 
        1. scan_id ( scan id from main db )
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes

        # STEP [ 1 ] : =========== Check if user is in team and check if team has enough credits======================
        check_if_user_is_in_team(user.id, team_id, engine)
        # CBOM runs with no AI model at all (on-premise and air-gapped installs); the chat needs one, so it is off
        # unless an operator explicitly allows it. Nothing is stored or charged.
        if type == "cbom" and os.getenv("CBOM_ALLOW_LLM", "").lower() not in ("1", "true", "yes"):
            return {"content": "Chat is turned off for CBOM scans: CBOM runs without any AI model. Every finding "
                               "has its explanation, CVE / CWE / OWASP mapping, remediation steps and proof "
                               "commands on the results page."}
        # The chatbot needs AWS credentials at import, so it is imported here (not at module level: an air-gapped
        # install without AWS must still start the backend, CB-38 PLAN §0), before anything is written or charged.
        try:
            from backend.utilities.ai.chatbot import create_response
        except Exception as exc:
            console.print(f"AI chat unavailable: {exc.__class__.__name__}", style="bold red")
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail="AI chat is not configured on this deployment")
        from backend.utilities.ai import paid_chat as CHAT

        # An early refusal only: the conditional debit in STEP [ 3b ] decides (#86).
        if not check_if_team_has_enough_credits(team_id, CHAT.COST):
            return { "content" : "Team does not have enough credits to send a message" }


        SCAN = None
        SCAN_DATA = {}
        SCAN_STATUS = None
        MAX_MESSAGE_LIMIT = 100


        # STEP [ 1 ] : =========== Get the conversation from the main db ======================
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                console.print(f"Scan with id: {scan_id} and team_id: {team_id} not found in main database" ,style="bold red")
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found ")
            # A chat message is not a change to the scan, so last_updated is not written.
            # Commit still runs so the loaded row stays usable after this block, as before.
            session.add(scan)
            session.commit()
            session.refresh(scan)
            SCAN = scan
            SCAN_STATUS = scan.scan_status
            SCAN_DATA = scan.scan_data
        

        if SCAN.owner_user_id != user.id: # only the user who created the scan can send messages to the scan 
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You do not have permission to send messages to this scan")
        if not SCAN:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        if not SCAN_DATA or SCAN_DATA == {} or "results" not in SCAN_DATA or SCAN_STATUS == "pending" or SCAN_STATUS == "NOT_STARTED" or SCAN_STATUS == "started" or SCAN_STATUS != "success":
            return { "content" : "Scan has not run or hasn't completed yet, please wait for the scan to complete if it has been initiated or start the scan" }

        
        
        # STEP [ 3 ] : =========== Add the user message to the mongo db ====================== ⭐
        message_collection = mongo_db["message_log"]
        
        # enforce max message limit
        messages_count = message_collection.count_documents({"scan_id": SCAN.id})
        if messages_count > MAX_MESSAGE_LIMIT:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Max message limit reached")

        # STEP [ 3b ] : =========== Charge the message before anything is stored or the model is called (#86) ===== ⭐
        # One conditional debit and its credit ledger row, in one transaction (utilities/ai/paid_chat.py): however
        # many messages arrive at once, the model answers only as many as the balance pays for. Every failure before
        # the answer comes back (including a cancelled request) refunds the message once.
        message_oid = ObjectId()  # the message's id in message_log and in its ledger rows
        try:
            CHAT.charge(engine, team_id, str(message_oid))
            message_instance = MessageLog(
                _id=message_oid,
                scan_id=SCAN.id,
                content=data.user_message,
                type="message",
                sender="user",
                created_at=datetime.now(timezone.utc),
            )
            result = message_collection.insert_one(message_instance)
            user_message_id = str(result.inserted_id)
            console.print(f"User message added to mongo db" ,style="dim green")


            # STEP [ 4 ] : =========== Add user message to the active context log ====================== ⭐
            active_context_collection = mongo_db["active_context"]
            active_context_instance = ActiveContextLog(
                scan_id=SCAN.id,
                content=data.user_message,
                type="message",
                sender="user",
                created_at=datetime.now(timezone.utc),
            )
            result = active_context_collection.insert_one(active_context_instance)
            active_context_message_id = str(result.inserted_id)
            console.print(f"User message added to active context log with id: {active_context_message_id}" ,style="dim green")


            # STEP [ 5 ] : =========== Get the response from the model (already paid for) ======================
            AI_RESPONSE = await create_response(
                mongo_db=mongo_db,
                scan_id=SCAN.id,
                scan_type=type,
                scan_results=json.dumps(SCAN_DATA, default=str),
                content=data.user_message,
                role="human", # doesnt get saved to any db , jsut for functional clarity 
            )
        except CHAT.InsufficientCredits:  # the debit was refused: nothing was charged, stored or sent to the model
            return { "content" : "Team does not have enough credits to send a message" }
        except BaseException as failure:
            # once, and only for a charge that committed (a charge that raised may or may not have: the ledger knows)
            CHAT.refund_unanswered(engine, team_id, str(message_oid), failure)
            raise


        return AI_RESPONSE

        
    except Exception as e:
        console.print(f"Error in send_message_to_{type}_scan_conversation: {redact(str(e))}",style="bold red", markup=False)
        if isinstance(e,HTTPException):
            raise e
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in sending message , please try again later")


# revamped ✅
@router.get("/{team_id}/{type}/scan/{scan_id}",summary="Get the scan status of a scan conversation", dependencies=[Depends(read_limiter), access.team("scan.read")])
async def get_scan(
    type: scan_types, 
    scan_id: int, 
    team_id: int,
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Get the scan status of a scan conversation.
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes



        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        
        
        # STEP [ 2 ] : =========== Get task id ( for celery ) from the main db , after getting the scan from the main db ======================

        SCAN_STATUS = None
        MESSAGES = None
        SCAN_DATA = None
        TASK_ID = None

        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
            TASK_ID = scan.task_id
            SCAN_STATUS = scan.scan_status
            SCAN_DATA = scan.scan_data
            SCAN_INFO = scan.info
            # the frameworks an AI BOM page shows follow the team's declared profile, as the PDF and pack do (M3/M4)
            AIBOM_PROFILE = None
            if type == "ai_bom":
                from backend.utilities.cbom_sources.regulated_entity import declared_team_profile

                AIBOM_PROFILE = declared_team_profile(session, team_id)


        # STEP [ 2 ] : =================== Get the scan status from the celery worker if scan is not completed yet ======================
        console.print(f"SCAN_STATUS: {SCAN_STATUS} TASK_ID: {TASK_ID}",style="dim yellow")
        if (SCAN_STATUS == "pending" or SCAN_STATUS == "NOT_STARTED" or SCAN_DATA == {} or SCAN_STATUS == "started") and (TASK_ID != None) and (TASK_ID != "") and SCAN_STATUS != "cancelled":
            FETCHED_SCAN_STATUS , FETCHED_SCAN_DATA , scan = get_status_and_update_db(
                scan_id=scan_id,
                task_id=TASK_ID,
                table=Scan,
                engine=engine
            )
            SCAN_STATUS = FETCHED_SCAN_STATUS if FETCHED_SCAN_STATUS else SCAN_STATUS
            SCAN_DATA = FETCHED_SCAN_DATA if FETCHED_SCAN_DATA else SCAN_DATA
            # I-13: get_status_and_update_db may have just written scan.info={"error":...} on a
            # failure transition; re-read it from the updated scan so the error surfaces on THIS
            # poll instead of one poll later.
            if scan is not None:
                SCAN_INFO = scan.info

        # Authoritative live OTP challenge status overlay from MongoDB (never returns otp_value):
        # always query the latest challenge for (scan_id, team_id) so Attempt 2 is never masked by cached Attempt 1.
        scan_status_lower = str(SCAN_STATUS or "").lower()
        if type == "dast" and scan_status_lower in ("pending", "started", "failure"):
            from backend.utilities.dast.otp_challenge import get_live_otp_challenge

            live_challenge = get_live_otp_challenge(mongo_db, scan_id=scan_id, team_id=team_id)
            if live_challenge is not None:
                allowed_statuses = (
                    ("waiting", "submitted", "consumed", "expired", "failed")
                    if scan_status_lower in ("pending", "started")
                    else ("expired", "failed")
                )
                if live_challenge.get("status") in allowed_statuses:
                    base_info = dict(SCAN_INFO) if isinstance(SCAN_INFO, dict) else {}
                    base_info["otp_challenge"] = live_challenge
                    SCAN_INFO = base_info
                elif isinstance(SCAN_INFO, dict) and "otp_challenge" in SCAN_INFO:
                    base_info = dict(SCAN_INFO)
                    base_info.pop("otp_challenge", None)
                    SCAN_INFO = base_info
        elif (
            type == "dast"
            and scan_status_lower in ("success", "cancelled")
            and isinstance(SCAN_INFO, dict)
            and "otp_challenge" in SCAN_INFO
        ):
            base_info = dict(SCAN_INFO)
            base_info.pop("otp_challenge", None)
            SCAN_INFO = base_info

        # STEP [ 3 ] : =================== Fetching messages if scan is completed ======================
        MESSAGES = get_messages_from_scan(
            scan_id=scan_id,
            team_id=team_id,
            engine=engine,
            mongo_db=mongo_db
        )


        if not SCAN_STATUS :
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan status or scan data or messages not found")
        
        # Rule P (review 6185634361 M3): an SBOM stored under older compliance rules is recomputed and saved once, so
        # the page, its PDF and its evidence pack read one result
        if type == "sbom_sca" and isinstance(SCAN_DATA, dict):
            from backend.utilities.compliance import sbom_compliance_model

            from backend.utilities.compliance.certin_attest import subject_name_for

            sbom_compliance_model.persist_if_stale(engine, scan_id, team_id, SCAN_DATA,
                                                   subject_name=subject_name_for(getattr(scan, "scan_metadata", None)))

        # STEP [ 4 ] : =================== Get the dashboard data ======================
        if SCAN_DATA : 
            dashboard_data = generate_scan_dashboard(scan_type=type, scan_results=SCAN_DATA ,scan_id=scan_id) # ✅ done for mcp , sbom_sca , llm , sast , iac
        else:
            dashboard_data = None

        scan_metadata = get_scan_metadata(scan_type=type, scan=scan, regulatory_profile=AIBOM_PROFILE) # ✅ done for mcp , sbom_sca , llm , sast , iac 
        if type == "ai_bom" and isinstance(dashboard_data, dict) and isinstance(scan_metadata, dict):
            # the Compliance Controls chart: only the frameworks that bind the team (review 6037909737 of #498, M3)
            from backend.utilities.compliance.aibom_applicability import filter_controls

            dashboard_data = {**dashboard_data, "compliance_controls": filter_controls(
                dashboard_data.get("compliance_controls"), scan_metadata.get("ai_bom_compliance"),
                scan_metadata.get("ai_bom_applicability"))}
            # governance readiness over the frameworks that bind the team: the number the PDF prints (QA3 N4)
            if isinstance(dashboard_data.get("card_data"), dict) and isinstance(SCAN_DATA, dict):
                from backend.utilities.compliance.aibom_applicability import readiness_fields

                dashboard_data["card_data"] = {**dashboard_data["card_data"], **readiness_fields(
                    SCAN_DATA.get("ai_bom_compliance"), AIBOM_PROFILE)}

        findings_list = get_findings_for_scan_type(scan_type=type, scan_id=scan_id) # ✅ done for iac , sbom_sca , mcp , llm , sast 

        

        # STEP [ 4 ] : =================== Return the scan data ======================
        # Expose raw scan result as "data" so frontend can show agent view (e.g. MCP tools/prompts/resources)
        scan_result = None
        if SCAN_DATA and isinstance(SCAN_DATA, dict):
            scan_result = SCAN_DATA.get("results", SCAN_DATA)
            # Read-time remap: never surface literal "unknown" on in-scope BOM fields
            if isinstance(scan_result, list):
                if type == "ai_bom":
                    remapped = []
                    for row in scan_result:
                        if not isinstance(row, dict):
                            remapped.append(row)
                            continue
                        r = dict(restore_secret_row(row))  # a stored key's label and fix (review 6235087631, m2)
                        r["source"] = resolve_aibom_provider(r)
                        r["license"] = resolve_aibom_license(r)
                        # ONE per-finding risk score: the findings list's and the top risks' (QA stg3 Q3-14: the raw
                        # row said 4.8 next to the finding's 5.4)
                        r["risk_score"] = aibom_finding_risk_score(r)
                        if isinstance(r.get("description"), str):
                            r["description"] = remask(r["description"])  # at most 4 characters of a key (Q3-07)
                        remapped.append(r)
                    scan_result = remapped
                elif type == "sbom_sca":
                    remapped = []
                    for row in scan_result:
                        if not isinstance(row, dict):
                            remapped.append(row)
                            continue
                        r = dict(row)
                        lic, cat = resolve_sbom_license_fields(r)
                        r["license"] = lic
                        r["license_type"] = cat
                        r["reachability"] = resolve_sbom_reachability(r)
                        remapped.append(r)
                    scan_result = remapped
                elif type == "cbom":
                    from backend.utilities.cbom_sources.cbom_rows import page_row

                    # the rows every backend counter reads (cbom_metrics: the PDF, the scan list): the page's
                    # readiness gauge counts them by the same rule (lab UI r1 F3)
                    scan_result = [page_row(row) for row in scan_result]
        # the CBOM / SBOM compliance matrix shows the frameworks that bind the team (bom_applicability)
        scan_metadata = bom_applicability.with_applicability(type, scan_metadata, engine, team_id)
        # a scan that did not succeed has no score on its results page, on every product (CBOM included)
        dashboard_data = risk_scale.gate_dashboard(type, dashboard_data, SCAN_STATUS)
        data = {
                "title": scan.title,
                "scan_metadata": scan_metadata,
                "scan_status": SCAN_STATUS.lower(),
                "findings": findings_list,
                "dashboard": dashboard_data,
                "messages": MESSAGES,
                "integration_settings": scan.integration_settings or {},
                "info": SCAN_INFO,
                "data": scan_result,
                # what a cancel would refund (the "Cancel scan" confirmation states it)
                "credit_charged": refunded_credits(scan) if scan is not None else None,
            }

        
        return data
        
    
    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in get_scan: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in getting scan , please try again later")






def _payload_section(start_scan_payload: StartScanPayload, scan_type: str) -> dict:
    return credit_estimate.payload_section(start_scan_payload, scan_type)


async def _read_upload(uploaded_file: UploadFile | None) -> bytes | None:
    """The uploaded file's bytes for the estimate digest; the file is rewound for whoever reads it next."""
    if uploaded_file is None:
        return None
    data = await uploaded_file.read()
    await uploaded_file.seek(0)
    return data


def _store_estimate(engine, scan_id: int, team_id: int, credits: float, measured: dict, *, status_now: str) -> bool:
    """Credits and what they were measured on, in ONE conditional update (only while the scan is in ``status_now``
    and not dispatched), so an estimate can never be paired with another input's digest."""
    with Session(engine) as session:
        changed = session.exec(
            update(Scan)
            .where(Scan.id == scan_id, Scan.team_id == team_id, Scan.scan_status == status_now, Scan.task_id == None)  # noqa: E711
            .values(credit_consumed=credits, credit_estimate={**measured, "credits": credits})
        ).rowcount
        session.commit()
    return changed == 1


def _price_changed_text(shown: float | None, fresh: float) -> str:
    """What /start says when the input or the pricing changed since the estimate the customer saw."""
    unit = "credit" if fresh == 1 else "credits"
    before = f"from {round(float(shown), 2):g} " if shown is not None else ""
    return (f"The price of this scan changed {before}to {fresh:g} {unit}: the files, options or pricing changed since it "
            "was estimated. Nothing was charged. Review the new price and start the scan again.")


def _set_charged(engine, scan_id: int, credits: float | None) -> None:
    with Session(engine) as session:
        session.exec(update(Scan).where(Scan.id == scan_id).values(credit_charged=credits))
        session.commit()


def _release_scan_claim(engine, scan_id: int, team_id: int) -> None:
    """
    Release an atomic start-claim made by the /start handler.

    The /start handler atomically flips NOT_STARTED -> pending BEFORE deducting credits
    and dispatching the scan (I-1). If deduction or dispatch then fails, the scan would be
    stranded in "pending" with no task_id and could never be started again. This resets the
    claim back to NOT_STARTED, but ONLY while task_id is still None (i.e. dispatch never
    actually happened) so we never clobber a scan that did get dispatched.
    """
    try:
        with Session(engine) as session:
            session.exec(
                update(Scan)
                .where(
                    Scan.id == scan_id,
                    Scan.team_id == team_id,
                    Scan.scan_status == "pending",
                    Scan.task_id == None,
                )
                .values(scan_status="NOT_STARTED")
            )
            session.commit()
    except Exception as e:
        console.print(f"Failed to release scan claim for scan {scan_id}: {redact(str(e))}", style="bold red", markup=False)


# revamped ✅
@router.post("/{team_id}/{type}/scan/{scan_id}/start",summary="Start a scan", dependencies=[Depends(start_limiter), access.team("scan.run")])
async def start_scan(
    type: scan_types,
    scan_id: int,
    team_id: int,
    start_scan_payload_string: str = Form(...),
    uploaded_file: UploadFile | None = None,
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Start a scan.
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes

        # -----------------> get start scan payload from the json formatted string in start_scan_payload_string -----------------
        try:
            start_scan_payload = StartScanPayload.model_validate_json(start_scan_payload_string)
        except ValidationError as ve:
            from backend.utilities.validation_errors import public_errors
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=jsonable_encoder(public_errors(list(ve.errors(include_input=False, include_url=False)))),
            )
        


        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)
        
        
        
        
        
        # STEP [ 2 ] : =========== Validate getting the conversation from the main db ======================
        with Session(engine) as session:
            scan = None
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if scan==None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or User not allowed to start this scan")
            if scan.credit_consumed == None :
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has not been estimated yet , please estimate the credits for the scan first")
            if scan.credit_consumed == -1:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Error in estimating credits for scan , please try again later")
            if scan.owner_user_id != user.id: # only the user who created the scan can start the scan ⭐
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You do not have permission to start this scan")
            if not check_if_team_has_enough_credits(team_id, scan.credit_consumed):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Team does not have enough credits to start this scan")
            if scan.scan_status == "success" or scan.scan_status == "started" or scan.scan_data != {} or  scan.scan_status == "started" or scan.scan_status == "failure":
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has already started or completed , cannot start again")
            if (scan.scan_status == "pending" or scan.scan_status == "NOT_STARTED" or scan.scan_status == "started") and (scan.task_id != None) and (scan.task_id != "") :
                FETCHED_STATUS , FETCHED_DATA , _  = get_status_and_update_db(
                    scan_id=scan_id,
                    task_id=scan.task_id,
                    table=Scan,
                    engine=engine
                )
                if FETCHED_STATUS == "success" or FETCHED_STATUS == "started" or FETCHED_STATUS == "failure" or FETCHED_STATUS == "pending" or FETCHED_DATA != {} :
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has already started or completed , cannot start again")

            scan_metadata = get_scan_metadata_for_type(type, start_scan_payload)
            if scan_metadata == None:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Error in getting scan metadata")

            # STEP [ 2.5 ] : =========== ATOMIC CLAIM (I-1) ====================== ⭐
            # TOCTOU fix: the read-based "already started" checks above can let two concurrent
            # /start requests both pass and both deduct + dispatch (double-charge / duplicate scan).
            # Atomically compare-and-set NOT_STARTED -> pending BEFORE any deduct/dispatch.
            # Only the single request that flips the row (rowcount == 1) wins the right to charge
            # and dispatch; all losers get a 400. task_id == None ensures we never re-claim a scan
            # that was already dispatched. A failed scan stays at "failure" (never reset to
            # NOT_STARTED), so this preserves the existing "cannot re-run after failure" behavior.
            claim_result = session.exec(
                update(Scan)
                .where(
                    Scan.id == scan_id,
                    Scan.team_id == team_id,
                    Scan.scan_status == "NOT_STARTED",
                    Scan.task_id == None,
                )
                .values(scan_status="pending")
            )
            session.commit()
            if claim_result.rowcount == 0:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has already started or is not ready")

            # Winner of the claim: persist metadata and proceed to deduct + dispatch.
            session.refresh(scan)
            scan.scan_metadata = scan_metadata
            scan.last_updated = datetime.now(timezone.utc) # updating last_updated field
            session.add(scan)
            session.commit()
            # Capture credits while session is open; scan is detached after the block exits
            credits_to_deduct = scan.credit_consumed
            stored_estimate = scan.credit_estimate

        # STEP [ 2.6 ] : =========== The estimate must be for THIS input (inside the claim) ======================
        # A stored estimate is charged only when it measured what is being started now (same file, repository,
        # branch and options) with the current formula; otherwise (or for an estimate older than the digest) the
        # scan is re-estimated here, before any credit moves. D3: CBOM code scans cost at least 1 credit.
        section = _payload_section(start_scan_payload, type)
        try:
            # #53: an MCP server URL / custom model URI must resolve to public addresses before any credit moves (a
            # stored estimate for this input is charged below without being re-run; the name may resolve elsewhere now)
            await require_public_targets(type, start_scan_payload)
            measured = credit_estimate.input_digest(type, section, await _read_upload(uploaded_file))
            if credit_estimate.needs_reestimate(stored_estimate, measured):
                console.print(f"Scan {scan_id}: input or formula changed since the estimate; re-estimating", style="bold yellow")
                fresh = credit_estimate.priced(type, section, await estimate_credits(
                    scan_type=type, engine=engine, start_scan_payload=start_scan_payload, uploaded_file=uploaded_file))
                if uploaded_file is not None:
                    await uploaded_file.seek(0)
                minimum = credit_estimate.minimum_credits(type, section)
                if not _store_estimate(engine, scan_id, team_id, fresh, {**measured, "minimum": minimum},
                                       status_now="pending"):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has already started or is not ready")
                shown = credits_to_deduct  # the price the last estimate showed the customer
                if shown is None or round(float(shown), 2) != fresh:
                    # the customer sees the new price before any credit moves: nothing is charged, the claim is
                    # released, and the next start (same input, current pricing) charges the price shown here
                    _release_scan_claim(engine=engine, scan_id=scan_id, team_id=team_id)
                    console.print(f"Scan {scan_id}: estimate changed from {shown} to {fresh} credits; not charged", style="bold yellow")
                    return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={
                        "detail": _price_changed_text(shown, fresh),
                        "code": "estimate_changed", "credits_required": fresh, "previous_credits": shown,
                        "minimum_credits": minimum,
                    })
                if not check_if_team_has_enough_credits(team_id, fresh):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                        detail=f"The estimate for this input is {fresh} credits and the team does not have enough credits")
                credits_to_deduct = fresh
            credits_to_deduct = credit_estimate.priced(type, section, credits_to_deduct or 0)
        except Exception:
            _release_scan_claim(engine=engine, scan_id=scan_id, team_id=team_id)
            raise

        # STEP [ 3 ] : =========== Deduct credits BEFORE dispatching scan (atomic with check) ====================== ⭐
        # SECURITY FIX: Deduct credits first to prevent race condition where scan runs without payment.
        # If deduction fails (e.g. a concurrent spend drained the balance after our pre-check),
        # release the atomic claim so the scan can be started again later.
        try:
            deduct_credits_from_team(team_id=team_id, credits=credits_to_deduct)
        except Exception as deduct_error:
            console.print(f"Credit deduction failed after claim, releasing claim for scan {scan_id}", style="bold yellow")
            _release_scan_claim(engine=engine, scan_id=scan_id, team_id=team_id)
            raise deduct_error
        # what was taken, kept apart from the estimate: a refund gives back exactly this
        _set_charged(engine, scan_id, credits_to_deduct)



        # STEP [ 4 ] : =========== Start the scan and update the main db ======================
        try:
            await start_scan_and_update_db(
                scan_id=scan_id,
                start_scan_payload=start_scan_payload,
                team_id=team_id,
                engine=engine,
                scan_type=type,
                uploaded_file=uploaded_file,
            )
        except Exception as scan_dispatch_error:
            # Refund credits if scan dispatch fails
            console.print(f"Scan dispatch failed, refunding {credits_to_deduct} credits to team {team_id}", style="bold yellow")
            try:
                refund_credits_to_team(team_id=team_id, credits=credits_to_deduct)
                _set_charged(engine, scan_id, None)
            except Exception as refund_err:
                console.print(f"CRITICAL: Failed to refund credits after scan dispatch failure: {refund_err}", style="bold red")
            # Release the atomic claim so the scan is not stranded in "pending" and can be retried.
            _release_scan_claim(engine=engine, scan_id=scan_id, team_id=team_id)
            raise scan_dispatch_error

        return {
            "message": "Scan started successfully",
        }
    except Exception as e:
        console.print(f"Error in starting {type} scan: {redact(str(e))}",style="bold red", markup=False)
        if isinstance(e,HTTPException):
            raise e
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in starting scan , please try again later")


@router.post("/{team_id}/{type}/scan/{scan_id}/cancel", summary="Cancel a pending or running code scan",
             dependencies=[Depends(write_limiter), access.team("scan.run")])
async def cancel_scan_route(
    type: scan_types,
    scan_id: int,
    team_id: int,
    Authorization: Annotated[str | None, Header()] = None):
    """
    Cancel a pending or running code scan (any member of the scan's team). The charge is refunded in full and no
    results are delivered. A finished, failed or already-cancelled scan answers 409 with the reason
    (utilities/scan/cancel_scan.py).
    """
    try:
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        check_if_user_is_in_team(user.id, team_id, engine)
        return cancel_scan(engine, scan_id=scan_id, team_id=team_id, scan_type=type, user_id=user.id)
    except CancelRefused as refused:
        body = {"detail": refused.detail, "code": refused.code}
        if refused.refunded is not None:
            body["refunded_credits"] = refused.refunded
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content=body)
    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in cancelling {type} scan {scan_id}: {redact(str(e))}", style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in cancelling the scan, please try again later")







# revamped ✅
@router.delete("/{team_id}/{type}/scan/{scan_id}",summary="Delete a scan conversation", dependencies=[Depends(write_limiter), access.team("scan.update")])
async def delete_scan(
    type: scan_types, 
    scan_id: int, 
    team_id: int, 
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Delete a scan.
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes
        

        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : =========== Delete the scan from the main db ======================
        # D-1 (IDOR fix): authorize the scan (team + type + owner) BEFORE deleting any of its
        # data. Previously the mongo scan_findings delete_many ran before this check, so an
        # attacker in any team could wipe another team's findings by enumerating global scan ids
        # and still receive a 404 that masked the destruction.
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if scan==None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for specified team and scan id")
            if scan.owner_user_id != user.id: # only the user who created the scan can delete the scan ⭐
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You do not have permission to delete this scan")
            session.delete(scan)
            session.commit()
        console.print(f"Scan id: {scan.id} deleted from main database" ,style="bold orange3")

        # deleting scan findings for this scan (only AFTER ownership is confirmed above)
        scan_findings_collection = mongo_db["scan_findings"]
        result = scan_findings_collection.delete_many({"scan_id": scan_id})
        console.print(f"{result.deleted_count} Scan findings with scan_id: {scan_id} deleted from mongo db" ,style="bold orange3")

        
        # STEP [ 3 ] ------------------ Delelte messages with scan_id -----------------------------
        message_collection = mongo_db["message_log"]
        result = message_collection.delete_many({"scan_id": scan_id})
        console.print(f"{result.deleted_count} Messages with scan_id: {scan_id} deleted from mongo db" ,style="bold orange3")


        # STEP [ 4 ] ------------------ Delete active context with scan_id -----------------------------
        active_context_collection = mongo_db["active_context"]
        result = active_context_collection.delete_many({"scan_id": scan_id})
        console.print(f"{result.deleted_count} Active context with scan_id: {scan_id} deleted from mongo db" ,style="bold orange3")



        console.print(f"Scan id: {scan.id} deleted from main database and scan id: {scan_id} deleted along with messages from mongo db" ,style="bold green")
        return {
            "message": "Scan deleted successfully",
        }
            
    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in deleting scan with id: {scan_id} for team: {team_id}: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in deleting scan , please try again later")

    




# revamped ✅
@router.put("/{team_id}/{type}/scan/{scan_id}",summary="Update a scan . Use this for renaming the scan", dependencies=[Depends(write_limiter), access.team("scan.update")])
async def update_scan(
    type: scan_types, 
    scan_id: int, 
    team_id: int,
    data: UpdateScanData, 
    Authorization: Annotated[str | None, Header()] = None ,
):
    """
    Update a scan. ( rename the scan )
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes
        
        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : =========== Update the main db scan the title ======================
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for specified team and scan id")
            if scan.owner_user_id != user.id: # only the user who created the scan can update the scan ⭐
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You do not have permission to update this scan")
            
            
            if data.title is not None:
                scan.title = data.title

            if data.integration_settings is not None:
                if data.integration_settings.jira is not None:
                    """
                    settings_dict = {
                        "jira" : {
                            "jira_project_id" : <jira_project_id>
                        }
                    }
                    """
                    specific_settings_dict = data.integration_settings.model_dump()
                    if scan.integration_settings is not None:
                        settings_dict = scan.integration_settings.copy() or {}
                    else:
                        settings_dict = {}
                    settings_dict["jira"] = specific_settings_dict["jira"]
                    console.print(settings_dict, style="bold yellow")
                    scan.integration_settings= settings_dict
            session.add(scan)
            session.commit()
            session.refresh(scan)
            should_backfill = (
                scan.scan_status == "success"
                and data.integration_settings is not None
                and data.integration_settings.jira is not None
            )
            return_payload = {"message": "Scan title updated successfully"}
        if should_backfill:
            try:
                from backend.utilities.integrations.jira_ticketing import auto_create_tickets_for_successful_scan
                created = auto_create_tickets_for_successful_scan(scan_id, engine)
                if created:
                    return_payload["jira_tickets_created"] = created
            except Exception as jira_err:
                console.print(f"Auto-Jira backfill skipped for scan {scan_id}: {jira_err}", style="yellow")
        return return_payload
    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in updating scan with id: {scan_id} for team: {team_id}: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in updating scan , please try again later")






# revamped ✅
def _build_scan_report(engine, team_id: int, type: str, scan_id: int, options) -> tuple[bytes, ReportContext, int | None]:
    """The whole export, run in a worker thread: scan row, optional status join, team logo, PDF. Sessions are opened
    here (never shared with the event loop). Returns (pdf bytes, the filled report context, slot wait in ms or None)."""
    with Session(engine) as session:
        scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
        if not scan:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for specified team and scan id")
        if scan.scan_status not in ["success"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has not completed yet or failed, cannot export results")
        if not (scan.scan_data and "results" in scan.scan_data):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan data not found for specified team and scan id")
        raw = scan.scan_data
        scan_data = prepare_pdf_export_payload(type, raw)
        if type == "sbom_sca" and isinstance(scan_data, dict):
            # the PDF's SBOM pages read the document /bom serves: same builder, same subject (review 6028132826 m1)
            # and the routes' own builder (served_bom, review 6032108510 M-3): the SHA-256 printed is /bom's
            from backend.utilities.compliance import served_bom
            from backend.utilities.compliance.certin_attest import subject_name_for
            from backend.utilities.pdf.sbom_sca_pdf import SUBJECT_NAME_KEY

            subject = subject_name_for(scan.scan_metadata)
            scan_data = {**scan_data, SUBJECT_NAME_KEY: subject,
                         served_bom.SCAN_IDENTITY_KEY: served_bom.pdf_identity(type, scan_id, team_id, subject)}
        elif type == "ai_bom" and isinstance(scan_data, dict):
            # the regulatory checks the team's profile binds (QA round 2, Q2-08), as in the evidence pack
            from backend.utilities.cbom_sources.regulated_entity import declared_team_profile
            from backend.utilities.compliance.aibom_applicability import PROFILE_KEY

            # None when the team declared no regulated entity: every in-scope framework, "regulated entity not set"
            scan_data = {**scan_data, PROFILE_KEY: declared_team_profile(session, team_id)}
        elif type == "cbom" and isinstance(scan_data, dict):
            # the D3 compliance table lists the frameworks that bind the team (staging QA Q2-03, as D14 / #485)
            from backend.utilities.cbom_sources.regulated_entity import team_profile
            from backend.utilities.pdf.rbi_compliance_pdf import TEAM_PROFILE_KEY

            scan_data = {**scan_data, TEAM_PROFILE_KEY: team_profile(session, team_id)}
        started_at, completed_at = scan.created_at, scan.last_updated

    if type not in TYPE_SECTIONS:  # leakage, agent discovery...: "not supported" (400) before any status read
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"PDF export is not supported for scan type {type!r}")
    row_statuses = None
    if options.statuses is not None:  # Mongo is read only when the report is filtered by status
        try:
            row_statuses = read_statuses(scan_id, type, raw)
        except (StatusesUnavailable, StatusStoreDown) as exc:
            raise status_join_error(exc) from None

    with Session(engine) as session:
        branding = load_report_branding(session, team_id)
        if type == "sbom_sca" and isinstance(scan_data, dict):
            # the SBOM PDF lists the frameworks that bind the team, as the SBOM page does (bom_applicability)
            scan_data = bom_applicability.with_pdf_profile("sbom_sca", scan_data, session, team_id)
    ctx = ReportContext(options=options, branding=branding, row_statuses=row_statuses)

    temp_pdf_file = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
    temp_pdf_path = temp_pdf_file.name
    temp_pdf_file.close()
    slot_wait_ms = None
    try:
        with contextlib.ExitStack() as stack:
            if row_count(type, raw) >= LARGE_PDF_ROWS:
                waited = time.monotonic()
                try:
                    stack.enter_context(EXPORT_SLOTS.pdf_slot())  # the scan PDF pool: never a CBOM export's slot
                except EXPORT_SLOTS.Busy:
                    raise busy_refusal("pdf") from None
                slot_wait_ms = int((time.monotonic() - waited) * 1000)
            try:
                write_scan_pdf(type, scan_data, temp_pdf_path, started_at=started_at, completed_at=completed_at, ctx=ctx)
            except UnsupportedPdfExport as e:
                # write_scan_pdf already unlinked the temp file.
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
            except StatusesUnavailable as exc:  # a row the status join could not place: never guessed
                raise status_join_error(exc) from None
        with open(temp_pdf_path, "rb") as fh:
            return fh.read(), ctx, slot_wait_ms
    finally:
        try:
            os.unlink(temp_pdf_path)
        except OSError:
            pass


@router.get("/{team_id}/{type}/scan/{scan_id}/export",summary="Export the results of a scan as a PDF report", dependencies=[Depends(write_limiter), access.team("scan.read")])
@router.post("/{team_id}/{type}/scan/{scan_id}/export", summary="Export the results of a scan as a PDF report (report options in a JSON body)",
             dependencies=[Depends(write_limiter), access.team("scan.read")], openapi_extra=options_body_openapi("scan"),
             responses=OPTIONS_BODY_RESPONSES)
async def export_scan(
    type: scan_types, 
    scan_id: int, 
    team_id: int,
    request: Request,
    Authorization: Annotated[str | None, Header()] = None ,
    ):
    """
    Export the results of a scan as a PDF report.

    Optional report options shape the report (all optional; none gives the full report):
    ``preset`` (executive | technical | full), ``sections``, ``severities``, ``statuses`` (comma lists),
    ``prepared_for``, ``title``, ``label`` (confidential | internal | restricted | public) and ``hide_evidence``.
    GET takes them as query parameters; POST takes the same options as a JSON body, which keeps a client name out of
    URLs and access logs (``utilities/pdf/report_http.py``). Both answer alike in every other way.
    The team's report logo, when set, appears on the cover and in every page header.
    """
    started = time.monotonic()
    user_id: int | None = None  # every attempt by a known user gets one log line, whatever its outcome
    options = None
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        user_id = user.id

        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : =========== Report options (422 names the parameter) ======================
        options = await request_options(request, "scan", scan_type=type)

        # STEP [ 3 ] : =========== Build off the event loop ======================
        body, ctx, slot_wait_ms = await run_in_threadpool(_build_scan_report, engine, team_id, type, scan_id, options)
        log_export("scan", type=type, team=team_id, id=scan_id, user=user.id, ctx=ctx, size=len(body),
                   started=started, slot_wait_ms=slot_wait_ms, outcome=await finished_outcome(request))
        return Response(content=body, media_type="application/pdf",
                        headers=report_headers(ctx, f"{type}-scan-{scan_id}-report.pdf"))

    except HTTPException as e:
        if user_id is not None:
            outcome, code = failure_outcome(e)
            log_export("scan", type=type, team=team_id, id=scan_id, user=user_id, started=started, outcome=outcome,
                       status=code, options=options)
        raise e
    except Exception as e:
        console.print(f"Error in exporting scan with id: {scan_id} for team: {team_id}: {e.__class__.__name__}",style="bold red", markup=False)
        if user_id is not None:
            log_export("scan", type=type, team=team_id, id=scan_id, user=user_id, started=started, outcome="error",
                       status=500, options=options)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in exporting scan , please try again later")





# revamped ✅
@router.post("/{team_id}/{type}/scan/{scan_id}/reinitialize",summary="Reinitialize a scan", dependencies=[Depends(start_limiter), access.team("scan.run")])
async def reinitialize_scan(
    type: scan_types,
    scan_id: int, 
    team_id: int,
    start_scan_payload_string: str = Form(...),
    uploaded_file: UploadFile | None = None,
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Replace the queued run of a dispatched scan the worker has not picked up yet with a run of this input (#33).

    The input is priced like a new scan's and the scan pays the positive difference against what it has already paid
    (never a refund for a cheaper input), recorded in the credits ledger; the same input costs nothing. The target
    checks of a new scan run before any credit moves. Refusals, each with a stable ``code``:

    * 402 ``insufficient_credits``: the balance does not cover the difference (nothing charged or sent);
    * 409 ``not_pending``: the scan is not waiting in the queue (not started yet, picked up by the worker, finished,
      failed or cancelled), whenever that is seen (nothing charged or sent);
    * 409 ``starting``: /start or another reinitialize is still sending this scan's run; try again (nothing charged);
    * 409 ``reinitialize_conflict``: the scan changed while this request priced it (nothing charged or sent);
    * 409 ``superseded``: the scan was cancelled, or this request's claim was rolled back as stale, while its run was
      being sent (the run is withdrawn; a cancel refunds everything, a rollback refunds this request's charge);
    * 400 (wrong owner, a type that cannot be reinitialized) / 404, and 400/413/422 for the input, as for a new scan.

    Rules and races: utilities/scan/reinitialize.py.
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)

        # -----------------> the payload; its validators are the git host allow-list -----------------
        try:
            start_scan_payload = StartScanPayload.model_validate_json(start_scan_payload_string)
        except ValidationError as ve:
            from backend.utilities.validation_errors import public_errors
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=jsonable_encoder(public_errors(list(ve.errors(include_input=False, include_url=False)))),
            )

        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : =========== price, check, claim + charge, send (one place: utilities/scan/reinitialize.py) =====
        return await reinitialize_with_payload(
            engine,
            scan_type=type,
            scan_id=scan_id,
            team_id=team_id,
            user_id=user.id,
            start_scan_payload=start_scan_payload,
            uploaded_file=uploaded_file,
        )
    except ReinitializeRefused as refused:
        return JSONResponse(status_code=refused.status_code, content=refused.body())
    except Exception as e:
        console.print(f"Error in reinitializing {type} scan: {redact(str(e))}",style="bold red", markup=False)
        if isinstance(e,HTTPException):
            raise e
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in reinitializing scan , please try again later")





# new route ✅
@router.post("/{team_id}/{type}/scan/{scan_id}/estimate_credits",summary="Estimate the credits for a scan", dependencies=[Depends(start_limiter), access.team("scan.run")])
async def estimate_credits_for_scan(
    type: scan_types,
    scan_id: int, 
    team_id: int,
    start_scan_payload_string: str = Form(...),
    uploaded_file: UploadFile | None = None,
    Authorization: Annotated[str | None, Header()] = None ):
    """
    Estimate the credits for a scan.
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        # user = User(id=1) # for testing purposes

        # -----------------> get start scan payload from the json formatted string in start_scan_payload_string -----------------
        try:
            start_scan_payload = StartScanPayload.model_validate_json(start_scan_payload_string)
        except ValidationError as ve:
            from backend.utilities.validation_errors import public_errors
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=jsonable_encoder(public_errors(list(ve.errors(include_input=False, include_url=False)))),
            )

        console.print(f"Start scan payload: {safe_repr(start_scan_payload)}", style="bold yellow", markup=False)


        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)
        
        
        
        # STEP [ 2 ] : =========== Validate getting the scan from the main db ======================
        with Session(engine) as session:
            scan = None
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if scan==None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or User not allowed to start this scan")
            if scan.owner_user_id != user.id: # only the user who created the scan can estimate the credits for the scan ⭐
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You do not have permission to estimate the credits for this scan")
            if scan.scan_status != "NOT_STARTED":
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User cannot estimate credits")
        
        
        
        # STEP [ 3 ] : =========== Estimate the credits for the scan and update the main db ======================
        section = _payload_section(start_scan_payload, type)
        measured = credit_estimate.input_digest(type, section, await _read_upload(uploaded_file))
        console.print(f"Estimating credits for {type} scan {scan_id}", style="bold yellow")
        credits_required = await estimate_credits(
            scan_type=type,
            engine=engine,
            start_scan_payload=start_scan_payload,
            uploaded_file=uploaded_file,
        )
        credits_required = credit_estimate.priced(type, section, credits_required)  # D3: CBOM code scans >= 1 credit
        minimum = credit_estimate.minimum_credits(type, section)

        # STEP [ 4 ] : =========== Store the credits WITH what they were measured on (one conditional update) ======
        if not _store_estimate(engine, scan_id, team_id, credits_required, {**measured, "minimum": minimum},
                               status_now="NOT_STARTED"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User cannot estimate credits")
        console.print(f"Credits required for {type} scan: {credits_required} updated in main database" ,style="dim cyan")

        return {
            "credits_required": credits_required,
            "minimum_credits": minimum,
        }
    except Exception as e:
        console.print(f"Error in estimating credits for {type} scan: {redact(str(e))}",style="bold red", markup=False)
        if isinstance(e,HTTPException):
            raise e
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in estimating credits for scan , please try again later")


# revamped ✅
@router.post("/{team_id}/{type}/scan/{scan_id}/create_ticket",summary="Create a ticket for a scan", dependencies=[Depends(write_limiter), access.team("finding.triage")])
async def create_ticket(
    type: scan_types, 
    scan_id: int, 
    team_id: int,
    data: CreateTicketData,
    Authorization: Annotated[str | None, Header()] = None ,
    ):
    """
    Create a ticket for a scan.
    """
    try:
         # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)


        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 2 ] : ============= get Team and Scan from the main db ======================
        scan , team = None, None
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for specified team and scan id")
            if scan.scan_status not in ["success"]:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan has not completed yet or failed, cannot create ticket")
            if scan.integration_settings is None:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan does not have any integration settings, cannot create ticket")
            
            team = scan.team
            if not team:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found for specified scan")
            if not team.integration_settings or team.integration_settings == {}:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Team does not have any integration settings, cannot create ticket")
            
        
        # STEP [ 3 ] : ============= create the ticket ======================
        if data.ticket_type == "jira":
            # .get: a team whose admin removed Jira keeps "jira": null
            if not team.integration_settings.get("jira") or not scan.integration_settings.get("jira"):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Jira integration settings are not found, cannot create ticket")
            
            jira_project_id = scan.integration_settings["jira"]["jira_project_id"]
            jira_api_token_raw = team.integration_settings["jira"]["api_token"]
            jira_api_token = decrypt_if_encrypted(jira_api_token_raw)
            jira_api_url = team.integration_settings["jira"]["url"]
            jira_api_email = team.integration_settings["jira"]["email"]

            if not jira_project_id or not jira_api_token or not jira_api_url or not jira_api_email:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Jira project id, api token, url or email is missing, cannot create ticket")

            issue_keys: list[str] = []
            mongo_db = get_mongo_client_db()
            if data.finding_ids:
                from backend.utilities.integrations.jira_ticketing import create_jira_issue_for_finding
                for raw_id in data.finding_ids:
                    try:
                        finding_oid = ObjectId(raw_id)
                    except (InvalidId, TypeError):
                        continue
                    doc = mongo_db["scan_findings"].find_one({"_id": finding_oid, "scan_id": scan_id})
                    if not doc or not is_ticketable_finding(type, doc.get("finding_data")):
                        continue  # unknown id, or a clean CBOM inventory row (not a finding)
                    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                    if (info.get("jira_issue_key") or "").strip():
                        issue_keys.append(info["jira_issue_key"])
                        continue
                    key = create_jira_issue_for_finding(
                        team=team,
                        project_id=str(jira_project_id),
                        scan_type=type,
                        scan_id=scan_id,
                        finding_data=doc.get("finding_data") if isinstance(doc.get("finding_data"), dict) else {},
                    )
                    mongo_db["scan_findings"].update_one(
                        {"_id": finding_oid},
                        {"$set": {"info": {**info, "jira_issue_key": key, "jira_project_id": str(jira_project_id)}}},
                    )
                    issue_keys.append(key)
            else:
                created = create_issue_in_jira(
                    project_id=jira_project_id,
                    jira_token=jira_api_token,
                    jira_url=jira_api_url,
                    jira_email=jira_api_email,
                    summary=data.summary,
                    description=data.description,
                )
                if isinstance(created, dict) and created.get("key"):
                    issue_keys.append(created["key"])

            return {
                "message": "Ticket created successfully",
                "issue_keys": issue_keys,
            }

    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in creating ticket for {type} scan: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in creating ticket for scan , please try again later")


@router.post("/{team_id}/{type}/scan/{scan_id}/finding",summary="Toggle finding state between fixed | ignored | in_progress | not_started ", dependencies=[Depends(finding_limiter), access.team("finding.triage")]) 
async def toggle_finding_state(
    type: scan_types,
    scan_id: int,
    team_id: int,
    data: ToggleFindingStateData,
    Authorization: Annotated[str | None, Header()] = None ,
    ):
    """
    Toggle finding state between fixed | ignored | in_progress | not_started 
    """
    try:
        # STEP [ 0 ] : =========== Get the engine and user ======================
        engine = get_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        mongo_db = get_mongo_client_db()

        # STEP [ 1 ] : =========== Check if user is in team ======================
        check_if_user_is_in_team(user.id, team_id, engine)

        # STEP [ 1.5 ] : === Authorize: scan must belong to this team (prevent cross-tenant IDOR) ===
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for this team")

        # STEP [ 2 ] : ================= update scan finding in mongo db ======================
        if data.state not in ["fixed" , "ignored" , "in_progress" , "not_started"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid finding state")

        try:
            finding_oid = ObjectId(data.finding_id)
        except (InvalidId, TypeError):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid finding id")

        scan_findings_collection = mongo_db["scan_findings"]
        # The finding must belong to the (team-owned) scan referenced in the path.
        target_finding = scan_findings_collection.find_one({"_id": finding_oid})
        if not target_finding or target_finding.get("scan_id") != scan_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found for this scan")

        if data.state == "fixed":
            # one helper for "fixed" (status + Jira close-on-fixed), shared with a re-scan that proves the fix
            from backend.utilities.db.finding_state import mark_finding_fixed
            with Session(engine) as session:
                team = session.exec(select(Team).where(Team.id == team_id)).first()
            mark_finding_fixed(scan_findings_collection, target_finding, team, now=datetime.now(timezone.utc))
        elif data.state == "ignored":
            scan_findings_collection.update_one({"_id": finding_oid}, {"$set": {"finding_status": data.state, "ignored_at": datetime.now(timezone.utc)}})
        else:
            scan_findings_collection.update_one({"_id": finding_oid}, {"$set": {"finding_status": data.state}})
        console.print(f"Finding state updated for {data.finding_id} to {data.state}",style="bold green")

        return {
            "message": f"Finding state updated successfully for finding id: {data.finding_id} to {data.state}",
        }


    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error in toggling finding state for {type} scan: {redact(str(e))}",style="bold red", markup=False)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Error in toggling finding state for scan , please try again later")


@router.post("/{team_id}/{type}/scan/{scan_id}/finding/{finding_id}/remediate",
             summary="Generate AI remediation (fix code + exploit payload) for a finding", dependencies=[Depends(remediate_limiter), access.team("finding.remediate")])
async def generate_finding_remediation(
    request: Request,
    team_id: int,
    type: scan_types,
    scan_id: int,
    finding_id: str,
    Authorization: Annotated[str | None, Header()] = None,
    ):
    """
    Generate AI remediation for a specific finding.
    Returns fix code + educational exploit payload.
    Results are cached in MongoDB — subsequent calls return the stored result.
    """
    from backend.utilities.ai.remediation import generate_remediation

    if type != "cbom":
        await start_limiter(request)  # AI remediation calls a model and spends credits: the scan-start budget

    try:
        # STEP [ 0 ] : =========== Auth + team check ======================
        engine = get_db()
        mongo_db = get_mongo_client_db()
        user = await get_user_from_header_or_raise_exception(engine, Authorization)
        check_if_user_is_in_team(user.id, team_id, engine)

        # === Authorize: scan must belong to this team (prevent cross-tenant IDOR) ===
        with Session(engine) as session:
            scan = session.exec(select(Scan).where(Scan.id == scan_id).where(Scan.team_id == team_id).where(Scan.scan_type == type)).first()
            if not scan:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found for this team")
            # the regulatory clauses cited are the ones that bind the team (SOW audit A-11), as on its CBOM Sources pages
            from backend.utilities.cbom_sources.regulated_entity import team_profile

            team_regulation = team_profile(session, team_id) if type == "cbom" else None

        try:
            finding_oid = ObjectId(finding_id)
        except (InvalidId, TypeError):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid finding id")

        # STEP [ 1 ] : =========== Fetch finding from MongoDB ======================
        scan_findings_collection = mongo_db["scan_findings"]
        finding = scan_findings_collection.find_one({"_id": finding_oid})
        if not finding:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
        if finding.get("scan_id") != scan_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Finding does not belong to this scan")

        # CBOM findings: remediation and proof of exposure come from the offline crypto knowledge base
        # (deterministic, no AI call, no credits). Always rebuilt so an older stored result (including one an
        # earlier release generated with a model) is replaced by the current knowledge base.
        if type == "cbom":
            from backend.utilities.cbom_sources.kb_remediation import remediation as kb_remediation

            from starlette.concurrency import run_in_threadpool

            # code fix + exploit demo are CPU work: keep them off the event loop
            remediation_result = await run_in_threadpool(kb_remediation, finding.get("finding_data") or {}, "code",
                                                          team=team_regulation)
            scan_findings_collection.update_one({"_id": finding_oid}, {"$set": {"remediation": remediation_result}})
            return remediation_result

        # STEP [ 2 ] : =========== Cache hit: a completed remediation (stored only after its charge) ==========
        existing_remediation = finding.get("remediation")
        if existing_remediation and existing_remediation.get("status") == "completed":
            console.print(f"Remediation cache hit for finding {finding_id}", style="dim green")
            return existing_remediation

        # STEP [ 3 ] : =========== Claim -> debit -> generate -> store, refund on failure (#87) ==========
        from backend.utilities.ai import paid_remediation as PAID

        try:
            return await PAID.remediate(scan_findings_collection, finding_id=finding_oid, scan_id=scan_id,
                                        team_id=team_id, finding_data=finding.get("finding_data", {}),
                                        scan_type=type, generate=generate_remediation)
        except PAID.InsufficientCredits:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail="Team does not have enough credits for remediation generation",
            ) from None
        except PAID.RemediationBusy:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="AI remediation for this finding is being generated; try again in a moment",
            ) from None

    except HTTPException as e:
        raise e
    except Exception as e:
        console.print(f"Error generating remediation for finding {finding_id}: {redact(str(e))}", style="bold red", markup=False)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error generating remediation, please try again later",
        )


class SubmitDastOtpRequest(BaseModel):
    challenge_id: str = Field(..., min_length=1, max_length=128)
    otp_code: str = Field(..., min_length=1, max_length=64, repr=False)


@router.post(
    "/{team_id}/dast/scan/{scan_id}/otp",
    summary="Submit a live OTP code for a running interactive DAST scan",
    dependencies=[Depends(write_limiter), access.team("scan.run")],
)
async def submit_dast_scan_otp(
    team_id: int,
    scan_id: int,
    body: SubmitDastOtpRequest,
    Authorization: Annotated[str | None, Header()] = None,
):
    from backend.utilities.dast.otp_challenge import (
        clean_otp_submission,
        get_live_otp_challenge,
        submit_otp_challenge,
    )

    engine = get_db()
    mongo_db = get_mongo_client_db()
    user = await get_user_from_header_or_raise_exception(engine, Authorization)
    check_if_user_is_in_team(user.id, team_id, engine)

    try:
        otp_code = clean_otp_submission(body.otp_code)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None

    with Session(engine) as session:
        scan = session.exec(
            select(Scan)
            .where(Scan.id == scan_id)
            .where(Scan.team_id == team_id)
            .where(Scan.scan_type == "dast")
        ).first()
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="DAST scan not found")
        if scan.owner_user_id is not None and scan.owner_user_id != user.id:
            try:
                check_if_user_is_admin_of_team(user.id, team_id, engine)
            except HTTPException:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Only the scan owner or a team admin can submit an OTP for this scan",
                ) from None
        scan_status_lower = str(scan.scan_status or "").lower()
        if scan_status_lower not in ("started", "pending"):
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "detail": "This scan is not currently waiting for an OTP.",
                    "code": "otp_not_waiting",
                },
            )

    if scan_status_lower == "pending":
        live_challenge = get_live_otp_challenge(mongo_db, scan_id=scan_id, team_id=team_id)
        if live_challenge is None:
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "detail": "This scan is not currently waiting for an OTP.",
                    "code": "otp_not_waiting",
                },
            )

    try:
        return submit_otp_challenge(
            mongo_db,
            scan_id=scan_id,
            team_id=team_id,
            challenge_id=body.challenge_id.strip(),
            otp_code=otp_code,
        )
    except HTTPException:
        raise
    except Exception as exc:
        console.print(f"Error submitting DAST OTP for scan {scan_id}: {type(exc).__name__}", style="bold red")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error submitting OTP, please try again later",
        ) from None