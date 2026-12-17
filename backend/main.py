
import os
import contextlib
import logging
import re
from rich.console import Console
from fastapi import Depends, FastAPI
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from backend.utilities.pdf.report_http import CBOM_EXPOSED_HEADERS, REPORT_EXPOSED_HEADERS
from backend.routers.auth import router as auth_router
from backend.routers.scans import router as scans_router
from backend.routers.certin import router as certin_router
from backend.routers.cbom_deliverables import router as cbom_deliverables_router
from backend.routers.cbom_sources import router as cbom_sources_router
from backend.routers.cbom_api_keys import router as cbom_api_keys_router
from backend.routers.cbom_ai import router as cbom_ai_router
from backend.routers.cbom_ops import router as cbom_ops_router
from backend.routers.cbom_run_deliverables import router as cbom_run_deliverables_router
from backend.routers.cbom_register import router as cbom_register_router
from backend.routers.cbom_certificates import router as cbom_certificates_router
from backend.routers.cbom_run_tickets import router as cbom_run_tickets_router
from backend.routers.cbom_estate import router as cbom_estate_router
from backend.routers.cbom_estate_export import router as cbom_estate_export_router
from backend.routers.bom_signing_keys import router as bom_signing_keys_router
from backend.routers.cbom_node import router as cbom_node_router
from backend.routers.cbom_node_pools import router as cbom_node_pools_router
from backend.routers.cbom_node_artifacts import router as cbom_node_artifacts_router
from backend.routers.cbom_fleet import router as cbom_fleet_router
from backend.utilities.cbom_sources.node_auth import NodeDeploymentHeader
from backend.utilities.build_info import BuildIdentityMiddleware, UtcIsoFormatter, build_sha, build_version, expose_build
from backend.routers.cbom_vendor_public import router as cbom_vendor_public_router
from backend.routers.integrations import router as integrations_router
from backend.routers.integrations_ticketing import router as integrations_ticketing_router
from backend.routers.cbom_gate_policy import router as cbom_gate_policy_router
from backend.routers.guardrails import router as guardrails_router
from backend.routers.cicd import router as cicd_router
from backend.routers.dast_profiles import router as dast_profiles_router
from backend.routers.guardrails_public import router as guardrails_public_router
from backend.routers.admin import router as admin_router
from backend.routers.team import router as team_router
from backend.routers.invitations import router as invitations_router
from backend.routers.team_branding import router as team_branding_router
from backend.utilities.rbac.audit import AuditMiddleware
from backend.utilities.rbac.policy import PermissionMarker, public
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
import json
from starlette.responses import JSONResponse

console = Console()

# SECURITY: Log filter to redact sensitive credentials (formats first, then redacts; never raises)
from backend.utilities.log_redaction import CredentialRedactionFilter  # noqa: E402

# Apply filter to root logger
logging.getLogger().addFilter(CredentialRedactionFilter())
console.print("[bold green]✓ Credential redaction filter applied to logging[/bold green]")

# Security events (sign-ins, resets, revoked tokens, rate limiting) go to stderr at INFO; nothing else in the
# app configures logging, so without this handler only WARNING and above would reach the container log.
for _security_logger_name in ("backend.auth", "backend.ratelimit"):
    _security_logger = logging.getLogger(_security_logger_name)
    if not _security_logger.handlers:
        _handler = logging.StreamHandler()
        _handler.setFormatter(UtcIsoFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        _handler.addFilter(CredentialRedactionFilter())
        _security_logger.addHandler(_handler)
        _security_logger.setLevel(logging.INFO)

# SECURITY: Load CORS origins from environment variable
def get_cors_origins() -> list[str]:
    """Get allowed CORS origins from environment variable."""
    origins_str = os.getenv("CORS_ORIGINS", "")
    if not origins_str:
        # Default to localhost for development plus production frontend
        console.print("[bold yellow]⚠ CORS_ORIGINS not set, defaulting to localhost + production[/bold yellow]")
        return [
            "http://localhost:3000",
            "http://localhost:4000",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:4000",
            "https://devsecshield.zeroshield.ai",
        ]
    return [origin.strip() for origin in origins_str.split(",") if origin.strip()]

CORS_ALLOWED_ORIGINS = get_cors_origins()
console.print(f"[bold green]✓ CORS allowed origins: {CORS_ALLOWED_ORIGINS}[/bold green]")

def startup_security() -> None:
    """Refuse weak JWT secrets (unless DSS_DEV_MODE=1), warn when dev mode is on, and drop sign-in codes that
    can no longer be used (expired ones, and outside dev mode rows holding the retired fixed code)."""
    from backend.get_db import get_db
    from backend.utilities.auth.auth_utils import check_startup_security, purge_unusable_verification_codes

    check_startup_security()  # raises: the worker does not boot
    try:
        removed = purge_unusable_verification_codes(get_db())
        if removed:
            logging.getLogger("backend.auth").warning("removed %d unusable verification code row(s) at start-up", removed)
        from backend.utilities.auth.permanent_otp import seed_permanent_otp
        seed_permanent_otp(get_db())
    except Exception as exc:  # the database may still be starting; codes expire on their own anyway
        logging.getLogger("backend.auth").warning("verification code clean-up skipped: %s", type(exc).__name__)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager: security checks, then tune threadpool concurrency on startup."""
    startup_security()
    # Startup: increase threadpool token limit for password hashing and other sync I/O under load
    try:
        import anyio.to_thread
        limiter = anyio.to_thread.current_default_thread_limiter()
        limiter.total_tokens = 100  # Increase from default ~40 to allow more concurrent sync ops
        console.print(f"[bold green]✓ Threadpool tokens increased to {limiter.total_tokens}[/bold green]")
    except Exception as e:
        console.print(f"[bold yellow]⚠ Could not tune threadpool: {e}[/bold yellow]")
    
    yield
    
    # Shutdown: no cleanup needed
    console.print("[bold yellow]Shutting down...[/bold yellow]")


class DssApp(FastAPI):
    """FastAPI whose outermost layer stamps X-ZS-Build and X-ZS-Request-Id (backend/utilities/build_info.py).
    A ``middleware=[...]`` entry would sit inside Starlette's ServerErrorMiddleware and miss the 500 it sends for an
    unhandled exception."""

    def build_middleware_stack(self):
        return BuildIdentityMiddleware(super().build_middleware_stack())


# F4 RBAC: enforces openapi_extra={"x-zs-permission": ...} on routes that declare no access policy of their own, and
# refuses any route that declares none (runtime default-deny); every marker is resolved at the end of this module
permission_marker = PermissionMarker()
app = DssApp(lifespan=lifespan, dependencies=[
    Depends(permission_marker),
], middleware=[
    Middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOWED_ORIGINS,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        # the UI can show the request id next to an error's ref (build_info.py); X-ZS-Build only where exposed
        # Retry-After: the UI reads it on a 429. The report headers (file name, rows shown, logo applied) and the
        # CBOM download headers (estate SHA-256, fidelity, ...) are read by the export dialog and download toasts.
        expose_headers=["X-ZS-Request-Id", "X-ZS-Build", "Retry-After", *REPORT_EXPOSED_HEADERS, *CBOM_EXPOSED_HEADERS],
    ),
    # X-ZS-Deployment on every /cbom/node/* response (401s included), so a scan node can tell its own server apart
    Middleware(NodeDeploymentHeader),
    # F4 RBAC: every successful privileged request is written to the append-only audit log (utilities/rbac/audit.py)
    Middleware(AuditMiddleware),
])

# a refused request body never comes back (or reaches a log) through its 422: no "input" (review 5909551771)
from backend.utilities.validation_errors import request_validation_handler  # noqa: E402

app.add_exception_handler(RequestValidationError, request_validation_handler)

# setting the environment variable to False for local development
# os.environ["IS_DOCKER_CONTAINER"] = "True"  # ⚠️⚠️⚠️⚠️⚠️⚠️⚠️


BASE_MEDIA_PATH = "uploads\\"

app.include_router(cicd_router)
app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(dast_profiles_router)
app.include_router(certin_router)
app.include_router(cbom_deliverables_router)
# CBOM Sources: team UI routes, the scan-node API and public vendor questionnaire links.
app.include_router(cbom_sources_router)
app.include_router(cbom_api_keys_router)  # #226: team-scoped CBOM API keys (zsk_)
app.include_router(cbom_ai_router)  # CB-38 PR-6: AI remediation (Bedrock or on-prem); off unless configured
app.include_router(cbom_ops_router)
app.include_router(cbom_run_deliverables_router)  # run VEX, signature, PDF, evidence pack (CB-38 PR-8)
app.include_router(cbom_register_router)
app.include_router(cbom_certificates_router)  # orphaned and unmanaged certificates of the estate (output 04)
app.include_router(cbom_run_tickets_router)
app.include_router(cbom_estate_router)  # CB-20: the team's estate store
app.include_router(cbom_estate_export_router)  # CB-26: the team estate CBOM
app.include_router(bom_signing_keys_router)  # D11: the public keys that sign every BOM and evidence pack
app.include_router(cbom_node_router)
app.include_router(cbom_node_pools_router)  # agent pool tokens for the Helm DaemonSet (WP8b)
app.include_router(cbom_node_artifacts_router)  # scan node image, Helm chart and OVA/AMI kits served to the team
app.include_router(cbom_vendor_public_router)
app.include_router(cbom_fleet_router)  # F1 fleet onboarding: inventory, policies, transports, SSH CA (each behind a flag)
# Integrations: ServiceNow, SIEM (syslog, Splunk HEC), signed webhooks, OSCAL export / push, CMDB import.
# Jira's own routes and the test tickets first: /{team_id}/integrations/jira must not reach the generic /{kind} routes.
app.include_router(integrations_ticketing_router)
app.include_router(integrations_router)
app.include_router(cbom_gate_policy_router)  # SOW S1: the CBOM CI/CD gate policy of the team and its integrations
# DEPRECATED: Guardrails routers remain for legacy/API callers; product UI no longer exposes Guardrails.
app.include_router(guardrails_router)
app.include_router(guardrails_public_router)
app.include_router(admin_router)
app.include_router(team_router)
app.include_router(invitations_router)  # /invite/<token>: the invitee accepts or declines
app.include_router(team_branding_router)  # the team's report logo (PDF exports)

# Health check endpoint for container orchestration
@app.get("/health", tags=["health"], dependencies=[public("container and load-balancer health probe")])
async def health_check():
    """
    Health check endpoint for Docker health checks and load balancer probes.
    Returns 200 OK if the service is healthy. Where the deployment exposes its build (DSS_EXPOSE_BUILD=1: the local
    stack, lab, staging), also the commit the image was built from (``build``, as in X-ZS-Build) and its version
    string, "unknown" for an image built without them; elsewhere signed-in users read them from GET /version.
    """
    body = {"status": "healthy", "service": "devsecshield-backend"}
    if expose_build():
        body.update(build=build_sha(), version=build_version())
    return body

# Use this only for debugging purposes ⚠️⚠️⚠️⚠️
# @app.exception_handler(RequestValidationError)
# @app.exception_handler(ValidationError)
# async def validation_exception_handler(request, exc):
#     # write error to a txt file 
#     with open("validation_error.txt", "w+") as f:
#         f.write(str(exc))
#     return JSONResponse({"message": "Validation error", "data": None}, status_code=422)

if __name__=="__main__":

    Console().print("Ran main.py ✔️",style="bold green")


# ========================================= F3: code repositories at scale =========================================
# Org-level SCM connections, the repository inventory, scan policies, bulk runs, the fair queue, the roll-up and the
# signed inbound webhooks (/{team_id}/scm/... and /scm/webhooks/...).
from backend.routers.scm import router as scm_router  # noqa: E402
app.include_router(scm_router)

# Last: every route is declared.  An unknown or malformed x-zs-permission marker stops the app here (an import
# error), never a 500 per request.
permission_marker.prepare(app)
