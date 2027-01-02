from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session, select
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.app.authorization import AccountAuthorizationFailure
from backend.app.collaboration_routes import router as collaboration_router
from backend.app.config import get_settings
from backend.app.dashboard_routes import router as dashboard_router
from backend.app.db import engine
from backend.app.demonstration import PORTFOLIO_GUEST_EMAIL, is_demonstration, restrict_route
from backend.app.evidence_db import is_evidence_database_timeout
from backend.app.github_development_routes import router as github_router
from backend.app.github_identity_routes import router as github_identity_router
from backend.app.github_webhook_routes import router as github_webhook_router
from backend.app.local_scanner import LocalClamdScanner
from backend.app.models import SecurityProtocolState
from backend.app.notification_routes import router as notification_router
from backend.app.production_database import validate_runtime_database_role
from backend.app.production_http import ProductionHTTPPolicy
from backend.app.report_routes import router as report_router
from backend.app.routes import router
from backend.app.services import ServiceError

SUPPORTED_DATABASE_REVISIONS = frozenset(
    {
        "0015_organization_foundation",
        "0016_organization_operations",
        "0017_invitation_rate_limits",
        "0018_invitation_integrity",
        "0019_project_tenant_integrity",
        "0020_task_collaboration",
        "0021_reporting_notifications",
        "0022_notification_jobs",
        "0023_milestone_status_history",
        "0024_notification_catalogue",
        "0025_notification_fanout_retry",
        "0026_deadline_reminders",
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }
)
REQUIRED_PHASE6_DATABASE_REVISION = "0019_project_tenant_integrity"


def validate_security_compatibility() -> str:
    """Fail closed unless the database protocol row is supported by this binary."""
    with Session(engine) as session:
        revision = session.exec(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
        columns = [
            SecurityProtocolState.singleton_id,
            SecurityProtocolState.protocol_version,
            SecurityProtocolState.schema_capability,
            SecurityProtocolState.state,
        ]
        if revision in SUPPORTED_DATABASE_REVISIONS:
            columns.append(SecurityProtocolState.activation_case_id)
            columns.append(SecurityProtocolState.activation_attestation_id)
        row = session.exec(select(*columns).where(SecurityProtocolState.singleton_id == 1)).first()
        if row is None:
            raise RuntimeError("Database security protocol is unavailable or unsupported")
        if isinstance(row, tuple):
            singleton_id, protocol_version, schema_capability, state = row[:4]
            activation_case_id = row[4] if len(row) >= 5 else None
            activation_attestation_id = row[5] if len(row) >= 6 else None
        else:
            singleton_id = row.singleton_id
            protocol_version = row.protocol_version
            schema_capability = row.schema_capability
            state = row.state
            activation_case_id = getattr(row, "activation_case_id", None)
            activation_attestation_id = getattr(row, "activation_attestation_id", None)
        if (
            singleton_id != 1
            or protocol_version != 1
            or schema_capability
            not in {
                "account_security_v1",
                "account_security_v2",
                "account_security_v3",
                "account_security_v4",
            }
            or state not in {"prepared", "active"}
            or (
                state == "active"
                and (
                    schema_capability != "account_security_v4"
                    or activation_case_id is None
                    or activation_attestation_id is None
                )
            )
        ):
            raise RuntimeError("Database security protocol is unavailable or unsupported")
        if schema_capability == "account_security_v4" and revision not in {
            REQUIRED_PHASE6_DATABASE_REVISION,
            "0020_task_collaboration",
            "0021_reporting_notifications",
            "0022_notification_jobs",
            "0023_milestone_status_history",
            "0024_notification_catalogue",
            "0025_notification_fanout_retry",
            "0026_deadline_reminders",
            "0027_github_connections",
            "0028_github_authorization",
            "0029_github_webhooks",
            "0030_github_development",
            "0031_invitation_outbox",
        }:
            raise RuntimeError("Database security protocol is unavailable or unsupported")
        if schema_capability in {
            "account_security_v2",
            "account_security_v3",
            "account_security_v4",
        }:
            try:
                key_version = session.execute(
                    text(
                        "SELECT identity_key_version FROM security_protocol_state "
                        "WHERE singleton_id = 1"
                    )
                ).scalar_one()
            except Exception:
                raise RuntimeError(
                    "Database security protocol is unavailable or unsupported"
                ) from None
            if key_version <= 0:
                raise RuntimeError("Database security protocol is unavailable or unsupported")
        session.rollback()
        return state


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    _app.state.security_protocol_state = validate_security_compatibility()
    if settings.app_environment in {"production", "demonstration"}:
        with Session(engine) as session:
            validate_runtime_database_role(session)
    if is_demonstration():
        validate_demonstration_database()
    if settings.app_environment == "production":
        assert settings.evidence_scanner_socket is not None
        scanner = LocalClamdScanner(settings.evidence_scanner_socket, timeout=3)
        scanner.check_ready()
        _app.state.evidence_scanner = scanner
    yield


def validate_demonstration_database() -> None:
    with Session(engine) as session:
        safe = session.execute(
            text("""
            SELECT current_database() = 'buildtrace_demonstration'
               AND (SELECT version_num FROM public.alembic_version) = '0031_invitation_outbox'
               AND EXISTS (
                   SELECT 1 FROM public.security_protocol_state
                   WHERE singleton_id = 1 AND schema_capability = 'account_security_v4'
                   AND state = 'prepared'
               )
        """)
        ).scalar_one()
        if safe is not True:
            raise RuntimeError("Demonstration database is unavailable or incompatible")
        guest = get_settings().portfolio_guest_id
        if guest is not None:
            portfolio_ready = session.execute(
                text("""
                SELECT EXISTS (
                    SELECT 1 FROM users
                    WHERE id=:guest AND email=:email AND is_active
                        AND security_held_at IS NULL AND anonymized_at IS NULL
                        AND email_verification_state='legacy_unverified'
                ) AND NOT EXISTS (
                    SELECT 1 FROM users WHERE email NOT IN (:email, :facilitator)
                ) AND (
                    SELECT count(DISTINCT p.project_type)
                    FROM projects p JOIN memberships m ON m.project_id=p.id
                    WHERE m.user_id=:guest AND m.left_at IS NULL AND p.archived_at IS NULL
                ) = 2
                """),
                {
                    "guest": guest,
                    "email": PORTFOLIO_GUEST_EMAIL,
                    "facilitator": "facilitator@demo.buildtrace.example",
                },
            ).scalar_one()
            if portfolio_ready is not True:
                raise RuntimeError("Portfolio dataset is unavailable or incompatible")


app = FastAPI(
    title="BuildTrace API",
    version="0.1.0",
    lifespan=lifespan,
    dependencies=[Depends(restrict_route)],
    **(
        {"docs_url": None, "redoc_url": None, "openapi_url": None, "redirect_slashes": False}
        if is_demonstration()
        else {}
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[get_settings().frontend_origin],
    allow_credentials=not is_demonstration(),
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"]
    + (["PUT"] if is_demonstration() else []),
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Content-Disposition"] if is_demonstration() else [],
)
if get_settings().app_environment in {"production", "demonstration"}:
    # Uvicorn must trust forwarded headers only from the configured ingress peers.
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[
            (
                get_settings().demonstration_api_origin or get_settings().frontend_origin
            ).removeprefix("https://")
        ],
        www_redirect=False,
    )
    app.add_middleware(ProductionHTTPPolicy)
if get_settings().local_account_claim_delivery:
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"], www_redirect=False
    )

    @app.middleware("http")
    async def require_local_claim_peer(request: Request, call_next):
        if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
            return JSONResponse(status_code=403, content={"detail": "Loopback access required"})
        return await call_next(request)


app.include_router(router)
app.include_router(collaboration_router)
app.include_router(dashboard_router)
app.include_router(notification_router)
app.include_router(github_router)
app.include_router(github_identity_router)
app.include_router(github_webhook_router)
app.include_router(report_router)


@app.exception_handler(ServiceError)
async def service_error_handler(_request: Request, error: ServiceError) -> JSONResponse:
    return JSONResponse(status_code=error.status_code, content={"detail": error.detail})


_SECRET_BEARING_AUTH_PATHS = {
    "/api/v1/auth/register",
    "/api/v1/auth/login",
    "/api/v1/auth/recovery-redemptions",
    "/api/v1/auth/email-claims",
    "/api/v1/auth/email-change-requests",
    "/api/v1/auth/email-change-confirmations",
    "/api/v1/auth/reactivations",
    "/api/v1/auth/reactivation-requests",
    "/api/v1/auth/password",
    "/api/v1/account/deactivation",
    "/api/v1/account/anonymization",
}


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(
    request: Request, error: RequestValidationError
) -> JSONResponse:
    if get_settings().app_environment not in {"production", "demonstration"} and (
        request.url.path not in _SECRET_BEARING_AUTH_PATHS
        and not request.url.path.endswith(
            (
                "/integrations/github/authorization/callback",
                "/integrations/github/identity/authorization/callback",
            )
        )
    ):
        # Preserve FastAPI's useful validation contract for unrelated APIs.
        from fastapi.exception_handlers import request_validation_exception_handler

        return await request_validation_exception_handler(request, error)

    # Pydantic errors can include `input`, context and custom text derived from
    # submitted values. Secret-bearing auth bodies therefore return only safe
    # locations and error types, including when JSON parsing itself fails.
    safe_errors = []
    for item in error.errors():
        location = [part for part in item.get("loc", ()) if isinstance(part, (str, int))]
        safe_errors.append(
            {
                "loc": location,
                "type": str(item.get("type", "invalid_request")),
                "msg": "Invalid request value",
            }
        )
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.exception_handler(AccountAuthorizationFailure)
async def account_authorization_handler(
    _request: Request, error: AccountAuthorizationFailure
) -> JSONResponse:
    if error.authentication:
        return JSONResponse(
            status_code=401,
            content={"detail": "Invalid or expired access token"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    return JSONResponse(status_code=404, content={"detail": "Project not found"})


@app.exception_handler(DBAPIError)
async def database_error_handler(_request: Request, error: DBAPIError) -> JSONResponse:
    if is_evidence_database_timeout(error):
        return JSONResponse(
            status_code=503,
            content={"detail": "The service is temporarily busy; retry the request"},
        )
    return JSONResponse(status_code=500, content={"detail": "The request could not be completed"})


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/capabilities")
def capabilities() -> JSONResponse:
    profile = get_settings().app_environment
    demonstration = profile == "demonstration"
    return JSONResponse(
        {
            "profile": "demonstration"
            if demonstration
            else ("production" if profile == "production" else "development"),
            "account_delivery": not demonstration,
            "evidence": not demonstration,
            "notifications": not demonstration,
            "github": not demonstration,
            **({"portfolio": True} if get_settings().portfolio_guest_id else {}),
        },
        headers={"Cache-Control": "no-store"},
    )


@app.get("/ready", include_in_schema=False)
def readiness(request: Request) -> JSONResponse:
    """Report availability without publishing dependency or configuration details."""
    try:
        validate_security_compatibility()
        if is_demonstration():
            validate_demonstration_database()
        if get_settings().app_environment == "production":
            from backend.app.smtp_delivery import configured_delivery

            request.app.state.evidence_scanner.check_ready()
            with Session(engine) as session:
                if configured_delivery(session) is None:
                    raise RuntimeError("Mandatory delivery is unavailable")
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable"},
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(content={"status": "ready"}, headers={"Cache-Control": "no-store"})
