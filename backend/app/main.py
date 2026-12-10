from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session, select

from backend.app.authorization import AccountAuthorizationFailure
from backend.app.config import get_settings
from backend.app.db import engine
from backend.app.evidence_db import is_evidence_database_timeout
from backend.app.models import SecurityProtocolState
from backend.app.routes import router
from backend.app.services import ServiceError


def validate_security_compatibility() -> str:
    """Fail closed unless the database protocol row is supported by this binary."""
    with Session(engine) as session:
        row = session.exec(
            select(SecurityProtocolState).where(SecurityProtocolState.singleton_id == 1)
        ).first()
        if (
            row is None
            or row.protocol_version != 1
            or row.schema_capability != "account_security_v1"
            or row.state not in {"prepared", "active"}
        ):
            raise RuntimeError("Database security protocol is unavailable or unsupported")
        state = row.state
        session.rollback()
        return state


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _app.state.security_protocol_state = validate_security_compatibility()
    yield


app = FastAPI(title="BuildTrace API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[get_settings().frontend_origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(router)


@app.exception_handler(ServiceError)
async def service_error_handler(_request: Request, error: ServiceError) -> JSONResponse:
    return JSONResponse(status_code=error.status_code, content={"detail": error.detail})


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
