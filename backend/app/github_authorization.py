"""Project-scoped GitHub OAuth initiation and repository consent."""

import base64
import hashlib
import secrets
from contextlib import contextmanager
from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import Depends, HTTPException, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select, text

from backend.app.config import get_settings
from backend.app.dependencies import CurrentUser, SessionDep, oauth2_scheme
from backend.app.github_imports import Repository, repositories, verify_sharing
from backend.app.github_models import (
    GitHubAuthorizationAttempt,
    GitHubRepositoryConnection,
    RepositoryState,
)
from backend.app.github_provider import GitHubApp, ProviderFailure
from backend.app.github_routes import ConnectionStatus, router
from backend.app.models import ProjectRole
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    _project_for_active_member,
    _require_writable,
)

PATH = "/{project_id}/integrations/github"
AccessToken = Annotated[str, Depends(oauth2_scheme)]
ExternalId = Annotated[int, Field(strict=True, gt=0, lt=2**63)]


class AuthorizationRequest(BaseModel):
    installation_id: ExternalId
    page: int = Field(default=1, ge=1, le=40)
    challenge: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    selected_repository_id: ExternalId | None = None
    approve_project_sharing: bool = False

    @model_validator(mode="after")
    def require_consent(self):
        if (self.selected_repository_id is not None) != self.approve_project_sharing:
            raise ValueError("Repository selection requires explicit project sharing consent")
        return self


class AuthorizationStart(BaseModel):
    authorization_url: str


class AuthorizationCallback(BaseModel):
    state: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$", repr=False)
    verifier: str = Field(pattern=r"^[A-Za-z0-9._~-]{43,128}$", repr=False)
    code: str | None = Field(default=None, min_length=1, max_length=512, repr=False)


class DiscoveryResult(BaseModel):
    repositories: list[Repository]
    next_page: int | None
    limit_reached: bool


class Cancelled(BaseModel):
    status: Literal["cancelled"] = "cancelled"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def require_admin(session: Session, project_id: UUID, actor_id: UUID):
    project, membership = _project_for_active_member(session, project_id, actor_id)
    if membership.role != ProjectRole.LEADER:
        raise ForbiddenError("Project leadership is required to manage repository connections")
    _require_writable(project)
    revision = session.exec(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision not in {
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }:
        raise HTTPException(503, "GitHub integration storage is unavailable")
    return membership


@contextmanager
def configured_app():
    settings = get_settings()
    if not settings.github_integration_enabled:
        raise HTTPException(503, "GitHub integration is disabled")
    with httpx.Client(trust_env=False) as client:
        try:
            app = GitHubApp(settings, client)
        except ProviderFailure:
            raise HTTPException(503, "GitHub integration is unavailable") from None
        try:
            yield app
        except ProviderFailure as exc:
            if exc.retry_after is not None:
                raise HTTPException(
                    503,
                    "GitHub is temporarily limiting requests",
                    headers={"Retry-After": str(exc.retry_after)},
                ) from None
            if exc.access_lost:
                raise HTTPException(403, "GitHub did not authorize repository access") from None
            raise HTTPException(502, "GitHub could not complete the request") from None


@router.post(PATH + "/authorization", response_model=AuthorizationStart)
def start_authorization(
    project_id: UUID,
    body: AuthorizationRequest,
    user: CurrentUser,
    token: AccessToken,
    session: SessionDep,
    response: Response,
):
    membership = require_admin(session, project_id, user.user_id)
    with configured_app() as app:
        state = secrets.token_urlsafe(32)
        authorization_url = app.authorization_url(state, body.challenge)
    now = session.exec(select(func.clock_timestamp())).one()
    values = dict(
        membership_id=membership.id,
        user_id=user.user_id,
        state_digest=digest(state),
        session_digest=digest(token),
        challenge=body.challenge,
        purpose="connect" if body.approve_project_sharing else "discover",
        installation_id=body.installation_id,
        page=body.page,
        selected_repository_id=body.selected_repository_id,
        expires_at=now + timedelta(minutes=5),
    )
    session.execute(
        insert(GitHubAuthorizationAttempt)
        .values(project_id=project_id, **values)
        .on_conflict_do_update(index_elements=["project_id"], set_=values)
    )
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    return AuthorizationStart(authorization_url=authorization_url)


@router.post(
    PATH + "/authorization/callback", response_model=DiscoveryResult | ConnectionStatus | Cancelled
)
def complete_authorization(
    project_id: UUID,
    body: AuthorizationCallback,
    user: CurrentUser,
    token: AccessToken,
    session: SessionDep,
    response: Response,
):
    membership = require_admin(session, project_id, user.user_id)
    attempt = session.exec(
        select(GitHubAuthorizationAttempt)
        .where(
            GitHubAuthorizationAttempt.project_id == project_id,
            GitHubAuthorizationAttempt.expires_at > func.clock_timestamp(),
        )
        .with_for_update()
    ).one_or_none()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(body.verifier.encode()).digest())
    challenge = challenge.rstrip(b"=").decode()
    if (
        attempt is None
        or attempt.membership_id != membership.id
        or attempt.user_id != user.user_id
        or not secrets.compare_digest(attempt.state_digest, digest(body.state))
        or not secrets.compare_digest(attempt.session_digest, digest(token))
        or not secrets.compare_digest(attempt.challenge, challenge)
    ):
        raise NotFoundError("GitHub authorization attempt is unavailable")
    installation_id, page = attempt.installation_id, attempt.page
    purpose, selection, membership_id = (
        attempt.purpose,
        attempt.selected_repository_id,
        attempt.membership_id,
    )
    session.delete(attempt)
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    if body.code is None:
        return Cancelled()
    with configured_app() as app:
        github_token = app.exchange(body.code, body.verifier)
        candidates, next_page = repositories(app, github_token.value, installation_id, page)
        if purpose == "connect":
            candidate = next((row for row in candidates if row.id == selection), None)
            if candidate is None:
                raise ForbiddenError("GitHub did not authorize the selected repository")
            verified, authorizer = verify_sharing(
                app, github_token.value, installation_id, candidate
            )
    membership = require_admin(session, project_id, user.user_id)
    if membership.id != membership_id:
        raise ForbiddenError("Project authorization changed. Start a new GitHub authorization")
    if purpose == "discover":
        return DiscoveryResult(
            repositories=candidates,
            next_page=next_page if page < 40 else None,
            limit_reached=next_page is not None and page == 40,
        )
    row = GitHubRepositoryConnection(
        project_id=project_id,
        consent_membership_id=membership.id,
        consent_user_id=user.user_id,
        app_id=app.app_id,
        installation_id=installation_id,
        repository_id=verified.id,
        owner_id=verified.owner_id,
        github_authorizer_id=authorizer,
        repository_name=verified.name,
        owner_login=verified.owner,
        private=verified.visibility != "public",
        state=RepositoryState.CONNECTED,
        authorized_at=session.exec(select(func.clock_timestamp())).one(),
    )
    session.add(row)
    try:
        session.flush()
        result = ConnectionStatus.model_validate(row, from_attributes=True)
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) != (
            "uq_github_project_active_repository"
        ):
            raise
        raise ConflictError("This repository already has an active connection") from None
    return result


@router.post(PATH + "/connections/{connection_id}/disconnect", response_model=ConnectionStatus)
def disconnect_repository(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
):
    require_admin(session, project_id, user.user_id)
    row = session.exec(
        select(GitHubRepositoryConnection)
        .where(
            GitHubRepositoryConnection.project_id == project_id,
            GitHubRepositoryConnection.id == connection_id,
        )
        .with_for_update()
    ).one_or_none()
    if row is None:
        raise NotFoundError("Repository connection not found")
    if row.state == RepositoryState.CONNECTED:
        now = session.exec(select(func.clock_timestamp())).one()
        row.state = RepositoryState.DISCONNECTED
        row.ended_at = now
        session.add(row)
    result = ConnectionStatus.model_validate(row, from_attributes=True)
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    return result
