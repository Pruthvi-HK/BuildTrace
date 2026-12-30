"""Account-owned GitHub identity verification, independent of repository consent."""

import base64
import hashlib
import secrets
from datetime import datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select, text

from backend.app.authorization import require_account_eligible
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.github_authorization import (
    AccessToken,
    AuthorizationCallback,
    AuthorizationStart,
    Cancelled,
    configured_app,
    digest,
)
from backend.app.github_contributors import contributor_profile, save_contributors
from backend.app.github_development_models import (
    GitHubContributor,
    GitHubIdentityAttempt,
    GitHubIdentityMapping,
)
from backend.app.services import ConflictError, NotFoundError

router = APIRouter(prefix="/api/v1/account/integrations/github")
DEVELOPMENT_REVISIONS = {"0030_github_development", "0031_invitation_outbox"}


def require_schema(session: Session):
    revision = session.exec(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision not in DEVELOPMENT_REVISIONS:
        raise HTTPException(503, "GitHub development storage is unavailable")


class IdentityStart(BaseModel):
    challenge: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class IdentityRead(BaseModel):
    id: UUID
    provider_id: int
    login: str | None = None
    verification: str = "github_user_oauth"
    verified_at: datetime
    status: str


def identity_view(row, epoch, login=None):
    return IdentityRead(
        id=row.id,
        provider_id=row.provider_id,
        login=login,
        verified_at=row.verified_at,
        status="revoked"
        if row.ended_at
        else "verified"
        if row.membership_epoch == epoch
        else "stale",
    )


def active_mapping(session, user_id, *, lock=False):
    query = select(GitHubIdentityMapping).where(
        GitHubIdentityMapping.user_id == user_id,
        GitHubIdentityMapping.ended_at.is_(None),
    )
    return session.exec(query.with_for_update() if lock else query).one_or_none()


@router.get("/identity", response_model=IdentityRead | None)
def get_identity(user: CurrentUser, session: SessionDep, response: Response):
    response.headers["Cache-Control"] = "private, no-store"
    account = require_account_eligible(session, user.user_id)
    require_schema(session)
    row = active_mapping(session, account.id)
    if row is None:
        return None
    profile = session.get(GitHubContributor, row.provider_id)
    return identity_view(row, account.membership_epoch, profile.login if profile else None)


@router.post("/identity/authorization", response_model=AuthorizationStart)
def start_identity(
    body: IdentityStart,
    user: CurrentUser,
    token: AccessToken,
    session: SessionDep,
    response: Response,
):
    account = require_account_eligible(session, user.user_id)
    require_schema(session)
    with configured_app() as app:
        state = secrets.token_urlsafe(32)
        url = app.authorization_url(state, body.challenge)
    now = session.exec(select(func.clock_timestamp())).one()
    values = dict(
        state_digest=digest(state),
        session_digest=digest(token),
        challenge=body.challenge,
        expires_at=now + timedelta(minutes=5),
    )
    session.execute(
        insert(GitHubIdentityAttempt)
        .values(user_id=account.id, **values)
        .on_conflict_do_update(index_elements=["user_id"], set_=values)
    )
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    return AuthorizationStart(authorization_url=url)


@router.post("/identity/authorization/callback", response_model=IdentityRead | Cancelled)
def confirm_identity(
    body: AuthorizationCallback,
    user: CurrentUser,
    token: AccessToken,
    session: SessionDep,
    response: Response,
):
    account = require_account_eligible(session, user.user_id)
    require_schema(session)
    attempt = session.exec(
        select(GitHubIdentityAttempt)
        .where(
            GitHubIdentityAttempt.user_id == account.id,
            GitHubIdentityAttempt.expires_at > func.clock_timestamp(),
        )
        .with_for_update()
    ).one_or_none()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(body.verifier.encode()).digest())
    if (
        attempt is None
        or not secrets.compare_digest(attempt.challenge, challenge.rstrip(b"=").decode())
        or not secrets.compare_digest(attempt.state_digest, digest(body.state))
        or not secrets.compare_digest(attempt.session_digest, digest(token))
    ):
        raise NotFoundError("GitHub identity authorization is unavailable")
    if body.code is None:
        session.delete(attempt)
    else:
        attempt.challenge = ""
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    if body.code is None:
        return Cancelled()
    with configured_app() as app:
        provider_token = app.exchange(body.code, body.verifier)
        payload, _ = app.get("/user", provider_token.value)
        profile = contributor_profile(payload)
    if profile is None or profile.account_type != "User":
        raise HTTPException(403, "GitHub did not confirm a user account")
    account = require_account_eligible(session, user.user_id)
    attempt = session.exec(
        select(GitHubIdentityAttempt)
        .where(
            GitHubIdentityAttempt.user_id == account.id,
            GitHubIdentityAttempt.state_digest == digest(body.state),
            GitHubIdentityAttempt.challenge == "",
            GitHubIdentityAttempt.expires_at > func.clock_timestamp(),
        )
        .with_for_update()
    ).one_or_none()
    if attempt is None:
        raise NotFoundError("GitHub identity authorization is unavailable")
    session.delete(attempt)
    current = active_mapping(session, account.id, lock=True)
    if current and current.provider_id != profile.provider_id:
        raise ConflictError("Unlink the current GitHub identity before verifying a different one")
    now = session.exec(select(func.clock_timestamp())).one()
    save_contributors(session, [profile], now, "verified_oauth")
    if current and current.membership_epoch == account.membership_epoch:
        result = identity_view(current, account.membership_epoch, profile.login)
        session.commit()
        return result
    if current:
        current.ended_at = now
        session.flush()
    row = GitHubIdentityMapping(
        user_id=account.id,
        provider_id=profile.provider_id,
        membership_epoch=account.membership_epoch,
        verified_at=now,
    )
    session.add(row)
    result = identity_view(row, account.membership_epoch, profile.login)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) not in (
            "uq_github_mapping_provider",
            "uq_github_mapping_user",
        ):
            raise
        raise ConflictError("GitHub identity could not be assigned") from None
    return result


@router.delete("/identity", status_code=204)
def revoke_identity(user: CurrentUser, session: SessionDep):
    account = require_account_eligible(session, user.user_id)
    require_schema(session)
    attempt = session.exec(
        select(GitHubIdentityAttempt)
        .where(GitHubIdentityAttempt.user_id == account.id)
        .with_for_update()
    ).one_or_none()
    if attempt:
        session.delete(attempt)
    row = active_mapping(session, account.id, lock=True)
    if row:
        row.ended_at = session.exec(select(func.clock_timestamp())).one()
    session.commit()
    return Response(status_code=204)
