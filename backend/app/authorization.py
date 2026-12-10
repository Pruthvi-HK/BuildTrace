from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlmodel import Session, select

from backend.app.config import get_settings
from backend.app.models import EmailVerificationState, Membership, ProjectRole, User
from backend.app.security import AuthenticatedPrincipal


@dataclass(frozen=True)
class AccountAuthorizationFailure(Exception):
    authentication: bool = False


def bind_principal(session: Session, principal: AuthenticatedPrincipal) -> None:
    """Bind immutable request identity; do not bind an ORM User instance."""
    session.info["authenticated_principal"] = principal


def current_principal(session: Session) -> AuthenticatedPrincipal | None:
    value = session.info.get("authenticated_principal")
    return value if isinstance(value, AuthenticatedPrincipal) else None


def apply_request_deadlines(session: Session, *, lock_ms: int, statement_ms: int) -> None:
    """Apply finite transaction-local PostgreSQL deadlines before lock work."""
    session.execute(
        text("SELECT set_config('lock_timeout', :timeout, true)"),
        {"timeout": f"{lock_ms}ms"},
    )
    session.execute(
        text("SELECT set_config('statement_timeout', :timeout, true)"),
        {"timeout": f"{statement_ms}ms"},
    )


def lock_accounts(session: Session, account_ids: set[UUID] | list[UUID]) -> dict[UUID, User]:
    """Lock account rows in UUID order, refreshing any identity-map objects."""
    rows: dict[UUID, User] = {}
    with session.no_autoflush:
        for account_id in sorted(set(account_ids), key=str):
            row = session.exec(
                select(User)
                .where(User.id == account_id)
                .execution_options(populate_existing=True)
                .with_for_update(read=True)
            ).first()
            if row is not None:
                rows[account_id] = row
    return rows


def require_account_eligible(
    session: Session,
    user_id: UUID,
    *,
    principal: AuthenticatedPrincipal | None = None,
) -> User:
    principal = principal or current_principal(session)
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    rows = lock_accounts(session, {user_id})
    user = rows.get(user_id)
    if user is None:
        raise AccountAuthorizationFailure(authentication=True)
    if principal is not None and principal.user_id == user_id:
        if principal.auth_version != user.auth_version:
            raise AccountAuthorizationFailure(authentication=True)
    if (
        not user.is_active
        or user.security_held_at is not None
        or user.anonymized_at is not None
        or user.email_verification_state
        in {EmailVerificationState.PENDING_CLAIM, EmailVerificationState.MANUAL_REVIEW_REQUIRED}
    ):
        raise AccountAuthorizationFailure(authentication=True)
    return user


def require_membership_epoch(user: User, membership: Membership) -> None:
    if membership.left_at is not None or membership.user_membership_epoch != user.membership_epoch:
        raise AccountAuthorizationFailure(authentication=False)


def current_leader_membership(session: Session, project_id: UUID) -> Membership | None:
    with session.no_autoflush:
        return session.exec(
            select(Membership)
            .where(
                Membership.project_id == project_id,
                Membership.left_at.is_(None),
                Membership.role == ProjectRole.LEADER,
            )
            .execution_options(populate_existing=True)
        ).first()
