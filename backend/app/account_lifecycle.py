"""Transactional, account-only lifecycle transitions and bounded cleanup."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import and_, exists, func, or_, text
from sqlmodel import Session, select

from backend.app.account_security import (
    AccountSecurityRejected,
    AccountSecurityUnavailable,
    _locked_token_and_user,
    _set_security_deadlines,
    canonical_email,
    email_identity_digest,
    ensure_email_identity_key,
    issue_account_token,
    require_v3,
)
from backend.app.config import get_settings
from backend.app.demonstration import require_full_deployment
from backend.app.models import (
    AccountLifecycleOperation,
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    EmailIdentityGeneration,
    EmailVerificationState,
    Membership,
    Organization,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    PlatformSecurityOperator,
    Project,
    ProjectRole,
    SecurityEmailOutbox,
    Task,
    User,
    utc_now,
)
from backend.app.project_access import organization_projects_supported
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password
from backend.app.security_audit import AccountAuditType, append_account_security_event

MAX_LIFECYCLE_ATTEMPTS = 32
LIFECYCLE_LEASE_SECONDS = 60
MAX_CLEANUP_BATCH = 200
SYNTHETIC_EMAIL_DOMAIN = "accounts.invalid"


class LifecycleConflict(RuntimeError):
    pass


def is_reserved_synthetic_email(email: str) -> bool:
    return canonical_email(email).endswith(f"@{SYNTHETIC_EMAIL_DOMAIN}")


def _database_now(session: Session) -> datetime:
    """Use PostgreSQL wall-clock time for lifecycle operation chronology."""
    return session.execute(text("SELECT clock_timestamp()")).scalar_one()


def _eligible_authenticated_state(user: User, *, allow_legacy: bool = True) -> bool:
    states = {EmailVerificationState.VERIFIED}
    if allow_legacy:
        states.add(EmailVerificationState.LEGACY_UNVERIFIED)
    return (
        user.is_active
        and user.security_held_at is None
        and user.anonymized_at is None
        and user.email_verification_state in states
        and user.deactivated_at is None
    )


def _snapshot_and_verify_password(
    session: Session, principal: AuthenticatedPrincipal, current_password: str
) -> tuple[str, int]:
    snapshot = session.exec(
        select(User.password_hash, User.auth_version).where(User.id == principal.user_id)
    ).first()
    session.rollback()
    if (
        snapshot is None
        or snapshot[1] != principal.auth_version
        or not verify_password(current_password, snapshot[0])
    ):
        raise AccountSecurityRejected
    return snapshot[0], snapshot[1]


def _locked_account(session: Session, principal: AuthenticatedPrincipal) -> User:
    _set_security_deadlines(session)
    with session.no_autoflush:
        user = session.exec(
            select(User)
            .where(User.id == principal.user_id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
    if user is None or user.auth_version != principal.auth_version:
        raise AccountSecurityRejected
    return user


def _has_active_operator_episode(session: Session, user_id: UUID) -> bool:
    # Operator writers lock governance, then the target account, before changing
    # an episode. The account lock held by callers serializes this authoritative
    # read without introducing an account -> governance edge.
    return (
        session.exec(
            select(PlatformSecurityOperator.id)
            .where(
                PlatformSecurityOperator.user_id == user_id,
                PlatformSecurityOperator.revoked_at.is_(None),
            )
            .limit(1)
        ).first()
        is not None
    )


def unresolved_responsibility(session: Session, user_id: UUID) -> bool:
    """Check tenant and project duties without taking organization/project locks.

    Structural Leader membership blocks regardless of epoch. Assigned tasks in
    non-archived projects block regardless of task status. Historical creation,
    assignment attribution and activity do not constitute current ownership.
    """
    leader = session.exec(
        select(Membership.id)
        .join(Project, Project.id == Membership.project_id)
        .where(
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
            Membership.role == ProjectRole.LEADER,
            Project.archived_at.is_(None),
        )
        .limit(1)
    ).first()
    if leader is not None:
        return True
    accountable_owner = session.exec(
        select(OrganizationMembershipEpisode.id)
        .join(
            OrganizationMembership,
            OrganizationMembership.id == OrganizationMembershipEpisode.membership_id,
        )
        .where(
            OrganizationMembership.user_id == user_id,
            OrganizationMembershipEpisode.role == OrganizationRole.OWNER,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
        .limit(1)
    ).first()
    if accountable_owner is not None:
        return True
    assigned = session.exec(
        select(Task.id)
        .join(Project, Project.id == Task.project_id)
        .where(Task.assignee_user_id == user_id, Project.archived_at.is_(None))
        .limit(1)
    ).first()
    return assigned is not None


def _ensure_reactivation_delivery(session: Session) -> None:
    """Require a usable issuance boundary and independent registered keys."""
    from backend.app.account_security import _configured_hmac_key
    from backend.app.email_delivery import DeliveryUnavailable, _aead_key, _register_key
    from backend.app.smtp_delivery import issuance_available

    if not issuance_available(session, get_settings()):
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    try:
        identity_version, identity_key = _configured_hmac_key(
            "account_identity_hmac_key", "account_identity_hmac_key_version"
        )
        aead_version, aead_key = _aead_key()
        _register_key(session, "email_identity_hmac", identity_version, identity_key)
        _register_key(session, "outbox_aead", aead_version, aead_key)
    except (AccountSecurityUnavailable, DeliveryUnavailable, ValueError):
        raise AccountSecurityUnavailable("Account security is temporarily unavailable") from None


def change_password(
    session: Session,
    principal: AuthenticatedPrincipal,
    *,
    current_password: str,
    new_password: str,
) -> None:
    require_v3(session)
    password_snapshot, auth_snapshot = _snapshot_and_verify_password(
        session, principal, current_password
    )
    replacement = hash_password(new_password)
    try:
        user = _locked_account(session, principal)
        if (
            not _eligible_authenticated_state(user)
            or user.auth_version != auth_snapshot
            or user.password_hash != password_snapshot
        ):
            raise AccountSecurityRejected
        if user.auth_version >= 2**63 - 1:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        source_version = user.auth_version
        user.password_hash = replacement
        user.auth_version = source_version + 1
        now = utc_now()
        _revoke_pre_generation_credentials(session, user.id, source_version, now)
        append_account_security_event(
            session,
            event_type=AccountAuditType.PASSWORD_CHANGED,
            subject_user_id=user.id,
            actor_user_id=user.id,
            correlation_id=uuid4(),
            metadata={"auth_version": user.auth_version},
        )
        session.commit()
    except Exception:
        session.rollback()
        raise


def _revoke_pre_generation_credentials(
    session: Session,
    user_id: UUID,
    source_auth_version: int,
    now: datetime,
    *,
    keep_token_id: UUID | None = None,
) -> None:
    """Revoke only tokens issued no later than the transition source version."""
    token_ids = list(
        session.exec(
            select(AccountRecoveryToken.id, AccountRecoveryToken.email_identity_id)
            .where(
                AccountRecoveryToken.user_id == user_id,
                AccountRecoveryToken.issued_auth_version <= source_auth_version,
                AccountRecoveryToken.id != (keep_token_id or UUID(int=0)),
            )
            .order_by(AccountRecoveryToken.id)
        ).all()
    )
    if not token_ids:
        return
    identity_ids = sorted({row[1] for row in token_ids}, key=str)
    identities = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id.in_(identity_ids))
        .order_by(EmailIdentityGeneration.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    if len(identities) != len(identity_ids):
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    token_rows = session.exec(
        select(AccountRecoveryToken)
        .where(AccountRecoveryToken.id.in_([row[0] for row in token_ids]))
        .order_by(AccountRecoveryToken.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    outbox_rows = session.exec(
        select(SecurityEmailOutbox)
        .where(SecurityEmailOutbox.token_id.in_([token.id for token in token_rows]))
        .order_by(SecurityEmailOutbox.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    for token in token_rows:
        if token.consumed_at is None and token.revoked_at is None:
            token.revoked_at = now
    token_by_id = {token.id: token for token in token_rows}
    for delivery in outbox_rows:
        if delivery.state in {"pending", "leased"}:
            token = token_by_id[delivery.token_id]
            delivery.state = "terminal"
            delivery.terminal_at = now
            delivery.safe_failure_code = "token_ineligible"
            delivery.ciphertext = None
            delivery.lease_token = None
            delivery.lease_expires_at = None


def _require_no_lifecycle_conflict(session: Session, user: User, *, require_verified: bool) -> None:
    if not _eligible_authenticated_state(user):
        raise AccountSecurityRejected
    if (
        user.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED
        and require_verified
    ):
        raise AccountSecurityRejected
    if _has_active_operator_episode(session, user.id):
        raise LifecycleConflict("operator_governance_required")
    if unresolved_responsibility(session, user.id):
        raise LifecycleConflict("account_responsibilities_unresolved")


def _new_cleanup_operation(
    user: User, operation_type: str, now: datetime
) -> AccountLifecycleOperation:
    return AccountLifecycleOperation(
        user_id=user.id,
        operation_type=operation_type,
        state="pending",
        source_auth_version=user.auth_version,
        target_auth_version=user.auth_version + 1,
        source_membership_epoch=user.membership_epoch,
        target_membership_epoch=user.membership_epoch + 1,
        created_at=now,
        updated_at=now,
        available_at=now,
    )


def deactivate_account(
    session: Session,
    principal: AuthenticatedPrincipal,
    *,
    current_password: str,
) -> UUID:
    require_full_deployment()
    require_v3(session)
    password_snapshot, auth_snapshot = _snapshot_and_verify_password(
        session, principal, current_password
    )
    try:
        user = _locked_account(session, principal)
        _require_no_lifecycle_conflict(session, user, require_verified=True)
        _ensure_reactivation_delivery(session)
        if user.auth_version != auth_snapshot or user.password_hash != password_snapshot:
            raise AccountSecurityRejected
        if user.auth_version >= 2**63 - 1 or user.membership_epoch >= 2**63 - 1:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        now = _database_now(session)
        source_auth, source_epoch = user.auth_version, user.membership_epoch
        user.is_active = False
        user.deactivated_at = now
        user.auth_version += 1
        user.membership_epoch += 1
        operation = _new_cleanup_operation(user, "deactivation", now)
        # Snapshot fields refer to the pre-transition generation.
        operation.source_auth_version = source_auth
        operation.target_auth_version = user.auth_version
        operation.source_membership_epoch = source_epoch
        operation.target_membership_epoch = user.membership_epoch
        session.add(operation)
        append_account_security_event(
            session,
            event_type=AccountAuditType.DEACTIVATED,
            subject_user_id=user.id,
            actor_user_id=user.id,
            correlation_id=operation.id,
            metadata={"auth_version": user.auth_version, "membership_epoch": user.membership_epoch},
        )
        session.commit()
        return operation.id
    except Exception:
        session.rollback()
        raise


def anonymize_account(
    session: Session,
    principal: AuthenticatedPrincipal,
    *,
    current_password: str,
) -> UUID:
    require_full_deployment()
    require_v3(session)
    password_snapshot, auth_snapshot = _snapshot_and_verify_password(
        session, principal, current_password
    )
    replacement = hash_password(secrets.token_urlsafe(48))
    try:
        user = _locked_account(session, principal)
        _require_no_lifecycle_conflict(session, user, require_verified=False)
        if user.auth_version != auth_snapshot or user.password_hash != password_snapshot:
            raise AccountSecurityRejected
        if user.auth_version >= 2**63 - 1 or user.membership_epoch >= 2**63 - 1:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        synthetic = f"anon+{user.id.hex}@{SYNTHETIC_EMAIL_DOMAIN}"
        occupied = session.exec(select(User.id).where(func.lower(User.email) == synthetic)).first()
        if occupied is not None:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        version, key = ensure_email_identity_key(session)
        old_digest = email_identity_digest(user.email, key)
        identity = session.exec(
            select(EmailIdentityGeneration)
            .where(
                EmailIdentityGeneration.key_version == version,
                EmailIdentityGeneration.identifier_digest == old_digest,
            )
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
        if identity is None:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        source_auth, source_epoch = user.auth_version, user.membership_epoch
        now = _database_now(session)
        identity.generation += 1
        identity.updated_at = now
        user.email = synthetic
        user.password_hash = replacement
        user.email_verification_state = None
        user.email_verified_at = None
        user.is_active = False
        user.deactivated_at = now
        user.anonymized_at = now
        user.auth_version += 1
        user.membership_epoch += 1
        operation = _new_cleanup_operation(user, "anonymization", now)
        operation.source_auth_version = source_auth
        operation.target_auth_version = user.auth_version
        operation.source_membership_epoch = source_epoch
        operation.target_membership_epoch = user.membership_epoch
        session.add(operation)
        append_account_security_event(
            session,
            event_type=AccountAuditType.ANONYMIZED,
            subject_user_id=user.id,
            actor_user_id=user.id,
            correlation_id=operation.id,
            metadata={"auth_version": user.auth_version, "membership_epoch": user.membership_epoch},
        )
        session.commit()
        return operation.id
    except Exception:
        session.rollback()
        raise


def request_reactivation(session: Session, email: str) -> bool:
    require_full_deployment()
    require_v3(session)
    _set_security_deadlines(session)
    normalized = canonical_email(email)
    user = session.exec(
        select(User)
        .where(func.lower(User.email) == normalized)
        .order_by(User.id)
        .limit(2)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    if (
        user is None
        or user.is_active
        or user.deactivated_at is None
        or user.email_verification_state != EmailVerificationState.VERIFIED
        or user.security_held_at is not None
        or user.anonymized_at is not None
    ):
        session.rollback()
        return False
    try:
        _ensure_reactivation_delivery(session)
        issue_account_token(
            session,
            user=user,
            email=normalized,
            purpose=AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
        )
        session.commit()
        return True
    except Exception:
        session.rollback()
        return False


def redeem_reactivation(session: Session, *, raw_token: str, new_password: str) -> None:
    require_full_deployment()
    require_v3(session)
    replacement = hash_password(new_password)
    try:
        user, _identity, token = _locked_token_and_user(
            session, raw_token, AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION
        )
        if (
            user.is_active
            or user.deactivated_at is None
            or user.email_verification_state != EmailVerificationState.VERIFIED
            or user.security_held_at is not None
            or user.anonymized_at is not None
        ):
            raise AccountSecurityRejected
        if user.auth_version >= 2**63 - 1 or user.membership_epoch >= 2**63 - 1:
            raise AccountSecurityUnavailable("Account security is temporarily unavailable")
        source_auth = user.auth_version
        user.password_hash = replacement
        user.is_active = True
        user.deactivated_at = None
        user.auth_version += 1
        user.membership_epoch += 1
        token.consumed_at = utc_now()
        _revoke_pre_generation_credentials(
            session, user.id, source_auth, utc_now(), keep_token_id=token.id
        )
        append_account_security_event(
            session,
            event_type=AccountAuditType.REACTIVATED,
            subject_user_id=user.id,
            actor_user_id=None,
            correlation_id=uuid4(),
            metadata={"auth_version": user.auth_version, "membership_epoch": user.membership_epoch},
        )
        session.commit()
    except Exception:
        session.rollback()
        raise


def lease_cleanup_operation(
    session: Session, *, now: datetime | None = None
) -> tuple[UUID, UUID] | None:
    """Lease one cleanup operation in a short committed transaction."""
    require_v3(session)
    instant = now or _database_now(session)
    _set_security_deadlines(session)
    row = session.exec(
        select(AccountLifecycleOperation)
        .where(
            (
                AccountLifecycleOperation.state.in_(("pending", "retry"))
                & (AccountLifecycleOperation.available_at <= instant)
            )
            | (
                (AccountLifecycleOperation.state == "leased")
                & (AccountLifecycleOperation.lease_expires_at <= instant)
            ),
        )
        .order_by(
            AccountLifecycleOperation.available_at,
            AccountLifecycleOperation.created_at,
            AccountLifecycleOperation.id,
        )
        .limit(1)
        .with_for_update(skip_locked=True)
    ).first()
    if row is None:
        session.rollback()
        return None
    if row.attempt_count >= MAX_LIFECYCLE_ATTEMPTS:
        row.state = "terminal"
        row.safe_failure_code = "attempts_exhausted"
        row.lease_token = None
        row.lease_expires_at = None
        row.updated_at = instant
        session.commit()
        return None
    fence = uuid4()
    row.state = "leased"
    row.safe_failure_code = None
    row.lease_token = fence
    row.lease_expires_at = instant + timedelta(seconds=LIFECYCLE_LEASE_SECONDS)
    row.attempt_count += 1
    row.updated_at = instant
    session.commit()
    return row.id, fence


def process_cleanup_operation(session: Session, operation_id: UUID, fence: UUID) -> bool:
    """Process obsolete token/outbox records and one project per transaction."""
    require_v3(session)
    reference = session.exec(
        select(
            AccountLifecycleOperation.user_id,
            AccountLifecycleOperation.target_auth_version,
            AccountLifecycleOperation.target_membership_epoch,
            AccountLifecycleOperation.attempt_count,
            AccountLifecycleOperation.operation_type,
        ).where(AccountLifecycleOperation.id == operation_id)
    ).first()
    session.rollback()
    if reference is None:
        return False
    user_id, target_auth, target_epoch, attempts, operation_type = reference
    # Each bounded account-only slice follows Account -> identity -> token -> outbox.
    while True:
        _set_security_deadlines(session)
        user = session.exec(
            select(User)
            .where(User.id == user_id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
        if user is None:
            session.rollback()
            return False
        pending_delivery = exists(
            select(1).where(
                SecurityEmailOutbox.token_id == AccountRecoveryToken.id,
                or_(
                    SecurityEmailOutbox.state.in_(("pending", "leased")),
                    SecurityEmailOutbox.ciphertext.is_not(None),
                ),
            )
        )
        actionable_token = or_(
            and_(
                AccountRecoveryToken.consumed_at.is_(None),
                AccountRecoveryToken.revoked_at.is_(None),
            ),
            pending_delivery,
        )
        token_refs = session.exec(
            select(AccountRecoveryToken.id, AccountRecoveryToken.email_identity_id)
            .where(
                AccountRecoveryToken.user_id == user_id,
                or_(
                    AccountRecoveryToken.issued_auth_version.is_(None),
                    AccountRecoveryToken.issued_auth_version < target_auth,
                ),
                actionable_token,
            )
            .order_by(AccountRecoveryToken.id)
            .limit(MAX_CLEANUP_BATCH)
        ).all()
        identities = (
            session.exec(
                select(EmailIdentityGeneration)
                .where(EmailIdentityGeneration.id.in_({item[1] for item in token_refs}))
                .order_by(EmailIdentityGeneration.id)
                .with_for_update()
            ).all()
            if token_refs
            else []
        )
        if token_refs and len(identities) != len({item[1] for item in token_refs}):
            session.rollback()
            return False
        token_rows = (
            session.exec(
                select(AccountRecoveryToken)
                .where(AccountRecoveryToken.id.in_([item[0] for item in token_refs]))
                .order_by(AccountRecoveryToken.id)
                .with_for_update()
            ).all()
            if token_refs
            else []
        )
        outbox = (
            session.exec(
                select(SecurityEmailOutbox)
                .where(SecurityEmailOutbox.token_id.in_([item.id for item in token_rows]))
                .order_by(SecurityEmailOutbox.id)
                .with_for_update()
            ).all()
            if token_rows
            else []
        )
        now = utc_now()
        if not token_refs:
            if not _lock_live_cleanup_operation(session, operation_id, fence, now):
                session.rollback()
                return False
            # No more applicable token/outbox work remains under the account fence.
            session.commit()
            break
        for token in token_rows:
            if token.consumed_at is None and token.revoked_at is None:
                token.revoked_at = now
        for delivery in outbox:
            if delivery.state in {"pending", "leased"}:
                delivery.state = "terminal"
                delivery.terminal_at = now
                delivery.safe_failure_code = "token_ineligible"
                delivery.ciphertext = None
                delivery.lease_token = None
                delivery.lease_expires_at = None
            elif delivery.ciphertext is not None:
                delivery.ciphertext = None
        if not _lock_live_cleanup_operation(session, operation_id, fence, now):
            session.rollback()
            return False
        session.flush()
        # Successful bounded slices commit progress without consuming retry attempts.
        session.commit()

    # Emergency holds and restorations preserve every membership episode and
    # the membership epoch. They only fence credentials; project cleanup is
    # reserved for permanent lifecycle transitions that advance the epoch.
    last_project_id: UUID | None = None
    while operation_type in {"deactivation", "anonymization"}:
        _set_security_deadlines(session)
        membership_query = (
            select(Membership.project_id)
            .where(
                Membership.user_id == user_id,
                Membership.left_at.is_(None),
                Membership.user_membership_epoch < target_epoch,
            )
            .order_by(Membership.project_id)
            .limit(1)
        )
        if last_project_id is not None:
            membership_query = membership_query.where(Membership.project_id > last_project_id)
        project_id = session.exec(membership_query).first()
        session.rollback()
        if project_id is None:
            break
        last_project_id = project_id
        project = session.exec(
            select(Project)
            .where(Project.id == project_id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
        if project is None:
            session.rollback()
            continue
        organization = None
        tenant_history: dict[tuple[UUID, int], OrganizationMembershipEpisode] = {}
        if project.organization_id is not None:
            organization = session.exec(
                select(Organization)
                .where(Organization.id == project.organization_id)
                .execution_options(populate_existing=True)
                .with_for_update()
            ).first()
            if organization is None:
                session.rollback()
                return _retry_cleanup(session, operation_id, fence, "cleanup_invariant", attempts)
        leader_ids = session.exec(
            select(Membership.user_id).where(
                Membership.project_id == project_id,
                Membership.left_at.is_(None),
                Membership.role == ProjectRole.LEADER,
            )
        ).all()
        lock_ids = {user_id, *leader_ids}
        with session.no_autoflush:
            locked_accounts = session.exec(
                select(User)
                .where(User.id.in_(sorted(lock_ids, key=str)))
                .order_by(User.id)
                .with_for_update()
            ).all()
        if len(locked_accounts) != len(lock_ids):
            session.rollback()
            return _retry_cleanup(session, operation_id, fence, "cleanup_invariant", attempts)
        if organization is not None and organization_projects_supported(session):
            provenance = session.exec(
                select(
                    Membership.organization_membership_id,
                    Membership.organization_authorization_generation,
                )
                .where(
                    Membership.project_id == project_id,
                    Membership.user_id == user_id,
                    Membership.left_at.is_(None),
                    Membership.user_membership_epoch < target_epoch,
                    Membership.organization_id == organization.id,
                )
                .order_by(Membership.organization_membership_id)
            ).all()
            for identity_id, generation in provenance:
                if identity_id is None or generation is None:
                    session.rollback()
                    return _retry_cleanup(
                        session, operation_id, fence, "cleanup_invariant", attempts
                    )
                identity = session.exec(
                    select(OrganizationMembership)
                    .where(
                        OrganizationMembership.id == identity_id,
                        OrganizationMembership.organization_id == organization.id,
                        OrganizationMembership.user_id == user_id,
                    )
                    .order_by(OrganizationMembership.id)
                    .execution_options(populate_existing=True)
                    .with_for_update()
                ).first()
                episode = session.exec(
                    select(OrganizationMembershipEpisode)
                    .where(
                        OrganizationMembershipEpisode.membership_id == identity_id,
                        OrganizationMembershipEpisode.generation == generation,
                        OrganizationMembershipEpisode.organization_id == organization.id,
                        OrganizationMembershipEpisode.user_id == user_id,
                    )
                    .order_by(OrganizationMembershipEpisode.id)
                    .execution_options(populate_existing=True)
                    .with_for_update()
                ).first()
                if identity is None or episode is None:
                    session.rollback()
                    return _retry_cleanup(
                        session, operation_id, fence, "cleanup_invariant", attempts
                    )
                tenant_history[(identity_id, generation)] = episode
        memberships_to_close = session.exec(
            select(Membership)
            .where(
                Membership.project_id == project_id,
                Membership.user_id == user_id,
                Membership.left_at.is_(None),
                Membership.user_membership_epoch < target_epoch,
            )
            .order_by(Membership.id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).all()
        if project.archived_at is None and any(
            row.role == ProjectRole.LEADER for row in memberships_to_close
        ):
            session.rollback()
            return _retry_cleanup(session, operation_id, fence, "leader_responsibility", attempts)
        now = _database_now(session)
        for membership in memberships_to_close:
            membership.left_at = now
            if organization is not None and organization_projects_supported(session):
                episode = tenant_history.get(
                    (
                        membership.organization_membership_id,
                        membership.organization_authorization_generation,
                    )
                )
                if episode is None:
                    session.rollback()
                    return _retry_cleanup(
                        session, operation_id, fence, "cleanup_invariant", attempts
                    )
                session.add(
                    OrganizationAuditEvent(
                        organization_id=organization.id,
                        actor_kind="system",
                        actor_user_id=None,
                        actor_membership_episode_id=None,
                        actor_generation=None,
                        event_type=OrganizationAuditType.PROJECT_CLEANUP,
                        target_user_id=user_id,
                        target_membership_episode_id=episode.id,
                        target_generation=episode.generation,
                        correlation_id=operation_id,
                        occurred_at=now,
                        event_metadata={
                            "project_id": str(project.id),
                            "resource_kind": "project_memberships",
                            "resource_state": "closed",
                        },
                    )
                )
        if not _lock_live_cleanup_operation(session, operation_id, fence, now):
            session.rollback()
            return False
        session.commit()

    # Fence finalization after all slices. No account/project lock is held here.
    _set_security_deadlines(session)
    operation = session.exec(
        select(AccountLifecycleOperation)
        .where(AccountLifecycleOperation.id == operation_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    actual_now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        operation is None
        or operation.state != "leased"
        or operation.lease_token != fence
        or operation.lease_expires_at is None
        or operation.lease_expires_at <= actual_now
    ):
        session.rollback()
        return False
    operation.state = "completed"
    operation.completed_at = actual_now
    operation.updated_at = actual_now
    operation.lease_token = None
    operation.lease_expires_at = None
    session.commit()
    return True


def _lock_live_cleanup_operation(
    session: Session, operation_id: UUID, fence: UUID, now: datetime
) -> bool:
    operation = session.exec(
        select(AccountLifecycleOperation)
        .where(AccountLifecycleOperation.id == operation_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    actual_now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    return bool(
        operation is not None
        and operation.state == "leased"
        and operation.lease_token == fence
        and operation.lease_expires_at is not None
        and operation.lease_expires_at > actual_now
    )


def _retry_cleanup(
    session: Session, operation_id: UUID, fence: UUID, failure_code: str, attempts: int
) -> bool:
    operation = session.exec(
        select(AccountLifecycleOperation)
        .where(AccountLifecycleOperation.id == operation_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    actual_now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        operation is None
        or operation.state != "leased"
        or operation.lease_token != fence
        or operation.lease_expires_at is None
        or operation.lease_expires_at <= actual_now
    ):
        session.rollback()
        return False
    now = actual_now
    operation.lease_token = None
    operation.lease_expires_at = None
    operation.updated_at = now
    if attempts >= MAX_LIFECYCLE_ATTEMPTS:
        operation.state = "terminal"
        operation.safe_failure_code = "attempts_exhausted"
    else:
        operation.state = "retry"
        operation.safe_failure_code = failure_code
        operation.available_at = now + timedelta(seconds=min(2 ** max(attempts - 1, 0), 3600))
        # Detailed internal cause remains intentionally coarse and allowlisted.
        if failure_code == "leader_responsibility":
            operation.available_at = now + timedelta(hours=1)
    session.commit()
    return False


def cleanup_one(session: Session) -> bool:
    lease = lease_cleanup_operation(session)
    return process_cleanup_operation(session, *lease) if lease else False


def request_reactivation_token(session: Session, email: str) -> bool:
    """Issue a purpose-bound token only for a verified deactivated account."""
    return request_reactivation(session, email)
