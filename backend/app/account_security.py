"""Transaction-bound account claim, recovery, and email identity primitives."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app.account_tokens import generate_token, token_expiry
from backend.app.authorization import apply_request_deadlines
from backend.app.config import get_settings
from backend.app.demonstration import require_full_deployment
from backend.app.email_delivery import DeliveryUnavailable, _register_key, encrypt_delivery
from backend.app.models import (
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityEvent,
    EmailIdentityGeneration,
    EmailVerificationState,
    EvidenceReview,
    EvidenceSubmission,
    Membership,
    Milestone,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityCaseTarget,
    PlatformSecurityEvent,
    PlatformSecurityOperator,
    Project,
    Task,
    TaskActivity,
    User,
)
from backend.app.rate_limits import admit_recipient_issuance
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password
from backend.app.security_audit import AccountAuditType, append_account_security_event


class AccountSecurityUnavailable(RuntimeError):
    pass


class AccountSecurityRejected(RuntimeError):
    pass


class AccountAddressConflict(RuntimeError):
    pass


def _set_security_deadlines(session: Session) -> None:
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )


def _is_email_address_unique_violation(error: IntegrityError) -> bool:
    original = error.orig
    sqlstate = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
    diagnostics = getattr(original, "diag", None)
    return sqlstate == "23505" and getattr(diagnostics, "constraint_name", None) == "ix_users_email"


def schema_capability(session: Session) -> str:
    try:
        row = session.execute(
            text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
        ).scalar_one_or_none()
    except Exception:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable") from None
    if row not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    return row


def require_v2(session: Session) -> None:
    if schema_capability(session) not in {
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")


def require_v3(session: Session) -> None:
    if schema_capability(session) not in {"account_security_v3", "account_security_v4"}:
        raise AccountSecurityUnavailable("Account lifecycle is temporarily unavailable")


def require_v4(session: Session) -> None:
    if schema_capability(session) != "account_security_v4":
        raise AccountSecurityUnavailable("Emergency security schema is unavailable")


def _configured_hmac_key(setting_name: str, version_name: str) -> tuple[int, bytes]:
    settings = get_settings()
    from backend.app.config import validate_crypto_key_separation

    try:
        validate_crypto_key_separation(settings)
    except ValueError:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable") from None
    value = getattr(settings, setting_name)
    if not value:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable") from None
    if len(key) < 32:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    return getattr(settings, version_name), key


def ensure_email_identity_key(session: Session) -> tuple[int, bytes]:
    version, key = _configured_hmac_key(
        "account_identity_hmac_key", "account_identity_hmac_key_version"
    )
    expected_version = session.execute(
        text("SELECT identity_key_version FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if expected_version != version:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    _register_key(session, "email_identity_hmac", version, key)
    return version, key


def canonical_email(email: str) -> str:
    return email.strip().lower()


def email_identity_digest(email: str, key: bytes) -> bytes:
    return hmac.new(
        key,
        b"buildtrace-email-identity-v1\0" + canonical_email(email).encode("utf-8"),
        hashlib.sha256,
    ).digest()


def get_or_create_email_identity(session: Session, email: str) -> EmailIdentityGeneration:
    version, key = ensure_email_identity_key(session)
    digest = email_identity_digest(email, key)
    table = EmailIdentityGeneration.__table__
    session.execute(
        insert(table)
        .values(
            identifier_digest=digest,
            key_version=version,
            generation=1,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        .on_conflict_do_nothing(constraint="uq_email_identity_generations_key_digest")
    )
    row = session.exec(
        select(EmailIdentityGeneration)
        .where(
            EmailIdentityGeneration.key_version == version,
            EmailIdentityGeneration.identifier_digest == digest,
        )
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    if row is None:
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    return row


def has_protected_history(session: Session, user_id: UUID) -> bool:
    """Conservative predicate over every durable project/security responsibility relation."""
    checks = (
        select(Project.id).where(Project.created_by_user_id == user_id),
        select(Membership.id).where(Membership.user_id == user_id),
        select(Milestone.id).where(Milestone.created_by_user_id == user_id),
        select(Task.id).where(
            (Task.assignee_user_id == user_id) | (Task.created_by_user_id == user_id)
        ),
        select(TaskActivity.id).where(TaskActivity.actor_user_id == user_id),
        select(EvidenceSubmission.id).where(EvidenceSubmission.submitted_by_user_id == user_id),
        select(EvidenceReview.id).where(EvidenceReview.reviewer_user_id == user_id),
        select(PlatformSecurityOperator.id).where(PlatformSecurityOperator.user_id == user_id),
        select(PlatformSecurityCase.id).where(PlatformSecurityCase.requester_user_id == user_id),
        select(PlatformSecurityCaseTarget.case_id).where(
            PlatformSecurityCaseTarget.target_user_id == user_id
        ),
        select(PlatformSecurityApproval.id).where(
            PlatformSecurityApproval.approver_user_id == user_id
        ),
        select(AccountSecurityEvent.id).where(
            (AccountSecurityEvent.subject_user_id == user_id)
            | (AccountSecurityEvent.actor_user_id == user_id),
            AccountSecurityEvent.event_type.notin_(
                (
                    "account.recovery_token_issued",
                    "account.claim_token_issued",
                    "account.email_change_token_issued",
                    "account.security_delivery_terminated",
                )
            ),
        ),
        select(PlatformSecurityEvent.id).where(
            (PlatformSecurityEvent.actor_user_id == user_id)
            | (PlatformSecurityEvent.subject_user_id == user_id)
        ),
    )
    with session.no_autoflush:
        return any(session.exec(query.limit(1)).first() is not None for query in checks)


def issue_account_token(
    session: Session,
    *,
    user: User,
    email: str,
    purpose: AccountRecoveryTokenPurpose,
    correlation_id: UUID | None = None,
) -> tuple[AccountRecoveryToken, str]:
    require_full_deployment()
    if purpose not in {
        AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
        AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
    }:
        raise AccountSecurityUnavailable("Account token purpose is unavailable")
    require_v2(session)
    from backend.app.smtp_delivery import issuance_available

    if not issuance_available(session, get_settings(), purpose=purpose):
        raise DeliveryUnavailable("Account email delivery is unavailable")
    identity = get_or_create_email_identity(session, email)
    if not admit_recipient_issuance(session, canonical_email(email)):
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    raw, digest = generate_token()
    created_at = datetime.now(UTC)
    token = AccountRecoveryToken(
        user_id=user.id,
        email_identity_id=identity.id,
        recipient_generation=identity.generation,
        issued_auth_version=user.auth_version,
        purpose=purpose,
        token_digest=digest,
        created_at=created_at,
        expires_at=token_expiry(created_at),
    )
    session.add(token)
    session.flush()
    encrypt_delivery(session, token, email, raw)
    event_type = {
        AccountRecoveryTokenPurpose.PASSWORD_RECOVERY: AccountAuditType.RECOVERY_TOKEN_ISSUED,
        AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM: AccountAuditType.CLAIM_TOKEN_ISSUED,
        AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION: (
            AccountAuditType.EMAIL_CHANGE_TOKEN_ISSUED
        ),
        AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION: AccountAuditType.RECOVERY_TOKEN_ISSUED,
    }[purpose]
    append_account_security_event(
        session,
        event_type=event_type,
        subject_user_id=user.id,
        actor_user_id=None,
        correlation_id=correlation_id or uuid4(),
        metadata={"purpose": purpose.value, "identity_generation": identity.generation},
    )
    return token, raw


def request_account_token(
    session: Session,
    email: str,
    purpose: AccountRecoveryTokenPurpose,
) -> bool:
    """Non-enumerating issuance; returns whether a token was actually queued."""
    require_full_deployment()
    if purpose not in {
        AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
    }:
        session.rollback()
        return False
    _set_security_deadlines(session)
    require_v2(session)
    normalized = canonical_email(email)
    matches = session.exec(
        select(User)
        .where(func.lower(User.email) == normalized)
        .order_by(User.id)
        .limit(2)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    if len(matches) != 1:
        session.rollback()
        return False
    user = matches[0]
    if not user.is_active or user.security_held_at or user.anonymized_at:
        session.rollback()
        return False
    if purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY:
        eligible = user.email_verification_state == EmailVerificationState.VERIFIED
    else:
        eligible = user.email_verification_state in {
            EmailVerificationState.PENDING_CLAIM,
            EmailVerificationState.LEGACY_UNVERIFIED,
        }
        if eligible and user.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED:
            eligible = not has_protected_history(session, user.id)
    if not eligible:
        session.rollback()
        return False
    try:
        issue_account_token(session, user=user, email=normalized, purpose=purpose)
        session.commit()
        return True
    except AccountSecurityUnavailable:
        session.rollback()
        return False
    except DeliveryUnavailable:
        session.rollback()
        return False
    except Exception:
        session.rollback()
        raise


def _locked_token_and_user(
    session: Session,
    raw_token: str,
    purpose: AccountRecoveryTokenPurpose,
    intended_email: str | None = None,
) -> tuple[User, EmailIdentityGeneration, AccountRecoveryToken]:
    from backend.app.account_tokens import digest_token

    try:
        digest = digest_token(raw_token)
    except (ValueError, UnicodeError):
        raise AccountSecurityRejected from None
    preliminary = session.exec(
        select(
            AccountRecoveryToken.id,
            AccountRecoveryToken.user_id,
            AccountRecoveryToken.email_identity_id,
        ).where(AccountRecoveryToken.token_digest == digest)
    ).first()
    session.rollback()
    if preliminary is None:
        raise AccountSecurityRejected
    _set_security_deadlines(session)
    user = session.exec(
        select(User)
        .where(User.id == preliminary.user_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    if user is None:
        raise AccountSecurityRejected
    version, key = ensure_email_identity_key(session)
    identity_ids = {preliminary.email_identity_id}
    if purpose == AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION:
        if intended_email is None:
            raise AccountSecurityRejected
        old_digest = email_identity_digest(user.email, key)
        old_identity_id = session.exec(
            select(EmailIdentityGeneration.id).where(
                EmailIdentityGeneration.key_version == version,
                EmailIdentityGeneration.identifier_digest == old_digest,
            )
        ).first()
        if old_identity_id is None:
            raise AccountSecurityRejected
        identity_ids.add(old_identity_id)
        new_digest = email_identity_digest(intended_email, key)
        intended_id = session.exec(
            select(EmailIdentityGeneration.id).where(
                EmailIdentityGeneration.key_version == version,
                EmailIdentityGeneration.identifier_digest == new_digest,
            )
        ).first()
        if intended_id is None or intended_id != preliminary.email_identity_id:
            raise AccountSecurityRejected
        identity_ids.add(intended_id)
    identities = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id.in_(identity_ids))
        .order_by(EmailIdentityGeneration.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    if len(identities) != len(identity_ids):
        raise AccountSecurityRejected
    identity = next((item for item in identities if item.id == preliminary.email_identity_id), None)
    if identity is None:
        raise AccountSecurityRejected
    token = session.exec(
        select(AccountRecoveryToken)
        .where(AccountRecoveryToken.id == preliminary.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    if token is None:
        raise AccountSecurityRejected
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    reactivation_state = (
        purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION
        and not user.is_active
        and user.deactivated_at is not None
        and user.email_verification_state == EmailVerificationState.VERIFIED
    )
    if (
        token.purpose != purpose
        or token.issued_auth_version is None
        or token.issued_auth_version != user.auth_version
        or token.recipient_generation != identity.generation
        or token.consumed_at is not None
        or token.revoked_at is not None
        or now >= token.expires_at
        or (not user.is_active and not reactivation_state)
        or user.security_held_at is not None
        or user.anonymized_at is not None
    ):
        raise AccountSecurityRejected
    if version != identity.key_version:
        raise AccountSecurityRejected
    if (
        purpose != AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION
        and email_identity_digest(user.email, key) != identity.identifier_digest
    ):
        raise AccountSecurityRejected
    return user, identity, token


def redeem_recovery_or_claim(
    session: Session,
    *,
    raw_token: str,
    new_password: str,
    purpose: AccountRecoveryTokenPurpose,
) -> None:
    """Hash outside locks, then serialize authoritative mutation and audit."""
    require_full_deployment()
    require_v2(session)
    new_hash = hash_password(new_password)
    try:
        user, _identity, token = _locked_token_and_user(session, raw_token, purpose)
        if purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY:
            if user.email_verification_state != EmailVerificationState.VERIFIED:
                raise AccountSecurityRejected
        elif purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM:
            if has_protected_history(session, user.id):
                raise AccountSecurityRejected
            if user.email_verification_state not in {
                EmailVerificationState.PENDING_CLAIM,
                EmailVerificationState.LEGACY_UNVERIFIED,
            }:
                raise AccountSecurityRejected
            user.email_verification_state = EmailVerificationState.VERIFIED
            user.email_verified_at = datetime.now(UTC)
        else:
            raise AccountSecurityRejected
        user.password_hash = new_hash
        user.auth_version += 1
        token.consumed_at = datetime.now(UTC)
        session.execute(
            AccountRecoveryToken.__table__.update()
            .where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.id != token.id,
                AccountRecoveryToken.consumed_at.is_(None),
                AccountRecoveryToken.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )
        event_type = (
            AccountAuditType.RECOVERY_COMPLETED
            if purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
            else AccountAuditType.EMAIL_CLAIMED
        )
        append_account_security_event(
            session,
            event_type=event_type,
            subject_user_id=user.id,
            actor_user_id=None,
            correlation_id=uuid4(),
            metadata={"auth_version": user.auth_version},
        )
        session.commit()
    except Exception:
        session.rollback()
        raise


def request_email_change(
    session: Session,
    principal: AuthenticatedPrincipal,
    *,
    new_email: str,
    current_password: str,
) -> bool:
    require_full_deployment()
    normalized = canonical_email(new_email)
    from backend.app.account_lifecycle import is_reserved_synthetic_email

    if is_reserved_synthetic_email(normalized):
        raise AccountAddressConflict
    snapshot = session.exec(
        select(User.password_hash, User.auth_version).where(User.id == principal.user_id)
    ).first()
    session.rollback()
    if snapshot is None or not verify_password(current_password, snapshot[0]):
        raise AccountSecurityRejected
    apply_settings = get_settings()
    from backend.app.smtp_delivery import issuance_available

    if not issuance_available(session, apply_settings):
        raise AccountSecurityUnavailable("Account email delivery is unavailable")
    try:
        _set_security_deadlines(session)
        user = session.exec(
            select(User)
            .where(User.id == principal.user_id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
        if (
            user is None
            or user.auth_version != principal.auth_version
            or user.auth_version != snapshot[1]
            or user.password_hash != snapshot[0]
            or not user.is_active
            or user.security_held_at is not None
            or user.anonymized_at is not None
            or user.email_verification_state != EmailVerificationState.VERIFIED
        ):
            raise AccountSecurityRejected
        if canonical_email(user.email) == normalized:
            raise AccountSecurityRejected
        occupied = session.exec(
            select(User.id).where(func.lower(User.email) == normalized, User.id != user.id)
        ).first()
        if occupied is not None:
            raise AccountAddressConflict
        lock_email_identities_for_addresses(session, (user.email, normalized))
        issue_account_token(
            session,
            user=user,
            email=normalized,
            purpose=AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
        )
        session.commit()
        return True
    except IntegrityError as exc:
        session.rollback()
        if _is_email_address_unique_violation(exc):
            raise AccountAddressConflict from None
        raise
    except Exception:
        session.rollback()
        raise


def confirm_email_change(
    session: Session,
    principal: AuthenticatedPrincipal,
    *,
    raw_token: str,
    new_email: str,
) -> None:
    require_full_deployment()
    normalized = canonical_email(new_email)
    from backend.app.account_lifecycle import is_reserved_synthetic_email

    if is_reserved_synthetic_email(normalized):
        raise AccountAddressConflict
    try:
        user, target_identity, token = _locked_token_and_user(
            session,
            raw_token,
            AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
            intended_email=normalized,
        )
        if user.id != principal.user_id or user.auth_version != principal.auth_version:
            raise AccountSecurityRejected
        version, key = ensure_email_identity_key(session)
        if email_identity_digest(normalized, key) != target_identity.identifier_digest:
            raise AccountSecurityRejected
        occupied = session.exec(
            select(User.id).where(func.lower(User.email) == normalized, User.id != user.id)
        ).first()
        if occupied is not None:
            raise AccountAddressConflict
        identity_rows = lock_email_identities_for_addresses(session, (user.email, normalized))
        old_identity = next(
            row
            for row in identity_rows
            if row.identifier_digest == email_identity_digest(user.email, key)
        )
        old_identity.generation += 1
        old_identity.updated_at = datetime.now(UTC)
        user.email = normalized
        user.email_verified_at = datetime.now(UTC)
        user.auth_version += 1
        token.consumed_at = datetime.now(UTC)
        session.execute(
            AccountRecoveryToken.__table__.update()
            .where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.id != token.id,
                AccountRecoveryToken.consumed_at.is_(None),
                AccountRecoveryToken.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )
        append_account_security_event(
            session,
            event_type=AccountAuditType.EMAIL_CHANGED,
            subject_user_id=user.id,
            actor_user_id=user.id,
            correlation_id=uuid4(),
            metadata={"auth_version": user.auth_version},
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if _is_email_address_unique_violation(exc):
            raise AccountAddressConflict from None
        raise
    except Exception:
        session.rollback()
        raise


def lock_email_identities_for_addresses(
    session: Session, addresses: tuple[str, ...]
) -> list[EmailIdentityGeneration]:
    version, key = ensure_email_identity_key(session)
    digests = sorted({email_identity_digest(address, key) for address in addresses})
    table = EmailIdentityGeneration.__table__
    for digest in digests:
        session.execute(
            insert(table)
            .values(
                identifier_digest=digest,
                key_version=version,
                generation=1,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing(constraint="uq_email_identity_generations_key_digest")
        )
    rows = session.exec(
        select(EmailIdentityGeneration)
        .where(
            EmailIdentityGeneration.key_version == version,
            EmailIdentityGeneration.identifier_digest.in_(digests),
        )
        .order_by(EmailIdentityGeneration.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    if len(rows) != len(digests):
        raise AccountSecurityUnavailable("Account security is temporarily unavailable")
    return rows
