"""Encrypted transactional outbox primitives; production delivery stays disabled."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.config import get_settings, validate_crypto_key_separation
from backend.app.models import (
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    EmailIdentityGeneration,
    EmailVerificationState,
    SecurityEmailOutbox,
    SecurityKeyRegistry,
    User,
)

MAX_PAYLOAD_BYTES = 4096
MAX_DELIVERY_ATTEMPTS = 8
LEASE_SECONDS = 60


class DeliveryUnavailable(RuntimeError):
    pass


class InvalidDeliveryPayload(RuntimeError):
    pass


class EmailDeliveryAdapter(Protocol):
    def send(self, recipient: str, purpose: str, token: str) -> None: ...


@dataclass(frozen=True, slots=True)
class CapturedMessage:
    recipient: str
    purpose: str
    token: str


class TestCaptureAdapter:
    """Only constructible in a test process; production config cannot select it."""

    __test__ = False

    def __init__(self) -> None:
        if get_settings().app_environment != "test":
            raise DeliveryUnavailable("Test delivery adapter is unavailable")
        self.messages: list[CapturedMessage] = []
        self.fail = False

    def send(self, recipient: str, purpose: str, token: str) -> None:
        if self.fail:
            raise RuntimeError("test delivery failure")
        self.messages.append(CapturedMessage(recipient, purpose, token))


def _aead_key() -> tuple[int, bytes]:
    settings = get_settings()
    try:
        validate_crypto_key_separation(settings)
    except ValueError:
        raise DeliveryUnavailable("Account email delivery is unavailable") from None
    value = settings.account_outbox_aead_key
    if not value:
        raise DeliveryUnavailable("Account email delivery is unavailable")
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise DeliveryUnavailable("Account email delivery is unavailable") from None
    if len(key) != 32:
        raise DeliveryUnavailable("Account email delivery is unavailable")
    return settings.account_outbox_aead_key_version, key


def _register_key(session: Session, purpose: str, version: int, key: bytes) -> None:
    fingerprint = hashlib.sha256(b"buildtrace-key-fingerprint-v1\0" + key).digest()
    table = SecurityKeyRegistry.__table__
    session.execute(
        insert(table)
        .values(purpose=purpose, key_version=version, key_fingerprint=fingerprint)
        .on_conflict_do_nothing(index_elements=["purpose"])
    )
    existing = session.exec(
        select(SecurityKeyRegistry).where(SecurityKeyRegistry.purpose == purpose)
    ).first()
    reused_material = session.exec(
        select(SecurityKeyRegistry.purpose).where(
            SecurityKeyRegistry.purpose != purpose,
            SecurityKeyRegistry.key_fingerprint == fingerprint,
        )
    ).first()
    if (
        existing is None
        or existing.key_version != version
        or existing.key_fingerprint != fingerprint
        or reused_material is not None
    ):
        raise DeliveryUnavailable("Configured account security key is incompatible")


def _aad(outbox_id: UUID, token: AccountRecoveryToken) -> bytes:
    fields = {
        "v": 1,
        "outbox_id": str(outbox_id),
        "token_id": str(token.id),
        "user_id": str(token.user_id),
        "purpose": str(token.purpose),
        "identity_id": str(token.email_identity_id),
        "generation": token.recipient_generation,
        "expires_at": token.expires_at.isoformat(),
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_delivery(
    session: Session, token: AccountRecoveryToken, recipient: str, raw_token: str
) -> SecurityEmailOutbox:
    version, key = _aead_key()
    _register_key(session, "outbox_aead", version, key)
    # A monotonic non-cycling sequence gives a restart-safe nonce namespace.
    sequence_value = session.execute(
        text("SELECT nextval('security_email_outbox_nonce_seq')")
    ).scalar_one()
    if not 0 <= sequence_value < 2**64 or not 0 < version < 2**32:
        raise DeliveryUnavailable("Account email delivery is unavailable")
    nonce = version.to_bytes(4, "big") + sequence_value.to_bytes(8, "big")
    outbox_id = uuid4()
    payload = json.dumps(
        {"recipient": recipient, "purpose": str(token.purpose), "token": raw_token},
        separators=(",", ":"),
    ).encode("utf-8")
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise DeliveryUnavailable("Account email delivery is unavailable")
    ciphertext = AESGCM(key).encrypt(nonce, payload, _aad(outbox_id, token))
    row = SecurityEmailOutbox(
        id=outbox_id,
        token_id=token.id,
        key_version=version,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    session.add(row)
    return row


def decrypt_delivery(
    session: Session, row: SecurityEmailOutbox, token: AccountRecoveryToken
) -> CapturedMessage:
    version, key = _aead_key()
    if row.key_version != version or not _registered_key_matches(
        session, "outbox_aead", version, key
    ):
        raise DeliveryUnavailable("Account email delivery is unavailable")
    try:
        payload = AESGCM(key).decrypt(row.nonce, row.ciphertext or b"", _aad(row.id, token))
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise InvalidDeliveryPayload
        decoded = json.loads(payload)
        if type(decoded) is not dict or set(decoded) != {"recipient", "purpose", "token"}:
            raise InvalidDeliveryPayload
        if not all(type(decoded[k]) is str for k in decoded):
            raise InvalidDeliveryPayload
        from backend.app.account_tokens import digest_token, valid_purpose

        if (
            decoded["purpose"] != token.purpose
            or not valid_purpose(decoded["purpose"])
            or not decoded["recipient"]
            or decoded["recipient"].strip().lower() != decoded["recipient"]
            or digest_token(decoded["token"]) != token.token_digest
        ):
            raise InvalidDeliveryPayload
        return CapturedMessage(decoded["recipient"], decoded["purpose"], decoded["token"])
    except (
        InvalidTag,
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        InvalidDeliveryPayload,
    ):
        raise InvalidDeliveryPayload("Stored delivery payload is invalid") from None


def deliver_one(session: Session, adapter: EmailDeliveryAdapter) -> bool:
    """Send one leased message through the isolated test adapter only.

    Production delivery remains unavailable. The caller owns ``session``; it is
    committed before adapter I/O and fenced again before finalization.
    """
    if not isinstance(adapter, TestCaptureAdapter) or get_settings().app_environment != "test":
        raise DeliveryUnavailable("Account email delivery is unavailable")

    candidate = session.exec(
        select(SecurityEmailOutbox.id, SecurityEmailOutbox.token_id)
        .where(
            (
                (SecurityEmailOutbox.state == "pending")
                & (SecurityEmailOutbox.available_at <= text("clock_timestamp()"))
            )
            | (
                (SecurityEmailOutbox.state == "leased")
                & (SecurityEmailOutbox.lease_expires_at <= text("clock_timestamp()"))
            ),
        )
        .order_by(SecurityEmailOutbox.available_at, SecurityEmailOutbox.id)
    ).first()
    session.rollback()
    if candidate is None:
        return False
    reference = session.exec(
        select(AccountRecoveryToken.user_id, AccountRecoveryToken.email_identity_id).where(
            AccountRecoveryToken.id == candidate.token_id
        )
    ).first()
    session.rollback()
    if reference is None:
        return False

    # Account -> identity -> token -> outbox is the account-only lock order.
    user = session.exec(
        select(User)
        .where(User.id == reference.user_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == reference.email_identity_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    token = session.exec(
        select(AccountRecoveryToken)
        .where(AccountRecoveryToken.id == candidate.token_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    row = session.exec(
        select(SecurityEmailOutbox)
        .where(SecurityEmailOutbox.id == candidate.id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if user is None or identity is None or token is None or row is None:
        session.rollback()
        return False
    if row.state not in {"pending", "leased"} or (
        row.state == "leased" and row.lease_expires_at > now
    ):
        session.rollback()
        return False
    try:
        purpose = AccountRecoveryTokenPurpose(token.purpose)
    except ValueError:
        _terminalize(session, user, token, row, now, "token_ineligible")
        return False
    reactivation_eligible = (
        purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION
        and not user.is_active
        and user.deactivated_at is not None
        and user.email_verification_state == EmailVerificationState.VERIFIED
    )
    invalid = (
        token.issued_auth_version is None
        or token.issued_auth_version != user.auth_version
        or token.recipient_generation != identity.generation
        or token.consumed_at is not None
        or token.revoked_at is not None
        or now >= token.expires_at
        or (not user.is_active and not reactivation_eligible)
        or user.security_held_at is not None
        or user.anonymized_at is not None
        or row.attempt_count >= MAX_DELIVERY_ATTEMPTS
    )
    if invalid:
        _terminalize(session, user, token, row, now, "token_ineligible")
        return False
    if purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY and (
        user.email_verification_state != EmailVerificationState.VERIFIED
    ):
        _terminalize(session, user, token, row, now, "token_ineligible")
        return False
    if purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION and not reactivation_eligible:
        _terminalize(session, user, token, row, now, "token_ineligible")
        return False
    if purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM and (
        user.email_verification_state
        not in {
            EmailVerificationState.PENDING_CLAIM,
            EmailVerificationState.LEGACY_UNVERIFIED,
        }
    ):
        _terminalize(session, user, token, row, now, "token_ineligible")
        return False
    try:
        message = decrypt_delivery(session, row, token)
        from backend.app.account_security import email_identity_digest

        version, key = _identity_key_without_registry_lock(session)
        if (
            identity.key_version != version
            or email_identity_digest(message.recipient, key) != identity.identifier_digest
        ):
            raise InvalidDeliveryPayload
    except DeliveryUnavailable:
        session.rollback()
        raise
    except InvalidDeliveryPayload:
        _terminalize(session, user, token, row, now, "payload_invalid")
        return False

    lease = uuid4()
    row.state = "leased"
    row.lease_token = lease
    row.lease_expires_at = min(now + timedelta(seconds=LEASE_SECONDS), token.expires_at)
    row.attempt_count += 1
    row.last_attempt_at = now
    session.commit()
    try:
        adapter.send(message.recipient, message.purpose, message.token)
    except Exception:
        _finalize_delivery(session, candidate.id, candidate.token_id, lease, False)
        return True
    _finalize_delivery(session, candidate.id, candidate.token_id, lease, True)
    return True


def _identity_key_without_registry_lock(session: Session) -> tuple[int, bytes]:
    """Read-only registry validation avoids taking key-registry after outbox locks."""
    from backend.app.account_security import _configured_hmac_key

    version, key = _configured_hmac_key(
        "account_identity_hmac_key", "account_identity_hmac_key_version"
    )
    if not _registered_key_matches(session, "email_identity_hmac", version, key):
        raise DeliveryUnavailable("Account email delivery is unavailable")
    return version, key


def _registered_key_matches(session: Session, purpose: str, version: int, key: bytes) -> bool:
    registered = session.exec(
        select(SecurityKeyRegistry.key_version, SecurityKeyRegistry.key_fingerprint).where(
            SecurityKeyRegistry.purpose == purpose
        )
    ).first()
    fingerprint = hashlib.sha256(b"buildtrace-key-fingerprint-v1\0" + key).digest()
    return registered is not None and registered[0] == version and registered[1] == fingerprint


def _terminalize(
    session: Session,
    user: User,
    token: AccountRecoveryToken,
    row: SecurityEmailOutbox,
    now: datetime,
    code: str,
) -> None:
    from backend.app.security_audit import AccountAuditType, append_account_security_event

    if token.consumed_at is None and token.revoked_at is None:
        token.revoked_at = now
    row.state = "terminal"
    row.terminal_at = now
    row.safe_failure_code = code
    row.ciphertext = None
    row.lease_token = None
    row.lease_expires_at = None
    append_account_security_event(
        session,
        event_type=AccountAuditType.DELIVERY_TERMINATED,
        subject_user_id=user.id,
        actor_user_id=None,
        correlation_id=uuid4(),
        metadata={"purpose": str(token.purpose), "failure_code": code},
    )
    session.commit()


def expire_one_delivery(session: Session) -> bool:
    """Revoke/clear one expired or exhausted delivery without provider access."""
    candidate = session.exec(
        select(SecurityEmailOutbox.id, SecurityEmailOutbox.token_id)
        .join(AccountRecoveryToken, AccountRecoveryToken.id == SecurityEmailOutbox.token_id)
        .where(
            (
                (SecurityEmailOutbox.state == "pending")
                | (
                    (SecurityEmailOutbox.state == "leased")
                    & (SecurityEmailOutbox.lease_expires_at <= text("clock_timestamp()"))
                )
            ),
            (AccountRecoveryToken.expires_at <= text("clock_timestamp()"))
            | (SecurityEmailOutbox.attempt_count >= MAX_DELIVERY_ATTEMPTS),
        )
        .order_by(SecurityEmailOutbox.created_at, SecurityEmailOutbox.id)
    ).first()
    session.rollback()
    if candidate is None:
        return False
    reference = session.exec(
        select(AccountRecoveryToken.user_id, AccountRecoveryToken.email_identity_id).where(
            AccountRecoveryToken.id == candidate.token_id
        )
    ).first()
    session.rollback()
    if reference is None:
        return False
    user = session.exec(select(User).where(User.id == reference.user_id).with_for_update()).first()
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == reference.email_identity_id)
        .with_for_update()
    ).first()
    token = session.exec(
        select(AccountRecoveryToken)
        .where(AccountRecoveryToken.id == candidate.token_id)
        .with_for_update()
    ).first()
    row = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.id == candidate.id).with_for_update()
    ).first()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if user is None or identity is None or token is None or row is None:
        session.rollback()
        return False
    if row.state not in {"pending", "leased"} or (
        row.state == "leased" and row.lease_expires_at > now
    ):
        session.rollback()
        return False
    if token.expires_at > now and row.attempt_count < MAX_DELIVERY_ATTEMPTS:
        session.rollback()
        return False
    code = (
        "delivery_exhausted" if row.attempt_count >= MAX_DELIVERY_ATTEMPTS else "token_ineligible"
    )
    _terminalize(session, user, token, row, now, code)
    return True


def cleanup_completed_deliveries(session: Session, batch_size: int = 500) -> int:
    """Bounded removal of ciphertext-free terminal history after retention."""
    if not 1 <= batch_size <= 5000:
        raise ValueError("Invalid cleanup batch size")
    ids = (
        select(SecurityEmailOutbox.id)
        .where(
            SecurityEmailOutbox.state.in_(("sent", "terminal")),
            SecurityEmailOutbox.ciphertext.is_(None),
            SecurityEmailOutbox.created_at < text("clock_timestamp() - interval '90 days'"),
        )
        .order_by(SecurityEmailOutbox.created_at, SecurityEmailOutbox.id)
        .limit(batch_size)
        .with_for_update(skip_locked=True)
        .cte("old_completed_deliveries")
    )
    result = session.execute(
        SecurityEmailOutbox.__table__.delete().where(
            SecurityEmailOutbox.__table__.c.id.in_(select(ids.c.id))
        )
    )
    session.commit()
    return result.rowcount or 0


def _finalize_delivery(
    session: Session, outbox_id: UUID, token_id: UUID, lease: UUID, succeeded: bool
) -> None:
    """Fence stale workers; only terminal failure acquires earlier locks first."""
    reference = session.exec(
        select(AccountRecoveryToken.user_id, AccountRecoveryToken.email_identity_id).where(
            AccountRecoveryToken.id == token_id
        )
    ).first()
    session.rollback()
    if reference is None:
        return
    user = session.exec(select(User).where(User.id == reference.user_id).with_for_update()).first()
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == reference.email_identity_id)
        .with_for_update()
    ).first()
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.id == token_id).with_for_update()
    ).first()
    row = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.id == outbox_id).with_for_update()
    ).first()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if user is None or identity is None or token is None or row is None:
        session.rollback()
        return
    if row.state != "leased" or row.lease_token != lease or row.lease_expires_at <= now:
        session.rollback()
        return
    if succeeded:
        row.state = "sent"
        row.sent_at = now
        row.ciphertext = None
        row.lease_token = None
        row.lease_expires_at = None
        session.commit()
        return
    if row.attempt_count >= MAX_DELIVERY_ATTEMPTS or now >= token.expires_at:
        _terminalize(session, user, token, row, now, "delivery_exhausted")
        return
    delay = min(2 ** max(0, row.attempt_count - 1), 300)
    retry_at = now + timedelta(seconds=delay)
    if retry_at >= token.expires_at:
        _terminalize(session, user, token, row, now, "delivery_exhausted")
        return
    row.state = "pending"
    row.available_at = retry_at
    row.lease_token = None
    row.lease_expires_at = None
    row.safe_failure_code = None
    session.commit()
