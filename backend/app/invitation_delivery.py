"""Bounded invitation delivery sharing the purpose-separated account outbox key."""

import hashlib
import json
from datetime import timedelta
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import and_, or_, text
from sqlmodel import Session, select

from backend.app.account_security import email_identity_digest
from backend.app.config import get_settings
from backend.app.demonstration import require_full_deployment
from backend.app.email_delivery import (
    LEASE_SECONDS,
    MAX_DELIVERY_ATTEMPTS,
    DeliveryUnavailable,
    EmailDeliveryAdapter,
    TestCaptureAdapter,
    _aead_key,
    _identity_key_without_registry_lock,
    _register_key,
    _registered_key_matches,
)
from backend.app.invitation_delivery_models import InvitationDelivery
from backend.app.models import (
    EmailIdentityGeneration,
    Organization,
    OrganizationInvitation,
    OrganizationInvitationState,
    OrganizationState,
    User,
)
from backend.app.project_access import structural_organization_owner_id

PURPOSE = "organization_invitation"


def _aad(row: InvitationDelivery, invite: OrganizationInvitation) -> bytes:
    return json.dumps(
        [
            PURPOSE,
            str(row.id),
            str(invite.id),
            str(invite.organization_id),
            str(invite.email_identity_id),
            invite.identity_generation,
        ],
        separators=(",", ":"),
    ).encode()


def enqueue_invitation(
    session: Session, invite: OrganizationInvitation, recipient: str, token: str
) -> None:
    require_full_deployment()
    version, key = _aead_key()
    _register_key(session, "outbox_aead", version, key)
    sequence = session.execute(
        text("SELECT nextval('security_email_outbox_nonce_seq')")
    ).scalar_one()
    row = InvitationDelivery(
        invitation_id=invite.id,
        key_version=version,
        nonce=version.to_bytes(4, "big") + sequence.to_bytes(8, "big"),
        due_at=invite.created_at,
    )
    payload = json.dumps([recipient, token], separators=(",", ":")).encode()
    row.ciphertext = AESGCM(key).encrypt(row.nonce, payload, _aad(row, invite))
    session.add(row)


def _settle(row: InvitationDelivery, state: str) -> None:
    row.state = state
    row.fence = None
    row.lease_until = None
    if state in {"sent", "terminal"}:
        row.ciphertext = None


def _eligible(session: Session, invite: OrganizationInvitation, now) -> bool:
    if invite.state != OrganizationInvitationState.PENDING or invite.expires_at <= now:
        return False
    org = session.get(Organization, invite.organization_id, populate_existing=True)
    identity = session.get(
        EmailIdentityGeneration, invite.email_identity_id, populate_existing=True
    )
    if (
        org is None
        or org.state != OrganizationState.ACTIVE
        or identity is None
        or identity.generation != invite.identity_generation
        or identity.key_version != invite.key_version
        or identity.identifier_digest != invite.recipient_digest
    ):
        return False
    owner_id = structural_organization_owner_id(session, org.id)
    owner = session.get(User, owner_id, populate_existing=True) if owner_id else None
    if owner is None or not owner.is_active or owner.security_held_at or owner.anonymized_at:
        return False
    if invite.recipient_user_id is None:
        return True
    recipient = session.get(User, invite.recipient_user_id, populate_existing=True)
    return bool(
        recipient is not None
        and recipient.is_active
        and not recipient.security_held_at
        and not recipient.anonymized_at
    )


def deliver_invitation(session: Session, adapter: EmailDeliveryAdapter) -> bool:
    """Lease one job and perform external I/O only after committing the lease."""
    from backend.app.smtp_delivery import SMTPDeliveryAdapter, configured_delivery
    from backend.app.worker_metrics import record

    environment = get_settings().app_environment
    if not (
        (environment == "test" and isinstance(adapter, TestCaptureAdapter))
        or (
            environment == "production"
            and isinstance(adapter, SMTPDeliveryAdapter)
            and adapter == configured_delivery(session)
        )
    ):
        raise DeliveryUnavailable("Invitation delivery is unavailable")

    clock = text("clock_timestamp()")
    row = session.exec(
        select(InvitationDelivery)
        .where(
            or_(
                and_(InvitationDelivery.state == "pending", InvitationDelivery.due_at <= clock),
                and_(InvitationDelivery.state == "leased", InvitationDelivery.lease_until <= clock),
            )
        )
        .order_by(InvitationDelivery.due_at, InvitationDelivery.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    ).first()
    if row is None:
        session.rollback()
        return False

    invite = session.get(OrganizationInvitation, row.invitation_id, populate_existing=True)
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        invite is None
        or not _eligible(session, invite, now)
        or row.attempts >= MAX_DELIVERY_ATTEMPTS
    ):
        _settle(row, "terminal")
        session.commit()
        return True
    version, key = _aead_key()
    if row.key_version != version or not _registered_key_matches(
        session, "outbox_aead", version, key
    ):
        session.rollback()
        raise DeliveryUnavailable("Invitation delivery key is unavailable")
    identity_version, identity_key = _identity_key_without_registry_lock(session)
    try:
        recipient, token = json.loads(
            AESGCM(key).decrypt(row.nonce, row.ciphertext, _aad(row, invite))
        )
        if (
            invite.key_version != identity_version
            or email_identity_digest(recipient, identity_key) != invite.recipient_digest
            or hashlib.sha256(token.encode()).digest() != invite.token_digest
        ):
            raise ValueError
    except (InvalidTag, UnicodeDecodeError, ValueError, TypeError, AttributeError):
        _settle(row, "terminal")
        session.commit()
        return True

    job_id, fence = row.id, uuid4()
    row.state = "leased"
    row.fence = fence
    row.lease_until = min(invite.expires_at, now + timedelta(seconds=LEASE_SECONDS))
    row.attempts += 1
    session.commit()
    record("claimed")
    try:
        adapter.send(recipient, PURPOSE, token)
        succeeded = True
    except Exception:
        succeeded = False

    row = session.exec(
        select(InvitationDelivery).where(InvitationDelivery.id == job_id).with_for_update()
    ).first()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if row is None or row.state != "leased" or row.fence != fence or row.lease_until <= now:
        session.rollback()
        record("lease_lost")
        return True
    invite = session.get(OrganizationInvitation, row.invitation_id, populate_existing=True)
    if succeeded:
        _settle(row, "sent")
    elif (
        invite is None
        or not _eligible(session, invite, now)
        or row.attempts >= MAX_DELIVERY_ATTEMPTS
    ):
        _settle(row, "terminal")
    else:
        retry_at = now + timedelta(seconds=min(2 ** (row.attempts - 1), 300))
        _settle(row, "pending" if retry_at < invite.expires_at else "terminal")
        row.due_at = retry_at
    outcome = {"sent": "completed", "pending": "retry_scheduled", "terminal": "terminal_failure"}
    state = row.state
    session.commit()
    record(outcome[state])
    return True
