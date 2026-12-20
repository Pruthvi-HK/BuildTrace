"""Typed transactional audit writes and bounded security audit reads."""

from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import defer
from sqlmodel import Session, select

from backend.app.admin_auth import VerifiedAdministrativeIdentity
from backend.app.models import (
    AccountSecurityEvent,
    EmailVerificationState,
    PlatformSecurityEvent,
    PlatformSecurityGovernance,
    PlatformSecurityOperator,
    User,
)


class AccountAuditType(StrEnum):
    PASSWORD_CHANGED = "account.password_changed"
    RECOVERY_COMPLETED = "account.recovery_completed"
    EMAIL_CLAIMED = "account.email_claimed"
    EMAIL_CHANGED = "account.email_changed"
    RECOVERY_TOKEN_ISSUED = "account.recovery_token_issued"
    CLAIM_TOKEN_ISSUED = "account.claim_token_issued"
    EMAIL_CHANGE_TOKEN_ISSUED = "account.email_change_token_issued"
    DELIVERY_TERMINATED = "account.security_delivery_terminated"
    DEACTIVATED = "account.deactivated"
    REACTIVATED = "account.reactivated"
    ANONYMIZED = "account.anonymized"
    SECURITY_HOLD_APPLIED = "account.security_hold_applied"
    SECURITY_HOLD_RELEASED = "account.security_hold_released"


class PlatformAuditType(StrEnum):
    BOOTSTRAP_REQUESTED = "platform.bootstrap.requested"
    BOOTSTRAP_COMPLETED = "platform.bootstrap.completed"
    OPERATOR_PROVISION_REQUESTED = "operator.provision.requested"
    OPERATOR_PROVISION_COMPLETED = "operator.provision.completed"
    OPERATOR_REVOCATION_REQUESTED = "operator.revocation.requested"
    OPERATOR_REVOCATION_COMPLETED = "operator.revocation.completed"
    CASE_APPROVAL_RECORDED = "operator.case.approval_recorded"
    CASE_REJECTED = "operator.case.rejected"
    CASE_CANCELLED = "operator.case.cancelled"
    CASE_EXPIRED = "operator.case.expired"
    ACCOUNT_HOLD_APPLIED = "platform.account_hold.applied"
    ACCOUNT_HOLD_RESTORED = "platform.account_hold.restored"
    ACCOUNT_RESTORATION_REQUESTED = "platform.account_restoration.requested"
    ACCOUNT_RESTORATION_IDENTITY_VERIFIED = "platform.account_restoration.identity_verified"
    ACCOUNT_RESTORATION_CLEARANCE_GRANTED = "platform.account_restoration.clearance_granted"
    ACCOUNT_RESTORATION_CHALLENGE_ISSUED = "platform.account_restoration.challenge_issued"
    ACCOUNT_RESTORATION_COMPLETED = "platform.account_restoration.completed"
    CUSTODIAN_BOOTSTRAP_COMPLETED = "platform.custodian.bootstrap_completed"
    CUSTODIAN_GRANTED = "platform.custodian.granted"
    CUSTODIAN_REVOKED = "platform.custodian.revoked"
    PROJECT_LEADERSHIP_TRANSFERRED = "platform.project_leadership.transferred"
    EMERGENCY_TRANSFER_REQUESTED = "platform.project_leadership.emergency_requested"
    EMERGENCY_TRANSFER_APPROVED = "platform.project_leadership.emergency_approved"
    EMERGENCY_TRANSFER_COMPLETED = "platform.project_leadership.emergency_completed"
    PROTOCOL_ACTIVATED = "platform.protocol.activated"
    PROTOCOL_ACTIVATION_REQUESTED = "platform.protocol.activation_requested"


_ACCOUNT_FIELDS: dict[str, dict[str, str]] = {
    AccountAuditType.PASSWORD_CHANGED: {"auth_version": "positive_int"},
    AccountAuditType.RECOVERY_COMPLETED: {"auth_version": "positive_int"},
    AccountAuditType.EMAIL_CLAIMED: {"auth_version": "positive_int"},
    AccountAuditType.EMAIL_CHANGED: {"auth_version": "positive_int"},
    AccountAuditType.RECOVERY_TOKEN_ISSUED: {
        "purpose": "token_purpose",
        "identity_generation": "positive_int",
    },
    AccountAuditType.CLAIM_TOKEN_ISSUED: {
        "purpose": "token_purpose",
        "identity_generation": "positive_int",
    },
    AccountAuditType.EMAIL_CHANGE_TOKEN_ISSUED: {
        "purpose": "token_purpose",
        "identity_generation": "positive_int",
    },
    AccountAuditType.DELIVERY_TERMINATED: {
        "purpose": "token_purpose",
        "failure_code": "delivery_failure",
    },
    AccountAuditType.DEACTIVATED: {
        "auth_version": "positive_int",
        "membership_epoch": "positive_int",
    },
    AccountAuditType.REACTIVATED: {
        "auth_version": "positive_int",
        "membership_epoch": "positive_int",
    },
    AccountAuditType.ANONYMIZED: {
        "auth_version": "positive_int",
        "membership_epoch": "positive_int",
    },
    AccountAuditType.SECURITY_HOLD_APPLIED: {
        "auth_version": "positive_int",
        "reason_code": "reason",
    },
    AccountAuditType.SECURITY_HOLD_RELEASED: {
        "auth_version": "positive_int",
        "reason_code": "reason",
    },
}

# Required fields were reviewed against the meaning of each event and every
# writer. No current field is optional; future optional fields must be declared
# in the corresponding optional map rather than inferred from the type map.
_ACCOUNT_REQUIRED_FIELDS: dict[str, frozenset[str]] = {
    AccountAuditType.PASSWORD_CHANGED: frozenset({"auth_version"}),
    AccountAuditType.RECOVERY_COMPLETED: frozenset({"auth_version"}),
    AccountAuditType.EMAIL_CLAIMED: frozenset({"auth_version"}),
    AccountAuditType.EMAIL_CHANGED: frozenset({"auth_version"}),
    AccountAuditType.RECOVERY_TOKEN_ISSUED: frozenset({"purpose", "identity_generation"}),
    AccountAuditType.CLAIM_TOKEN_ISSUED: frozenset({"purpose", "identity_generation"}),
    AccountAuditType.EMAIL_CHANGE_TOKEN_ISSUED: frozenset({"purpose", "identity_generation"}),
    AccountAuditType.DELIVERY_TERMINATED: frozenset({"purpose", "failure_code"}),
    AccountAuditType.DEACTIVATED: frozenset({"auth_version", "membership_epoch"}),
    AccountAuditType.REACTIVATED: frozenset({"auth_version", "membership_epoch"}),
    AccountAuditType.ANONYMIZED: frozenset({"auth_version", "membership_epoch"}),
    AccountAuditType.SECURITY_HOLD_APPLIED: frozenset({"auth_version", "reason_code"}),
    AccountAuditType.SECURITY_HOLD_RELEASED: frozenset({"auth_version", "reason_code"}),
}
_ACCOUNT_OPTIONAL_FIELDS: dict[str, frozenset[str]] = {
    event_type: frozenset() for event_type in _ACCOUNT_FIELDS
}

_PLATFORM_FIELDS: dict[str, dict[str, str]] = {
    PlatformAuditType.BOOTSTRAP_REQUESTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
    },
    PlatformAuditType.BOOTSTRAP_COMPLETED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "generation": "positive_int",
    },
    PlatformAuditType.OPERATOR_PROVISION_REQUESTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "expected_auth_version": "positive_int",
    },
    PlatformAuditType.OPERATOR_PROVISION_COMPLETED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "generation": "positive_int",
    },
    PlatformAuditType.OPERATOR_REVOCATION_REQUESTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "expected_generation": "positive_int",
    },
    PlatformAuditType.OPERATOR_REVOCATION_COMPLETED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "generation": "positive_int",
    },
    PlatformAuditType.CASE_APPROVAL_RECORDED: {
        "operation_type": "operation",
        "decision": "decision",
        "case_state": "case_state",
    },
    PlatformAuditType.CASE_REJECTED: {"operation_type": "operation", "case_state": "case_state"},
    PlatformAuditType.CASE_CANCELLED: {"operation_type": "operation", "case_state": "case_state"},
    PlatformAuditType.CASE_EXPIRED: {"operation_type": "operation", "case_state": "case_state"},
    PlatformAuditType.ACCOUNT_HOLD_APPLIED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "auth_version": "positive_int",
    },
    PlatformAuditType.ACCOUNT_HOLD_RESTORED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "auth_version": "positive_int",
    },
    PlatformAuditType.ACCOUNT_RESTORATION_REQUESTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "hold_id": "uuid",
        "expected_auth_version": "positive_int",
    },
    PlatformAuditType.ACCOUNT_RESTORATION_IDENTITY_VERIFIED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "identity_generation": "positive_int",
        "provider_id": "uuid",
        "verification_event_id": "uuid",
    },
    PlatformAuditType.ACCOUNT_RESTORATION_CLEARANCE_GRANTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "provider_id": "uuid",
        "clearance_event_id": "uuid",
    },
    PlatformAuditType.ACCOUNT_RESTORATION_CHALLENGE_ISSUED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "purpose": "token_purpose",
        "identity_generation": "positive_int",
    },
    PlatformAuditType.ACCOUNT_RESTORATION_COMPLETED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "hold_id": "uuid",
        "auth_version": "positive_int",
        "membership_epoch": "positive_int",
    },
    PlatformAuditType.CUSTODIAN_BOOTSTRAP_COMPLETED: {
        "operation_type": "operation",
        "recipient_count": "positive_int",
    },
    PlatformAuditType.CUSTODIAN_GRANTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "generation": "positive_int",
    },
    PlatformAuditType.CUSTODIAN_REVOKED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "generation": "positive_int",
    },
    PlatformAuditType.PROJECT_LEADERSHIP_TRANSFERRED: {
        "operation_type": "operation",
        "project_id": "uuid",
        "target_user_id": "uuid",
    },
    PlatformAuditType.EMERGENCY_TRANSFER_REQUESTED: {
        "operation_type": "operation",
        "project_id": "uuid",
        "target_user_id": "uuid",
        "designation_id": "uuid",
    },
    PlatformAuditType.EMERGENCY_TRANSFER_APPROVED: {
        "operation_type": "operation",
        "project_id": "uuid",
        "target_user_id": "uuid",
        "designation_id": "uuid",
        "decision": "decision",
    },
    PlatformAuditType.EMERGENCY_TRANSFER_COMPLETED: {
        "operation_type": "operation",
        "project_id": "uuid",
        "target_user_id": "uuid",
        "designation_id": "uuid",
        "outgoing_membership_id": "uuid",
        "nominee_membership_id": "uuid",
    },
    PlatformAuditType.PROTOCOL_ACTIVATED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "protocol_version": "positive_int",
        "schema_revision": "schema_revision",
        "deployment_id": "uuid",
        "attestation_id": "uuid",
        "attestor_id": "uuid",
        "readiness_digest": "sha256",
    },
    PlatformAuditType.PROTOCOL_ACTIVATION_REQUESTED: {
        "operation_type": "operation",
        "target_user_id": "uuid",
        "protocol_version": "positive_int",
        "schema_revision": "schema_revision",
    },
}
_PLATFORM_REQUIRED_FIELDS: dict[str, frozenset[str]] = {
    PlatformAuditType.BOOTSTRAP_REQUESTED: frozenset({"operation_type", "target_user_id"}),
    PlatformAuditType.BOOTSTRAP_COMPLETED: frozenset(
        {"operation_type", "target_user_id", "generation"}
    ),
    PlatformAuditType.OPERATOR_PROVISION_REQUESTED: frozenset(
        {"operation_type", "target_user_id", "expected_auth_version"}
    ),
    PlatformAuditType.OPERATOR_PROVISION_COMPLETED: frozenset(
        {"operation_type", "target_user_id", "generation"}
    ),
    PlatformAuditType.OPERATOR_REVOCATION_REQUESTED: frozenset(
        {"operation_type", "target_user_id", "expected_generation"}
    ),
    PlatformAuditType.OPERATOR_REVOCATION_COMPLETED: frozenset(
        {"operation_type", "target_user_id", "generation"}
    ),
    PlatformAuditType.CASE_APPROVAL_RECORDED: frozenset(
        {"operation_type", "decision", "case_state"}
    ),
    PlatformAuditType.CASE_REJECTED: frozenset({"operation_type", "case_state"}),
    PlatformAuditType.CASE_CANCELLED: frozenset({"operation_type", "case_state"}),
    PlatformAuditType.CASE_EXPIRED: frozenset({"operation_type", "case_state"}),
    PlatformAuditType.ACCOUNT_HOLD_APPLIED: frozenset(
        {"operation_type", "target_user_id", "auth_version"}
    ),
    PlatformAuditType.ACCOUNT_HOLD_RESTORED: frozenset(
        {"operation_type", "target_user_id", "auth_version"}
    ),
    PlatformAuditType.ACCOUNT_RESTORATION_REQUESTED: frozenset(
        {"operation_type", "target_user_id", "hold_id", "expected_auth_version"}
    ),
    PlatformAuditType.ACCOUNT_RESTORATION_IDENTITY_VERIFIED: frozenset(
        {
            "operation_type",
            "target_user_id",
            "identity_generation",
            "provider_id",
            "verification_event_id",
        }
    ),
    PlatformAuditType.ACCOUNT_RESTORATION_CLEARANCE_GRANTED: frozenset(
        {"operation_type", "target_user_id", "provider_id", "clearance_event_id"}
    ),
    PlatformAuditType.ACCOUNT_RESTORATION_CHALLENGE_ISSUED: frozenset(
        {"operation_type", "target_user_id", "purpose", "identity_generation"}
    ),
    PlatformAuditType.ACCOUNT_RESTORATION_COMPLETED: frozenset(
        {"operation_type", "target_user_id", "hold_id", "auth_version", "membership_epoch"}
    ),
    PlatformAuditType.CUSTODIAN_BOOTSTRAP_COMPLETED: frozenset(
        {"operation_type", "recipient_count"}
    ),
    PlatformAuditType.CUSTODIAN_GRANTED: frozenset(
        {"operation_type", "target_user_id", "generation"}
    ),
    PlatformAuditType.CUSTODIAN_REVOKED: frozenset(
        {"operation_type", "target_user_id", "generation"}
    ),
    PlatformAuditType.PROJECT_LEADERSHIP_TRANSFERRED: frozenset(
        {"operation_type", "project_id", "target_user_id"}
    ),
    PlatformAuditType.EMERGENCY_TRANSFER_REQUESTED: frozenset(
        {"operation_type", "project_id", "target_user_id", "designation_id"}
    ),
    PlatformAuditType.EMERGENCY_TRANSFER_APPROVED: frozenset(
        {"operation_type", "project_id", "target_user_id", "designation_id", "decision"}
    ),
    PlatformAuditType.EMERGENCY_TRANSFER_COMPLETED: frozenset(
        {
            "operation_type",
            "project_id",
            "target_user_id",
            "designation_id",
            "outgoing_membership_id",
            "nominee_membership_id",
        }
    ),
    PlatformAuditType.PROTOCOL_ACTIVATED: frozenset(
        {
            "operation_type",
            "target_user_id",
            "protocol_version",
            "schema_revision",
            "deployment_id",
            "attestation_id",
            "attestor_id",
            "readiness_digest",
        }
    ),
    PlatformAuditType.PROTOCOL_ACTIVATION_REQUESTED: frozenset(
        {"operation_type", "target_user_id", "protocol_version", "schema_revision"}
    ),
}
_PLATFORM_OPTIONAL_FIELDS: dict[str, frozenset[str]] = {
    event_type: frozenset() for event_type in _PLATFORM_FIELDS
}

_REASONS = {
    "security_incident",
    "credential_compromise",
    "identity_verified",
    "administrative_change",
}
_OPERATIONS = {
    "bootstrap",
    "provision_operator",
    "revoke_operator",
    "account_hold",
    "account_restoration",
    "custodian_bootstrap",
    "account_restore",
    "project_leadership_transfer",
    "emergency_transfer",
    "custodian_change",
    "activate_protocol",
}
_CASE_STATES = {"pending", "approved", "completed", "rejected", "cancelled", "expired"}


def _validate_metadata(
    event_type: str,
    metadata: Mapping[str, object],
    fields: Mapping[str, str],
    required_fields: frozenset[str],
    optional_fields: frozenset[str],
) -> dict[str, object]:
    permitted_fields = required_fields | optional_fields
    if (
        not isinstance(metadata, Mapping)
        or set(fields) != permitted_fields
        or required_fields & optional_fields
        or not required_fields.issubset(metadata)
        or len(metadata) > len(permitted_fields)
    ):
        raise ValueError("Invalid audit metadata")
    if set(metadata) - permitted_fields:
        raise ValueError("Invalid audit metadata")
    result: dict[str, object] = {}
    for key, value in metadata.items():
        kind = fields[key]
        if kind == "uuid" and isinstance(value, UUID):
            result[key] = str(value)
        elif kind == "positive_int" and type(value) is int and 0 < value <= 2**63 - 1:
            result[key] = value
        elif (
            kind == "token_purpose"
            and isinstance(value, str)
            and value
            in {
                "password_recovery",
                "new_account_claim",
                "email_change_verification",
                "account_reactivation",
                "account_emergency_restoration",
            }
        ):
            result[key] = value
        elif (
            kind == "delivery_failure"
            and isinstance(value, str)
            and value
            in {
                "token_ineligible",
                "payload_invalid",
                "delivery_exhausted",
            }
        ):
            result[key] = value
        elif kind == "reason" and isinstance(value, str) and value in _REASONS:
            result[key] = value
        elif kind == "operation" and isinstance(value, str) and value in _OPERATIONS:
            result[key] = value
        elif kind == "schema_revision" and value == "0014_protocol_activation":
            result[key] = value
        elif (
            kind == "sha256"
            and isinstance(value, str)
            and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
        ):
            result[key] = value
        elif kind == "decision" and isinstance(value, str) and value in {"approve", "reject"}:
            result[key] = value
        elif kind == "case_state" and isinstance(value, str) and value in _CASE_STATES:
            result[key] = value
        else:
            raise ValueError(f"Invalid value for audit metadata field: {key}")
    if len(str(result).encode("utf-8")) > 2048:
        raise ValueError("Audit metadata is too large")
    return result


def append_account_security_event(
    session: Session,
    *,
    event_type: AccountAuditType,
    subject_user_id: UUID,
    actor_user_id: UUID | None,
    correlation_id: UUID,
    metadata: Mapping[str, object],
) -> AccountSecurityEvent:
    fields = _ACCOUNT_FIELDS.get(event_type)
    required = _ACCOUNT_REQUIRED_FIELDS.get(event_type)
    optional = _ACCOUNT_OPTIONAL_FIELDS.get(event_type)
    if fields is None or required is None or optional is None:
        raise ValueError("Unsupported account security event")
    event = AccountSecurityEvent(
        subject_user_id=subject_user_id,
        actor_user_id=actor_user_id,
        event_type=event_type.value,
        occurred_at=datetime.now(UTC),
        correlation_id=correlation_id,
        event_metadata=_validate_metadata(event_type.value, metadata, fields, required, optional),
    )
    session.add(event)
    session.flush()
    return event


def append_platform_security_event(
    session: Session,
    *,
    event_type: PlatformAuditType,
    actor_kind: str,
    actor_user_id: UUID | None,
    actor_operator_episode_id: UUID | None,
    actor_operator_generation: int | None,
    actor_human_subject_id: UUID | None,
    actor_provider_id: UUID | None,
    actor_verification_event_id: UUID | None,
    subject_user_id: UUID | None,
    project_id: UUID | None,
    correlation_id: UUID,
    case_id: UUID,
    approver_user_id: UUID | None,
    approver_operator_episode_id: UUID | None,
    approver_operator_generation: int | None,
    approver_custodian_id: UUID | None = None,
    approver_custodian_generation: int | None = None,
    approver_human_subject_id: UUID | None,
    approver_provider_id: UUID | None,
    approver_verification_event_id: UUID | None,
    metadata: Mapping[str, object],
    actor_custodian_id: UUID | None = None,
    actor_custodian_generation: int | None = None,
) -> PlatformSecurityEvent:
    fields = _PLATFORM_FIELDS.get(event_type)
    required = _PLATFORM_REQUIRED_FIELDS.get(event_type)
    optional = _PLATFORM_OPTIONAL_FIELDS.get(event_type)
    if fields is None or required is None or optional is None:
        raise ValueError("Unsupported platform security event")
    event = PlatformSecurityEvent(
        actor_kind=actor_kind,
        actor_attribution_version=1,
        actor_user_id=actor_user_id,
        actor_operator_episode_id=actor_operator_episode_id,
        actor_operator_generation=actor_operator_generation,
        actor_custodian_id=actor_custodian_id,
        actor_custodian_generation=actor_custodian_generation,
        actor_human_subject_id=actor_human_subject_id,
        actor_provider_id=actor_provider_id,
        actor_verification_event_id=actor_verification_event_id,
        approver_user_id=approver_user_id,
        approver_operator_episode_id=approver_operator_episode_id,
        approver_operator_generation=approver_operator_generation,
        approver_custodian_id=approver_custodian_id,
        approver_custodian_generation=approver_custodian_generation,
        approver_human_subject_id=approver_human_subject_id,
        approver_provider_id=approver_provider_id,
        approver_verification_event_id=approver_verification_event_id,
        subject_user_id=subject_user_id,
        project_id=project_id,
        event_type=event_type.value,
        occurred_at=datetime.now(UTC),
        correlation_id=correlation_id,
        case_id=case_id,
        event_metadata=_validate_metadata(event_type.value, metadata, fields, required, optional),
    )
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise RuntimeError("Platform security audit is unavailable")
    values = {
        "id": event.id,
        "actor_kind": event.actor_kind,
        "actor_attribution_version": event.actor_attribution_version,
        "actor_user_id": event.actor_user_id,
        "subject_user_id": event.subject_user_id,
        "project_id": event.project_id,
        "actor_operator_episode_id": event.actor_operator_episode_id,
        "actor_operator_generation": event.actor_operator_generation,
        "actor_human_subject_id": event.actor_human_subject_id,
        "actor_provider_id": event.actor_provider_id,
        "actor_verification_event_id": event.actor_verification_event_id,
        "approver_user_id": event.approver_user_id,
        "approver_operator_episode_id": event.approver_operator_episode_id,
        "approver_operator_generation": event.approver_operator_generation,
        "approver_human_subject_id": event.approver_human_subject_id,
        "approver_provider_id": event.approver_provider_id,
        "approver_verification_event_id": event.approver_verification_event_id,
        "event_type": event.event_type,
        "occurred_at": event.occurred_at,
        "correlation_id": event.correlation_id,
        "case_id": event.case_id,
        "metadata": event.event_metadata,
    }
    if capability == "account_security_v4":
        values["actor_custodian_id"] = event.actor_custodian_id
        values["actor_custodian_generation"] = event.actor_custodian_generation
        values["approver_custodian_id"] = event.approver_custodian_id
        values["approver_custodian_generation"] = event.approver_custodian_generation
    elif any(
        value is not None
        for value in (
            event.approver_custodian_id,
            event.approver_custodian_generation,
            event.actor_custodian_id,
            event.actor_custodian_generation,
        )
    ):
        raise RuntimeError("Emergency approver authority is unavailable")
    session.execute(insert(PlatformSecurityEvent.__table__).values(**values))
    session.flush()
    return event


def read_account_security_events(
    session: Session,
    *,
    authenticated_user_id: UUID,
    subject_user_id: UUID,
    permitted_event_types: set[AccountAuditType],
    limit: int = 50,
    before: tuple[datetime, UUID] | None = None,
) -> list[AccountSecurityEvent]:
    if subject_user_id != authenticated_user_id or not 1 <= limit <= 100:
        raise PermissionError("Account security audit is unavailable")
    account = session.exec(
        select(User)
        .where(User.id == authenticated_user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if (
        account is None
        or not account.is_active
        or account.security_held_at is not None
        or account.anonymized_at is not None
        or account.email_verification_state
        in {EmailVerificationState.PENDING_CLAIM, EmailVerificationState.MANUAL_REVIEW_REQUIRED}
    ):
        raise PermissionError("Account security audit is unavailable")
    allowed = [event.value for event in permitted_event_types]
    query = select(AccountSecurityEvent).where(
        AccountSecurityEvent.subject_user_id == subject_user_id,
        AccountSecurityEvent.event_type.in_(allowed),
    )
    if before:
        query = query.where(
            (AccountSecurityEvent.occurred_at < before[0])
            | (
                (AccountSecurityEvent.occurred_at == before[0])
                & (AccountSecurityEvent.id < before[1])
            )
        )
    return list(
        session.exec(
            query.order_by(
                AccountSecurityEvent.occurred_at.desc(), AccountSecurityEvent.id.desc()
            ).limit(limit)
        )
    )


def read_platform_security_events(
    session: Session,
    *,
    identity: VerifiedAdministrativeIdentity,
    challenge_case_id: UUID,
    payload_digest: bytes,
    limit: int = 50,
    before: tuple[datetime, UUID] | None = None,
) -> list[PlatformSecurityEvent]:
    from backend.app.admin_auth import require_verified_identity

    require_verified_identity(
        identity,
        challenge_case_id=challenge_case_id,
        payload_digest=payload_digest,
    )
    if not 1 <= limit <= 100:
        raise PermissionError("Platform security audit is unavailable")
    governance = session.exec(
        select(PlatformSecurityGovernance)
        .where(PlatformSecurityGovernance.singleton_id == 1)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    account = session.exec(
        select(User)
        .where(User.id == identity.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    operator = session.exec(
        select(PlatformSecurityOperator)
        .where(
            PlatformSecurityOperator.user_id == identity.user_id,
            PlatformSecurityOperator.id == identity.operator_episode_id,
            PlatformSecurityOperator.generation == identity.operator_generation,
            PlatformSecurityOperator.revoked_at.is_(None),
            PlatformSecurityOperator.provider_id == identity.provider_id,
            PlatformSecurityOperator.human_subject_id == identity.human_subject_id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if (
        account is None
        or governance is None
        or not account.is_active
        or account.security_held_at is not None
        or account.anonymized_at is not None
        or account.email_verification_state != EmailVerificationState.VERIFIED
        or operator is None
    ):
        raise PermissionError("Platform security audit is unavailable")
    query = select(PlatformSecurityEvent)
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability != "account_security_v4":
        query = query.options(
            defer(PlatformSecurityEvent.approver_custodian_id),
            defer(PlatformSecurityEvent.approver_custodian_generation),
        )
    if before:
        query = query.where(
            (PlatformSecurityEvent.occurred_at < before[0])
            | (
                (PlatformSecurityEvent.occurred_at == before[0])
                & (PlatformSecurityEvent.id < before[1])
            )
        )
    return list(
        session.exec(
            query.order_by(
                PlatformSecurityEvent.occurred_at.desc(), PlatformSecurityEvent.id.desc()
            ).limit(limit)
        )
    )
