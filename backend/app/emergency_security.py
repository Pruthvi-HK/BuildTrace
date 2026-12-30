"""Prepared-mode emergency account containment and hold review commands."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.account_security import (
    _configured_hmac_key,
    canonical_email,
    email_identity_digest,
    get_or_create_email_identity,
)
from backend.app.account_tokens import generate_token, token_expiry
from backend.app.admin_auth import (
    VerifiedAdministrativeIdentity,
    authenticate_emergency_bootstrap_authority,
    authenticate_emergency_bootstrap_recipient,
    authenticate_emergency_custodian,
    authenticate_emergency_custodian_recipient,
    authenticate_host_operator,
    verify_emergency_restoration_evidence,
)
from backend.app.email_delivery import encrypt_delivery
from backend.app.models import (
    AccountLifecycleOperation,
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityHold,
    EmailIdentityGeneration,
    EmailVerificationState,
    EmergencyCustodian,
    EmergencyCustodianBootstrap,
    EmergencyCustodianBootstrapRecipient,
    EmergencyIdentityClearance,
    EmergencyOperationSnapshot,
    EmergencyRestorationChallenge,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityCaseTarget,
    PlatformSecurityGovernance,
    PlatformSecurityOperator,
    SecurityEmailOutbox,
    User,
)
from backend.app.rate_limits import admit_recipient_issuance
from backend.app.security_audit import (
    AccountAuditType,
    PlatformAuditType,
    append_account_security_event,
    append_platform_security_event,
)
from backend.app.transaction_preflight import preflight_session

_REVIEW_PERIOD = timedelta(hours=24)
_CASE_PERIOD = timedelta(hours=24)
_BOOTSTRAP_ASSERTION_PERIOD = timedelta(minutes=15)
_CUSTODIAN_CHANGE_PERIOD = timedelta(minutes=15)


class EmergencySecurityError(RuntimeError):
    """Safe, non-sensitive emergency-command failure."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _payload(operation: str, target: UUID, auth_version: int, epoch: int | None) -> bytes:
    body = json.dumps(
        {
            "operation": operation,
            "target_user_id": str(target),
            "expected_auth_version": auth_version,
            "expected_membership_epoch": epoch,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(body).digest()


def _governance(session: Session) -> PlatformSecurityGovernance:
    row = session.exec(
        select(PlatformSecurityGovernance)
        .where(PlatformSecurityGovernance.singleton_id == 1)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if row is None:
        raise EmergencySecurityError("governance_unavailable")
    return row


def _v4_prepared(session: Session) -> None:
    row = session.execute(
        text(
            "SELECT protocol_version, schema_capability, state "
            "FROM security_protocol_state WHERE singleton_id=1"
        )
    ).one_or_none()
    if row != (1, "account_security_v4", "prepared"):
        raise EmergencySecurityError("emergency_security_unavailable")


def _locked_accounts(session: Session, user_ids: set[UUID]) -> dict[UUID, User]:
    rows = session.exec(
        select(User)
        .where(User.id.in_(sorted(user_ids, key=str)))
        .order_by(User.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    found = {row.id: row for row in rows}
    if found.keys() != user_ids:
        raise EmergencySecurityError("account_unavailable")
    return found


def _prior_state(account: User) -> str:
    if account.anonymized_at is not None or account.security_held_at is not None:
        raise EmergencySecurityError("target_ineligible")
    verified = account.email_verification_state == EmailVerificationState.VERIFIED
    if verified != (account.email_verified_at is not None):
        raise EmergencySecurityError("target_ineligible")
    if account.is_active:
        if account.deactivated_at is not None:
            raise EmergencySecurityError("target_ineligible")
        return (
            "active_verified"
            if verified
            else {
                EmailVerificationState.LEGACY_UNVERIFIED: "active_legacy_unverified",
                EmailVerificationState.PENDING_CLAIM: "pending_claim",
                EmailVerificationState.MANUAL_REVIEW_REQUIRED: "manual_review_required",
            }.get(account.email_verification_state, "")
        )
    if account.deactivated_at is None:
        raise EmergencySecurityError("target_ineligible")
    if verified:
        return "deactivated_verified"
    if account.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED:
        return "deactivated_legacy_unverified"
    raise EmergencySecurityError("target_ineligible")


def _eligible(account: User) -> bool:
    return bool(
        account.is_active
        and account.security_held_at is None
        and account.anonymized_at is None
        and account.email_verification_state == EmailVerificationState.VERIFIED
        and account.email_verified_at is not None
    )


def _identity_authority(session: Session, identity: VerifiedAdministrativeIdentity):
    if identity.operator_episode_id is not None:
        row = session.exec(
            select(PlatformSecurityOperator)
            .where(
                PlatformSecurityOperator.id == identity.operator_episode_id,
                PlatformSecurityOperator.generation == identity.operator_generation,
                PlatformSecurityOperator.user_id == identity.user_id,
                PlatformSecurityOperator.provider_id == identity.provider_id,
                PlatformSecurityOperator.human_subject_id == identity.human_subject_id,
                PlatformSecurityOperator.revoked_at.is_(None),
                PlatformSecurityOperator.suspended_at.is_(None),
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        ).first()
        if row is None:
            raise EmergencySecurityError("initiator_not_authorized")
        return "operator", row.id, row.generation
    if identity.custodian_id is not None:
        row = session.exec(
            select(EmergencyCustodian)
            .where(
                EmergencyCustodian.id == identity.custodian_id,
                EmergencyCustodian.generation == identity.custodian_generation,
                EmergencyCustodian.user_id == identity.user_id,
                EmergencyCustodian.provider_id == identity.provider_id,
                EmergencyCustodian.human_subject_id == identity.human_subject_id,
                EmergencyCustodian.state == "active",
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        ).first()
        if row is None:
            raise EmergencySecurityError("initiator_not_authorized")
        return "custodian", row.id, row.generation
    raise EmergencySecurityError("initiator_not_authorized")


def _actor_fields(identity: VerifiedAdministrativeIdentity, kind: str, authority_id, generation):
    return {
        "actor_kind": kind,
        "actor_user_id": identity.user_id,
        "actor_operator_episode_id": authority_id if kind == "operator" else None,
        "actor_operator_generation": generation if kind == "operator" else None,
        "actor_custodian_id": authority_id if kind == "custodian" else None,
        "actor_custodian_generation": generation if kind == "custodian" else None,
        "actor_human_subject_id": identity.human_subject_id,
        "actor_provider_id": identity.provider_id,
        "actor_verification_event_id": identity.verification_event_id,
    }


def _bootstrap_digest(case_id: UUID, target_set_digest: bytes, idempotency_key: UUID) -> bytes:
    return hashlib.sha256(
        b"buildtrace:emergency-custodian-bootstrap:v1\0"
        + case_id.bytes
        + target_set_digest
        + idempotency_key.bytes
    ).digest()


def bootstrap_emergency_custodians(
    session: Session,
    *,
    recipient_user_ids: tuple[UUID, UUID, UUID],
    idempotency_key: UUID,
    now: datetime | None = None,
) -> PlatformSecurityCase:
    """Atomically establish the one-time, dual-authority, three-recipient quorum."""
    if len(set(recipient_user_ids)) != 3:
        raise EmergencySecurityError("bootstrap_recipients_not_distinct")
    with preflight_session(session) as preview:
        preliminary_auth_versions = {
            user_id: preview.exec(select(User.auth_version).where(User.id == user_id)).one_or_none()
            for user_id in recipient_user_ids
        }
    if any(version is None for version in preliminary_auth_versions.values()):
        raise EmergencySecurityError("bootstrap_recipient_unavailable")
    # Scalar versions come from a short independent read transaction. The
    # caller-owned transaction remains untouched and these values are rechecked
    # after governance and sorted account locks are acquired.
    target_payload = [
        {"user_id": str(user_id), "auth_version": preliminary_auth_versions[user_id]}
        for user_id in sorted(recipient_user_ids, key=str)
    ]
    target_set_digest = hashlib.sha256(
        json.dumps(target_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).digest()
    case_id = uuid4()
    digest = _bootstrap_digest(case_id, target_set_digest, idempotency_key)
    authorities = [
        authenticate_emergency_bootstrap_authority(
            slot=slot,
            challenge_case_id=case_id,
            target_set_digest=target_set_digest,
            payload_digest=digest,
        )
        for slot in (1, 2)
    ]
    recipient_proofs = [
        authenticate_emergency_bootstrap_recipient(
            user_id=user_id,
            challenge_case_id=case_id,
            target_set_digest=target_set_digest,
            payload_digest=digest,
        )
        for user_id in recipient_user_ids
    ]
    all_humans = [item.human_subject_id for item in authorities + recipient_proofs]
    all_users = [item.user_id for item in authorities] + list(recipient_user_ids)
    if len(set(all_humans)) != 5 or len(set(all_users)) != 5:
        raise EmergencySecurityError("bootstrap_humans_not_distinct")
    if (
        authorities[0].verification_event_id == authorities[1].verification_event_id
        or authorities[0].provider_id == authorities[1].provider_id
        and authorities[0].verification_event_id == authorities[1].verification_event_id
    ):
        raise EmergencySecurityError("bootstrap_assertions_not_distinct")

    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    accounts = _locked_accounts(session, set(all_users))
    # Trusted proof may expire while the service waits for governance/accounts.
    # PostgreSQL now() is transaction-start time; clock_timestamp() is fresh.
    instant = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if session.get(EmergencyCustodianBootstrap, 1) is not None:
        raise EmergencySecurityError("bootstrap_already_used")
    if session.exec(select(EmergencyCustodian.id).limit(1)).first() is not None:
        raise EmergencySecurityError("bootstrap_already_used")
    if (
        session.exec(
            select(PlatformSecurityCase.id)
            .where(PlatformSecurityCase.operation_type == "custodian_bootstrap")
            .limit(1)
        ).first()
        is not None
    ):
        raise EmergencySecurityError("bootstrap_already_used")
    for authority in authorities:
        account = accounts[authority.user_id]
        if (
            account.is_active is not True
            or account.security_held_at is not None
            or account.anonymized_at is not None
            or account.email_verification_state != EmailVerificationState.VERIFIED
            or account.email_verified_at is None
        ):
            raise EmergencySecurityError("bootstrap_authority_ineligible")
    for user_id, proof in zip(recipient_user_ids, recipient_proofs, strict=True):
        account = accounts[user_id]
        if (
            account.is_active is not True
            or account.security_held_at is not None
            or account.anonymized_at is not None
            or account.deactivated_at is not None
            or account.email_verification_state != EmailVerificationState.VERIFIED
            or account.email_verified_at is None
            or account.auth_version != preliminary_auth_versions[user_id]
        ):
            raise EmergencySecurityError("bootstrap_recipient_ineligible")
        identity_generation = get_or_create_email_identity(session, account.email).generation
        if identity_generation != proof.identity_generation:
            raise EmergencySecurityError("bootstrap_recipient_identity_changed")
        if proof.valid_until <= instant:
            raise EmergencySecurityError("bootstrap_recipient_proof_expired")
    for authority in authorities:
        if authority.valid_until is None or authority.valid_until <= instant:
            raise EmergencySecurityError("bootstrap_authority_proof_expired")
    # Identity-generation reads above may take time. Recheck every proof at the
    # last possible point before creating the case, approvals, or custodian rows.
    instant = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if any(proof.valid_until <= instant for proof in recipient_proofs):
        raise EmergencySecurityError("bootstrap_recipient_proof_expired")
    if any(
        authority.valid_until is None or authority.valid_until <= instant
        for authority in authorities
    ):
        raise EmergencySecurityError("bootstrap_authority_proof_expired")
    case = PlatformSecurityCase(
        id=case_id,
        operation_type="custodian_bootstrap",
        state="completed",
        requester_user_id=authorities[0].user_id,
        requester_human_subject_id=authorities[0].human_subject_id,
        requester_provider_id=authorities[0].provider_id,
        requester_verification_event_id=authorities[0].verification_event_id,
        requester_assurance=authorities[0].assurance,
        requester_payload_digest=target_set_digest,
        requester_operator_episode_id=None,
        requester_operator_generation=None,
        requester_custodian_id=None,
        requester_custodian_generation=None,
        idempotency_key=idempotency_key,
        created_at=instant,
        expires_at=instant + _BOOTSTRAP_ASSERTION_PERIOD,
        resolved_at=instant,
        safe_metadata={"target_count": 3},
    )
    session.add(case)
    session.flush()
    approval = PlatformSecurityApproval(
        id=uuid4(),
        case_id=case_id,
        approver_user_id=authorities[1].user_id,
        approver_human_subject_id=authorities[1].human_subject_id,
        provider_id=authorities[1].provider_id,
        operator_episode_id=None,
        operator_generation=None,
        custodian_id=None,
        custodian_generation=None,
        verification_event_id=authorities[1].verification_event_id,
        assurance=authorities[1].assurance,
        decision="approve",
        payload_digest=target_set_digest,
        authenticated_at=authorities[1].authenticated_at,
        created_at=instant,
    )
    session.add(approval)
    session.flush()
    recipient_rows = []
    target_rows = []
    for user_id, proof in zip(recipient_user_ids, recipient_proofs, strict=True):
        recipient_rows.append(
            EmergencyCustodianBootstrapRecipient(
                case_id=case_id,
                target_user_id=user_id,
                target_human_subject_id=proof.human_subject_id,
                target_provider_id=proof.provider_id,
                target_verification_event_id=proof.verification_event_id,
                expected_auth_version=accounts[user_id].auth_version,
                target_identity_generation=proof.identity_generation,
                assurance=proof.assurance,
                verified_at=proof.authenticated_at,
                valid_until=proof.valid_until,
                payload_digest=digest,
            )
        )
        target_rows.append(
            PlatformSecurityCaseTarget(
                case_id=case_id,
                target_user_id=user_id,
                expected_auth_version=accounts[user_id].auth_version,
                target_human_subject_id=proof.human_subject_id,
                target_provider_id=proof.provider_id,
                target_verification_event_id=proof.verification_event_id,
                target_assurance=proof.assurance,
                target_identity_generation=proof.identity_generation,
            )
        )
    session.add_all(target_rows)
    session.flush()
    session.add_all(recipient_rows)
    session.flush()
    session.add(
        EmergencyCustodianBootstrap(
            singleton_id=1,
            case_id=case_id,
            operation_type="custodian_bootstrap",
            target_set_digest=target_set_digest,
            approval_id=approval.id,
            first_user_id=authorities[0].user_id,
            first_provider_id=authorities[0].provider_id,
            first_human_subject_id=authorities[0].human_subject_id,
            first_verification_event_id=authorities[0].verification_event_id,
            first_assurance=authorities[0].assurance,
            first_assertion_digest=digest,
            second_user_id=authorities[1].user_id,
            second_provider_id=authorities[1].provider_id,
            second_human_subject_id=authorities[1].human_subject_id,
            second_verification_event_id=authorities[1].verification_event_id,
            second_assurance=authorities[1].assurance,
            second_assertion_digest=digest,
            first_valid_until=authorities[0].valid_until,
            second_valid_until=authorities[1].valid_until,
            created_at=instant,
        )
    )
    for recipient, proof in zip(recipient_rows, recipient_proofs, strict=True):
        generation = (
            session.exec(
                select(func.max(EmergencyCustodian.generation)).where(
                    EmergencyCustodian.user_id == recipient.target_user_id
                )
            ).one()
            or 0
        )
        session.add(
            EmergencyCustodian(
                id=uuid4(),
                user_id=recipient.target_user_id,
                provider_id=proof.provider_id,
                human_subject_id=proof.human_subject_id,
                generation=generation + 1,
                state="active",
                grant_case_id=None,
                bootstrap_id=1,
                bootstrap_case_id=case_id,
                created_at=instant,
            )
        )
    session.flush()
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.CUSTODIAN_BOOTSTRAP_COMPLETED,
        actor_kind="bootstrap_authority",
        actor_user_id=authorities[0].user_id,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_custodian_id=None,
        actor_custodian_generation=None,
        actor_human_subject_id=authorities[0].human_subject_id,
        actor_provider_id=authorities[0].provider_id,
        actor_verification_event_id=authorities[0].verification_event_id,
        subject_user_id=None,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=authorities[1].user_id,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=None,
        approver_custodian_generation=None,
        approver_human_subject_id=authorities[1].human_subject_id,
        approver_provider_id=authorities[1].provider_id,
        approver_verification_event_id=authorities[1].verification_event_id,
        metadata={"operation_type": "custodian_bootstrap", "recipient_count": 3},
    )
    return case


def request_emergency_account_hold(
    session: Session,
    *,
    target_user_id: UUID,
    expected_auth_version: int,
    idempotency_key: UUID,
    initiator_custodian_id: UUID | None = None,
    initiator_custodian_generation: int | None = None,
    now: datetime | None = None,
) -> AccountSecurityHold:
    """Apply an immediate account-only hold; target identity proof is never requested."""
    instant = now
    if expected_auth_version <= 0 or (initiator_custodian_id is None) != (
        initiator_custodian_generation is None
    ):
        raise EmergencySecurityError("invalid_request")
    case_id = uuid4()
    # Authenticate before opening account locks. The locked account version is authoritative;
    # its membership epoch is captured in the immutable operation snapshot below.
    digest = _payload("account_hold", target_user_id, expected_auth_version, None)
    if initiator_custodian_id is None:
        identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    else:
        identity = authenticate_emergency_custodian(
            custodian_id=initiator_custodian_id,
            generation=initiator_custodian_generation,
            challenge_case_id=case_id,
            payload_digest=digest,
        )
    if identity.user_id == target_user_id:
        raise EmergencySecurityError("independent_initiator_required")

    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    accounts = _locked_accounts(session, {identity.user_id, target_user_id})
    target = accounts[target_user_id]
    actor_account = accounts[identity.user_id]
    if (
        target.auth_version != expected_auth_version
        or actor_account.security_held_at is not None
        or actor_account.anonymized_at is not None
        or not actor_account.is_active
    ):
        raise EmergencySecurityError("target_state_changed")
    prior_state = _prior_state(target)
    if not prior_state:
        raise EmergencySecurityError("target_ineligible")
    actor_kind, authority_id, authority_generation = _identity_authority(session, identity)
    if instant is None:
        # Persist hold and case chronology from the database clock. This must
        # remain ordered with the later database-time review and resolution
        # checks even when the application host clock moves independently.
        instant = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    source_auth, target_auth = target.auth_version, target.auth_version + 1
    hold_generation = session.execute(
        text(
            "SELECT coalesce(max(hold_generation),0)+1 FROM account_security_holds "
            "WHERE user_id=:id"
        ),
        {"id": target_user_id},
    ).scalar_one()
    cleanup_id, hold_id = uuid4(), uuid4()
    case = PlatformSecurityCase(
        id=case_id,
        operation_type="account_hold",
        state="pending",
        requester_user_id=identity.user_id,
        requester_human_subject_id=identity.human_subject_id,
        requester_provider_id=identity.provider_id,
        requester_verification_event_id=identity.verification_event_id,
        requester_assurance=identity.assurance,
        requester_payload_digest=digest,
        requester_operator_episode_id=authority_id if actor_kind == "operator" else None,
        requester_operator_generation=authority_generation if actor_kind == "operator" else None,
        requester_custodian_id=authority_id if actor_kind == "custodian" else None,
        requester_custodian_generation=authority_generation if actor_kind == "custodian" else None,
        idempotency_key=idempotency_key,
        created_at=instant,
        expires_at=instant + _CASE_PERIOD,
        safe_metadata={"target_count": 0},
    )
    case_values = {
        "id": case.id,
        "operation_type": case.operation_type,
        "state": case.state,
        "requester_user_id": case.requester_user_id,
        "requester_human_subject_id": case.requester_human_subject_id,
        "requester_provider_id": case.requester_provider_id,
        "requester_verification_event_id": case.requester_verification_event_id,
        "requester_assurance": case.requester_assurance,
        "requester_payload_digest": case.requester_payload_digest,
        "requester_operator_episode_id": case.requester_operator_episode_id,
        "requester_operator_generation": case.requester_operator_generation,
        "requester_custodian_id": case.requester_custodian_id,
        "requester_custodian_generation": case.requester_custodian_generation,
        "idempotency_key": case.idempotency_key,
        "created_at": case.created_at,
        "expires_at": case.expires_at,
        "metadata": case.safe_metadata,
    }
    session.execute(insert(PlatformSecurityCase.__table__).values(**case_values))
    session.add(
        EmergencyOperationSnapshot(
            case_id=case_id,
            operation_type="account_hold",
            target_user_id=target_user_id,
            expected_auth_version=source_auth,
            expected_membership_epoch=target.membership_epoch,
            payload_digest=digest,
            created_at=instant,
        )
    )
    # The hold has an immediate composite FK to this immutable snapshot.
    session.flush()
    session.add(
        AccountLifecycleOperation(
            id=cleanup_id,
            user_id=target_user_id,
            operation_type="emergency_hold",
            state="pending",
            source_auth_version=source_auth,
            target_auth_version=target_auth,
            source_membership_epoch=target.membership_epoch,
            target_membership_epoch=target.membership_epoch,
            created_at=instant,
            updated_at=instant,
            available_at=instant,
        )
    )
    target.auth_version = target_auth
    target.security_held_at = instant
    session.add(
        AccountSecurityHold(
            id=hold_id,
            user_id=target_user_id,
            hold_case_id=case_id,
            source_auth_version=source_auth,
            held_auth_version=target_auth,
            prior_membership_epoch=target.membership_epoch,
            prior_state=prior_state,
            hold_generation=hold_generation,
            cleanup_operation_id=cleanup_id,
            held_at=instant,
            review_due_at=instant + _REVIEW_PERIOD,
        )
    )
    # Hold-linked privileged authority is suspended, never revoked or auto-reopened.
    operator_rows = session.exec(
        select(PlatformSecurityOperator)
        .where(
            PlatformSecurityOperator.user_id == target_user_id,
            PlatformSecurityOperator.revoked_at.is_(None),
            PlatformSecurityOperator.suspended_at.is_(None),
        )
        .order_by(PlatformSecurityOperator.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    for row in operator_rows:
        row.suspended_at = instant
        row.suspension_case_id = case_id
    custodian_rows = session.exec(
        select(EmergencyCustodian)
        .where(EmergencyCustodian.user_id == target_user_id, EmergencyCustodian.state == "active")
        .order_by(EmergencyCustodian.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    for row in custodian_rows:
        row.state = "suspended"
        row.suspension_case_id = case_id
    session.flush()
    append_account_security_event(
        session,
        event_type=AccountAuditType.SECURITY_HOLD_APPLIED,
        subject_user_id=target_user_id,
        actor_user_id=identity.user_id,
        correlation_id=case_id,
        metadata={"auth_version": target_auth, "reason_code": "security_incident"},
    )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.ACCOUNT_HOLD_APPLIED,
        **_actor_fields(identity, actor_kind, authority_id, authority_generation),
        subject_user_id=target_user_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=None,
        approver_custodian_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={
            "operation_type": "account_hold",
            "target_user_id": target_user_id,
            "auth_version": target_auth,
        },
    )
    return session.exec(select(AccountSecurityHold).where(AccountSecurityHold.id == hold_id)).one()


def reconcile_overdue_hold_reviews(session: Session, *, now: datetime | None = None) -> int:
    """Expire review obligations without releasing their account holds."""
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    instant = now or session.execute(text("SELECT clock_timestamp()")).scalar_one()
    rows = session.exec(
        select(AccountSecurityHold, PlatformSecurityCase)
        .join(PlatformSecurityCase, PlatformSecurityCase.id == AccountSecurityHold.hold_case_id)
        .where(
            AccountSecurityHold.review_status == "pending",
            AccountSecurityHold.review_due_at <= instant,
            PlatformSecurityCase.state == "pending",
        )
        .order_by(AccountSecurityHold.review_due_at, AccountSecurityHold.id)
        .limit(100)
        .with_for_update(of=PlatformSecurityCase, skip_locked=True)
    ).all()
    for hold, case in rows:
        case.state = "expired"
        case.resolved_at = instant
        append_platform_security_event(
            session,
            event_type=PlatformAuditType.CASE_EXPIRED,
            actor_kind="system",
            actor_user_id=None,
            actor_operator_episode_id=None,
            actor_operator_generation=None,
            actor_custodian_id=None,
            actor_custodian_generation=None,
            actor_human_subject_id=None,
            actor_provider_id=None,
            actor_verification_event_id=None,
            subject_user_id=hold.user_id,
            project_id=None,
            correlation_id=case.id,
            case_id=case.id,
            approver_user_id=None,
            approver_operator_episode_id=None,
            approver_operator_generation=None,
            approver_custodian_id=None,
            approver_custodian_generation=None,
            approver_human_subject_id=None,
            approver_provider_id=None,
            approver_verification_event_id=None,
            metadata={"operation_type": "account_hold", "case_state": "expired"},
        )
    session.flush()
    return len(rows)


def review_emergency_account_hold(
    session: Session,
    *,
    hold_id: UUID,
    decision: str,
    reviewer_custodian_id: UUID,
    reviewer_custodian_generation: int,
) -> AccountSecurityHold:
    """Record an independent custodian decision; neither outcome releases a hold."""
    if decision not in {"approve", "reject"}:
        raise EmergencySecurityError("invalid_review_decision")
    reference = session.exec(
        select(AccountSecurityHold.user_id, AccountSecurityHold.hold_case_id).where(
            AccountSecurityHold.id == hold_id
        )
    ).one_or_none()
    if reference is None:
        raise EmergencySecurityError("hold_unavailable")
    target_id, case_id = reference
    digest = hashlib.sha256(
        b"buildtrace:account-hold-review:v1:" + case_id.bytes + decision.encode("ascii")
    ).digest()
    identity = authenticate_emergency_custodian(
        custodian_id=reviewer_custodian_id,
        generation=reviewer_custodian_generation,
        challenge_case_id=case_id,
        payload_digest=digest,
    )
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    accounts = _locked_accounts(session, {target_id, identity.user_id})
    if accounts[identity.user_id].security_held_at is not None:
        raise EmergencySecurityError("reviewer_not_authorized")
    hold = session.exec(
        select(AccountSecurityHold)
        .where(AccountSecurityHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if hold is None or case is None or case.operation_type != "account_hold":
        raise EmergencySecurityError("hold_unavailable")
    if hold.review_status != "pending" or case.state != "pending":
        raise EmergencySecurityError("review_already_resolved")
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if now >= hold.review_due_at or now >= case.expires_at:
        raise EmergencySecurityError("review_overdue")
    reviewer = session.exec(
        select(EmergencyCustodian)
        .where(
            EmergencyCustodian.id == reviewer_custodian_id,
            EmergencyCustodian.generation == reviewer_custodian_generation,
            EmergencyCustodian.user_id == identity.user_id,
            EmergencyCustodian.provider_id == identity.provider_id,
            EmergencyCustodian.human_subject_id == identity.human_subject_id,
            EmergencyCustodian.state == "active",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if reviewer is None or (
        identity.user_id == case.requester_user_id
        or identity.human_subject_id == case.requester_human_subject_id
    ):
        raise EmergencySecurityError("independent_reviewer_required")
    approval = PlatformSecurityApproval(
        id=uuid4(),
        case_id=case.id,
        approver_user_id=identity.user_id,
        approver_human_subject_id=identity.human_subject_id,
        provider_id=identity.provider_id,
        operator_episode_id=None,
        operator_generation=None,
        custodian_id=reviewer.id,
        custodian_generation=reviewer.generation,
        verification_event_id=identity.verification_event_id,
        assurance=identity.assurance,
        decision=decision,
        payload_digest=case.requester_payload_digest,
        authenticated_at=identity.authenticated_at,
        created_at=now,
    )
    session.add(approval)
    case.state = "completed" if decision == "approve" else "rejected"
    case.resolved_at = now
    hold.review_status = "confirmed" if decision == "approve" else "rejected"
    hold.reviewed_at = now
    hold.reviewer_user_id = identity.user_id
    hold.reviewer_custodian_id = reviewer.id
    hold.review_decision_id = approval.id
    event_type = (
        PlatformAuditType.CASE_APPROVAL_RECORDED
        if decision == "approve"
        else PlatformAuditType.CASE_REJECTED
    )
    actor_kind = "custodian" if case.requester_custodian_id else "operator"
    append_platform_security_event(
        session,
        event_type=event_type,
        actor_kind=actor_kind,
        actor_user_id=case.requester_user_id,
        actor_operator_episode_id=case.requester_operator_episode_id,
        actor_operator_generation=case.requester_operator_generation,
        actor_custodian_id=case.requester_custodian_id,
        actor_custodian_generation=case.requester_custodian_generation,
        actor_human_subject_id=case.requester_human_subject_id,
        actor_provider_id=case.requester_provider_id,
        actor_verification_event_id=case.requester_verification_event_id,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case.id,
        case_id=case.id,
        approver_user_id=identity.user_id,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=reviewer.id,
        approver_custodian_generation=reviewer.generation,
        approver_human_subject_id=identity.human_subject_id,
        approver_provider_id=identity.provider_id,
        approver_verification_event_id=identity.verification_event_id,
        metadata={
            "operation_type": "account_hold",
            "decision": decision,
            "case_state": case.state,
        },
    )
    session.flush()
    return hold


def request_emergency_custodian_change(
    session: Session,
    *,
    action: str,
    target_user_id: UUID,
    expected_auth_version: int,
    requester_custodian_id: UUID,
    requester_custodian_generation: int,
    idempotency_key: UUID,
    target_custodian_id: UUID | None = None,
    target_custodian_generation: int | None = None,
    now: datetime | None = None,
) -> PlatformSecurityCase:
    """Open an exact, two-custodian grant or revocation case."""
    if action not in {"grant", "revoke"} or expected_auth_version <= 0:
        raise EmergencySecurityError("invalid_request")
    if (action == "revoke") != (target_custodian_id is not None):
        raise EmergencySecurityError("invalid_request")
    if (action == "revoke") != (target_custodian_generation is not None):
        raise EmergencySecurityError("invalid_request")
    # The request digest already carries the caller's expected version. The
    # authoritative account/version check happens after governance and account
    # locks below; a preliminary ORM read here only introduced lock inversion.
    case_id = uuid4()
    target_payload = {
        "action": action,
        "target_user_id": str(target_user_id),
        "expected_auth_version": expected_auth_version,
        "custodian_id": str(target_custodian_id) if target_custodian_id else None,
        "custodian_generation": target_custodian_generation,
    }
    digest = hashlib.sha256(
        json.dumps(target_payload, sort_keys=True, separators=(",", ":")).encode()
    ).digest()
    requester = authenticate_emergency_custodian(
        custodian_id=requester_custodian_id,
        generation=requester_custodian_generation,
        challenge_case_id=case_id,
        payload_digest=digest,
    )
    recipient = (
        authenticate_emergency_custodian_recipient(
            user_id=target_user_id, challenge_case_id=case_id, payload_digest=digest
        )
        if action == "grant"
        else None
    )
    if requester.user_id == target_user_id:
        raise EmergencySecurityError("target_cannot_request_own_authority")
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    active_ids = set(
        session.exec(
            select(EmergencyCustodian.user_id).where(EmergencyCustodian.state == "active")
        ).all()
    )
    accounts = _locked_accounts(session, active_ids | {requester.user_id, target_user_id})
    if accounts[target_user_id].auth_version != expected_auth_version:
        raise EmergencySecurityError("target_state_changed")
    if any(not _eligible(accounts[user_id]) for user_id in active_ids):
        # A stale active authority is not counted toward quorum.
        active_ids = {user_id for user_id in active_ids if _eligible(accounts[user_id])}
    requester_authority = _identity_authority(session, requester)
    if (
        len(active_ids) < 3
        or requester.user_id not in active_ids
        or requester_authority[0] != "custodian"
        or not _eligible(accounts[requester.user_id])
    ):
        raise EmergencySecurityError("custodian_quorum_unavailable")
    # Capture the default case time only after governance and account locks.
    # Approval resolves the case with PostgreSQL time, so mixing an earlier
    # application-clock timestamp here can violate the database chronology
    # guard after clock skew or a lock wait. Explicit service overrides remain
    # supported for deterministic callers and existing expiry tests.
    instant = now if now is not None else session.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()
    if action == "grant":
        target = accounts[target_user_id]
        if (
            not _eligible(target)
            or target.email_verification_state != EmailVerificationState.VERIFIED
            or target.email_verified_at is None
            or recipient is None
            or recipient.valid_until is None
            or recipient.valid_until <= instant
        ):
            raise EmergencySecurityError("recipient_ineligible")
        if recipient.identity_generation is None:
            raise EmergencySecurityError("recipient_identity_unavailable")
        identity_generation = get_or_create_email_identity(session, target.email).generation
        if identity_generation != recipient.identity_generation:
            raise EmergencySecurityError("recipient_identity_changed")
        if session.exec(
            select(EmergencyCustodian.id).where(
                EmergencyCustodian.user_id == target_user_id,
                EmergencyCustodian.state == "active",
            )
        ).first():
            raise EmergencySecurityError("custodian_already_active")
        case_expiry = min(instant + _CUSTODIAN_CHANGE_PERIOD, recipient.valid_until)
    else:
        target_episode = session.exec(
            select(EmergencyCustodian)
            .where(
                EmergencyCustodian.id == target_custodian_id,
                EmergencyCustodian.generation == target_custodian_generation,
                EmergencyCustodian.user_id == target_user_id,
                EmergencyCustodian.state.in_(("active", "suspended")),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if target_episode is None:
            raise EmergencySecurityError("custodian_unavailable")
        if requester.human_subject_id == target_episode.human_subject_id:
            raise EmergencySecurityError("target_cannot_request_own_authority")
        case_expiry = instant + _CUSTODIAN_CHANGE_PERIOD
    if action == "grant" and requester.human_subject_id == recipient.human_subject_id:
        raise EmergencySecurityError("target_cannot_request_own_authority")
    case = PlatformSecurityCase(
        id=case_id,
        operation_type="custodian_change",
        state="pending",
        requester_user_id=requester.user_id,
        requester_human_subject_id=requester.human_subject_id,
        requester_provider_id=requester.provider_id,
        requester_verification_event_id=requester.verification_event_id,
        requester_assurance=requester.assurance,
        requester_payload_digest=digest,
        requester_operator_episode_id=None,
        requester_operator_generation=None,
        requester_custodian_id=requester_custodian_id,
        requester_custodian_generation=requester_custodian_generation,
        idempotency_key=idempotency_key,
        created_at=instant,
        expires_at=case_expiry,
        safe_metadata={"target_count": 1 if action == "grant" else 0},
    )
    session.add(case)
    session.flush()
    if action == "grant":
        session.add(
            PlatformSecurityCaseTarget(
                case_id=case_id,
                target_user_id=target_user_id,
                expected_auth_version=expected_auth_version,
                target_human_subject_id=recipient.human_subject_id,
                target_provider_id=recipient.provider_id,
                target_verification_event_id=recipient.verification_event_id,
                target_assurance=recipient.assurance,
                target_identity_generation=recipient.identity_generation,
            )
        )
    session.add(
        EmergencyOperationSnapshot(
            case_id=case_id,
            operation_type="custodian_change",
            target_user_id=target_user_id,
            expected_auth_version=expected_auth_version,
            custodian_action=action,
            custodian_id=target_custodian_id,
            custodian_generation=target_custodian_generation,
            payload_digest=digest,
            created_at=instant,
        )
    )
    session.flush()
    return case


def approve_emergency_custodian_change(
    session: Session,
    *,
    case_id: UUID,
    decision: str,
    approver_custodian_id: UUID,
    approver_custodian_generation: int,
) -> PlatformSecurityCase:
    """Apply a pending custodian change under governance-first serialization."""
    if decision not in {"approve", "reject"}:
        raise EmergencySecurityError("invalid_decision")
    with preflight_session(session) as preview:
        case_preview = preview.exec(
            select(
                PlatformSecurityCase.operation_type,
                PlatformSecurityCase.requester_payload_digest,
                PlatformSecurityCase.requester_user_id,
                PlatformSecurityCase.requester_custodian_id,
                PlatformSecurityCase.requester_custodian_generation,
                PlatformSecurityCase.requester_provider_id,
                PlatformSecurityCase.requester_human_subject_id,
            ).where(PlatformSecurityCase.id == case_id)
        ).first()
    if case_preview is None or case_preview[0] != "custodian_change":
        raise EmergencySecurityError("case_unavailable")
    digest = case_preview[1]
    approver = authenticate_emergency_custodian(
        custodian_id=approver_custodian_id,
        generation=approver_custodian_generation,
        challenge_case_id=case_id,
        payload_digest=digest,
    )
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    snapshot = session.exec(
        select(EmergencyOperationSnapshot)
        .where(EmergencyOperationSnapshot.case_id == case_id)
        .execution_options(populate_existing=True)
    ).one()
    target_id = snapshot.target_user_id
    active_rows = session.exec(
        select(EmergencyCustodian)
        .where(EmergencyCustodian.state == "active")
        .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
    ).all()
    lock_ids = {row.user_id for row in active_rows} | {
        target_id,
        case_preview[2],
        approver.user_id,
    }
    accounts = _locked_accounts(session, lock_ids)
    active_rows = session.exec(
        select(EmergencyCustodian)
        .where(EmergencyCustodian.state == "active")
        .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    eligible_humans = {
        row.human_subject_id
        for row in active_rows
        if row.user_id in accounts and _eligible(accounts[row.user_id])
    }
    if len(eligible_humans) < 3:
        raise EmergencySecurityError("custodian_quorum_unavailable")
    requester_episode = session.exec(
        select(EmergencyCustodian)
        .where(
            EmergencyCustodian.id == case_preview[3],
            EmergencyCustodian.generation == case_preview[4],
            EmergencyCustodian.user_id == case_preview[2],
            EmergencyCustodian.state == "active",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    approver_episode = session.exec(
        select(EmergencyCustodian)
        .where(
            EmergencyCustodian.id == approver_custodian_id,
            EmergencyCustodian.generation == approver_custodian_generation,
            EmergencyCustodian.user_id == approver.user_id,
            EmergencyCustodian.state == "active",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if (
        requester_episode is None
        or approver_episode is None
        or requester_episode.provider_id != case_preview[5]
        or requester_episode.human_subject_id != case_preview[6]
        or approver_episode.provider_id != approver.provider_id
        or approver_episode.human_subject_id != approver.human_subject_id
        or approver.human_subject_id != approver_episode.human_subject_id
        or accounts[approver.user_id].security_held_at is not None
        or accounts[approver.user_id].is_active is not True
        or approver.user_id == target_id
        or case_preview[2] == target_id
        or approver.human_subject_id == case_preview[6]
        or case_preview[6] not in eligible_humans
        or not _eligible(accounts[approver.user_id])
    ):
        raise EmergencySecurityError("independent_custodian_required")
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()
    if (
        case.operation_type != case_preview[0]
        or case.requester_payload_digest != case_preview[1]
        or case.requester_user_id != case_preview[2]
        or case.requester_custodian_id != case_preview[3]
        or case.requester_custodian_generation != case_preview[4]
        or case.requester_provider_id != case_preview[5]
        or case.requester_human_subject_id != case_preview[6]
    ):
        raise EmergencySecurityError("case_changed")
    if case.state != "pending":
        raise EmergencySecurityError("case_not_pending")
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if now >= case.expires_at:
        raise EmergencySecurityError("case_expired")
    target = accounts[target_id]
    snapshot = session.exec(
        select(EmergencyOperationSnapshot)
        .where(EmergencyOperationSnapshot.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()
    target_proof = None
    if snapshot.custodian_action == "grant":
        target_proof = session.exec(
            select(PlatformSecurityCaseTarget)
            .where(PlatformSecurityCaseTarget.case_id == case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).one()
    if target.auth_version != snapshot.expected_auth_version:
        raise EmergencySecurityError("target_state_changed")
    if decision == "approve":
        if snapshot.custodian_action == "grant":
            assert target_proof is not None
            identity_generation = get_or_create_email_identity(session, target.email).generation
            if (
                not _eligible(target)
                or target.email_verification_state != EmailVerificationState.VERIFIED
                or target.email_verified_at is None
                or target_proof.target_identity_generation != identity_generation
                or now >= case.expires_at
                or target_proof.target_human_subject_id == approver.human_subject_id
                or target_proof.target_human_subject_id == case.requester_human_subject_id
            ):
                raise EmergencySecurityError("recipient_proof_stale")
            if session.exec(
                select(EmergencyCustodian.id).where(
                    EmergencyCustodian.user_id == target_id,
                    EmergencyCustodian.state == "active",
                )
            ).first():
                raise EmergencySecurityError("custodian_already_active")
        else:
            episode = session.exec(
                select(EmergencyCustodian)
                .where(
                    EmergencyCustodian.id == snapshot.custodian_id,
                    EmergencyCustodian.generation == snapshot.custodian_generation,
                    EmergencyCustodian.user_id == target_id,
                    EmergencyCustodian.state.in_(("active", "suspended")),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            ).first()
            if episode is not None and approver.human_subject_id == episode.human_subject_id:
                raise EmergencySecurityError("target_cannot_approve_own_authority_change")
            remaining = eligible_humans - (
                {episode.human_subject_id}
                if episode is not None
                and episode.state == "active"
                and _eligible(accounts[target_id])
                else set()
            )
            if episode is None:
                raise EmergencySecurityError("custodian_state_changed")
            if len(remaining) < 3:
                raise EmergencySecurityError("minimum_custodians_required")
    approval = PlatformSecurityApproval(
        id=uuid4(),
        case_id=case_id,
        approver_user_id=approver.user_id,
        approver_human_subject_id=approver.human_subject_id,
        provider_id=approver.provider_id,
        operator_episode_id=None,
        operator_generation=None,
        custodian_id=approver_episode.id,
        custodian_generation=approver_episode.generation,
        verification_event_id=approver.verification_event_id,
        assurance=approver.assurance,
        decision=decision,
        payload_digest=digest,
        authenticated_at=approver.authenticated_at,
        created_at=now,
    )
    session.add(approval)
    case.state = "completed" if decision == "approve" else "rejected"
    case.resolved_at = now
    session.flush()
    if decision == "approve":
        if snapshot.custodian_action == "grant":
            generation = (
                session.exec(
                    select(func.max(EmergencyCustodian.generation)).where(
                        EmergencyCustodian.user_id == target_id
                    )
                ).one()
                or 0
            )
            episode = EmergencyCustodian(
                id=uuid4(),
                user_id=target_id,
                provider_id=target_proof.target_provider_id,
                human_subject_id=target_proof.target_human_subject_id,
                generation=generation + 1,
                state="active",
                grant_case_id=case_id,
                created_at=now,
            )
            session.add(episode)
            audit_type = PlatformAuditType.CUSTODIAN_GRANTED
        else:
            episode = session.exec(
                select(EmergencyCustodian)
                .where(
                    EmergencyCustodian.id == snapshot.custodian_id,
                    EmergencyCustodian.generation == snapshot.custodian_generation,
                    EmergencyCustodian.user_id == target_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            ).one()
            episode.state = "revoked"
            episode.revoked_at = now
            episode.revoke_case_id = case_id
            audit_type = PlatformAuditType.CUSTODIAN_REVOKED
            session.add(episode)
        append_platform_security_event(
            session,
            event_type=audit_type,
            actor_kind="custodian",
            actor_user_id=case.requester_user_id,
            actor_operator_episode_id=None,
            actor_operator_generation=None,
            actor_custodian_id=case.requester_custodian_id,
            actor_custodian_generation=case.requester_custodian_generation,
            actor_human_subject_id=case.requester_human_subject_id,
            actor_provider_id=case.requester_provider_id,
            actor_verification_event_id=case.requester_verification_event_id,
            subject_user_id=target_id,
            project_id=None,
            correlation_id=case_id,
            case_id=case_id,
            approver_user_id=approver.user_id,
            approver_operator_episode_id=None,
            approver_operator_generation=None,
            approver_custodian_id=approver_episode.id,
            approver_custodian_generation=approver_episode.generation,
            approver_human_subject_id=approver.human_subject_id,
            approver_provider_id=approver.provider_id,
            approver_verification_event_id=approver.verification_event_id,
            metadata={
                "operation_type": "custodian_change",
                "target_user_id": target_id,
                "generation": episode.generation,
            },
        )
    else:
        append_platform_security_event(
            session,
            event_type=PlatformAuditType.CASE_REJECTED,
            actor_kind="custodian",
            actor_user_id=case.requester_user_id,
            actor_operator_episode_id=None,
            actor_operator_generation=None,
            actor_custodian_id=case.requester_custodian_id,
            actor_custodian_generation=case.requester_custodian_generation,
            actor_human_subject_id=case.requester_human_subject_id,
            actor_provider_id=case.requester_provider_id,
            actor_verification_event_id=case.requester_verification_event_id,
            subject_user_id=target_id,
            project_id=None,
            correlation_id=case_id,
            case_id=case_id,
            approver_user_id=approver.user_id,
            approver_operator_episode_id=None,
            approver_operator_generation=None,
            approver_custodian_id=approver_episode.id,
            approver_custodian_generation=approver_episode.generation,
            approver_human_subject_id=approver.human_subject_id,
            approver_provider_id=approver.provider_id,
            approver_verification_event_id=approver.verification_event_id,
            metadata={"operation_type": "custodian_change", "case_state": "rejected"},
        )
    session.flush()
    return case


def _restoration_digest(
    case_id: UUID,
    hold_id: UUID,
    target_user_id: UUID,
    auth_version: int,
    identity_id: UUID,
    identity_generation: int,
    idempotency_key: UUID,
) -> bytes:
    payload = {
        "operation": "account_restoration",
        "case_id": str(case_id),
        "hold_id": str(hold_id),
        "target_user_id": str(target_user_id),
        "expected_auth_version": auth_version,
        "identity_id": str(identity_id),
        "identity_generation": identity_generation,
        "idempotency_key": str(idempotency_key),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def _active_custodian_user_ids(session: Session) -> set[UUID]:
    return set(
        session.exec(
            select(EmergencyCustodian.user_id).where(EmergencyCustodian.state == "active")
        ).all()
    )


def _require_custodian_quorum(session: Session, accounts: dict[UUID, User]) -> set[UUID]:
    rows = session.exec(
        select(EmergencyCustodian)
        .where(EmergencyCustodian.state == "active")
        .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    humans = {
        row.human_subject_id
        for row in rows
        if row.user_id in accounts and _eligible(accounts[row.user_id])
    }
    if len(humans) < 3:
        raise EmergencySecurityError("custodian_quorum_unavailable")
    return {
        row.user_id for row in rows if row.user_id in accounts and _eligible(accounts[row.user_id])
    }


def _lock_case_authority(
    session: Session,
    *,
    user_id: UUID,
    operator_id: UUID | None,
    operator_generation: int | None,
    custodian_id: UUID | None,
    custodian_generation: int | None,
    provider_id: UUID,
    human_subject_id: UUID,
) -> tuple[str, UUID, int] | None:
    if operator_id is not None and operator_generation is not None:
        row = session.exec(
            select(PlatformSecurityOperator)
            .where(
                PlatformSecurityOperator.id == operator_id,
                PlatformSecurityOperator.generation == operator_generation,
                PlatformSecurityOperator.user_id == user_id,
                PlatformSecurityOperator.provider_id == provider_id,
                PlatformSecurityOperator.human_subject_id == human_subject_id,
                PlatformSecurityOperator.revoked_at.is_(None),
                PlatformSecurityOperator.suspended_at.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        return ("operator", row.id, row.generation) if row is not None else None
    if custodian_id is not None and custodian_generation is not None:
        row = session.exec(
            select(EmergencyCustodian)
            .where(
                EmergencyCustodian.id == custodian_id,
                EmergencyCustodian.generation == custodian_generation,
                EmergencyCustodian.user_id == user_id,
                EmergencyCustodian.provider_id == provider_id,
                EmergencyCustodian.human_subject_id == human_subject_id,
                EmergencyCustodian.state == "active",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        return ("custodian", row.id, row.generation) if row is not None else None
    return None


def _case_requester_authority(
    session: Session, case: PlatformSecurityCase
) -> tuple[str, UUID, int] | None:
    return _lock_case_authority(
        session,
        user_id=case.requester_user_id,
        operator_id=case.requester_operator_episode_id,
        operator_generation=case.requester_operator_generation,
        custodian_id=case.requester_custodian_id,
        custodian_generation=case.requester_custodian_generation,
        provider_id=case.requester_provider_id,
        human_subject_id=case.requester_human_subject_id,
    )


def _restoration_snapshot(session: Session, case_id: UUID) -> EmergencyOperationSnapshot:
    snapshot = session.exec(
        select(EmergencyOperationSnapshot)
        .where(
            EmergencyOperationSnapshot.case_id == case_id,
            EmergencyOperationSnapshot.operation_type == "account_restoration",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if snapshot is None:
        raise EmergencySecurityError("restoration_case_unavailable")
    return snapshot


def request_emergency_restoration(
    session: Session,
    *,
    hold_id: UUID,
    idempotency_key: UUID,
    requester_operator_episode_id: UUID | None = None,
    requester_operator_generation: int | None = None,
    requester_custodian_id: UUID | None = None,
    requester_custodian_generation: int | None = None,
) -> PlatformSecurityCase:
    """Create a case only after an independent verifier clears identity and incident."""
    operator_pair = (
        requester_operator_episode_id is not None and requester_operator_generation is not None
    )
    custodian_pair = (
        requester_custodian_id is not None and requester_custodian_generation is not None
    )
    if (
        operator_pair == custodian_pair
        or (requester_operator_episode_id is None) != (requester_operator_generation is None)
        or (requester_custodian_id is None) != (requester_custodian_generation is None)
    ):
        raise EmergencySecurityError("invalid_request")

    with preflight_session(session) as preflight:
        preview = preflight.exec(
            select(
                AccountSecurityHold.user_id,
                AccountSecurityHold.hold_case_id,
                AccountSecurityHold.held_auth_version,
                AccountSecurityHold.hold_generation,
                AccountSecurityHold.review_status,
                AccountSecurityHold.released_at,
                User.email,
                User.membership_epoch,
            )
            .join(User, User.id == AccountSecurityHold.user_id)
            .where(AccountSecurityHold.id == hold_id)
        ).one_or_none()
    if preview is None:
        raise EmergencySecurityError("hold_unavailable")
    (
        target_id,
        hold_case_id,
        auth_version,
        hold_generation,
        review_status,
        released_at,
        email,
        epoch,
    ) = preview
    if released_at is not None or review_status != "confirmed":
        raise EmergencySecurityError("hold_not_restoration_eligible")
    key_version, identity_key = _configured_hmac_key(
        "account_identity_hmac_key", "account_identity_hmac_key_version"
    )
    identity_digest = email_identity_digest(email, identity_key)
    with preflight_session(session) as preflight:
        identity_preview = preflight.exec(
            select(EmailIdentityGeneration.id, EmailIdentityGeneration.generation).where(
                EmailIdentityGeneration.key_version == key_version,
                EmailIdentityGeneration.identifier_digest == identity_digest,
            )
        ).one_or_none()
    if identity_preview is None:
        raise EmergencySecurityError("restoration_delivery_identity_unavailable")
    identity_id, identity_generation = identity_preview

    case_id = uuid4()
    digest = _restoration_digest(
        case_id,
        hold_id,
        target_id,
        auth_version,
        identity_id,
        identity_generation,
        idempotency_key,
    )
    if operator_pair:
        actor = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    else:
        actor = authenticate_emergency_custodian(
            custodian_id=requester_custodian_id,
            generation=requester_custodian_generation,
            challenge_case_id=case_id,
            payload_digest=digest,
        )
    try:
        identity_evidence, clearance_evidence = verify_emergency_restoration_evidence(
            case_id=case_id,
            hold_id=hold_id,
            target_user_id=target_id,
            expected_auth_version=auth_version,
            identity_id=identity_id,
            identity_generation=identity_generation,
            delivery_identity=canonical_email(email),
        )
    except Exception as exc:
        if isinstance(exc, (EmergencySecurityError,)):
            raise
        raise EmergencySecurityError("restoration_verification_unavailable") from None
    if (
        canonical_email(identity_evidence.delivery_identity) != canonical_email(email)
        or identity_evidence.human_subject_id == actor.human_subject_id
    ):
        raise EmergencySecurityError("restoration_identity_mismatch")

    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    custodian_ids = _active_custodian_user_ids(session)
    accounts = _locked_accounts(session, custodian_ids | {actor.user_id, target_id})
    if (
        not _eligible(accounts[actor.user_id])
        or accounts[target_id].auth_version != auth_version
        or accounts[target_id].membership_epoch != epoch
        or accounts[target_id].security_held_at is None
    ):
        raise EmergencySecurityError("restoration_snapshot_stale")
    _require_custodian_quorum(session, accounts)
    actor_authority = _identity_authority(session, actor)
    if actor_authority[1] != (requester_operator_episode_id or requester_custodian_id):
        raise EmergencySecurityError("requester_authority_stale")
    hold = session.exec(
        select(AccountSecurityHold)
        .where(AccountSecurityHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if (
        hold is None
        or hold.user_id != target_id
        or hold.hold_case_id != hold_case_id
        or hold.held_auth_version != auth_version
        or hold.hold_generation != hold_generation
        or hold.released_at is not None
        or hold.review_status != "confirmed"
    ):
        raise EmergencySecurityError("hold_not_restoration_eligible")
    hold_case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == hold_case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if hold_case is None or hold_case.state != "completed":
        raise EmergencySecurityError("hold_review_incomplete")
    if (
        session.exec(
            select(EmergencyOperationSnapshot.case_id).where(
                EmergencyOperationSnapshot.operation_type == "account_restoration",
                EmergencyOperationSnapshot.hold_id == hold_id,
            )
        ).first()
        is not None
    ):
        raise EmergencySecurityError("restoration_already_requested")
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        identity is None
        or identity.generation != identity_generation
        or identity.key_version != key_version
        or identity.identifier_digest != identity_digest
        or identity_evidence.valid_until <= now
        or clearance_evidence.valid_until <= now
        or clearance_evidence.authorized_at > now
        or identity_evidence.verified_at > now
    ):
        raise EmergencySecurityError("restoration_evidence_stale")
    case_expiry = min(
        now + _CASE_PERIOD, identity_evidence.valid_until, clearance_evidence.valid_until
    )
    if case_expiry <= now:
        raise EmergencySecurityError("restoration_evidence_expired")
    case = PlatformSecurityCase(
        id=case_id,
        operation_type="account_restoration",
        state="pending",
        requester_user_id=actor.user_id,
        requester_human_subject_id=actor.human_subject_id,
        requester_provider_id=actor.provider_id,
        requester_verification_event_id=actor.verification_event_id,
        requester_assurance=actor.assurance,
        requester_payload_digest=digest,
        requester_operator_episode_id=actor_authority[1]
        if actor_authority[0] == "operator"
        else None,
        requester_operator_generation=actor_authority[2]
        if actor_authority[0] == "operator"
        else None,
        requester_custodian_id=actor_authority[1] if actor_authority[0] == "custodian" else None,
        requester_custodian_generation=actor_authority[2]
        if actor_authority[0] == "custodian"
        else None,
        idempotency_key=idempotency_key,
        created_at=now,
        expires_at=case_expiry,
        safe_metadata={"target_count": 1},
    )
    session.add(case)
    session.flush()
    session.add(
        PlatformSecurityCaseTarget(
            case_id=case_id,
            target_user_id=target_id,
            expected_auth_version=auth_version,
            target_human_subject_id=identity_evidence.human_subject_id,
            target_provider_id=identity_evidence.provider_id,
            target_verification_event_id=identity_evidence.verification_event_id,
            target_assurance=identity_evidence.assurance,
            target_identity_generation=identity_generation,
        )
    )
    session.add(
        EmergencyOperationSnapshot(
            case_id=case_id,
            operation_type="account_restoration",
            target_user_id=target_id,
            expected_auth_version=auth_version,
            hold_id=hold_id,
            payload_digest=digest,
            created_at=now,
        )
    )
    session.add(
        EmergencyIdentityClearance(
            case_id=case_id,
            hold_id=hold_id,
            target_user_id=target_id,
            expected_auth_version=auth_version,
            human_subject_id=identity_evidence.human_subject_id,
            provider_id=identity_evidence.provider_id,
            verification_event_id=identity_evidence.verification_event_id,
            assurance=identity_evidence.assurance,
            identity_id=identity_id,
            identity_generation=identity_generation,
            clearance_provider_id=clearance_evidence.clearance_provider_id,
            clearance_event_id=clearance_evidence.clearance_event_id,
            assertion_digest=hashlib.sha256(
                identity_evidence.assertion_digest + clearance_evidence.assertion_digest
            ).digest(),
            verified_at=identity_evidence.verified_at,
            expires_at=min(identity_evidence.valid_until, clearance_evidence.valid_until),
        )
    )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.ACCOUNT_RESTORATION_REQUESTED,
        **_actor_fields(actor, actor_authority[0], actor_authority[1], actor_authority[2]),
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=None,
        approver_custodian_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={
            "operation_type": "account_restoration",
            "target_user_id": target_id,
            "hold_id": hold_id,
            "expected_auth_version": auth_version,
        },
    )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.ACCOUNT_RESTORATION_IDENTITY_VERIFIED,
        actor_kind="system",
        actor_user_id=None,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_custodian_id=None,
        actor_custodian_generation=None,
        actor_human_subject_id=None,
        actor_provider_id=None,
        actor_verification_event_id=None,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=None,
        approver_custodian_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={
            "operation_type": "account_restoration",
            "target_user_id": target_id,
            "identity_generation": identity_generation,
            "provider_id": identity_evidence.provider_id,
            "verification_event_id": identity_evidence.verification_event_id,
        },
    )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.ACCOUNT_RESTORATION_CLEARANCE_GRANTED,
        actor_kind="system",
        actor_user_id=None,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_custodian_id=None,
        actor_custodian_generation=None,
        actor_human_subject_id=None,
        actor_provider_id=None,
        actor_verification_event_id=None,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=None,
        approver_custodian_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={
            "operation_type": "account_restoration",
            "target_user_id": target_id,
            "provider_id": clearance_evidence.clearance_provider_id,
            "clearance_event_id": clearance_evidence.clearance_event_id,
        },
    )
    return case


def approve_emergency_restoration(
    session: Session,
    *,
    case_id: UUID,
    decision: str,
    approver_operator_episode_id: UUID | None = None,
    approver_operator_generation: int | None = None,
    approver_custodian_id: UUID | None = None,
    approver_custodian_generation: int | None = None,
) -> PlatformSecurityCase:
    """Record a separate independent decision; approval never releases the hold."""
    if decision not in {"approve", "reject"}:
        raise EmergencySecurityError("invalid_restoration_decision")
    operator_pair = (
        approver_operator_episode_id is not None and approver_operator_generation is not None
    )
    custodian_pair = approver_custodian_id is not None and approver_custodian_generation is not None
    if (
        operator_pair == custodian_pair
        or (approver_operator_episode_id is None) != (approver_operator_generation is None)
        or (approver_custodian_id is None) != (approver_custodian_generation is None)
    ):
        raise EmergencySecurityError("invalid_request")
    with preflight_session(session) as preflight:
        preview = preflight.exec(
            select(PlatformSecurityCase.requester_payload_digest).where(
                PlatformSecurityCase.id == case_id,
                PlatformSecurityCase.operation_type == "account_restoration",
            )
        ).one_or_none()
    if preview is None:
        raise EmergencySecurityError("restoration_case_unavailable")
    payload_digest = preview
    if operator_pair:
        approver = authenticate_host_operator(
            challenge_case_id=case_id, payload_digest=payload_digest
        )
    else:
        approver = authenticate_emergency_custodian(
            custodian_id=approver_custodian_id,
            generation=approver_custodian_generation,
            challenge_case_id=case_id,
            payload_digest=payload_digest,
        )
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    snapshot_preview = session.exec(
        select(EmergencyOperationSnapshot.target_user_id).where(
            EmergencyOperationSnapshot.case_id == case_id,
            EmergencyOperationSnapshot.operation_type == "account_restoration",
        )
    ).one_or_none()
    case_preview = session.get(PlatformSecurityCase, case_id)
    if snapshot_preview is None or case_preview is None:
        raise EmergencySecurityError("restoration_case_unavailable")
    target_id = snapshot_preview
    custodian_ids = _active_custodian_user_ids(session)
    accounts = _locked_accounts(
        session, custodian_ids | {target_id, case_preview.requester_user_id, approver.user_id}
    )
    eligible_custodians = _require_custodian_quorum(session, accounts)
    requester_authority = _case_requester_authority(session, case_preview)
    approver_authority = _identity_authority(session, approver)
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    snapshot = _restoration_snapshot(session, case_id)
    hold = session.exec(
        select(AccountSecurityHold)
        .where(AccountSecurityHold.id == snapshot.hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    clearance = session.exec(
        select(EmergencyIdentityClearance)
        .where(EmergencyIdentityClearance.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if case is None or hold is None or clearance is None or case.state != "pending":
        raise EmergencySecurityError("restoration_case_unavailable")
    if (
        session.exec(
            select(PlatformSecurityApproval.id).where(PlatformSecurityApproval.case_id == case_id)
        ).first()
        is not None
    ):
        raise EmergencySecurityError("restoration_approval_already_recorded")
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        now >= case.expires_at
        or now >= clearance.expires_at
        or hold.released_at is not None
        or hold.held_auth_version != snapshot.expected_auth_version
        or accounts[target_id].auth_version != snapshot.expected_auth_version
        or accounts[target_id].security_held_at is None
        or not _eligible(accounts[approver.user_id])
        or not _eligible(accounts[case.requester_user_id])
        or requester_authority is None
        or approver_authority[1] == requester_authority[1]
        or approver.human_subject_id == case.requester_human_subject_id
        or approver.human_subject_id == clearance.human_subject_id
        or approver.user_id == target_id
        or case.requester_user_id == target_id
        or (approver_authority[0] == "custodian" and approver.user_id not in eligible_custodians)
    ):
        raise EmergencySecurityError("restoration_approval_ineligible")
    approval = PlatformSecurityApproval(
        case_id=case_id,
        approver_user_id=approver.user_id,
        approver_human_subject_id=approver.human_subject_id,
        provider_id=approver.provider_id,
        operator_episode_id=approver_authority[1] if approver_authority[0] == "operator" else None,
        operator_generation=approver_authority[2] if approver_authority[0] == "operator" else None,
        custodian_id=approver_authority[1] if approver_authority[0] == "custodian" else None,
        custodian_generation=approver_authority[2]
        if approver_authority[0] == "custodian"
        else None,
        verification_event_id=approver.verification_event_id,
        assurance=approver.assurance,
        decision=decision,
        payload_digest=case.requester_payload_digest,
        authenticated_at=approver.authenticated_at,
        created_at=now,
    )
    session.add(approval)
    if decision in {"approve", "reject"}:
        case.state = "approved" if decision == "approve" else "rejected"
        case.resolved_at = now
        session.add(case)
    event_type = (
        PlatformAuditType.CASE_APPROVAL_RECORDED
        if decision == "approve"
        else PlatformAuditType.CASE_REJECTED
    )
    requester_kind = "custodian" if case.requester_custodian_id is not None else "operator"
    append_platform_security_event(
        session,
        event_type=event_type,
        actor_kind=requester_kind,
        actor_user_id=case.requester_user_id,
        actor_operator_episode_id=case.requester_operator_episode_id,
        actor_operator_generation=case.requester_operator_generation,
        actor_custodian_id=case.requester_custodian_id,
        actor_custodian_generation=case.requester_custodian_generation,
        actor_human_subject_id=case.requester_human_subject_id,
        actor_provider_id=case.requester_provider_id,
        actor_verification_event_id=case.requester_verification_event_id,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=approver.user_id,
        approver_operator_episode_id=approver_authority[1]
        if approver_authority[0] == "operator"
        else None,
        approver_operator_generation=approver_authority[2]
        if approver_authority[0] == "operator"
        else None,
        approver_custodian_id=approver_authority[1]
        if approver_authority[0] == "custodian"
        else None,
        approver_custodian_generation=approver_authority[2]
        if approver_authority[0] == "custodian"
        else None,
        approver_human_subject_id=approver.human_subject_id,
        approver_provider_id=approver.provider_id,
        approver_verification_event_id=approver.verification_event_id,
        metadata={
            "operation_type": "account_restoration",
            **(
                {"decision": "approve", "case_state": "approved"}
                if decision == "approve"
                else {"case_state": "rejected"}
            ),
        },
    )
    session.flush()
    return case


def issue_emergency_restoration_challenge(session: Session, *, case_id: UUID) -> UUID:
    """Issue one approved 15-minute restoration token through the shared budget."""
    with preflight_session(session) as preflight:
        preview = preflight.exec(
            select(
                EmergencyOperationSnapshot.target_user_id,
                EmergencyOperationSnapshot.hold_id,
            ).where(
                EmergencyOperationSnapshot.case_id == case_id,
                EmergencyOperationSnapshot.operation_type == "account_restoration",
            )
        ).one_or_none()
        case_preview = preflight.exec(
            select(PlatformSecurityCase.requester_user_id).where(
                PlatformSecurityCase.id == case_id
            )
        ).one_or_none()
        approval_preview = preflight.exec(
            select(PlatformSecurityApproval.approver_user_id).where(
                PlatformSecurityApproval.case_id == case_id,
                PlatformSecurityApproval.decision == "approve",
            )
        ).one_or_none()
    if preview is None or case_preview is None or approval_preview is None:
        raise EmergencySecurityError("restoration_approval_required")
    target_id, hold_id = preview
    approver_user_id = approval_preview

    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    case_preview = session.get(PlatformSecurityCase, case_id)
    if case_preview is None:
        raise EmergencySecurityError("restoration_case_unavailable")
    custodian_ids = _active_custodian_user_ids(session)
    accounts = _locked_accounts(
        session, custodian_ids | {target_id, case_preview.requester_user_id, approver_user_id}
    )
    eligible_custodians = _require_custodian_quorum(session, accounts)
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if case is None or case.state != "approved":
        raise EmergencySecurityError("restoration_case_unavailable")
    snapshot = _restoration_snapshot(session, case_id)
    approval = session.exec(
        select(PlatformSecurityApproval)
        .where(PlatformSecurityApproval.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    clearance = session.exec(
        select(EmergencyIdentityClearance)
        .where(EmergencyIdentityClearance.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    hold = session.exec(
        select(AccountSecurityHold)
        .where(AccountSecurityHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if approval is None or approval.decision != "approve" or clearance is None or hold is None:
        raise EmergencySecurityError("restoration_approval_required")
    if (
        session.exec(
            select(EmergencyRestorationChallenge.id).where(
                EmergencyRestorationChallenge.case_id == case_id
            )
        ).first()
        is not None
    ):
        raise EmergencySecurityError("restoration_challenge_already_issued")
    approver_authority = _lock_case_authority(
        session,
        user_id=approval.approver_user_id,
        operator_id=approval.operator_episode_id,
        operator_generation=approval.operator_generation,
        custodian_id=approval.custodian_id,
        custodian_generation=approval.custodian_generation,
        provider_id=approval.provider_id,
        human_subject_id=approval.approver_human_subject_id,
    )
    requester_authority = _case_requester_authority(session, case)
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if (
        approver_authority is None
        or requester_authority is None
        or not _eligible(accounts[approval.approver_user_id])
        or not _eligible(accounts[case.requester_user_id])
        or (
            approver_authority[0] == "custodian"
            and approval.approver_user_id not in eligible_custodians
        )
        or case.expires_at <= now
        or clearance.expires_at <= now
        or hold.released_at is not None
        or hold.held_auth_version != snapshot.expected_auth_version
        or accounts[target_id].auth_version != snapshot.expected_auth_version
        or accounts[target_id].security_held_at is None
    ):
        raise EmergencySecurityError("restoration_approval_stale")
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == clearance.identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    version, identity_key = _configured_hmac_key(
        "account_identity_hmac_key", "account_identity_hmac_key_version"
    )
    if (
        identity is None
        or identity.generation != clearance.identity_generation
        or identity.key_version != version
        or identity.identifier_digest
        != email_identity_digest(accounts[target_id].email, identity_key)
    ):
        raise EmergencySecurityError("restoration_delivery_identity_stale")
    recipient = canonical_email(accounts[target_id].email)
    if not admit_recipient_issuance(session, recipient, now):
        raise EmergencySecurityError("restoration_issuance_rate_limited")
    raw_token, digest = generate_token()
    expires_at = token_expiry(now)
    token = AccountRecoveryToken(
        user_id=target_id,
        email_identity_id=identity.id,
        recipient_generation=identity.generation,
        issued_auth_version=accounts[target_id].auth_version,
        purpose=AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION,
        token_digest=digest,
        created_at=now,
        expires_at=expires_at,
    )
    session.add(token)
    session.flush()
    encrypt_delivery(session, token, recipient, raw_token)
    challenge = EmergencyRestorationChallenge(
        token_id=token.id,
        target_user_id=target_id,
        hold_id=hold.id,
        hold_case_id=hold.hold_case_id,
        case_id=case_id,
        token_purpose=AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION.value,
        identity_id=identity.id,
        clearance_id=clearance.id,
        approval_id=approval.id,
        hold_generation=hold.hold_generation,
        identity_generation=clearance.identity_generation,
        expected_auth_version=accounts[target_id].auth_version,
        approved_by_authority_generation=approver_authority[2],
        approver_user_id=approval.approver_user_id,
        approver_operator_episode_id=approval.operator_episode_id,
        approver_custodian_id=approval.custodian_id,
    )
    session.add(challenge)
    append_account_security_event(
        session,
        event_type=AccountAuditType.RECOVERY_TOKEN_ISSUED,
        subject_user_id=target_id,
        actor_user_id=approval.approver_user_id,
        correlation_id=case_id,
        metadata={
            "purpose": AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION.value,
            "identity_generation": identity.generation,
        },
    )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.ACCOUNT_RESTORATION_CHALLENGE_ISSUED,
        actor_kind="system",
        actor_user_id=None,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_custodian_id=None,
        actor_custodian_generation=None,
        actor_human_subject_id=None,
        actor_provider_id=None,
        actor_verification_event_id=None,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=approval.approver_user_id,
        approver_operator_episode_id=approval.operator_episode_id,
        approver_operator_generation=approval.operator_generation,
        approver_custodian_id=approval.custodian_id,
        approver_custodian_generation=approval.custodian_generation,
        approver_human_subject_id=approval.approver_human_subject_id,
        approver_provider_id=approval.provider_id,
        approver_verification_event_id=approval.verification_event_id,
        metadata={
            "operation_type": "account_restoration",
            "target_user_id": target_id,
            "purpose": AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION.value,
            "identity_generation": identity.generation,
        },
    )
    session.flush()
    return challenge.id


def _base_state_matches(account: User, prior_state: str) -> bool:
    verified = account.email_verification_state == EmailVerificationState.VERIFIED
    if verified != (account.email_verified_at is not None):
        return False
    if prior_state in {
        "active_verified",
        "active_legacy_unverified",
        "pending_claim",
        "manual_review_required",
    }:
        if not account.is_active or account.deactivated_at is not None:
            return False
        return {
            "active_verified": verified,
            "active_legacy_unverified": account.email_verification_state
            == EmailVerificationState.LEGACY_UNVERIFIED,
            "pending_claim": account.email_verification_state
            == EmailVerificationState.PENDING_CLAIM,
            "manual_review_required": account.email_verification_state
            == EmailVerificationState.MANUAL_REVIEW_REQUIRED,
        }.get(prior_state, False)
    if prior_state.startswith("deactivated_"):
        if account.is_active or account.deactivated_at is None:
            return False
        return {
            "deactivated_verified": verified,
            "deactivated_legacy_unverified": account.email_verification_state
            == EmailVerificationState.LEGACY_UNVERIFIED,
        }.get(prior_state, False)
    return False


def redeem_emergency_restoration(
    session: Session, *, raw_token: str, new_password_hash: str
) -> None:
    """Atomically establish a fresh password and release only the approved hold."""
    from backend.app.account_tokens import digest_token

    try:
        digest = digest_token(raw_token)
    except (ValueError, UnicodeError):
        raise EmergencySecurityError("restoration_token_invalid") from None
    with preflight_session(session) as preflight:
        preview = preflight.exec(
            select(EmergencyRestorationChallenge.id, EmergencyRestorationChallenge.case_id)
            .join(
                AccountRecoveryToken,
                AccountRecoveryToken.id == EmergencyRestorationChallenge.token_id,
            )
            .where(AccountRecoveryToken.token_digest == digest)
        ).one_or_none()
    if preview is None:
        raise EmergencySecurityError("restoration_token_invalid")
    challenge_id, case_id = preview
    with preflight_session(session) as preflight:
        requester_user_id = preflight.exec(
            select(PlatformSecurityCase.requester_user_id).where(
                PlatformSecurityCase.id == case_id
            )
        ).one_or_none()
    if requester_user_id is None:
        raise EmergencySecurityError("restoration_token_invalid")
    session.execute(text("SET LOCAL lock_timeout = '3s'"))
    session.execute(text("SET LOCAL statement_timeout = '15s'"))
    _governance(session)
    _v4_prepared(session)
    case_preview = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .execution_options(populate_existing=True)
    ).first()
    if case_preview is None:
        raise EmergencySecurityError("restoration_token_invalid")
    challenge_preview = session.exec(
        select(
            EmergencyRestorationChallenge.target_user_id,
            EmergencyRestorationChallenge.approver_user_id,
        ).where(EmergencyRestorationChallenge.id == challenge_id)
    ).one_or_none()
    if challenge_preview is None:
        raise EmergencySecurityError("restoration_token_invalid")
    target_id, approver_user_id = challenge_preview
    custodian_ids = _active_custodian_user_ids(session)
    accounts = _locked_accounts(
        session, custodian_ids | {target_id, requester_user_id, approver_user_id}
    )
    eligible_custodians = _require_custodian_quorum(session, accounts)
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if case is None or case.operation_type != "account_restoration" or case.state != "approved":
        raise EmergencySecurityError("restoration_token_invalid")
    snapshot = _restoration_snapshot(session, case_id)
    hold = session.exec(
        select(AccountSecurityHold)
        .where(AccountSecurityHold.id == snapshot.hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    clearance = session.exec(
        select(EmergencyIdentityClearance)
        .where(EmergencyIdentityClearance.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    approval = session.exec(
        select(PlatformSecurityApproval)
        .where(PlatformSecurityApproval.case_id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    challenge = session.exec(
        select(EmergencyRestorationChallenge)
        .where(EmergencyRestorationChallenge.id == challenge_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    requester_authority = _case_requester_authority(session, case)
    approver_authority = (
        _lock_case_authority(
            session,
            user_id=approval.approver_user_id,
            operator_id=approval.operator_episode_id,
            operator_generation=approval.operator_generation,
            custodian_id=approval.custodian_id,
            custodian_generation=approval.custodian_generation,
            provider_id=approval.provider_id,
            human_subject_id=approval.approver_human_subject_id,
        )
        if approval is not None
        else None
    )
    if hold is None or clearance is None or approval is None or challenge is None:
        raise EmergencySecurityError("restoration_token_invalid")
    if (
        approval.decision != "approve"
        or requester_authority is None
        or approver_authority is None
        or (
            approver_authority[0] == "custodian"
            and approval.approver_user_id not in eligible_custodians
        )
        or not _eligible(accounts[case.requester_user_id])
        or not _eligible(accounts[approval.approver_user_id])
        or approval.approver_human_subject_id == case.requester_human_subject_id
        or approval.approver_human_subject_id == clearance.human_subject_id
    ):
        raise EmergencySecurityError("restoration_approval_stale")
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == challenge.identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    token = session.exec(
        select(AccountRecoveryToken)
        .where(AccountRecoveryToken.token_digest == digest)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if token is None:
        raise EmergencySecurityError("restoration_token_invalid")
    delivery = session.exec(
        select(SecurityEmailOutbox.id)
        .where(SecurityEmailOutbox.token_id == token.id)
        .order_by(SecurityEmailOutbox.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    account = accounts[target_id]
    if (
        identity is None
        or delivery is None
        or hold.released_at is not None
        or hold.review_status != "confirmed"
        or hold.id != challenge.hold_id
        or hold.hold_case_id != challenge.hold_case_id
        or snapshot.target_user_id != target_id
        or snapshot.hold_id != hold.id
        or challenge.target_user_id != target_id
        or hold.hold_generation != challenge.hold_generation
        or hold.held_auth_version != challenge.expected_auth_version
        or account.security_held_at is None
        or account.auth_version != challenge.expected_auth_version
        or snapshot.expected_auth_version != challenge.expected_auth_version
        or not _base_state_matches(account, hold.prior_state)
        or clearance.id != challenge.clearance_id
        or clearance.expires_at <= now
        or clearance.identity_generation != challenge.identity_generation
        or identity.generation != challenge.identity_generation
        or token.purpose != AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION
        or token.user_id != target_id
        or token.email_identity_id != identity.id
        or token.recipient_generation != identity.generation
        or token.issued_auth_version != challenge.expected_auth_version
        or token.consumed_at is not None
        or token.revoked_at is not None
        or token.expires_at <= now
        or now >= case.expires_at
        or challenge.expected_auth_version != accounts[target_id].auth_version
        or challenge.approval_id != approval.id
        or challenge.case_id != case.id
        or challenge.approver_user_id != approval.approver_user_id
        or challenge.approved_by_authority_generation != approver_authority[2]
        or challenge.identity_id != clearance.identity_id
        or accounts[target_id].auth_version >= 2**63 - 1
    ):
        raise EmergencySecurityError("restoration_token_invalid")
    # The token's hash version is the immediate authorization fence. Physical
    # revocation and ciphertext clearing are deferred to bounded cleanup.
    token.consumed_at = now
    account.password_hash = new_password_hash
    account.auth_version += 1
    account.security_held_at = None
    hold.released_at = now
    hold.release_case_id = case.id
    operation = AccountLifecycleOperation(
        user_id=target_id,
        operation_type="emergency_restoration",
        state="pending",
        source_auth_version=challenge.expected_auth_version,
        target_auth_version=account.auth_version,
        source_membership_epoch=account.membership_epoch,
        target_membership_epoch=account.membership_epoch,
        created_at=now,
        updated_at=now,
        available_at=now,
    )
    session.add(operation)
    session.flush()
    hold.restoration_cleanup_operation_id = operation.id
    case.state = "completed"
    case.resolved_at = now
    session.add_all([account, hold, case])
    append_account_security_event(
        session,
        event_type=AccountAuditType.SECURITY_HOLD_RELEASED,
        subject_user_id=target_id,
        actor_user_id=approval.approver_user_id,
        correlation_id=case.id,
        metadata={"auth_version": account.auth_version, "reason_code": "identity_verified"},
    )
    for event_type, metadata in (
        (
            PlatformAuditType.ACCOUNT_HOLD_RESTORED,
            {
                "operation_type": "account_restoration",
                "target_user_id": target_id,
                "auth_version": account.auth_version,
            },
        ),
        (
            PlatformAuditType.ACCOUNT_RESTORATION_COMPLETED,
            {
                "operation_type": "account_restoration",
                "target_user_id": target_id,
                "hold_id": hold.id,
                "auth_version": account.auth_version,
                "membership_epoch": account.membership_epoch,
            },
        ),
    ):
        append_platform_security_event(
            session,
            event_type=event_type,
            actor_kind="system",
            actor_user_id=None,
            actor_operator_episode_id=None,
            actor_operator_generation=None,
            actor_custodian_id=None,
            actor_custodian_generation=None,
            actor_human_subject_id=None,
            actor_provider_id=None,
            actor_verification_event_id=None,
            subject_user_id=target_id,
            project_id=None,
            correlation_id=case.id,
            case_id=case.id,
            approver_user_id=approval.approver_user_id,
            approver_operator_episode_id=approval.operator_episode_id,
            approver_operator_generation=approval.operator_generation,
            approver_custodian_id=approval.custodian_id,
            approver_custodian_generation=approval.custodian_generation,
            approver_human_subject_id=approval.approver_human_subject_id,
            approver_provider_id=approval.provider_id,
            approver_verification_event_id=approval.verification_event_id,
            metadata=metadata,
        )
    session.commit()
