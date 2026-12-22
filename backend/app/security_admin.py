"""Caller-transaction-owned restricted platform security administration.

There are deliberately no HTTP routes here. Production entry points must first
obtain a case-bound identity from ``admin_auth``; the default provider fails
closed until a trusted host authenticator is configured.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import undefer
from sqlmodel import Session, select

from backend.app.admin_auth import (
    AdministrativeAuthenticationUnavailable,
    VerifiedAdministrativeIdentity,
    authenticate_host_operator,
    authenticate_target_account,
    require_verified_identity,
)
from backend.app.models import (
    EmailVerificationState,
    EmergencyCustodian,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityCaseTarget,
    PlatformSecurityGovernance,
    PlatformSecurityOperator,
    SecurityProtocolState,
    User,
)
from backend.app.security_audit import PlatformAuditType, append_platform_security_event
from backend.app.transaction_preflight import preflight_session

_MAX_BIGINT = 2**63 - 1
_CASE_LIFETIME = timedelta(minutes=15)


class SecurityAdministrationError(RuntimeError):
    """Safe command error that contains no database or identity details."""

    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code = code
        self.retryable = retryable


def _digest(operation: str, targets: list[dict[str, object]]) -> bytes:
    canonical = json.dumps(
        {"operation": operation, "targets": targets},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).digest()


def _set_deadlines(session: Session) -> None:
    session.exec(text("SET LOCAL lock_timeout = '3s'"))
    session.exec(text("SET LOCAL statement_timeout = '15s'"))


def _governance(session: Session) -> PlatformSecurityGovernance:
    row = session.exec(
        select(PlatformSecurityGovernance)
        .where(PlatformSecurityGovernance.singleton_id == 1)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if row is None:
        raise SecurityAdministrationError("security_schema_unavailable")
    return row


def _compatibility(session: Session) -> None:
    state = session.exec(
        select(
            SecurityProtocolState.singleton_id,
            SecurityProtocolState.protocol_version,
            SecurityProtocolState.schema_capability,
            SecurityProtocolState.state,
        )
        .where(SecurityProtocolState.singleton_id == 1)
        .execution_options(populate_existing=True)
    ).first()
    if (
        state is None
        or state[0] != 1
        or state[1] != 1
        or state[2]
        not in {
            "account_security_v1",
            "account_security_v2",
            "account_security_v3",
            "account_security_v4",
        }
        or state[3] != "prepared"
    ):
        raise SecurityAdministrationError("security_protocol_unavailable")


def _persist_security_case(session: Session, case: PlatformSecurityCase) -> None:
    """Insert only columns supported by the active additive schema capability."""
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise SecurityAdministrationError("security_schema_unavailable")
    values = {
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
        "idempotency_key": case.idempotency_key,
        "created_at": case.created_at,
        "expires_at": case.expires_at,
        "resolved_at": case.resolved_at,
        "metadata": case.safe_metadata,
    }
    if case.operation_type == "activate_protocol":
        values["requester_authenticated_at"] = case.requester_authenticated_at
        values["requester_authentication_expires_at"] = case.requester_authentication_expires_at
    custodian_id = case.__dict__.get("requester_custodian_id")
    custodian_generation = case.__dict__.get("requester_custodian_generation")
    if capability == "account_security_v4":
        values["requester_custodian_id"] = custodian_id
        values["requester_custodian_generation"] = custodian_generation
    elif custodian_id is not None or custodian_generation is not None:
        raise SecurityAdministrationError("emergency_custodian_authority_unavailable")
    session.execute(insert(PlatformSecurityCase.__table__).values(**values))
    session.flush()


def _persist_case_target(session: Session, values: dict[str, object]) -> None:
    """Insert targets without assuming v4-only columns exist on older schemas."""
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise SecurityAdministrationError("security_schema_unavailable")
    target_values = dict(values)
    if capability == "account_security_v4":
        target_values.setdefault("target_identity_generation", None)
    else:
        target_values.pop("target_identity_generation", None)
    session.execute(insert(PlatformSecurityCaseTarget.__table__).values(**target_values))
    session.flush()


def _accounts(session: Session, user_ids: set[UUID], *, lock: bool = True) -> dict[UUID, User]:
    if not user_ids:
        return {}
    statement = (
        select(User)
        .where(User.id.in_(sorted(user_ids, key=str)))
        .order_by(User.id)
        .execution_options(populate_existing=True)
    )
    if lock:
        statement = statement.with_for_update(read=True)
    rows = session.exec(statement).all()
    result = {row.id: row for row in rows}
    if set(result) != user_ids:
        raise SecurityAdministrationError("account_unavailable")
    return result


def _eligible(account: User) -> bool:
    return bool(
        account.is_active
        and account.security_held_at is None
        and account.anonymized_at is None
        and account.email_verification_state == EmailVerificationState.VERIFIED
        and account.email_verified_at is not None
    )


def _operator_for_identity(
    session: Session, identity: VerifiedAdministrativeIdentity
) -> PlatformSecurityOperator:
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
    if operator is None:
        raise SecurityAdministrationError("operator_not_authorized")
    return operator


def request_operator_provision(
    session: Session, *, target_user_id: UUID, idempotency_key: UUID, now: datetime | None = None
) -> PlatformSecurityCase:
    # Challenge binds the target, operation, case id, and idempotency nonce.
    case_id = uuid4()
    with preflight_session(session) as preview:
        expected_auth_version = preview.exec(
            select(User.auth_version).where(User.id == target_user_id)
        ).one_or_none()
    if expected_auth_version is None:
        raise SecurityAdministrationError("account_unavailable")
    specs = [{"user_id": str(target_user_id), "expected_auth_version": expected_auth_version}]
    digest = _digest("provision_operator", specs)
    identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    target_identity = authenticate_target_account(
        user_id=target_user_id, challenge_case_id=case_id, payload_digest=digest
    )
    # Case ID is part of verified identity; preserve it via the internal helper.
    return _record_request_with_case_id(
        session,
        case_id=case_id,
        operation="provision_operator",
        identity=identity,
        target_specs=specs,
        target_identities=[target_identity],
        idempotency_key=idempotency_key,
        now=now,
    )


def _record_request_with_case_id(
    session: Session,
    *,
    case_id: UUID,
    operation: str,
    identity: VerifiedAdministrativeIdentity,
    target_specs: list[dict[str, object]],
    target_identities: list[VerifiedAdministrativeIdentity | None],
    idempotency_key: UUID,
    now: datetime | None,
    payload_digest: bytes | None = None,
) -> PlatformSecurityCase:
    # Shared implementation so the cryptographic challenge and stored ID agree.
    digest = payload_digest or _digest(operation, target_specs)
    if identity.challenge_case_id != case_id or identity.payload_digest != digest:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative identity is unavailable"
        )
    # _record_request normally creates the ID itself; use a transaction-local
    # controlled helper by temporarily calling the equivalent implementation.
    _set_deadlines(session)
    _governance(session)
    if operation == "activate_protocol":
        from backend.app.protocol_activation import (
            REQUIRED_CAPABILITY,
            REQUIRED_PROTOCOL_VERSION,
            REQUIRED_SCHEMA_REVISION,
            SUPPORTED_SCHEMA_REVISIONS,
        )

        migration_revision = session.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
        protocol = session.execute(
            text(
                "SELECT protocol_version, schema_capability, state "
                "FROM security_protocol_state WHERE singleton_id = 1"
            )
        ).one_or_none()
        now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        if protocol is not None and protocol[2] == "active":
            raise SecurityAdministrationError("protocol_already_active")
        if (
            identity.authenticated_at > now
            or identity.valid_until is None
            or identity.valid_until <= now
        ):
            raise SecurityAdministrationError("activation_authentication_expired")
        if (
            migration_revision not in SUPPORTED_SCHEMA_REVISIONS
            or protocol is None
            or protocol[0] != REQUIRED_PROTOCOL_VERSION
            or protocol[1] != REQUIRED_CAPABILITY
            or protocol[2] != "prepared"
        ):
            raise SecurityAdministrationError("protocol_activation_unavailable")
    else:
        _compatibility(session)
    active_operator_ids = set(
        session.exec(
            select(PlatformSecurityOperator.user_id).where(
                PlatformSecurityOperator.revoked_at.is_(None)
            )
        ).all()
    )
    requester_account = _accounts(
        session,
        {
            identity.user_id,
            *active_operator_ids,
            *(UUID(str(t["user_id"])) for t in target_specs),
        },
    )
    if any(not _eligible(a) for a in requester_account.values()):
        raise SecurityAdministrationError("account_ineligible")
    if any(
        requester_account[UUID(str(spec["user_id"]))].auth_version
        != int(spec["expected_auth_version"])
        for spec in target_specs
    ):
        raise SecurityAdministrationError("target_state_changed")
    requester_operator = _operator_for_identity(session, identity)
    active_operator_rows = session.exec(
        select(PlatformSecurityOperator)
        .where(
            PlatformSecurityOperator.user_id.in_(active_operator_ids),
            PlatformSecurityOperator.revoked_at.is_(None),
        )
        .order_by(PlatformSecurityOperator.user_id, PlatformSecurityOperator.id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).all()
    target_id = UUID(str(target_specs[0]["user_id"]))
    current = session.exec(
        select(PlatformSecurityOperator)
        .where(
            PlatformSecurityOperator.user_id == target_id,
            PlatformSecurityOperator.revoked_at.is_(None),
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if operation == "provision_operator" and current is not None:
        raise SecurityAdministrationError("target_already_operator")
    if operation == "provision_operator":
        target_identity = target_identities[0]
        if target_identity is None:
            raise SecurityAdministrationError("target_identity_unavailable")
        if target_identity.human_subject_id == identity.human_subject_id or any(
            row.human_subject_id == target_identity.human_subject_id for row in active_operator_rows
        ):
            raise SecurityAdministrationError("operator_identity_already_active")
    if operation == "revoke_operator" and (
        current is None
        or current.id != UUID(str(target_specs[0]["operator_episode_id"]))
        or current.generation != int(target_specs[0]["generation"])
    ):
        raise SecurityAdministrationError("target_operator_changed")
    if operation == "activate_protocol" and (
        identity.user_id != target_id
        or current is None
        or current.id != identity.operator_episode_id
        or current.generation != identity.operator_generation
        or UUID(str(target_specs[0].get("operator_episode_id"))) != current.id
        or int(target_specs[0].get("generation", 0)) != current.generation
    ):
        raise SecurityAdministrationError("activation_requester_stale")
    if now is None:
        # Use PostgreSQL time only after governance, account and operator locks.
        # Caller-clock timestamps captured before verification or lock waits
        # can be newer than the database clock used to resolve this case.
        now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    prior = session.exec(
        select(PlatformSecurityCase).where(
            PlatformSecurityCase.requester_user_id == identity.user_id,
            PlatformSecurityCase.idempotency_key == idempotency_key,
        )
    ).first()
    if prior:
        if (
            prior.operation_type == operation
            and prior.requester_payload_digest == digest
            and prior.state == "pending"
            and prior.expires_at > now
        ):
            return prior
        raise SecurityAdministrationError("idempotency_conflict")
    if operation == "activate_protocol":
        pending = session.exec(
            select(PlatformSecurityCase.id)
            .where(
                PlatformSecurityCase.operation_type == "activate_protocol",
                PlatformSecurityCase.state == "pending",
            )
            .limit(1)
        ).first()
        if pending is not None:
            raise SecurityAdministrationError("protocol_activation_pending")
        now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        if (
            identity.authenticated_at > now
            or identity.valid_until is None
            or identity.valid_until <= now
        ):
            raise SecurityAdministrationError("activation_authentication_expired")
    if operation == "provision_operator":
        pending_for_target = session.exec(
            select(PlatformSecurityCase.id)
            .join(
                PlatformSecurityCaseTarget,
                PlatformSecurityCaseTarget.case_id == PlatformSecurityCase.id,
            )
            .where(
                PlatformSecurityCase.operation_type == "provision_operator",
                PlatformSecurityCase.state == "pending",
                PlatformSecurityCase.expires_at > now,
                PlatformSecurityCaseTarget.target_user_id == target_id,
            )
            .limit(1)
        ).first()
        if pending_for_target is not None:
            raise SecurityAdministrationError("target_provision_pending")
    case = PlatformSecurityCase(
        id=case_id,
        operation_type=operation,
        requester_user_id=identity.user_id,
        requester_human_subject_id=identity.human_subject_id,
        requester_provider_id=identity.provider_id,
        requester_verification_event_id=identity.verification_event_id,
        requester_assurance=identity.assurance,
        requester_payload_digest=digest,
        requester_authenticated_at=identity.authenticated_at
        if operation == "activate_protocol"
        else None,
        requester_authentication_expires_at=identity.valid_until
        if operation == "activate_protocol"
        else None,
        requester_operator_episode_id=requester_operator.id,
        requester_operator_generation=requester_operator.generation,
        idempotency_key=idempotency_key,
        created_at=now,
        expires_at=now + _CASE_LIFETIME,
        safe_metadata={"target_count": 1},
    )
    _persist_security_case(session, case)
    target_identity = target_identities[0]
    _persist_case_target(
        session,
        {
            "case_id": case_id,
            "target_user_id": target_id,
            "expected_auth_version": requester_account[target_id].auth_version,
            "target_human_subject_id": target_identity.human_subject_id
            if target_identity
            else None,
            "target_provider_id": target_identity.provider_id if target_identity else None,
            "target_verification_event_id": target_identity.verification_event_id
            if target_identity
            else None,
            "target_assurance": target_identity.assurance if target_identity else None,
            "expected_operator_episode_id": current.id if current else None,
            "expected_operator_generation": current.generation if current else None,
        },
    )
    audit_event = (
        PlatformAuditType.OPERATOR_PROVISION_REQUESTED
        if operation == "provision_operator"
        else (
            PlatformAuditType.PROTOCOL_ACTIVATION_REQUESTED
            if operation == "activate_protocol"
            else PlatformAuditType.OPERATOR_REVOCATION_REQUESTED
        )
    )
    metadata: dict[str, object] = {"operation_type": operation, "target_user_id": target_id}
    if operation == "activate_protocol":
        from backend.app.protocol_activation import (
            REQUIRED_PROTOCOL_VERSION,
            REQUIRED_SCHEMA_REVISION,
        )

        metadata.update(
            protocol_version=REQUIRED_PROTOCOL_VERSION,
            schema_revision=REQUIRED_SCHEMA_REVISION,
        )
    else:
        metadata[
            "expected_auth_version" if operation == "provision_operator" else "expected_generation"
        ] = (
            requester_account[target_id].auth_version
            if operation == "provision_operator"
            else int(target_specs[0]["generation"])
        )
    append_platform_security_event(
        session,
        event_type=audit_event,
        actor_kind="operator",
        actor_user_id=identity.user_id,
        actor_operator_episode_id=requester_operator.id,
        actor_operator_generation=requester_operator.generation,
        actor_human_subject_id=identity.human_subject_id,
        actor_provider_id=identity.provider_id,
        actor_verification_event_id=identity.verification_event_id,
        subject_user_id=target_id,
        project_id=None,
        correlation_id=idempotency_key,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata=metadata,
    )
    return case


def create_bootstrap_case(
    session: Session,
    *,
    first_target_user_id: UUID,
    second_target_user_id: UUID,
    idempotency_key: UUID,
    now: datetime | None = None,
) -> PlatformSecurityCase:
    case_id = uuid4()
    target_ids = sorted({first_target_user_id, second_target_user_id}, key=str)
    if len(target_ids) != 2:
        raise SecurityAdministrationError("bootstrap_targets_must_be_distinct")
    specs = []
    with preflight_session(session) as preview:
        versions = {
            uid: preview.exec(select(User.auth_version).where(User.id == uid)).one_or_none()
            for uid in target_ids
        }
    for uid in target_ids:
        if versions[uid] is None:
            raise SecurityAdministrationError("account_unavailable")
        specs.append({"user_id": str(uid), "expected_auth_version": versions[uid]})
    digest = _digest("bootstrap", specs)
    # Initial custodian is authenticated through host boundary; each target is
    # independently verified against the same case and exact payload.
    identity = authenticate_host_operator(
        challenge_case_id=case_id, payload_digest=digest, bootstrap_custodian=True
    )
    target_identities = [
        authenticate_target_account(
            user_id=UUID(s["user_id"]), challenge_case_id=case_id, payload_digest=digest
        )
        for s in specs
    ]
    return _bootstrap_request(
        session, case_id, identity, specs, target_identities, idempotency_key, now
    )


def _bootstrap_request(session, case_id, identity, specs, target_identities, idempotency_key, now):
    digest = _digest("bootstrap", specs)
    require_verified_identity(identity, challenge_case_id=case_id, payload_digest=digest)
    if len({i.human_subject_id for i in target_identities}) != 2:
        raise SecurityAdministrationError("bootstrap_requires_distinct_custodians")
    _set_deadlines(session)
    governance = _governance(session)
    _compatibility(session)
    accounts = _accounts(session, {identity.user_id, *(UUID(s["user_id"]) for s in specs)})
    if now is None:
        # External verification and lock acquisition precede insertion. Use
        # authoritative PostgreSQL time at the final case-write boundary.
        now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if any(not _eligible(a) for a in accounts.values()):
        raise SecurityAdministrationError("account_ineligible")
    if any(
        accounts[UUID(spec["user_id"])].auth_version != int(spec["expected_auth_version"])
        for spec in specs
    ):
        raise SecurityAdministrationError("target_state_changed")
    if (
        governance.bootstrap_completed_at is not None
        or session.exec(select(PlatformSecurityOperator.id).limit(1)).first()
        or session.exec(select(PlatformSecurityCase.id).limit(1)).first()
    ):
        raise SecurityAdministrationError("bootstrap_already_used")
    if not any(
        identity.user_id == proof.user_id
        and identity.human_subject_id == proof.human_subject_id
        and identity.provider_id == proof.provider_id
        and identity.verification_event_id == proof.verification_event_id
        for proof in target_identities
    ):
        raise SecurityAdministrationError("bootstrap_custodian_must_be_target")
    case = PlatformSecurityCase(
        id=case_id,
        operation_type="bootstrap",
        requester_user_id=identity.user_id,
        requester_human_subject_id=identity.human_subject_id,
        requester_provider_id=identity.provider_id,
        requester_verification_event_id=identity.verification_event_id,
        requester_assurance=identity.assurance,
        requester_payload_digest=digest,
        requester_operator_episode_id=None,
        requester_operator_generation=None,
        idempotency_key=idempotency_key,
        created_at=now,
        expires_at=now + _CASE_LIFETIME,
        safe_metadata={"target_count": 2},
    )
    _persist_security_case(session, case)
    for spec, proof in zip(specs, target_identities, strict=True):
        target_id = UUID(spec["user_id"])
        _persist_case_target(
            session,
            {
                "case_id": case_id,
                "target_user_id": target_id,
                "expected_auth_version": accounts[target_id].auth_version,
                "target_human_subject_id": proof.human_subject_id,
                "target_provider_id": proof.provider_id,
                "target_verification_event_id": proof.verification_event_id,
                "target_assurance": proof.assurance,
            },
        )
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.BOOTSTRAP_REQUESTED,
        actor_kind="bootstrap_custodian",
        actor_user_id=identity.user_id,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_human_subject_id=identity.human_subject_id,
        actor_provider_id=identity.provider_id,
        actor_verification_event_id=identity.verification_event_id,
        subject_user_id=UUID(specs[0]["user_id"]),
        project_id=None,
        correlation_id=idempotency_key,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={"operation_type": "bootstrap", "target_user_id": UUID(specs[0]["user_id"])},
    )
    return case


def request_operator_revocation(
    session: Session, *, target_user_id: UUID, idempotency_key: UUID, now: datetime | None = None
) -> PlatformSecurityCase:
    case_id = uuid4()
    # Target generation is included in the challenge after a safe read; it is
    # revalidated under governance/account/operator locks before persistence.
    with preflight_session(session) as preview:
        current = preview.exec(
            select(
                PlatformSecurityOperator.id,
                PlatformSecurityOperator.generation,
            ).where(
                PlatformSecurityOperator.user_id == target_user_id,
                PlatformSecurityOperator.revoked_at.is_(None),
            )
        ).first()
        expected_auth_version = preview.exec(
            select(User.auth_version).where(User.id == target_user_id)
        ).one_or_none()
    if current is None:
        raise SecurityAdministrationError("target_operator_unavailable")
    if expected_auth_version is None:
        raise SecurityAdministrationError("account_unavailable")
    specs = [
        {
            "user_id": str(target_user_id),
            "operator_episode_id": str(current[0]),
            "generation": current[1],
            "expected_auth_version": expected_auth_version,
        }
    ]
    digest = _digest("revoke_operator", specs)
    identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    return _record_request_with_case_id(
        session,
        case_id=case_id,
        operation="revoke_operator",
        identity=identity,
        target_specs=specs,
        target_identities=[None],
        idempotency_key=idempotency_key,
        now=now,
    )


def request_protocol_activation(session: Session, *, idempotency_key: UUID) -> PlatformSecurityCase:
    """Open the dual-operator case for one monotonic protocol activation."""
    from backend.app.protocol_activation import (
        REQUIRED_CAPABILITY,
        REQUIRED_PROTOCOL_VERSION,
        REQUIRED_SCHEMA_REVISION,
    )

    case_id = uuid4()
    payload = [
        {
            "singleton_id": 1,
            "protocol_version": REQUIRED_PROTOCOL_VERSION,
            "schema_capability": REQUIRED_CAPABILITY,
            "schema_revision": REQUIRED_SCHEMA_REVISION,
        }
    ]
    digest = _digest("activate_protocol", payload)
    identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    if identity.valid_until is None:
        raise AdministrativeAuthenticationUnavailable(
            "Activation authentication must include an expiry"
        )
    with preflight_session(session) as preview:
        auth_version = preview.exec(
            select(User.auth_version).where(User.id == identity.user_id)
        ).one_or_none()
    if auth_version is None:
        raise SecurityAdministrationError("account_unavailable")
    target_specs = [
        {
            "user_id": str(identity.user_id),
            "expected_auth_version": auth_version,
            "operator_episode_id": str(identity.operator_episode_id),
            "generation": identity.operator_generation,
        }
    ]
    return _record_request_with_case_id(
        session,
        case_id=case_id,
        operation="activate_protocol",
        identity=identity,
        target_specs=target_specs,
        target_identities=[None],
        idempotency_key=idempotency_key,
        now=datetime.now(UTC),
        payload_digest=digest,
    )


def approve_and_execute_case(
    session: Session,
    *,
    case_id: UUID,
    decision: str,
    now: datetime | None = None,
    _activation_input=None,
) -> PlatformSecurityCase:
    caller_transaction_open = session.in_transaction()
    with preflight_session(session) as preview:
        snapshot = preview.exec(
            select(
                PlatformSecurityCase.requester_payload_digest,
                PlatformSecurityCase.operation_type,
                PlatformSecurityCase.requester_user_id,
                PlatformSecurityCase.requester_operator_episode_id,
                PlatformSecurityCase.requester_operator_generation,
                PlatformSecurityCase.state,
            ).where(PlatformSecurityCase.id == case_id)
        ).first()
    if snapshot is None:
        raise SecurityAdministrationError("case_unavailable")
    if decision not in {"approve", "reject"}:
        raise SecurityAdministrationError("invalid_decision")
    if snapshot[1] == "activate_protocol" and snapshot[5] != "pending":
        raise SecurityAdministrationError("case_not_pending")
    if _activation_input is not None:
        from backend.app.admin_auth import _PRODUCTION_PROOF

        identity = _activation_input.approver
        if (
            snapshot[1] != "activate_protocol"
            or decision != "approve"
            or _activation_input.case_id != case_id
            or _activation_input.decision != decision
            or identity._proof is not _PRODUCTION_PROOF
            or identity.challenge_case_id != case_id
            or identity.payload_digest != snapshot[0]
        ):
            raise AdministrativeAuthenticationUnavailable(
                "Trusted activation execution input is unavailable"
            )
        activation_attestation = _activation_input.readiness
    else:
        identity = authenticate_host_operator(
            challenge_case_id=case_id,
            payload_digest=snapshot[0],
            bootstrap_custodian=snapshot[1] == "bootstrap",
        )
        activation_attestation = None
    if snapshot[1] == "activate_protocol" and decision == "approve":
        if _activation_input is None:
            if caller_transaction_open:
                raise SecurityAdministrationError("activation_requires_unowned_caller_transaction")
        if identity.valid_until is None:
            raise AdministrativeAuthenticationUnavailable(
                "Activation authentication must include an expiry"
            )
        if _activation_input is None:
            from backend.app import protocol_activation_execution
            from backend.app.protocol_activation import capture_activation_attestation
            from backend.app.protocol_activation_execution import ActivationExecutionInput

            activation_attestation = capture_activation_attestation(case_id)
            # The initial caller owns only the read-only preflight transaction.
            # End it before crossing to the separately authenticated executor.
            session.rollback()
            request = ActivationExecutionInput(
                case_id=case_id,
                decision=decision,
                approver=identity,
                readiness=activation_attestation,
            )
            protocol_activation_execution._activation_execution.execute(request)
            completed = session.get(PlatformSecurityCase, case_id)
            if completed is None:
                raise SecurityAdministrationError("case_unavailable")
            return completed
    _set_deadlines(session)
    _governance(session)
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise SecurityAdministrationError("security_schema_unavailable")
    target_columns = [
        PlatformSecurityCaseTarget.case_id,
        PlatformSecurityCaseTarget.target_user_id,
        PlatformSecurityCaseTarget.expected_auth_version,
        PlatformSecurityCaseTarget.target_human_subject_id,
        PlatformSecurityCaseTarget.target_provider_id,
        PlatformSecurityCaseTarget.target_verification_event_id,
        PlatformSecurityCaseTarget.target_assurance,
        PlatformSecurityCaseTarget.expected_operator_episode_id,
        PlatformSecurityCaseTarget.expected_operator_generation,
    ]
    target_rows = session.exec(
        select(*target_columns)
        .where(PlatformSecurityCaseTarget.case_id == case_id)
        .order_by(PlatformSecurityCaseTarget.target_user_id)
    ).all()
    if not target_rows:
        raise SecurityAdministrationError("case_unavailable")
    account_ids = {
        snapshot[2],
        identity.user_id,
        *(target.target_user_id for target in target_rows),
    }
    current_operator_user_ids: set[UUID] = set()
    if snapshot[1] in {"provision_operator", "revoke_operator", "activate_protocol"}:
        # Provision execution must revalidate human uniqueness against the
        # complete active operator set while governance serialization is held.
        current_operator_user_ids = set(
            session.exec(
                select(PlatformSecurityOperator.user_id).where(
                    PlatformSecurityOperator.revoked_at.is_(None)
                )
            ).all()
        )
        account_ids.update(current_operator_user_ids)
    current_custodian_user_ids: set[UUID] = set()
    if snapshot[1] == "activate_protocol":
        current_custodian_user_ids = set(
            session.exec(
                select(EmergencyCustodian.user_id).where(EmergencyCustodian.state == "active")
            ).all()
        )
        account_ids.update(current_custodian_user_ids)
    if snapshot[1] == "activate_protocol":
        session.execute(
            text("SELECT id FROM lock_activation_accounts(:user_ids)"),
            {"user_ids": sorted(account_ids, key=str)},
        ).all()
    accounts = _accounts(session, account_ids, lock=snapshot[1] != "activate_protocol")
    requester_operator = None
    approver_operator = None
    operator_user_ids = {
        snapshot[2],
        identity.user_id,
        *(target.target_user_id for target in target_rows),
    }
    operator_user_ids.update(current_operator_user_ids)
    operator_statement = (
        select(PlatformSecurityOperator)
        .where(
            PlatformSecurityOperator.user_id.in_(operator_user_ids),
            PlatformSecurityOperator.revoked_at.is_(None),
        )
        .order_by(PlatformSecurityOperator.user_id, PlatformSecurityOperator.id)
    )
    operator_capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if operator_capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise SecurityAdministrationError("security_schema_unavailable")
    operator_query = operator_statement
    if operator_capability == "account_security_v4":
        operator_query = operator_query.options(undefer(PlatformSecurityOperator.suspended_at))
    current_operator_query = operator_query.execution_options(populate_existing=True)
    if snapshot[1] != "activate_protocol":
        current_operator_query = current_operator_query.with_for_update(
            read=snapshot[1] != "revoke_operator"
        )
    current_operator_rows = session.exec(current_operator_query).all()
    current_custodian_rows = []
    if snapshot[1] == "activate_protocol":
        current_custodian_rows = session.exec(
            select(EmergencyCustodian)
            .where(EmergencyCustodian.state == "active")
            .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
            .execution_options(populate_existing=True)
        ).all()
    if snapshot[1] != "bootstrap":
        requester_operator = next(
            (
                row
                for row in current_operator_rows
                if row.id == snapshot[3] and row.generation == snapshot[4]
            ),
            None,
        )
        approver_operator = next(
            (
                row
                for row in current_operator_rows
                if row.user_id == identity.user_id
                and row.id == identity.operator_episode_id
                and row.generation == identity.operator_generation
                and row.provider_id == identity.provider_id
                and row.human_subject_id == identity.human_subject_id
            ),
            None,
        )
        if requester_operator is None or requester_operator.user_id != snapshot[2]:
            raise SecurityAdministrationError("requester_operator_stale")
        if approver_operator is None:
            raise SecurityAdministrationError("operator_not_authorized")
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if case is None or case.state != "pending":
        raise SecurityAdministrationError("case_not_pending")
    if (
        case.operation_type != snapshot[1]
        or case.requester_user_id != snapshot[2]
        or case.requester_operator_episode_id != snapshot[3]
        or case.requester_operator_generation != snapshot[4]
        or case.requester_payload_digest != snapshot[0]
    ):
        raise SecurityAdministrationError("case_changed")
    # now() is fixed at transaction start in PostgreSQL. This clock read occurs
    # only after governance, account/operator and case locks have been acquired.
    decision_time = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if case.expires_at <= decision_time:
        case.state = "expired"
        case.resolved_at = decision_time
        session.add(case)
        _append_terminal_event(session, case, PlatformAuditType.CASE_EXPIRED, "expired")
        return case
    if snapshot[1] == "activate_protocol" and (
        case.requester_authenticated_at is None
        or case.requester_authentication_expires_at is None
        or case.requester_authenticated_at > decision_time
        or case.requester_authentication_expires_at <= decision_time
        or identity.authenticated_at > decision_time
        or identity.valid_until is None
        or identity.valid_until <= decision_time
    ):
        raise SecurityAdministrationError("activation_authentication_expired")
    if case.requester_payload_digest != snapshot[0]:
        raise SecurityAdministrationError("case_changed")
    if (
        identity.user_id == case.requester_user_id
        or identity.human_subject_id == case.requester_human_subject_id
    ):
        raise SecurityAdministrationError("independent_approval_required")
    if not _eligible(accounts[identity.user_id]) or not _eligible(accounts[case.requester_user_id]):
        raise SecurityAdministrationError("authorizer_ineligible")
    if case.operation_type == "bootstrap":
        matching_target = next(
            (target for target in target_rows if target.target_user_id == identity.user_id), None
        )
        if (
            matching_target is None
            or matching_target.target_human_subject_id != identity.human_subject_id
            or matching_target.target_provider_id != identity.provider_id
            or matching_target.target_verification_event_id != identity.verification_event_id
        ):
            raise SecurityAdministrationError("bootstrap_custodian_not_bound_to_target")
    if any(
        not _eligible(accounts[t.target_user_id])
        or accounts[t.target_user_id].auth_version != t.expected_auth_version
        for t in target_rows
    ):
        raise SecurityAdministrationError("target_state_changed")
    if case.operation_type == "provision_operator":
        active_humans = {row.human_subject_id for row in current_operator_rows}
        if any(target.target_human_subject_id in active_humans for target in target_rows):
            raise SecurityAdministrationError("operator_identity_already_active")
    existing_approval = session.exec(
        select(PlatformSecurityApproval.id)
        .where(PlatformSecurityApproval.case_id == case_id)
        .limit(1)
    ).first()
    if existing_approval is not None:
        raise SecurityAdministrationError("case_already_consumed")

    approval = PlatformSecurityApproval(
        case_id=case_id,
        approver_user_id=identity.user_id,
        approver_human_subject_id=identity.human_subject_id,
        provider_id=identity.provider_id,
        operator_episode_id=approver_operator.id if approver_operator else None,
        operator_generation=approver_operator.generation if approver_operator else None,
        custodian_id=None,
        custodian_generation=None,
        verification_event_id=identity.verification_event_id,
        assurance=identity.assurance,
        decision=decision,
        payload_digest=case.requester_payload_digest,
        authenticated_at=identity.authenticated_at,
        authentication_expires_at=identity.valid_until
        if snapshot[1] == "activate_protocol"
        else None,
        created_at=decision_time,
    )
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    approval_values = {
        "id": approval.id,
        "case_id": approval.case_id,
        "approver_user_id": approval.approver_user_id,
        "approver_human_subject_id": approval.approver_human_subject_id,
        "provider_id": approval.provider_id,
        "operator_episode_id": approval.operator_episode_id,
        "operator_generation": approval.operator_generation,
        "verification_event_id": approval.verification_event_id,
        "assurance": approval.assurance,
        "decision": approval.decision,
        "payload_digest": approval.payload_digest,
        "authenticated_at": approval.authenticated_at,
        "created_at": approval.created_at,
    }
    if snapshot[1] == "activate_protocol":
        approval_values["authentication_expires_at"] = approval.authentication_expires_at
    if capability == "account_security_v4":
        approval_values["custodian_id"] = approval.custodian_id
        approval_values["custodian_generation"] = approval.custodian_generation
    elif capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
    }:
        raise SecurityAdministrationError("security_schema_unavailable")
    session.execute(insert(PlatformSecurityApproval.__table__).values(**approval_values))
    session.flush()
    case.state = "completed" if decision == "approve" else "rejected"
    case.resolved_at = decision_time
    session.add(case)
    _append_case_resolution_event(
        session, case, identity, approver_operator, approval, decision, decision_time
    )
    if decision == "approve":
        _execute_approved_case(
            session,
            case,
            target_rows,
            accounts,
            decision_time,
            current_operator_rows,
            activation_attestation=activation_attestation,
            current_custodian_rows=current_custodian_rows,
        )
    return case


def _execute_approved_case(
    session,
    case,
    targets,
    accounts,
    now,
    current_operator_rows,
    *,
    activation_attestation=None,
    current_custodian_rows=(),
):
    if case.operation_type in {"bootstrap", "provision_operator"}:
        for target in targets:
            current = next(
                (row for row in current_operator_rows if row.user_id == target.target_user_id),
                None,
            )
            if (
                current is not None
                or accounts[target.target_user_id].auth_version != target.expected_auth_version
            ):
                raise SecurityAdministrationError("target_state_changed")
            generation = (
                session.exec(
                    select(func.max(PlatformSecurityOperator.generation)).where(
                        PlatformSecurityOperator.user_id == target.target_user_id
                    )
                ).one()
                or 0
            )
            episode = PlatformSecurityOperator(
                id=uuid4(),
                user_id=target.target_user_id,
                generation=generation + 1,
                provider_id=target.target_provider_id,
                human_subject_id=target.target_human_subject_id,
                granted_at=now,
                grant_case_id=case.id,
            )
            capability = session.execute(
                text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
            ).scalar_one_or_none()
            operator_values = {
                "id": episode.id,
                "user_id": episode.user_id,
                "generation": episode.generation,
                "provider_id": episode.provider_id,
                "human_subject_id": episode.human_subject_id,
                "granted_at": episode.granted_at,
                "grant_case_id": episode.grant_case_id,
            }
            if capability == "account_security_v4":
                operator_values["suspended_at"] = None
                operator_values["suspension_case_id"] = None
            elif capability not in {
                "account_security_v1",
                "account_security_v2",
                "account_security_v3",
            }:
                raise SecurityAdministrationError("security_schema_unavailable")
            session.execute(insert(PlatformSecurityOperator.__table__).values(**operator_values))
            session.flush()
        if case.operation_type == "bootstrap":
            governance = session.get(PlatformSecurityGovernance, 1)
            if governance is None or governance.bootstrap_completed_at is not None:
                raise SecurityAdministrationError("bootstrap_already_used")
            governance.bootstrap_completed_at = now
            governance.updated_at = now
            session.add(governance)
        event_type = (
            PlatformAuditType.BOOTSTRAP_COMPLETED
            if case.operation_type == "bootstrap"
            else PlatformAuditType.OPERATOR_PROVISION_COMPLETED
        )
        for target in targets:
            episode = session.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.user_id == target.target_user_id,
                    PlatformSecurityOperator.grant_case_id == case.id,
                )
            ).one()
            _append_completion(session, event_type, case, target.target_user_id, episode, now)
    elif case.operation_type == "revoke_operator":
        target = targets[0]
        # Governance serializes operator-set changes. Discover all current
        # operator accounts, lock accounts first, then lock episodes stably.
        active_rows = current_operator_rows
        episode = next(
            (row for row in active_rows if row.id == target.expected_operator_episode_id), None
        )
        if (
            episode is None
            or accounts[episode.user_id].auth_version != target.expected_auth_version
        ):
            raise SecurityAdministrationError("target_state_changed")
        operational_count = len(
            {row.human_subject_id for row in active_rows if _eligible(accounts[row.user_id])}
        )
        if operational_count <= 2:
            raise SecurityAdministrationError("minimum_operators_required")
        episode.revoked_at = now
        episode.revoke_case_id = case.id
        session.add(episode)
        _append_completion(
            session,
            PlatformAuditType.OPERATOR_REVOCATION_COMPLETED,
            case,
            episode.user_id,
            episode,
            now,
        )
    elif case.operation_type == "activate_protocol":
        from backend.app.protocol_activation import (
            REQUIRED_CAPABILITY,
            REQUIRED_PROTOCOL_VERSION,
            REQUIRED_SCHEMA_REVISION,
            SUPPORTED_SCHEMA_REVISIONS,
            validate_activation_attestation,
        )

        if activation_attestation is None:
            raise SecurityAdministrationError("activation_readiness_unavailable")
        protocol = session.execute(
            text(
                "SELECT protocol_version, schema_capability, state, activation_case_id, "
                "activation_attestation_id "
                "FROM security_protocol_state WHERE singleton_id = 1 FOR UPDATE"
            )
        ).one_or_none()
        revision = session.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
        if (
            protocol is None
            or protocol[0] != REQUIRED_PROTOCOL_VERSION
            or protocol[1] != REQUIRED_CAPABILITY
            or protocol[2] != "prepared"
            or protocol[3] is not None
            or protocol[4] is not None
            or revision not in SUPPORTED_SCHEMA_REVISIONS
        ):
            raise SecurityAdministrationError("protocol_activation_unavailable")
        approval = session.exec(
            select(PlatformSecurityApproval)
            .where(PlatformSecurityApproval.case_id == case.id)
            .execution_options(populate_existing=True)
        ).one()
        requester = next(
            (
                row
                for row in current_operator_rows
                if row.id == case.requester_operator_episode_id
                and row.generation == case.requester_operator_generation
                and row.user_id == case.requester_user_id
            ),
            None,
        )
        approver = next(
            (
                row
                for row in current_operator_rows
                if row.id == approval.operator_episode_id
                and row.generation == approval.operator_generation
                and row.user_id == approval.approver_user_id
            ),
            None,
        )
        eligible_operator_humans = {
            row.human_subject_id
            for row in current_operator_rows
            if row.suspended_at is None and _eligible(accounts[row.user_id])
        }
        eligible_custodian_rows = [
            row for row in current_custodian_rows if _eligible(accounts[row.user_id])
        ]
        eligible_custodian_humans = {row.human_subject_id for row in eligible_custodian_rows}
        if (
            requester is None
            or approver is None
            or requester.suspended_at is not None
            or approver.suspended_at is not None
            or not _eligible(accounts[requester.user_id])
            or not _eligible(accounts[approver.user_id])
            or len(eligible_operator_humans) < 2
            or len(eligible_custodian_humans) < 3
            or eligible_operator_humans & eligible_custodian_humans
            or {row.user_id for row in current_operator_rows}
            & {row.user_id for row in current_custodian_rows}
        ):
            raise SecurityAdministrationError("activation_authority_readiness_unavailable")
        validate_activation_attestation(
            activation_attestation,
            case_id=case.id,
            deployment_id=activation_attestation.context.deployment_id,
            decision_time=now,
        )
        session.flush()
        append_platform_security_event(
            session,
            event_type=PlatformAuditType.PROTOCOL_ACTIVATED,
            actor_kind="operator",
            actor_user_id=case.requester_user_id,
            actor_operator_episode_id=requester.id,
            actor_operator_generation=requester.generation,
            actor_human_subject_id=requester.human_subject_id,
            actor_provider_id=requester.provider_id,
            actor_verification_event_id=case.requester_verification_event_id,
            subject_user_id=case.requester_user_id,
            project_id=None,
            correlation_id=case.id,
            case_id=case.id,
            approver_user_id=approval.approver_user_id,
            approver_operator_episode_id=approver.id,
            approver_operator_generation=approver.generation,
            approver_human_subject_id=approver.human_subject_id,
            approver_provider_id=approver.provider_id,
            approver_verification_event_id=approval.verification_event_id,
            metadata={
                "operation_type": "activate_protocol",
                "target_user_id": case.requester_user_id,
                "protocol_version": REQUIRED_PROTOCOL_VERSION,
                "schema_revision": REQUIRED_SCHEMA_REVISION,
                "deployment_id": activation_attestation.context.deployment_id,
                "attestation_id": activation_attestation.attestation_id,
                "attestor_id": activation_attestation.attestor_id,
                "readiness_digest": activation_attestation.assertion_digest.hex(),
            },
        )
        activated = session.execute(
            text(
                "UPDATE security_protocol_state SET state = 'active', "
                "activation_case_id = :case_id, activation_attestation_id = :attestation_id, "
                "updated_at = :updated_at "
                "WHERE singleton_id = 1 AND state = 'prepared'"
            ),
            {
                "case_id": case.id,
                "attestation_id": activation_attestation.attestation_id,
                "updated_at": now,
            },
        )
        if activated.rowcount != 1:
            raise SecurityAdministrationError("protocol_activation_unavailable")
    else:
        raise SecurityAdministrationError("unsupported_case_operation")


def _append_completion(session, event_type, case, subject_id, episode, now):
    approval = session.exec(
        select(PlatformSecurityApproval).where(PlatformSecurityApproval.case_id == case.id)
    ).one()
    custodian_id, custodian_generation = _approval_custodian_binding(session, approval)
    append_platform_security_event(
        session,
        event_type=event_type,
        actor_kind="system" if case.operation_type == "bootstrap" else "operator",
        actor_user_id=None if case.operation_type == "bootstrap" else case.requester_user_id,
        actor_operator_episode_id=None
        if case.operation_type == "bootstrap"
        else case.requester_operator_episode_id,
        actor_operator_generation=None
        if case.operation_type == "bootstrap"
        else case.requester_operator_generation,
        actor_human_subject_id=None
        if case.operation_type == "bootstrap"
        else case.requester_human_subject_id,
        actor_provider_id=None
        if case.operation_type == "bootstrap"
        else case.requester_provider_id,
        actor_verification_event_id=None
        if case.operation_type == "bootstrap"
        else case.requester_verification_event_id,
        subject_user_id=subject_id,
        project_id=None,
        correlation_id=case.id,
        case_id=case.id,
        approver_user_id=approval.approver_user_id,
        approver_operator_episode_id=approval.operator_episode_id,
        approver_operator_generation=approval.operator_generation,
        approver_custodian_id=custodian_id,
        approver_custodian_generation=custodian_generation,
        approver_human_subject_id=approval.approver_human_subject_id,
        approver_provider_id=approval.provider_id,
        approver_verification_event_id=approval.verification_event_id,
        metadata={
            "operation_type": case.operation_type,
            "target_user_id": subject_id,
            "generation": episode.generation,
        },
    )


def _append_case_resolution_event(
    session, case, identity, approver_operator, approval, decision, now
):
    custodian_id, custodian_generation = _approval_custodian_binding(session, approval)
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.CASE_APPROVAL_RECORDED,
        actor_kind="operator" if case.requester_operator_episode_id else "bootstrap_custodian",
        actor_user_id=case.requester_user_id,
        actor_operator_episode_id=case.requester_operator_episode_id,
        actor_operator_generation=case.requester_operator_generation,
        actor_human_subject_id=case.requester_human_subject_id,
        actor_provider_id=case.requester_provider_id,
        actor_verification_event_id=case.requester_verification_event_id,
        subject_user_id=case.requester_user_id,
        project_id=None,
        correlation_id=case.id,
        case_id=case.id,
        approver_user_id=approval.approver_user_id,
        approver_operator_episode_id=approval.operator_episode_id,
        approver_operator_generation=approval.operator_generation,
        approver_custodian_id=custodian_id,
        approver_custodian_generation=custodian_generation,
        approver_human_subject_id=approval.approver_human_subject_id,
        approver_provider_id=approval.provider_id,
        approver_verification_event_id=approval.verification_event_id,
        metadata={
            "operation_type": case.operation_type,
            "decision": decision,
            "case_state": case.state,
        },
    )


def _approval_custodian_binding(session, approval):
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability != "account_security_v4":
        return None, None
    return approval.custodian_id, approval.custodian_generation


def _append_terminal_event(session, case, event_type, state):
    append_platform_security_event(
        session,
        event_type=event_type,
        actor_kind="system",
        actor_user_id=None,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_human_subject_id=None,
        actor_provider_id=None,
        actor_verification_event_id=None,
        subject_user_id=case.requester_user_id,
        project_id=None,
        correlation_id=case.id,
        case_id=case.id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={"operation_type": case.operation_type, "case_state": state},
    )


def get_case_status(session: Session, *, case_id: UUID) -> PlatformSecurityCase:
    with preflight_session(session) as preview:
        snapshot = preview.exec(
            select(PlatformSecurityCase.requester_payload_digest).where(
                PlatformSecurityCase.id == case_id
            )
        ).one_or_none()
    if snapshot is None:
        raise SecurityAdministrationError("case_unavailable")
    identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=snapshot)
    _set_deadlines(session)
    _governance(session)
    account = _accounts(session, {identity.user_id})[identity.user_id]
    if not _eligible(account):
        raise SecurityAdministrationError("account_ineligible")
    _operator_for_identity(session, identity)
    case = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if case is None or case.requester_payload_digest != snapshot:
        raise SecurityAdministrationError("case_unavailable")
    return case


def cancel_case(
    session: Session, *, case_id: UUID, now: datetime | None = None
) -> PlatformSecurityCase:
    with preflight_session(session) as preview:
        snapshot = preview.exec(
            select(
                PlatformSecurityCase.requester_payload_digest,
                PlatformSecurityCase.requester_user_id,
            ).where(PlatformSecurityCase.id == case_id)
        ).first()
    if snapshot is None:
        raise SecurityAdministrationError("case_unavailable")
    digest, requester_user_id = snapshot
    identity = authenticate_host_operator(challenge_case_id=case_id, payload_digest=digest)
    _set_deadlines(session)
    _governance(session)
    accounts = _accounts(session, {identity.user_id})
    if not _eligible(accounts[identity.user_id]):
        raise SecurityAdministrationError("account_ineligible")
    operator = _operator_for_identity(session, identity)
    locked = session.exec(
        select(PlatformSecurityCase)
        .where(PlatformSecurityCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if (
        locked is None
        or locked.requester_payload_digest != digest
        or locked.requester_user_id != requester_user_id
        or locked.requester_user_id != identity.user_id
        or locked.state != "pending"
    ):
        raise SecurityAdministrationError("case_not_cancellable")
    locked.state = "cancelled"
    locked.resolved_at = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    session.add(locked)
    # Existing case event catalog maps cancellation to a safe state-only event.
    # It is attributed to the authenticated requester, without inventing approval.
    append_platform_security_event(
        session,
        event_type=PlatformAuditType.CASE_CANCELLED,
        actor_kind="operator",
        actor_user_id=identity.user_id,
        actor_operator_episode_id=operator.id,
        actor_operator_generation=operator.generation,
        actor_human_subject_id=identity.human_subject_id,
        actor_provider_id=identity.provider_id,
        actor_verification_event_id=identity.verification_event_id,
        subject_user_id=locked.requester_user_id,
        project_id=None,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_human_subject_id=None,
        approver_provider_id=None,
        approver_verification_event_id=None,
        metadata={"operation_type": locked.operation_type, "case_state": "cancelled"},
    )
    return locked


def ensure_production_command_available(session: Session) -> None:
    """Fail closed before dispatch; no CLI argument can install an authenticator."""
    try:
        _set_deadlines(session)
        _compatibility(session)
        row = session.exec(
            select(PlatformSecurityGovernance).where(PlatformSecurityGovernance.singleton_id == 1)
        ).first()
        if row is None:
            raise SecurityAdministrationError("security_schema_unavailable")
        # This deployment has no approved host authenticator. Do not allow a
        # configuration flag, ordinary JWT, or supplied UUID to enable commands.
        from backend.app.admin_auth import AdministrativeAuthenticationUnavailable

        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is not configured"
        )
    except DBAPIError as exc:
        raise SecurityAdministrationError("security_admin_unavailable", retryable=True) from exc
