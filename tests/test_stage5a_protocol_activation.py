from __future__ import annotations

import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlmodel import Session as DbSession
from sqlmodel import select

from alembic import command
from backend.app import admin_auth
from backend.app.admin_auth import VerifiedAdministrativeIdentity
from backend.app.emergency_security import bootstrap_emergency_custodians
from backend.app.models import (
    EmailVerificationState,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityEvent,
    PlatformSecurityOperator,
    SecurityProtocolState,
    User,
)
from backend.app.protocol_activation import (
    EXTERNAL_PREREQUISITES,
    REQUIRED_SCHEMA_REVISION,
    SUPPORTED_SCHEMA_REVISIONS,
    TrustedActivationAttestation,
    assess_post_activation_readiness,
)
from backend.app.security_admin import (
    SecurityAdministrationError,
    approve_and_execute_case,
    create_bootstrap_case,
    request_protocol_activation,
)
from backend.app.storage import ScannerUnavailable, scanner_for_environment

_TEST_ACTIVATION_ROLE_ENGINES = None


class _IsolatedHostAuthenticator:
    def __init__(self):
        self.principals: dict[UUID, tuple[UUID, UUID]] = {}
        self.operator_bindings: dict[UUID, tuple[UUID, int]] = {}
        self.bootstrap_authority_users: dict[int, UUID] = {}
        self.recipient_identity_generations: dict[UUID, int] = {}
        self.events: dict[tuple[UUID, UUID], UUID] = {}
        self._local = threading.local()
        self.valid_until_override: datetime | None = None

    @property
    def current_user_id(self):
        return getattr(self._local, "user_id", None)

    @current_user_id.setter
    def current_user_id(self, value):
        self._local.user_id = value

    def _identity(self, user_id, case_id, digest, operator=None):
        provider, human = self.principals[user_id]
        operator = operator or self.operator_bindings.get(user_id)
        return VerifiedAdministrativeIdentity(
            user_id=user_id,
            human_subject_id=human,
            verification_event_id=self.events.setdefault((case_id, user_id), uuid4()),
            provider_id=provider,
            authenticated_at=datetime.now(UTC),
            assurance="hardware_mfa",
            challenge_case_id=case_id,
            payload_digest=digest,
            operator_episode_id=operator[0] if operator else None,
            operator_generation=operator[1] if operator else None,
            valid_until=self.valid_until_override or datetime.now(UTC) + timedelta(minutes=10),
            _proof=admin_auth._PRODUCTION_PROOF,
        )

    def authenticate(self, *, challenge_case_id, payload_digest):
        return self._identity(self.current_user_id, challenge_case_id, payload_digest)

    def authenticate_bootstrap_custodian(self, *, challenge_case_id, payload_digest):
        return self.authenticate(challenge_case_id=challenge_case_id, payload_digest=payload_digest)

    def authenticate_target(self, *, user_id, challenge_case_id, payload_digest):
        return self._identity(user_id, challenge_case_id, payload_digest)

    def authenticate_emergency_bootstrap_authority(
        self, *, slot, challenge_case_id, target_set_digest, payload_digest
    ):
        user_id = self.bootstrap_authority_users[slot]
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest),
            bootstrap_authority_slot=slot,
            target_set_digest=target_set_digest,
        )

    def authenticate_emergency_bootstrap_recipient(
        self, *, user_id, challenge_case_id, target_set_digest, payload_digest
    ):
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest),
            identity_generation=self.recipient_identity_generations[user_id],
            target_set_digest=target_set_digest,
        )


class _TestReadinessProvider:
    def __init__(
        self,
        engine,
        prerequisites: frozenset[str] | None = None,
        lifetime: timedelta = timedelta(minutes=4),
    ):
        self.engine = engine
        self.prerequisites = EXTERNAL_PREREQUISITES if prerequisites is None else prerequisites
        self.lifetime = lifetime
        self.deployment_id = UUID("8fdc9324-1b92-41ac-9c44-d4562fa7151d")
        self.last_attestation: TrustedActivationAttestation | None = None

    def deployment_identity(self):
        return self.deployment_id

    def attest(self, context):
        from backend.app.protocol_activation import _TRUSTED_ATTESTATION

        self.last_attestation = TrustedActivationAttestation(
            context=context,
            attestation_id=uuid4(),
            attestor_id=uuid4(),
            prerequisites=self.prerequisites,
            assertion_digest=hashlib.sha256(
                "|".join(sorted(self.prerequisites)).encode("utf-8")
            ).digest(),
            issued_at=datetime.now(UTC) - timedelta(seconds=1),
            valid_until=datetime.now(UTC) + self.lifetime,
            _proof=_TRUSTED_ATTESTATION,
        )
        return self.last_attestation

    def persist(self, attestation):
        if not EXTERNAL_PREREQUISITES.issubset(attestation.prerequisites):
            return
        attestor_engine = _TEST_ACTIVATION_ROLE_ENGINES["attestor"]
        with attestor_engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO protocol_activation_deployment (singleton_id, deployment_id) "
                    "VALUES (1, :deployment_id) ON CONFLICT (singleton_id) DO NOTHING"
                ),
                {"deployment_id": attestation.context.deployment_id},
            )
            bound = connection.execute(
                text(
                    "SELECT deployment_id FROM protocol_activation_deployment WHERE singleton_id=1"
                )
            ).scalar_one()
            if bound != attestation.context.deployment_id:
                raise RuntimeError("test deployment binding differs")
            connection.execute(
                text(
                    "INSERT INTO protocol_activation_attestations "
                    "(attestation_id,case_id,deployment_id,attestor_id,schema_revision,"
                    "schema_capability,"
                    "protocol_version,issued_at,valid_until,prerequisites,assertion_digest) "
                    "VALUES (:attestation_id,:case_id,:deployment_id,:attestor_id,:schema_revision,"
                    ":schema_capability,:protocol_version,:issued_at,:valid_until,:prerequisites,"
                    ":assertion_digest)"
                ),
                {
                    "attestation_id": attestation.attestation_id,
                    "case_id": attestation.context.case_id,
                    "deployment_id": attestation.context.deployment_id,
                    "attestor_id": attestation.attestor_id,
                    "schema_revision": attestation.context.schema_revision,
                    "schema_capability": attestation.context.schema_capability,
                    "protocol_version": attestation.context.protocol_version,
                    "issued_at": attestation.issued_at,
                    "valid_until": attestation.valid_until,
                    "prerequisites": list(attestation.prerequisites),
                    "assertion_digest": attestation.assertion_digest,
                },
            )


class _TestActivationExecutionBoundary:
    """Isolated adapter that owns the complete activation transaction."""

    def __init__(self, engine):
        self.engine = engine
        self.backend_pids: list[int] = []
        self.before_commit = None

    def execute(self, request):
        from backend.app.security_admin import approve_and_execute_case

        with DbSession(self.engine) as executor_session:
            self.backend_pids.append(
                executor_session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            result = approve_and_execute_case(
                executor_session,
                case_id=request.case_id,
                decision=request.decision,
                _activation_input=request,
            )
            if self.before_commit is not None:
                self.before_commit()
            executor_session.commit()
            return result.id


@pytest.fixture(autouse=True)
def _install_test_activation_boundary(monkeypatch, protocol_activation_role_engines):
    global _TEST_ACTIVATION_ROLE_ENGINES
    from backend.app import protocol_activation_execution

    _TEST_ACTIVATION_ROLE_ENGINES = protocol_activation_role_engines
    monkeypatch.setattr(
        protocol_activation_execution,
        "_activation_execution",
        _TestActivationExecutionBoundary(protocol_activation_role_engines["executor"]),
    )


def _verified_user(user_id: UUID) -> User:
    return User(
        id=user_id,
        email=f"phase27-{user_id}@example.test",
        password_hash="test-only-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )


def _setup_authorities(session, monkeypatch):
    provider = _IsolatedHostAuthenticator()
    operator_users = (uuid4(), uuid4())
    all_users = (*operator_users, *(uuid4() for _ in range(5)))
    provider.principals = {user_id: (uuid4(), uuid4()) for user_id in all_users}
    session.add_all([_verified_user(user_id) for user_id in all_users])
    session.flush()
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    provider.current_user_id = operator_users[0]
    bootstrap = create_bootstrap_case(
        session,
        first_target_user_id=operator_users[0],
        second_target_user_id=operator_users[1],
        idempotency_key=uuid4(),
    )
    provider.current_user_id = operator_users[1]
    approve_and_execute_case(session, case_id=bootstrap.id, decision="approve")
    session.commit()
    operator_rows = session.exec(
        select(PlatformSecurityOperator).where(PlatformSecurityOperator.revoked_at.is_(None))
    ).all()
    provider.operator_bindings = {row.user_id: (row.id, row.generation) for row in operator_rows}

    authority_users = all_users[2:4]
    recipient_users = all_users[4:]
    provider.bootstrap_authority_users = {1: authority_users[0], 2: authority_users[1]}
    provider.recipient_identity_generations = {user_id: 1 for user_id in recipient_users}
    provider.current_user_id = operator_users[0]
    bootstrap_emergency_custodians(
        session,
        recipient_user_ids=recipient_users,
        idempotency_key=uuid4(),
    )
    session.commit()
    return provider, operator_users


def _activation_case(session, provider, operator_users):
    search_path, visible_users, backend_pid = session.execute(
        text("SELECT current_schemas(false), to_regclass('users'), pg_backend_pid()")
    ).one()
    assert visible_users is not None, (
        "activation case request has no visible users table; "
        f"search_path={search_path}, backend_pid={backend_pid}"
    )
    provider.current_user_id = operator_users[0]
    case = request_protocol_activation(session, idempotency_key=uuid4())
    session.commit()
    return case


def test_activation_is_governed_monotonic_and_records_two_operator_provenance(
    session, test_engine, monkeypatch
):
    from backend.app import protocol_activation

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation, "_activation_readiness", _TestReadinessProvider(session.get_bind())
    )
    provider.current_user_id = operators[1]
    completed = approve_and_execute_case(session, case_id=case.id, decision="approve")
    assert completed.state == "completed"
    session.commit()

    state = session.get(SecurityProtocolState, 1)
    assert state.state == "active"
    assert state.activation_case_id == case.id
    event = session.exec(
        select(PlatformSecurityEvent).where(
            PlatformSecurityEvent.case_id == case.id,
            PlatformSecurityEvent.event_type == "platform.protocol.activated",
        )
    ).one()
    approval = session.exec(
        select(PlatformSecurityApproval).where(PlatformSecurityApproval.case_id == case.id)
    ).one()
    assert event.actor_user_id == operators[0]
    assert event.approver_user_id == operators[1]
    assert approval.decision == "approve"
    assert approval.operator_episode_id == provider.operator_bindings[operators[1]][0]
    provider.current_user_id = operators[0]
    with pytest.raises(SecurityAdministrationError, match="protocol_already_active"):
        request_protocol_activation(session, idempotency_key=uuid4())
    session.rollback()

    with pytest.raises(Exception, match="cannot be downgraded"):
        session.execute(
            text("UPDATE security_protocol_state SET state='prepared' WHERE singleton_id=1")
        )
    session.rollback()
    with test_engine.connect() as migration_connection:
        config = Config("alembic.ini")
        config.attributes["connection"] = migration_connection
        with pytest.raises(RuntimeError, match="active protocol or activation history"):
            command.downgrade(config, "0013_emergency_security")
        migration_connection.rollback()
        assert (
            migration_connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            in SUPPORTED_SCHEMA_REVISIONS
        )
        assert (
            migration_connection.execute(
                text("SELECT state FROM security_protocol_state WHERE singleton_id=1")
            ).scalar_one()
            == "active"
        )


@pytest.mark.parametrize("missing", sorted(EXTERNAL_PREREQUISITES))
def test_each_missing_trusted_readiness_prerequisite_rejects_activation_atomically(
    session, monkeypatch, missing
):
    from backend.app import protocol_activation

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation,
        "_activation_readiness",
        _TestReadinessProvider(session.get_bind(), EXTERNAL_PREREQUISITES - {missing}),
    )
    provider.current_user_id = operators[1]
    with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()

    with DbSession(session.get_bind()) as fresh:
        state = fresh.get(SecurityProtocolState, 1)
        persisted_case = fresh.get(PlatformSecurityCase, case.id)
        approvals = fresh.exec(
            select(PlatformSecurityApproval.id).where(PlatformSecurityApproval.case_id == case.id)
        ).all()
        assert state.state == "prepared" and state.activation_case_id is None
        assert persisted_case.state == "pending"
        assert approvals == []


def test_unconfigured_readiness_fails_closed_and_scanner_can_only_be_unavailable(
    session, monkeypatch
):
    from backend.app import protocol_activation

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation,
        "_activation_readiness",
        protocol_activation._UnavailableActivationReadiness(),
    )
    provider.current_user_id = operators[1]
    with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()
    with pytest.raises(ScannerUnavailable):
        scanner_for_environment("production", mode="development_unscanned")


def test_unavailable_restricted_execution_boundary_fails_closed(session, monkeypatch):
    from backend.app import protocol_activation, protocol_activation_execution

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation, "_activation_readiness", _TestReadinessProvider(session.get_bind())
    )
    monkeypatch.setattr(
        protocol_activation_execution,
        "_activation_execution",
        protocol_activation_execution._UnavailableActivationExecutionBoundary(),
    )
    provider.current_user_id = operators[1]
    with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
        approve_and_execute_case(session, case_id=case.id, decision="approve")

    with DbSession(session.get_bind()) as fresh:
        assert fresh.get(SecurityProtocolState, 1).state == "prepared"
        assert fresh.get(PlatformSecurityCase, case.id).state == "pending"
        assert (
            fresh.exec(
                select(PlatformSecurityApproval.id).where(
                    PlatformSecurityApproval.case_id == case.id
                )
            ).all()
            == []
        )
        assert (
            fresh.exec(
                select(PlatformSecurityEvent.id).where(
                    PlatformSecurityEvent.case_id == case.id,
                    PlatformSecurityEvent.event_type == "platform.protocol.activated",
                )
            ).all()
            == []
        )


def test_emergency_custodians_cannot_substitute_for_activation_operators(session, monkeypatch):
    provider = _IsolatedHostAuthenticator()
    user_id = uuid4()
    provider.principals[user_id] = (uuid4(), uuid4())
    provider.current_user_id = user_id

    class CustodianOnlyProvider:
        def authenticate(self, *, challenge_case_id, payload_digest):
            identity = provider._identity(user_id, challenge_case_id, payload_digest)
            return replace(
                identity,
                operator_episode_id=None,
                operator_generation=None,
                custodian_id=uuid4(),
                custodian_generation=1,
            )

    monkeypatch.setattr(admin_auth, "_host_authenticator", CustodianOnlyProvider())
    with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
        request_protocol_activation(session, idempotency_key=uuid4())


def test_activation_requires_two_person_approval_and_live_custodian_quorum(session, monkeypatch):
    from backend.app import protocol_activation

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation, "_activation_readiness", _TestReadinessProvider(session.get_bind())
    )
    provider.current_user_id = operators[0]
    with pytest.raises(SecurityAdministrationError, match="independent_approval_required"):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()

    custodian_user = next(
        row.user_id
        for row in session.exec(
            text("SELECT user_id FROM emergency_custodians WHERE state='active'")
        ).all()
    )
    session.execute(
        text("UPDATE users SET is_active=false WHERE id=:user_id"), {"user_id": custodian_user}
    )
    session.commit()
    provider.current_user_id = operators[1]
    with pytest.raises(
        SecurityAdministrationError, match="activation_authority_readiness_unavailable"
    ):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()
    with DbSession(session.get_bind()) as fresh:
        assert fresh.get(SecurityProtocolState, 1).state == "prepared"
        assert fresh.get(PlatformSecurityCase, case.id).state == "pending"
        assert (
            fresh.exec(
                select(PlatformSecurityApproval.id).where(
                    PlatformSecurityApproval.case_id == case.id
                )
            ).all()
            == []
        )


def test_activation_case_replay_is_rejected_without_duplicate_history(session, monkeypatch):
    from backend.app import protocol_activation

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation, "_activation_readiness", _TestReadinessProvider(session.get_bind())
    )
    provider.current_user_id = operators[1]
    approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.commit()

    with pytest.raises(SecurityAdministrationError, match="case_not_pending"):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()
    with DbSession(session.get_bind()) as fresh:
        assert (
            fresh.exec(
                select(PlatformSecurityEvent.id).where(
                    PlatformSecurityEvent.case_id == case.id,
                    PlatformSecurityEvent.event_type == "platform.protocol.activated",
                )
            )
            .all()
            .__len__()
            == 1
        )
        assert assess_post_activation_readiness(fresh) == "ready"
        users_before = fresh.execute(
            text("SELECT count(*), sum(auth_version), sum(membership_epoch) FROM users")
        ).one()
        from backend.app import protocol_activation

        monkeypatch.setattr(
            protocol_activation,
            "_activation_readiness",
            _TestReadinessProvider(
                session.get_bind(), EXTERNAL_PREREQUISITES - {"incident_clearance"}
            ),
        )
        assert assess_post_activation_readiness(fresh) == "degraded"
        assert fresh.get(SecurityProtocolState, 1).state == "active"
        assert (
            fresh.execute(
                text("SELECT count(*), sum(auth_version), sum(membership_epoch) FROM users")
            ).one()
            == users_before
        )

        class _UnavailableProvider:
            def attest(self, _context):
                raise OSError("readiness provider unavailable")

        monkeypatch.setattr(protocol_activation, "_activation_readiness", _UnavailableProvider())
        assert assess_post_activation_readiness(fresh) == "degraded"
        assert fresh.get(SecurityProtocolState, 1).state == "active"


def test_activation_audit_failure_rolls_back_case_approval_and_protocol(session, monkeypatch):
    from backend.app import protocol_activation, security_admin

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    monkeypatch.setattr(
        protocol_activation, "_activation_readiness", _TestReadinessProvider(session.get_bind())
    )
    real_append = security_admin.append_platform_security_event

    def fail_activation_audit(*args, **kwargs):
        if kwargs.get("event_type").value == "platform.protocol.activated":
            raise RuntimeError("activation audit failpoint")
        return real_append(*args, **kwargs)

    monkeypatch.setattr(security_admin, "append_platform_security_event", fail_activation_audit)
    provider.current_user_id = operators[1]
    with pytest.raises(RuntimeError, match="activation audit failpoint"):
        approve_and_execute_case(session, case_id=case.id, decision="approve")
    session.rollback()

    with DbSession(session.get_bind()) as fresh:
        assert fresh.get(SecurityProtocolState, 1).state == "prepared"
        assert fresh.get(PlatformSecurityCase, case.id).state == "pending"
        assert (
            fresh.exec(
                select(PlatformSecurityApproval.id).where(
                    PlatformSecurityApproval.case_id == case.id
                )
            ).all()
            == []
        )
        assert (
            fresh.exec(
                select(PlatformSecurityEvent.id).where(
                    PlatformSecurityEvent.case_id == case.id,
                    PlatformSecurityEvent.event_type == "platform.protocol.activated",
                )
            ).all()
            == []
        )


def test_concurrent_activation_attempts_serialize_on_governance(session, monkeypatch):
    from backend.app.protocol_activation import ActivationReadinessContext
    from backend.app.protocol_activation_execution import ActivationExecutionInput

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    readiness_provider = _TestReadinessProvider(session.get_bind())
    attestation = readiness_provider.attest(
        ActivationReadinessContext(
            case_id=case.id,
            deployment_id=readiness_provider.deployment_id,
            schema_revision=REQUIRED_SCHEMA_REVISION,
            schema_capability="account_security_v4",
            protocol_version=1,
        )
    )
    readiness_provider.persist(attestation)
    identity = provider._identity(operators[1], case.id, case.requester_payload_digest)
    request = ActivationExecutionInput(case.id, "approve", identity, attestation)
    engine = session.get_bind()
    boundary = _TEST_ACTIVATION_ROLE_ENGINES and _TestActivationExecutionBoundary(
        _TEST_ACTIVATION_ROLE_ENGINES["executor"]
    )
    first_mutated = Event()
    release_first = Event()

    def hold_before_commit():
        first_mutated.set()
        if not release_first.wait(15):
            raise TimeoutError("activation owner was not released")

    boundary.before_commit = hold_before_commit

    def first_attempt():
        boundary.execute(request)
        return "completed"

    def second_attempt():
        if not first_mutated.wait(12):
            raise TimeoutError("first activation did not reach its mutation boundary")
        try:
            boundary.execute(request)
        except SecurityAdministrationError as error:
            return error.code
        raise AssertionError("the replayed activation unexpectedly succeeded")

    executor = ThreadPoolExecutor(max_workers=2)
    first = executor.submit(first_attempt)
    second = executor.submit(second_attempt)
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and len(boundary.backend_pids) < 2:
            if first.done() and not first_mutated.is_set():
                first.result()
            time.sleep(0.01)
        assert len(boundary.backend_pids) >= 2
        first_pid, second_pid = boundary.backend_pids[:2]
        assert second_pid != first_pid
        blocked_by_first = False
        while time.monotonic() < deadline:
            with engine.connect() as observer:
                blockers = observer.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": second_pid}
                ).scalar_one()
            if first_pid in blockers:
                blocked_by_first = True
                break
            time.sleep(0.01)
        assert blocked_by_first, "second activation did not block on the first transaction"
    finally:
        release_first.set()
    assert first.result(timeout=20) == "completed"
    assert second.result(timeout=20) == "case_not_pending"
    executor.shutdown(wait=True, cancel_futures=True)

    with DbSession(engine) as fresh:
        state = fresh.get(SecurityProtocolState, 1)
        assert state.state == "active" and state.activation_case_id == case.id
        assert (
            len(
                fresh.exec(
                    select(PlatformSecurityApproval.id).where(
                        PlatformSecurityApproval.case_id == case.id
                    )
                ).all()
            )
            == 1
        )


@pytest.mark.parametrize("expiring_proof", ["requester", "approver", "readiness"])
def test_activation_revalidates_proofs_after_governance_lock_wait(
    session, monkeypatch, expiring_proof
):
    from backend.app import protocol_activation, protocol_activation_execution

    provider, operators = _setup_authorities(session, monkeypatch)
    case = _activation_case(session, provider, operators)
    readiness = _TestReadinessProvider(session.get_bind(), lifetime=timedelta(seconds=2))
    monkeypatch.setattr(protocol_activation, "_activation_readiness", readiness)
    boundary = protocol_activation_execution._activation_execution
    engine = session.get_bind()
    blocker = engine.connect()
    blocker_pid = blocker.execute(text("SELECT pg_backend_pid()")).scalar_one()
    blocker.execute(
        text(
            "SELECT singleton_id FROM platform_security_governance WHERE singleton_id=1 FOR UPDATE"
        )
    ).one()

    expiry = datetime.now(UTC) + timedelta(seconds=2)
    if expiring_proof in {"requester", "approver"}:
        provider.valid_until_override = expiry

    worker_pid: list[int] = []

    def run_service():
        with DbSession(engine) as worker:
            worker_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            if expiring_proof != "requester":
                worker.rollback()
            provider.current_user_id = operators[0 if expiring_proof == "requester" else 1]
            try:
                if expiring_proof == "requester":
                    request_protocol_activation(worker, idempotency_key=uuid4())
                else:
                    approve_and_execute_case(worker, case_id=case.id, decision="approve")
            except Exception as error:
                worker.rollback()
                return error
            raise AssertionError("expired proof unexpectedly authorized activation")

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(run_service)
    try:
        deadline = time.monotonic() + 5
        observed = False
        while time.monotonic() < deadline and (
            not worker_pid or (expiring_proof != "requester" and not boundary.backend_pids)
        ):
            time.sleep(0.01)
        assert worker_pid and worker_pid[0] != blocker_pid
        blocked_pid = worker_pid[0] if expiring_proof == "requester" else boundary.backend_pids[-1]
        assert blocked_pid != blocker_pid
        while time.monotonic() < deadline:
            with engine.connect() as observer:
                blockers = observer.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": blocked_pid}
                ).scalar_one()
            if blocker_pid in blockers:
                observed = True
                break
            time.sleep(0.01)
        assert observed, "service did not block on the governance lock"
        if expiring_proof == "readiness":
            assert readiness.last_attestation is not None
            expiry = readiness.last_attestation.valid_until
        while datetime.now(UTC) <= expiry:
            time.sleep(0.01)
        blocker.commit()
    finally:
        blocker.rollback()
        blocker.close()
    result = future.result(timeout=8)
    executor.shutdown(wait=True, cancel_futures=True)
    if expiring_proof == "requester":
        assert isinstance(result, SecurityAdministrationError)
        assert result.code == "activation_authentication_expired"
        with DbSession(engine) as fresh:
            assert fresh.exec(
                select(PlatformSecurityCase.id).where(
                    PlatformSecurityCase.operation_type == "activate_protocol"
                )
            ).all() == [case.id]
    elif expiring_proof == "approver":
        assert isinstance(result, SecurityAdministrationError)
        assert result.code == "activation_authentication_expired"
    else:
        assert isinstance(result, admin_auth.AdministrativeAuthenticationUnavailable)

    with DbSession(engine) as fresh:
        assert fresh.get(SecurityProtocolState, 1).state == "prepared"
        assert fresh.get(PlatformSecurityCase, case.id).state == "pending"
        assert (
            fresh.exec(
                select(PlatformSecurityApproval.id).where(
                    PlatformSecurityApproval.case_id == case.id
                )
            ).all()
            == []
        )


def test_activation_attestation_enforces_deployment_binding_and_five_minute_boundaries():
    from backend.app.protocol_activation import (
        _TRUSTED_ATTESTATION,
        MAX_ATTESTATION_AGE,
        MAX_ATTESTATION_VALIDITY,
        ActivationReadinessContext,
        validate_activation_attestation,
    )

    case_id, deployment_id = uuid4(), uuid4()
    now = datetime.now(UTC)

    def evidence(*, issued_at, valid_until, bound_deployment=deployment_id, bound_case=case_id):
        return TrustedActivationAttestation(
            context=ActivationReadinessContext(
                case_id=bound_case,
                deployment_id=bound_deployment,
                schema_revision=REQUIRED_SCHEMA_REVISION,
                schema_capability="account_security_v4",
                protocol_version=1,
            ),
            attestation_id=uuid4(),
            attestor_id=uuid4(),
            prerequisites=EXTERNAL_PREREQUISITES,
            assertion_digest=hashlib.sha256(b"trusted readiness").digest(),
            issued_at=issued_at,
            valid_until=valid_until,
            _proof=_TRUSTED_ATTESTATION,
        )

    valid = evidence(
        issued_at=now - timedelta(seconds=299),
        valid_until=now + timedelta(seconds=1),
    )
    validate_activation_attestation(
        valid, case_id=case_id, deployment_id=deployment_id, decision_time=now
    )
    exact_validity = evidence(
        issued_at=now - timedelta(seconds=1),
        valid_until=now + MAX_ATTESTATION_VALIDITY - timedelta(seconds=1),
    )
    validate_activation_attestation(
        exact_validity, case_id=case_id, deployment_id=deployment_id, decision_time=now
    )

    invalid = (
        evidence(issued_at=now + timedelta(microseconds=1), valid_until=now + timedelta(seconds=1)),
        evidence(issued_at=now - MAX_ATTESTATION_AGE, valid_until=now + timedelta(seconds=1)),
        evidence(issued_at=now - timedelta(seconds=1), valid_until=now),
        evidence(issued_at=now - timedelta(seconds=1), valid_until=now + timedelta(seconds=301)),
        evidence(
            issued_at=now - timedelta(seconds=1),
            valid_until=now + timedelta(seconds=1),
            bound_deployment=uuid4(),
        ),
        evidence(
            issued_at=now - timedelta(seconds=1),
            valid_until=now + timedelta(seconds=1),
            bound_case=uuid4(),
        ),
        replace(
            valid,
            context=replace(valid.context, schema_revision="0013_emergency_security"),
        ),
        replace(valid, context=replace(valid.context, schema_capability="account_security_v3")),
        replace(valid, context=replace(valid.context, protocol_version=2)),
        replace(valid, assertion_digest=b"short"),
    )
    for attestation in invalid:
        with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
            validate_activation_attestation(
                attestation,
                case_id=case_id,
                deployment_id=deployment_id,
                decision_time=now,
            )
