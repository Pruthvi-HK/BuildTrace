import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event, local
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session as DbSession
from sqlmodel import select

from alembic import command
from backend.app import admin_auth, emergency_security
from backend.app.account_lifecycle import (
    change_password,
    lease_cleanup_operation,
    process_cleanup_operation,
)
from backend.app.account_security import (
    AccountSecurityRejected,
    issue_account_token,
    redeem_recovery_or_claim,
)
from backend.app.admin_auth import (
    AdministrativeAuthenticationUnavailable,
    EmergencyIncidentClearanceEvidence,
    EmergencyRestorationIdentityEvidence,
    VerifiedAdministrativeIdentity,
)
from backend.app.authorization import AccountAuthorizationFailure, require_account_eligible
from backend.app.email_delivery import TestCaptureAdapter, deliver_one
from backend.app.emergency_security import (
    EmergencySecurityError,
    approve_emergency_custodian_change,
    approve_emergency_restoration,
    bootstrap_emergency_custodians,
    issue_emergency_restoration_challenge,
    reconcile_overdue_hold_reviews,
    request_emergency_account_hold,
    request_emergency_custodian_change,
    request_emergency_restoration,
    review_emergency_account_hold,
)
from backend.app.models import (
    AccountLifecycleOperation,
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityHold,
    EmailVerificationState,
    EmergencyCustodian,
    EmergencyCustodianBootstrap,
    EmergencyRestorationChallenge,
    Membership,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityCaseTarget,
    PlatformSecurityEvent,
    PlatformSecurityOperator,
    Project,
    ProjectEmergencySuccessorDesignation,
    ProjectRole,
    ProjectSecurityEvent,
    SecurityEmailOutbox,
    User,
)
from backend.app.project_emergency import (
    accept_project_successor,
    designate_project_successor,
    execute_emergency_leadership_transfer,
    request_emergency_leadership_transfer,
    withdraw_project_successor_consent,
)
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password
from backend.app.security_admin import (
    SecurityAdministrationError,
    approve_and_execute_case,
    create_bootstrap_case,
    request_operator_provision,
    request_operator_revocation,
)
from backend.app.transaction_preflight import (
    PreflightTransactionStateError,
    preflight_session,
)


class _TestOnlyHostAuthenticator:
    """Test adapter; never imported by application command modules."""

    def __init__(self, principals: dict[UUID, tuple[UUID, UUID, UUID]]):
        self.principals = principals
        self.current_user_id: UUID | None = None
        self.operator_bindings: dict[UUID, tuple[UUID, int]] = {}
        self.verification_events: dict[tuple[UUID, UUID], UUID] = {}
        self.target_identity_requests: list[UUID] = []
        self.bootstrap_authority_users: dict[int, UUID] = {}
        self.recipient_identity_generations: dict[UUID, int] = {}
        self.custodian_bindings: dict[UUID, tuple[UUID, int]] = {}

    def _identity(self, user_id, challenge_case_id, payload_digest, *, operator=None):
        operator = operator or self.operator_bindings.get(user_id)
        provider_id, human_subject_id, _initial_event = self.principals[user_id]
        verification_event_id = self.verification_events.setdefault(
            (challenge_case_id, user_id), uuid4()
        )
        return VerifiedAdministrativeIdentity(
            user_id=user_id,
            human_subject_id=human_subject_id,
            verification_event_id=verification_event_id,
            provider_id=provider_id,
            authenticated_at=datetime.now(UTC),
            assurance="hardware_mfa",
            challenge_case_id=challenge_case_id,
            payload_digest=payload_digest,
            operator_episode_id=operator[0] if operator else None,
            operator_generation=operator[1] if operator else None,
            _proof=admin_auth._PRODUCTION_PROOF,
        )

    def authenticate(self, *, challenge_case_id, payload_digest):
        assert self.current_user_id is not None
        return self._identity(self.current_user_id, challenge_case_id, payload_digest)

    def authenticate_bootstrap_custodian(self, *, challenge_case_id, payload_digest):
        assert self.current_user_id is not None
        return self._identity(self.current_user_id, challenge_case_id, payload_digest)

    def authenticate_target(self, *, user_id, challenge_case_id, payload_digest):
        self.target_identity_requests.append(user_id)
        return self._identity(user_id, challenge_case_id, payload_digest)

    def authenticate_emergency_bootstrap_authority(
        self, *, slot, challenge_case_id, target_set_digest, payload_digest
    ):
        user_id = self.bootstrap_authority_users[slot]
        identity = self._identity(user_id, challenge_case_id, payload_digest)
        return replace(
            identity,
            bootstrap_authority_slot=slot,
            target_set_digest=target_set_digest,
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )

    def authenticate_emergency_bootstrap_recipient(
        self, *, user_id, challenge_case_id, target_set_digest, payload_digest
    ):
        identity = self._identity(user_id, challenge_case_id, payload_digest)
        return replace(
            identity,
            target_set_digest=target_set_digest,
            identity_generation=self.recipient_identity_generations[user_id],
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )

    def authenticate_emergency_custodian(
        self, *, custodian_id, generation, challenge_case_id, payload_digest
    ):
        match = next(
            (
                (user_id, binding[1])
                for user_id, binding in self.custodian_bindings.items()
                if binding == (custodian_id, generation)
            ),
            None,
        )
        if match is None:
            raise admin_auth.AdministrativeAuthenticationUnavailable(
                "Trusted emergency custodian authentication is unavailable"
            )
        user_id, current_generation = match
        assert current_generation == generation
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest),
            custodian_id=custodian_id,
            custodian_generation=generation,
        )

    def authenticate_emergency_custodian_recipient(
        self, *, user_id, challenge_case_id, payload_digest
    ):
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest),
            identity_generation=self.recipient_identity_generations[user_id],
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )


class _ThreadBoundHostAuthenticator(_TestOnlyHostAuthenticator):
    def __init__(self, principals):
        self.context = local()
        super().__init__(principals)

    @property
    def current_user_id(self):
        return getattr(self.context, "user_id", None)

    @current_user_id.setter
    def current_user_id(self, user_id):
        self.context.user_id = user_id


@contextmanager
def _isolated_operator_schema(engine):
    schema = f"stage5a_operator_{uuid4().hex}"
    connection = engine.connect()
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.commit()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "0010_security_operators")
        connection.commit()
        yield schema
    finally:
        try:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()
        finally:
            connection.close()


@contextmanager
def _isolated_emergency_schema(engine):
    schema = f"stage5a_emergency_governance_{uuid4().hex}"
    connection = engine.connect()
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.commit()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        connection.commit()
        yield connection
    finally:
        try:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()
        finally:
            connection.close()


@contextmanager
def _operator_schema_connection(engine, schema):
    connection = engine.connect()
    connection.exec_driver_sql(f'SET search_path TO "{schema}"')
    connection.commit()
    try:
        yield connection
    finally:
        connection.rollback()
        connection.exec_driver_sql("RESET search_path")
        connection.commit()
        connection.close()


def _compete_on_governance_lock(
    engine, schema, provider, first_user, second_user, operation, second_operation=None
):
    lock_held = Event()
    first_operation_ready = Event()
    release_lock = Event()
    first_lock_at: list[float] = []
    first_connection = engine.connect()
    second_connection = engine.connect()
    for connection in (first_connection, second_connection):
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
    second_governance_requested = Event()
    second_request_at: list[float] = []
    captured_second_pid: list[int] = []
    captured_first_pid: list[int] = []
    first_transaction_after_commit: list[bool] = []
    blocker_observed_at: list[float] = []
    release_at: list[float] = []

    def observe_first_governance_lock(_conn, _cursor, statement, _params, _context, _many):
        if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
            first_lock_at.append(time.monotonic())
            lock_held.set()

    event.listen(first_connection, "after_cursor_execute", observe_first_governance_lock)

    def observe_second_governance_request(_conn, _cursor, statement, _params, _context, _many):
        if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
            second_governance_requested.set()
            second_request_at.append(time.monotonic())

    event.listen(second_connection, "before_cursor_execute", observe_second_governance_request)

    def invoke(connection, user_id, second=False):
        with DbSession(connection) as worker_session:
            provider.current_user_id = user_id
            # Keep transaction ownership inside the Session. Executing this
            # query on the raw Connection first would create an external
            # transaction that Session.commit() does not own or finish.
            backend_pid = worker_session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            (captured_second_pid if second else captured_first_pid).append(backend_pid)
            try:
                selected_operation = second_operation if second and second_operation else operation
                result = selected_operation(worker_session)
                result_value = getattr(result, "id", result)
                if not second:
                    # Let the actual service finish while retaining its transaction
                    # lock, then start the waiter immediately before the commit.
                    first_operation_ready.set()
                    if not release_lock.wait(timeout=8):
                        raise TimeoutError("governance-lock race was not released")
                worker_session.commit()
                if not second:
                    first_transaction_after_commit.append(connection.in_transaction())
                return ("ok", result_value)
            except SecurityAdministrationError as exc:
                worker_session.rollback()
                return ("denied", exc.code)
            except EmergencySecurityError as exc:
                worker_session.rollback()
                return ("denied", exc.code)
            except BaseException:
                worker_session.rollback()
                raise

    executor = ThreadPoolExecutor(max_workers=2)
    try:
        first_future = executor.submit(invoke, first_connection, first_user)
        assert lock_held.wait(timeout=5), "first operation did not acquire governance lock"
        assert first_operation_ready.wait(timeout=8), (
            "first service operation did not reach its commit boundary"
        )
        observation_deadline = time.monotonic() + 1.5
        second_future = executor.submit(invoke, second_connection, second_user, True)
        assert second_governance_requested.wait(
            timeout=max(0.0, observation_deadline - time.monotonic())
        ), "second operation did not request the governance lock"
        assert captured_second_pid, "second operation backend PID was not captured"
        second_pid = captured_second_pid[0]
        # Observe the waiter promptly, leaving headroom inside the unchanged
        # three-second transaction-local PostgreSQL lock timeout.
        deadline = observation_deadline
        blocked = False
        blockers: list[int] = []
        wait_event = None
        with engine.connect() as observer:
            while time.monotonic() < deadline:
                blockers = observer.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": second_pid}
                ).scalar_one()
                if blockers:
                    blocker_observed_at.append(time.monotonic())
                    blocked = True
                    break
                time.sleep(0.005)
            if not blocked:
                wait_state = observer.execute(
                    text("SELECT wait_event_type, wait_event FROM pg_stat_activity WHERE pid=:pid"),
                    {"pid": second_pid},
                ).one_or_none()
                if wait_state is not None:
                    wait_event = tuple(wait_state)
        first_pid = captured_first_pid[0]
        assert blocked and first_pid in blockers, (
            "second operation did not show a PostgreSQL blocker before the 3-second "
            f"transaction-local lock timeout; first_pid={first_pid}, second_pid={second_pid}, "
            f"blockers={blockers}, wait_event={wait_event}, "
            f"elapsed_until_blocker="
            f"{(blocker_observed_at[0] - second_request_at[0]) if blocker_observed_at else None}"
        )
        release_at.append(time.monotonic())
        release_lock.set()
        first_result = first_future.result(timeout=8)
        first_finished_at = time.monotonic()
        assert first_transaction_after_commit == [False], (
            "first worker Session.commit() left a connection-owned transaction open"
        )
        try:
            second_result = second_future.result(timeout=8)
        except BaseException as exc:
            raise AssertionError(
                "second serialized operation failed after the observed governance wait; "
                f"first_pid={first_pid}, second_pid={second_pid}, blockers={blockers}, "
                f"request_to_blocker="
                f"{blocker_observed_at[0] - second_request_at[0]}, "
                f"blocker_to_release={release_at[0] - blocker_observed_at[0]}, "
                f"release_to_first_commit={first_finished_at - release_at[0]}"
            ) from exc
        return first_result, second_result
    finally:
        release_lock.set()
        executor.shutdown(wait=True, cancel_futures=True)
        event.remove(first_connection, "after_cursor_execute", observe_first_governance_lock)
        event.remove(second_connection, "before_cursor_execute", observe_second_governance_request)
        for connection in (first_connection, second_connection):
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.commit()
            connection.close()


def _reset_pooled_search_path(connection):
    """Restore session-scoped search_path before a connection re-enters a pool."""
    connection.rollback()
    connection.exec_driver_sql("RESET search_path")
    connection.commit()


def _compete_on_account_lock(
    engine, schema, first_user, second_user, first_operation, second_operation
):
    """Run two service paths against one Account row and prove PostgreSQL blocking."""
    from fastapi import HTTPException

    from backend.app.services import NotFoundError, UnauthorizedError

    first_ready, release_first, second_requested = Event(), Event(), Event()
    first_pid: list[int] = []
    second_pid: list[int] = []
    first_connection, second_connection = engine.connect(), engine.connect()
    for connection in (first_connection, second_connection):
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()

    def wait_for_account_lock(_conn, _cursor, statement, _params, _context, _many):
        normalized = statement.upper()
        if "FOR UPDATE" in normalized or "FOR SHARE" in normalized:
            second_requested.set()

    event.listen(second_connection, "before_cursor_execute", wait_for_account_lock)

    def invoke(connection, operation, is_first):
        with DbSession(connection) as worker:
            pid = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
            (first_pid if is_first else second_pid).append(pid)
            try:
                value = (
                    operation(worker, first_ready, release_first) if is_first else operation(worker)
                )
                if is_first:
                    first_ready.set()
                    if not release_first.wait(timeout=8):
                        raise TimeoutError("account-lock race release timed out")
                    worker.commit()
                else:
                    worker.commit()
                return ("ok", getattr(value, "id", value))
            except EmergencySecurityError as exc:
                worker.rollback()
                return ("denied", exc.code)
            except AccountSecurityRejected:
                worker.rollback()
                return ("denied", "account_security_rejected")
            except NotFoundError:
                worker.rollback()
                return ("denied", "not_found")
            except UnauthorizedError:
                worker.rollback()
                return ("denied", "unauthorized")
            except HTTPException as exc:
                worker.rollback()
                return ("denied", f"http_{exc.status_code}")
            except BaseException:
                worker.rollback()
                raise

    executor = ThreadPoolExecutor(max_workers=2)
    try:
        first_future = executor.submit(invoke, first_connection, first_operation, True)
        if not first_ready.wait(timeout=8):
            if first_future.done():
                first_future.result()
            raise AssertionError("first operation did not reach its lock boundary")
        second_future = executor.submit(invoke, second_connection, second_operation, False)
        if not second_requested.wait(timeout=2):
            if second_future.done():
                second_future.result()
            raise AssertionError("second service did not request the account row lock")
        second_backend = second_pid[0]
        deadline = time.monotonic() + 1.5
        blockers: list[int] = []
        with engine.connect() as observer:
            while time.monotonic() < deadline:
                blockers = observer.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": second_backend}
                ).scalar_one()
                if blockers:
                    break
                time.sleep(0.005)
        assert first_pid[0] in blockers, (
            f"expected account row lock blocker {first_pid[0]}, observed {blockers}"
        )
        release_first.set()
        first_result = first_future.result(timeout=8)
        second_result = second_future.result(timeout=8)
        return first_result, second_result
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)
        event.remove(second_connection, "before_cursor_execute", wait_for_account_lock)
        for connection in (first_connection, second_connection):
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.commit()
            connection.close()


def _verified_user(user_id: UUID) -> User:
    return User(
        id=user_id,
        email=f"operator-{user_id}@example.test",
        password_hash="test-only-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )


def test_unconfigured_production_boundary_fails_closed(monkeypatch):
    monkeypatch.setattr(
        admin_auth, "_host_authenticator", admin_auth._UnconfiguredHostAuthenticator()
    )
    with pytest.raises(AdministrativeAuthenticationUnavailable):
        admin_auth.authenticate_host_operator(challenge_case_id=uuid4(), payload_digest=b"x" * 32)


def test_operator_identity_requires_episode_binding(monkeypatch):
    user_id = uuid4()

    class ForgedProvider:
        def authenticate(self, *, challenge_case_id, payload_digest):
            return VerifiedAdministrativeIdentity(
                user_id=user_id,
                human_subject_id=uuid4(),
                verification_event_id=uuid4(),
                provider_id=uuid4(),
                authenticated_at=datetime.now(UTC),
                assurance="hardware_mfa",
                challenge_case_id=challenge_case_id,
                payload_digest=payload_digest,
                operator_episode_id=None,
                operator_generation=None,
                _proof=admin_auth._PRODUCTION_PROOF,
            )

    monkeypatch.setattr(admin_auth, "_host_authenticator", ForgedProvider())
    with pytest.raises(AdministrativeAuthenticationUnavailable):
        admin_auth.authenticate_host_operator(challenge_case_id=uuid4(), payload_digest=b"x" * 32)


def test_bootstrap_requires_two_bound_custodians_and_is_atomic(session, monkeypatch):
    first_id, second_id = uuid4(), uuid4()
    session.add_all([_verified_user(first_id), _verified_user(second_id)])
    session.flush()
    principals = {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id)}
    provider = _TestOnlyHostAuthenticator(principals)
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    provider.current_user_id = first_id
    case = create_bootstrap_case(
        session,
        first_target_user_id=first_id,
        second_target_user_id=second_id,
        idempotency_key=uuid4(),
    )
    provider.current_user_id = second_id
    completed = approve_and_execute_case(session, case_id=case.id, decision="approve")
    assert completed.state == "completed"
    assert (
        session.exec(
            select(PlatformSecurityOperator).where(PlatformSecurityOperator.revoked_at.is_(None))
        )
        .all()
        .__len__()
        == 2
    )
    third_user = uuid4()
    session.add(_verified_user(third_user))
    provider.principals[third_user] = (uuid4(), uuid4(), uuid4())
    session.flush()
    operators = session.exec(
        select(PlatformSecurityOperator).where(PlatformSecurityOperator.revoked_at.is_(None))
    ).all()
    provider.operator_bindings = {row.user_id: (row.id, row.generation) for row in operators}
    provider.current_user_id = first_id
    provision_case = request_operator_provision(
        session, target_user_id=third_user, idempotency_key=uuid4()
    )
    provider.current_user_id = second_id
    assert (
        approve_and_execute_case(session, case_id=provision_case.id, decision="approve").state
        == "completed"
    )
    new_episode = session.exec(
        select(PlatformSecurityOperator).where(
            PlatformSecurityOperator.user_id == third_user,
            PlatformSecurityOperator.revoked_at.is_(None),
        )
    ).one()
    provider.current_user_id = first_id
    revoke_case = request_operator_revocation(
        session, target_user_id=third_user, idempotency_key=uuid4()
    )
    provider.current_user_id = second_id
    assert (
        approve_and_execute_case(session, case_id=revoke_case.id, decision="approve").state
        == "completed"
    )
    assert new_episode.revoked_at is not None
    assert (
        session.exec(
            select(PlatformSecurityOperator).where(PlatformSecurityOperator.revoked_at.is_(None))
        )
        .all()
        .__len__()
        == 2
    )
    session.exec(text("SET CONSTRAINTS ALL IMMEDIATE"))
    session.rollback()


def test_emergency_hold_does_not_require_target_identity_proof(session, monkeypatch):
    from backend.app.email_delivery import TestCaptureAdapter
    from backend.app.models import OrganizationAuditEvent, OrganizationRole, OrganizationType
    from backend.app.organization_services import (
        accept_invitation,
        cancel_invitation,
        change_member,
        create_department,
        create_invitation,
        create_organization,
        update_organization,
    )
    from backend.app.schemas import ProjectCreate, ProjectUpdate
    from backend.app.services import (
        ForbiddenError,
        NotFoundError,
        UnauthorizedError,
        add_project_member,
        create_project_with_leader,
        get_project_for_member,
        update_project,
    )

    first_id, second_id, target_id = uuid4(), uuid4(), uuid4()
    first = _verified_user(first_id)
    second = _verified_user(second_id)
    target = _verified_user(target_id)
    original_password_hash = target.password_hash
    target.membership_epoch = 2
    leader = _verified_user(uuid4())
    session.add_all([first, second, target, leader])
    session.flush()
    recovery_token, raw_recovery_token = issue_account_token(
        session,
        user=target,
        email=target.email,
        purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
    )
    session.commit()
    owner_principal = AuthenticatedPrincipal(target.id, target.auth_version)
    admin_principal = AuthenticatedPrincipal(leader.id, leader.auth_version)
    organization = create_organization(
        session, owner_principal, OrganizationType.ACADEMIC, f"Held owner {uuid4()}"
    )
    organization_id = organization.id
    delivery = TestCaptureAdapter()
    create_invitation(
        session, organization_id, owner_principal, leader.email, "hold-test", delivery
    )
    accept_invitation(session, delivery.messages[0].token, admin_principal)
    change_member(
        session, organization_id, leader.id, owner_principal, "role", OrganizationRole.ADMIN
    )
    linked_project, _ = create_project_with_leader(
        session,
        admin_principal,
        ProjectCreate(name="Before owner hold", organization_id=organization_id),
    )
    assert linked_project.organization_id == organization_id
    linked_project_id = linked_project.id
    member, invitee = (_verified_user(uuid4()) for _ in range(2))
    session.add_all([member, invitee])
    session.commit()
    member_id, invitee_id = member.id, invitee.id
    member_principal = AuthenticatedPrincipal(member_id, member.auth_version)
    invitee_principal = AuthenticatedPrincipal(invitee_id, invitee.auth_version)
    create_invitation(
        session, organization_id, owner_principal, member.email, "hold-test", delivery
    )
    accept_invitation(session, delivery.messages[-1].token, member_principal)
    add_project_member(session, leader.id, linked_project_id, member_id, ProjectRole.STUDENT)
    pending = create_invitation(
        session, organization_id, owner_principal, invitee.email, "hold-test", delivery
    )
    pending_id, pending_token = pending.id, delivery.messages[-1].token
    project = Project(name="Held membership remains historical", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    held_membership = Membership(
        project_id=project.id,
        user_id=target_id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=1,
    )
    session.add_all(
        [
            Membership(
                project_id=project.id,
                user_id=leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=leader.membership_epoch,
            ),
            held_membership,
        ]
    )
    session.flush()
    principals = {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id)}
    provider = _TestOnlyHostAuthenticator(principals)
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    provider.current_user_id = first_id
    case = create_bootstrap_case(
        session,
        first_target_user_id=first_id,
        second_target_user_id=second_id,
        idempotency_key=uuid4(),
    )
    provider.current_user_id = second_id
    approve_and_execute_case(session, case_id=case.id, decision="approve")
    operators = session.exec(
        select(PlatformSecurityOperator).where(PlatformSecurityOperator.revoked_at.is_(None))
    ).all()
    for operator in operators:
        provider.operator_bindings[operator.user_id] = (operator.id, operator.generation)
    provider.current_user_id = first_id
    target_identity_requests_before = list(provider.target_identity_requests)
    hold = request_emergency_account_hold(
        session,
        target_user_id=target_id,
        expected_auth_version=target.auth_version,
        idempotency_key=uuid4(),
    )
    session.commit()
    persisted = session.get(User, target_id)
    assert hold.prior_state == "active_verified"
    assert persisted is not None
    assert persisted.auth_version == 2
    assert persisted.membership_epoch == 2
    assert persisted.security_held_at is not None
    assert persisted.is_active is True
    assert provider.target_identity_requests == target_identity_requests_before
    assert hold.hold_case_id != case.id
    with pytest.raises(AccountAuthorizationFailure):
        require_account_eligible(
            session,
            target_id,
            principal=AuthenticatedPrincipal(user_id=target_id, auth_version=1),
        )
    audit_ids = select(OrganizationAuditEvent.id).where(
        OrganizationAuditEvent.organization_id == organization_id
    )
    audit_before = set(session.exec(audit_ids).all())
    with pytest.raises(NotFoundError, match="Organization not found"):
        create_project_with_leader(
            session,
            admin_principal,
            ProjectCreate(name="During owner hold", organization_id=organization_id),
        )
    session.rollback()
    assert set(session.exec(audit_ids).all()) == audit_before
    assert session.exec(select(Project).where(Project.name == "During owner hold")).first() is None
    suspended = change_member(session, organization_id, member_id, admin_principal, "suspend")
    assert suspended.state == "suspended"
    audit_after_suspension = set(session.exec(audit_ids).all())
    for mutate in (
        lambda: change_member(session, organization_id, member_id, admin_principal, "restore"),
        lambda: create_department(session, organization_id, admin_principal, "Denied division"),
        lambda: update_organization(session, organization_id, admin_principal, name="Denied"),
        lambda: update_project(
            session, admin_principal.user_id, linked_project_id, ProjectUpdate(name="Denied")
        ),
        lambda: create_invitation(
            session, organization_id, admin_principal, invitee.email, "hold-test", delivery
        ),
    ):
        with pytest.raises(ForbiddenError, match="containment"):
            mutate()
        session.rollback()
    with pytest.raises(NotFoundError, match="Invitation not found"):
        accept_invitation(session, pending_token, invitee_principal)
    session.rollback()
    with pytest.raises(NotFoundError):
        get_project_for_member(session, linked_project_id, member_id)
    session.rollback()
    assert set(session.exec(audit_ids).all()) == audit_after_suspension
    cancelled = cancel_invitation(session, organization_id, pending_id, admin_principal)
    assert cancelled.state == "cancelled"

    with pytest.raises(UnauthorizedError):
        create_project_with_leader(
            session,
            AuthenticatedPrincipal(user_id=target_id, auth_version=1),
            ProjectCreate(name="Held account must not create a project"),
        )
    session.rollback()
    assert (
        session.exec(
            select(Project).where(Project.name == "Held account must not create a project")
        ).first()
        is None
    )
    with pytest.raises(AccountSecurityRejected):
        redeem_recovery_or_claim(
            session,
            raw_token=raw_recovery_token,
            new_password="replacement-password-456",
            purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    session.rollback()
    session.refresh(target)
    assert target.password_hash == original_password_hash
    assert session.get(AccountRecoveryToken, recovery_token.id).consumed_at is None
    lease = lease_cleanup_operation(session)
    assert lease is not None and lease[0] == hold.cleanup_operation_id
    assert process_cleanup_operation(session, *lease)
    session.expire_all()
    assert session.get(Membership, held_membership.id).left_at is None
    session.exec(text("SET CONSTRAINTS ALL IMMEDIATE"))


@pytest.mark.parametrize("failure", ["untrusted_initiator", "stale_target_version"])
def test_emergency_hold_rejects_untrusted_or_stale_request_without_mutation(
    session, monkeypatch, failure
):
    target = _verified_user(uuid4())
    session.add(target)
    session.commit()
    if failure == "untrusted_initiator":
        monkeypatch.setattr(
            admin_auth, "_host_authenticator", admin_auth._UnconfiguredHostAuthenticator()
        )
        expected_version = target.auth_version
        expected_exception = AdministrativeAuthenticationUnavailable
    else:
        first_id, second_id = uuid4(), uuid4()
        session.add_all([_verified_user(first_id), _verified_user(second_id)])
        session.flush()
        provider = _TestOnlyHostAuthenticator(
            {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id)}
        )
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        provider.current_user_id = first_id
        bootstrap = create_bootstrap_case(
            session,
            first_target_user_id=first_id,
            second_target_user_id=second_id,
            idempotency_key=uuid4(),
        )
        provider.current_user_id = second_id
        approve_and_execute_case(session, case_id=bootstrap.id, decision="approve")
        active_operators = session.exec(
            select(PlatformSecurityOperator).where(
                PlatformSecurityOperator.revoked_at.is_(None),
                PlatformSecurityOperator.suspended_at.is_(None),
            )
        ).all()
        provider.operator_bindings = {
            row.user_id: (row.id, row.generation) for row in active_operators
        }
        provider.current_user_id = first_id
        expected_version = target.auth_version + 1
        expected_exception = EmergencySecurityError

    with pytest.raises(expected_exception):
        request_emergency_account_hold(
            session,
            target_user_id=target.id,
            expected_auth_version=expected_version,
            idempotency_key=uuid4(),
        )
    session.rollback()
    session.refresh(target)
    assert target.auth_version == 1
    assert target.membership_epoch == 1
    assert target.security_held_at is None
    assert (
        session.exec(
            select(AccountSecurityHold).where(AccountSecurityHold.user_id == target.id)
        ).first()
        is None
    )
    assert (
        session.exec(
            select(PlatformSecurityCase).where(
                PlatformSecurityCase.operation_type == "account_hold"
            )
        ).first()
        is None
    )
    assert (
        session.exec(
            select(AccountLifecycleOperation).where(
                AccountLifecycleOperation.user_id == target.id,
                AccountLifecycleOperation.operation_type == "emergency_hold",
            )
        ).first()
        is None
    )


def test_emergency_hold_cleanup_reclaims_interrupted_batch_and_preserves_memberships(
    session, monkeypatch
):
    from backend.app.account_security import get_or_create_email_identity
    from backend.app.account_tokens import generate_token, token_expiry
    from backend.app.email_delivery import encrypt_delivery
    from backend.app.security_audit import AccountAuditType, append_account_security_event

    authority_ids = (uuid4(), uuid4())
    target = _verified_user(uuid4())
    custodian_ids = (target.id, uuid4(), uuid4())
    leader = _verified_user(uuid4())
    other_recipient_ids = tuple(uid for uid in custodian_ids if uid != target.id)
    session.add_all(
        [target, leader, *[_verified_user(uid) for uid in (*authority_ids, *other_recipient_ids)]]
    )
    session.commit()
    identity = get_or_create_email_identity(session, target.email)
    issued_at = datetime.now(UTC) - timedelta(days=2)
    tokens = []
    deliveries = []
    token_id_namespace = uuid4().int & ~((1 << 32) - 1)
    for index in range(205):
        raw, digest = generate_token()
        created_at = issued_at + timedelta(seconds=index)
        token = AccountRecoveryToken(
            # Preserve deterministic ordering within this independently owned
            # backlog without reusing another test's fixed primary-key range.
            id=UUID(int=token_id_namespace + index),
            user_id=target.id,
            email_identity_id=identity.id,
            recipient_generation=identity.generation,
            issued_auth_version=target.auth_version,
            purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            token_digest=digest,
            created_at=created_at,
            expires_at=token_expiry(created_at),
        )
        session.add(token)
        session.flush()
        delivery = encrypt_delivery(session, token, target.email, raw)
        delivery.created_at = created_at
        delivery.available_at = created_at
        append_account_security_event(
            session,
            event_type=AccountAuditType.RECOVERY_TOKEN_ISSUED,
            subject_user_id=target.id,
            actor_user_id=None,
            correlation_id=uuid4(),
            metadata={
                "purpose": AccountRecoveryTokenPurpose.PASSWORD_RECOVERY.value,
                "identity_generation": identity.generation,
            },
        )
        tokens.append(token)
        deliveries.append(delivery)
    project = Project(name="Emergency cleanup history", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    membership = Membership(
        project_id=project.id,
        user_id=target.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=target.membership_epoch,
    )
    session.add_all(
        [membership, Membership(project_id=project.id, user_id=leader.id, role=ProjectRole.LEADER)]
    )
    session.commit()

    provider = _TestOnlyHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (*authority_ids, *custodian_ids)}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    provider.recipient_identity_generations = {
        uid: get_or_create_email_identity(session, session.get(User, uid).email).generation
        for uid in custodian_ids
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    bootstrap = bootstrap_emergency_custodians(
        session, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
    )
    session.commit()
    custodian_rows = session.exec(
        select(EmergencyCustodian).where(EmergencyCustodian.bootstrap_case_id == bootstrap.id)
    ).all()
    target_custodian = next(row for row in custodian_rows if row.user_id == target.id)
    initiator = next(row for row in custodian_rows if row.user_id != target.id)
    provider.custodian_bindings = {row.user_id: (row.id, row.generation) for row in custodian_rows}
    hold = request_emergency_account_hold(
        session,
        target_user_id=target.id,
        expected_auth_version=target.auth_version,
        idempotency_key=uuid4(),
        initiator_custodian_id=initiator.id,
        initiator_custodian_generation=initiator.generation,
    )
    session.commit()
    with pytest.raises(EmergencySecurityError) as replay:
        bootstrap_emergency_custodians(
            session, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
        )
    assert replay.value.code == "bootstrap_already_used"
    session.rollback()
    session.refresh(target_custodian)
    assert target_custodian.state == "suspended"
    session.refresh(leader)
    with pytest.raises(EmergencySecurityError) as suspended_error:
        request_emergency_account_hold(
            session,
            target_user_id=leader.id,
            expected_auth_version=leader.auth_version,
            idempotency_key=uuid4(),
            initiator_custodian_id=target_custodian.id,
            initiator_custodian_generation=target_custodian.generation,
        )
    assert suspended_error.value.code == "target_state_changed"
    session.rollback()
    lease = lease_cleanup_operation(session)
    assert lease is not None and lease[0] == hold.cleanup_operation_id
    commit = session.commit
    committed_batch = False

    def commit_then_interrupt_after_first_batch():
        nonlocal committed_batch
        commit()
        if not committed_batch:
            committed_batch = True
            raise RuntimeError("controlled emergency cleanup interruption after committed batch")

    monkeypatch.setattr(session, "commit", commit_then_interrupt_after_first_batch)
    with pytest.raises(RuntimeError, match="controlled emergency cleanup interruption"):
        process_cleanup_operation(session, *lease)
    monkeypatch.setattr(session, "commit", commit)

    session.expire_all()
    partial = session.get(AccountLifecycleOperation, hold.cleanup_operation_id)
    assert partial.state == "leased" and partial.lease_token == lease[1]
    first_batch_revoked = sum(
        session.get(AccountRecoveryToken, row.id).revoked_at is not None for row in tokens
    )
    assert first_batch_revoked == 200
    assert session.get(User, target.id).membership_epoch == 1
    assert session.get(Membership, membership.id).left_at is None
    session.rollback()

    session.execute(
        text(
            "UPDATE account_lifecycle_operations "
            "SET lease_expires_at = clock_timestamp() - interval '1 second' "
            "WHERE id = :operation_id AND state = 'leased'"
        ),
        {"operation_id": hold.cleanup_operation_id},
    )
    session.commit()
    reclaimed = lease_cleanup_operation(session)
    assert reclaimed is not None and reclaimed[0] == hold.cleanup_operation_id
    assert reclaimed[1] != lease[1]
    assert process_cleanup_operation(session, *lease) is False
    assert process_cleanup_operation(session, *reclaimed)

    session.expire_all()
    cleanup = session.get(AccountLifecycleOperation, hold.cleanup_operation_id)
    assert cleanup.state == "completed" and cleanup.attempt_count == 2
    assert all(session.get(AccountRecoveryToken, row.id).revoked_at is not None for row in tokens)
    assert all(
        (row := session.get(SecurityEmailOutbox, item.id)).state == "terminal"
        and row.ciphertext is None
        for item in deliveries
    )
    assert session.get(User, target.id).auth_version == 2
    assert session.get(User, target.id).membership_epoch == 1
    assert session.get(Membership, membership.id).left_at is None


def test_emergency_hold_supports_nonterminal_account_states_and_rejects_anonymized(
    test_engine, monkeypatch
):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = [uuid4() for _ in range(7)]
    all_ids = [*authority_ids, *custodian_ids, *target_ids]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            users = [_verified_user(user_id) for user_id in all_ids]
            by_id = {user.id: user for user in users}
            now = datetime.now(UTC)
            by_id[target_ids[1]].email_verification_state = EmailVerificationState.LEGACY_UNVERIFIED
            by_id[target_ids[1]].email_verified_at = None
            by_id[target_ids[2]].email_verification_state = EmailVerificationState.PENDING_CLAIM
            by_id[target_ids[2]].email_verified_at = None
            by_id[
                target_ids[3]
            ].email_verification_state = EmailVerificationState.MANUAL_REVIEW_REQUIRED
            by_id[target_ids[3]].email_verified_at = None
            by_id[target_ids[4]].is_active = False
            by_id[target_ids[4]].deactivated_at = now
            by_id[target_ids[5]].email_verification_state = EmailVerificationState.LEGACY_UNVERIFIED
            by_id[target_ids[5]].email_verified_at = None
            by_id[target_ids[5]].is_active = False
            by_id[target_ids[5]].deactivated_at = now
            session.add_all(users)
            session.flush()
            session.execute(
                text(
                    "UPDATE users SET email=:email, password_hash=:password_hash, "
                    "is_active=false, email_verification_state=NULL, email_verified_at=NULL, "
                    "anonymized_at=:now WHERE id=:id"
                ),
                {
                    "email": f"anonymized-{target_ids[6]}@invalid.example",
                    "password_hash": f"!{uuid4().hex}",
                    "now": now,
                    "id": target_ids[6],
                },
            )
            session.expire_all()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_ids,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = custodians[0]

            for target_id in target_ids[:6]:
                account = session.get(User, target_id)
                hold = request_emergency_account_hold(
                    session,
                    target_user_id=target_id,
                    expected_auth_version=account.auth_version,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=initiator.id,
                    initiator_custodian_generation=initiator.generation,
                )
                session.commit()
                session.refresh(account)
                assert account.security_held_at is not None
                assert account.auth_version == 2
                assert account.membership_epoch == 1
                assert hold.prior_state in {
                    "active_verified",
                    "active_legacy_unverified",
                    "pending_claim",
                    "manual_review_required",
                    "deactivated_verified",
                    "deactivated_legacy_unverified",
                }

            anonymous = session.get(User, target_ids[6])
            with pytest.raises(EmergencySecurityError) as exc_info:
                request_emergency_account_hold(
                    session,
                    target_user_id=target_ids[6],
                    expected_auth_version=anonymous.auth_version,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=initiator.id,
                    initiator_custodian_generation=initiator.generation,
                )
            assert exc_info.value.code == "target_ineligible"
            session.rollback()
            session.refresh(anonymous)
            assert anonymous.anonymized_at is not None
            assert anonymous.security_held_at is None
            assert anonymous.auth_version == 1


def test_emergency_custodian_bootstrap_requires_two_authorities_and_grants_three_atomically(
    session, monkeypatch
):
    authority_ids = (uuid4(), uuid4())
    recipient_ids = (uuid4(), uuid4(), uuid4())
    users = [*authority_ids, *recipient_ids]
    session.add_all([_verified_user(user_id) for user_id in users])
    session.flush()
    from backend.app.account_security import get_or_create_email_identity

    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in users}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    provider.recipient_identity_generations = {
        user_id: get_or_create_email_identity(session, session.get(User, user_id).email).generation
        for user_id in recipient_ids
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    case = bootstrap_emergency_custodians(
        session,
        recipient_user_ids=recipient_ids,
        idempotency_key=uuid4(),
    )
    session.commit()

    assert case.operation_type == "custodian_bootstrap"
    assert case.state == "completed"
    granted = session.exec(
        select(EmergencyCustodian).where(EmergencyCustodian.bootstrap_case_id == case.id)
    ).all()
    assert len(granted) == 3
    assert {row.user_id for row in granted} == set(recipient_ids)
    assert all(row.state == "active" and row.generation == 1 for row in granted)
    assert session.exec(
        select(PlatformSecurityEvent).where(
            PlatformSecurityEvent.case_id == case.id,
            PlatformSecurityEvent.event_type == "platform.custodian.bootstrap_completed",
        )
    ).one()


@pytest.mark.parametrize(
    ("expiring_proof", "expected_code"),
    [
        ("authority", "bootstrap_authority_proof_expired"),
        ("recipient", "bootstrap_recipient_proof_expired"),
    ],
)
def test_emergency_bootstrap_rechecks_proof_expiry_after_governance_wait(
    test_engine, monkeypatch, expiring_proof, expected_code
):
    authority_ids = (uuid4(), uuid4())
    recipient_ids = (uuid4(), uuid4(), uuid4())
    all_ids = (*authority_ids, *recipient_ids)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as setup_connection:
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        with DbSession(setup_connection) as setup:
            setup.add_all([_verified_user(uid) for uid in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                uid: get_or_create_email_identity(setup, setup.get(User, uid).email).generation
                for uid in recipient_ids
            }
            setup.commit()
            setup_connection.commit()

        proof_calls: list[str] = []
        valid_until: list[datetime] = []
        authority_method = provider.authenticate_emergency_bootstrap_authority
        recipient_method = provider.authenticate_emergency_bootstrap_recipient

        def authority_assertion(**kwargs):
            proof_calls.append(f"authority:{kwargs['slot']}")
            assertion = authority_method(**kwargs)
            if expiring_proof == "authority" and kwargs["slot"] == 1:
                expiry = datetime.now(UTC) + timedelta(seconds=1.2)
                valid_until.append(expiry)
                return replace(assertion, valid_until=expiry)
            return assertion

        def recipient_assertion(**kwargs):
            proof_calls.append(f"recipient:{kwargs['user_id']}")
            assertion = recipient_method(**kwargs)
            if expiring_proof == "recipient" and kwargs["user_id"] == recipient_ids[-1]:
                expiry = datetime.now(UTC) + timedelta(seconds=1.2)
                valid_until.append(expiry)
            return (
                replace(assertion, valid_until=valid_until[0])
                if expiring_proof == "recipient" and kwargs["user_id"] == recipient_ids[-1]
                else assertion
            )

        monkeypatch.setattr(
            provider, "authenticate_emergency_bootstrap_authority", authority_assertion
        )
        monkeypatch.setattr(
            provider, "authenticate_emergency_bootstrap_recipient", recipient_assertion
        )
        blocker = test_engine.connect()
        blocker.exec_driver_sql(f'SET search_path TO "{schema}"')
        blocker.commit()
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        with schema_engine.connect() as check:
            assert check.execute(text("SELECT current_schema()")).scalar_one() == schema
            assert check.execute(text("SELECT count(*) FROM users")).scalar_one() == 5
        blocker_pid = blocker.execute(text("SELECT pg_backend_pid()")).scalar_one()
        blocker.execute(
            text(
                "SELECT singleton_id FROM platform_security_governance "
                "WHERE singleton_id=1 FOR UPDATE"
            )
        ).one()
        worker_pid: list[int] = []
        worker_started = Event()

        def run_bootstrap():
            with schema_engine.connect() as worker_connection:
                with DbSession(bind=worker_connection) as worker:
                    worker_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
                    worker_started.set()
                    try:
                        bootstrap_emergency_custodians(
                            worker,
                            recipient_user_ids=recipient_ids,
                            idempotency_key=uuid4(),
                        )
                        worker.commit()
                        return "completed"
                    except EmergencySecurityError as exc:
                        worker.rollback()
                        return exc.code

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(run_bootstrap)
            assert worker_started.wait(3), "bootstrap worker did not start"
            pid = worker_pid[0]
            deadline = time.monotonic() + 2
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": pid}
                    ).scalar_one()
                if blocker_pid in blockers:
                    break
                time.sleep(0.005)
            assert blocker_pid in blockers, (
                f"bootstrap did not wait on governance: worker={pid}, blockers={blockers}, "
                f"proof_calls={proof_calls}, completed={future.done()}, "
                f"result={future.result() if future.done() else 'running'}"
            )
            assert len(valid_until) == 1
            with test_engine.connect() as observer:
                while (
                    observer.execute(text("SELECT clock_timestamp()")).scalar_one() < valid_until[0]
                ):
                    time.sleep(0.005)
            blocker.rollback()
            assert future.result(timeout=5) == expected_code
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
            blocker.rollback()
            blocker.exec_driver_sql("RESET search_path")
            blocker.commit()
            assert blocker.execute(text("SELECT current_schema()")).scalar_one() == "public"
            blocker.rollback()
            blocker.close()
            schema_engine.dispose()

        with DbSession(setup_connection) as verify:
            assert verify.exec(select(EmergencyCustodian.id)).all() == []
            assert verify.get(EmergencyCustodianBootstrap, 1) is None
            assert verify.exec(select(PlatformSecurityApproval.id)).all() == []
            assert (
                verify.exec(
                    select(PlatformSecurityCase.id).where(
                        PlatformSecurityCase.operation_type == "custodian_bootstrap"
                    )
                ).all()
                == []
            )
            assert verify.exec(select(PlatformSecurityEvent.id)).all() == []


@pytest.mark.parametrize(
    "collision", ["authority_authority", "recipient_recipient", "cross_provider"]
)
def test_emergency_bootstrap_rejects_duplicate_humans_without_mutation(
    session, monkeypatch, collision
):
    authority_ids = (uuid4(), uuid4())
    recipient_ids = (uuid4(), uuid4(), uuid4())
    all_ids = (*authority_ids, *recipient_ids)
    session.add_all([_verified_user(user_id) for user_id in all_ids])
    session.flush()
    principals = {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    if collision == "authority_authority":
        principals[authority_ids[1]] = (uuid4(), principals[authority_ids[0]][1], uuid4())
    elif collision == "recipient_recipient":
        principals[recipient_ids[1]] = (
            principals[recipient_ids[0]][0],
            principals[recipient_ids[0]][1],
            uuid4(),
        )
    else:
        principals[recipient_ids[0]] = (uuid4(), principals[authority_ids[0]][1], uuid4())
    provider = _TestOnlyHostAuthenticator(principals)
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    from backend.app.account_security import get_or_create_email_identity

    provider.recipient_identity_generations = {
        user_id: get_or_create_email_identity(session, session.get(User, user_id).email).generation
        for user_id in recipient_ids
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    session.commit()

    with pytest.raises(EmergencySecurityError) as error:
        bootstrap_emergency_custodians(
            session,
            recipient_user_ids=recipient_ids,
            idempotency_key=uuid4(),
        )
    assert error.value.code == "bootstrap_humans_not_distinct"
    session.rollback()
    assert session.exec(select(EmergencyCustodian.id)).all() == []
    assert (
        session.exec(
            select(PlatformSecurityCase.id).where(
                PlatformSecurityCase.operation_type == "custodian_bootstrap"
            )
        ).all()
        == []
    )
    assert session.exec(select(PlatformSecurityApproval.id)).all() == []
    assert session.exec(select(PlatformSecurityEvent.id)).all() == []
    assert session.exec(select(User.auth_version)).all() == [1] * len(all_ids)


def test_emergency_bootstrap_fails_closed_without_trusted_bootstrap_authentication(
    session, monkeypatch
):
    recipient_ids = tuple(uuid4() for _ in range(3))
    authority_ids = (uuid4(), uuid4())
    session.add_all([_verified_user(user_id) for user_id in (*authority_ids, *recipient_ids)])
    session.flush()
    monkeypatch.setattr(
        admin_auth, "_host_authenticator", admin_auth._UnconfiguredHostAuthenticator()
    )
    with pytest.raises(AdministrativeAuthenticationUnavailable):
        bootstrap_emergency_custodians(
            session,
            recipient_user_ids=recipient_ids,
            idempotency_key=uuid4(),
        )
    session.rollback()
    assert session.exec(select(EmergencyCustodian.id)).all() == []
    assert (
        session.exec(
            select(PlatformSecurityCase.id).where(
                PlatformSecurityCase.operation_type == "custodian_bootstrap"
            )
        ).all()
        == []
    )


@pytest.mark.parametrize(
    ("invalid_assertion", "expected_exception"),
    [
        ("missing_authority", AdministrativeAuthenticationUnavailable),
        ("missing_recipient", AdministrativeAuthenticationUnavailable),
        ("expired_authority", AdministrativeAuthenticationUnavailable),
        ("expired_recipient", AdministrativeAuthenticationUnavailable),
        ("wrong_case", AdministrativeAuthenticationUnavailable),
        ("wrong_target_set", AdministrativeAuthenticationUnavailable),
        ("stale_identity_generation", EmergencySecurityError),
        ("stale_auth_version", EmergencySecurityError),
    ],
)
def test_emergency_bootstrap_rejects_invalid_evidence_without_partial_grants(
    test_engine, monkeypatch, invalid_assertion, expected_exception
):
    authority_ids = (uuid4(), uuid4())
    recipient_ids = (uuid4(), uuid4(), uuid4())
    all_ids = (*authority_ids, *recipient_ids)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            schema = session.execute(text("SELECT current_schema()")).scalar_one()
            session.add_all([_verified_user(user_id) for user_id in all_ids])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in recipient_ids
            }
            session.commit()

            authority_method = provider.authenticate_emergency_bootstrap_authority
            recipient_method = provider.authenticate_emergency_bootstrap_recipient
            if invalid_assertion == "missing_authority":

                def missing_authority(**_kwargs):
                    raise AdministrativeAuthenticationUnavailable("unavailable")

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_authority", missing_authority
                )
            elif invalid_assertion == "missing_recipient":

                def missing_recipient(**_kwargs):
                    raise AdministrativeAuthenticationUnavailable("unavailable")

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_recipient", missing_recipient
                )
            elif invalid_assertion == "expired_authority":

                def expired_authority(**kwargs):
                    return replace(
                        authority_method(**kwargs),
                        valid_until=datetime.now(UTC) - timedelta(seconds=1),
                    )

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_authority", expired_authority
                )
            elif invalid_assertion == "expired_recipient":

                def expired_recipient(**kwargs):
                    return replace(
                        recipient_method(**kwargs),
                        valid_until=datetime.now(UTC) - timedelta(seconds=1),
                    )

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_recipient", expired_recipient
                )
            elif invalid_assertion in {"wrong_case", "wrong_target_set"}:

                def wrong_authority_binding(**kwargs):
                    identity = authority_method(**kwargs)
                    field = (
                        "challenge_case_id"
                        if invalid_assertion == "wrong_case"
                        else "target_set_digest"
                    )
                    value = uuid4() if field == "challenge_case_id" else b"x" * 32
                    return replace(identity, **{field: value})

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_authority", wrong_authority_binding
                )
            elif invalid_assertion == "stale_identity_generation":

                def stale_recipient_generation(**kwargs):
                    identity = recipient_method(**kwargs)
                    return replace(identity, identity_generation=identity.identity_generation + 1)

                monkeypatch.setattr(
                    provider,
                    "authenticate_emergency_bootstrap_recipient",
                    stale_recipient_generation,
                )
            else:
                identity_method = provider.authenticate_emergency_bootstrap_recipient
                changed = False

                def stale_recipient_version(**kwargs):
                    nonlocal changed
                    identity = identity_method(**kwargs)
                    if not changed:
                        changed = True
                        with test_engine.connect() as other:
                            other.exec_driver_sql(f'SET search_path TO "{schema}"')
                            other.commit()
                            try:
                                other.execute(
                                    text(
                                        "UPDATE users SET auth_version = auth_version + 1 "
                                        "WHERE id=:id"
                                    ),
                                    {"id": kwargs["user_id"]},
                                )
                                other.commit()
                            finally:
                                other.rollback()
                                other.exec_driver_sql("RESET search_path")
                                other.commit()
                    return identity

                monkeypatch.setattr(
                    provider, "authenticate_emergency_bootstrap_recipient", stale_recipient_version
                )

            with pytest.raises(expected_exception):
                bootstrap_emergency_custodians(
                    session, recipient_user_ids=recipient_ids, idempotency_key=uuid4()
                )
            session.rollback()

        with DbSession(connection) as verify:
            assert verify.exec(select(EmergencyCustodian.id)).all() == []
            assert verify.get(EmergencyCustodianBootstrap, 1) is None
            assert (
                verify.exec(
                    select(PlatformSecurityCase.id).where(
                        PlatformSecurityCase.operation_type == "custodian_bootstrap"
                    )
                ).all()
                == []
            )
            assert verify.exec(select(PlatformSecurityApproval.id)).all() == []
            assert verify.exec(select(PlatformSecurityEvent.id)).all() == []


def test_subsequent_custodian_grant_and_revocation_require_distinct_custodians(
    test_engine, monkeypatch
):
    authority_ids = (uuid4(), uuid4())
    initial_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = [*authority_ids, *initial_ids, target_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_ids])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in [*initial_ids, target_id]
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=initial_ids,
                idempotency_key=uuid4(),
            )
            session.commit()
            initial = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {row.user_id: (row.id, row.generation) for row in initial}

            requester = initial[0]
            approver = initial[1]
            grant = request_emergency_custodian_change(
                session,
                action="grant",
                target_user_id=target_id,
                expected_auth_version=1,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            session.execute(
                text(
                    "CREATE FUNCTION fail_custodian_grant_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    "'platform.custodian.granted' THEN RAISE EXCEPTION "
                    "'controlled custodian grant audit failure' USING ERRCODE='check_violation'; "
                    "END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER fail_custodian_grant_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_custodian_grant_audit()"
                )
            )
            session.commit()
            with pytest.raises(DBAPIError):
                approve_emergency_custodian_change(
                    session,
                    case_id=grant.id,
                    decision="approve",
                    approver_custodian_id=approver.id,
                    approver_custodian_generation=approver.generation,
                )
            session.rollback()
            session.execute(
                text("DROP TRIGGER fail_custodian_grant_audit ON platform_security_events")
            )
            session.execute(text("DROP FUNCTION fail_custodian_grant_audit()"))
            session.commit()
            session.expire_all()
            assert session.get(PlatformSecurityCase, grant.id).state == "pending"
            assert (
                session.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == grant.id
                    )
                ).first()
                is None
            )
            assert (
                session.exec(
                    select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == grant.id)
                ).first()
                is None
            )
            approved_grant = approve_emergency_custodian_change(
                session,
                case_id=grant.id,
                decision="approve",
                approver_custodian_id=approver.id,
                approver_custodian_generation=approver.generation,
            )
            session.commit()
            granted = session.exec(
                select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == grant.id)
            ).one()
            assert approved_grant.state == "completed"
            assert granted.user_id == target_id and granted.generation == 1
            assert granted.state == "active"
            grant_event = session.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.case_id == grant.id,
                    PlatformSecurityEvent.event_type == "platform.custodian.granted",
                )
            ).one()
            assert grant_event.actor_user_id == requester.user_id
            assert grant_event.approver_user_id == approver.user_id

            revoke = request_emergency_custodian_change(
                session,
                action="revoke",
                target_user_id=target_id,
                expected_auth_version=1,
                target_custodian_id=granted.id,
                target_custodian_generation=granted.generation,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            session.execute(
                text(
                    "CREATE FUNCTION fail_custodian_revoke_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    "'platform.custodian.revoked' THEN RAISE EXCEPTION "
                    "'controlled custodian revoke audit failure' USING ERRCODE='check_violation'; "
                    "END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER fail_custodian_revoke_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_custodian_revoke_audit()"
                )
            )
            session.commit()
            with pytest.raises(DBAPIError):
                approve_emergency_custodian_change(
                    session,
                    case_id=revoke.id,
                    decision="approve",
                    approver_custodian_id=approver.id,
                    approver_custodian_generation=approver.generation,
                )
            session.rollback()
            session.execute(
                text("DROP TRIGGER fail_custodian_revoke_audit ON platform_security_events")
            )
            session.execute(text("DROP FUNCTION fail_custodian_revoke_audit()"))
            session.commit()
            session.expire_all()
            assert session.get(PlatformSecurityCase, revoke.id).state == "pending"
            assert session.get(EmergencyCustodian, granted.id).state == "active"
            approved_revoke = approve_emergency_custodian_change(
                session,
                case_id=revoke.id,
                decision="approve",
                approver_custodian_id=approver.id,
                approver_custodian_generation=approver.generation,
            )
            session.commit()
            session.refresh(granted)
            assert approved_revoke.state == "completed"
            assert granted.state == "revoked"
            assert granted.revoke_case_id == revoke.id
            assert (
                len(
                    session.exec(
                        select(EmergencyCustodian).where(EmergencyCustodian.state == "active")
                    ).all()
                )
                == 3
            )

            minimum_case = request_emergency_custodian_change(
                session,
                action="revoke",
                target_user_id=initial[2].user_id,
                expected_auth_version=1,
                target_custodian_id=initial[2].id,
                target_custodian_generation=initial[2].generation,
                requester_custodian_id=initial[0].id,
                requester_custodian_generation=initial[0].generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            with pytest.raises(EmergencySecurityError) as exc_info:
                approve_emergency_custodian_change(
                    session,
                    case_id=minimum_case.id,
                    decision="approve",
                    approver_custodian_id=initial[1].id,
                    approver_custodian_generation=initial[1].generation,
                )
            assert exc_info.value.code == "minimum_custodians_required"
            session.rollback()
            fresh_case = session.get(PlatformSecurityCase, minimum_case.id)
            fresh_target = session.get(EmergencyCustodian, initial[2].id)
            assert fresh_case is not None and fresh_case.state == "pending"
            assert fresh_target is not None and fresh_target.state == "active"


def test_custodian_change_case_uses_database_time_when_application_clock_is_ahead(
    test_engine, monkeypatch
):
    authority_ids = (uuid4(), uuid4())
    initial_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = [*authority_ids, *initial_ids, target_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    class ApplicationClockAhead(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=25)

    monkeypatch.setattr(emergency_security, "datetime", ApplicationClockAhead)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_ids])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in [*initial_ids, target_id]
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=initial_ids,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            requester, approver = custodians[:2]
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            future_now = session.execute(
                text("SELECT clock_timestamp() + interval '25 seconds'")
            ).scalar_one()
            skewed_case = request_emergency_custodian_change(
                session,
                action="grant",
                target_user_id=target_id,
                expected_auth_version=1,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
                now=future_now,
            )
            session.commit()
            assert (
                skewed_case.created_at
                > session.execute(text("SELECT clock_timestamp()")).scalar_one()
            )
            with pytest.raises(
                DBAPIError, match="security case is terminal or transition is invalid"
            ):
                approve_emergency_custodian_change(
                    session,
                    case_id=skewed_case.id,
                    decision="approve",
                    approver_custodian_id=approver.id,
                    approver_custodian_generation=approver.generation,
                )
            session.rollback()
            persisted_skewed = session.get(PlatformSecurityCase, skewed_case.id)
            assert persisted_skewed is not None and persisted_skewed.state == "pending"

            case = request_emergency_custodian_change(
                session,
                action="grant",
                target_user_id=target_id,
                expected_auth_version=1,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            observed = session.execute(
                text(
                    "SELECT created_at, clock_timestamp() FROM platform_security_cases WHERE id=:id"
                ),
                {"id": case.id},
            ).one()
            assert observed.created_at <= observed.clock_timestamp

            completed = approve_emergency_custodian_change(
                session,
                case_id=case.id,
                decision="approve",
                approver_custodian_id=approver.id,
                approver_custodian_generation=approver.generation,
            )
            session.commit()
            assert completed.state == "completed"
            assert completed.resolved_at is not None
            assert completed.resolved_at >= completed.created_at


def test_custodian_bootstrap_audit_failure_rolls_back_all_three_grants(monkeypatch, test_engine):
    authority_ids = (uuid4(), uuid4())
    recipient_ids = (uuid4(), uuid4(), uuid4())
    all_ids = [*authority_ids, *recipient_ids]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in recipient_ids
            }
            setup.commit()
        connection.execute(
            text(
                "CREATE FUNCTION fail_custodian_bootstrap_audit() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test-only audit failure'; "
                "END; $$"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER fail_custodian_bootstrap_audit BEFORE INSERT "
                "ON platform_security_events FOR EACH ROW WHEN "
                "(NEW.event_type = 'platform.custodian.bootstrap_completed') "
                "EXECUTE FUNCTION fail_custodian_bootstrap_audit()"
            )
        )
        connection.commit()
        try:
            with DbSession(connection) as session:
                with pytest.raises(DBAPIError):
                    bootstrap_emergency_custodians(
                        session,
                        recipient_user_ids=recipient_ids,
                        idempotency_key=uuid4(),
                    )
                session.rollback()
            with DbSession(connection) as verify:
                assert verify.exec(select(EmergencyCustodian.id)).all() == []
                assert (
                    verify.exec(
                        select(PlatformSecurityCase.id).where(
                            PlatformSecurityCase.operation_type == "custodian_bootstrap"
                        )
                    ).all()
                    == []
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityEvent.id).where(
                            PlatformSecurityEvent.event_type
                            == "platform.custodian.bootstrap_completed"
                        )
                    ).all()
                    == []
                )
        finally:
            connection.execute(
                text("DROP TRIGGER fail_custodian_bootstrap_audit ON platform_security_events")
            )
            connection.execute(text("DROP FUNCTION fail_custodian_bootstrap_audit()"))
            connection.commit()


def test_emergency_hold_audit_failure_rolls_back_account_and_cleanup(monkeypatch, test_engine):
    first_id, second_id = uuid4(), uuid4()
    target_id = second_id
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in (first_id, second_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in (first_id, second_id)])
            setup.commit()
            provider.current_user_id = first_id
            case = create_bootstrap_case(
                setup,
                first_target_user_id=first_id,
                second_target_user_id=second_id,
                idempotency_key=uuid4(),
            )
            provider.current_user_id = second_id
            approve_and_execute_case(setup, case_id=case.id, decision="approve")
            setup.commit()
            operators = setup.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.revoked_at.is_(None)
                )
            ).all()
            provider.operator_bindings = {
                row.user_id: (row.id, row.generation) for row in operators
            }
        connection.execute(
            text(
                "CREATE FUNCTION fail_emergency_hold_audit() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test-only audit failure'; "
                "END; $$"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER fail_emergency_hold_audit BEFORE INSERT "
                "ON account_security_events FOR EACH ROW WHEN "
                "(NEW.event_type = 'account.security_hold_applied') "
                "EXECUTE FUNCTION fail_emergency_hold_audit()"
            )
        )
        connection.commit()
        try:
            with DbSession(connection) as session:
                provider.current_user_id = first_id
                with pytest.raises(DBAPIError):
                    request_emergency_account_hold(
                        session,
                        target_user_id=target_id,
                        expected_auth_version=1,
                        idempotency_key=uuid4(),
                    )
                session.rollback()
            with DbSession(connection) as verify:
                target = verify.get(User, target_id)
                assert target is not None
                assert target.auth_version == 1 and target.membership_epoch == 1
                assert target.security_held_at is None and target.is_active is True
                suspended_operator = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_id,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).one()
                assert suspended_operator.suspended_at is None
                assert suspended_operator.suspension_case_id is None
                assert (
                    verify.exec(text("SELECT count(*) FROM account_security_holds")).one()[0] == 0
                )
                assert (
                    verify.exec(
                        text(
                            "SELECT count(*) FROM account_lifecycle_operations "
                            "WHERE operation_type='emergency_hold'"
                        )
                    ).one()[0]
                    == 0
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityCase.id).where(
                            PlatformSecurityCase.operation_type == "account_hold"
                        )
                    ).all()
                    == []
                )
        finally:
            connection.execute(
                text("DROP TRIGGER fail_emergency_hold_audit ON account_security_events")
            )
            connection.execute(text("DROP FUNCTION fail_emergency_hold_audit()"))
            connection.commit()


def test_emergency_hold_requires_independent_review_and_never_releases_hold(
    monkeypatch, test_engine
):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = [*authority_ids, *custodian_ids, target_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_ids])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_ids,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = next(row for row in custodians if row.user_id == custodian_ids[0])
            reviewer = next(row for row in custodians if row.user_id == custodian_ids[1])

            class ClockAhead:
                @staticmethod
                def now(tz=None):
                    return datetime.now(tz or UTC) + timedelta(seconds=25)

            monkeypatch.setattr(emergency_security, "datetime", ClockAhead)
            hold = request_emergency_account_hold(
                session,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator.id,
                initiator_custodian_generation=initiator.generation,
            )
            session.commit()
            with pytest.raises(EmergencySecurityError) as exc_info:
                review_emergency_account_hold(
                    session,
                    hold_id=hold.id,
                    decision="approve",
                    reviewer_custodian_id=initiator.id,
                    reviewer_custodian_generation=initiator.generation,
                )
            assert getattr(exc_info.value, "code", None) == "independent_reviewer_required"
            session.rollback()
            session.execute(
                text(
                    "CREATE FUNCTION fail_emergency_review_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    "'operator.case.approval_recorded' THEN RAISE EXCEPTION "
                    "'controlled emergency review audit failure' USING ERRCODE='check_violation'; "
                    "END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER fail_emergency_review_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_emergency_review_audit()"
                )
            )
            session.commit()
            with pytest.raises(DBAPIError):
                review_emergency_account_hold(
                    session,
                    hold_id=hold.id,
                    decision="approve",
                    reviewer_custodian_id=reviewer.id,
                    reviewer_custodian_generation=reviewer.generation,
                )
            session.rollback()
            session.execute(
                text("DROP TRIGGER fail_emergency_review_audit ON platform_security_events")
            )
            session.execute(text("DROP FUNCTION fail_emergency_review_audit()"))
            session.commit()
            session.expire_all()
            rolled_back_hold = session.get(type(hold), hold.id)
            rolled_back_case = session.get(PlatformSecurityCase, hold.hold_case_id)
            assert rolled_back_hold.review_status == "pending"
            assert rolled_back_hold.reviewed_at is None
            assert rolled_back_case.state == "pending"
            assert (
                session.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == hold.hold_case_id
                    )
                ).first()
                is None
            )
            reviewed = review_emergency_account_hold(
                session,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=reviewer.id,
                reviewer_custodian_generation=reviewer.generation,
            )
            session.commit()
            session.refresh(reviewed)
            target = session.get(User, target_id)
            case = session.get(PlatformSecurityCase, hold.hold_case_id)
            assert reviewed.review_status == "confirmed"
            assert reviewed.released_at is None
            assert target is not None
            assert target.security_held_at is not None
            assert target.auth_version == 2 and target.membership_epoch == 1
            assert case is not None and case.state == "completed"


def test_overdue_hold_review_is_audited_once_without_releasing_containment(
    monkeypatch, test_engine
):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = [*authority_ids, *custodian_ids, target_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_ids])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_ids,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            hold = request_emergency_account_hold(
                session,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=custodians[0].id,
                initiator_custodian_generation=custodians[0].generation,
            )
            session.commit()
            overdue_time = datetime.now(UTC) + timedelta(days=1)
            session.execute(
                text(
                    "CREATE FUNCTION fail_overdue_hold_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    "'operator.case.expired' THEN RAISE EXCEPTION "
                    "'controlled overdue audit failure' USING ERRCODE='check_violation'; "
                    "END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER fail_overdue_hold_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_overdue_hold_audit()"
                )
            )
            session.commit()
            with pytest.raises(DBAPIError):
                reconcile_overdue_hold_reviews(session, now=overdue_time)
            session.rollback()
            session.execute(
                text("DROP TRIGGER fail_overdue_hold_audit ON platform_security_events")
            )
            session.execute(text("DROP FUNCTION fail_overdue_hold_audit()"))
            session.commit()
            session.expire_all()
            assert session.get(type(hold), hold.id).review_status == "pending"
            assert session.get(PlatformSecurityCase, hold.hold_case_id).state == "pending"
            assert reconcile_overdue_hold_reviews(session, now=overdue_time) == 1
            session.commit()
            assert reconcile_overdue_hold_reviews(session, now=overdue_time) == 0
            session.commit()
            session.expire_all()
            fresh_hold = session.get(type(hold), hold.id)
            fresh_case = session.get(PlatformSecurityCase, hold.hold_case_id)
            fresh_target = session.get(User, target_id)
            events = session.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.case_id == hold.hold_case_id,
                    PlatformSecurityEvent.event_type == "operator.case.expired",
                )
            ).all()
            assert fresh_hold is not None and fresh_hold.review_status == "pending"
            assert fresh_hold.released_at is None
            assert fresh_case is not None and fresh_case.state == "expired"
            assert fresh_target is not None and fresh_target.security_held_at is not None
            assert fresh_target.auth_version == 2 and fresh_target.membership_epoch == 1
            assert len(events) == 1


def test_concurrent_overdue_reconciliation_audits_and_expires_once(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = (*authority_ids, *custodian_ids, target_id)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            reviewer_user_ids = (custodians[0].user_id, custodians[1].user_id)
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            hold = request_emergency_account_hold(
                setup,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=custodians[0].id,
                initiator_custodian_generation=custodians[0].generation,
                now=datetime.now(UTC) - timedelta(days=2),
            )
            hold_id, hold_case_id = hold.id, hold.hold_case_id
            setup.commit()
            due = datetime.now(UTC)
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        first, second = _compete_on_governance_lock(
            test_engine,
            schema_name,
            provider,
            reviewer_user_ids[0],
            reviewer_user_ids[1],
            lambda worker: reconcile_overdue_hold_reviews(worker, now=due),
            lambda worker: reconcile_overdue_hold_reviews(worker, now=due),
        )
        assert first == ("ok", 1)
        assert second == ("ok", 0)
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                hold_row = verify.get(AccountSecurityHold, hold_id)
                case = verify.get(PlatformSecurityCase, hold_case_id)
                events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == case.id,
                        PlatformSecurityEvent.event_type == "operator.case.expired",
                    )
                ).all()
                account = verify.get(User, target_id)
                assert hold_row.review_status == "pending" and hold_row.released_at is None
                assert case.state == "expired" and len(events) == 1
                assert account.security_held_at is not None and account.auth_version == 2


def test_competing_emergency_holds_serialize_and_advance_account_once(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    user_ids = (*authority_ids, *custodian_ids, target_id)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in user_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as setup_connection:
        with DbSession(setup_connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in user_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup,
                recipient_user_ids=custodian_ids,
                idempotency_key=uuid4(),
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            actor_ids = tuple(row.user_id for row in custodians[:2])
            actor_rows = {row.user_id: row for row in custodians[:2]}
            schema_name = setup_connection.exec_driver_sql("SELECT current_schema()").scalar_one()
            setup_connection.commit()

        first_custodian = actor_rows[actor_ids[0]]
        second_custodian = actor_rows[actor_ids[1]]
        first, second = _compete_on_governance_lock(
            test_engine,
            schema_name,
            provider,
            actor_ids[0],
            actor_ids[1],
            lambda worker: request_emergency_account_hold(
                worker,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=first_custodian.id,
                initiator_custodian_generation=first_custodian.generation,
            ),
            lambda worker: request_emergency_account_hold(
                worker,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=second_custodian.id,
                initiator_custodian_generation=second_custodian.generation,
            ),
        )
        assert first[0] == "ok"
        assert second == ("denied", "target_state_changed")
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                account = verify.get(User, target_id)
                holds = verify.exec(
                    select(AccountSecurityHold).where(AccountSecurityHold.user_id == target_id)
                ).all()
                operations = verify.exec(
                    select(AccountLifecycleOperation).where(
                        AccountLifecycleOperation.user_id == target_id,
                        AccountLifecycleOperation.operation_type == "emergency_hold",
                    )
                ).all()
                assert account is not None and account.auth_version == 2
                assert account.membership_epoch == 1 and account.security_held_at is not None
                assert len(holds) == len(operations) == 1
                assert operations[0].state == "pending"


def test_emergency_hold_serializes_with_independent_review(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = (uuid4(), uuid4())
    all_ids = (*authority_ids, *custodian_ids, *target_ids)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator, reviewer = custodians[0], custodians[1]
            held = request_emergency_account_hold(
                setup,
                target_user_id=target_ids[0],
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator.id,
                initiator_custodian_generation=initiator.generation,
            )
            setup.commit()
            hold_id, hold_case_id = held.id, held.hold_case_id
            initiator_id, initiator_generation = initiator.id, initiator.generation
            reviewer_id, reviewer_generation = reviewer.id, reviewer.generation
            initiator_user_id, reviewer_user_id = initiator.user_id, reviewer.user_id
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        first, second = _compete_on_governance_lock(
            test_engine,
            schema_name,
            provider,
            reviewer_user_id,
            initiator_user_id,
            lambda worker: review_emergency_account_hold(
                worker,
                hold_id=hold_id,
                decision="approve",
                reviewer_custodian_id=reviewer_id,
                reviewer_custodian_generation=reviewer_generation,
            ),
            lambda worker: request_emergency_account_hold(
                worker,
                target_user_id=target_ids[1],
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            ),
        )
        assert first[0] == second[0] == "ok"
        second_hold_id = second[1]
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                hold = verify.get(AccountSecurityHold, hold_id)
                case = verify.get(PlatformSecurityCase, hold_case_id)
                assert hold.review_status == "confirmed"
                assert case.state == "completed"
                assert verify.get(User, target_ids[0]).security_held_at is not None
                second_hold = verify.get(AccountSecurityHold, second_hold_id)
                assert second_hold.user_id == target_ids[1]
                assert verify.get(User, target_ids[1]).security_held_at is not None


@pytest.mark.parametrize("governance_operation", ["provision", "revoke"])
@pytest.mark.parametrize("hold_first", [True, False])
def test_emergency_hold_serializes_with_ordinary_operator_governance(
    test_engine, monkeypatch, governance_operation, hold_first
):
    operator_ids = (uuid4(), uuid4(), uuid4())
    bootstrap_authorities = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = (*operator_ids, *bootstrap_authorities, *custodian_ids, target_id)
    provider = _ThreadBoundHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {
        1: bootstrap_authorities[0],
        2: bootstrap_authorities[1],
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as schema_connection:
        schema = ""
        with DbSession(schema_connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()

            # Ordinary operator bootstrap is first: that established service
            # intentionally refuses to run after any security case exists.
            provider.current_user_id = operator_ids[0]
            operator_bootstrap = create_bootstrap_case(
                setup,
                first_target_user_id=operator_ids[0],
                second_target_user_id=operator_ids[1],
                idempotency_key=uuid4(),
            )
            provider.current_user_id = operator_ids[1]
            approve_and_execute_case(setup, case_id=operator_bootstrap.id, decision="approve")
            setup.commit()
            operator_rows = setup.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.revoked_at.is_(None)
                )
            ).all()
            provider.operator_bindings = {
                row.user_id: (row.id, row.generation) for row in operator_rows
            }

            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            custody = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(EmergencyCustodian.bootstrap_case_id == custody.id)
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }

            # A third legitimate operator gives the ordinary revocation path
            # room to preserve its minimum-operator threshold.
            provider.current_user_id = operator_ids[0]
            third_case = request_operator_provision(
                setup, target_user_id=operator_ids[2], idempotency_key=uuid4()
            )
            provider.current_user_id = operator_ids[1]
            approve_and_execute_case(setup, case_id=third_case.id, decision="approve")
            setup.commit()
            third = setup.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.user_id == operator_ids[2],
                    PlatformSecurityOperator.revoked_at.is_(None),
                )
            ).one()
            provider.operator_bindings[operator_ids[2]] = (third.id, third.generation)

            provider.current_user_id = operator_ids[0]
            if governance_operation == "provision":
                governed_case = request_operator_provision(
                    setup, target_user_id=target_id, idempotency_key=uuid4()
                )
            else:
                governed_case = request_operator_revocation(
                    setup, target_user_id=operator_ids[2], idempotency_key=uuid4()
                )
            setup.commit()
            case_id = governed_case.id
            target_to_hold = target_id if governance_operation == "provision" else operator_ids[2]
            initiator = custodians[0]
            initiator_user_id = initiator.user_id
            initiator_id, initiator_generation = initiator.id, initiator.generation
            approver_id = operator_ids[1]
            schema = setup.execute(text("SELECT current_schema()")).scalar_one()

        def hold_operation(worker):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_to_hold,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        def govern_operation(worker):
            return approve_and_execute_case(worker, case_id=case_id, decision="approve")

        if hold_first:
            first_user, second_user = initiator_user_id, approver_id
            first_call, second_call = hold_operation, govern_operation
        else:
            first_user, second_user = approver_id, initiator_user_id
            first_call, second_call = govern_operation, hold_operation
        first, second = _compete_on_governance_lock(
            test_engine,
            schema,
            provider,
            first_user,
            second_user,
            first_call,
            second_call,
        )

        if hold_first:
            assert first[0] == "ok"
            assert second == ("denied", "target_state_changed")
            hold_result = first[1]
            governed_completed = False
        else:
            assert first[0] == "ok"
            assert second[0] == "ok"
            governed_completed = True
            hold_result = second[1]

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                account = verify.get(User, target_to_hold)
                assert account is not None and account.security_held_at is not None
                assert account.auth_version == 2 and account.membership_epoch == 1
                hold = verify.get(AccountSecurityHold, hold_result)
                assert hold is not None and hold.user_id == target_to_hold
                hold_case_id = hold.hold_case_id
                case = verify.get(PlatformSecurityCase, case_id)
                assert case is not None
                approvals = verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all()
                if governed_completed:
                    assert case.state == "completed" and len(approvals) == 1
                else:
                    assert case.state == "pending" and approvals == []

                episode = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_to_hold
                    )
                ).all()
                if governance_operation == "provision":
                    if governed_completed:
                        assert len(episode) == 1
                        assert episode[0].suspended_at is not None
                        assert episode[0].suspension_case_id == hold_case_id
                    else:
                        assert episode == []
                else:
                    assert len(episode) == 1
                    if governed_completed:
                        assert episode[0].revoked_at is not None
                        assert episode[0].suspended_at is None
                    else:
                        assert episode[0].revoked_at is None
                        assert episode[0].suspended_at is not None
                        assert episode[0].suspension_case_id == hold_case_id

                hold_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == hold.hold_case_id,
                        PlatformSecurityEvent.event_type == "platform.account_hold.applied",
                    )
                ).all()
                assert len(hold_events) == 1
                operation_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == case_id,
                        PlatformSecurityEvent.event_type.in_(
                            [
                                "operator.provision.completed",
                                "operator.revocation.completed",
                            ]
                        ),
                    )
                ).all()
                assert len(operation_events) == (1 if governed_completed else 0)


def test_emergency_hold_and_password_change_serialize_on_account_lock(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = (uuid4(), uuid4())
    all_ids = (*authority_ids, *custodian_ids, *target_ids)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            users = [_verified_user(user_id) for user_id in all_ids]
            targets = [user for user in users if user.id in target_ids]
            for target in targets:
                target.password_hash = hash_password("Old!strong-password-123")
            setup.add_all(users)
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = custodians[0]
            initiator_id, initiator_generation, initiator_user_id = (
                initiator.id,
                initiator.generation,
                initiator.user_id,
            )
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()
            target_one, target_two = target_ids

        def hold_first(worker, _ready, _release):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_one,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        def password_second(worker):
            return change_password(
                worker,
                AuthenticatedPrincipal(user_id=target_one, auth_version=1),
                current_password="Old!strong-password-123",
                new_password="New!strong-password-456",
            )

        first, second = _compete_on_account_lock(
            test_engine, schema_name, initiator_user_id, target_one, hold_first, password_second
        )
        assert first[0] == "ok"
        assert second == ("denied", "account_security_rejected")

        def password_first(worker, ready, release):
            original_commit = worker.commit

            def pause_with_account_lock():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("password-change race release timed out")
                original_commit()

            worker.commit = pause_with_account_lock
            return change_password(
                worker,
                AuthenticatedPrincipal(user_id=target_two, auth_version=1),
                current_password="Old!strong-password-123",
                new_password="New!strong-password-456",
            )

        def hold_second(worker):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_two,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        first, second = _compete_on_account_lock(
            test_engine, schema_name, initiator_user_id, target_two, password_first, hold_second
        )
        assert first[0] == "ok"
        assert second == ("denied", "target_state_changed")
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                held_first = verify.get(User, target_one)
                changed_first = verify.get(User, target_two)
                assert held_first.security_held_at is not None
                assert held_first.auth_version == 2 and held_first.membership_epoch == 1
                assert changed_first.security_held_at is None
                assert changed_first.auth_version == 2 and changed_first.membership_epoch == 1
                assert (
                    verify.exec(
                        select(AccountSecurityHold).where(
                            AccountSecurityHold.user_id.in_(target_ids)
                        )
                    )
                    .all()
                    .__len__()
                    == 1
                )


def test_emergency_hold_and_membership_grant_serialize_in_both_orders(test_engine, monkeypatch):
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = (uuid4(), uuid4())
    leader_id = uuid4()
    all_ids = (*authority_ids, *custodian_ids, *target_ids, leader_id)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = custodians[0]
            initiator_id, initiator_generation, initiator_user_id = (
                initiator.id,
                initiator.generation,
                initiator.user_id,
            )
            leader = setup.get(User, leader_id)
            projects = [
                create_project_with_leader(
                    setup, leader, ProjectCreate(name=f"Hold membership race {index}")
                )[0]
                for index in (1, 2)
            ]
            project_ids = tuple(project.id for project in projects)
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        def grant_first(worker, ready, release):
            original_commit = worker.commit

            def pause_with_project_and_account_locks():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("membership grant race release timed out")
                original_commit()

            worker.commit = pause_with_project_and_account_locks
            return add_project_member(
                worker, leader_id, project_ids[0], target_ids[0], ProjectRole.STUDENT
            )

        def hold_after_grant(worker):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_ids[0],
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            leader_id,
            initiator_user_id,
            grant_first,
            hold_after_grant,
        )
        assert first[0] == second[0] == "ok"

        def hold_first(worker, _ready, _release):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_ids[1],
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        def grant_after_hold(worker):
            return add_project_member(
                worker, leader_id, project_ids[1], target_ids[1], ProjectRole.STUDENT
            )

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            initiator_user_id,
            leader_id,
            hold_first,
            grant_after_hold,
        )
        assert first[0] == "ok"
        assert second == ("denied", "not_found")
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                memberships = verify.exec(
                    select(Membership).where(
                        Membership.project_id.in_(project_ids),
                        Membership.user_id.in_(target_ids),
                    )
                ).all()
                first_rows = [row for row in memberships if row.user_id == target_ids[0]]
                second_rows = [row for row in memberships if row.user_id == target_ids[1]]
                assert len(first_rows) == 1 and first_rows[0].left_at is None
                assert first_rows[0].user_membership_epoch == 1
                assert second_rows == []
                assert all(
                    verify.get(User, user_id).security_held_at is not None for user_id in target_ids
                )


def test_emergency_hold_serializes_with_evidence_submission_and_download(test_engine, monkeypatch):
    from backend.app.models import (
        EvidenceFile,
        EvidenceReview,
        EvidenceReviewDecision,
        EvidenceScanStatus,
        EvidenceSubmission,
        Task,
    )
    from backend.app.schemas import EvidenceReviewCreate
    from backend.app.services import (
        create_evidence_review,
        create_evidence_submission,
        get_evidence_download,
    )

    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = tuple(uuid4() for _ in range(6))
    leader_id = uuid4()
    all_ids = (*authority_ids, *custodian_ids, *target_ids, leader_id)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            project = Project(name="Emergency evidence race", created_by_user_id=leader_id)
            setup.add(project)
            setup.flush()
            tasks = [
                Task(
                    project_id=project.id,
                    title=f"Evidence task {index}",
                    assignee_user_id=target_id,
                    created_by_user_id=leader_id,
                )
                for index, target_id in enumerate(target_ids)
            ]
            setup.add_all(
                [
                    Membership(
                        project_id=project.id,
                        user_id=leader_id,
                        role=ProjectRole.LEADER,
                    ),
                    *[
                        Membership(
                            project_id=project.id,
                            user_id=target_id,
                            role=(
                                ProjectRole.FACULTY_MENTOR if index >= 2 else ProjectRole.STUDENT
                            ),
                        )
                        for index, target_id in enumerate(target_ids)
                    ],
                    *tasks,
                ]
            )
            setup.flush()
            existing_submissions = [
                EvidenceSubmission(
                    project_id=project.id,
                    task_id=tasks[index].id,
                    submitted_by_user_id=target_ids[index],
                    explanation="Existing evidence for authorized download",
                )
                for index in (4, 5)
            ]
            setup.add_all(existing_submissions)
            setup.flush()
            review_submissions = [
                EvidenceSubmission(
                    project_id=project.id,
                    task_id=tasks[index].id,
                    submitted_by_user_id=target_ids[index],
                    explanation="Valid submission awaiting review",
                )
                for index in (0, 1)
            ]
            setup.add_all(review_submissions)
            setup.flush()
            evidence_files = [
                EvidenceFile(
                    submission_id=existing.id,
                    storage_key=uuid4(),
                    original_filename="record.txt",
                    media_type="text/plain",
                    byte_size=4,
                    sha256="a" * 64,
                    scan_status=EvidenceScanStatus.CLEAN,
                )
                for existing in existing_submissions
            ]
            setup.add_all(evidence_files)
            setup.commit()
            project_id = project.id
            task_ids = tuple(task.id for task in tasks)
            download_refs = tuple(
                (existing.id, file.id)
                for existing, file in zip(existing_submissions, evidence_files, strict=True)
            )
            review_submission_ids = tuple(row.id for row in review_submissions)
            initiator = custodians[0]
            initiator_user_id = initiator.user_id
            initiator_id = initiator.id
            initiator_generation = initiator.generation
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        def hold(target_id):
            def apply(worker, *_signals):
                return request_emergency_account_hold(
                    worker,
                    target_user_id=target_id,
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=initiator_id,
                    initiator_custodian_generation=initiator_generation,
                )

            return apply

        def submit(worker, actor_index):
            return create_evidence_submission(
                worker,
                target_ids[actor_index],
                project_id,
                task_ids[actor_index],
                "A valid concurrent evidence submission",
                [],
                object(),
            )

        def submit_first(worker, ready, release):
            original_commit = worker.commit

            def pause_before_commit():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("evidence submission race release timed out")
                original_commit()

            worker.commit = pause_before_commit
            return submit(worker, 1)

        def submit_after_hold(worker):
            return submit(worker, 0)

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            initiator_user_id,
            target_ids[0],
            hold(target_ids[0]),
            submit_after_hold,
        )
        assert first[0] == "ok"
        assert second == ("denied", "unauthorized")

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            target_ids[1],
            initiator_user_id,
            submit_first,
            hold(target_ids[1]),
        )
        assert first[0] == second[0] == "ok"

        def review(worker, actor_index):
            return create_evidence_review(
                worker,
                target_ids[actor_index],
                project_id,
                review_submission_ids[actor_index - 2],
                EvidenceReviewCreate(decision=EvidenceReviewDecision.APPROVED),
            )

        def review_first(worker, ready, release):
            original_commit = worker.commit

            def pause_before_commit():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("evidence review race release timed out")
                original_commit()

            worker.commit = pause_before_commit
            return review(worker, 3)

        def review_after_hold(worker):
            return review(worker, 2)

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            initiator_user_id,
            target_ids[2],
            hold(target_ids[2]),
            review_after_hold,
        )
        assert first[0] == "ok"
        assert second == ("denied", "unauthorized")

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            target_ids[3],
            initiator_user_id,
            review_first,
            hold(target_ids[3]),
        )
        assert first[0] == second[0] == "ok"

        def download(worker, actor_index):
            submission_id, file_id = download_refs[actor_index - 4]
            return get_evidence_download(
                worker, project_id, target_ids[actor_index], submission_id, file_id
            )

        def download_after_hold(worker):
            return download(worker, 4)

        def download_first(worker, ready, release):
            return download(worker, 5)

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            initiator_user_id,
            target_ids[4],
            hold(target_ids[4]),
            download_after_hold,
        )
        assert first[0] == "ok"
        assert second == ("denied", "unauthorized")

        first, second = _compete_on_account_lock(
            test_engine,
            schema_name,
            target_ids[5],
            initiator_user_id,
            download_first,
            hold(target_ids[5]),
        )
        assert first[0] == second[0] == "ok"
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                held = [verify.get(User, user_id) for user_id in target_ids]
                assert all(user.security_held_at is not None for user in held)
                assert all(user.auth_version == 2 and user.membership_epoch == 1 for user in held)
                assert all(
                    verify.get(User, user_id).membership_epoch == 1 for user_id in target_ids
                )
                submissions = verify.exec(
                    select(EvidenceSubmission).where(
                        EvidenceSubmission.project_id == project_id,
                        EvidenceSubmission.submitted_by_user_id.in_(target_ids[:2]),
                    )
                ).all()
                assert len(submissions) == 3
                assert any(
                    row.submitted_by_user_id == target_ids[1]
                    and row.explanation == "A valid concurrent evidence submission"
                    for row in submissions
                )
                assert all(verify.get(EvidenceFile, item[1]) is not None for item in download_refs)
                reviews = verify.exec(select(EvidenceReview)).all()
                assert len(reviews) == 1
                assert reviews[0].submission_id == review_submission_ids[1]


@pytest.mark.parametrize(
    "lifecycle_action", ["login", "deactivation", "anonymization", "reactivation"]
)
@pytest.mark.parametrize("hold_first", [True, False])
def test_emergency_hold_serializes_with_login_and_lifecycle_actions(
    test_engine, monkeypatch, lifecycle_action, hold_first
):
    from fastapi.security import OAuth2PasswordRequestForm

    from backend.app.account_lifecycle import (
        anonymize_account,
        deactivate_account,
        redeem_reactivation,
    )
    from backend.app.account_security import issue_account_token
    from backend.app.models import AccountRecoveryTokenPurpose
    from backend.app.routes import login

    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_id = uuid4()
    all_ids = (*authority_ids, *custodian_ids, target_id)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    password = "Existing!password-12345"
    target = _verified_user(target_id)
    target.password_hash = hash_password(password)
    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in (*authority_ids, *custodian_ids)])
            setup.add(target)
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            get_or_create_email_identity(setup, target.email)
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = custodians[0]
            initiator_id = initiator.id
            initiator_generation = initiator.generation
            initiator_user_id = initiator.user_id
            raw_reactivation = None
            if lifecycle_action == "reactivation":
                target.is_active = False
                target.deactivated_at = datetime.now(UTC)
                setup.add(target)
                setup.flush()
                _token, raw_reactivation = issue_account_token(
                    setup,
                    user=target,
                    email=target.email,
                    purpose=AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
                )
            setup.commit()
            target_email = target.email
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        if lifecycle_action == "login":

            def perform(session):
                return login(
                    OAuth2PasswordRequestForm(username=target_email, password=password),
                    session,
                )

        elif lifecycle_action == "deactivation":

            def perform(session):
                return deactivate_account(
                    session,
                    AuthenticatedPrincipal(user_id=target_id, auth_version=1),
                    current_password=password,
                )

        elif lifecycle_action == "anonymization":

            def perform(session):
                return anonymize_account(
                    session,
                    AuthenticatedPrincipal(user_id=target_id, auth_version=1),
                    current_password=password,
                )

        else:

            def perform(session):
                return redeem_reactivation(
                    session, raw_token=raw_reactivation, new_password="New!password-67890"
                )

        def hold_operation(worker, *_signals):
            return request_emergency_account_hold(
                worker,
                target_user_id=target_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=initiator_id,
                initiator_custodian_generation=initiator_generation,
            )

        def lifecycle_first(worker, ready, release):
            original_commit = worker.commit

            def pause_before_commit():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("account lifecycle race release timed out")
                original_commit()

            worker.commit = pause_before_commit
            return perform(worker)

        if hold_first:
            first, second = _compete_on_account_lock(
                test_engine,
                schema_name,
                initiator_user_id,
                target_id,
                hold_operation,
                perform,
            )
            assert first[0] == "ok"
            assert second == (
                "denied",
                "http_401" if lifecycle_action == "login" else "account_security_rejected",
            )
        else:
            first, second = _compete_on_account_lock(
                test_engine,
                schema_name,
                target_id,
                initiator_user_id,
                lifecycle_first,
                hold_operation,
            )
            assert first[0] == "ok"
            if lifecycle_action == "login":
                assert second[0] == "ok"
                assert first[1].access_token
            else:
                assert second == ("denied", "target_state_changed")

        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                account = verify.get(User, target_id)
                assert account is not None
                if hold_first or lifecycle_action == "login":
                    assert account.security_held_at is not None
                    assert account.auth_version == 2
                    assert account.membership_epoch == 1
                else:
                    assert account.security_held_at is None
                    assert account.auth_version == 2
                    assert account.membership_epoch == 2
                    if lifecycle_action == "deactivation":
                        assert account.is_active is False and account.deactivated_at is not None
                    elif lifecycle_action == "anonymization":
                        assert account.anonymized_at is not None and account.is_active is False
                    else:
                        assert account.is_active is True and account.deactivated_at is None


def test_emergency_hold_serializes_with_recovery_credential_issuance_and_cleanup(
    test_engine, monkeypatch
):
    from backend.app.account_lifecycle import lease_cleanup_operation, process_cleanup_operation
    from backend.app.account_security import request_account_token
    from backend.app.models import AccountRecoveryTokenPurpose

    authority_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    target_ids = (uuid4(), uuid4())
    all_ids = (*authority_ids, *custodian_ids, *target_ids)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_ids
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            initiator = custodians[0]
            initiator_id = initiator.id
            initiator_generation = initiator.generation
            initiator_user_id = initiator.user_id
            email_by_target = {user_id: setup.get(User, user_id).email for user_id in target_ids}
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

        def issue_for(target_id):
            return lambda worker: request_account_token(
                worker,
                email_by_target[target_id],
                AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            )

        def issue_first(worker, ready, release):
            original_commit = worker.commit

            def pause_before_commit():
                ready.set()
                if not release.wait(timeout=8):
                    raise TimeoutError("credential issuance race release timed out")
                original_commit()

            worker.commit = pause_before_commit
            return request_account_token(
                worker,
                email_by_target[target_ids[1]],
                AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            )

        def hold_for(target_id):
            def apply(worker, *_signals):
                return request_emergency_account_hold(
                    worker,
                    target_user_id=target_id,
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=initiator_id,
                    initiator_custodian_generation=initiator_generation,
                )

            return apply

        hold_result, issue_result = _compete_on_account_lock(
            test_engine,
            schema_name,
            initiator_user_id,
            target_ids[0],
            hold_for(target_ids[0]),
            issue_for(target_ids[0]),
        )
        assert hold_result[0] == "ok"
        assert issue_result == ("ok", False)

        issue_result, hold_result = _compete_on_account_lock(
            test_engine,
            schema_name,
            target_ids[1],
            initiator_user_id,
            issue_first,
            hold_for(target_ids[1]),
        )
        assert issue_result == ("ok", True)
        assert hold_result[0] == "ok"

        with _operator_schema_connection(test_engine, schema_name) as cleanup_connection:
            with DbSession(cleanup_connection) as cleanup:
                token = cleanup.exec(
                    select(AccountRecoveryToken).where(
                        AccountRecoveryToken.user_id == target_ids[1]
                    )
                ).one()
                outbox = cleanup.exec(
                    select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
                ).one()
                processed = 0
                while lease := lease_cleanup_operation(cleanup):
                    assert process_cleanup_operation(cleanup, *lease)
                    processed += 1
                assert processed == 2
                cleanup.expire_all()
                persisted_token = cleanup.get(AccountRecoveryToken, token.id)
                persisted_outbox = cleanup.get(SecurityEmailOutbox, outbox.id)
                account = cleanup.get(User, target_ids[1])
                assert persisted_token.revoked_at is not None
                assert persisted_outbox.state == "terminal"
                assert persisted_outbox.ciphertext is None
                assert account.security_held_at is not None
                assert account.auth_version == 2 and account.membership_epoch == 1
                assert (
                    cleanup.exec(
                        select(AccountRecoveryToken.id).where(
                            AccountRecoveryToken.user_id == target_ids[0]
                        )
                    ).all()
                    == []
                )


def test_competing_emergency_custodian_bootstraps_grant_one_quorum(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    first_recipients = tuple(uuid4() for _ in range(3))
    second_recipients = tuple(uuid4() for _ in range(3))
    all_ids = (*authority_ids, *first_recipients, *second_recipients)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as setup_connection:
        with DbSession(setup_connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in (*first_recipients, *second_recipients)
            }
            setup.commit()
            schema_name = setup_connection.exec_driver_sql("SELECT current_schema()").scalar_one()
            setup_connection.commit()

        first, second = _compete_on_governance_lock(
            test_engine,
            schema_name,
            provider,
            authority_ids[0],
            authority_ids[1],
            lambda worker: bootstrap_emergency_custodians(
                worker, recipient_user_ids=first_recipients, idempotency_key=uuid4()
            ),
            lambda worker: bootstrap_emergency_custodians(
                worker, recipient_user_ids=second_recipients, idempotency_key=uuid4()
            ),
        )
        assert first[0] == "ok"
        assert second == ("denied", "bootstrap_already_used")
        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                bootstraps = verify.exec(select(EmergencyCustodianBootstrap)).all()
                episodes = verify.exec(select(EmergencyCustodian)).all()
                cases = verify.exec(
                    select(PlatformSecurityCase).where(
                        PlatformSecurityCase.operation_type == "custodian_bootstrap"
                    )
                ).all()
                assert len(bootstraps) == 1
                assert len(episodes) == 3 and all(row.state == "active" for row in episodes)
                assert len(cases) == 1 and cases[0].state == "completed"


def test_custodian_grant_revocation_and_hold_races_fail_closed(test_engine, monkeypatch):
    authority_ids = (uuid4(), uuid4())
    initial_ids = (uuid4(), uuid4(), uuid4())
    targets = tuple(uuid4() for _ in range(5))
    all_ids = (*authority_ids, *initial_ids, *targets)
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_ids}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in (*initial_ids, *targets)
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=initial_ids, idempotency_key=uuid4()
            )
            setup.commit()
            initial = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {row.user_id: (row.id, row.generation) for row in initial}
            requester, approver_a, approver_b = initial
            schema_name = setup.execute(text("SELECT current_schema()")).scalar_one()

            def request_grant(target_id):
                return request_emergency_custodian_change(
                    setup,
                    action="grant",
                    target_user_id=target_id,
                    expected_auth_version=1,
                    requester_custodian_id=requester.id,
                    requester_custodian_generation=requester.generation,
                    idempotency_key=uuid4(),
                )

            first_grant = request_grant(targets[0])
            setup.commit()
            approve_emergency_custodian_change(
                setup,
                case_id=first_grant.id,
                decision="approve",
                approver_custodian_id=approver_a.id,
                approver_custodian_generation=approver_a.generation,
            )
            setup.commit()
            expanded = setup.exec(select(EmergencyCustodian)).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in expanded
            }

            grant_a, grant_b = request_grant(targets[1]), request_grant(targets[2])
            grant_a_id, grant_b_id = grant_a.id, grant_b.id
            setup.commit()
            outcomes = _compete_on_governance_lock(
                test_engine,
                schema_name,
                provider,
                approver_a.user_id,
                approver_b.user_id,
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=grant_a.id,
                    decision="approve",
                    approver_custodian_id=approver_a.id,
                    approver_custodian_generation=approver_a.generation,
                ),
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=grant_b.id,
                    decision="approve",
                    approver_custodian_id=approver_b.id,
                    approver_custodian_generation=approver_b.generation,
                ),
            )
            assert outcomes[0][0] == outcomes[1][0] == "ok"

            expanded = setup.exec(
                select(EmergencyCustodian).where(EmergencyCustodian.state == "active")
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in expanded
            }
            revoked_target = next(row for row in expanded if row.user_id in targets[:3])
            concurrent_grant = request_grant(targets[3])
            concurrent_revoke = request_emergency_custodian_change(
                setup,
                action="revoke",
                target_user_id=revoked_target.user_id,
                expected_auth_version=1,
                target_custodian_id=revoked_target.id,
                target_custodian_generation=revoked_target.generation,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            concurrent_grant_id, concurrent_revoke_id = (
                concurrent_grant.id,
                concurrent_revoke.id,
            )
            revoked_target_id = revoked_target.id
            setup.commit()
            outcomes = _compete_on_governance_lock(
                test_engine,
                schema_name,
                provider,
                approver_a.user_id,
                approver_b.user_id,
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=concurrent_revoke.id,
                    decision="approve",
                    approver_custodian_id=approver_a.id,
                    approver_custodian_generation=approver_a.generation,
                ),
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=concurrent_grant.id,
                    decision="approve",
                    approver_custodian_id=approver_b.id,
                    approver_custodian_generation=approver_b.generation,
                ),
            )
            assert outcomes[0][0] == outcomes[1][0] == "ok"

            held_custodian = next(row for row in expanded if row.user_id == approver_a.user_id)
            held_custodian_user_id = held_custodian.user_id
            pending = request_grant(targets[4])
            pending_id = pending.id
            setup.commit()
            outcomes = _compete_on_governance_lock(
                test_engine,
                schema_name,
                provider,
                requester.user_id,
                held_custodian.user_id,
                lambda worker: request_emergency_account_hold(
                    worker,
                    target_user_id=held_custodian.user_id,
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=requester.id,
                    initiator_custodian_generation=requester.generation,
                ),
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=pending.id,
                    decision="approve",
                    approver_custodian_id=held_custodian.id,
                    approver_custodian_generation=held_custodian.generation,
                ),
            )
            assert outcomes[0][0] == "ok"
            assert outcomes[1] == ("denied", "independent_custodian_required")

            reverse_outcomes = _compete_on_governance_lock(
                test_engine,
                schema_name,
                provider,
                requester.user_id,
                approver_b.user_id,
                lambda worker: approve_emergency_custodian_change(
                    worker,
                    case_id=pending.id,
                    decision="approve",
                    approver_custodian_id=approver_b.id,
                    approver_custodian_generation=approver_b.generation,
                ),
                lambda worker: request_emergency_account_hold(
                    worker,
                    target_user_id=targets[4],
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=requester.id,
                    initiator_custodian_generation=requester.generation,
                ),
            )
            assert reverse_outcomes[0][0] == reverse_outcomes[1][0] == "ok"

        with _operator_schema_connection(test_engine, schema_name) as verify_connection:
            with DbSession(verify_connection) as verify:
                assert verify.get(User, held_custodian_user_id).security_held_at is not None
                assert verify.get(PlatformSecurityCase, pending_id).state == "completed"
                assert verify.get(PlatformSecurityCase, grant_a_id).state == "completed"
                assert verify.get(PlatformSecurityCase, grant_b_id).state == "completed"
                assert verify.get(PlatformSecurityCase, concurrent_grant_id).state == "completed"
                assert verify.get(PlatformSecurityCase, concurrent_revoke_id).state == "completed"
                assert (
                    verify.exec(
                        select(EmergencyCustodian).where(
                            EmergencyCustodian.grant_case_id.in_((grant_a_id, grant_b_id))
                        )
                    )
                    .all()
                    .__len__()
                    == 2
                )
                revoked_after_race = verify.get(EmergencyCustodian, revoked_target_id)
                assert revoked_after_race.state == "revoked"
                assert verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == pending_id
                    )
                ).one()
                reverse_grant = verify.exec(
                    select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == pending_id)
                ).one()
                assert reverse_grant.state == "suspended"
                assert reverse_grant.suspension_case_id is not None
                assert verify.get(User, targets[4]).security_held_at is not None
                active = verify.exec(
                    select(EmergencyCustodian).where(EmergencyCustodian.state == "active")
                ).all()
                assert len(active) >= 3


def test_concurrent_bootstrap_and_duplicate_provision_requests_are_serialized(
    test_engine, monkeypatch
):
    first_id, second_id, target_id = uuid4(), uuid4(), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as seed_connection:
            with DbSession(seed_connection) as seed:
                seed.add_all([_verified_user(uid) for uid in (first_id, second_id, target_id)])
                seed.commit()

        def bootstrap_operation(db):
            return create_bootstrap_case(
                db,
                first_target_user_id=first_id,
                second_target_user_id=second_id,
                idempotency_key=uuid4(),
            )

        first, second = _compete_on_governance_lock(
            test_engine, schema, provider, first_id, first_id, bootstrap_operation
        )
        assert first[0] == "ok"
        assert second == ("denied", "bootstrap_already_used")
        bootstrap_case_id = first[1]

        with _operator_schema_connection(test_engine, schema) as setup_connection:
            with DbSession(setup_connection) as setup:
                provider.operator_bindings = {}
                provider.current_user_id = second_id
                completed = approve_and_execute_case(
                    setup, case_id=bootstrap_case_id, decision="approve"
                )
                assert completed.state == "completed"
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }

        def provision_operation(db):
            return request_operator_provision(db, target_user_id=target_id, idempotency_key=uuid4())

        first, second = _compete_on_governance_lock(
            test_engine, schema, provider, first_id, first_id, provision_operation
        )
        assert first[0] == "ok"
        assert second == ("denied", "target_provision_pending")
        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                pending = verify.exec(
                    select(PlatformSecurityCase).where(
                        PlatformSecurityCase.operation_type == "provision_operator",
                        PlatformSecurityCase.state == "pending",
                    )
                ).all()
                assert len(pending) == 1
                assert verify.exec(
                    select(PlatformSecurityCaseTarget.target_user_id).where(
                        PlatformSecurityCaseTarget.case_id == pending[0].id,
                        PlatformSecurityCaseTarget.target_user_id == target_id,
                    )
                ).first()


@pytest.mark.parametrize("first_target", ["approver", "third"])
def test_concurrent_operator_revocations_near_minimum_leave_two_eligible_episodes(
    test_engine, monkeypatch, first_target
):
    requester_id, approver_id, third_id = uuid4(), uuid4(), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (requester_id, approver_id, third_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as setup:
                setup.add_all(
                    [_verified_user(uid) for uid in (requester_id, approver_id, third_id)]
                )
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                provision = request_operator_provision(
                    setup, target_user_id=third_id, idempotency_key=uuid4()
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=provision.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                revoke_approver = request_operator_revocation(
                    setup, target_user_id=approver_id, idempotency_key=uuid4()
                )
                provider.current_user_id = requester_id
                revoke_third = request_operator_revocation(
                    setup, target_user_id=third_id, idempotency_key=uuid4()
                )
                revoke_approver_id, revoke_third_id = revoke_approver.id, revoke_third.id
                setup.commit()

        first_case, second_case = (
            (revoke_approver_id, revoke_third_id)
            if first_target == "approver"
            else (revoke_third_id, revoke_approver_id)
        )
        winning_case_id, losing_case_id = first_case, second_case
        # approve_and_execute_case atomically records approval, changes the
        # operator episode and writes its audit event. Reversing first_target
        # therefore exercises both operation-versus-revocation lock orders.
        first_user, second_user = (
            (third_id, approver_id) if first_target == "approver" else (approver_id, third_id)
        )

        def execute_first(db):
            return approve_and_execute_case(db, case_id=first_case, decision="approve")

        def execute_second(db):
            return approve_and_execute_case(db, case_id=second_case, decision="approve")

        first, second = _compete_on_governance_lock(
            test_engine,
            schema,
            provider,
            first_user,
            second_user,
            execute_first,
            execute_second,
        )
        # Both cases compete for governance serialization. The first revocation
        # succeeds; the second authorizer is now revoked and cannot execute.
        assert first == ("ok", winning_case_id)
        assert second == ("denied", "operator_not_authorized")
        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                current = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                assert len(current) == 2
                assert len({row.human_subject_id for row in current}) == 2
                completed = verify.exec(
                    select(PlatformSecurityCase).where(
                        PlatformSecurityCase.operation_type == "revoke_operator",
                        PlatformSecurityCase.state == "completed",
                    )
                ).all()
                assert len(completed) == 1
                winner = verify.get(PlatformSecurityCase, winning_case_id)
                loser = verify.get(PlatformSecurityCase, losing_case_id)
                assert winner is not None and winner.state == "completed"
                assert loser is not None and loser.state == "pending"
                winner_approvals = verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == winning_case_id
                    )
                ).all()
                loser_approvals = verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == losing_case_id
                    )
                ).all()
                assert len(winner_approvals) == 1
                assert loser_approvals == []
                revoked_user = approver_id if first_target == "approver" else third_id
                revoked_episodes = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == revoked_user,
                        PlatformSecurityOperator.revoked_at.is_not(None),
                    )
                ).all()
                assert len(revoked_episodes) == 1
                revoke_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.event_type == "operator.revocation.completed"
                    )
                ).all()
                assert len(revoke_events) == 1
                winning_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == winning_case_id
                    )
                ).all()
                losing_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == losing_case_id
                    )
                ).all()
                assert {row.event_type for row in winning_events} >= {
                    "operator.case.approval_recorded",
                    "operator.revocation.completed",
                }
                assert {row.event_type for row in losing_events} == {
                    "operator.revocation.requested"
                }
                losing_target = third_id if first_target == "approver" else approver_id
                losing_episode = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == losing_target,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).first()
                assert losing_episode is not None


@pytest.mark.parametrize("operation", ["provision", "revocation"])
def test_operator_case_expiry_is_rechecked_after_governance_lock_wait(
    test_engine, monkeypatch, operation
):
    requester_id, approver_id, target_id = uuid4(), uuid4(), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (requester_id, approver_id, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as setup:
                setup.add_all(
                    [_verified_user(uid) for uid in (requester_id, approver_id, target_id)]
                )
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                if operation == "revocation":
                    provision = request_operator_provision(
                        setup, target_user_id=target_id, idempotency_key=uuid4()
                    )
                    provider.current_user_id = approver_id
                    approve_and_execute_case(setup, case_id=provision.id, decision="approve")
                    setup.commit()
                    target_episode = setup.exec(
                        select(PlatformSecurityOperator).where(
                            PlatformSecurityOperator.user_id == target_id,
                            PlatformSecurityOperator.revoked_at.is_(None),
                        )
                    ).one()
                    provider.operator_bindings[target_id] = (
                        target_episode.id,
                        target_episode.generation,
                    )
                    provider.current_user_id = requester_id
                    case = request_operator_revocation(
                        setup,
                        target_user_id=target_id,
                        idempotency_key=uuid4(),
                        now=datetime.now(UTC) - timedelta(minutes=14, seconds=58),
                    )
                else:
                    case = request_operator_provision(
                        setup,
                        target_user_id=target_id,
                        idempotency_key=uuid4(),
                        now=datetime.now(UTC) - timedelta(minutes=14, seconds=58),
                    )
                case_id = case.id
                setup.commit()

        blocker = test_engine.connect()
        worker_connection = test_engine.connect()
        for current in (blocker, worker_connection):
            current.exec_driver_sql(f'SET search_path TO "{schema}"')
            current.commit()
        blocker_pid = blocker.execute(text("SELECT pg_backend_pid()")).scalar_one()
        blocker.execute(
            text(
                "SELECT singleton_id FROM platform_security_governance "
                "WHERE singleton_id=1 FOR UPDATE"
            )
        ).one()
        worker_started = Event()
        worker_pid: list[int] = []

        def approve():
            with DbSession(bind=worker_connection) as worker:
                worker_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
                provider.current_user_id = approver_id
                worker_started.set()
                try:
                    result = approve_and_execute_case(worker, case_id=case_id, decision="approve")
                    worker.commit()
                    return result.state
                except SecurityAdministrationError:
                    worker.rollback()
                    raise

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(approve)
            assert worker_started.wait(3)
            pid = worker_pid[0]
            deadline = time.monotonic() + 2
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": pid}
                    ).scalar_one()
                if blocker_pid in blockers:
                    break
                time.sleep(0.005)
            assert blocker_pid in blockers, (
                f"governance wait was not observed: worker={pid}, blockers={blockers}"
            )
            # Wait for PostgreSQL's authoritative clock to reach the immutable
            # case boundary while the approval is demonstrably blocked.
            with test_engine.connect() as observer:
                observer.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
                expiry = observer.execute(
                    text("SELECT expires_at FROM platform_security_cases WHERE id=:id"),
                    {"id": case_id},
                ).scalar_one()
                while observer.execute(text("SELECT clock_timestamp()")).scalar_one() < expiry:
                    time.sleep(0.005)
            blocker.rollback()
            assert future.result(timeout=5) == "expired"
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
            for current in (blocker, worker_connection):
                try:
                    _reset_pooled_search_path(current)
                    assert schema not in current.execute(text("SHOW search_path")).scalar_one()
                finally:
                    current.close()

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                persisted = verify.get(PlatformSecurityCase, case_id)
                assert persisted is not None and persisted.state == "expired"
                assert persisted.resolved_at is not None
                assert persisted.resolved_at >= persisted.expires_at
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval.id).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )
                active_target_episodes = verify.exec(
                    select(PlatformSecurityOperator.id).where(
                        PlatformSecurityOperator.user_id == target_id,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).all()
                assert len(active_target_episodes) == (0 if operation == "provision" else 1)
                events = verify.exec(
                    select(PlatformSecurityEvent.event_type).where(
                        PlatformSecurityEvent.case_id == case_id
                    )
                ).all()
                assert events == [
                    f"operator.{operation}.requested",
                    "operator.case.expired",
                ]


def test_operator_expiry_connections_restore_search_path_before_pool_reuse(test_engine):
    schema = f"stage5a_pool_cleanup_{uuid4().hex}"
    engine = create_engine(test_engine.url, pool_size=1, max_overflow=0)
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
            connection.commit()
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
            backend_pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
            _reset_pooled_search_path(connection)

        with engine.connect() as reused:
            assert reused.execute(text("SELECT pg_backend_pid()")).scalar_one() == backend_pid
            assert reused.execute(text("SELECT current_schema()")).scalar_one() == "public"
            assert schema not in reused.execute(text("SHOW search_path")).scalar_one()
    finally:
        with engine.connect() as connection:
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()
        engine.dispose()


def test_operator_schema_connection_restores_search_path_before_pool_reuse(test_engine):
    schema = f"stage5a_owned_session_cleanup_{uuid4().hex}"
    engine = create_engine(test_engine.url, pool_size=1, max_overflow=0)
    try:
        with engine.begin() as setup:
            setup.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        with _operator_schema_connection(engine, schema) as scoped:
            backend_pid = scoped.execute(text("SELECT pg_backend_pid()")).scalar_one()
            assert scoped.execute(text("SELECT current_schema()")).scalar_one() == schema
        with engine.connect() as reused:
            assert reused.execute(text("SELECT pg_backend_pid()")).scalar_one() == backend_pid
            assert reused.execute(text("SELECT current_schema()")).scalar_one() == "public"
            assert schema not in reused.execute(text("SHOW search_path")).scalar_one()
        with engine.begin() as cleanup:
            cleanup.execute(text("RESET search_path"))
            cleanup.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
    finally:
        engine.dispose()


def test_operator_account_eligibility_change_serializes_with_case_execution(
    test_engine, monkeypatch
):
    requester_id, approver_id, changed_first_id, protected_target_id = [uuid4() for _ in range(4)]
    provider = _ThreadBoundHostAuthenticator(
        {
            uid: (uuid4(), uuid4(), uuid4())
            for uid in (requester_id, approver_id, changed_first_id, protected_target_id)
        }
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as setup:
                setup.add_all(
                    [
                        _verified_user(uid)
                        for uid in (
                            requester_id,
                            approver_id,
                            changed_first_id,
                            protected_target_id,
                        )
                    ]
                )
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                stale_case = request_operator_provision(
                    setup, target_user_id=changed_first_id, idempotency_key=uuid4()
                )
                valid_case = request_operator_provision(
                    setup, target_user_id=protected_target_id, idempotency_key=uuid4()
                )
                stale_case_id, valid_case_id = stale_case.id, valid_case.id
                setup.commit()

        with _operator_schema_connection(test_engine, schema) as change_connection:
            change_connection.execute(
                text(
                    "UPDATE users SET security_held_at = now(), "
                    "auth_version = auth_version + 1 WHERE id = :id"
                ),
                {"id": changed_first_id},
            )
            change_connection.commit()
        with _operator_schema_connection(test_engine, schema) as reject_connection:
            with DbSession(reject_connection) as reject_session:
                provider.current_user_id = approver_id
                with pytest.raises(SecurityAdministrationError, match="target_state_changed"):
                    approve_and_execute_case(
                        reject_session, case_id=stale_case_id, decision="approve"
                    )
                reject_session.rollback()
                assert (
                    reject_session.exec(
                        select(PlatformSecurityOperator).where(
                            PlatformSecurityOperator.user_id == changed_first_id
                        )
                    ).all()
                    == []
                )
                assert (
                    reject_session.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == stale_case_id
                        )
                    ).all()
                    == []
                )

        operation_connection = test_engine.connect()
        change_connection = test_engine.connect()
        for connection in (operation_connection, change_connection):
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
        change_pid = change_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        change_connection.commit()
        account_locked = Event()
        release_execution = Event()

        def pause_after_account_locks(_conn, _cursor, statement, _params, _context, _many):
            normalized = statement.lower()
            if "from users" in normalized and "for share" in normalized:
                account_locked.set()
                if not release_execution.wait(timeout=8):
                    raise TimeoutError("case execution account lock was not released")

        event.listen(operation_connection, "after_cursor_execute", pause_after_account_locks)

        def execute_case():
            with DbSession(operation_connection) as operation_session:
                provider.current_user_id = approver_id
                result = approve_and_execute_case(
                    operation_session, case_id=valid_case_id, decision="approve"
                )
                operation_session.commit()
                return result.state

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            operation_future = executor.submit(execute_case)
            assert account_locked.wait(timeout=5), "case execution did not lock accounts"
            change_future = executor.submit(
                lambda: change_connection.execute(
                    text(
                        "UPDATE users SET security_held_at = now(), "
                        "auth_version = auth_version + 1 WHERE id = :id"
                    ),
                    {"id": protected_target_id},
                )
            )
            deadline = time.monotonic() + 5
            blocked = False
            with test_engine.connect() as observer:
                while time.monotonic() < deadline:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": change_pid}
                    ).scalar_one()
                    if blockers:
                        blocked = True
                        break
                    time.sleep(0.02)
            assert blocked, "account-state change did not wait for operator case execution"
            release_execution.set()
            assert operation_future.result(timeout=8) == "completed"
            change_future.result(timeout=8)
            change_connection.commit()
        finally:
            release_execution.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(operation_connection, "after_cursor_execute", pause_after_account_locks)
            for connection in (operation_connection, change_connection):
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                assert verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == protected_target_id,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).first()
                account = verify.get(User, protected_target_id)
                assert account is not None and account.security_held_at is not None


@pytest.mark.parametrize("changed_role", ["requester", "approver", "target"])
def test_account_change_first_blocks_case_execution_and_rejects_stale_state(
    test_engine, monkeypatch, changed_role
):
    requester_id, approver_id, target_id = uuid4(), uuid4(), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (requester_id, approver_id, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as setup_connection:
            with DbSession(setup_connection) as setup:
                setup.add_all(
                    [_verified_user(uid) for uid in (requester_id, approver_id, target_id)]
                )
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                case = request_operator_provision(
                    setup, target_user_id=target_id, idempotency_key=uuid4()
                )
                case_id = case.id
                setup.commit()

        changed_user = {
            "requester": requester_id,
            "approver": approver_id,
            "target": target_id,
        }[changed_role]
        change_connection = test_engine.connect()
        operation_connection = test_engine.connect()
        observer_connection = test_engine.connect()
        for connection in (change_connection, operation_connection, observer_connection):
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
        change_connection.execute(
            text("SELECT id FROM users WHERE id = :id FOR UPDATE"), {"id": changed_user}
        ).one()
        operation_pid = operation_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        operation_connection.commit()
        started = Event()

        def execute_case():
            with DbSession(operation_connection) as worker:
                provider.current_user_id = approver_id
                started.set()
                try:
                    result = approve_and_execute_case(worker, case_id=case_id, decision="approve")
                    worker.commit()
                    return ("completed", result.state)
                except SecurityAdministrationError as exc:
                    worker.rollback()
                    return ("denied", exc.code)

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(execute_case)
            assert started.wait(timeout=3), "case execution worker did not start"
            deadline = time.monotonic() + 5
            blocked = False
            while time.monotonic() < deadline:
                blockers = observer_connection.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": operation_pid}
                ).scalar_one()
                if blockers:
                    blocked = True
                    break
                time.sleep(0.02)
            assert blocked, "case execution did not wait for the held account lock"

            if changed_role == "target":
                change_connection.execute(
                    text("UPDATE users SET auth_version = auth_version + 1 WHERE id = :id"),
                    {"id": changed_user},
                )
            else:
                change_connection.execute(
                    text("UPDATE users SET is_active = false WHERE id = :id"),
                    {"id": changed_user},
                )
            change_connection.commit()
            expected = (
                "target_state_changed" if changed_role == "target" else "authorizer_ineligible"
            )
            assert future.result(timeout=8) == ("denied", expected)
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
            for connection in (change_connection, operation_connection, observer_connection):
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                case_row = verify.get(PlatformSecurityCase, case_id)
                assert case_row is not None and case_row.state == "pending"
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityOperator).where(
                            PlatformSecurityOperator.user_id == target_id
                        )
                    ).all()
                    == []
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityEvent).where(
                            PlatformSecurityEvent.case_id == case_id,
                            PlatformSecurityEvent.event_type == "operator.provision.completed",
                        )
                    ).all()
                    == []
                )
                changed = verify.get(User, changed_user)
                assert changed is not None
                if changed_role == "target":
                    assert changed.auth_version == 2
                else:
                    assert not changed.is_active


def test_concurrent_case_approvals_serialize_on_governance_and_consume_once(
    test_engine, monkeypatch
):
    first_id, second_id, target_id = uuid4(), uuid4(), uuid4()
    principals = {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id, target_id)}
    provider = _ThreadBoundHostAuthenticator(principals)
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        setup_connection = test_engine.connect()
        setup_connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        setup_connection.commit()
        try:
            with DbSession(setup_connection) as setup:
                setup.add_all([_verified_user(uid) for uid in (first_id, second_id, target_id)])
                setup.commit()
                provider.current_user_id = first_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=first_id,
                    second_target_user_id=second_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = second_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = first_id
                provision = request_operator_provision(
                    setup, target_user_id=target_id, idempotency_key=uuid4()
                )
                case_id = provision.id
                setup.commit()
        finally:
            setup_connection.rollback()
            setup_connection.exec_driver_sql("RESET search_path")
            setup_connection.commit()
            setup_connection.close()

        first, second = _compete_on_governance_lock(
            test_engine,
            schema,
            provider,
            second_id,
            second_id,
            lambda session: approve_and_execute_case(session, case_id=case_id, decision="approve"),
            lambda session: approve_and_execute_case(session, case_id=case_id, decision="approve"),
        )
        assert first == ("ok", case_id)
        assert second == ("denied", "case_not_pending")

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                case = verify.get(PlatformSecurityCase, case_id)
                assert case is not None and case.state == "completed"
                approvals = verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all()
                assert len(approvals) == 1
                episodes = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_id,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).all()
                assert len(episodes) == 1


def test_provisioning_rejects_human_identity_already_held_by_an_active_operator(
    test_engine, monkeypatch
):
    first_id, second_id, target_id = uuid4(), uuid4(), uuid4()
    principals = {uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id, target_id)}
    provider = _TestOnlyHostAuthenticator(principals)
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as session:
                session.add_all([_verified_user(uid) for uid in (first_id, second_id, target_id)])
                session.flush()
                provider.current_user_id = first_id
                bootstrap = create_bootstrap_case(
                    session,
                    first_target_user_id=first_id,
                    second_target_user_id=second_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = second_id
                approve_and_execute_case(session, case_id=bootstrap.id, decision="approve")
                session.commit()
                active = session.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in active
                }
                provider.principals[target_id] = (
                    uuid4(),
                    principals[first_id][1],
                    uuid4(),
                )
                provider.current_user_id = first_id

                with pytest.raises(SecurityAdministrationError) as error:
                    request_operator_provision(
                        session, target_user_id=target_id, idempotency_key=uuid4()
                    )
                assert error.value.code == "operator_identity_already_active"
                session.rollback()

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                assert (
                    verify.exec(
                        select(PlatformSecurityOperator).where(
                            PlatformSecurityOperator.user_id == target_id,
                            PlatformSecurityOperator.revoked_at.is_(None),
                        )
                    ).first()
                    is None
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityCase).where(
                            PlatformSecurityCase.operation_type == "provision_operator"
                        )
                    ).first()
                    is None
                )


@pytest.mark.parametrize("first_target", ["first", "second"])
def test_concurrent_provisioning_cannot_grant_one_human_two_operator_episodes(
    test_engine, monkeypatch, first_target
):
    requester_id, approver_id, first_id, second_id = [uuid4() for _ in range(4)]
    provider = _ThreadBoundHostAuthenticator(
        {
            uid: (uuid4(), uuid4(), uuid4())
            for uid in (requester_id, approver_id, first_id, second_id)
        }
    )
    shared_human = uuid4()
    provider.principals[first_id] = (uuid4(), shared_human, uuid4())
    provider.principals[second_id] = (uuid4(), shared_human, uuid4())
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as setup:
                setup.add_all(
                    [
                        _verified_user(uid)
                        for uid in (requester_id, approver_id, first_id, second_id)
                    ]
                )
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve")
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }
                provider.current_user_id = requester_id
                first_case = request_operator_provision(
                    setup, target_user_id=first_id, idempotency_key=uuid4()
                )
                provider.current_user_id = approver_id
                second_case = request_operator_provision(
                    setup, target_user_id=second_id, idempotency_key=uuid4()
                )
                setup.commit()
                first_case_id, second_case_id = first_case.id, second_case.id

        if first_target == "first":
            winner_case, loser_case = first_case_id, second_case_id
            winner_user, loser_user = approver_id, requester_id
            winner_target = first_id
        else:
            winner_case, loser_case = second_case_id, first_case_id
            winner_user, loser_user = requester_id, approver_id
            winner_target = second_id

        def execute_winner(db):
            return approve_and_execute_case(db, case_id=winner_case, decision="approve")

        def execute_loser(db):
            return approve_and_execute_case(db, case_id=loser_case, decision="approve")

        first, second = _compete_on_governance_lock(
            test_engine,
            schema,
            provider,
            winner_user,
            loser_user,
            execute_winner,
            execute_loser,
        )
        assert first[0] == "ok" and first[1] == winner_case
        assert second == ("denied", "operator_identity_already_active")

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                episodes = verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.human_subject_id == shared_human,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).all()
                assert len(episodes) == 1 and episodes[0].user_id == winner_target
                winner = verify.get(PlatformSecurityCase, winner_case)
                loser = verify.get(PlatformSecurityCase, loser_case)
                assert winner is not None and winner.state == "completed"
                assert loser is not None and loser.state == "pending"
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == loser_case
                        )
                    ).all()
                    == []
                )
                grant_events = verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.event_type == "operator.provision.completed",
                        PlatformSecurityEvent.case_id.in_([winner_case, loser_case]),
                    )
                ).all()
                assert len(grant_events) == 1


def test_operator_grant_and_case_roll_back_when_mandatory_audit_insert_fails(
    test_engine, monkeypatch
):
    requester_id, approver_id, target_id = uuid4(), uuid4(), uuid4()
    provider = _TestOnlyHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (requester_id, approver_id, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as session:
                session.add_all(
                    [_verified_user(uid) for uid in (requester_id, approver_id, target_id)]
                )
                session.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    session,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                approve_and_execute_case(session, case_id=bootstrap.id, decision="approve")
                session.commit()
                active = session.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in active
                }
                provider.current_user_id = requester_id
                case = request_operator_provision(
                    session, target_user_id=target_id, idempotency_key=uuid4()
                )
                case_id = case.id
                session.commit()

                connection = session.connection()
                connection.exec_driver_sql(
                    "CREATE FUNCTION reject_operator_completion_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION "
                    "'test operator audit insert failure'; END $$"
                )
                connection.exec_driver_sql(
                    "CREATE TRIGGER reject_operator_completion_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "WHEN (NEW.event_type = 'operator.provision.completed') "
                    "EXECUTE FUNCTION reject_operator_completion_audit()"
                )
                provider.current_user_id = approver_id
                with pytest.raises(DBAPIError, match="test operator audit insert failure"):
                    approve_and_execute_case(session, case_id=case_id, decision="approve")
                session.rollback()

        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                case_row = verify.get(PlatformSecurityCase, case_id)
                assert case_row is not None and case_row.state == "pending"
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityOperator).where(
                            PlatformSecurityOperator.user_id == target_id
                        )
                    ).all()
                    == []
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityEvent).where(
                            PlatformSecurityEvent.case_id == case_id,
                            PlatformSecurityEvent.event_type == "operator.provision.completed",
                        )
                    ).all()
                    == []
                )


def test_minimum_operator_threshold_rejects_valid_revocation_without_state_change(
    test_engine, monkeypatch
):
    requester_id, approver_id = uuid4(), uuid4()
    provider = _TestOnlyHostAuthenticator(
        {
            requester_id: (uuid4(), uuid4(), uuid4()),
            approver_id: (uuid4(), uuid4(), uuid4()),
        }
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_operator_schema(test_engine) as schema:
        with _operator_schema_connection(test_engine, schema) as connection:
            with DbSession(connection) as setup:
                setup.add_all([_verified_user(requester_id), _verified_user(approver_id)])
                setup.commit()
                provider.current_user_id = requester_id
                bootstrap = create_bootstrap_case(
                    setup,
                    first_target_user_id=requester_id,
                    second_target_user_id=approver_id,
                    idempotency_key=uuid4(),
                )
                provider.current_user_id = approver_id
                assert (
                    approve_and_execute_case(setup, case_id=bootstrap.id, decision="approve").state
                    == "completed"
                )
                setup.commit()
                operators = setup.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
                assert len(operators) == 2
                assert len({row.human_subject_id for row in operators}) == 2
                provider.operator_bindings = {
                    row.user_id: (row.id, row.generation) for row in operators
                }

                # Revoke the requester itself. The distinct approver remains
                # current and eligible, so authorization and expected-state
                # validation succeed before the minimum-count guard is reached.
                provider.current_user_id = requester_id
                case = request_operator_revocation(
                    setup, target_user_id=requester_id, idempotency_key=uuid4()
                )
                case_id = case.id
                setup.commit()

                before_episodes = setup.exec(
                    select(PlatformSecurityOperator).order_by(
                        PlatformSecurityOperator.user_id, PlatformSecurityOperator.generation
                    )
                ).all()
                before_episode_state = [
                    (
                        row.id,
                        row.user_id,
                        row.generation,
                        row.revoked_at,
                        row.revoke_case_id,
                    )
                    for row in before_episodes
                ]
                before_events = setup.exec(
                    select(PlatformSecurityEvent)
                    .where(PlatformSecurityEvent.case_id == case_id)
                    .order_by(PlatformSecurityEvent.id)
                ).all()
                before_event_state = [
                    (row.id, row.event_type, row.case_id) for row in before_events
                ]
                assert {row.event_type for row in before_events} == {
                    "operator.revocation.requested"
                }
                assert (
                    setup.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )

                provider.current_user_id = approver_id
                with pytest.raises(SecurityAdministrationError) as error:
                    approve_and_execute_case(setup, case_id=case_id, decision="approve")
                assert error.value.code == "minimum_operators_required"
                setup.rollback()

        # Verify after rollback in a fresh session, independently of the
        # request/execution session identity map.
        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                after_episodes = verify.exec(
                    select(PlatformSecurityOperator).order_by(
                        PlatformSecurityOperator.user_id, PlatformSecurityOperator.generation
                    )
                ).all()
                after_episode_state = [
                    (
                        row.id,
                        row.user_id,
                        row.generation,
                        row.revoked_at,
                        row.revoke_case_id,
                    )
                    for row in after_episodes
                ]
                assert after_episode_state == before_episode_state
                assert len(after_episodes) == 2
                assert len({row.human_subject_id for row in after_episodes}) == 2
                assert all(
                    row.revoked_at is None and row.revoke_case_id is None for row in after_episodes
                )
                for operator in after_episodes:
                    account = verify.get(User, operator.user_id)
                    assert account is not None and account.is_active
                    assert account.security_held_at is None
                    assert account.anonymized_at is None
                    assert account.auth_version == 1
                retained_case = verify.get(PlatformSecurityCase, case_id)
                assert retained_case is not None and retained_case.state == "pending"
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )
                after_events = verify.exec(
                    select(PlatformSecurityEvent)
                    .where(PlatformSecurityEvent.case_id == case_id)
                    .order_by(PlatformSecurityEvent.id)
                ).all()
                assert [
                    (row.id, row.event_type, row.case_id) for row in after_events
                ] == before_event_state
                assert {row.event_type for row in after_events} == {"operator.revocation.requested"}


class _TestEmergencyRestorationVerifier:
    """Test-only evidence adapter with exact case and hold bindings."""

    def __init__(self, target_human: UUID, mode: str | None = None):
        self.target_human = target_human
        self.mode = mode
        self.identity_provider_id: UUID | None = None

    def verify_identity(self, **claims):
        now = datetime.now(UTC)
        evidence = EmergencyRestorationIdentityEvidence(
            **claims,
            human_subject_id=self.target_human,
            provider_id=uuid4(),
            verification_event_id=uuid4(),
            assurance="hardware_mfa",
            verified_at=now,
            valid_until=now + timedelta(minutes=30),
            assertion_digest=b"i" * 32,
            _proof=admin_auth._EMERGENCY_RESTORATION_PROOF,
        )
        self.identity_provider_id = evidence.provider_id
        if self.mode == "identity_untrusted":
            return replace(evidence, _proof=object())
        if self.mode == "identity_expired":
            return replace(evidence, valid_until=now - timedelta(seconds=1))
        if self.mode == "identity_replayed_case":
            return replace(evidence, case_id=uuid4())
        return evidence

    def clear_incident(self, **claims):
        if self.mode == "clearance_missing":
            raise AdministrativeAuthenticationUnavailable("test-only unavailable clearance")
        now = datetime.now(UTC)
        evidence = EmergencyIncidentClearanceEvidence(
            **claims,
            clearance_provider_id=(
                self.identity_provider_id if self.mode == "clearance_provider_overlap" else uuid4()
            ),
            clearance_event_id=uuid4(),
            authorized_at=now,
            valid_until=now + timedelta(minutes=30),
            assertion_digest=b"c" * 32,
            _proof=admin_auth._EMERGENCY_RESTORATION_PROOF,
        )
        if self.mode == "clearance_expired":
            return replace(evidence, valid_until=now - timedelta(seconds=1))
        return evidence


@pytest.mark.parametrize(
    "base_state",
    [
        "active_verified",
        "restricted_delivery",
        "restricted_exhaustion",
        "active_legacy_unverified",
        "deactivated_verified",
        "deactivated_legacy_unverified",
        "pending_claim",
        "manual_review_required",
        "held_operator",
        "held_custodian",
        "active_backlog",
        "expiry_wait",
        "stale_approval",
        "identity_untrusted",
        "identity_expired",
        "identity_replayed_case",
        "clearance_missing",
        "clearance_expired",
        "clearance_provider_overlap",
        "identity_actor_overlap",
    ],
)
def test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery(
    session, monkeypatch, test_engine, base_state, request
):
    authority_ids = (uuid4(), uuid4())
    ordinary_operator_ids = (uuid4(), uuid4())
    custodian_ids = (uuid4(), uuid4(), uuid4())
    extra_custodian_id = uuid4()
    target_id = uuid4()
    target_human = uuid4()
    all_ids = [
        *authority_ids,
        *ordinary_operator_ids,
        *custodian_ids,
        extra_custodian_id,
        target_id,
    ]
    provider = _TestOnlyHostAuthenticator(
        {
            user_id: (
                uuid4(),
                target_human
                if user_id == target_id
                or (base_state == "identity_actor_overlap" and user_id == custodian_ids[2])
                else uuid4(),
                uuid4(),
            )
            for user_id in all_ids
        }
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    monkeypatch.setattr(
        admin_auth,
        "_emergency_restoration_verifier",
        _TestEmergencyRestorationVerifier(
            target_human,
            mode=(
                base_state
                if base_state
                in {
                    "identity_untrusted",
                    "identity_expired",
                    "identity_replayed_case",
                    "clearance_missing",
                    "clearance_expired",
                    "clearance_provider_overlap",
                }
                else None
            ),
        ),
    )
    from backend.app.account_security import get_or_create_email_identity

    accounts = [_verified_user(user_id) for user_id in all_ids]
    target_account = next(row for row in accounts if row.id == target_id)
    if base_state in {"active_legacy_unverified", "deactivated_legacy_unverified"}:
        target_account.email_verification_state = EmailVerificationState.LEGACY_UNVERIFIED
        target_account.email_verified_at = None
    if base_state in {"deactivated_verified", "deactivated_legacy_unverified"}:
        target_account.is_active = False
        target_account.deactivated_at = datetime.now(UTC)
    elif base_state == "pending_claim":
        target_account.email_verification_state = EmailVerificationState.PENDING_CLAIM
        target_account.email_verified_at = None
    elif base_state == "manual_review_required":
        target_account.email_verification_state = EmailVerificationState.MANUAL_REVIEW_REQUIRED
        target_account.email_verified_at = None
    session.add_all(accounts)
    session.flush()
    if base_state == "held_operator":
        provider.current_user_id = ordinary_operator_ids[0]
        operator_bootstrap = create_bootstrap_case(
            session,
            first_target_user_id=ordinary_operator_ids[0],
            second_target_user_id=ordinary_operator_ids[1],
            idempotency_key=uuid4(),
        )
        provider.current_user_id = ordinary_operator_ids[1]
        approve_and_execute_case(session, case_id=operator_bootstrap.id, decision="approve")
        provider.operator_bindings = {
            row.user_id: (row.id, row.generation)
            for row in session.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.revoked_at.is_(None)
                )
            ).all()
        }
        provider.current_user_id = ordinary_operator_ids[0]
        target_operator_case = request_operator_provision(
            session, target_user_id=target_id, idempotency_key=uuid4()
        )
        provider.current_user_id = ordinary_operator_ids[1]
        approve_and_execute_case(session, case_id=target_operator_case.id, decision="approve")
        provider.operator_bindings.update(
            {
                row.user_id: (row.id, row.generation)
                for row in session.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.revoked_at.is_(None)
                    )
                ).all()
            }
        )
    if base_state == "held_custodian":
        provider.recipient_identity_generations = {
            target_id: get_or_create_email_identity(
                session, session.get(User, target_id).email
            ).generation
        }
    get_or_create_email_identity(session, session.get(User, target_id).email)
    historical_backlog = None
    if base_state == "active_backlog":
        from tests.test_stage5a_account_lifecycle import _seed_historical_recovery_backlog

        historical_backlog = _seed_historical_recovery_backlog(
            session, session.get(User, target_id), count=425, processed_prefix=0
        )
        for historical_outbox in historical_backlog[1]:
            # Keep valid pending payloads out of the delivery picker while
            # leaving them eligible for generation-bounded physical cleanup.
            historical_outbox.available_at = datetime.now(UTC) + timedelta(days=1)
        session.commit()
    ordinary_recovery = None
    if base_state in {"active_verified", "deactivated_verified"}:
        ordinary_recovery, _ = issue_account_token(
            session,
            user=session.get(User, target_id),
            email=session.get(User, target_id).email,
            purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    provider.recipient_identity_generations = {
        user_id: get_or_create_email_identity(session, session.get(User, user_id).email).generation
        for user_id in custodian_ids
    }
    if base_state == "held_custodian":
        provider.recipient_identity_generations[target_id] = get_or_create_email_identity(
            session, session.get(User, target_id).email
        ).generation
    if base_state == "stale_approval":
        provider.recipient_identity_generations[extra_custodian_id] = get_or_create_email_identity(
            session, session.get(User, extra_custodian_id).email
        ).generation
    bootstrap = bootstrap_emergency_custodians(
        session, recipient_user_ids=custodian_ids, idempotency_key=uuid4()
    )
    session.commit()
    custodians = session.exec(
        select(EmergencyCustodian).where(EmergencyCustodian.bootstrap_case_id == bootstrap.id)
    ).all()
    provider.custodian_bindings = {row.user_id: (row.id, row.generation) for row in custodians}
    if base_state == "held_custodian":
        grant = request_emergency_custodian_change(
            session,
            action="grant",
            target_user_id=target_id,
            expected_auth_version=1,
            requester_custodian_id=custodians[0].id,
            requester_custodian_generation=custodians[0].generation,
            idempotency_key=uuid4(),
        )
        session.commit()
        approve_emergency_custodian_change(
            session,
            case_id=grant.id,
            decision="approve",
            approver_custodian_id=custodians[1].id,
            approver_custodian_generation=custodians[1].generation,
        )
        session.commit()
        target_custodian = session.exec(
            select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == grant.id)
        ).one()
        provider.custodian_bindings[target_id] = (target_custodian.id, target_custodian.generation)
    if base_state == "stale_approval":
        grant = request_emergency_custodian_change(
            session,
            action="grant",
            target_user_id=extra_custodian_id,
            expected_auth_version=1,
            requester_custodian_id=custodians[0].id,
            requester_custodian_generation=custodians[0].generation,
            idempotency_key=uuid4(),
        )
        session.commit()
        approve_emergency_custodian_change(
            session,
            case_id=grant.id,
            decision="approve",
            approver_custodian_id=custodians[1].id,
            approver_custodian_generation=custodians[1].generation,
        )
        session.commit()
        extra_custodian = session.exec(
            select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == grant.id)
        ).one()
        provider.custodian_bindings[extra_custodian_id] = (
            extra_custodian.id,
            extra_custodian.generation,
        )
    initiator, reviewer, requester = [
        next(row for row in custodians if row.user_id == user_id) for user_id in custodian_ids
    ]
    hold = request_emergency_account_hold(
        session,
        target_user_id=target_id,
        expected_auth_version=1,
        idempotency_key=uuid4(),
        initiator_custodian_id=initiator.id,
        initiator_custodian_generation=initiator.generation,
    )
    session.commit()
    if ordinary_recovery is not None:
        ordinary_adapter = TestCaptureAdapter()
        assert deliver_one(session, ordinary_adapter) is False
        assert ordinary_adapter.messages == []
        session.expire_all()
        denied_outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == ordinary_recovery.id)
        ).one()
        assert denied_outbox.state == "terminal"
        assert denied_outbox.ciphertext is None
    review_emergency_account_hold(
        session,
        hold_id=hold.id,
        decision="approve",
        reviewer_custodian_id=reviewer.id,
        reviewer_custodian_generation=reviewer.generation,
    )
    session.commit()

    evidence_failure_modes = {
        "identity_untrusted",
        "identity_expired",
        "identity_replayed_case",
        "clearance_missing",
        "clearance_expired",
        "clearance_provider_overlap",
        "identity_actor_overlap",
    }
    if base_state in evidence_failure_modes:
        provider.current_user_id = custodian_ids[2]
        expected_error = (
            "restoration_identity_mismatch"
            if base_state == "identity_actor_overlap"
            else "restoration_verification_unavailable"
        )
        with pytest.raises(EmergencySecurityError) as rejected:
            request_emergency_restoration(
                session,
                hold_id=hold.id,
                idempotency_key=uuid4(),
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
            )
        assert rejected.value.code == expected_error
        session.rollback()
        with DbSession(test_engine) as verify:
            persisted_target = verify.get(User, target_id)
            assert persisted_target is not None
            assert persisted_target.security_held_at is not None
            assert persisted_target.auth_version == 2
            assert (
                verify.exec(
                    select(PlatformSecurityCase).where(
                        PlatformSecurityCase.operation_type == "account_restoration"
                    )
                ).first()
                is None
            )
            assert not verify.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.event_type == "platform.account_restoration.requested",
                    PlatformSecurityEvent.subject_user_id == target_id,
                )
            ).first()
        return

    provider.current_user_id = custodian_ids[2]
    case = request_emergency_restoration(
        session,
        hold_id=hold.id,
        idempotency_key=uuid4(),
        requester_custodian_id=requester.id,
        requester_custodian_generation=requester.generation,
    )
    session.commit()
    provider.current_user_id = custodian_ids[0]
    restoration_approver = initiator
    if base_state == "stale_approval":
        restoration_approver = session.exec(
            select(EmergencyCustodian).where(EmergencyCustodian.user_id == extra_custodian_id)
        ).one()
    approve_emergency_restoration(
        session,
        case_id=case.id,
        decision="approve",
        approver_custodian_id=restoration_approver.id,
        approver_custodian_generation=restoration_approver.generation,
    )
    session.commit()
    if base_state == "expiry_wait":
        from backend.app import emergency_security

        monkeypatch.setattr(
            emergency_security,
            "token_expiry",
            lambda created_at: created_at + timedelta(seconds=30),
        )
    challenge_id = issue_emergency_restoration_challenge(session, case_id=case.id)
    session.commit()
    with pytest.raises(EmergencySecurityError) as replay:
        issue_emergency_restoration_challenge(session, case_id=case.id)
    assert replay.value.code == "restoration_challenge_already_issued"
    session.rollback()
    challenge = session.get(EmergencyRestorationChallenge, challenge_id)
    assert challenge is not None
    assert challenge.hold_case_id == hold.hold_case_id
    assert challenge.case_id == case.id
    token = session.get(AccountRecoveryToken, challenge.token_id)
    assert token is not None
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    assert token.purpose == AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION
    assert len(token.token_digest) == 32
    assert outbox.ciphertext is not None

    if base_state == "expiry_wait":
        from fastapi.testclient import TestClient

        from backend.app.dependencies import get_session
        from backend.app.email_delivery import decrypt_delivery
        from backend.app.main import app

        raw_token = decrypt_delivery(session, outbox, token).token
        session.rollback()
        expiration_wait_deadline = time.monotonic() + 35
        remaining_lifetime = None
        while time.monotonic() < expiration_wait_deadline:
            with test_engine.connect() as observer:
                remaining_lifetime = observer.execute(
                    text(
                        "SELECT EXTRACT(EPOCH FROM expires_at - clock_timestamp()) "
                        "FROM account_recovery_tokens WHERE id = :token_id"
                    ),
                    {"token_id": token.id},
                ).scalar_one()
            if 0 < remaining_lifetime <= 2:
                break
            if remaining_lifetime <= 0:
                pytest.fail("restoration challenge expired before the lock-wait scenario began")
            time.sleep(0.02)
        assert remaining_lifetime is not None and 0 < remaining_lifetime <= 2
        holder = test_engine.connect()
        holder.execute(
            text(
                "SELECT singleton_id FROM platform_security_governance "
                "WHERE singleton_id = 1 FOR UPDATE"
            )
        ).scalar_one()
        holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker_connection = test_engine.connect()
        worker_pid = worker_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker_connection.rollback()
        worker_session = DbSession(bind=worker_connection)
        app.dependency_overrides[get_session] = lambda: worker_session

        def redemption_request():
            return TestClient(app).post(
                "/api/v1/auth/emergency-restoration-redemptions",
                json={"token": raw_token, "new_password": "fresh-user-selected-password"},
            )

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(redemption_request)
            wait_deadline = time.monotonic() + 2
            blockers = []
            while time.monotonic() < wait_deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": worker_pid}
                    ).scalar_one()
                if holder_pid in blockers:
                    break
                time.sleep(0.005)
            assert holder_pid in blockers, (
                f"expected governance blocker {holder_pid}, observed {blockers}"
            )
            with test_engine.connect() as observer:
                unexpired_while_waiting = observer.execute(
                    text(
                        "SELECT expires_at > clock_timestamp() "
                        "FROM account_recovery_tokens WHERE id = :token_id"
                    ),
                    {"token_id": token.id},
                ).scalar_one()
            assert unexpired_while_waiting, (
                "challenge expired before redemption waited on governance"
            )
            expiry_deadline = time.monotonic() + 3
            expired_while_waiting = False
            while time.monotonic() < expiry_deadline:
                with test_engine.connect() as observer:
                    expired_while_waiting = observer.execute(
                        text(
                            "SELECT expires_at <= clock_timestamp() "
                            "FROM account_recovery_tokens WHERE id = :token_id"
                        ),
                        {"token_id": token.id},
                    ).scalar_one()
                if expired_while_waiting:
                    break
                time.sleep(0.005)
            assert expired_while_waiting, "challenge did not expire while redemption was blocked"
            holder.commit()
            assert future.result(timeout=8).status_code == 400
        finally:
            app.dependency_overrides.pop(get_session, None)
            executor.shutdown(wait=True, cancel_futures=True)
            holder.rollback()
            holder.close()
            worker_session.rollback()
            worker_session.close()
            worker_connection.close()
        with DbSession(test_engine) as verify:
            persisted = verify.get(User, target_id)
            assert persisted is not None
            assert persisted.security_held_at is not None and persisted.auth_version == 2
            assert persisted.password_hash == "test-only-hash"
            assert verify.get(AccountRecoveryToken, token.id).consumed_at is None
            assert verify.get(AccountSecurityHold, hold.id).released_at is None
            assert verify.get(PlatformSecurityCase, case.id).state == "approved"
            assert not verify.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.event_type == "platform.account_restoration.completed",
                    PlatformSecurityEvent.case_id == case.id,
                )
            ).first()
        return

    # The hold cleanup boundary excludes credentials issued at its target generation.
    hold_lease = lease_cleanup_operation(session)
    assert hold_lease is not None and hold_lease[0] == hold.cleanup_operation_id
    if historical_backlog is None:
        assert process_cleanup_operation(session, *hold_lease)
    else:
        original_commit = session.commit
        committed_partial_batch = False

        def commit_then_interrupt_after_first_slice():
            nonlocal committed_partial_batch
            original_commit()
            if not committed_partial_batch:
                committed_partial_batch = True
                raise RuntimeError("controlled interruption after committed cleanup slice")

        monkeypatch.setattr(session, "commit", commit_then_interrupt_after_first_slice)
        with pytest.raises(RuntimeError, match="committed cleanup slice"):
            process_cleanup_operation(session, *hold_lease)
        monkeypatch.setattr(session, "commit", original_commit)
        # Keep the intentionally interrupted hold lease valid while the test
        # completes restoration. Otherwise a slow full-suite run can let the
        # lease expire naturally and reorder the two cleanup operations.
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE account_lifecycle_operations SET lease_expires_at = "
                    "clock_timestamp() + interval '1 hour' WHERE id = :operation_id"
                ),
                {"operation_id": hold.cleanup_operation_id},
            )
        historical_tokens, historical_outboxes = historical_backlog
        with DbSession(test_engine) as persisted:
            assert all(
                persisted.get(AccountRecoveryToken, token.id).revoked_at is not None
                for token in historical_tokens[:200]
            )
            assert all(
                persisted.get(SecurityEmailOutbox, item.id).ciphertext is None
                for item in historical_outboxes[:200]
            )
            assert all(
                persisted.get(AccountRecoveryToken, token.id).revoked_at is None
                for token in historical_tokens[200:]
            )
            assert all(
                persisted.get(SecurityEmailOutbox, item.id).ciphertext is not None
                for item in historical_outboxes[200:]
            )
    session.expire_all()
    assert session.get(AccountRecoveryToken, token.id).revoked_at is None
    assert session.get(SecurityEmailOutbox, outbox.id).ciphertext is not None

    adapter = TestCaptureAdapter()
    if base_state in {"restricted_delivery", "restricted_exhaustion"}:
        from test_stage93_production_grants import _provision

        from backend.app.email_delivery import (
            MAX_DELIVERY_ATTEMPTS,
            DeliveryUnavailable,
            _finalize_delivery,
            deliver_emergency_restoration,
        )

        engines = request.getfixturevalue("protocol_activation_role_engines")
        outbox_id, token_id = outbox.id, token.id
        session.rollback()
        for profile in ("account_delivery", "emergency_delivery", "emergency_redemption"):
            _provision(test_engine, engines[profile], profile)
        _provision(test_engine, engines["ordinary"], "api")
        with DbSession(engines["account_delivery"]) as ordinary:
            assert (
                ordinary.execute(
                    text("SELECT ciphertext FROM security_email_outbox WHERE id = :id"),
                    {"id": outbox_id},
                ).first()
                is None
            )
            assert (
                ordinary.execute(
                    text("SELECT id FROM security_email_outbox WHERE id = :id FOR UPDATE"),
                    {"id": outbox_id},
                ).first()
                is None
            )
            assert (
                ordinary.execute(
                    text("UPDATE security_email_outbox SET ciphertext = NULL WHERE id = :id"),
                    {"id": outbox_id},
                ).rowcount
                == 0
            )
            with pytest.raises(DeliveryUnavailable, match="Restricted restoration"):
                deliver_emergency_restoration(ordinary, adapter)
        assert adapter.messages == []
        stale_fence = uuid4()
        pending = session.get(SecurityEmailOutbox, outbox_id)
        now = datetime.now(UTC)
        pending.state = "leased"
        pending.lease_token = stale_fence
        pending.lease_expires_at = now - timedelta(seconds=1)
        pending.last_attempt_at = now - timedelta(seconds=30)
        pending.attempt_count = (
            MAX_DELIVERY_ATTEMPTS - 1 if base_state == "restricted_exhaustion" else 1
        )
        session.commit()

        class UnavailableTransport(TestCaptureAdapter):
            def send(self, recipient, purpose, token):
                raise DeliveryUnavailable("Synthetic transport unavailable")

        with DbSession(engines["emergency_delivery"]) as worker:
            _finalize_delivery(worker, outbox_id, token_id, stale_fence, succeeded=True)
            assert worker.get(SecurityEmailOutbox, outbox_id).ciphertext is not None
            worker.rollback()
            transport = UnavailableTransport() if base_state == "restricted_exhaustion" else adapter
            assert deliver_emergency_restoration(worker, transport)
            if base_state == "restricted_exhaustion":
                final = worker.get(SecurityEmailOutbox, outbox_id)
                assert final.state == "terminal"
                assert final.attempt_count == MAX_DELIVERY_ATTEMPTS == 8
                assert final.ciphertext is None and final.lease_token is None
                assert worker.get(AccountRecoveryToken, token_id).revoked_at is not None
                return
            with pytest.raises(DBAPIError) as denied, worker.begin_nested():
                worker.execute(text("UPDATE security_protocol_state SET state = state"))
            assert denied.value.orig.sqlstate == "42501"
            with pytest.raises(DBAPIError) as denied, worker.begin_nested():
                worker.execute(text("SET ROLE buildtrace_protocol_activation_executor"))
            assert denied.value.orig.sqlstate == "42501"
        with DbSession(engines["ordinary"]) as runtime:
            with pytest.raises(DBAPIError) as denied, runtime.begin_nested():
                runtime.execute(text("SELECT singleton_id FROM platform_security_governance"))
            assert denied.value.orig.sqlstate == "42501"
        with DbSession(engines["emergency_redemption"]) as redemption:
            with pytest.raises(DBAPIError) as denied, redemption.begin_nested():
                redemption.execute(
                    text("SELECT ciphertext FROM security_email_outbox WHERE id = :id"),
                    {"id": outbox_id},
                )
            assert denied.value.orig.sqlstate == "42501"
        session.expire_all()
    else:
        assert deliver_one(session, adapter)
    assert len(adapter.messages) == 1
    delivered = adapter.messages[0]
    assert delivered.purpose == AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION.value
    assert delivered.token
    if base_state == "stale_approval":
        approval_hold = request_emergency_account_hold(
            session,
            target_user_id=extra_custodian_id,
            expected_auth_version=1,
            idempotency_key=uuid4(),
            initiator_custodian_id=initiator.id,
            initiator_custodian_generation=initiator.generation,
        )
        session.commit()
        review_emergency_account_hold(
            session,
            hold_id=approval_hold.id,
            decision="approve",
            reviewer_custodian_id=reviewer.id,
            reviewer_custodian_generation=reviewer.generation,
        )
        session.commit()
        from fastapi.testclient import TestClient

        from backend.app.main import app

        stale_response = TestClient(app).post(
            "/api/v1/auth/emergency-restoration-redemptions",
            json={"token": delivered.token, "new_password": "fresh-user-selected-password"},
        )
        assert stale_response.status_code == 400
        session.expire_all()
        still_held = session.get(User, target_id)
        assert still_held is not None and still_held.security_held_at is not None
        assert still_held.auth_version == 2 and still_held.password_hash == "test-only-hash"
        assert session.get(AccountRecoveryToken, token.id).consumed_at is None
        assert session.get(AccountSecurityHold, hold.id).released_at is None
        assert session.get(PlatformSecurityCase, case.id).state == "approved"
        assert session.get(EmergencyCustodian, restoration_approver.id).state == "suspended"
        active_custodians = session.exec(
            select(EmergencyCustodian).where(EmergencyCustodian.state == "active")
        ).all()
        assert len(active_custodians) == 3
        return

    original_epoch = session.get(User, target_id).membership_epoch
    from fastapi.testclient import TestClient
    from starlette.requests import Request

    from backend.app.dependencies import get_session
    from backend.app.main import app
    from backend.app.restoration_redemption import (
        RestrictedRestorationRedemption,
        get_restoration_redemption,
    )

    request_sessions: dict[str, DbSession] = {}

    def request_session(request: Request):
        session_key = request.headers.get("x-test-session")
        if session_key is not None:
            yield request_sessions[session_key]
            return
        runtime = engines["ordinary"] if base_state == "restricted_delivery" else test_engine
        with DbSession(runtime) as request_db:
            yield request_db

    app.dependency_overrides[get_session] = request_session
    database_errors = []

    def record_database_error(context):
        database_errors.append(context.original_exception.diag.message_primary)

    if base_state == "restricted_delivery":
        executor = RestrictedRestorationRedemption(engines["emergency_redemption"])
        app.dependency_overrides[get_restoration_redemption] = lambda: executor
        for profile in ("ordinary", "emergency_redemption"):
            event.listen(engines[profile], "handle_error", record_database_error)
    try:
        if base_state == "restricted_delivery":
            invalid = TestClient(app).post(
                "/api/v1/auth/emergency-restoration-redemptions",
                json={"token": "a" * 43, "new_password": "fresh-user-selected-password"},
            )
            assert invalid.status_code == 400
        session.execute(
            text(
                "CREATE FUNCTION fail_restoration_success_audit() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                "'platform.account_restoration.completed' THEN RAISE EXCEPTION "
                "'controlled restoration audit failure' USING ERRCODE='check_violation'; "
                "END IF; RETURN NEW; END $$"
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER fail_restoration_success_audit BEFORE INSERT "
                "ON platform_security_events FOR EACH ROW "
                "EXECUTE FUNCTION fail_restoration_success_audit()"
            )
        )
        session.commit()
        failed = TestClient(app, raise_server_exceptions=False).post(
            "/api/v1/auth/emergency-restoration-redemptions",
            json={"token": delivered.token, "new_password": "fresh-user-selected-password"},
        )
        assert failed.status_code == 500
        if base_state == "restricted_delivery":
            assert database_errors == ["controlled restoration audit failure"]
        session.expire_all()
        held_after_failure = session.get(User, target_id)
        assert held_after_failure is not None
        assert held_after_failure.security_held_at is not None
        assert held_after_failure.auth_version == 2
        assert held_after_failure.password_hash == "test-only-hash"
        assert session.get(AccountRecoveryToken, token.id).consumed_at is None
        assert session.get(AccountSecurityHold, hold.id).released_at is None
        assert session.get(PlatformSecurityCase, case.id).state == "approved"
        assert (
            session.exec(
                select(AccountLifecycleOperation).where(
                    AccountLifecycleOperation.operation_type == "emergency_restoration",
                    AccountLifecycleOperation.user_id == target_id,
                )
            ).first()
            is None
        )
        assert (
            session.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.event_type == "platform.account_restoration.completed",
                    PlatformSecurityEvent.case_id == case.id,
                )
            ).all()
            == []
        )
        session.execute(
            text("DROP TRIGGER fail_restoration_success_audit ON platform_security_events")
        )
        session.execute(text("DROP FUNCTION fail_restoration_success_audit()"))
        session.commit()
        if base_state == "active_verified":
            connections = [test_engine.connect(), test_engine.connect()]
            sessions = [DbSession(bind=connection) for connection in connections]
            request_sessions.update({str(index): value for index, value in enumerate(sessions)})
            backend_pids = [
                connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                for connection in connections
            ]
            for connection in connections:
                connection.rollback()
            first_locked = Event()
            second_requested = Event()
            release_first = Event()

            def pause_first(_conn, _cursor, statement, _parameters, _context, _many):
                if "platform_security_governance" in statement and "FOR UPDATE" in statement:
                    first_locked.set()
                    assert release_first.wait(timeout=5)

            def observe_second(_conn, _cursor, statement, _parameters, _context, _many):
                if "platform_security_governance" in statement and "FOR UPDATE" in statement:
                    second_requested.set()

            event.listen(connections[0], "after_cursor_execute", pause_first)
            event.listen(connections[1], "before_cursor_execute", observe_second)

            def redeem(index: int) -> int:
                return (
                    TestClient(app)
                    .post(
                        "/api/v1/auth/emergency-restoration-redemptions",
                        json={
                            "token": delivered.token,
                            "new_password": "fresh-user-selected-password",
                        },
                        headers={"x-test-session": str(index)},
                    )
                    .status_code
                )

            executor = ThreadPoolExecutor(max_workers=2)
            try:
                first_future = executor.submit(redeem, 0)
                assert first_locked.wait(timeout=5)
                second_future = executor.submit(redeem, 1)
                assert second_requested.wait(timeout=2)
                deadline = time.monotonic() + 2
                blockers = []
                while time.monotonic() < deadline:
                    with test_engine.connect() as observer:
                        blockers = observer.execute(
                            text("SELECT pg_blocking_pids(:pid)"),
                            {"pid": backend_pids[1]},
                        ).scalar_one()
                    if blockers:
                        break
                    time.sleep(0.005)
                assert backend_pids[0] in blockers, (
                    f"expected governance lock blocker {backend_pids[0]}, observed {blockers}"
                )
                release_first.set()
                statuses = (first_future.result(timeout=8), second_future.result(timeout=8))
            finally:
                release_first.set()
                executor.shutdown(wait=True, cancel_futures=True)
                event.remove(connections[0], "after_cursor_execute", pause_first)
                event.remove(connections[1], "before_cursor_execute", observe_second)
                for worker_session, connection in zip(sessions, connections, strict=True):
                    worker_session.rollback()
                    worker_session.close()
                    connection.close()
            assert statuses.count(204) == 1 and statuses.count(400) == 1
            response = None
        else:
            response = TestClient(app).post(
                "/api/v1/auth/emergency-restoration-redemptions",
                json={"token": delivered.token, "new_password": "fresh-user-selected-password"},
            )
    finally:
        app.dependency_overrides.pop(get_session, None)
        app.dependency_overrides.pop(get_restoration_redemption, None)
        if base_state == "restricted_delivery":
            for profile in ("ordinary", "emergency_redemption"):
                event.remove(engines[profile], "handle_error", record_database_error)
        with test_engine.begin() as cleanup:
            cleanup.execute(
                text(
                    "DROP TRIGGER IF EXISTS fail_restoration_success_audit "
                    "ON platform_security_events"
                )
            )
            cleanup.execute(text("DROP FUNCTION IF EXISTS fail_restoration_success_audit()"))
    if response is not None:
        assert response.status_code == 204, database_errors
    session.expire_all()
    restored = session.get(User, target_id)
    assert restored is not None
    assert restored.security_held_at is None
    assert restored.is_active == (not base_state.startswith("deactivated_"))
    assert (restored.deactivated_at is not None) == base_state.startswith("deactivated_")
    assert restored.auth_version == 3
    assert restored.membership_epoch == original_epoch
    expected_verification = {
        "active_verified": EmailVerificationState.VERIFIED,
        "restricted_delivery": EmailVerificationState.VERIFIED,
        "active_legacy_unverified": EmailVerificationState.LEGACY_UNVERIFIED,
        "deactivated_verified": EmailVerificationState.VERIFIED,
        "deactivated_legacy_unverified": EmailVerificationState.LEGACY_UNVERIFIED,
        "pending_claim": EmailVerificationState.PENDING_CLAIM,
        "manual_review_required": EmailVerificationState.MANUAL_REVIEW_REQUIRED,
        "held_operator": EmailVerificationState.VERIFIED,
        "held_custodian": EmailVerificationState.VERIFIED,
        "active_backlog": EmailVerificationState.VERIFIED,
    }[base_state]
    assert restored.email_verification_state == expected_verification
    assert verify_password("fresh-user-selected-password", restored.password_hash)
    if base_state == "held_operator":
        session.expire_all()
        suspended_operator = session.exec(
            select(PlatformSecurityOperator).where(
                PlatformSecurityOperator.user_id == target_id,
                PlatformSecurityOperator.revoked_at.is_(None),
            )
        ).one()
        assert suspended_operator.suspended_at is not None
        assert suspended_operator.suspension_case_id == hold.hold_case_id
    if base_state == "held_custodian":
        session.expire_all()
        suspended_custodian = session.exec(
            select(EmergencyCustodian).where(EmergencyCustodian.user_id == target_id)
        ).one()
        assert suspended_custodian.state == "suspended"
        assert suspended_custodian.suspension_case_id == hold.hold_case_id
    assert session.get(AccountRecoveryToken, token.id).consumed_at is not None
    assert (
        len(
            session.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.event_type == "platform.account_restoration.completed",
                    PlatformSecurityEvent.case_id == case.id,
                )
            ).all()
        )
        == 1
    )
    persisted_hold = session.get(AccountSecurityHold, hold.id)
    assert persisted_hold is not None and persisted_hold.released_at is not None
    restoration_cleanup = session.exec(
        select(AccountLifecycleOperation).where(
            AccountLifecycleOperation.operation_type == "emergency_restoration",
            AccountLifecycleOperation.user_id == target_id,
        )
    ).one()
    assert restoration_cleanup.source_membership_epoch == original_epoch
    assert restoration_cleanup.target_membership_epoch == original_epoch
    restoration_lease = lease_cleanup_operation(session)
    assert restoration_lease is not None and restoration_lease[0] == restoration_cleanup.id
    if historical_backlog is None:
        assert process_cleanup_operation(session, *restoration_lease)
    else:
        original_commit = session.commit
        committed_restoration_slice = False

        def commit_then_interrupt_restoration_slice():
            nonlocal committed_restoration_slice
            original_commit()
            if not committed_restoration_slice:
                committed_restoration_slice = True
                raise RuntimeError("controlled restoration cleanup interruption")

        monkeypatch.setattr(session, "commit", commit_then_interrupt_restoration_slice)
        with pytest.raises(RuntimeError, match="restoration cleanup interruption"):
            process_cleanup_operation(session, *restoration_lease)
        monkeypatch.setattr(session, "commit", original_commit)
        historical_tokens, historical_outboxes = historical_backlog
        with DbSession(test_engine) as persisted:
            assert all(
                persisted.get(AccountRecoveryToken, item.id).revoked_at is not None
                for item in historical_tokens[:400]
            )
            assert all(
                persisted.get(SecurityEmailOutbox, item.id).ciphertext is None
                for item in historical_outboxes[:400]
            )
            assert all(
                persisted.get(AccountRecoveryToken, item.id).revoked_at is None
                for item in historical_tokens[400:]
            )
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE account_lifecycle_operations SET lease_expires_at = "
                    "clock_timestamp() - interval '1 second' WHERE id = :operation_id"
                ),
                {"operation_id": restoration_cleanup.id},
            )
        reclaimed_restoration_lease = lease_cleanup_operation(session)
        assert reclaimed_restoration_lease is not None
        assert reclaimed_restoration_lease[0] == restoration_cleanup.id
        assert reclaimed_restoration_lease[1] != restoration_lease[1]
        assert not process_cleanup_operation(session, *restoration_lease)
        assert process_cleanup_operation(session, *reclaimed_restoration_lease)
    session.expire_all()
    assert session.get(AccountLifecycleOperation, restoration_cleanup.id).state == "completed"
    if historical_backlog is not None:
        assert session.get(AccountLifecycleOperation, restoration_cleanup.id).attempt_count == 2
    if historical_backlog is not None:
        historical_tokens, historical_outboxes = historical_backlog
        with DbSession(test_engine) as persisted:
            assert all(
                persisted.get(AccountRecoveryToken, item.id).revoked_at is not None
                for item in historical_tokens
            )
            assert all(
                persisted.get(SecurityEmailOutbox, item.id).ciphertext is None
                for item in historical_outboxes
            )
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE account_lifecycle_operations SET lease_expires_at = "
                    "clock_timestamp() - interval '1 second' WHERE id = :operation_id"
                ),
                {"operation_id": hold.cleanup_operation_id},
            )
        reclaimed_hold_lease = lease_cleanup_operation(session)
        assert reclaimed_hold_lease is not None
        assert reclaimed_hold_lease[0] == hold.cleanup_operation_id
        assert reclaimed_hold_lease[1] != hold_lease[1]
        assert process_cleanup_operation(session, *reclaimed_hold_lease)
        session.expire_all()
        assert (
            session.get(AccountLifecycleOperation, hold.cleanup_operation_id).state == "completed"
        )
    assert session.get(AccountRecoveryToken, token.id).consumed_at is not None
    assert session.get(SecurityEmailOutbox, outbox.id).ciphertext is None


def test_emergency_restoration_verification_fails_closed_without_trusted_adapter(monkeypatch):
    monkeypatch.setattr(
        admin_auth,
        "_emergency_restoration_verifier",
        admin_auth._UnconfiguredEmergencyRestorationVerifier(),
    )
    with pytest.raises(AdministrativeAuthenticationUnavailable):
        admin_auth.verify_emergency_restoration_evidence(
            case_id=uuid4(),
            hold_id=uuid4(),
            target_user_id=uuid4(),
            expected_auth_version=2,
            identity_id=uuid4(),
            identity_generation=1,
            delivery_identity="restoration-test@example.edu",
        )


def test_emergency_restoration_verification_rejects_mismatched_provider_binding(monkeypatch):
    class MismatchedVerifier(_TestEmergencyRestorationVerifier):
        def verify_identity(self, **claims):
            return replace(super().verify_identity(**claims), hold_id=uuid4())

    monkeypatch.setattr(
        admin_auth,
        "_emergency_restoration_verifier",
        MismatchedVerifier(uuid4()),
    )
    with pytest.raises(AdministrativeAuthenticationUnavailable):
        admin_auth.verify_emergency_restoration_evidence(
            case_id=uuid4(),
            hold_id=uuid4(),
            target_user_id=uuid4(),
            expected_auth_version=2,
            identity_id=uuid4(),
            identity_generation=1,
            delivery_identity="restoration-test@example.edu",
        )


def test_successor_consent_and_emergency_transfer_preserve_leadership_history(
    monkeypatch, test_engine
):
    from backend.app.models import Task
    from backend.app.schemas import ProjectCreate, TaskCreate
    from backend.app.services import (
        ConflictError,
        add_project_member,
        create_project_with_leader,
        create_task,
        transfer_project_leadership,
    )

    bootstrap_authorities = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(3))
    leader_id, nominee_id = uuid4(), uuid4()
    all_users = [*bootstrap_authorities, *custodian_users, leader_id, nominee_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_users}
    )
    provider.bootstrap_authority_users = {
        1: bootstrap_authorities[0],
        2: bootstrap_authorities[1],
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_users])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            get_or_create_email_identity(session, session.get(User, nominee_id).email)
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_users,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            requester, approver = custodians[:2]
            project, leader_membership = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name="Emergency succession"),
            )
            student_membership = add_project_member(
                session, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            task = create_task(
                session,
                leader_id,
                project.id,
                TaskCreate(title="Retain assignment", assignee_user_id=nominee_id),
            )
            designation = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            session.commit()
            accepted = accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            session.commit()
            assert accepted.state == "accepted"
            assert accepted.accepted_hold_generation == 0

            hold = request_emergency_account_hold(
                session,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=requester.id,
                initiator_custodian_generation=requester.generation,
            )
            session.commit()
            with pytest.raises(ConflictError, match="temporarily frozen"):
                transfer_project_leadership(session, leader_id, project.id, nominee_id)
            session.rollback()
            session.expire_all()
            assert session.get(Membership, leader_membership.id).left_at is None
            assert session.get(Membership, student_membership.id).left_at is None
            assert session.get(type(designation), designation.id).state == "accepted"
            review_emergency_account_hold(
                session,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=approver.id,
                reviewer_custodian_generation=approver.generation,
            )
            session.commit()
            case = request_emergency_leadership_transfer(
                session,
                project_id=project.id,
                designation_id=designation.id,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            with pytest.raises(EmergencySecurityError) as overlapping_authority:
                execute_emergency_leadership_transfer(
                    session,
                    case_id=case.id,
                    approver_custodian_id=requester.id,
                    approver_custodian_generation=requester.generation,
                )
            assert overlapping_authority.value.code == "independent_transfer_authority_required"
            session.rollback()
            session.expire_all()
            assert session.get(PlatformSecurityCase, case.id).state == "pending"
            assert session.get(type(designation), designation.id).state == "accepted"
            assert (
                session.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case.id
                    )
                ).all()
                == []
            )
            session.execute(
                text(
                    "CREATE FUNCTION fail_emergency_transfer_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    "'platform.project_leadership.emergency_completed' THEN RAISE EXCEPTION "
                    "'controlled emergency transfer audit failure' "
                    "USING ERRCODE='check_violation'; END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER fail_emergency_transfer_audit BEFORE INSERT "
                    "ON platform_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_emergency_transfer_audit()"
                )
            )
            session.commit()
            with pytest.raises(ConflictError):
                execute_emergency_leadership_transfer(
                    session,
                    case_id=case.id,
                    approver_custodian_id=approver.id,
                    approver_custodian_generation=approver.generation,
                )
            session.expire_all()
            assert session.get(PlatformSecurityCase, case.id).state == "pending"
            assert session.get(type(designation), designation.id).state == "accepted"
            assert session.get(Membership, leader_membership.id).left_at is None
            assert session.get(Membership, student_membership.id).left_at is None
            assert (
                session.exec(
                    select(Membership).where(
                        Membership.project_id == project.id,
                        Membership.role == ProjectRole.LEADER,
                        Membership.left_at.is_(None),
                    )
                )
                .one()
                .user_id
                == leader_id
            )
            assert (
                session.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case.id
                    )
                ).all()
                == []
            )
            assert (
                session.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == case.id,
                        PlatformSecurityEvent.event_type.in_(
                            [
                                "platform.project_leadership.emergency_approved",
                                "platform.project_leadership.emergency_completed",
                            ]
                        ),
                    )
                ).all()
                == []
            )
            session.execute(
                text("DROP TRIGGER fail_emergency_transfer_audit ON platform_security_events")
            )
            session.execute(text("DROP FUNCTION fail_emergency_transfer_audit()"))
            session.commit()
            completed = execute_emergency_leadership_transfer(
                session,
                case_id=case.id,
                approver_custodian_id=approver.id,
                approver_custodian_generation=approver.generation,
            )
            session.commit()
            with pytest.raises(EmergencySecurityError) as replay:
                execute_emergency_leadership_transfer(
                    session,
                    case_id=case.id,
                    approver_custodian_id=approver.id,
                    approver_custodian_generation=approver.generation,
                )
            assert replay.value.code == "transfer_case_expired_or_resolved"
            session.rollback()

            session.expire_all()
            persisted_case = session.get(PlatformSecurityCase, case.id)
            old_leader_episode = session.get(Membership, leader_membership.id)
            old_student_episode = session.get(Membership, student_membership.id)
            current_leader = session.exec(
                select(Membership).where(
                    Membership.project_id == project.id,
                    Membership.role == ProjectRole.LEADER,
                    Membership.left_at.is_(None),
                )
            ).one()
            old_leader_memberships = session.exec(
                select(Membership).where(
                    Membership.project_id == project.id,
                    Membership.user_id == leader_id,
                )
            ).all()
            persisted_designation = session.get(type(designation), designation.id)
            persisted_task = session.get(Task, task.id)
            assert completed.state == "completed"
            assert persisted_case is not None and persisted_case.state == "completed"
            assert old_leader_episode is not None and old_leader_episode.left_at is not None
            assert old_student_episode is not None and old_student_episode.left_at is not None
            assert current_leader.user_id == nominee_id
            assert current_leader.role == ProjectRole.LEADER
            assert len(old_leader_memberships) == 1
            assert persisted_designation is not None and persisted_designation.state == "consumed"
            assert persisted_task is not None and persisted_task.assignee_user_id == nominee_id
            assert session.get(User, leader_id).security_held_at is not None
            assert (
                session.get(User, nominee_id).membership_epoch
                == student_membership.user_membership_epoch
            )
            assert session.exec(
                select(ProjectSecurityEvent).where(
                    ProjectSecurityEvent.designation_id == designation.id,
                    ProjectSecurityEvent.event_type == "emergency_leadership_transferred",
                )
            ).one()
            transfer_events = session.exec(
                select(PlatformSecurityEvent).where(
                    PlatformSecurityEvent.case_id == case.id,
                    PlatformSecurityEvent.event_type.in_(
                        [
                            "platform.project_leadership.emergency_requested",
                            "platform.project_leadership.emergency_approved",
                            "platform.project_leadership.emergency_completed",
                        ]
                    ),
                )
            ).all()
            assert len(transfer_events) == 3
            assert all(row.actor_kind == "custodian" for row in transfer_events)


def test_nominee_hold_and_restoration_permanently_invalidate_old_successor_consent(
    monkeypatch, test_engine
):
    from backend.app.email_delivery import decrypt_delivery
    from backend.app.emergency_security import redeem_emergency_restoration
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    bootstrap_authorities = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(3))
    leader_id, nominee_id = uuid4(), uuid4()
    all_users = [*bootstrap_authorities, *custodian_users, leader_id, nominee_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_users}
    )
    provider.bootstrap_authority_users = {
        1: bootstrap_authorities[0],
        2: bootstrap_authorities[1],
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    monkeypatch.setattr(
        admin_auth,
        "_emergency_restoration_verifier",
        _TestEmergencyRestorationVerifier(provider.principals[nominee_id][1]),
    )
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_users])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            get_or_create_email_identity(session, session.get(User, nominee_id).email)
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_users,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            project, _leader_episode = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name="Successor invalidation after recovery"),
            )
            nominee_episode = add_project_member(
                session, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            designation = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            session.commit()
            accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            session.commit()
            pending_project, _pending_leader_episode = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name="Pending successor invalidation after recovery"),
            )
            pending_nominee_episode = add_project_member(
                session, leader_id, pending_project.id, nominee_id, ProjectRole.STUDENT
            )
            pending_designation = designate_project_successor(
                session,
                project_id=pending_project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            session.commit()
            hold = request_emergency_account_hold(
                session,
                target_user_id=nominee_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=custodians[0].id,
                initiator_custodian_generation=custodians[0].generation,
            )
            session.commit()
            review_emergency_account_hold(
                session,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=custodians[1].id,
                reviewer_custodian_generation=custodians[1].generation,
            )
            session.commit()
            restoration_case = request_emergency_restoration(
                session,
                hold_id=hold.id,
                idempotency_key=uuid4(),
                requester_custodian_id=custodians[0].id,
                requester_custodian_generation=custodians[0].generation,
            )
            session.commit()
            approve_emergency_restoration(
                session,
                case_id=restoration_case.id,
                decision="approve",
                approver_custodian_id=custodians[1].id,
                approver_custodian_generation=custodians[1].generation,
            )
            session.commit()
            challenge_id = issue_emergency_restoration_challenge(
                session, case_id=restoration_case.id
            )
            session.commit()
            challenge = session.get(EmergencyRestorationChallenge, challenge_id)
            token = session.get(AccountRecoveryToken, challenge.token_id)
            outbox = session.exec(
                select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
            ).one()
            raw_token = decrypt_delivery(session, outbox, token).token
            redeem_emergency_restoration(
                session,
                raw_token=raw_token,
                new_password_hash=hash_password("fresh-restoration-password"),
            )
            session.commit()
            session.expire_all()
            restored_nominee = session.get(User, nominee_id)
            persisted_episode = session.get(Membership, nominee_episode.id)
            persisted_designation = session.get(type(designation), designation.id)
            assert restored_nominee is not None and restored_nominee.security_held_at is None
            assert restored_nominee.auth_version == 3
            assert restored_nominee.membership_epoch == nominee_episode.user_membership_epoch
            assert persisted_episode is not None and persisted_episode.left_at is None
            assert persisted_designation is not None and persisted_designation.state == "accepted"
            assert persisted_designation.designated_hold_generation == 0
            hold_generations = session.exec(
                select(AccountSecurityHold.hold_generation).where(
                    AccountSecurityHold.user_id == nominee_id
                )
            ).all()
            assert persisted_designation.accepted_hold_generation == 0
            assert max(hold_generations) == 1
            pending_result = accept_project_successor(
                session,
                project_id=pending_project.id,
                actor_user_id=nominee_id,
                designation_id=pending_designation.id,
            )
            session.commit()
            session.expire_all()
            persisted_pending = session.get(
                ProjectEmergencySuccessorDesignation, pending_designation.id
            )
            assert pending_result.state == "invalidated"
            assert persisted_pending is not None
            assert persisted_pending.state == "invalidated"
            assert persisted_pending.accepted_at is None
            assert persisted_pending.resolved_at is not None
            assert persisted_pending.designated_hold_generation == 0
            assert session.get(Membership, pending_nominee_episode.id).left_at is None
            assert session.exec(
                select(ProjectSecurityEvent).where(
                    ProjectSecurityEvent.designation_id == pending_designation.id,
                    ProjectSecurityEvent.event_type == "successor_invalidated",
                )
            ).one()
            with pytest.raises(EmergencySecurityError) as rejected:
                request_emergency_leadership_transfer(
                    session,
                    project_id=project.id,
                    designation_id=designation.id,
                    requester_custodian_id=custodians[0].id,
                    requester_custodian_generation=custodians[0].generation,
                    idempotency_key=uuid4(),
                )
            assert rejected.value.code == "transfer_state_changed"
            session.rollback()


def test_successor_expiry_replacement_removal_and_decline_preserve_history(
    test_engine,
):
    from datetime import timedelta

    from backend.app.models import ProjectEmergencySuccessorDesignation
    from backend.app.project_emergency import (
        decline_project_successor,
        remove_project_successor,
    )
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    leader_id, first_id, second_id = uuid4(), uuid4(), uuid4()
    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(value) for value in (leader_id, first_id, second_id)])
            session.commit()
            project, leader_episode = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name="Successor state transitions"),
            )
            first_episode = add_project_member(
                session, leader_id, project.id, first_id, ProjectRole.STUDENT
            )
            second_episode = add_project_member(
                session, leader_id, project.id, second_id, ProjectRole.STUDENT
            )
            session.commit()
            now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
            near_boundary = ProjectEmergencySuccessorDesignation(
                id=uuid4(),
                project_id=project.id,
                designating_leader_user_id=leader_id,
                designating_leader_membership_id=leader_episode.id,
                nominee_user_id=first_id,
                nominee_membership_id=first_episode.id,
                nominee_membership_epoch=first_episode.user_membership_epoch,
                designated_hold_generation=0,
                state="pending",
                created_at=now - timedelta(days=7) + timedelta(seconds=2),
                expires_at=now + timedelta(seconds=2),
            )
            session.add(near_boundary)
            session.commit()
            accepted = accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=first_id,
                designation_id=near_boundary.id,
            )
            assert accepted.state == "accepted"
            session.commit()
            withdrawn = withdraw_project_successor_consent(
                session,
                project_id=project.id,
                actor_user_id=first_id,
                designation_id=near_boundary.id,
            )
            session.commit()
            assert withdrawn.state == "withdrawn"
            assert withdrawn.resolved_at is not None

            now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
            expired = ProjectEmergencySuccessorDesignation(
                id=uuid4(),
                project_id=project.id,
                designating_leader_user_id=leader_id,
                designating_leader_membership_id=leader_episode.id,
                nominee_user_id=second_id,
                nominee_membership_id=second_episode.id,
                nominee_membership_epoch=second_episode.user_membership_epoch,
                designated_hold_generation=0,
                state="pending",
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(microseconds=1),
            )
            session.add(expired)
            session.commit()
            rejected = accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=second_id,
                designation_id=expired.id,
            )
            session.commit()
            assert rejected.state == "expired"
            assert rejected.accepted_at is None and rejected.resolved_at is not None

            first = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=first_id,
            )
            session.commit()
            replacement = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=second_id,
            )
            session.commit()
            assert first.state == "replaced" and first.resolved_at is not None
            removed = remove_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                designation_id=replacement.id,
            )
            session.commit()
            assert removed.state == "removed" and removed.resolved_at is not None

            declined_pending = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=first_id,
            )
            session.commit()
            declined = decline_project_successor(
                session,
                project_id=project.id,
                actor_user_id=first_id,
                designation_id=declined_pending.id,
            )
            session.commit()
            assert declined.state == "declined" and declined.resolved_at is not None
            session.expire_all()
            history = session.exec(
                select(ProjectEmergencySuccessorDesignation).where(
                    ProjectEmergencySuccessorDesignation.project_id == project.id
                )
            ).all()
            assert {row.state for row in history} == {
                "withdrawn",
                "expired",
                "replaced",
                "removed",
                "declined",
            }
            assert all(row.resolved_at is not None for row in history)


def test_successor_expiry_is_rechecked_after_waiting_for_project_lock(test_engine):
    from datetime import timedelta

    from backend.app.models import ProjectEmergencySuccessorDesignation
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    leader_id, nominee_id = uuid4(), uuid4()
    with _isolated_emergency_schema(test_engine) as setup_connection:
        with DbSession(setup_connection) as setup:
            setup.add_all([_verified_user(leader_id), _verified_user(nominee_id)])
            setup.commit()
            project, leader_episode = create_project_with_leader(
                setup,
                setup.get(User, leader_id),
                ProjectCreate(name="Consent expiry lock wait"),
            )
            nominee_episode = add_project_member(
                setup, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            setup.commit()
            now = setup.execute(text("SELECT clock_timestamp()")).scalar_one()
            designation = ProjectEmergencySuccessorDesignation(
                id=uuid4(),
                project_id=project.id,
                designating_leader_user_id=leader_id,
                designating_leader_membership_id=leader_episode.id,
                nominee_user_id=nominee_id,
                nominee_membership_id=nominee_episode.id,
                nominee_membership_epoch=nominee_episode.user_membership_epoch,
                designated_hold_generation=0,
                state="pending",
                created_at=now - timedelta(days=7) + timedelta(seconds=2),
                expires_at=now + timedelta(seconds=2),
            )
            setup.add(designation)
            setup.commit()
            project_id, designation_id = project.id, designation.id
            expiry = designation.expires_at
        # The outer Connection owns this transaction and retains the project lock
        # throughout the wait; the worker's Session owns a separate connection.
        blocker_pid = setup_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        setup_connection.execute(
            text("SELECT id FROM projects WHERE id=:project_id FOR UPDATE"),
            {"project_id": project_id},
        ).one()
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        waiter_connection = test_engine.connect()
        waiter_connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        waiter_connection.commit()
        waiter_requested = Event()
        waiter_pid: list[int] = []

        def observe_waiter(_conn, _cursor, statement, _params, _context, _many):
            if "from projects" in statement.lower() and "FOR UPDATE" in statement.upper():
                waiter_requested.set()

        event.listen(waiter_connection, "before_cursor_execute", observe_waiter)

        def accept_after_lock():
            with DbSession(bind=waiter_connection) as worker:
                waiter_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
                result = accept_project_successor(
                    worker,
                    project_id=project_id,
                    actor_user_id=nominee_id,
                    designation_id=designation_id,
                )
                worker.commit()
                return result.state

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(accept_after_lock)
            assert waiter_requested.wait(timeout=2), "acceptance did not request project lock"
            deadline = time.monotonic() + 1.5
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": waiter_pid[0]}
                    ).scalar_one()
                if blocker_pid in blockers:
                    break
                time.sleep(0.005)
            assert blocker_pid in blockers, (
                f"expected project lock blocker {blocker_pid}, observed {blockers}"
            )
            with test_engine.connect() as observer:
                crossed_boundary = False
                boundary_deadline = time.monotonic() + 3
                while time.monotonic() < boundary_deadline:
                    crossed_boundary = observer.execute(
                        text("SELECT clock_timestamp() >= :expiry"), {"expiry": expiry}
                    ).scalar_one()
                    if crossed_boundary:
                        break
                    time.sleep(0.005)
            assert crossed_boundary, "test did not reach the authoritative expiry boundary"
            setup_connection.commit()
            assert future.result(timeout=5) == "expired"
        finally:
            setup_connection.rollback()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(waiter_connection, "before_cursor_execute", observe_waiter)
            waiter_connection.rollback()
            waiter_connection.exec_driver_sql("RESET search_path")
            waiter_connection.commit()
            waiter_connection.close()
        with DbSession(setup_connection) as verify:
            verify.expire_all()
            persisted = verify.get(ProjectEmergencySuccessorDesignation, designation_id)
            assert persisted is not None and persisted.state == "expired"
            assert persisted.accepted_at is None and persisted.resolved_at is not None


@pytest.mark.parametrize(
    ("mutation", "failed_event"),
    [
        ("create", "successor_designated"),
        ("replace", "successor_replaced"),
        ("accept", "successor_accepted"),
        ("decline", "successor_declined"),
        ("withdraw", "successor_withdrawn"),
        ("remove", "successor_removed"),
        ("membership_invalidation", "successor_invalidated"),
    ],
)
def test_successor_mutation_audit_failure_rolls_back_every_change(
    test_engine, mutation, failed_event
):
    from backend.app.models import ProjectEmergencySuccessorDesignation
    from backend.app.project_emergency import (
        decline_project_successor,
        remove_project_successor,
        withdraw_project_successor_consent,
    )
    from backend.app.schemas import ProjectCreate
    from backend.app.services import (
        ConflictError,
        add_project_member,
        change_member_role,
        create_project_with_leader,
    )

    leader_id, nominee_id, replacement_id = uuid4(), uuid4(), uuid4()
    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all(
                [_verified_user(user_id) for user_id in (leader_id, nominee_id, replacement_id)]
            )
            session.commit()
            project, _leader_episode = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name=f"Designation audit rollback {mutation}"),
            )
            nominee_episode = add_project_member(
                session, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            add_project_member(session, leader_id, project.id, replacement_id, ProjectRole.STUDENT)
            session.commit()
            designation = None
            if mutation != "create":
                designation = designate_project_successor(
                    session,
                    project_id=project.id,
                    actor_user_id=leader_id,
                    nominee_user_id=nominee_id,
                )
                session.commit()
                if mutation == "withdraw":
                    accept_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=nominee_id,
                        designation_id=designation.id,
                    )
                    session.commit()
            original_project_events = session.exec(
                select(ProjectSecurityEvent).where(ProjectSecurityEvent.project_id == project.id)
            ).all()
            original_event_ids = {row.id for row in original_project_events}

            connection.execute(
                text(
                    "CREATE FUNCTION fail_successor_audit() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = "
                    f"'{failed_event}' THEN RAISE EXCEPTION 'controlled successor audit failure' "
                    "USING ERRCODE='check_violation'; END IF; RETURN NEW; END $$"
                )
            )
            connection.execute(
                text(
                    "CREATE TRIGGER fail_successor_audit BEFORE INSERT "
                    "ON project_security_events FOR EACH ROW "
                    "EXECUTE FUNCTION fail_successor_audit()"
                )
            )
            connection.commit()
            with pytest.raises(ConflictError):
                if mutation == "create":
                    designate_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=leader_id,
                        nominee_user_id=nominee_id,
                    )
                elif mutation == "replace":
                    designate_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=leader_id,
                        nominee_user_id=replacement_id,
                    )
                elif mutation == "accept":
                    accept_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=nominee_id,
                        designation_id=designation.id,
                    )
                elif mutation == "decline":
                    decline_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=nominee_id,
                        designation_id=designation.id,
                    )
                elif mutation == "withdraw":
                    withdraw_project_successor_consent(
                        session,
                        project_id=project.id,
                        actor_user_id=nominee_id,
                        designation_id=designation.id,
                    )
                elif mutation == "remove":
                    remove_project_successor(
                        session,
                        project_id=project.id,
                        actor_user_id=leader_id,
                        designation_id=designation.id,
                    )
                else:
                    change_member_role(
                        session,
                        leader_id,
                        project.id,
                        nominee_id,
                        ProjectRole.FACULTY_MENTOR,
                    )
            connection.rollback()
            connection.execute(text("DROP TRIGGER fail_successor_audit ON project_security_events"))
            connection.execute(text("DROP FUNCTION fail_successor_audit()"))
            connection.commit()

            with DbSession(connection) as verify:
                verify.expire_all()
                current_designations = verify.exec(
                    select(ProjectEmergencySuccessorDesignation).where(
                        ProjectEmergencySuccessorDesignation.project_id == project.id,
                        ProjectEmergencySuccessorDesignation.state.in_(("pending", "accepted")),
                    )
                ).all()
                current_events = verify.exec(
                    select(ProjectSecurityEvent).where(
                        ProjectSecurityEvent.project_id == project.id
                    )
                ).all()
                current_nominee_episode = verify.get(Membership, nominee_episode.id)
                if mutation == "create":
                    assert current_designations == []
                else:
                    assert len(current_designations) == 1
                    assert current_designations[0].id == designation.id
                    assert current_designations[0].state == (
                        "accepted" if mutation == "withdraw" else "pending"
                    )
                assert {row.id for row in current_events} == original_event_ids
                assert current_nominee_episode is not None
                assert current_nominee_episode.left_at is None
                assert current_nominee_episode.role == ProjectRole.STUDENT


@pytest.mark.parametrize(
    ("rejection", "expected_code"),
    [
        ("same_authority", "independent_transfer_authority_required"),
        ("suspended_authority", "initiator_not_authorized"),
        ("insufficient_quorum", "custodian_quorum_unavailable"),
        ("held_nominee", "transfer_state_changed"),
        ("revoked_authority", "initiator_not_authorized"),
        ("stale_authority_generation", None),
        ("expired_case", "transfer_case_expired_or_resolved"),
    ],
)
def test_emergency_transfer_rejects_stale_or_ineligible_authority_without_mutation(
    test_engine, monkeypatch, rejection, expected_code
):
    from backend.app.account_security import get_or_create_email_identity
    from backend.app.emergency_security import (
        approve_emergency_custodian_change,
    )
    from backend.app.models import EmergencyCustodian
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    bootstrap_authorities = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(4))
    leader_id, nominee_id = uuid4(), uuid4()
    all_users = [*bootstrap_authorities, *custodian_users, leader_id, nominee_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_users}
    )
    provider.bootstrap_authority_users = {
        1: bootstrap_authorities[0],
        2: bootstrap_authorities[1],
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_users])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_users[:3],
                idempotency_key=uuid4(),
            )
            session.commit()
            bootstrap_rows = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in bootstrap_rows
            }
            first, second, third = bootstrap_rows
            extra_grant = request_emergency_custodian_change(
                session,
                action="grant",
                target_user_id=custodian_users[3],
                expected_auth_version=1,
                requester_custodian_id=first.id,
                requester_custodian_generation=first.generation,
                idempotency_key=uuid4(),
            )
            session.commit()
            approve_emergency_custodian_change(
                session,
                case_id=extra_grant.id,
                decision="approve",
                approver_custodian_id=second.id,
                approver_custodian_generation=second.generation,
            )
            session.commit()
            extra = session.exec(
                select(EmergencyCustodian).where(EmergencyCustodian.grant_case_id == extra_grant.id)
            ).one()
            provider.custodian_bindings[extra.user_id] = (extra.id, extra.generation)

            project, outgoing_episode = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name=f"Transfer rejection {rejection}"),
            )
            nominee_episode = add_project_member(
                session, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            designation = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            session.commit()
            accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            session.commit()
            hold = request_emergency_account_hold(
                session,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=first.id,
                initiator_custodian_generation=first.generation,
            )
            session.commit()
            review_emergency_account_hold(
                session,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=second.id,
                reviewer_custodian_generation=second.generation,
            )
            session.commit()
            transfer_cases_before = session.exec(
                select(PlatformSecurityCase.id).where(
                    PlatformSecurityCase.operation_type == "emergency_transfer"
                )
            ).all()
            transfer_events_before = session.exec(
                select(PlatformSecurityEvent.id).where(
                    PlatformSecurityEvent.event_type.like("platform.project_leadership.emergency_%")
                )
            ).all()
            for wrong_project, wrong_designation in (
                (uuid4(), designation.id),
                (project.id, uuid4()),
            ):
                with pytest.raises(EmergencySecurityError) as binding_rejected:
                    request_emergency_leadership_transfer(
                        session,
                        project_id=wrong_project,
                        designation_id=wrong_designation,
                        requester_custodian_id=first.id,
                        requester_custodian_generation=first.generation,
                        idempotency_key=uuid4(),
                    )
                assert binding_rejected.value.code == "designation_unavailable"
                session.rollback()
                session.expire_all()
                assert (
                    session.exec(
                        select(PlatformSecurityCase.id).where(
                            PlatformSecurityCase.operation_type == "emergency_transfer"
                        )
                    ).all()
                    == transfer_cases_before
                )
                assert (
                    session.exec(
                        select(PlatformSecurityEvent.id).where(
                            PlatformSecurityEvent.event_type.like(
                                "platform.project_leadership.emergency_%"
                            )
                        )
                    ).all()
                    == transfer_events_before
                )
            case = request_emergency_leadership_transfer(
                session,
                project_id=project.id,
                designation_id=designation.id,
                requester_custodian_id=first.id,
                requester_custodian_generation=first.generation,
                idempotency_key=uuid4(),
            )
            session.commit()

            with pytest.raises(EmergencySecurityError) as unknown_case:
                execute_emergency_leadership_transfer(
                    session,
                    case_id=uuid4(),
                    approver_custodian_id=extra.id,
                    approver_custodian_generation=extra.generation,
                )
            assert unknown_case.value.code == "transfer_case_unavailable"
            session.rollback()
            session.expire_all()
            assert session.get(PlatformSecurityCase, case.id).state == "pending"
            assert session.get(type(designation), designation.id).state == "accepted"

            if rejection == "expired_case":
                from backend.app import project_emergency

                monkeypatch.setattr(project_emergency, "_now", lambda _session: case.expires_at)

            if rejection in {"suspended_authority", "insufficient_quorum"}:
                target_row = third
                if rejection == "insufficient_quorum":
                    review_custodian = extra
                else:
                    review_custodian = second
                target_hold = request_emergency_account_hold(
                    session,
                    target_user_id=target_row.user_id,
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=first.id,
                    initiator_custodian_generation=first.generation,
                )
                session.commit()
                review_emergency_account_hold(
                    session,
                    hold_id=target_hold.id,
                    decision="approve",
                    reviewer_custodian_id=review_custodian.id,
                    reviewer_custodian_generation=review_custodian.generation,
                )
                session.commit()
                if rejection == "insufficient_quorum":
                    second_hold = request_emergency_account_hold(
                        session,
                        target_user_id=second.user_id,
                        expected_auth_version=1,
                        idempotency_key=uuid4(),
                        initiator_custodian_id=first.id,
                        initiator_custodian_generation=first.generation,
                    )
                    session.commit()
                    review_emergency_account_hold(
                        session,
                        hold_id=second_hold.id,
                        decision="approve",
                        reviewer_custodian_id=extra.id,
                        reviewer_custodian_generation=extra.generation,
                    )
                    session.commit()
            elif rejection == "held_nominee":
                nominee_hold = request_emergency_account_hold(
                    session,
                    target_user_id=nominee_id,
                    expected_auth_version=1,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=first.id,
                    initiator_custodian_generation=first.generation,
                )
                session.commit()
                review_emergency_account_hold(
                    session,
                    hold_id=nominee_hold.id,
                    decision="approve",
                    reviewer_custodian_id=second.id,
                    reviewer_custodian_generation=second.generation,
                )
                session.commit()
            elif rejection == "revoked_authority":
                revoke = request_emergency_custodian_change(
                    session,
                    action="revoke",
                    target_user_id=second.user_id,
                    expected_auth_version=1,
                    target_custodian_id=second.id,
                    target_custodian_generation=second.generation,
                    requester_custodian_id=third.id,
                    requester_custodian_generation=third.generation,
                    idempotency_key=uuid4(),
                )
                session.commit()
                approve_emergency_custodian_change(
                    session,
                    case_id=revoke.id,
                    decision="approve",
                    approver_custodian_id=extra.id,
                    approver_custodian_generation=extra.generation,
                )
                session.commit()

            if rejection == "same_authority":
                approver_id, approver_generation = first.id, first.generation
            elif rejection == "suspended_authority":
                approver_id, approver_generation = third.id, third.generation
            elif rejection in {"revoked_authority", "stale_authority_generation"}:
                approver_id, approver_generation = second.id, second.generation
            elif rejection == "insufficient_quorum":
                approver_id, approver_generation = first.id, first.generation
            else:
                approver_id, approver_generation = extra.id, extra.generation

            approval_ids_before = session.exec(
                select(PlatformSecurityApproval.id).where(
                    PlatformSecurityApproval.case_id == case.id
                )
            ).all()
            case_events_before = session.exec(
                select(PlatformSecurityEvent.id).where(PlatformSecurityEvent.case_id == case.id)
            ).all()
            memberships_before = session.exec(
                select(Membership.id, Membership.left_at, Membership.role).where(
                    Membership.project_id == project.id
                )
            ).all()
            accounts_before = session.exec(
                select(
                    User.id,
                    User.auth_version,
                    User.password_hash,
                    User.security_held_at,
                )
                .where(User.id.in_(all_users))
                .order_by(User.id)
            ).all()
            if rejection == "stale_authority_generation":
                with pytest.raises(admin_auth.AdministrativeAuthenticationUnavailable):
                    execute_emergency_leadership_transfer(
                        session,
                        case_id=case.id,
                        approver_custodian_id=approver_id,
                        approver_custodian_generation=approver_generation + 1,
                    )
            else:
                with pytest.raises(EmergencySecurityError) as rejected:
                    execute_emergency_leadership_transfer(
                        session,
                        case_id=case.id,
                        approver_custodian_id=approver_id,
                        approver_custodian_generation=approver_generation,
                    )
                assert rejected.value.code == expected_code
            session.rollback()
            session.expire_all()
            assert session.get(PlatformSecurityCase, case.id).state == "pending"
            assert session.get(type(designation), designation.id).state == "accepted"
            assert (
                session.exec(
                    select(PlatformSecurityApproval.id).where(
                        PlatformSecurityApproval.case_id == case.id
                    )
                ).all()
                == approval_ids_before
            )
            assert (
                session.exec(
                    select(PlatformSecurityEvent.id).where(PlatformSecurityEvent.case_id == case.id)
                ).all()
                == case_events_before
            )
            memberships_after = session.exec(
                select(Membership.id, Membership.left_at, Membership.role).where(
                    Membership.project_id == project.id
                )
            ).all()
            assert memberships_after == memberships_before
            assert (
                session.exec(
                    select(
                        User.id,
                        User.auth_version,
                        User.password_hash,
                        User.security_held_at,
                    )
                    .where(User.id.in_(all_users))
                    .order_by(User.id)
                ).all()
                == accounts_before
            )
            assert session.get(Membership, outgoing_episode.id).left_at is None
            assert session.get(Membership, nominee_episode.id).left_at is None
            assert session.get(User, leader_id).security_held_at is not None


def test_frozen_project_allows_only_exact_nominee_to_withdraw_consent(monkeypatch, test_engine):
    from backend.app.schemas import ProjectCreate
    from backend.app.services import (
        ForbiddenError,
        add_project_member,
        create_project_with_leader,
    )

    bootstrap_authorities = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(3))
    leader_id, nominee_id, other_student_id = uuid4(), uuid4(), uuid4()
    all_users = [*bootstrap_authorities, *custodian_users, leader_id, nominee_id, other_student_id]
    provider = _TestOnlyHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_users}
    )
    provider.bootstrap_authority_users = {
        1: bootstrap_authorities[0],
        2: bootstrap_authorities[1],
    }
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as session:
            session.add_all([_verified_user(user_id) for user_id in all_users])
            session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    session, session.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            bootstrap = bootstrap_emergency_custodians(
                session,
                recipient_user_ids=custodian_users,
                idempotency_key=uuid4(),
            )
            session.commit()
            custodians = session.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            project, _ = create_project_with_leader(
                session,
                session.get(User, leader_id),
                ProjectCreate(name="Frozen successor withdrawal"),
            )
            add_project_member(session, leader_id, project.id, nominee_id, ProjectRole.STUDENT)
            add_project_member(
                session, leader_id, project.id, other_student_id, ProjectRole.STUDENT
            )
            designation = designate_project_successor(
                session,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            session.commit()
            accept_project_successor(
                session,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            session.commit()
            hold = request_emergency_account_hold(
                session,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=custodians[0].id,
                initiator_custodian_generation=custodians[0].generation,
            )
            session.commit()
            assert session.get(User, leader_id).security_held_at == hold.held_at
            assert session.get(Project, project.id).archived_at is None
            with pytest.raises(ForbiddenError):
                designate_project_successor(
                    session,
                    project_id=project.id,
                    actor_user_id=leader_id,
                    nominee_user_id=other_student_id,
                )
            session.rollback()
            withdrawn = withdraw_project_successor_consent(
                session,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            session.commit()
            session.expire_all()
            persisted = session.get(type(designation), designation.id)
            assert withdrawn.state == "withdrawn"
            assert persisted is not None and persisted.state == "withdrawn"
            assert session.get(User, leader_id).security_held_at is not None
            assert session.get(Membership, designation.nominee_membership_id).left_at is None
            assert session.exec(
                select(ProjectSecurityEvent).where(
                    ProjectSecurityEvent.designation_id == designation.id,
                    ProjectSecurityEvent.event_type == "successor_withdrawn",
                )
            ).one()


@pytest.mark.parametrize("first_action", ["withdraw", "transfer", "competing_transfer"])
def test_successor_withdrawal_and_emergency_transfer_serialize_both_orders(
    monkeypatch, test_engine, first_action
):
    from backend.app.project_emergency import withdraw_project_successor_consent
    from backend.app.schemas import ProjectCreate
    from backend.app.services import (
        ConflictError,
        ForbiddenError,
        add_project_member,
        create_project_with_leader,
    )

    authority_ids = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(3))
    leader_id, nominee_id = uuid4(), uuid4()
    all_users = [*authority_ids, *custodian_users, leader_id, nominee_id]
    provider = _ThreadBoundHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in all_users}
    )
    provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    from backend.app.account_security import get_or_create_email_identity

    with _isolated_emergency_schema(test_engine) as setup_connection:
        with DbSession(setup_connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in all_users])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_users, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            requester, approver = custodians[:2]
            project, _ = create_project_with_leader(
                setup,
                setup.get(User, leader_id),
                ProjectCreate(name=f"Withdrawal transfer race {first_action}"),
            )
            add_project_member(setup, leader_id, project.id, nominee_id, ProjectRole.STUDENT)
            designation = designate_project_successor(
                setup,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            setup.commit()
            accept_project_successor(
                setup,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            setup.commit()
            hold = request_emergency_account_hold(
                setup,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=requester.id,
                initiator_custodian_generation=requester.generation,
            )
            setup.commit()
            review_emergency_account_hold(
                setup,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=approver.id,
                reviewer_custodian_generation=approver.generation,
            )
            setup.commit()
            case = request_emergency_leadership_transfer(
                setup,
                project_id=project.id,
                designation_id=designation.id,
                requester_custodian_id=requester.id,
                requester_custodian_generation=requester.generation,
                idempotency_key=uuid4(),
            )
            setup.commit()
            project_id, designation_id, case_id = project.id, designation.id, case.id
            approver_id, approver_generation = approver.id, approver.generation

        project_emergency = __import__("backend.app.project_emergency", fromlist=["_"])
        original_lock_project = project_emergency._lock_project
        first_has_project = Event()
        release_first = Event()
        second_requested = Event()
        first_pid: list[int] = []
        second_pid: list[int] = []
        database_errors = []
        worker_sessions: list[DbSession | None] = [None, None]
        transaction_states: list[list[dict[str, object]]] = [[], []]
        race_timing: dict[str, float] = {}
        release_snapshot: dict[str, object] = {}
        statement_started: dict[int, float] = {}
        statement_timings: list[tuple[int, str, float]] = []
        worker_thread_ids: list[int | None] = [None, None]

        def synchronized_project_lock(worker_session, project_id, **lock_options):
            result = original_lock_project(worker_session, project_id, **lock_options)
            if worker_session.info.get("phase26-race-holder"):
                race_timing["first_project_lock_acquired"] = time.monotonic()
                transaction_states[0].append(
                    {
                        "boundary": "first_project_lock_acquired",
                        "session_in_transaction": worker_session.in_transaction(),
                        "connection_in_transaction": connections[0].in_transaction(),
                        "nested_transaction": worker_session.in_nested_transaction(),
                    }
                )
                first_has_project.set()
                assert release_first.wait(timeout=8), "project lock race was not released"
            return result

        monkeypatch.setattr(project_emergency, "_lock_project", synchronized_project_lock)
        connections = [test_engine.connect(), test_engine.connect()]
        # The isolated schema name is retained by the setup connection's search_path.
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        setup_connection.commit()
        for connection in connections:
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()

        def observe_waiter(_conn, _cursor, statement, _params, _context, _many):
            normalized = statement.lower()
            if first_action == "competing_transfer":
                if (
                    "platform_security_governance" in normalized
                    and "FOR UPDATE" in statement.upper()
                ):
                    race_timing["second_governance_request"] = time.monotonic()
                    second_requested.set()
            elif "from projects" in normalized and "FOR UPDATE" in statement.upper():
                race_timing["second_project_request"] = time.monotonic()
                second_requested.set()

        event.listen(connections[1], "before_cursor_execute", observe_waiter)

        def record_statement_start(index: int):
            def listener(_conn, _cursor, statement, _params, _context, _many):
                statement_started[index] = time.monotonic()

            return listener

        def record_statement_end(index: int):
            def listener(_conn, _cursor, statement, _params, _context, _many):
                started = statement_started.pop(index, None)
                if started is not None:
                    statement_timings.append(
                        (index, " ".join(statement.split())[:240], time.monotonic() - started)
                    )

            return listener

        sql_timing_listeners = []
        for index, connection in enumerate(connections):
            before_listener = record_statement_start(index)
            after_listener = record_statement_end(index)
            event.listen(connection, "before_cursor_execute", before_listener)
            event.listen(connection, "after_cursor_execute", after_listener)
            sql_timing_listeners.append((connection, before_listener, after_listener))

        def capture_database_error(context):
            original = context.original_exception
            diagnostic = getattr(original, "diag", None)
            database_errors.append(
                (
                    getattr(original, "sqlstate", None) or getattr(original, "pgcode", None),
                    getattr(diagnostic, "message_primary", None),
                    context.statement,
                )
            )

        event.listen(test_engine, "handle_error", capture_database_error)

        def invoke(index: int, action: str):
            connection = connections[index]
            with DbSession(bind=connection) as worker:
                from threading import get_ident

                worker_thread_ids[index] = get_ident()
                worker_sessions[index] = worker
                worker.info["phase26-race-holder"] = index == 0
                pid = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                (first_pid if index == 0 else second_pid).append(pid)
                transaction_states[index].append(
                    {
                        "boundary": "after_pid_capture",
                        "session_in_transaction": worker.in_transaction(),
                        "connection_in_transaction": connection.in_transaction(),
                        "nested_transaction": worker.in_nested_transaction(),
                        "lock_timeout": worker.execute(text("SHOW lock_timeout")).scalar_one(),
                    }
                )
                if action == "transfer":
                    provider.current_user_id = approver.user_id
                try:
                    race_timing[f"worker_{index}_service_started"] = time.monotonic()
                    if action == "withdraw":
                        result = withdraw_project_successor_consent(
                            worker,
                            project_id=project_id,
                            actor_user_id=nominee_id,
                            designation_id=designation_id,
                        )
                    else:
                        result = execute_emergency_leadership_transfer(
                            worker,
                            case_id=case_id,
                            approver_custodian_id=approver_id,
                            approver_custodian_generation=approver_generation,
                        )
                    race_timing[f"worker_{index}_service_returned"] = time.monotonic()
                    result_state = result.state
                    transaction_states[index].append(
                        {
                            "boundary": "before_commit",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connection.in_transaction(),
                            "nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    worker.commit()
                    race_timing[f"worker_{index}_commit_returned"] = time.monotonic()
                    transaction_states[index].append(
                        {
                            "boundary": "after_commit",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connection.in_transaction(),
                            "nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    if connection.in_transaction():
                        raise AssertionError(
                            "Session.commit() left the worker Connection transaction open"
                        )
                    return ("ok", result_state)
                except (EmergencySecurityError, ForbiddenError, ConflictError) as exc:
                    worker.rollback()
                    return ("denied", getattr(exc, "code", type(exc).__name__))
                except BaseException:
                    transaction_states[index].append(
                        {
                            "boundary": "unexpected_failure_before_rollback",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connection.in_transaction(),
                            "nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    worker.rollback()
                    race_timing[f"worker_{index}_rollback_returned"] = time.monotonic()
                    raise

        first = "withdraw" if first_action == "withdraw" else "transfer"
        second = (
            "transfer"
            if first_action == "competing_transfer"
            else ("transfer" if first == "withdraw" else "withdraw")
        )
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            first_future = executor.submit(invoke, 0, first)
            if not first_has_project.wait(timeout=5):
                detail = first_future.exception() if first_future.done() else "still running"
                pytest.fail(f"first service did not hold project row; worker={detail!r}")
            second_future = executor.submit(invoke, 1, second)
            if not second_requested.wait(timeout=2):
                detail = second_future.exception() if second_future.done() else "still running"
                pytest.fail(f"second service did not request its lock; worker={detail!r}")
            assert first_pid[0] != second_pid[0]
            race_timing["second_request_observed_by_main"] = time.monotonic()
            deadline = time.monotonic() + 1.5
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": second_pid[0]}
                    ).scalar_one()
                if first_pid[0] in blockers:
                    break
                time.sleep(0.005)
            observed_blockers = list(blockers)
            with test_engine.connect() as observer:
                release_snapshot["activity"] = observer.execute(
                    text(
                        "SELECT pid,state,wait_event_type,wait_event,xact_start,"
                        "pg_blocking_pids(pid),left(query,240) FROM pg_stat_activity "
                        "WHERE pid=ANY(:pids) ORDER BY pid"
                    ),
                    {"pids": [first_pid[0], second_pid[0]]},
                ).all()
                release_snapshot["relation_locks"] = observer.execute(
                    text(
                        "SELECT lock.pid,relation.relname,lock.mode,lock.granted "
                        "FROM pg_locks lock JOIN pg_class relation "
                        "ON relation.oid=lock.relation JOIN pg_namespace namespace "
                        "ON namespace.oid=relation.relnamespace "
                        "WHERE namespace.nspname=:schema AND lock.pid=ANY(:pids) "
                        "ORDER BY lock.pid,relation.relname,lock.granted"
                    ),
                    {"schema": schema, "pids": [first_pid[0], second_pid[0]]},
                ).all()
            assert first_pid[0] in blockers, (
                f"expected project row blocker {first_pid[0]} for {second_pid[0]}, "
                f"observed {blockers}"
            )
            race_timing["blocker_observed"] = time.monotonic()
            release_first.set()
            race_timing["release_signaled"] = time.monotonic()
            try:
                second_result = second_future.result(timeout=5)
                first_result = first_future.result(timeout=8)
            except Exception as exc:
                import sys
                import traceback

                current_frames = sys._current_frames()
                thread_stacks = {}
                for index, thread_id in enumerate(worker_thread_ids):
                    if thread_id is None or thread_id not in current_frames:
                        continue
                    stack = traceback.extract_stack(current_frames[thread_id])
                    frames = [frame for frame in stack if "copy.py" not in frame.filename]
                    if not frames:
                        frames = [frame for frame in stack if "copy.py" not in frame.filename][-8:]
                    thread_stacks[index] = [
                        f"{frame.filename}:{frame.lineno}:{frame.name}" for frame in frames[-20:]
                    ]
                with test_engine.connect() as observer:
                    failure_activity = observer.execute(
                        text(
                            "SELECT pid,state,wait_event_type,wait_event,xact_start,"
                            "pg_blocking_pids(pid),left(query,240) FROM pg_stat_activity "
                            "WHERE pid=ANY(:pids) ORDER BY pid"
                        ),
                        {"pids": [first_pid[0], second_pid[0]]},
                    ).all()
                pytest.fail(
                    "serialized transfer race failed after observed blocker; "
                    f"first_pid={first_pid[0]}, second_pid={second_pid[0]}, "
                    f"blockers={observed_blockers}, db_errors={database_errors}, "
                    f"first_done={first_future.done()}, second_done={second_future.done()}, "
                    f"error={type(exc).__name__}, release_snapshot={release_snapshot}, "
                    f"transaction_states={transaction_states}, race_timing={race_timing}, "
                    f"failure_activity={failure_activity}, statement_timings={statement_timings}, "
                    f"worker_stacks={thread_stacks}"
                )
        finally:
            release_first.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(connections[1], "before_cursor_execute", observe_waiter)
            for connection, before_listener, after_listener in sql_timing_listeners:
                event.remove(connection, "before_cursor_execute", before_listener)
                event.remove(connection, "after_cursor_execute", after_listener)
            event.remove(test_engine, "handle_error", capture_database_error)
            for connection in connections:
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()
        with DbSession(setup_connection) as verify:
            verify.expire_all()
            persisted_case = verify.get(PlatformSecurityCase, case_id)
            persisted_designation = verify.get(ProjectEmergencySuccessorDesignation, designation_id)
            current_leaders = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id,
                    Membership.role == ProjectRole.LEADER,
                    Membership.left_at.is_(None),
                )
            ).all()
            if first_action == "withdraw":
                assert first_result == ("ok", "withdrawn")
                assert second_result[0] == "denied"
                assert persisted_case is not None and persisted_case.state == "pending"
                assert persisted_designation is not None
                assert persisted_designation.state == "withdrawn"
                assert len(current_leaders) == 1 and current_leaders[0].user_id == leader_id
            else:
                assert first_result == ("ok", "completed")
                assert second_result[0] == "denied"
                assert persisted_case is not None and persisted_case.state == "completed"
                assert persisted_designation is not None
                assert persisted_designation.state == "consumed"
                assert len(current_leaders) == 1 and current_leaders[0].user_id == nominee_id


@contextmanager
def _ready_emergency_transfer_case(test_engine, monkeypatch, label):
    """Create a real frozen project, accepted consent, reviewed hold and transfer case."""
    from backend.app.account_security import get_or_create_email_identity
    from backend.app.schemas import ProjectCreate
    from backend.app.services import add_project_member, create_project_with_leader

    authority_users = (uuid4(), uuid4())
    custodian_users = tuple(uuid4() for _ in range(3))
    leader_id, nominee_id = uuid4(), uuid4()
    user_ids = [*authority_users, *custodian_users, leader_id, nominee_id]
    provider = _ThreadBoundHostAuthenticator(
        {user_id: (uuid4(), uuid4(), uuid4()) for user_id in user_ids}
    )
    provider.bootstrap_authority_users = {1: authority_users[0], 2: authority_users[1]}
    provider.recipient_identity_generations = {}
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _isolated_emergency_schema(test_engine) as connection:
        with DbSession(connection) as setup:
            setup.add_all([_verified_user(user_id) for user_id in user_ids])
            setup.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup, setup.get(User, user_id).email
                ).generation
                for user_id in custodian_users
            }
            bootstrap = bootstrap_emergency_custodians(
                setup, recipient_user_ids=custodian_users, idempotency_key=uuid4()
            )
            setup.commit()
            custodians = setup.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            project, _ = create_project_with_leader(
                setup,
                setup.get(User, leader_id),
                ProjectCreate(name=f"Transfer race {label}"),
            )
            nominee_episode = add_project_member(
                setup, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            from backend.app.models import Task

            task = Task(
                project_id=project.id,
                title=f"Assigned task {label}",
                assignee_user_id=nominee_id,
                created_by_user_id=leader_id,
            )
            setup.add(task)
            designation = designate_project_successor(
                setup,
                project_id=project.id,
                actor_user_id=leader_id,
                nominee_user_id=nominee_id,
            )
            setup.commit()
            accept_project_successor(
                setup,
                project_id=project.id,
                actor_user_id=nominee_id,
                designation_id=designation.id,
            )
            setup.commit()
            hold = request_emergency_account_hold(
                setup,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=custodians[0].id,
                initiator_custodian_generation=custodians[0].generation,
            )
            setup.commit()
            review_emergency_account_hold(
                setup,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=custodians[1].id,
                reviewer_custodian_generation=custodians[1].generation,
            )
            setup.commit()
            case = request_emergency_leadership_transfer(
                setup,
                project_id=project.id,
                designation_id=designation.id,
                requester_custodian_id=custodians[0].id,
                requester_custodian_generation=custodians[0].generation,
                idempotency_key=uuid4(),
            )
            setup.commit()
            value = {
                "provider": provider,
                "project_id": project.id,
                "leader_id": leader_id,
                "nominee_id": nominee_id,
                "outgoing_membership_id": setup.exec(
                    select(Membership.id).where(
                        Membership.project_id == project.id,
                        Membership.user_id == leader_id,
                        Membership.role == ProjectRole.LEADER,
                        Membership.left_at.is_(None),
                    )
                ).one(),
                "nominee_membership_id": nominee_episode.id,
                "designation_id": designation.id,
                "case_id": case.id,
                "task_id": task.id,
                "approver_id": custodians[1].id,
                "approver_generation": custodians[1].generation,
                "hold_initiator_id": custodians[2].id,
                "hold_initiator_generation": custodians[2].generation,
                "hold_id": hold.id,
                "restoration_requester_id": custodians[2].id,
                "restoration_requester_generation": custodians[2].generation,
                "restoration_approver_id": custodians[0].id,
                "restoration_approver_generation": custodians[0].generation,
            }
        yield connection, value


@pytest.mark.parametrize(
    "operation",
    ["remove", "role_change", "archive", "designation_replace", "ordinary_transfer"],
)
@pytest.mark.parametrize("winner", ["project_operation", "emergency_transfer"])
def test_emergency_transfer_serializes_with_frozen_project_operations(
    test_engine, monkeypatch, operation, winner
):
    from backend.app.models import Task
    from backend.app.services import (
        ConflictError,
        ForbiddenError,
        NotFoundError,
        archive_project,
        change_member_role,
        remove_project_member,
        transfer_project_leadership,
    )

    with _ready_emergency_transfer_case(test_engine, monkeypatch, f"{operation}-{winner}") as (
        setup_connection,
        data,
    ):
        project_id = data["project_id"]
        leader_id = data["leader_id"]
        nominee_id = data["nominee_id"]
        case_id = data["case_id"]
        first_locked = Event()
        release_first = Event()
        second_requested = Event()
        backend_pids: list[int | None] = [None, None]

        connections = [test_engine.connect(), test_engine.connect()]
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        setup_connection.commit()
        for connection in connections:
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()

        def pause_after_project_lock(_conn, _cursor, statement, _params, _context, _many):
            if "from projects" in statement.lower() and "FOR UPDATE" in statement.upper():
                first_locked.set()
                assert release_first.wait(timeout=8), "transfer race holder was not released"

        def observe_second(_conn, _cursor, statement, _params, _context, _many):
            if "from projects" in statement.lower() and "FOR UPDATE" in statement.upper():
                second_requested.set()

        event.listen(connections[0], "after_cursor_execute", pause_after_project_lock)
        event.listen(connections[1], "before_cursor_execute", observe_second)

        def execute_transfer(session):
            return execute_emergency_leadership_transfer(
                session,
                case_id=case_id,
                approver_custodian_id=data["approver_id"],
                approver_custodian_generation=data["approver_generation"],
            )

        def execute_project_operation(session):
            if operation == "remove":
                return remove_project_member(session, leader_id, project_id, nominee_id)
            if operation == "role_change":
                return change_member_role(
                    session, leader_id, project_id, nominee_id, ProjectRole.FACULTY_MENTOR
                )
            if operation == "archive":
                return archive_project(session, leader_id, project_id)
            if operation == "designation_replace":
                return designate_project_successor(
                    session,
                    project_id=project_id,
                    actor_user_id=leader_id,
                    nominee_user_id=nominee_id,
                )
            return transfer_project_leadership(session, leader_id, project_id, nominee_id)

        def invoke(index, kind):
            with DbSession(bind=connections[index]) as worker:
                backend_pids[index] = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                try:
                    result = (
                        execute_transfer(worker)
                        if kind == "transfer"
                        else execute_project_operation(worker)
                    )
                    worker.commit()
                    return ("ok", getattr(result, "state", None))
                except (
                    EmergencySecurityError,
                    ConflictError,
                    ForbiddenError,
                    NotFoundError,
                ) as exc:
                    worker.rollback()
                    return (
                        "denied",
                        getattr(exc, "code", type(exc).__name__),
                        str(exc),
                    )

        first_kind = "transfer" if winner == "emergency_transfer" else "project"
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            first_future = executor.submit(invoke, 0, first_kind)
            assert first_locked.wait(timeout=5), (
                "first service did not hold the project row; "
                f"worker={first_future.result() if first_future.done() else 'still running'}"
            )
            second_future = executor.submit(
                invoke, 1, "project" if first_kind == "transfer" else "transfer"
            )
            assert second_requested.wait(timeout=2), "second service did not request project lock"
            deadline = time.monotonic() + 2
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": backend_pids[1]}
                    ).scalar_one()
                if backend_pids[0] in blockers:
                    break
                time.sleep(0.005)
            assert backend_pids[0] in blockers, (
                f"expected project blocker {backend_pids[0]} for {backend_pids[1]}, "
                f"observed {blockers}"
            )
            release_first.set()
            results = (first_future.result(timeout=8), second_future.result(timeout=8))
        finally:
            release_first.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(connections[0], "after_cursor_execute", pause_after_project_lock)
            event.remove(connections[1], "before_cursor_execute", observe_second)
            for connection in connections:
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

        assert results[0][0] == ("ok" if first_kind == "transfer" else "denied")
        assert results[1][0] == ("ok" if first_kind == "project" else "denied")
        with DbSession(setup_connection) as verify:
            verify.expire_all()
            leaders = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id,
                    Membership.role == ProjectRole.LEADER,
                    Membership.left_at.is_(None),
                )
            ).all()
            assert len(leaders) == 1
            assert leaders[0].user_id == nominee_id
            assert verify.get(Project, project_id).archived_at is None
            persisted_designation = verify.get(
                ProjectEmergencySuccessorDesignation, data["designation_id"]
            )
            assert persisted_designation is not None
            assert persisted_designation.state == "consumed"
            assert verify.get(PlatformSecurityCase, case_id).state == "completed"
            approvals = verify.exec(
                select(PlatformSecurityApproval).where(PlatformSecurityApproval.case_id == case_id)
            ).all()
            assert len(approvals) == 1
            outgoing_episode = verify.get(Membership, data["outgoing_membership_id"])
            assert outgoing_episode is not None
            assert outgoing_episode.left_at is not None
            assert verify.get(Membership, data["nominee_membership_id"]).left_at is not None
            assert verify.get(Task, data["task_id"]).assignee_user_id == nominee_id


@pytest.mark.parametrize("winner", ["emergency_transfer", "restoration"])
def test_emergency_transfer_serializes_with_outgoing_leader_restoration(
    test_engine, monkeypatch, winner
):
    from backend.app.account_security import get_or_create_email_identity
    from backend.app.emergency_security import redeem_emergency_restoration
    from backend.app.models import Task

    with _ready_emergency_transfer_case(
        test_engine, monkeypatch, f"leader-restoration-{winner}"
    ) as (setup_connection, data):
        provider = data["provider"]
        leader_id = data["leader_id"]
        target_human = uuid4()
        with DbSession(setup_connection) as setup:
            get_or_create_email_identity(setup, setup.get(User, leader_id).email)
            setup.commit()
            provider.principals[leader_id] = (uuid4(), target_human, uuid4())
            verifier = _TestEmergencyRestorationVerifier(target_human)
            monkeypatch.setattr(admin_auth, "_emergency_restoration_verifier", verifier)
            provider.current_user_id = next(
                row.user_id
                for row in setup.exec(select(EmergencyCustodian)).all()
                if row.id == data["restoration_requester_id"]
            )
            restoration_case = request_emergency_restoration(
                setup,
                hold_id=data["hold_id"],
                idempotency_key=uuid4(),
                requester_custodian_id=data["restoration_requester_id"],
                requester_custodian_generation=data["restoration_requester_generation"],
            )
            setup.commit()
            approve_emergency_restoration(
                setup,
                case_id=restoration_case.id,
                decision="approve",
                approver_custodian_id=data["restoration_approver_id"],
                approver_custodian_generation=data["restoration_approver_generation"],
            )
            setup.commit()
            issue_emergency_restoration_challenge(setup, case_id=restoration_case.id)
            setup.commit()

        adapter = TestCaptureAdapter()
        with DbSession(setup_connection) as delivery_session:
            assert deliver_one(delivery_session, adapter) is True
            assert len(adapter.messages) == 1
            raw_token = adapter.messages[0].token

        project_id = data["project_id"]
        case_id = data["case_id"]
        first_locked, release_first, second_requested = Event(), Event(), Event()
        backend_pids: list[int | None] = [None, None]
        connections = [test_engine.connect(), test_engine.connect()]
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        setup_connection.commit()
        for connection in connections:
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()

        def pause_after_governance_lock(_conn, _cursor, statement, _params, _context, _many):
            is_governance_lock = "platform_security_governance" in statement.lower()
            if is_governance_lock and "FOR UPDATE" in statement.upper():
                first_locked.set()
                assert release_first.wait(timeout=8), "governance lock holder was not released"

        def observe_governance_request(_conn, _cursor, statement, _params, _context, _many):
            is_governance_lock = "platform_security_governance" in statement.lower()
            if is_governance_lock and "FOR UPDATE" in statement.upper():
                second_requested.set()

        event.listen(connections[0], "after_cursor_execute", pause_after_governance_lock)
        event.listen(connections[1], "before_cursor_execute", observe_governance_request)

        def transfer(worker):
            return execute_emergency_leadership_transfer(
                worker,
                case_id=case_id,
                approver_custodian_id=data["approver_id"],
                approver_custodian_generation=data["approver_generation"],
            )

        def restore(worker):
            redeem_emergency_restoration(
                worker,
                raw_token=raw_token,
                new_password_hash=hash_password("fresh-emergency-transfer-race-password"),
            )
            return "restored"

        def invoke(index, operation):
            with DbSession(bind=connections[index]) as worker:
                backend_pids[index] = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                try:
                    result = transfer(worker) if operation == "transfer" else restore(worker)
                    worker.commit()
                    return ("ok", getattr(result, "state", result))
                except EmergencySecurityError as exc:
                    worker.rollback()
                    return ("denied", exc.code)

        first_operation = "transfer" if winner == "emergency_transfer" else "restoration"
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            first_future = executor.submit(invoke, 0, first_operation)
            assert first_locked.wait(timeout=5), "first service did not hold governance lock"
            second_operation = "restoration" if first_operation == "transfer" else "transfer"
            second_future = executor.submit(invoke, 1, second_operation)
            assert second_requested.wait(timeout=2), (
                "second service did not request governance lock"
            )
            deadline = time.monotonic() + 2
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": backend_pids[1]}
                    ).scalar_one()
                if backend_pids[0] in blockers:
                    break
                time.sleep(0.005)
            assert backend_pids[0] in blockers, (
                f"expected governance blocker {backend_pids[0]} for {backend_pids[1]}, "
                f"observed {blockers}"
            )
            release_first.set()
            results = (first_future.result(timeout=12), second_future.result(timeout=12))
        finally:
            release_first.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(connections[0], "after_cursor_execute", pause_after_governance_lock)
            event.remove(connections[1], "before_cursor_execute", observe_governance_request)
            for connection in connections:
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

        with DbSession(setup_connection) as verify:
            verify.expire_all()
            outgoing_account = verify.get(User, leader_id)
            assert outgoing_account is not None
            assert outgoing_account.membership_epoch == 1
            assert outgoing_account.auth_version == 3
            assert outgoing_account.security_held_at is None
            leaders = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id,
                    Membership.role == ProjectRole.LEADER,
                    Membership.left_at.is_(None),
                )
            ).all()
            assert len(leaders) == 1
            assert verify.get(Task, data["task_id"]).assignee_user_id == data["nominee_id"]
            outgoing_episode = verify.get(Membership, data["outgoing_membership_id"])
            assert outgoing_episode is not None
            designation = verify.get(ProjectEmergencySuccessorDesignation, data["designation_id"])
            assert designation is not None
            assert designation.state == (
                "consumed" if winner == "emergency_transfer" else "accepted"
            )
            transfer_case = verify.get(PlatformSecurityCase, case_id)
            assert transfer_case is not None
            restoration_case_row = verify.exec(
                select(PlatformSecurityCase).where(
                    PlatformSecurityCase.operation_type == "account_restoration"
                )
            ).one()
            assert restoration_case_row.state == "completed"
            approvals = verify.exec(
                select(PlatformSecurityApproval).where(PlatformSecurityApproval.case_id == case_id)
            ).all()
            if winner == "emergency_transfer":
                assert results[0] == ("ok", "completed")
                assert results[1] == ("ok", "restored")
                assert leaders[0].user_id == data["nominee_id"]
                assert transfer_case.state == "completed" and len(approvals) == 1
                assert outgoing_episode.left_at is not None
                assert verify.get(Membership, data["nominee_membership_id"]).left_at is not None
            else:
                assert results[0] == ("ok", "restored")
                assert results[1] == ("denied", "transfer_state_changed")
                assert leaders[0].user_id == leader_id
                assert transfer_case.state == "pending" and approvals == []
                assert outgoing_episode.left_at is None
                assert verify.get(Membership, data["nominee_membership_id"]).left_at is None

                prior_hold = verify.get(AccountSecurityHold, data["hold_id"])
                assert prior_hold is not None and prior_hold.released_at is not None
                replacement_hold = request_emergency_account_hold(
                    verify,
                    target_user_id=leader_id,
                    expected_auth_version=3,
                    idempotency_key=uuid4(),
                    initiator_custodian_id=data["hold_initiator_id"],
                    initiator_custodian_generation=data["hold_initiator_generation"],
                )
                verify.commit()
                review_emergency_account_hold(
                    verify,
                    hold_id=replacement_hold.id,
                    decision="approve",
                    reviewer_custodian_id=data["approver_id"],
                    reviewer_custodian_generation=data["approver_generation"],
                )
                verify.commit()
                with pytest.raises(EmergencySecurityError) as stale_hold:
                    execute_emergency_leadership_transfer(
                        verify,
                        case_id=case_id,
                        approver_custodian_id=data["approver_id"],
                        approver_custodian_generation=data["approver_generation"],
                    )
                assert stale_hold.value.code == "transfer_state_changed"
                verify.rollback()
                verify.expire_all()
                assert verify.get(User, leader_id).auth_version == 4
                assert verify.get(User, leader_id).membership_epoch == 1
                assert verify.get(User, leader_id).security_held_at is not None
                assert verify.get(AccountSecurityHold, data["hold_id"]).released_at is not None
                assert verify.get(AccountSecurityHold, replacement_hold.id).released_at is None
                assert verify.get(PlatformSecurityCase, case_id).state == "pending"
                assert (
                    verify.get(ProjectEmergencySuccessorDesignation, data["designation_id"]).state
                    == "accepted"
                )
                assert (
                    verify.exec(
                        select(PlatformSecurityApproval).where(
                            PlatformSecurityApproval.case_id == case_id
                        )
                    ).all()
                    == []
                )
                assert verify.get(Membership, data["outgoing_membership_id"]).left_at is None
                assert verify.get(Membership, data["nominee_membership_id"]).left_at is None
                assert verify.get(Task, data["task_id"]).assignee_user_id == data["nominee_id"]


@pytest.mark.parametrize("winner", ["nominee_hold", "emergency_transfer"])
def test_emergency_transfer_serializes_with_nominee_emergency_hold(
    test_engine, monkeypatch, winner
):
    from backend.app.models import Task

    with _ready_emergency_transfer_case(test_engine, monkeypatch, f"nominee-hold-{winner}") as (
        setup_connection,
        data,
    ):
        project_id = data["project_id"]
        nominee_id = data["nominee_id"]
        leader_id = data["leader_id"]
        case_id = data["case_id"]
        first_locked = Event()
        release_first = Event()
        second_requested = Event()
        backend_pids: list[int | None] = [None, None]
        worker_sessions: list[DbSession | None] = [None, None]
        transaction_states: list[list[dict[str, object]]] = [[], []]
        timing: dict[str, float] = {}
        live_database_state: dict[str, object] = {}
        database_failures: list[dict[str, object]] = []
        connections = [test_engine.connect(), test_engine.connect()]
        schema = setup_connection.execute(text("SELECT current_schema()")).scalar_one()
        setup_connection.commit()
        for connection in connections:
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()

        def pause_after_governance_lock(_conn, _cursor, statement, _params, _context, _many):
            if (
                "platform_security_governance" in statement.lower()
                and "FOR UPDATE" in statement.upper()
            ):
                timing["first_governance_lock_acquired"] = time.monotonic()
                session = worker_sessions[0]
                transaction_states[0].append(
                    {
                        "boundary": "governance_lock_acquired",
                        "session_in_transaction": session.in_transaction() if session else None,
                        "connection_in_transaction": _conn.in_transaction(),
                        "session_nested_transaction": (
                            session.in_nested_transaction() if session else None
                        ),
                    }
                )
                first_locked.set()
                assert release_first.wait(timeout=8), "governance race holder was not released"

        def observe_second_governance_request(_conn, _cursor, statement, _params, _context, _many):
            if (
                "platform_security_governance" in statement.lower()
                and "FOR UPDATE" in statement.upper()
            ):
                timing["second_governance_lock_requested"] = time.monotonic()
                second_requested.set()

        event.listen(connections[0], "after_cursor_execute", pause_after_governance_lock)
        event.listen(connections[1], "before_cursor_execute", observe_second_governance_request)

        def execute_transfer(worker):
            return execute_emergency_leadership_transfer(
                worker,
                case_id=case_id,
                approver_custodian_id=data["approver_id"],
                approver_custodian_generation=data["approver_generation"],
            )

        def execute_hold(worker):
            return request_emergency_account_hold(
                worker,
                target_user_id=nominee_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=data["hold_initiator_id"],
                initiator_custodian_generation=data["hold_initiator_generation"],
            )

        def invoke(index, kind):
            with DbSession(bind=connections[index]) as worker:
                worker_sessions[index] = worker
                transaction_states[index].append(
                    {
                        "boundary": "before_pid_query",
                        "session_in_transaction": worker.in_transaction(),
                        "connection_in_transaction": connections[index].in_transaction(),
                        "session_nested_transaction": worker.in_nested_transaction(),
                    }
                )
                backend_pids[index] = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                transaction_states[index].append(
                    {
                        "boundary": "after_pid_query",
                        "session_in_transaction": worker.in_transaction(),
                        "connection_in_transaction": connections[index].in_transaction(),
                        "session_nested_transaction": worker.in_nested_transaction(),
                        "lock_timeout": worker.execute(text("SHOW lock_timeout")).scalar_one(),
                    }
                )
                try:
                    result = execute_hold(worker) if kind == "hold" else execute_transfer(worker)
                    result_value = (getattr(result, "id", None), getattr(result, "state", None))
                    timing[f"worker_{index}_service_returned"] = time.monotonic()
                    transaction_states[index].append(
                        {
                            "boundary": "before_commit",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connections[index].in_transaction(),
                            "session_nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    worker.commit()
                    timing[f"worker_{index}_commit_returned"] = time.monotonic()
                    transaction_states[index].append(
                        {
                            "boundary": "after_commit",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connections[index].in_transaction(),
                            "session_nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    if connections[index].in_transaction():
                        raise AssertionError(
                            "Session.commit() left the worker Connection transaction open"
                        )
                    return ("ok", *result_value)
                except DBAPIError as exc:
                    timing[f"worker_{index}_database_error"] = time.monotonic()
                    database_failures.append(
                        {
                            "worker": index,
                            "sqlstate": getattr(getattr(exc, "orig", None), "sqlstate", None),
                            "blocked_statement": (" ".join((exc.statement or "").split())[:240]),
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connections[index].in_transaction(),
                            "nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    worker.rollback()
                    timing[f"worker_{index}_database_rollback_returned"] = time.monotonic()
                    raise
                except EmergencySecurityError as exc:
                    timing[f"worker_{index}_service_rejected"] = time.monotonic()
                    transaction_states[index].append(
                        {
                            "boundary": "before_rollback",
                            "session_in_transaction": worker.in_transaction(),
                            "connection_in_transaction": connections[index].in_transaction(),
                            "session_nested_transaction": worker.in_nested_transaction(),
                        }
                    )
                    worker.rollback()
                    timing[f"worker_{index}_rollback_returned"] = time.monotonic()
                    return ("denied", exc.code)

        first_kind = "hold" if winner == "nominee_hold" else "transfer"
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            first_future = executor.submit(invoke, 0, first_kind)
            assert first_locked.wait(timeout=5), "first service did not hold governance lock"
            second_future = executor.submit(
                invoke, 1, "transfer" if first_kind == "hold" else "hold"
            )
            assert second_requested.wait(timeout=2), (
                "second service did not request governance lock"
            )
            timing["second_request_observed"] = time.monotonic()
            deadline = time.monotonic() + 2
            blockers: list[int] = []
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    observed = observer.execute(
                        text(
                            "SELECT pid,state,wait_event_type,wait_event,xact_start,"
                            "pg_blocking_pids(pid),left(query,240) "
                            "FROM pg_stat_activity WHERE pid=ANY(:pids) ORDER BY pid"
                        ),
                        {"pids": backend_pids},
                    ).all()
                    blockers = next((row[5] for row in observed if row[0] == backend_pids[1]), [])
                    locks = observer.execute(
                        text(
                            "SELECT lock.pid,relation.relname,lock.mode,lock.granted "
                            "FROM pg_locks lock JOIN pg_class relation "
                            "ON relation.oid=lock.relation JOIN pg_namespace namespace "
                            "ON namespace.oid=relation.relnamespace "
                            "WHERE namespace.nspname=:schema AND lock.pid=ANY(:pids) "
                            "ORDER BY lock.pid,relation.relname,lock.granted"
                        ),
                        {"schema": schema, "pids": backend_pids},
                    ).all()
                    live_database_state.update(activity=observed, relation_locks=locks)
                if backend_pids[0] in blockers:
                    timing["blocker_observed"] = time.monotonic()
                    break
                time.sleep(0.005)
            assert backend_pids[0] in blockers, (
                f"expected governance blocker {backend_pids[0]} for {backend_pids[1]}, "
                f"observed {blockers}; live_state={live_database_state}; "
                f"transaction_states={transaction_states}; timing={timing}"
            )
            release_first.set()
            timing["first_lock_released"] = time.monotonic()
            try:
                results = (first_future.result(timeout=8), second_future.result(timeout=8))
            except BaseException as exc:
                with test_engine.connect() as observer:
                    activity = observer.execute(
                        text(
                            "SELECT pid,state,wait_event_type,wait_event,xact_start, "
                            "pg_blocking_pids(pid),left(query,240) FROM pg_stat_activity "
                            "WHERE pid=ANY(:pids) ORDER BY pid"
                        ),
                        {"pids": backend_pids},
                    ).all()
                    locks = observer.execute(
                        text(
                            "SELECT lock.pid,relation.relname,lock.mode,lock.granted "
                            "FROM pg_locks lock JOIN pg_class relation "
                            "ON relation.oid=lock.relation JOIN pg_namespace namespace "
                            "ON namespace.oid=relation.relnamespace "
                            "WHERE namespace.nspname=:schema AND lock.pid=ANY(:pids) "
                            "ORDER BY lock.pid,relation.relname,lock.granted"
                        ),
                        {"schema": schema, "pids": backend_pids},
                    ).all()
                exc.add_note(
                    "sanitized PostgreSQL concurrency diagnostics: "
                    f"worker_pids={backend_pids}; activity={activity}; relation_locks={locks}; "
                    f"live_state_before_release={live_database_state}; "
                    f"transaction_states={transaction_states}; "
                    f"database_failures={database_failures}; timing={timing}; "
                    "workers use Session objects bound to caller-owned Connections"
                )
                raise
        finally:
            release_first.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(connections[0], "after_cursor_execute", pause_after_governance_lock)
            event.remove(connections[1], "before_cursor_execute", observe_second_governance_request)
            for connection in connections:
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

        hold_result, transfer_result = (
            (results[0], results[1]) if first_kind == "hold" else (results[1], results[0])
        )
        with DbSession(setup_connection) as verify:
            verify.expire_all()
            nominee = verify.get(User, nominee_id)
            assert nominee is not None
            assert nominee.membership_epoch == 1
            assert nominee.security_held_at is not None and nominee.auth_version == 2
            hold_row = verify.exec(
                select(AccountSecurityHold).where(AccountSecurityHold.user_id == nominee_id)
            ).one()
            assert hold_row.held_auth_version == 2
            assert verify.get(Project, project_id).archived_at is None
            designation = verify.get(ProjectEmergencySuccessorDesignation, data["designation_id"])
            transfer_case = verify.get(PlatformSecurityCase, case_id)
            approvals = verify.exec(
                select(PlatformSecurityApproval).where(PlatformSecurityApproval.case_id == case_id)
            ).all()
            if winner == "nominee_hold":
                assert hold_result[0] == "ok"
                assert transfer_result == ("denied", "transfer_state_changed")
                assert designation is not None and designation.state == "accepted"
                assert transfer_case is not None and transfer_case.state == "pending"
                assert approvals == []
                leaders = verify.exec(
                    select(Membership).where(
                        Membership.project_id == project_id,
                        Membership.role == ProjectRole.LEADER,
                        Membership.left_at.is_(None),
                    )
                ).all()
                assert len(leaders) == 1 and leaders[0].user_id == leader_id
                assert verify.get(Membership, data["nominee_membership_id"]).left_at is None
            else:
                assert transfer_result[0] == "ok"
                assert hold_result[0] == "ok"
                assert designation is not None and designation.state == "consumed"
                assert transfer_case is not None and transfer_case.state == "completed"
                assert len(approvals) == 1
                leaders = verify.exec(
                    select(Membership).where(
                        Membership.project_id == project_id,
                        Membership.role == ProjectRole.LEADER,
                        Membership.left_at.is_(None),
                    )
                ).all()
                assert len(leaders) == 1 and leaders[0].user_id == nominee_id
                assert verify.get(Membership, data["outgoing_membership_id"]).left_at is not None
                assert verify.get(Membership, data["nominee_membership_id"]).left_at is not None
            assert verify.get(Task, data["task_id"]).assignee_user_id == nominee_id


def test_preflight_savepoint_releases_only_its_relation_locks_and_preserves_caller_work(
    test_engine,
):
    with _isolated_emergency_schema(test_engine) as connection:
        schema = connection.execute(text("SELECT current_schema()")).scalar_one()
        user_id = uuid4()
        with DbSession(connection) as session:
            user = User(
                id=user_id,
                email=f"preflight-{user_id}@example.test",
                password_hash="test-only-hash",
                is_active=True,
            )
            session.add(user)
            session.flush()
            root_transaction = session.get_transaction()
            backend_pid = session.execute(text("SELECT pg_backend_pid()")).scalar_one()

            with preflight_session(session) as preview:
                preview.execute(
                    text(
                        "SELECT singleton_id FROM platform_security_governance WHERE singleton_id=1"
                    )
                ).one()
                preview_locks = (
                    session.execute(
                        text(
                            "SELECT relation.relname FROM pg_locks lock "
                            "JOIN pg_class relation ON relation.oid=lock.relation "
                            "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                            "WHERE lock.pid=:pid AND lock.granted "
                            "AND namespace.nspname=current_schema()"
                        ),
                        {"pid": backend_pid},
                    )
                    .scalars()
                    .all()
                )
                assert "platform_security_governance" in preview_locks

            assert session.get_transaction() is root_transaction
            assert session.in_transaction()
            remaining_locks = (
                session.execute(
                    text(
                        "SELECT relation.relname FROM pg_locks lock "
                        "JOIN pg_class relation ON relation.oid=lock.relation "
                        "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                        "WHERE lock.pid=:pid AND lock.granted "
                        "AND namespace.nspname=current_schema()"
                    ),
                    {"pid": backend_pid},
                )
                .scalars()
                .all()
            )
            assert "users" in remaining_locks
            assert "platform_security_governance" not in remaining_locks
            with _operator_schema_connection(test_engine, schema) as observer:
                assert (
                    observer.execute(
                        text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
                    ).scalar_one()
                    == 0
                )
            session.commit()
            with _operator_schema_connection(test_engine, schema) as observer:
                assert (
                    observer.execute(
                        text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
                    ).scalar_one()
                    == 0
                )
            connection.commit()
            with _operator_schema_connection(test_engine, schema) as observer:
                assert (
                    observer.execute(
                        text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
                    ).scalar_one()
                    == 1
                )


def test_preflight_rejects_pending_orm_changes_without_flushing_or_rolling_back(test_engine):
    with DbSession(test_engine) as session:
        session.execute(text("SET search_path TO public"))
        session.commit()
        user = User(
            id=uuid4(),
            email=f"preflight-pending-{uuid4()}@example.test",
            password_hash="test-only-hash",
            is_active=True,
        )
        session.add(user)
        before = session.get_transaction()
        with pytest.raises(PreflightTransactionStateError, match="pending ORM changes"):
            with preflight_session(session):
                pytest.fail("preflight unexpectedly entered with pending caller changes")
        assert session.get_transaction() is before
        assert user in session.new
        assert session.is_active
        session.rollback()


def test_preflight_rejects_an_existing_nested_transaction_without_ending_it(test_engine):
    with DbSession(test_engine) as session:
        session.execute(text("SET search_path TO public"))
        session.commit()
        nested = session.begin_nested()
        with pytest.raises(PreflightTransactionStateError, match="unsupported caller transaction"):
            with preflight_session(session):
                pytest.fail("preflight unexpectedly entered an existing nested transaction")
        assert session.in_nested_transaction()
        assert nested.is_active
        nested.rollback()
