import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from threading import Event, local
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session as DbSession
from sqlmodel import select

from alembic import command
from backend.app import admin_auth
from backend.app.admin_auth import (
    AdministrativeAuthenticationUnavailable,
    VerifiedAdministrativeIdentity,
)
from backend.app.models import (
    EmailVerificationState,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityCaseTarget,
    PlatformSecurityEvent,
    PlatformSecurityGovernance,
    PlatformSecurityOperator,
    User,
)
from backend.app.security_admin import (
    SecurityAdministrationError,
    approve_and_execute_case,
    create_bootstrap_case,
    request_operator_provision,
    request_operator_revocation,
)


class _TestOnlyHostAuthenticator:
    """Test adapter; never imported by application command modules."""

    def __init__(self, principals: dict[UUID, tuple[UUID, UUID, UUID]]):
        self.principals = principals
        self.current_user_id: UUID | None = None
        self.operator_bindings: dict[UUID, tuple[UUID, int]] = {}
        self.verification_events: dict[tuple[UUID, UUID], UUID] = {}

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
        return self._identity(user_id, challenge_case_id, payload_digest)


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
    release_lock = Event()
    second_started = Event()
    first_connection = engine.connect()
    second_connection = engine.connect()
    for connection in (first_connection, second_connection):
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
    second_pid = second_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    second_connection.commit()

    def pause_after_governance_lock(_conn, _cursor, statement, _params, _context, _many):
        if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
            lock_held.set()
            if not release_lock.wait(timeout=8):
                raise TimeoutError("governance-lock race was not released")

    event.listen(first_connection, "after_cursor_execute", pause_after_governance_lock)

    def invoke(connection, user_id, second=False):
        with DbSession(connection) as worker_session:
            provider.current_user_id = user_id
            if second:
                second_started.set()
            try:
                selected_operation = second_operation if second and second_operation else operation
                result = selected_operation(worker_session)
                result_value = getattr(result, "id", result)
                worker_session.commit()
                return ("ok", result_value)
            except SecurityAdministrationError as exc:
                worker_session.rollback()
                return ("denied", exc.code)
            except BaseException:
                worker_session.rollback()
                raise

    executor = ThreadPoolExecutor(max_workers=2)
    try:
        first_future = executor.submit(invoke, first_connection, first_user)
        assert lock_held.wait(timeout=5), "first operation did not acquire governance lock"
        second_future = executor.submit(invoke, second_connection, second_user, True)
        assert second_started.wait(timeout=2), "second operation did not start"
        deadline = time.monotonic() + 5
        blocked = False
        with engine.connect() as observer:
            while time.monotonic() < deadline:
                blockers = observer.execute(
                    text("SELECT pg_blocking_pids(:pid)"), {"pid": second_pid}
                ).scalar_one()
                if blockers:
                    blocked = True
                    break
                time.sleep(0.02)
        assert blocked, "second operation did not block on the governance row lock"
        release_lock.set()
        return first_future.result(timeout=8), second_future.result(timeout=8)
    finally:
        release_lock.set()
        executor.shutdown(wait=True, cancel_futures=True)
        event.remove(first_connection, "after_cursor_execute", pause_after_governance_lock)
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
    assert (
        session.exec(
            select(PlatformSecurityGovernance).where(PlatformSecurityGovernance.singleton_id == 1)
        )
        .one()
        .bootstrap_completed_at
        is not None
    )
    events = session.exec(
        select(PlatformSecurityEvent).where(PlatformSecurityEvent.case_id == case.id)
    ).all()
    assert {event.event_type for event in events} >= {
        "platform.bootstrap.requested",
        "platform.bootstrap.completed",
        "operator.case.approval_recorded",
    }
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
    # Deferred shape/FK triggers execute now; outer rollback keeps the shared
    # dedicated test DB's one-time bootstrap marker pristine.
    session.exec(text("SET CONSTRAINTS ALL IMMEDIATE"))
    session.rollback()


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
            return request_operator_provision(
                db, target_user_id=target_id, idempotency_key=uuid4()
            )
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
                    select(PlatformSecurityCaseTarget).where(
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
            (third_id, approver_id)
            if first_target == "approver"
            else (approver_id, third_id)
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


def test_operator_account_eligibility_change_serializes_with_case_execution(
    test_engine, monkeypatch
):
    requester_id, approver_id, changed_first_id, protected_target_id = [
        uuid4() for _ in range(4)
    ]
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
                assert reject_session.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == changed_first_id
                    )
                ).all() == []
                assert reject_session.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == stale_case_id
                    )
                ).all() == []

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
                "target_state_changed"
                if changed_role == "target"
                else "authorizer_ineligible"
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
                assert verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all() == []
                assert verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_id
                    )
                ).all() == []
                assert verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == case_id,
                        PlatformSecurityEvent.event_type == "operator.provision.completed",
                    )
                ).all() == []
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
    principals = {
        uid: (uuid4(), uuid4(), uuid4()) for uid in (first_id, second_id, target_id)
    }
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

        lock_held = Event()
        release_lock = Event()
        second_started = Event()
        first_connection = test_engine.connect()
        first_connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        first_connection.commit()

        def pause_after_governance_lock(_conn, _cursor, statement, _params, _context, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                lock_held.set()
                if not release_lock.wait(timeout=8):
                    raise TimeoutError("operator approval lock was not released")

        event.listen(first_connection, "after_cursor_execute", pause_after_governance_lock)

        def approve(connection, wait_for_lock=False):
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
            with DbSession(connection) as worker_session:
                provider.current_user_id = second_id
                if wait_for_lock:
                    second_started.set()
                try:
                    result = approve_and_execute_case(
                        worker_session, case_id=case_id, decision="approve"
                    )
                    worker_session.commit()
                    return ("completed", result.state)
                except SecurityAdministrationError as exc:
                    worker_session.rollback()
                    return ("denied", exc.code)
                except BaseException:
                    worker_session.rollback()
                    raise

        second_connection = test_engine.connect()
        second_pid = second_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        second_connection.commit()
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            first_future = executor.submit(approve, first_connection)
            assert lock_held.wait(timeout=5), "first approval did not acquire governance lock"
            second_future = executor.submit(approve, second_connection, True)
            assert second_started.wait(timeout=2), "second approval did not start"
            deadline = time.monotonic() + 5
            blocked = False
            with test_engine.connect() as observer:
                while time.monotonic() < deadline:
                    blockers = observer.execute(
                        text("SELECT pg_blocking_pids(:pid)"), {"pid": second_pid}
                    ).scalar_one()
                    if blockers:
                        blocked = True
                        break
                    time.sleep(0.02)
            assert blocked, "second approval did not wait on the first transaction"
            release_lock.set()
            assert first_future.result(timeout=8) == ("completed", "completed")
            assert second_future.result(timeout=8) == ("denied", "case_not_pending")
        finally:
            release_lock.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(first_connection, "after_cursor_execute", pause_after_governance_lock)
            for connection in (first_connection, second_connection):
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()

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
                assert verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_id,
                        PlatformSecurityOperator.revoked_at.is_(None),
                    )
                ).first() is None
                assert verify.exec(
                    select(PlatformSecurityCase).where(
                        PlatformSecurityCase.operation_type == "provision_operator"
                    )
                ).first() is None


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
                assert verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == loser_case
                    )
                ).all() == []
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
                assert verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all() == []
                assert verify.exec(
                    select(PlatformSecurityOperator).where(
                        PlatformSecurityOperator.user_id == target_id
                    )
                ).all() == []
                assert verify.exec(
                    select(PlatformSecurityEvent).where(
                        PlatformSecurityEvent.case_id == case_id,
                        PlatformSecurityEvent.event_type == "operator.provision.completed",
                    )
                ).all() == []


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
                    approve_and_execute_case(
                        setup, case_id=bootstrap.id, decision="approve"
                    ).state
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
                    select(PlatformSecurityOperator)
                    .order_by(PlatformSecurityOperator.user_id, PlatformSecurityOperator.generation)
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
                assert setup.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all() == []

                provider.current_user_id = approver_id
                with pytest.raises(SecurityAdministrationError) as error:
                    approve_and_execute_case(
                        setup, case_id=case_id, decision="approve"
                    )
                assert error.value.code == "minimum_operators_required"
                setup.rollback()

        # Verify after rollback in a fresh session, independently of the
        # request/execution session identity map.
        with _operator_schema_connection(test_engine, schema) as verify_connection:
            with DbSession(verify_connection) as verify:
                after_episodes = verify.exec(
                    select(PlatformSecurityOperator)
                    .order_by(PlatformSecurityOperator.user_id, PlatformSecurityOperator.generation)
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
                    row.revoked_at is None and row.revoke_case_id is None
                    for row in after_episodes
                )
                for operator in after_episodes:
                    account = verify.get(User, operator.user_id)
                    assert account is not None and account.is_active
                    assert account.security_held_at is None
                    assert account.anonymized_at is None
                    assert account.auth_version == 1
                retained_case = verify.get(PlatformSecurityCase, case_id)
                assert retained_case is not None and retained_case.state == "pending"
                assert verify.exec(
                    select(PlatformSecurityApproval).where(
                        PlatformSecurityApproval.case_id == case_id
                    )
                ).all() == []
                after_events = verify.exec(
                    select(PlatformSecurityEvent)
                    .where(PlatformSecurityEvent.case_id == case_id)
                    .order_by(PlatformSecurityEvent.id)
                ).all()
                assert [
                    (row.id, row.event_type, row.case_id) for row in after_events
                ] == before_event_state
                assert {row.event_type for row in after_events} == {
                    "operator.revocation.requested"
                }
