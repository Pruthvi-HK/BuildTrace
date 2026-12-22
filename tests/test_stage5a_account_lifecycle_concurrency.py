import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlmodel import Session, select

from alembic import command
from backend.app import account_lifecycle, account_security
from backend.app.account_lifecycle import (
    AccountSecurityRejected,
    anonymize_account,
    change_password,
    deactivate_account,
    lease_cleanup_operation,
    process_cleanup_operation,
    redeem_reactivation,
    request_reactivation,
)
from backend.app.account_security import get_or_create_email_identity, request_account_token
from backend.app.email_delivery import decrypt_delivery
from backend.app.models import (
    AccountLifecycleOperation,
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityEvent,
    EmailIdentityGeneration,
    EmailVerificationState,
    Membership,
    PlatformSecurityOperator,
    Project,
    ProjectRole,
    SecurityEmailOutbox,
    User,
)
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password


def _user(session: Session) -> User:
    from datetime import UTC, datetime

    user = User(
        email=f"lifecycle-race-{uuid4()}@example.edu",
        password_hash=hash_password("lifecycle-race-old-password"),
        is_active=True,
        auth_version=1,
        membership_epoch=1,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    get_or_create_email_identity(session, user.email)
    session.commit()
    return user


def _observe_wait(engine, blocker_pid: int, waiter_pid: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            waiting = observer.execute(
                text("SELECT :blocker = ANY(pg_blocking_pids(:waiter))"),
                {"blocker": blocker_pid, "waiter": waiter_pid},
            ).scalar_one()
        if waiting:
            return
        time.sleep(0.02)
    with engine.connect() as observer:
        activity = observer.execute(
            text(
                "SELECT pid, state, wait_event_type, wait_event, pg_blocking_pids(pid) "
                ", query "
                "FROM pg_stat_activity WHERE pid IN (:blocker,:waiter) ORDER BY pid"
            ),
            {"blocker": blocker_pid, "waiter": waiter_pid},
        ).all()
    raise AssertionError(
        f"lifecycle/recovery serialization wait was not observed; pids={activity!r}"
    )


def _reactivation_token(session, user):
    assert request_reactivation(session, user.email)
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
        )
    ).one()
    delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    return token, decrypt_delivery(session, delivery, token).token


@contextmanager
def _operator_lifecycle_schema(engine):
    schema = f"stage5a_lifecycle_operator_{uuid4().hex}"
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
def _operator_connection(engine, schema):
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


def _seed_operator_governance(engine, schema, provider, operator_ids, target_id):
    from test_stage5a_security_operators import DbSession
    from test_stage5a_security_operators import _verified_user as operator_user

    from backend.app.security_admin import approve_and_execute_case, create_bootstrap_case

    with _operator_connection(engine, schema) as connection:
        with DbSession(connection) as setup:
            accounts = [operator_user(user_id) for user_id in operator_ids]
            target = User(
                id=target_id,
                email=f"lifecycle-target-{target_id}@example.edu",
                password_hash=hash_password("lifecycle-race-old-password"),
                is_active=True,
                auth_version=1,
                membership_epoch=1,
                email_verification_state=EmailVerificationState.VERIFIED,
                email_verified_at=datetime.now(UTC),
            )
            setup.add_all([*accounts, target])
            setup.commit()
            get_or_create_email_identity(setup, target.email)
            setup.commit()
            provider.current_user_id = operator_ids[0]
            case = create_bootstrap_case(
                setup,
                first_target_user_id=operator_ids[0],
                second_target_user_id=operator_ids[1],
                idempotency_key=uuid4(),
            )
            provider.current_user_id = operator_ids[1]
            approve_and_execute_case(setup, case_id=case.id, decision="approve")
            setup.commit()
            rows = setup.exec(
                select(PlatformSecurityOperator).where(
                    PlatformSecurityOperator.revoked_at.is_(None)
                )
            ).all()
            provider.operator_bindings = {row.user_id: (row.id, row.generation) for row in rows}
            return


def test_bootstrap_case_uses_database_time_when_application_clock_is_ahead(
    test_engine, monkeypatch
):
    from test_stage5a_security_operators import _ThreadBoundHostAuthenticator

    from backend.app import admin_auth, security_admin

    class ApplicationClockAhead(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=25)

    monkeypatch.setattr(security_admin, "datetime", ApplicationClockAhead)
    operator_ids, target_id = (uuid4(), uuid4()), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (*operator_ids, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
    with _operator_lifecycle_schema(test_engine) as schema:
        _seed_operator_governance(test_engine, schema, provider, operator_ids, target_id)
        with _operator_connection(test_engine, schema) as connection:
            rows = connection.execute(
                text("SELECT created_at, resolved_at FROM platform_security_cases")
            ).all()
        assert len(rows) == 1
        assert rows[0].resolved_at >= rows[0].created_at


@pytest.mark.parametrize("transition", ["deactivation", "anonymization"])
@pytest.mark.parametrize("ordering", ["operator_first", "lifecycle_first"])
def test_lifecycle_transition_serializes_with_governed_operator_provisioning(
    test_engine, monkeypatch, transition, ordering
):
    from test_stage5a_security_operators import (
        DbSession,
        _ThreadBoundHostAuthenticator,
    )

    from backend.app import admin_auth
    from backend.app.account_lifecycle import LifecycleConflict
    from backend.app.security_admin import (
        SecurityAdministrationError,
        approve_and_execute_case,
        request_operator_provision,
    )

    operator_ids, target_id = (uuid4(), uuid4()), uuid4()
    provider = _ThreadBoundHostAuthenticator(
        {uid: (uuid4(), uuid4(), uuid4()) for uid in (*operator_ids, target_id)}
    )
    monkeypatch.setattr(admin_auth, "_host_authenticator", provider)

    with _operator_lifecycle_schema(test_engine) as schema:
        _seed_operator_governance(test_engine, schema, provider, operator_ids, target_id)

        def provision(connection):
            with DbSession(connection) as request:
                provider.current_user_id = operator_ids[0]
                try:
                    case = request_operator_provision(
                        request, target_user_id=target_id, idempotency_key=uuid4()
                    )
                    request.commit()
                    return ("pending", case.id)
                except SecurityAdministrationError as exc:
                    request.rollback()
                    return ("denied", exc.code)

        def transition_call(request):
            principal = AuthenticatedPrincipal(user_id=target_id, auth_version=1)
            operation = deactivate_account if transition == "deactivation" else anonymize_account
            return operation(
                request,
                principal,
                current_password="lifecycle-race-old-password",
            )

        if ordering == "operator_first":
            with _operator_connection(test_engine, schema) as conn:
                status, case_id = provision(conn)
                assert status == "pending"
                with DbSession(conn) as approval:
                    provider.current_user_id = operator_ids[1]
                    assert (
                        approve_and_execute_case(
                            approval, case_id=case_id, decision="approve"
                        ).state
                        == "completed"
                    )
                    approval.commit()
                with DbSession(conn) as lifecycle:
                    with pytest.raises(LifecycleConflict, match="operator_governance_required"):
                        transition_call(lifecycle)
                current = conn.execute(
                    text(
                        "SELECT is_active, auth_version, membership_epoch "
                        "FROM users WHERE id=:id"
                    ),
                    {"id": target_id},
                ).one()
                assert current == (True, 1, 1)
                assert conn.execute(
                    text("SELECT count(*) FROM platform_security_operators "
                         "WHERE user_id=:id AND revoked_at IS NULL"),
                    {"id": target_id},
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM account_lifecycle_operations WHERE user_id=:id"),
                    {"id": target_id},
                ).scalar_one() == 0
        else:
            ready, release = Event(), Event()
            lifecycle_pid: list[int] = []
            original_lock = account_lifecycle._locked_account

            def hold_lifecycle_account(request, principal):
                lifecycle_pid.append(
                    request.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                row = original_lock(request, principal)
                ready.set()
                assert release.wait(5), "lifecycle account lock was not released"
                return row

            monkeypatch.setattr(account_lifecycle, "_locked_account", hold_lifecycle_account)
            executor = ThreadPoolExecutor(max_workers=2)
            lifecycle_future = provision_future = None
            lifecycle_connection = test_engine.connect()
            lifecycle_connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            lifecycle_connection.commit()
            worker_connection = test_engine.connect()
            worker_connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            worker_connection.commit()
            operator_pid = worker_connection.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()
            worker_connection.commit()
            try:
                def lifecycle_worker():
                    with Session(lifecycle_connection) as request:
                        return transition_call(request)

                lifecycle_future = executor.submit(lifecycle_worker)
                assert ready.wait(5), "lifecycle did not lock the target account"
                provision_future = executor.submit(provision, worker_connection)
                _observe_wait(test_engine, lifecycle_pid[0], operator_pid)
                release.set()
                lifecycle_future.result(timeout=8)
                assert provision_future.result(timeout=8) == ("denied", "account_ineligible")
            finally:
                release.set()
                executor.shutdown(wait=True, cancel_futures=True)
                worker_connection.rollback()
                worker_connection.exec_driver_sql("RESET search_path")
                worker_connection.commit()
                worker_connection.close()
                lifecycle_connection.rollback()
                lifecycle_connection.exec_driver_sql("RESET search_path")
                lifecycle_connection.commit()
                lifecycle_connection.close()

            with _operator_connection(test_engine, schema) as verify:
                account = verify.execute(
                    text(
                        "SELECT is_active, auth_version, membership_epoch "
                        "FROM users WHERE id=:id"
                    ),
                    {"id": target_id},
                ).one()
                assert account == (False, 2, 2)
                assert verify.execute(
                    text("SELECT count(*) FROM platform_security_operators "
                         "WHERE user_id=:id AND revoked_at IS NULL"),
                    {"id": target_id},
                ).scalar_one() == 0
                assert verify.execute(
                    text("SELECT count(*) FROM platform_security_cases "
                         "WHERE operation_type='provision_operator' "
                         "AND id IN (SELECT case_id FROM platform_security_case_targets "
                         "WHERE target_user_id=:id)"),
                    {"id": target_id},
                ).scalar_one() == 0
                event_type = (
                    "account.deactivated" if transition == "deactivation"
                    else "account.anonymized"
                )
                assert verify.execute(
                    text("SELECT count(*) FROM account_security_events "
                         "WHERE subject_user_id=:id AND event_type=:event"),
                    {"id": target_id, "event": event_type},
                ).scalar_one() == 1


def test_concurrent_reactivation_redemption_consumes_token_once(
    test_engine, session, monkeypatch
):
    user = _user(session)
    lifecycle_operation_id = deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=user.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    session.expire_all()
    deactivated = session.get(User, user.id)
    token, raw_token = _reactivation_token(session, deactivated)

    first_locked, release = Event(), Event()
    original = account_lifecycle._locked_token_and_user

    def hold_first_redemption(request, raw, purpose, intended_email=None):
        result = original(request, raw, purpose, intended_email)
        if not first_locked.is_set():
            first_locked.set()
            assert release.wait(8), "first reactivation did not release its token lock"
        return result

    monkeypatch.setattr(account_lifecycle, "_locked_token_and_user", hold_first_redemption)

    first_connection = test_engine.connect()
    second_connection = test_engine.connect()
    first_pid = first_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    second_pid = second_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    first_connection.commit()
    second_connection.commit()

    def redeem(connection, password):
        with Session(connection) as request:
            return redeem_reactivation(request, raw_token=raw_token, new_password=password)

    executor = ThreadPoolExecutor(max_workers=2)
    first = second = None
    try:
        first = executor.submit(redeem, first_connection, "reactivation-winner-password")
        assert first_locked.wait(5), "first redemption did not acquire authoritative locks"
        second = executor.submit(redeem, second_connection, "reactivation-loser-password")
        _observe_wait(test_engine, first_pid, second_pid)
        release.set()
        first.result(timeout=8)
        with pytest.raises(AccountSecurityRejected):
            second.result(timeout=8)
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
        for connection in (first_connection, second_connection):
            connection.rollback()
            connection.close()

    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        consumed = verify.get(AccountRecoveryToken, token.id)
        assert current.is_active and current.deactivated_at is None
        assert current.auth_version == 3 and current.membership_epoch == 3
        assert verify_password("reactivation-winner-password", current.password_hash)
        assert not verify_password("reactivation-loser-password", current.password_hash)
        assert consumed.consumed_at is not None
        operations = verify.exec(
            select(AccountLifecycleOperation).where(
                AccountLifecycleOperation.id == lifecycle_operation_id
            )
        ).one()
        assert operations.state == "pending"
        events = verify.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == user.id,
                AccountSecurityEvent.event_type == "account.reactivated",
            )
        ).all()
        assert len(events) == 1


@pytest.mark.parametrize("first_operation", ["deactivation", "anonymization"])
def test_deactivation_and_anonymization_compete_on_account_generation(
    test_engine, session, monkeypatch, first_operation
):
    user = _user(session)
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=1)
    second_operation = (
        "anonymization" if first_operation == "deactivation" else "deactivation"
    )
    first_locked, release = Event(), Event()
    pids: list[int] = []
    original = account_lifecycle._locked_account

    def hold_first_transition(request, authenticated):
        pid = request.execute(text("SELECT pg_backend_pid()")).scalar_one()
        pids.append(pid)
        row = original(request, authenticated)
        if len(pids) == 1:
            first_locked.set()
            assert release.wait(5), "first lifecycle transition was not released"
        return row

    monkeypatch.setattr(account_lifecycle, "_locked_account", hold_first_transition)

    def perform(operation):
        with Session(test_engine) as request:
            if operation == "deactivation":
                return deactivate_account(
                    request,
                    principal,
                    current_password="lifecycle-race-old-password",
                )
            return anonymize_account(
                request,
                principal,
                current_password="lifecycle-race-old-password",
            )

    executor = ThreadPoolExecutor(max_workers=2)
    first = second = None
    try:
        first = executor.submit(perform, first_operation)
        assert first_locked.wait(5), "first transition did not acquire the account lock"
        second = executor.submit(perform, second_operation)
        deadline = time.monotonic() + 5
        while len(pids) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(pids) == 2, "second transition did not open its PostgreSQL session"
        _observe_wait(test_engine, pids[0], pids[1])
        release.set()
        first_id = first.result(timeout=8)
        with pytest.raises(AccountSecurityRejected):
            second.result(timeout=8)
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)

    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        lifecycle_rows = verify.exec(
            select(AccountLifecycleOperation).where(
                AccountLifecycleOperation.user_id == user.id
            )
        ).all()
        assert len(lifecycle_rows) == 1 and lifecycle_rows[0].id == first_id
        assert current.auth_version == 2 and current.membership_epoch == 2
        if first_operation == "deactivation":
            assert not current.is_active and current.deactivated_at is not None
            assert current.anonymized_at is None
            assert current.email == user.email
            expected_event = "account.deactivated"
        else:
            assert not current.is_active and current.anonymized_at is not None
            assert current.deactivated_at is not None
            assert current.email == f"anon+{user.id.hex}@accounts.invalid"
            expected_event = "account.anonymized"
        events = verify.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == user.id,
                AccountSecurityEvent.event_type.in_(
                    {"account.deactivated", "account.anonymized"}
                ),
            )
        ).all()
        assert [event.event_type for event in events] == [expected_event]


@pytest.mark.parametrize("first_operation", ["cleanup", "reactivation"])
def test_reactivation_serializes_with_obsolete_cleanup_without_losing_new_token(
    test_engine, session, monkeypatch, first_operation
):
    user = _user(session)
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=user.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    session.expire_all()
    deactivated = session.get(User, user.id)
    token, raw_token = _reactivation_token(session, deactivated)
    session.rollback()
    with Session(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None
    operation_id, fence = lease

    ready, release = Event(), Event()
    original_live_lock = account_lifecycle._lock_live_cleanup_operation
    original_token_lock = account_lifecycle._locked_token_and_user

    def pause_cleanup_after_generation_locks(request, op_id, lease_fence, now):
        valid = original_live_lock(request, op_id, lease_fence, now)
        if first_operation == "cleanup":
            ready.set()
            assert release.wait(8), "cleanup did not release generation locks"
        return valid

    def observe_reactivation_lock(request, raw, purpose, intended_email=None):
        result = original_token_lock(request, raw, purpose, intended_email)
        if first_operation == "reactivation":
            ready.set()
            assert release.wait(8), "reactivation did not release account/token locks"
        return result

    monkeypatch.setattr(
        account_lifecycle, "_lock_live_cleanup_operation", pause_cleanup_after_generation_locks
    )
    monkeypatch.setattr(account_lifecycle, "_locked_token_and_user", observe_reactivation_lock)

    cleanup_connection = test_engine.connect()
    redemption_connection = test_engine.connect()
    cleanup_pid = cleanup_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    redemption_pid = redemption_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    cleanup_connection.commit()
    redemption_connection.commit()

    def run_cleanup():
        with Session(cleanup_connection) as request:
            return process_cleanup_operation(request, operation_id, fence)

    def run_reactivation():
        with Session(redemption_connection) as request:
            return redeem_reactivation(
                request, raw_token=raw_token, new_password="cleanup-race-fresh-password"
            )

    executor = ThreadPoolExecutor(max_workers=2)
    cleanup_future = redemption_future = None
    try:
        if first_operation == "cleanup":
            cleanup_future = executor.submit(run_cleanup)
            if not ready.wait(5):
                detail = cleanup_future.exception(timeout=1)
                raise AssertionError(
                    f"cleanup did not acquire account/generation locks: {detail!r}"
                )
            redemption_future = executor.submit(run_reactivation)
            _observe_wait(test_engine, cleanup_pid, redemption_pid)
            release.set()
            assert cleanup_future.result(timeout=8) is True
            redemption_future.result(timeout=8)
        else:
            redemption_future = executor.submit(run_reactivation)
            assert ready.wait(5), "reactivation did not acquire account/token locks"
            cleanup_future = executor.submit(run_cleanup)
            _observe_wait(test_engine, redemption_pid, cleanup_pid)
            release.set()
            redemption_future.result(timeout=8)
            assert cleanup_future.result(timeout=8) is True
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
        for connection in (cleanup_connection, redemption_connection):
            connection.rollback()
            connection.close()

    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        current_token = verify.get(AccountRecoveryToken, token.id)
        delivery = verify.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert current.is_active and current.deactivated_at is None
        assert current.auth_version == 3 and current.membership_epoch == 3
        assert verify_password("cleanup-race-fresh-password", current.password_hash)
        assert current_token.consumed_at is not None and current_token.revoked_at is None
        assert delivery.state == "pending" and delivery.ciphertext is not None
        assert operation.state == "completed"


@pytest.mark.parametrize("ordering", ["membership_cleanup_first", "reactivation_first"])
def test_reactivation_serializes_with_membership_cleanup_phase(
    test_engine, session, monkeypatch, ordering
):
    from backend.app import services

    target, leader = _user(session), _user(session)
    project = Project(name=f"Reactivation cleanup phase {uuid4()}", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    obsolete = Membership(
        project_id=project.id,
        user_id=target.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=1,
    )
    session.add_all(
        [
            obsolete,
            Membership(
                project_id=project.id,
                user_id=leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=leader.membership_epoch,
            ),
        ]
    )
    session.commit()
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=target.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    with Session(test_engine) as token_session:
        token, raw_token = _reactivation_token(token_session, token_session.get(User, target.id))
        token_id = token.id
        token_session.rollback()
    with Session(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None
    operation_id, fence = lease

    ready, release = Event(), Event()
    cleanup_pid: list[int] = []
    reactivation_pid: list[int] = []
    live_lock_calls = 0
    original_live_lock = account_lifecycle._lock_live_cleanup_operation
    original_token_lock = account_lifecycle._locked_token_and_user
    original_set_deadlines = account_lifecycle._set_security_deadlines
    original_reactivation_deadlines = account_security._set_security_deadlines
    original_password_hash = account_lifecycle.hash_password
    reactivation_hash_ready = Event()

    def observe_reactivation_hash(password):
        result = original_password_hash(password)
        if ordering == "membership_cleanup_first":
            reactivation_hash_ready.set()
        return result

    def pause_membership_cleanup(request, op_id, lease_fence, now):
        nonlocal live_lock_calls
        valid = original_live_lock(request, op_id, lease_fence, now)
        live_lock_calls += 1
        if ordering == "membership_cleanup_first" and live_lock_calls == 2:
            cleanup_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
            ready.set()
            assert release.wait(8), "membership cleanup did not release project/account locks"
        return valid

    def pause_reactivation(request, raw, purpose, intended_email=None):
        result = original_token_lock(request, raw, purpose, intended_email)
        if ordering == "reactivation_first":
            reactivation_pid.append(
                request.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            ready.set()
            assert release.wait(8), "reactivation did not release account/token locks"
        return result

    def capture_cleanup_connection(request):
        result = original_set_deadlines(request)
        if not cleanup_pid:
            cleanup_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        return result

    def capture_reactivation_connection(request):
        result = original_reactivation_deadlines(request)
        if ordering == "membership_cleanup_first":
            reactivation_pid.append(
                request.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
        return result

    monkeypatch.setattr(account_lifecycle, "_lock_live_cleanup_operation", pause_membership_cleanup)
    monkeypatch.setattr(account_lifecycle, "_locked_token_and_user", pause_reactivation)
    monkeypatch.setattr(account_lifecycle, "hash_password", observe_reactivation_hash)
    monkeypatch.setattr(account_lifecycle, "_set_security_deadlines", capture_cleanup_connection)
    monkeypatch.setattr(
        account_security, "_set_security_deadlines", capture_reactivation_connection
    )

    def cleanup():
        with Session(test_engine) as request:
            return process_cleanup_operation(request, operation_id, fence)

    def reactivate():
        with Session(test_engine) as request:
            return redeem_reactivation(
                request, raw_token=raw_token, new_password="membership-phase-fresh-password"
            )

    executor = ThreadPoolExecutor(max_workers=2)
    cleanup_future = reactivation_future = None
    try:
        if ordering == "membership_cleanup_first":
            cleanup_future = executor.submit(cleanup)
            assert ready.wait(5), "cleanup did not reach locked membership cleanup phase"
            reactivation_future = executor.submit(reactivate)
            assert reactivation_hash_ready.wait(5), "reactivation did not finish password hashing"
            while not reactivation_pid:
                assert not reactivation_future.done(), "reactivation completed before lock release"
                time.sleep(0.01)
            _observe_wait(test_engine, cleanup_pid[-1], reactivation_pid[-1], timeout=0.5)
            release.set()
            assert cleanup_future.result(timeout=8) is True
            reactivation_future.result(timeout=8)
        else:
            reactivation_future = executor.submit(reactivate)
            assert ready.wait(5), (
                "reactivation did not acquire its authoritative token/account locks"
            )
            cleanup_future = executor.submit(cleanup)
            while not cleanup_pid:
                assert not cleanup_future.done(), (
                    "cleanup completed before reactivation lock release"
                )
                time.sleep(0.01)
            _observe_wait(test_engine, reactivation_pid[-1], cleanup_pid[0], timeout=1.0)
            release.set()
            reactivation_future.result(timeout=8)
            assert cleanup_future.result(timeout=8) is True
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)

    with Session(test_engine) as verify:
        current = verify.get(User, target.id)
        old_episode = verify.get(Membership, obsolete.id)
        persisted_token = verify.get(AccountRecoveryToken, token_id)
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert current.is_active and current.deactivated_at is None
        assert current.auth_version == 3 and current.membership_epoch == 3
        assert verify_password("membership-phase-fresh-password", current.password_hash)
        assert persisted_token.consumed_at is not None and persisted_token.revoked_at is None
        assert old_episode.left_at is not None and old_episode.user_membership_epoch == 1
        assert operation.state == "completed"
        assert len(verify.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == target.id,
                AccountSecurityEvent.event_type == "account.reactivated",
            )
        ).all()) == 1
        request = Session(test_engine)
        try:
            request.info["authenticated_principal"] = AuthenticatedPrincipal(
                user_id=leader.id, auth_version=leader.auth_version
            )
            current_episode = services.add_project_member(
                request, leader.id, project.id, target.id, ProjectRole.STUDENT
            )
            assert current_episode.user_membership_epoch == 3
        finally:
            request.close()
    with Session(test_engine) as verify:
        episodes = verify.exec(
            select(Membership).where(
                Membership.project_id == project.id, Membership.user_id == target.id
            ).order_by(Membership.id)
        ).all()
        assert len(episodes) == 2
        obsolete_after = next(row for row in episodes if row.id == obsolete.id)
        current_episode = next(row for row in episodes if row.id != obsolete.id)
        assert obsolete_after.left_at is not None and obsolete_after.user_membership_epoch == 1
        assert current_episode.left_at is None and current_episode.user_membership_epoch == 3


@pytest.mark.parametrize("ordering", ["membership_first", "reactivation_first"])
def test_reactivation_serializes_with_new_membership_grant(
    test_engine, session, monkeypatch, ordering
):
    from backend.app import services
    from backend.app.services import NotFoundError

    target, leader = _user(session), _user(session)
    project = Project(name=f"Reactivation grant {uuid4()}", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=leader.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=leader.membership_epoch,
        )
    )
    session.commit()
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=target.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    session.expire_all()
    deactivated = session.get(User, target.id)
    token, raw_token = _reactivation_token(session, deactivated)
    session.rollback()

    def grant(request):
        request.info["authenticated_principal"] = AuthenticatedPrincipal(
            user_id=leader.id, auth_version=leader.auth_version
        )
        return services.add_project_member(
            request, leader.id, project.id, target.id, ProjectRole.STUDENT
        )

    if ordering == "membership_first":
        with Session(test_engine) as request:
            with pytest.raises(NotFoundError):
                grant(request)
            request.rollback()
        with Session(test_engine) as request:
            redeem_reactivation(
                request, raw_token=raw_token, new_password="membership-race-password"
            )
        with Session(test_engine) as verify:
            assert verify.exec(
                select(Membership).where(Membership.project_id == project.id,
                                         Membership.user_id == target.id)
            ).all() == []
            current = verify.get(User, target.id)
            assert current.is_active and current.membership_epoch == 3
    else:
        ready, release = Event(), Event()
        original_token_lock = account_lifecycle._locked_token_and_user
        original_account_locks = services.lock_accounts

        def hold_reactivation(request, raw, purpose, intended_email=None):
            result = original_token_lock(request, raw, purpose, intended_email)
            ready.set()
            assert release.wait(8), "reactivation did not release account lock"
            return result

        def observe_grant_lock(request, account_ids):
            return original_account_locks(request, account_ids)

        monkeypatch.setattr(account_lifecycle, "_locked_token_and_user", hold_reactivation)
        monkeypatch.setattr(services, "lock_accounts", observe_grant_lock)

        reactivation_connection = test_engine.connect()
        grant_connection = test_engine.connect()
        blocker_pid = reactivation_connection.execute(
            text("SELECT pg_backend_pid()")
        ).scalar_one()
        waiter_pid = grant_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        reactivation_connection.commit()
        grant_connection.commit()

        def reactivate():
            with Session(reactivation_connection) as request:
                return redeem_reactivation(
                    request, raw_token=raw_token, new_password="membership-race-password"
                )

        def grant_after_reactivation():
            with Session(grant_connection) as request:
                return grant(request)

        executor = ThreadPoolExecutor(max_workers=2)
        reactivation_future = grant_future = None
        try:
            reactivation_future = executor.submit(reactivate)
            assert ready.wait(5), "reactivation did not acquire account/token locks"
            grant_future = executor.submit(grant_after_reactivation)
            _observe_wait(test_engine, blocker_pid, waiter_pid)
            release.set()
            reactivation_future.result(timeout=8)
            grant_future.result(timeout=8)
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            for connection in (reactivation_connection, grant_connection):
                connection.rollback()
                connection.close()

        with Session(test_engine) as verify:
            current = verify.get(User, target.id)
            membership = verify.exec(
                select(Membership).where(
                    Membership.project_id == project.id,
                    Membership.user_id == target.id,
                    Membership.left_at.is_(None),
                )
            ).one()
            assert current.is_active and current.membership_epoch == 3
            assert membership.user_membership_epoch == current.membership_epoch
            assert verify.get(AccountRecoveryToken, token.id).consumed_at is not None


@pytest.mark.parametrize("ordering", ["registration_first", "anonymization_first"])
def test_anonymization_serializes_with_old_address_registration_and_reuse(
    test_engine, session, monkeypatch, ordering
):
    from backend.app import services
    from backend.app.account_security import redeem_recovery_or_claim, request_account_token
    from backend.app.services import DuplicateEmailError

    user = _user(session)
    old_email = user.email
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=1)
    assert request_account_token(
        session, old_email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    old_token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    ).one()
    old_delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == old_token.id)
    ).one()
    old_raw_token = decrypt_delivery(session, old_delivery, old_token).token
    session.rollback()

    ready, release = Event(), Event()
    registration_pid: list[int] = []
    anonymization_pid: list[int] = []
    original_identity = account_security.get_or_create_email_identity
    original_account_lock = account_lifecycle._locked_account

    def hold_identity(request, email):
        row = original_identity(request, email)
        if ordering == "registration_first" and email == old_email:
            registration_pid.append(
                request.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            ready.set()
            assert release.wait(8), "registration did not release the identity lock"
        return row

    def observe_or_hold_account(request, current_principal):
        anonymization_pid.append(
            request.execute(text("SELECT pg_backend_pid()")).scalar_one()
        )
        row = original_account_lock(request, current_principal)
        if ordering == "anonymization_first":
            ready.set()
            assert release.wait(8), "anonymization did not release the account lock"
        return row

    monkeypatch.setattr(account_security, "get_or_create_email_identity", hold_identity)
    monkeypatch.setattr(account_lifecycle, "_locked_account", observe_or_hold_account)

    def register():
        with Session(test_engine) as request:
            try:
                result = services.register_user(
                    request, old_email, hash_password("replacement-account-password")
                )
                return ("created", result.id)
            except DuplicateEmailError:
                request.rollback()
                return ("duplicate", None)

    def anonymize():
        with Session(test_engine) as request:
            return anonymize_account(
                request, principal, current_password="lifecycle-race-old-password"
            )

    executor = ThreadPoolExecutor(max_workers=2)
    registration_future = anonymization_future = None
    try:
        if ordering == "registration_first":
            registration_future = executor.submit(register)
            assert ready.wait(5), "registration did not acquire the canonical identity lock"
            anonymization_future = executor.submit(anonymize)
            deadline = time.monotonic() + 5
            while not anonymization_pid and time.monotonic() < deadline:
                time.sleep(0.02)
            assert anonymization_pid, "anonymization did not open its PostgreSQL session"
            _observe_wait(test_engine, registration_pid[0], anonymization_pid[0])
            release.set()
            assert registration_future.result(timeout=8) == ("duplicate", None)
            anonymization_future.result(timeout=8)
        else:
            anonymization_future = executor.submit(anonymize)
            assert ready.wait(5), "anonymization did not acquire the account lock"
            registration_future = executor.submit(register)
            assert registration_future.result(timeout=8) == ("duplicate", None)
            release.set()
            anonymization_future.result(timeout=8)
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)

    with Session(test_engine) as verify:
        original = verify.get(User, user.id)
        identity = verify.exec(
            select(EmailIdentityGeneration).where(
                EmailIdentityGeneration.key_version == 1,
                EmailIdentityGeneration.identifier_digest
                == account_security.email_identity_digest(
                    old_email,
                    account_security._configured_hmac_key(
                        "account_identity_hmac_key", "account_identity_hmac_key_version"
                    )[1],
                ),
            )
        ).one()
        assert original.anonymized_at is not None
        assert original.email == f"anon+{user.id.hex}@accounts.invalid"
        assert identity.generation == 2
        replacement = services.register_user(
            verify, old_email, hash_password("replacement-account-password")
        )
        assert replacement.id != user.id
        replacement_id = replacement.id
        replacement_token = verify.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == replacement_id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        assert replacement_token.email_identity_id == identity.id
        assert replacement_token.recipient_generation == identity.generation
        verify.rollback()
    with Session(test_engine) as verify:
        replacement = verify.get(User, replacement_id)
        with pytest.raises(AccountSecurityRejected):
            redeem_recovery_or_claim(
                verify,
                raw_token=old_raw_token,
                new_password="old-address-stolen-password",
                purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            )
        verify.rollback()
        assert verify.get(User, replacement_id).email == old_email


def test_anonymization_first_blocks_registration_then_reuses_old_address_concurrently(
    test_engine, session
):
    from sqlalchemy import event

    from backend.app.account_security import redeem_recovery_or_claim, request_account_token
    from backend.app.services import register_user

    user = _user(session)
    old_email = user.email
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=1)
    project_leader = _user(session)
    historical_project = Project(
        name=f"Anonymized history {uuid4()}", created_by_user_id=project_leader.id
    )
    session.add(historical_project)
    session.flush()
    historical_membership = Membership(
        project_id=historical_project.id,
        user_id=user.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=1,
        left_at=datetime.now(UTC) - timedelta(days=1),
    )
    session.add_all(
        [
            historical_membership,
            Membership(
                project_id=historical_project.id,
                user_id=project_leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=1,
            ),
        ]
    )
    assert request_account_token(
        session, old_email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    old_token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    ).one()
    old_delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == old_token.id)
    ).one()
    old_raw_token = decrypt_delivery(session, old_delivery, old_token).token
    session.commit()

    identity_locked, registration_started, release = Event(), Event(), Event()
    anonymization_pid: list[int] = []
    registration_pid: list[int] = []

    def pause_after_identity_lock(connection, cursor, statement, parameters, context, executemany):
        lowered = statement.lower()
        if "email_identity_generations" not in lowered or "for update" not in lowered:
            return
        application_name = connection.exec_driver_sql(
            "SELECT current_setting('application_name')"
        ).scalar_one()
        if application_name != "phase25-anonymize-first":
            return
        anonymization_pid.append(
            connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        )
        identity_locked.set()
        assert release.wait(8), "anonymization did not release the old-address identity lock"

    event.listen(test_engine, "after_cursor_execute", pause_after_identity_lock)

    def anonymize():
        with test_engine.connect() as connection, Session(bind=connection) as request:
            request.execute(text("SET application_name = 'phase25-anonymize-first'"))
            request.commit()
            return anonymize_account(
                request, principal, current_password="lifecycle-race-old-password"
            )

    def register():
        with Session(test_engine) as request:
            registration_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
            registration_started.set()
            return register_user(
                request, old_email, hash_password("replacement-account-password")
            ).id

    executor = ThreadPoolExecutor(max_workers=2)
    anonymization_future = registration_future = None
    try:
        anonymization_future = executor.submit(anonymize)
        assert identity_locked.wait(5), "anonymization did not acquire the email identity lock"
        registration_future = executor.submit(register)
        assert registration_started.wait(5), "registration did not open its PostgreSQL session"
        _observe_wait(test_engine, anonymization_pid[0], registration_pid[0])
        release.set()
        operation_id = anonymization_future.result(timeout=8)
        replacement_id = registration_future.result(timeout=8)
    finally:
        release.set()
        event.remove(test_engine, "after_cursor_execute", pause_after_identity_lock)
        executor.shutdown(wait=True, cancel_futures=True)

    with Session(test_engine) as verify:
        original = verify.get(User, user.id)
        replacement = verify.get(User, replacement_id)
        assert original.id == user.id and original.anonymized_at is not None
        assert original.email == f"anon+{user.id.hex}@accounts.invalid"
        assert replacement.id != original.id and replacement.email == old_email
        assert replacement.email_verification_state == EmailVerificationState.PENDING_CLAIM
        identity = verify.exec(
            select(EmailIdentityGeneration).where(
                EmailIdentityGeneration.key_version == 1,
                EmailIdentityGeneration.identifier_digest
                == account_security.email_identity_digest(
                    old_email,
                    account_security._configured_hmac_key(
                        "account_identity_hmac_key", "account_identity_hmac_key_version"
                    )[1],
                ),
            )
        ).one()
        assert identity.generation == 2
        new_token = verify.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == replacement.id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        new_delivery = verify.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == new_token.id)
        ).one()
        assert new_token.email_identity_id == identity.id
        assert new_token.recipient_generation == identity.generation
        assert new_token.issued_auth_version == replacement.auth_version
        assert new_token.revoked_at is None and new_token.consumed_at is None
        new_raw_token = decrypt_delivery(verify, new_delivery, new_token).token
        assert verify.get(Membership, historical_membership.id).user_id == original.id
        assert verify.exec(
            select(Membership).where(Membership.user_id == replacement.id)
        ).all() == []
        stale_old_token = verify.get(AccountRecoveryToken, old_token.id)
        assert stale_old_token.issued_auth_version != original.auth_version
        assert stale_old_token.recipient_generation != identity.generation
        assert verify.get(AccountLifecycleOperation, operation_id).state == "pending"
        with pytest.raises(AccountSecurityRejected):
            redeem_recovery_or_claim(
                verify,
                raw_token=old_raw_token,
                new_password="old-token-cannot-cross-accounts",
                purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            )
        verify.rollback()
    with Session(test_engine) as verify:
        from backend.app.account_security import _locked_token_and_user

        _, _, bound = _locked_token_and_user(
            verify, new_raw_token, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
        )
        assert bound.user_id == replacement_id
        verify.rollback()


@pytest.mark.parametrize("ordering", ["cleanup_first", "grant_first"])
def test_cleanup_serializes_with_new_membership_in_another_project(
    test_engine, session, monkeypatch, ordering
):
    from backend.app import services

    target, old_leader, new_leader = _user(session), _user(session), _user(session)
    old_project = Project(name=f"Old membership {uuid4()}", created_by_user_id=old_leader.id)
    new_project = Project(name=f"New membership {uuid4()}", created_by_user_id=new_leader.id)
    session.add_all([old_project, new_project])
    session.flush()
    old_membership = Membership(
        project_id=old_project.id,
        user_id=target.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=target.membership_epoch,
    )
    session.add_all(
        [
            old_membership,
            Membership(
                project_id=old_project.id,
                user_id=old_leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=old_leader.membership_epoch,
            ),
            Membership(
                project_id=new_project.id,
                user_id=new_leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=new_leader.membership_epoch,
            ),
        ]
    )
    session.commit()
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=target.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    session.expire_all()
    deactivated = session.get(User, target.id)
    _token, raw_token = _reactivation_token(session, deactivated)
    session.rollback()
    with Session(test_engine) as request:
        redeem_reactivation(
            request, raw_token=raw_token, new_password="membership-cleanup-password"
        )
    with Session(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None
    operation_id, fence = lease

    ready, release = Event(), Event()
    cleanup_connection = test_engine.connect()
    grant_connection = test_engine.connect()
    cleanup_pid = cleanup_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    grant_pid = grant_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    cleanup_connection.commit()
    grant_connection.commit()
    original_live_lock = account_lifecycle._lock_live_cleanup_operation
    original_account_locks = services.lock_accounts

    def pause_cleanup(request, op_id, lease_fence, now):
        result = original_live_lock(request, op_id, lease_fence, now)
        if ordering == "cleanup_first":
            ready.set()
            assert release.wait(8), "cleanup did not release project/account locks"
        return result

    def pause_grant(request, account_ids):
        rows = original_account_locks(request, account_ids)
        if target.id in account_ids and ordering == "grant_first":
            ready.set()
            assert release.wait(8), "membership grant did not release account locks"
        return rows

    monkeypatch.setattr(account_lifecycle, "_lock_live_cleanup_operation", pause_cleanup)
    monkeypatch.setattr(services, "lock_accounts", pause_grant)

    def cleanup():
        with Session(cleanup_connection) as request:
            return process_cleanup_operation(request, operation_id, fence)

    def grant():
        with Session(grant_connection) as request:
            request.info["authenticated_principal"] = AuthenticatedPrincipal(
                user_id=new_leader.id, auth_version=new_leader.auth_version
            )
            return services.add_project_member(
                request, new_leader.id, new_project.id, target.id, ProjectRole.STUDENT
            )

    executor = ThreadPoolExecutor(max_workers=2)
    cleanup_future = grant_future = None
    try:
        if ordering == "cleanup_first":
            cleanup_future = executor.submit(cleanup)
            assert ready.wait(5), "cleanup did not lock the old project and account"
            grant_future = executor.submit(grant)
            _observe_wait(test_engine, cleanup_pid, grant_pid)
            release.set()
        else:
            grant_future = executor.submit(grant)
            assert ready.wait(5), "grant did not lock the new project and target account"
            cleanup_future = executor.submit(cleanup)
            _observe_wait(test_engine, grant_pid, cleanup_pid)
            release.set()
        assert grant_future.result(timeout=8)
        if cleanup_future:
            assert cleanup_future.result(timeout=8) is True
        else:
            cleanup_future = executor.submit(cleanup)
            assert cleanup_future.result(timeout=8) is True
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
        for connection in (cleanup_connection, grant_connection):
            connection.rollback()
            connection.close()

    with Session(test_engine) as verify:
        current = verify.get(User, target.id)
        old_row = verify.get(Membership, old_membership.id)
        new_row = verify.exec(
            select(Membership).where(
                Membership.project_id == new_project.id,
                Membership.user_id == target.id,
                Membership.left_at.is_(None),
            )
        ).one()
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert current.is_active and current.membership_epoch == 3
        assert old_row.left_at is not None and old_row.user_membership_epoch == 1
        assert new_row.user_membership_epoch == 3
        assert operation.state == "completed"


@pytest.mark.parametrize("ordering", ["cleanup_first", "grant_first"])
def test_cleanup_and_new_membership_grant_serialize_in_same_project(
    test_engine, session, monkeypatch, ordering
):
    from backend.app import services

    target, leader = _user(session), _user(session)
    project = Project(name=f"Same project cleanup {uuid4()}", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    obsolete = Membership(
        project_id=project.id,
        user_id=target.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=1,
    )
    session.add_all(
        [
            obsolete,
            Membership(
                project_id=project.id,
                user_id=leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=leader.membership_epoch,
            ),
        ]
    )
    session.commit()
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=target.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    with Session(test_engine) as redemption:
        _, raw_token = _reactivation_token(redemption, redemption.get(User, target.id))
        redeem_reactivation(
            redemption, raw_token=raw_token, new_password="same-project-reactivation-password"
        )
    with Session(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None
    operation_id, fence = lease

    ready, release = Event(), Event()
    cleanup_pid: list[int] = []
    grant_pid: list[int] = []
    live_lock_calls = 0
    original_live_lock = account_lifecycle._lock_live_cleanup_operation
    original_set_deadlines = account_lifecycle._set_security_deadlines
    original_account_locks = services.lock_accounts

    def pause_cleanup(request, op_id, lease_fence, now):
        nonlocal live_lock_calls
        result = original_live_lock(request, op_id, lease_fence, now)
        live_lock_calls += 1
        if ordering == "cleanup_first" and live_lock_calls == 2:
            cleanup_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
            ready.set()
            assert release.wait(8), "same-project cleanup did not release project/account locks"
        return result

    def pause_grant(request, account_ids):
        rows = original_account_locks(request, account_ids)
        if target.id in account_ids and ordering == "grant_first":
            ready.set()
            assert release.wait(8), "same-project grant did not release project/account locks"
        return rows

    def capture_cleanup_connection(request):
        result = original_set_deadlines(request)
        if not cleanup_pid:
            cleanup_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        return result

    monkeypatch.setattr(account_lifecycle, "_lock_live_cleanup_operation", pause_cleanup)
    monkeypatch.setattr(account_lifecycle, "_set_security_deadlines", capture_cleanup_connection)
    monkeypatch.setattr(services, "lock_accounts", pause_grant)

    def cleanup():
        with Session(test_engine) as request:
            return process_cleanup_operation(request, operation_id, fence)

    def grant():
        with Session(test_engine) as request:
            grant_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
            request.info["authenticated_principal"] = AuthenticatedPrincipal(
                user_id=leader.id, auth_version=leader.auth_version
            )
            return services.add_project_member(
                request, leader.id, project.id, target.id, ProjectRole.STUDENT
            )

    executor = ThreadPoolExecutor(max_workers=2)
    cleanup_future = grant_future = None
    try:
        if ordering == "cleanup_first":
            cleanup_future = executor.submit(cleanup)
            assert ready.wait(5), "cleanup did not reach the same-project membership phase"
            grant_future = executor.submit(grant)
            while not grant_pid:
                assert not grant_future.done(), "grant completed before the cleanup lock released"
                time.sleep(0.01)
            _observe_wait(test_engine, cleanup_pid[-1], grant_pid[0], timeout=1.5)
            release.set()
        else:
            grant_future = executor.submit(grant)
            assert ready.wait(5), "grant did not hold the same project and target account"
            cleanup_future = executor.submit(cleanup)
            while not cleanup_pid:
                assert not cleanup_future.done(), "cleanup completed before the grant lock released"
                time.sleep(0.01)
            _observe_wait(test_engine, grant_pid[0], cleanup_pid[-1], timeout=1.5)
            release.set()
        assert grant_future.result(timeout=8)
        assert cleanup_future.result(timeout=8) is True
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)

    with Session(test_engine) as verify:
        current = verify.get(User, target.id)
        history = verify.exec(
            select(Membership)
            .where(Membership.project_id == project.id, Membership.user_id == target.id)
            .order_by(Membership.id)
        ).all()
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert current.is_active and current.membership_epoch == 3
        assert len(history) == 2
        obsolete_after = next(row for row in history if row.id == obsolete.id)
        new_episode = next(row for row in history if row.id != obsolete.id)
        assert obsolete_after.left_at is not None
        assert obsolete_after.user_membership_epoch == 1
        assert new_episode.left_at is None and new_episode.user_membership_epoch == 3
        assert operation.state == "completed"
        assert verify.exec(
            select(Membership).where(
                Membership.project_id == project.id,
                Membership.role == ProjectRole.LEADER,
                Membership.left_at.is_(None),
            )
        ).one().user_id == leader.id


@pytest.mark.parametrize("ordering", ["cleanup_first", "issuance_first"])
def test_cleanup_cannot_revoke_or_clear_new_reactivation_delivery(
    test_engine, session, monkeypatch, ordering
):
    user = _user(session)
    deactivate_account(
        session,
        AuthenticatedPrincipal(user_id=user.id, auth_version=1),
        current_password="lifecycle-race-old-password",
    )
    session.rollback()
    with Session(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None
    operation_id, fence = lease

    ready, release = Event(), Event()
    original_live_lock = account_lifecycle._lock_live_cleanup_operation
    original_issue = account_lifecycle.issue_account_token

    def pause_cleanup(request, op_id, lease_fence, now):
        valid = original_live_lock(request, op_id, lease_fence, now)
        if ordering == "cleanup_first":
            ready.set()
            assert release.wait(8), "cleanup did not release account/token locks"
        return valid

    def pause_issuance(request, **kwargs):
        result = original_issue(request, **kwargs)
        if ordering == "issuance_first":
            ready.set()
            assert release.wait(8), "reactivation issuance did not release account lock"
        return result

    monkeypatch.setattr(account_lifecycle, "_lock_live_cleanup_operation", pause_cleanup)
    monkeypatch.setattr(account_lifecycle, "issue_account_token", pause_issuance)

    cleanup_connection = test_engine.connect()
    issuance_connection = test_engine.connect()
    cleanup_pid = cleanup_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    issuance_pid = issuance_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    cleanup_connection.commit()
    issuance_connection.commit()

    def cleanup():
        with Session(cleanup_connection) as request:
            return process_cleanup_operation(request, operation_id, fence)

    def issue():
        with Session(issuance_connection) as request:
            return request_reactivation(request, user.email)

    executor = ThreadPoolExecutor(max_workers=2)
    cleanup_future = issuance_future = None
    try:
        if ordering == "cleanup_first":
            cleanup_future = executor.submit(cleanup)
            assert ready.wait(5), "cleanup did not hold the account generation lock"
            issuance_future = executor.submit(issue)
            _observe_wait(test_engine, cleanup_pid, issuance_pid)
            release.set()
            assert cleanup_future.result(timeout=8) is True
            assert issuance_future.result(timeout=8) is True
        else:
            issuance_future = executor.submit(issue)
            assert ready.wait(5), "issuance did not hold the account lock"
            cleanup_future = executor.submit(cleanup)
            _observe_wait(test_engine, issuance_pid, cleanup_pid)
            release.set()
            assert issuance_future.result(timeout=8) is True
            assert cleanup_future.result(timeout=8) is True
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
        for connection in (cleanup_connection, issuance_connection):
            connection.rollback()
            connection.close()

    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        token = verify.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose
                == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
            )
        ).one()
        delivery = verify.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert current.auth_version == 2 and current.membership_epoch == 2
        assert token.issued_auth_version == current.auth_version
        assert token.recipient_generation == 1
        assert token.consumed_at is None and token.revoked_at is None
        assert delivery.state == "pending" and delivery.ciphertext is not None
        assert operation.state == "completed"
        raw_token = decrypt_delivery(verify, delivery, token).token
    with Session(test_engine) as redemption:
        redeem_reactivation(
            redemption, raw_token=raw_token, new_password="issued-after-cleanup-password"
        )
    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        assert current.is_active and current.auth_version == 3
        assert current.membership_epoch == 3
        assert verify_password("issued-after-cleanup-password", current.password_hash)


def test_concurrent_password_changes_consume_one_authenticated_generation(
    test_engine, session, monkeypatch
):
    user = _user(session)
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=1)
    first_connection = test_engine.connect()
    second_connection = test_engine.connect()
    first_pid = first_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    second_pid = second_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
    first_connection.commit()
    second_connection.commit()
    first_locked, release = Event(), Event()
    original_lock = account_lifecycle._locked_account

    def hold_first_password_change(request, authenticated):
        row = original_lock(request, authenticated)
        if not first_locked.is_set():
            first_locked.set()
            assert release.wait(8), "first password change did not release account lock"
        return row

    monkeypatch.setattr(account_lifecycle, "_locked_account", hold_first_password_change)

    def change(connection, password):
        with Session(connection) as request:
            return change_password(
                request,
                principal,
                current_password="lifecycle-race-old-password",
                new_password=password,
            )

    executor = ThreadPoolExecutor(max_workers=2)
    first = second = None
    try:
        first = executor.submit(change, first_connection, "first-password-wins-456")
        assert first_locked.wait(5), "first password change did not lock the account"
        second = executor.submit(change, second_connection, "second-password-loses-789")
        _observe_wait(test_engine, first_pid, second_pid)
        release.set()
        first.result(timeout=8)
        with pytest.raises(AccountSecurityRejected):
            second.result(timeout=8)
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
        for connection in (first_connection, second_connection):
            connection.rollback()
            connection.close()

    with Session(test_engine) as verify:
        current = verify.get(User, user.id)
        events = verify.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == user.id,
                AccountSecurityEvent.event_type == "account.password_changed",
            )
        ).all()
        assert current.auth_version == 2 and current.membership_epoch == 1
        assert verify_password("first-password-wins-456", current.password_hash)
        assert not verify_password("second-password-loses-789", current.password_hash)
        assert len(events) == 1


@pytest.mark.parametrize("transition", ["password", "deactivation", "anonymization"])
@pytest.mark.parametrize("proof", ["recovery", "email_change"])
@pytest.mark.parametrize("winner", ["transition", "proof"])
def test_lifecycle_transition_serializes_with_recovery_redemption(
    test_engine, session, monkeypatch, transition, proof, winner
):
    user = _user(session)
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=1)
    purpose = (
        AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
        if proof == "recovery"
        else AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION
    )
    if proof == "recovery":
        assert request_account_token(session, user.email, purpose)
    else:
        target_email = f"lifecycle-race-target-{uuid4()}@example.edu"
        assert account_security.request_email_change(
            session,
            principal,
            new_email=target_email,
            current_password="lifecycle-race-old-password",
        )
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == purpose,
        )
    ).one()
    delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, delivery, token).token

    ready, release = Event(), Event()
    transition_pid: list[int] = []
    recovery_pid: list[int] = []
    original_account_lock = account_lifecycle._locked_account
    original_token_lock = account_security._locked_token_and_user
    original_security_deadlines = account_security._set_security_deadlines

    def observed_account_lock(request, principal):
        transition_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        row = original_account_lock(request, principal)
        if winner == "transition":
            ready.set()
            assert release.wait(5), "transition lock holder was not released"
        return row

    def observed_token_lock(request, raw, purpose, intended_email=None):
        result = original_token_lock(request, raw, purpose, intended_email)
        if winner == "proof":
            ready.set()
            assert release.wait(5), "proof lock holder was not released"
        return result

    def tracked_security_deadlines(request):
        original_security_deadlines(request)
        recovery_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())

    monkeypatch.setattr(account_lifecycle, "_locked_account", observed_account_lock)
    monkeypatch.setattr(account_security, "_locked_token_and_user", observed_token_lock)
    monkeypatch.setattr(
        account_security, "_set_security_deadlines", tracked_security_deadlines
    )
    def change_lifecycle():
        with Session(test_engine) as request:
            if transition == "password":
                return change_password(
                    request,
                    principal,
                    current_password="lifecycle-race-old-password",
                    new_password="lifecycle-race-new-password",
                )
            if transition == "deactivation":
                return deactivate_account(
                    request,
                    principal,
                    current_password="lifecycle-race-old-password",
                )
            return anonymize_account(
                request,
                principal,
                current_password="lifecycle-race-old-password",
            )

    def redeem_proof():
        with Session(test_engine) as request:
            if proof == "recovery":
                return account_security.redeem_recovery_or_claim(
                    request,
                    raw_token=raw_token,
                    new_password="recovery-race-new-password",
                    purpose=purpose,
                )
            return account_security.confirm_email_change(
                request,
                principal,
                raw_token=raw_token,
                new_email=target_email,
            )

    executor = ThreadPoolExecutor(max_workers=2)
    transition_future = recovery_future = None
    try:
        if winner == "transition":
            transition_future = executor.submit(change_lifecycle)
        else:
            recovery_future = executor.submit(redeem_proof)
        assert ready.wait(5), f"{winner} did not establish its account lock"

        if winner == "transition":
            recovery_future = executor.submit(redeem_proof)
            blocker_pid, waiter_pid = transition_pid[0], recovery_pid
        else:
            transition_future = executor.submit(change_lifecycle)
            blocker_pid, waiter_pid = recovery_pid[0], transition_pid
        deadline = time.monotonic() + 5
        while not waiter_pid and time.monotonic() < deadline:
            time.sleep(0.02)
        assert waiter_pid, "competing operation did not open its PostgreSQL session"
        try:
            _observe_wait(test_engine, blocker_pid, waiter_pid[0])
        except AssertionError as wait_error:
            release.set()
            failures = []
            for future in (transition_future, recovery_future):
                try:
                    future.result(timeout=8)
                except BaseException as exc:
                    original = getattr(exc, "orig", None)
                    failures.append(
                        (type(exc).__name__, getattr(original, "sqlstate", None))
                    )
            raise AssertionError(
                f"{wait_error}; worker outcomes={failures!r}"
            ) from None
        release.set()

        if winner == "transition":
            transition_future.result(timeout=8)
            with pytest.raises(AccountSecurityRejected):
                recovery_future.result(timeout=8)
        else:
            recovery_future.result(timeout=8)
            with pytest.raises(AccountSecurityRejected):
                transition_future.result(timeout=8)

        with Session(test_engine) as verify:
            persisted = verify.get(User, user.id)
            persisted_token = verify.get(AccountRecoveryToken, token.id)
            events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user.id,
                    AccountSecurityEvent.event_type.in_(
                        {
                            "account.password_changed",
                            "account.deactivated",
                            "account.anonymized",
                            "account.recovery_completed",
                            "account.email_changed",
                        }
                    ),
                )
            ).all()
            assert persisted.auth_version == 2
            assert len(events) == 1
            if winner == "transition":
                assert persisted_token.consumed_at is None
                if transition == "password":
                    assert persisted_token.revoked_at is not None
                    assert persisted.is_active
                    assert verify_password("lifecycle-race-new-password", persisted.password_hash)
                    assert events[0].event_type == "account.password_changed"
                elif transition == "deactivation":
                    # Auth-version fencing makes the token unusable immediately;
                    # bounded cleanup performs physical revocation later.
                    assert persisted_token.revoked_at is None
                    assert not persisted.is_active
                    assert events[0].event_type == "account.deactivated"
                else:
                    # The auth and identity generations fence the token before cleanup.
                    assert persisted_token.revoked_at is None
                    assert persisted.anonymized_at is not None
                    assert events[0].event_type == "account.anonymized"
            else:
                assert persisted.is_active
                assert persisted_token.consumed_at is not None
                if proof == "recovery":
                    assert verify_password("recovery-race-new-password", persisted.password_hash)
                    assert events[0].event_type == "account.recovery_completed"
                else:
                    assert persisted.email == target_email
                    assert events[0].event_type == "account.email_changed"
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("operation", ["membership_grant", "leadership_transfer"])
@pytest.mark.parametrize("winner", ["deactivation", "project_operation"])
def test_deactivation_serializes_with_project_responsibility_writers(
    test_engine, session, monkeypatch, operation, winner
):
    from backend.app import services
    from backend.app.account_lifecycle import LifecycleConflict
    from backend.app.services import NotFoundError

    target, leader = _user(session), _user(session)
    project = Project(name=f"Lifecycle {operation}", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    rows = [
        Membership(
            project_id=project.id,
            user_id=leader.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=leader.membership_epoch,
        )
    ]
    if operation == "leadership_transfer":
        rows.append(
            Membership(
                project_id=project.id,
                user_id=target.id,
                role=ProjectRole.STUDENT,
                user_membership_epoch=target.membership_epoch,
            )
        )
    session.add_all(rows)
    session.commit()

    ready, release = Event(), Event()
    lifecycle_pid: list[int] = []
    service_pid: list[int] = []
    original_lifecycle_lock = account_lifecycle._locked_account
    original_service_lock = services.lock_accounts

    def hold_lifecycle_lock(request, principal):
        lifecycle_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        row = original_lifecycle_lock(request, principal)
        if winner == "deactivation":
            ready.set()
            assert release.wait(5), "lifecycle account lock was not released"
        return row

    def observe_service_lock(request, account_ids):
        if target.id in account_ids:
            service_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        rows_locked = original_service_lock(request, account_ids)
        if target.id in account_ids and winner == "project_operation":
            ready.set()
            assert release.wait(5), "project operation account lock was not released"
        return rows_locked

    monkeypatch.setattr(account_lifecycle, "_locked_account", hold_lifecycle_lock)
    monkeypatch.setattr(services, "lock_accounts", observe_service_lock)
    principal = AuthenticatedPrincipal(user_id=target.id, auth_version=1)
    leader_principal = AuthenticatedPrincipal(user_id=leader.id, auth_version=1)

    def deactivate():
        with Session(test_engine) as request:
            return deactivate_account(
                request, principal, current_password="lifecycle-race-old-password"
            )

    def project_operation_call():
        with Session(test_engine) as request:
            request.info["authenticated_principal"] = leader_principal
            if operation == "membership_grant":
                return services.add_project_member(
                    request, leader.id, project.id, target.id, ProjectRole.STUDENT
                )
            return services.transfer_project_leadership(
                request, leader.id, project.id, target.id
            )

    executor = ThreadPoolExecutor(max_workers=2)
    deactivation_future = project_future = None
    try:
        if winner == "deactivation":
            deactivation_future = executor.submit(deactivate)
        else:
            project_future = executor.submit(project_operation_call)
        assert ready.wait(5), f"{winner} did not acquire the relevant account lock"
        if winner == "deactivation":
            project_future = executor.submit(project_operation_call)
            blocker_pid, waiter_pid = lifecycle_pid[0], service_pid
        else:
            deactivation_future = executor.submit(deactivate)
            blocker_pid, waiter_pid = service_pid[0], lifecycle_pid
        deadline = time.monotonic() + 5
        while not waiter_pid and time.monotonic() < deadline:
            time.sleep(0.02)
        assert waiter_pid, "competing service did not open a PostgreSQL connection"
        _observe_wait(test_engine, blocker_pid, waiter_pid[0])
        release.set()

        if winner == "deactivation":
            deactivation_future.result(timeout=8)
            with pytest.raises(NotFoundError):
                project_future.result(timeout=8)
        else:
            project_future.result(timeout=8)
            if operation == "leadership_transfer":
                with pytest.raises(LifecycleConflict, match="account_responsibilities_unresolved"):
                    deactivation_future.result(timeout=8)
            else:
                deactivation_future.result(timeout=8)

        with Session(test_engine) as verify:
            persisted = verify.get(User, target.id)
            memberships = verify.exec(
                select(Membership).where(
                    Membership.project_id == project.id, Membership.user_id == target.id
                )
            ).all()
            if winner == "deactivation" or operation == "membership_grant":
                assert not persisted.is_active and persisted.auth_version == 2
            else:
                assert persisted.is_active and persisted.auth_version == 1
            if operation == "membership_grant":
                if winner == "deactivation":
                    assert memberships == []
                else:
                    assert len(memberships) == 1
                    assert memberships[0].user_membership_epoch == 1
                    assert memberships[0].user_membership_epoch != persisted.membership_epoch
            elif winner == "project_operation":
                assert any(
                    row.role == ProjectRole.LEADER and row.left_at is None
                    for row in memberships
                )
            else:
                assert not any(
                    row.role == ProjectRole.LEADER and row.left_at is None
                    for row in memberships
                )
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
