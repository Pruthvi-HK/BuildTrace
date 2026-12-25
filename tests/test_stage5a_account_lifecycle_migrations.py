import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, event, text
from sqlmodel import Session

from alembic import command


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_lifecycle_{uuid4().hex}"
    connection = engine.connect()
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.commit()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        yield connection, schema
    finally:
        try:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql("RESET lock_timeout")
            connection.exec_driver_sql("RESET statement_timeout")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()
        finally:
            connection.close()


def _config(connection):
    config = Config("alembic.ini")
    config.attributes["connection"] = connection
    return config


def _upgrade(connection, revision="0019_project_tenant_integrity"):
    command.upgrade(_config(connection), revision)
    connection.commit()


def _downgrade(connection, revision="0011_account_recovery"):
    command.downgrade(_config(connection), revision)
    connection.commit()


def _wait_blocked(
    engine, pid: int, relation_name: str, schema: str, timeout: float = 5.0, *, waiter_pid=None
):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            blocked = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks waiting "
                    "JOIN pg_class relation ON relation.oid=waiting.relation "
                    "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                    "WHERE NOT waiting.granted AND :pid=ANY(pg_blocking_pids(waiting.pid)) "
                    "AND namespace.nspname=:schema AND relation.relname=:relation "
                    "AND waiting.pid=COALESCE(:waiter, waiting.pid))"
                ),
                {"pid": pid, "schema": schema, "relation": relation_name, "waiter": waiter_pid},
            ).scalar_one()
        if blocked:
            return
        time.sleep(0.02)
    raise AssertionError(f"No PostgreSQL blocking observed on {schema}.{relation_name}")


def _revision(connection):
    return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def _seed_verified_user(session):
    from datetime import UTC, datetime

    from backend.app.account_security import get_or_create_email_identity
    from backend.app.models import EmailVerificationState, User
    from backend.app.security import hash_password

    user = User(
        email=f"lifecycle-migration-{uuid4()}@example.edu",
        password_hash=hash_password("migration-password-123"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
        is_active=True,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    get_or_create_email_identity(session, user.email)
    session.commit()
    return user


def test_0011_upgrade_adds_v3_cleanup_schema_and_keeps_protocol_prepared(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0011_account_recovery")
        _upgrade(connection, "0012_account_lifecycle")
        assert _revision(connection) == "0012_account_lifecycle"
        assert connection.execute(
            text(
                "SELECT schema_capability, state FROM security_protocol_state WHERE singleton_id=1"
            )
        ).one() == ("account_security_v3", "prepared")
        assert connection.execute(
            text("SELECT to_regclass('account_lifecycle_operations')")
        ).scalar_one() is not None
        definition = connection.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid='account_recovery_tokens'::regclass "
                "AND conname='ck_account_recovery_tokens_valid_purpose'"
            )
        ).scalar_one()
        assert "account_reactivation" in definition
        triggers = set(
            connection.execute(
                text(
                    "SELECT tgname FROM pg_trigger WHERE tgrelid="
                    "'account_lifecycle_operations'::regclass AND NOT tgisinternal"
                )
            ).scalars()
        )
        assert triggers == {
            "trg_account_lifecycle_operation_history",
            "trg_account_lifecycle_operation_no_truncate",
        }


def test_downgrade_refuses_completed_lifecycle_history_and_preserves_it(test_engine):
    from datetime import UTC, datetime

    with _isolated_schema(test_engine) as (connection, schema):
        _upgrade(connection)
        user_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,email_verified_at,created_at) VALUES "
                "(:id,:email,'hash',true,1,1,'verified',now(),now())"
            ),
            {"id": user_id, "email": f"downgrade-{user_id}@example.edu"},
        )
        now = datetime.now(UTC)
        connection.execute(
            text(
                "INSERT INTO account_lifecycle_operations "
                "(id,user_id,operation_type,state,source_auth_version,target_auth_version,"
                "source_membership_epoch,target_membership_epoch,created_at,updated_at,available_at,"
                "completed_at,attempt_count) VALUES (:id,:user,'deactivation','completed',1,2,1,2,"
                ":now,:now,:now,:now,1)"
            ),
            {"id": uuid4(), "user": user_id, "now": now},
        )
        connection.commit()
        with pytest.raises(RuntimeError, match="meaningful account lifecycle state"):
            _downgrade(connection)
        connection.rollback()
        assert _revision(connection) == "0019_project_tenant_integrity"
        assert connection.execute(
            text("SELECT count(*) FROM account_lifecycle_operations WHERE user_id=:id"),
            {"id": user_id},
        ).scalar_one() == 1
        assert connection.execute(
            text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
        ).scalar_one() == 1


def test_empty_downgrade_preserves_existing_account_and_returns_to_v2(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection)
        user_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,email_verified_at,created_at) VALUES "
                "(:id,:email,'hash',true,1,1,'verified',now(),now())"
            ),
            {"id": user_id, "email": f"preserved-{user_id}@example.edu"},
        )
        connection.commit()
        _downgrade(connection)
        assert _revision(connection) == "0011_account_recovery"
        assert connection.execute(
            text("SELECT schema_capability,state FROM security_protocol_state WHERE singleton_id=1")
        ).one() == ("account_security_v2", "prepared")
        assert connection.execute(
            text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
        ).scalar_one() == 1
        assert connection.execute(
            text("SELECT to_regclass('account_lifecycle_operations')")
        ).scalar_one() is None


def test_deactivation_writer_first_serializes_before_downgrade_and_refuses(test_engine):
    from backend.app.account_lifecycle import deactivate_account
    from backend.app.security import AuthenticatedPrincipal

    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup)
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        ready, release, downgrade_requested = Event(), Event(), Event()
        writer_pid: list[int] = []
        migration_pid: list[int] = []
        user_id: list[object] = []
        executor = ThreadPoolExecutor(max_workers=2)

        def deactivate():
            with Session(schema_engine) as session:
                user = _seed_verified_user(session)
                user_id.append(user.id)
                session.commit()
                writer_pid.append(
                    session.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )

                def pause_before_operation(_conn, _cursor, statement, _params, _context, _many):
                    if statement.startswith("INSERT INTO account_lifecycle_operations"):
                        ready.set()
                        if not release.wait(8):
                            raise TimeoutError("lifecycle writer release was not signalled")

                event.listen(schema_engine, "before_cursor_execute", pause_before_operation)
                try:
                    return deactivate_account(
                        session,
                        AuthenticatedPrincipal(user_id=user.id, auth_version=user.auth_version),
                        current_password="migration-password-123",
                    )
                finally:
                    event.remove(schema_engine, "before_cursor_execute", pause_before_operation)

        def downgrade():
            with schema_engine.connect() as connection:
                migration_pid.append(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                connection.commit()

                def observe(_conn, _cursor, statement, _params, _context, _many):
                    if statement.startswith(
                        "LOCK TABLE platform_security_governance, "
                        "security_protocol_state, projects,"
                    ):
                        downgrade_requested.set()

                event.listen(connection, "before_cursor_execute", observe)
                try:
                    with pytest.raises(RuntimeError, match="meaningful account lifecycle state"):
                        _downgrade(connection)
                    connection.rollback()
                finally:
                    event.remove(connection, "before_cursor_execute", observe)

        writer_future = executor.submit(deactivate)
        migration_future = None
        try:
            assert ready.wait(8), "deactivation did not reach its durable operation write"
            migration_future = executor.submit(downgrade)
            assert downgrade_requested.wait(5), "downgrade did not request the Phase 6 table locks"
            assert migration_pid[0] != writer_pid[0]
            _wait_blocked(
                schema_engine, writer_pid[0], "projects", schema, waiter_pid=migration_pid[0]
            )
            release.set()
            writer_future.result(timeout=12)
            migration_future.result(timeout=15)
            with Session(schema_engine) as verify:
                from backend.app.models import User

                user = verify.get(User, user_id[0])
                assert user is not None and not user.is_active and user.auth_version == 2
                assert (
                    verify.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                    == "0019_project_tenant_integrity"
                )
                assert verify.execute(
                    text("SELECT count(*) FROM account_lifecycle_operations WHERE user_id=:id"),
                    {"id": user_id[0]},
                ).scalar_one() == 1
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            schema_engine.dispose()


def test_downgrade_lock_first_blocks_lifecycle_service_then_fails_closed(test_engine):
    from backend.app.account_lifecycle import change_password
    from backend.app.account_security import AccountSecurityUnavailable
    from backend.app.security import AuthenticatedPrincipal

    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup)
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        with Session(schema_engine) as seed:
            user = _seed_verified_user(seed)
            user_id = user.id
        migration_locked, release = Event(), Event()
        migration_pid: list[int] = []
        executor = ThreadPoolExecutor(max_workers=2)

        def downgrade():
            with schema_engine.connect() as connection:
                migration_pid.append(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                connection.commit()

                def pause_after_lock(_conn, _cursor, statement, _params, _context, _many):
                    if statement.startswith("LOCK TABLE email_identity_generations"):
                        migration_locked.set()
                        if not release.wait(8):
                            raise TimeoutError("downgrade lock release was not signalled")

                event.listen(connection, "after_cursor_execute", pause_after_lock)
                try:
                    _downgrade(connection)
                finally:
                    event.remove(connection, "after_cursor_execute", pause_after_lock)

        migration_future = executor.submit(downgrade)
        writer_started = Event()
        writer_pid: list[int] = []

        def password_change():
            with Session(schema_engine) as session:
                writer_pid.append(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
                session.commit()
                writer_started.set()
                return change_password(
                    session,
                    AuthenticatedPrincipal(user_id=user_id, auth_version=1),
                    current_password="migration-password-123",
                    new_password="new-migration-password-123",
                )

        writer_future = None
        try:
            assert migration_locked.wait(8), "downgrade did not acquire its table locks"
            writer_future = executor.submit(password_change)
            assert writer_started.wait(5)
            _wait_blocked(
                schema_engine, migration_pid[0], "security_protocol_state", schema
            )
            release.set()
            migration_future.result(timeout=15)
            with pytest.raises(AccountSecurityUnavailable):
                writer_future.result(timeout=15)
            with Session(schema_engine) as verify:
                from backend.app.models import User

                persisted = verify.get(User, user_id)
                from backend.app.security import verify_password

                assert persisted.auth_version == 1
                assert verify_password("migration-password-123", persisted.password_hash)
                assert (
                    verify.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                    == "0011_account_recovery"
                )
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            schema_engine.dispose()
