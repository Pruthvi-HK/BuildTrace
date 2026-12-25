import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session, select

from alembic import command
from backend.app.account_security import AccountSecurityUnavailable, require_v2


def _wait_until_relation_blocked_by(
    engine, blocker_pid: int, schema: str, relation_name: str, timeout: float = 3.0,
    *, waiter_pid: int | None = None,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            blocked = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks waiting "
                    "JOIN pg_class relation ON relation.oid=waiting.relation "
                    "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                    "WHERE NOT waiting.granted AND :blocker_pid=ANY(pg_blocking_pids(waiting.pid)) "
                    "AND namespace.nspname=:schema AND relation.relname=:relation "
                    "AND waiting.pid=COALESCE(:waiter_pid, waiting.pid))"
                ),
                {
                    "blocker_pid": blocker_pid, "schema": schema, "relation": relation_name,
                    "waiter_pid": waiter_pid,
                },
            ).scalar_one()
        if blocked:
            return
        time.sleep(0.02)
    raise AssertionError(
        f"No PostgreSQL lock wait on {schema}.{relation_name} observed for backend {blocker_pid}"
    )


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_recovery_{uuid4().hex}"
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


def _revision(connection):
    return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def _seed_token_prerequisites(connection):
    user_id, identity_id = uuid4(), uuid4()
    connection.execute(
        text(
            "INSERT INTO users (id, email, password_hash, is_active, auth_version, "
            "membership_epoch, created_at, email_verification_state) "
            "VALUES (:id, :email, 'hash', true, 1, 1, now(), 'legacy_unverified')"
        ),
        {"id": user_id, "email": f"race-{user_id}@example.edu"},
    )
    connection.execute(
        text(
            "INSERT INTO email_identity_generations "
            "(id, identifier_digest, key_version, generation, created_at, updated_at) "
            "VALUES (:id, :digest, 1, 1, now(), now())"
        ),
        {"id": identity_id, "digest": uuid4().bytes + uuid4().bytes},
    )
    connection.commit()
    return user_id, identity_id


def test_0010_registration_first_serializes_before_upgrade_and_preserves_account(
    test_engine,
):
    from backend.app.models import EmailVerificationState, User
    from backend.app.security import hash_password
    from backend.app.services import register_user

    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup, "0010_security_operators")
        schema_engine = create_engine(
            test_engine.url,
            connect_args={"options": f"-csearch_path={schema}"},
        )
        email = f"migration-registration-first-{uuid4()}@example.edu"
        registration_locked, release_registration = Event(), Event()
        migration_requested = Event()
        registration_pid: list[int] = []
        migration_pid: list[int] = []
        executor = ThreadPoolExecutor(max_workers=2)

        def register():
            with Session(schema_engine) as session:
                @event.listens_for(session, "after_flush")
                def pause_after_insert(db_session, _flush_context):
                    if any(isinstance(row, User) and row.email == email for row in db_session.new):
                        registration_pid.append(
                            db_session.connection()
                            .exec_driver_sql("SELECT pg_backend_pid()")
                            .scalar_one()
                        )
                        registration_locked.set()
                        if not release_registration.wait(8):
                            raise TimeoutError("registration transaction was not released")
                return register_user(
                    session, email, hash_password("migration-race-registration-password")
                )

        def upgrade():
            with schema_engine.connect() as connection:
                connection.execute(text("SELECT pg_backend_pid()"))
                migration_pid.append(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                connection.commit()

                def observe_request(_conn, _cursor, statement, _params, _context, _many):
                    if statement.startswith("LOCK TABLE projects, users,"):
                        migration_requested.set()

                event.listen(connection, "before_cursor_execute", observe_request)
                try:
                    command.upgrade(_config(connection), "0019_project_tenant_integrity")
                    connection.commit()
                finally:
                    event.remove(connection, "before_cursor_execute", observe_request)

        registration = executor.submit(register)
        migration = None
        try:
            assert registration_locked.wait(8)
            migration = executor.submit(upgrade)
            assert migration_requested.wait(5), "upgrade did not request its table locks"
            _wait_until_relation_blocked_by(schema_engine, registration_pid[0], schema, "users")
            release_registration.set()
            registered = registration.result(timeout=12)
            migration.result(timeout=15)
            with Session(schema_engine) as verify:
                persisted = verify.get(User, registered.id)
                assert persisted is not None
                assert (
                    persisted.email_verification_state
                    == EmailVerificationState.LEGACY_UNVERIFIED
                )
                assert (
                    verify.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                    == "0019_project_tenant_integrity"
                )
                assert verify.execute(
                    text("SELECT count(*) FROM account_recovery_tokens WHERE user_id=:id"),
                    {"id": registered.id},
                ).scalar_one() == 0
        finally:
            release_registration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            schema_engine.dispose()


def test_upgrade_first_serializes_before_v2_registration_and_commits_complete_claim(
    test_engine,
):
    from backend.app.models import (
        AccountRecoveryToken,
        EmailVerificationState,
        SecurityEmailOutbox,
        User,
    )
    from backend.app.security import hash_password
    from backend.app.services import register_user

    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup, "0010_security_operators")
        schema_engine = create_engine(
            test_engine.url,
            connect_args={"options": f"-csearch_path={schema}"},
        )
        email = f"migration-first-registration-{uuid4()}@example.edu"
        password_hash = hash_password("v2-migration-registration-password")
        upgrade_holds_locks, release_upgrade = Event(), Event()
        migration_pid, registration_pid = Future(), Future()
        executor = ThreadPoolExecutor(max_workers=2)

        def upgrade():
            with schema_engine.connect() as connection:
                migration_pid.set_result(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                connection.commit()
                # Observe the real protocol lock before commit, without charging registration
                # for all the migrations between revision 0010 and head.
                with connection.begin():
                    command.upgrade(_config(connection), "0019_project_tenant_integrity")
                    upgrade_holds_locks.set()
                    if not release_upgrade.wait(8):
                        raise TimeoutError("migration lock holder was not released")

        def register_after_upgrade():
            with Session(schema_engine) as session:
                registration_pid.set_result(
                    session.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                return register_user(session, email, password_hash)

        migration = executor.submit(upgrade)
        registration = None
        try:
            assert upgrade_holds_locks.wait(30), "upgrade did not reach the pre-commit boundary"
            registration = executor.submit(register_after_upgrade)
            blocker, waiter = migration_pid.result(timeout=2), registration_pid.result(timeout=2)
            assert blocker != waiter
            _wait_until_relation_blocked_by(
                schema_engine, blocker, schema, "security_protocol_state", waiter_pid=waiter
            )
            release_upgrade.set()
            migration.result(timeout=15)
            registered = registration.result(timeout=20)
            with Session(schema_engine) as verify:
                persisted = verify.get(User, registered.id)
                assert persisted is not None
                assert persisted.email_verification_state == EmailVerificationState.PENDING_CLAIM
                assert (
                    verify.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                    == "0019_project_tenant_integrity"
                )
                token = verify.exec(
                    select(AccountRecoveryToken).where(
                        AccountRecoveryToken.user_id == registered.id
                    )
                ).one()
                assert token.issued_auth_version == persisted.auth_version
                assert verify.exec(
                    select(SecurityEmailOutbox).where(
                        SecurityEmailOutbox.token_id == token.id
                    )
                ).one()
        finally:
            release_upgrade.set()
            executor.shutdown(wait=True, cancel_futures=True)
            schema_engine.dispose()


def test_schema_0010_startup_is_supported_and_new_routes_fail_closed(test_engine, monkeypatch):
    from backend.app import main
    from backend.app.models import EmailVerificationState
    from backend.app.security import hash_password
    from backend.app.services import register_user

    with _isolated_schema(test_engine) as (connection, schema):
        _upgrade(connection, "0010_security_operators")
        schema_engine = create_engine(
            test_engine.url,
            connect_args={"options": f"-csearch_path={schema}"},
        )
        monkeypatch.setattr(main, "engine", schema_engine)
        try:
            with TestClient(main.app) as client:
                assert client.get("/health").status_code == 200
                assert client.app.state.security_protocol_state == "prepared"
            with Session(schema_engine) as session:
                with pytest.raises(AccountSecurityUnavailable):
                    require_v2(session)
                session.rollback()
                user = register_user(
                    session,
                    f"phase24-v1-{uuid4()}@example.edu",
                    hash_password("legacy-v1-registration-password"),
                )
                assert user.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED
                assert (
                    session.execute(
                        text("SELECT count(*) FROM account_recovery_tokens")
                    ).scalar_one()
                    == 0
                )
            assert _revision(connection) == "0010_security_operators"
            assert (
                connection.execute(text("SELECT to_regclass('security_email_outbox')")).scalar_one()
                is None
            )
        finally:
            schema_engine.dispose()


def test_schema_0011_startup_and_account_security_capability_are_supported(
    test_engine, monkeypatch
):
    from backend.app import main
    from backend.app.account_security import require_v2

    with _isolated_schema(test_engine) as (connection, schema):
        _upgrade(connection, "0011_account_recovery")
        schema_engine = create_engine(
            test_engine.url,
            connect_args={"options": f"-csearch_path={schema}"},
        )
        monkeypatch.setattr(main, "engine", schema_engine)
        try:
            with TestClient(main.app) as client:
                assert client.get("/health").status_code == 200
                assert client.app.state.security_protocol_state == "prepared"
            with Session(schema_engine) as session:
                require_v2(session)
                session.rollback()
            assert _revision(connection) == "0011_account_recovery"
        finally:
            schema_engine.dispose()


def test_writer_first_token_insert_blocks_downgrade_and_preserves_state(test_engine):
    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup)
        user_id, identity_id = _seed_token_prerequisites(setup)
        writer = test_engine.connect()
        migration = test_engine.connect()
        for current in (writer, migration):
            current.exec_driver_sql(f'SET search_path TO "{schema}"')
            current.commit()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        token_id = uuid4()
        writer.execute(
            text(
                "INSERT INTO account_recovery_tokens "
                "(id, user_id, email_identity_id, recipient_generation, issued_auth_version, "
                "purpose, token_digest, created_at, expires_at) "
                "VALUES (:id, :user, :identity, 1, 1, 'password_recovery', :digest, now(), "
                "now() + interval '15 minutes')"
            ),
            {"id": token_id, "user": user_id, "identity": identity_id, "digest": b"x" * 32},
        )
        requested = Event()

        def observe_lock_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith(
                "LOCK TABLE platform_security_governance, projects,"
            ) or statement.startswith("LOCK TABLE users,"):
                requested.set()

        def downgrade():
            with pytest.raises(RuntimeError, match="meaningful account recovery state"):
                command.downgrade(_config(migration), "0010_security_operators")
            migration.rollback()

        event.listen(migration, "before_cursor_execute", observe_lock_request)
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(downgrade)
            assert requested.wait(5), "downgrade did not request its table locks"
            deadline = time.monotonic() + 5
            blocked = False
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    waits = observer.execute(
                        text(
                            "SELECT relation.relname, lock.mode FROM pg_locks AS lock "
                            "JOIN pg_class AS relation ON relation.oid = lock.relation "
                            "JOIN pg_namespace AS namespace "
                            "ON namespace.oid = relation.relnamespace "
                            "WHERE lock.pid = :pid AND namespace.nspname = :schema "
                            "AND NOT lock.granted"
                        ),
                        {"pid": migration_pid, "schema": schema},
                    ).all()
                if any(
                    row.relname == "users" and row.mode == "AccessExclusiveLock" for row in waits
                ):
                    blocked = True
                    break
                time.sleep(0.02)
            assert blocked, "downgrade did not wait for the writer's account reference lock"
            writer.commit()
            future.result(timeout=8)
            # The 0012 downgrade and the refused 0011 downgrade are one
            # transactional Alembic operation; the refusal restores 0012.
            assert _revision(migration) == "0019_project_tenant_integrity"
            assert (
                migration.execute(
                    text("SELECT issued_auth_version FROM account_recovery_tokens WHERE id=:id"),
                    {"id": token_id},
                ).scalar_one()
                == 1
            )
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(migration, "before_cursor_execute", observe_lock_request)
            for current in (writer, migration):
                current.rollback()
                current.exec_driver_sql("RESET search_path")
                current.commit()
                current.close()


def test_downgrade_lock_first_blocks_account_token_writer(test_engine):
    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup)
        user_id, identity_id = _seed_token_prerequisites(setup)
        migration = test_engine.connect()
        writer = test_engine.connect()
        for current in (migration, writer):
            current.exec_driver_sql(f'SET search_path TO "{schema}"')
            current.commit()
        writer_pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        locks_acquired = Event()
        release = Event()

        def pause_after_locks(_conn, _cursor, statement, _params, _context, _many):
            if "SELECT count(*) = 1 AND bool_and(singleton_id = 1" in statement:
                locks_acquired.set()
                if not release.wait(8):
                    raise TimeoutError("migration lock gate was not released")

        def downgrade():
            command.downgrade(_config(migration), "0010_security_operators")
            migration.commit()

        event.listen(migration, "before_cursor_execute", pause_after_locks)
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            migration_future = executor.submit(downgrade)
            assert locks_acquired.wait(5), "downgrade did not reach its post-lock check"
            token_future = executor.submit(
                lambda: writer.execute(
                    text(
                        "INSERT INTO account_recovery_tokens "
                        "(id, user_id, email_identity_id, recipient_generation, "
                        "issued_auth_version, purpose, token_digest, created_at, expires_at) "
                        "VALUES (:id, :user, :identity, 1, 1, 'password_recovery', :digest, "
                        "now(), now() + interval '15 minutes')"
                    ),
                    {
                        "id": uuid4(),
                        "user": user_id,
                        "identity": identity_id,
                        "digest": b"y" * 32,
                    },
                )
            )
            deadline = time.monotonic() + 5
            blocked = False
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    waits = (
                        observer.execute(
                            text(
                                "SELECT relation.relname FROM pg_locks AS lock "
                                "JOIN pg_class AS relation ON relation.oid = lock.relation "
                                "JOIN pg_namespace AS namespace "
                                "ON namespace.oid = relation.relnamespace "
                                "WHERE lock.pid = :pid AND namespace.nspname = :schema "
                                "AND NOT lock.granted"
                            ),
                            {"pid": writer_pid, "schema": schema},
                        )
                        .scalars()
                        .all()
                    )
                if "account_recovery_tokens" in waits:
                    blocked = True
                    break
                time.sleep(0.02)
            assert blocked, "token writer did not wait for migration's table lock"
            release.set()
            migration_future.result(timeout=8)
            with pytest.raises(DBAPIError):
                token_future.result(timeout=8)
            writer.rollback()
            assert _revision(migration) == "0010_security_operators"
            assert (
                migration.execute(text("SELECT count(*) FROM account_recovery_tokens")).scalar_one()
                == 0
            )
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(migration, "before_cursor_execute", pause_after_locks)
            for current in (writer, migration):
                current.rollback()
                current.exec_driver_sql("RESET search_path")
                current.commit()
                current.close()
