import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

from alembic import command


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_ops_{uuid4().hex}"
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


def _upgrade(connection, revision):
    command.upgrade(_config(connection), revision)
    connection.commit()


def _revision(connection):
    return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def test_empty_upgrade_and_safe_downgrade_round_trip(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0009_account_security")
        _upgrade(connection, "0010_security_operators")
        assert _revision(connection) == "0010_security_operators"
        assert connection.execute(
            text("SELECT singleton_id, bootstrap_completed_at FROM platform_security_governance")
        ).one() == (1, None)
        assert (
            connection.execute(
                text("SELECT actor_attribution_version FROM platform_security_events")
            ).fetchall()
            == []
        )
        default = connection.execute(
            text(
                "SELECT column_default FROM information_schema.columns "
                "WHERE table_schema = current_schema() "
                "AND table_name = 'platform_security_events' "
                "AND column_name = 'actor_attribution_version'"
            )
        ).scalar_one()
        assert default == "0"
        command.downgrade(_config(connection), "0009_account_security")
        connection.commit()
        assert _revision(connection) == "0009_account_security"
        assert (
            connection.execute(
                text("SELECT to_regclass('platform_security_governance')")
            ).scalar_one()
            is None
        )


def test_missing_or_unsupported_protocol_refuses_0010_downgrade(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0010_security_operators")
        connection.execute(text("DELETE FROM security_protocol_state WHERE singleton_id = 1"))
        connection.commit()
        with pytest.raises(RuntimeError, match="platform security history or state"):
            command.downgrade(_config(connection), "0009_account_security")
        connection.rollback()
        assert _revision(connection) == "0010_security_operators"
        assert (
            connection.execute(text("SELECT count(*) FROM security_protocol_state")).scalar_one()
            == 0
        )
        assert (
            connection.execute(
                text("SELECT count(*) FROM platform_security_governance")
            ).scalar_one()
            == 1
        )


@pytest.mark.parametrize(
    ("update", "expected"),
    [
        (
            "UPDATE security_protocol_state SET state = 'active' WHERE singleton_id = 1",
            "active",
        ),
        (
            "UPDATE platform_security_governance "
            "SET bootstrap_completed_at = now() WHERE singleton_id = 1",
            "bootstrap_history",
        ),
    ],
)
def test_noninitial_security_state_refuses_downgrade_without_data_loss(
    test_engine, update, expected
):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0010_security_operators")
        connection.execute(text(update))
        connection.commit()
        with pytest.raises(RuntimeError, match="platform security history or state"):
            command.downgrade(_config(connection), "0009_account_security")
        connection.rollback()
        assert _revision(connection) == "0010_security_operators"
        if expected == "active":
            assert connection.execute(
                text("SELECT state FROM security_protocol_state WHERE singleton_id = 1")
            ).scalar_one() == expected
        else:
            assert connection.execute(
                text(
                    "SELECT bootstrap_completed_at IS NOT NULL "
                    "FROM platform_security_governance WHERE singleton_id = 1"
                )
            ).scalar_one()
        assert connection.execute(
            text("SELECT to_regclass('platform_security_operators')")
        ).scalar_one() == "platform_security_operators"


def test_downgrade_lock_first_blocks_concurrent_case_write(test_engine):
    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup, "0010_security_operators")
        migration = test_engine.connect()
        writer = test_engine.connect()
        observer = None
        migration.exec_driver_sql(f'SET search_path TO "{schema}"')
        migration.commit()
        writer.exec_driver_sql(f'SET search_path TO "{schema}"')
        writer.commit()
        writer_pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration.commit()
        writer.commit()
        locks_acquired = Event()
        release = Event()

        def pause_after_lock(_conn, _cursor, statement, _params, _context, _many):
            if "SELECT count(*) = 1 AND bool_and(singleton_id = 1" in statement:
                locks_acquired.set()
                if not release.wait(timeout=10):
                    raise TimeoutError("downgrade lock test release was not signalled")

        def run_downgrade():
            command.downgrade(_config(migration), "0009_account_security")
            migration.commit()

        event.listen(migration, "before_cursor_execute", pause_after_lock)
        executor = ThreadPoolExecutor(max_workers=2)
        try:
            downgrade = executor.submit(run_downgrade)
            assert locks_acquired.wait(timeout=8), "downgrade did not reach post-lock state check"
            writer_future = executor.submit(
                lambda: writer.execute(
                    text(
                        "INSERT INTO platform_security_cases "
                        "(id, operation_type, state, requester_user_id, "
                        "requester_human_subject_id, requester_provider_id, "
                        "requester_verification_event_id, requester_assurance, "
                        "requester_payload_digest, idempotency_key, created_at, "
                        "expires_at, metadata) "
                        "VALUES (:id, 'bootstrap', 'pending', :user, :human, :provider, :verify, "
                        "'hardware_mfa', :digest, :nonce, now(), "
                        "now() + interval '1 minute', '{}'::jsonb)"
                    ),
                    {
                        "id": uuid4(),
                        "user": uuid4(),
                        "human": uuid4(),
                        "provider": uuid4(),
                        "verify": uuid4(),
                        "digest": b"x" * 32,
                        "nonce": uuid4(),
                    },
                )
            )
            deadline = time.monotonic() + 5
            blocked = False
            while time.monotonic() < deadline:
                observer = test_engine.connect()
                try:
                    waits = observer.execute(
                        text(
                            "SELECT relation.relname, lock.mode, lock.granted "
                            "FROM pg_locks AS lock JOIN pg_class AS relation "
                            "ON relation.oid = lock.relation "
                            "JOIN pg_namespace AS namespace "
                            "ON namespace.oid = relation.relnamespace "
                            "WHERE lock.pid = :pid AND namespace.nspname = :schema "
                            "AND NOT lock.granted"
                        ),
                        {"pid": writer_pid, "schema": schema},
                    ).all()
                finally:
                    observer.close()
                    observer = None
                if any(
                    row.relname == "platform_security_cases" and row.mode == "RowExclusiveLock"
                    for row in waits
                ):
                    blocked = True
                    break
                time.sleep(0.02)
            assert blocked, "writer did not wait on the downgrade's table lock"
            release.set()
            downgrade.result(timeout=10)
            with pytest.raises(DBAPIError):
                writer_future.result(timeout=10)
            writer.rollback()
            migration.commit()
            assert _revision(migration) == "0009_account_security"
            assert (
                migration.execute(
                    text("SELECT to_regclass('platform_security_cases')")
                ).scalar_one()
                is None
            )
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            event.remove(migration, "before_cursor_execute", pause_after_lock)
            for connection in (observer, writer, migration):
                if connection is not None:
                    try:
                        connection.rollback()
                        connection.exec_driver_sql("RESET search_path")
                        connection.commit()
                    except Exception:
                        connection.invalidate()
                    connection.close()


def test_writer_first_bootstrap_marker_blocks_downgrade_and_refusal_preserves_state(
    test_engine,
):
    with _isolated_schema(test_engine) as (setup, schema):
        _upgrade(setup, "0010_security_operators")
        writer = test_engine.connect()
        migration = test_engine.connect()
        for connection in (writer, migration):
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        writer.commit()
        migration.commit()
        writer.execute(
            text(
                "UPDATE platform_security_governance "
                "SET bootstrap_completed_at = now(), updated_at = now() "
                "WHERE singleton_id = 1"
            )
        )
        lock_statement_seen = Event()

        def observe_lock_statement(_conn, _cursor, statement, _params, _context, _many):
            if "LOCK TABLE platform_security_governance, projects, users" in statement:
                lock_statement_seen.set()

        event.listen(migration, "before_cursor_execute", observe_lock_statement)

        def run_downgrade():
            with pytest.raises(RuntimeError, match="platform security history or state"):
                command.downgrade(_config(migration), "0009_account_security")
            migration.rollback()

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(run_downgrade)
            assert lock_statement_seen.wait(timeout=5), "downgrade did not request its table locks"
            deadline = time.monotonic() + 5
            blocked = False
            with test_engine.connect() as observer:
                while time.monotonic() < deadline:
                    waits = observer.execute(
                        text(
                            "SELECT relation.relname, lock.mode, lock.granted "
                            "FROM pg_locks AS lock JOIN pg_class AS relation "
                            "ON relation.oid = lock.relation "
                            "JOIN pg_namespace AS namespace "
                            "ON namespace.oid = relation.relnamespace "
                            "WHERE lock.pid = :pid AND namespace.nspname = :schema "
                            "AND NOT lock.granted"
                        ),
                        {"pid": migration_pid, "schema": schema},
                    ).all()
                    if any(
                        row.relname == "platform_security_governance"
                        and row.mode == "AccessExclusiveLock"
                        for row in waits
                    ):
                        blocked = True
                        break
                    time.sleep(0.02)
            assert blocked, "downgrade was not blocked by the writer-first transaction"
            writer.commit()
            future.result(timeout=8)
            assert _revision(migration) == "0010_security_operators"
            assert migration.execute(
                text(
                    "SELECT bootstrap_completed_at IS NOT NULL "
                    "FROM platform_security_governance WHERE singleton_id = 1"
                )
            ).scalar_one()
            assert migration.execute(
                text("SELECT to_regclass('platform_security_cases')")
            ).scalar_one() == "platform_security_cases"
        finally:
            event.remove(migration, "before_cursor_execute", observe_lock_statement)
            executor.shutdown(wait=True, cancel_futures=True)
            for connection in (writer, migration):
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.commit()
                connection.close()
