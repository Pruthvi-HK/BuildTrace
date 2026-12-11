import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from alembic import command


@contextmanager
def _isolated_schema(test_engine, prefix="stage5a_account"):
    schema = f"{prefix}_{uuid4().hex}"
    connection = test_engine.connect()
    created = False
    original_error = None
    try:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        connection.commit()
        created = True
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        yield connection, schema
    except BaseException as exc:
        original_error = exc
        raise
    finally:
        cleanup_error = None
        try:
            if not connection.closed:
                connection.rollback()
                connection.exec_driver_sql("RESET search_path")
                connection.exec_driver_sql("RESET lock_timeout")
                connection.exec_driver_sql("RESET statement_timeout")
                if created:
                    connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
                connection.commit()
        except BaseException as exc:
            cleanup_error = exc
            connection.invalidate()
        finally:
            connection.close()
        if cleanup_error is not None:
            if original_error is not None:
                original_error.add_note(f"Isolated schema cleanup also failed: {cleanup_error!r}")
            else:
                raise cleanup_error


def _alembic_config(connection):
    config = Config("alembic.ini")
    config.attributes["connection"] = connection
    return config


def _upgrade(connection, revision):
    command.upgrade(_alembic_config(connection), revision)
    connection.commit()


def _revision(connection):
    return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def _expect_security_downgrade_refusal(connection):
    with pytest.raises(RuntimeError, match="meaningful account security state"):
        command.downgrade(_alembic_config(connection), "0008_evidence_reviews")
    connection.rollback()
    assert _revision(connection) == "0009_account_security"
    assert (
        connection.execute(text("SELECT to_regclass('account_recovery_tokens')")).scalar_one()
        is not None
    )


def test_empty_schema_upgrade_and_safe_pre_activation_downgrade(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0009_account_security")
        version_column_length = connection.execute(
            text(
                "SELECT character_maximum_length FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'alembic_version' "
                "AND column_name = 'version_num'"
            )
        ).scalar_one()
        assert version_column_length == 32
        assert _revision(connection) == "0009_account_security"
        assert len(_revision(connection)) <= 32
        assert (
            connection.execute(text("SELECT count(*) FROM security_protocol_state")).scalar_one()
            == 1
        )
        assert connection.execute(
            text(
                "SELECT singleton_id, protocol_version, schema_capability, state "
                "FROM security_protocol_state"
            )
        ).one() == (1, 1, "account_security_v1", "prepared")
        assert connection.execute(text("SELECT count(*) FROM users")).scalar_one() == 0

        command.downgrade(_alembic_config(connection), "0008_evidence_reviews")
        connection.commit()
        assert _revision(connection) == "0008_evidence_reviews"
        assert (
            connection.execute(text("SELECT to_regclass('account_recovery_tokens')")).scalar_one()
            is None
        )
        user_columns = connection.execute(
            text(
                "SELECT count(*) FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'users' "
                "AND column_name = 'auth_version'"
            )
        ).scalar_one()
        assert user_columns == 0


def test_populated_legacy_upgrade_preserves_history_and_backfills_explicitly(test_engine):
    with _isolated_schema(test_engine, "stage5a_populated") as (connection, _schema):
        _upgrade(connection, "0008_evidence_reviews")
        (
            leader_id,
            student_id,
            project_id,
            old_membership_id,
            leader_membership_id,
            current_membership_id,
            milestone_id,
            task_id,
            activity_id,
            submission_id,
            file_id,
            review_id,
            storage_identity,
            file_storage_key,
        ) = [uuid4() for _ in range(14)]
        connection.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:leader, 'legacy-leader@example.edu', 'argon-hash-a', true, now()), "
                "(:student, 'legacy-student@example.edu', 'argon-hash-b', true, now())"
            ),
            {"leader": leader_id, "student": student_id},
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Legacy project', '', :leader, now())"
            ),
            {"id": project_id, "leader": leader_id},
        )
        connection.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at, left_at) "
                "VALUES (:old, :project, :student, 'student', now() - interval '2 days', "
                "now() - interval '1 day'), "
                "(:leader_membership, :project, :leader, 'leader', now(), NULL), "
                "(:current, :project, :student, 'student', now(), NULL)"
            ),
            {
                "old": old_membership_id,
                "project": project_id,
                "student": student_id,
                "leader_membership": leader_membership_id,
                "leader": leader_id,
                "current": current_membership_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO milestones "
                "(id, project_id, name, description, target_date, position, status, "
                "created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, 'Legacy milestone', '', NULL, 0, 'planned', "
                ":leader, now(), now())"
            ),
            {"id": milestone_id, "project": project_id, "leader": leader_id},
        )
        connection.execute(
            text(
                "INSERT INTO tasks "
                "(id, project_id, milestone_id, title, description, status, priority, "
                "assignee_user_id, created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, :milestone, 'Legacy task', '', 'todo', 'medium', "
                ":student, :leader, now(), now())"
            ),
            {
                "id": task_id,
                "project": project_id,
                "milestone": milestone_id,
                "student": student_id,
                "leader": leader_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO task_activities "
                "(id, task_id, actor_user_id, event_type, old_values, new_values, created_at) "
                "VALUES (:id, :task, :leader, 'created', '{}'::jsonb, '{}'::jsonb, now())"
            ),
            {"id": activity_id, "task": task_id, "leader": leader_id},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_storage_identities (singleton_id, identity, created_at) "
                "VALUES (1, :identity, now())"
            ),
            {"identity": storage_identity},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_submissions "
                "(id, project_id, task_id, submitted_by_user_id, explanation, status, created_at) "
                "VALUES (:id, :project, :task, :student, 'Existing private evidence', "
                "'submitted', now())"
            ),
            {"id": submission_id, "project": project_id, "task": task_id, "student": student_id},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_files "
                "(id, submission_id, storage_key, original_filename, media_type, byte_size, "
                "sha256, scan_status, created_at) "
                "VALUES (:id, :submission, :storage_key, 'evidence.pdf', 'application/pdf', 1, "
                "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', "
                "'clean', now())"
            ),
            {
                "id": file_id,
                "submission": submission_id,
                "storage_key": file_storage_key,
            },
        )
        connection.execute(
            text(
                "INSERT INTO evidence_reviews "
                "(id, project_id, submission_id, reviewer_user_id, decision, feedback, created_at) "
                "VALUES (:id, :project, :submission, :leader, 'approved', NULL, now())"
            ),
            {
                "id": review_id,
                "project": project_id,
                "submission": submission_id,
                "leader": leader_id,
            },
        )
        connection.commit()

        _upgrade(connection, "0009_account_security")
        assert _revision(connection) == "0009_account_security"
        assert connection.execute(
            text(
                "SELECT id, email, password_hash, is_active, auth_version, membership_epoch, "
                "email_verification_state, email_verified_at, security_held_at, "
                "deactivated_at, anonymized_at FROM users ORDER BY email"
            )
        ).all() == [
            (
                leader_id,
                "legacy-leader@example.edu",
                "argon-hash-a",
                True,
                1,
                1,
                "legacy_unverified",
                None,
                None,
                None,
                None,
            ),
            (
                student_id,
                "legacy-student@example.edu",
                "argon-hash-b",
                True,
                1,
                1,
                "legacy_unverified",
                None,
                None,
                None,
                None,
            ),
        ]
        assert connection.execute(
            text("SELECT id, left_at, user_membership_epoch FROM memberships ORDER BY id")
        ).all() == [
            (row_id, left_at, 1)
            for row_id, left_at in connection.execute(
                text("SELECT id, left_at FROM memberships ORDER BY id")
            ).all()
        ]
        assert (
            connection.execute(
                text("SELECT count(*) FROM memberships WHERE project_id = :project"),
                {"project": project_id},
            ).scalar_one()
            == 3
        )
        assert (
            connection.execute(
                text("SELECT role FROM memberships WHERE id = :id"),
                {"id": leader_membership_id},
            ).scalar_one()
            == "leader"
        )
        assert (
            connection.execute(
                text("SELECT left_at IS NOT NULL FROM memberships WHERE id = :id"),
                {"id": old_membership_id},
            ).scalar_one()
            is True
        )
        assert (
            connection.execute(
                text("SELECT left_at IS NULL FROM memberships WHERE id = :id"),
                {"id": current_membership_id},
            ).scalar_one()
            is True
        )
        assert connection.execute(
            text("SELECT id, project_id FROM milestones WHERE id = :id"),
            {"id": milestone_id},
        ).one() == (milestone_id, project_id)
        assert connection.execute(
            text("SELECT id, project_id, milestone_id, assignee_user_id FROM tasks WHERE id = :id"),
            {"id": task_id},
        ).one() == (task_id, project_id, milestone_id, student_id)
        assert connection.execute(
            text("SELECT id, task_id FROM task_activities WHERE id = :id"),
            {"id": activity_id},
        ).one() == (activity_id, task_id)
        assert connection.execute(
            text(
                "SELECT id, project_id, task_id, submitted_by_user_id, status "
                "FROM evidence_submissions"
            )
        ).one() == (submission_id, project_id, task_id, student_id, "submitted")
        assert connection.execute(
            text("SELECT id, submission_id, storage_key, scan_status FROM evidence_files")
        ).one() == (file_id, submission_id, file_storage_key, "clean")
        assert connection.execute(
            text(
                "SELECT id, project_id, submission_id, reviewer_user_id, decision "
                "FROM evidence_reviews"
            )
        ).one() == (review_id, project_id, submission_id, leader_id, "approved")
        assert (
            connection.execute(
                text("SELECT identity FROM evidence_storage_identities WHERE singleton_id = 1")
            ).scalar_one()
            == storage_identity
        )
        assert (
            connection.execute(text("SELECT count(*) FROM email_identity_generations")).scalar_one()
            == 0
        )


def test_downgrade_refuses_each_meaningful_security_state(test_engine):
    with _isolated_schema(test_engine, "stage5a_downgrade") as (connection, _schema):
        _upgrade(connection, "0009_account_security")
        user_id, project_id, membership_id = uuid4(), uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:id, 'downgrade@example.edu', 'hash', true, now())"
            ),
            {"id": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Downgrade project', '', :user, now())"
            ),
            {"id": project_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                "VALUES (:id, :project, :user, 'leader', now())"
            ),
            {"id": membership_id, "project": project_id, "user": user_id},
        )
        connection.commit()

        cases = (
            (
                "noninitial auth version",
                "UPDATE users SET auth_version = 2 WHERE id = :id",
                "UPDATE users SET auth_version = 1 WHERE id = :id",
                {"id": user_id},
            ),
            (
                "noninitial account epoch",
                "UPDATE users SET membership_epoch = 2 WHERE id = :id",
                "UPDATE users SET membership_epoch = 1 WHERE id = :id",
                {"id": user_id},
            ),
            (
                "noninitial captured membership epoch",
                "UPDATE memberships SET user_membership_epoch = 2 WHERE id = :id",
                "UPDATE memberships SET user_membership_epoch = 1 WHERE id = :id",
                {"id": membership_id},
            ),
            (
                "verified email state",
                "UPDATE users SET email_verification_state = 'verified', "
                "email_verified_at = now() WHERE id = :id",
                "UPDATE users SET email_verification_state = 'legacy_unverified', "
                "email_verified_at = NULL WHERE id = :id",
                {"id": user_id},
            ),
            (
                "security hold",
                "UPDATE users SET security_held_at = now() WHERE id = :id",
                "UPDATE users SET security_held_at = NULL WHERE id = :id",
                {"id": user_id},
            ),
            (
                "deactivation metadata",
                "UPDATE users SET is_active = false, deactivated_at = now() WHERE id = :id",
                "UPDATE users SET is_active = true, deactivated_at = NULL WHERE id = :id",
                {"id": user_id},
            ),
            (
                "anonymization metadata",
                "UPDATE users SET is_active = false, anonymized_at = now(), "
                "email_verification_state = NULL WHERE id = :id",
                "UPDATE users SET is_active = true, anonymized_at = NULL, "
                "email_verification_state = 'legacy_unverified' WHERE id = :id",
                {"id": user_id},
            ),
        )
        for _label, mutate, reset, params in cases:
            connection.execute(text(mutate), params)
            connection.commit()
            _expect_security_downgrade_refusal(connection)
            connection.execute(text(reset), params)
            connection.commit()

        identity_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO email_identity_generations "
                "(id, identifier_digest, key_version, generation, created_at, updated_at) "
                "VALUES (:id, :digest, 1, 1, now(), now())"
            ),
            {"id": identity_id, "digest": b"d" * 32},
        )
        connection.commit()
        _expect_security_downgrade_refusal(connection)

        token_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO account_recovery_tokens "
                "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
                "created_at, expires_at) "
                "VALUES (:id, :user, :identity, 1, 'password_recovery', :digest, now(), "
                "now() + interval '15 minutes')"
            ),
            {"id": token_id, "user": user_id, "identity": identity_id, "digest": b"r" * 32},
        )
        connection.commit()
        _expect_security_downgrade_refusal(connection)
        connection.execute(
            text("DELETE FROM account_recovery_tokens WHERE id = :id"), {"id": token_id}
        )
        connection.execute(
            text("DELETE FROM email_identity_generations WHERE id = :id"), {"id": identity_id}
        )
        connection.commit()

        connection.execute(
            text(
                "INSERT INTO account_security_events "
                "(id, subject_user_id, actor_user_id, event_type, occurred_at, "
                "correlation_id, metadata) "
                "VALUES (:id, :user, :user, 'test', now(), :correlation, '{}'::jsonb)"
            ),
            {"id": uuid4(), "user": user_id, "correlation": uuid4()},
        )
        connection.commit()
        _expect_security_downgrade_refusal(connection)
        connection.execute(
            text(
                "ALTER TABLE account_security_events DISABLE TRIGGER "
                "trg_account_security_events_immutable"
            )
        )
        connection.execute(text("DELETE FROM account_security_events"))
        connection.execute(
            text(
                "ALTER TABLE account_security_events ENABLE TRIGGER "
                "trg_account_security_events_immutable"
            )
        )
        connection.commit()

        connection.execute(
            text(
                "INSERT INTO platform_security_events "
                "(id, actor_kind, actor_user_id, subject_user_id, event_type, "
                "occurred_at, case_id, metadata) "
                "VALUES (:id, 'operator', :actor, :user, 'test', now(), :case_id, '{}'::jsonb)"
            ),
            {"id": uuid4(), "actor": user_id, "user": user_id, "case_id": uuid4()},
        )
        connection.commit()
        _expect_security_downgrade_refusal(connection)
        connection.execute(
            text(
                "ALTER TABLE platform_security_events DISABLE TRIGGER "
                "trg_platform_security_events_immutable"
            )
        )
        connection.execute(text("DELETE FROM platform_security_events"))
        connection.execute(
            text(
                "ALTER TABLE platform_security_events ENABLE TRIGGER "
                "trg_platform_security_events_immutable"
            )
        )
        connection.commit()

        connection.execute(
            text("UPDATE security_protocol_state SET state = 'active' WHERE singleton_id = 1")
        )
        connection.commit()
        _expect_security_downgrade_refusal(connection)
        connection.execute(
            text("UPDATE security_protocol_state SET state = 'prepared' WHERE singleton_id = 1")
        )
        connection.commit()
        assert _revision(connection) == "0009_account_security"


def test_downgrade_refuses_missing_compatibility_singleton_without_recreating_it(test_engine):
    with _isolated_schema(test_engine, "stage5a_missing_protocol") as (connection, _schema):
        _upgrade(connection, "0009_account_security")
        user_id, project_id, membership_id = uuid4(), uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:id, 'missing-protocol@example.edu', 'hash', true, now())"
            ),
            {"id": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Preserved project', '', :user, now())"
            ),
            {"id": project_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                "VALUES (:id, :project, :user, 'leader', now())"
            ),
            {"id": membership_id, "project": project_id, "user": user_id},
        )
        connection.commit()

        connection.execute(text("DELETE FROM security_protocol_state WHERE singleton_id = 1"))
        connection.commit()
        _expect_security_downgrade_refusal(connection)

        assert (
            connection.execute(text("SELECT count(*) FROM security_protocol_state")).scalar_one()
            == 0
        )
        assert (
            connection.execute(
                text("SELECT id FROM users WHERE id = :id"), {"id": user_id}
            ).scalar_one()
            == user_id
        )
        assert (
            connection.execute(
                text("SELECT id FROM projects WHERE id = :id"), {"id": project_id}
            ).scalar_one()
            == project_id
        )
        assert (
            connection.execute(text("SELECT to_regclass('account_security_events')")).scalar_one()
            is not None
        )
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'users' "
                    "AND column_name IN ('auth_version', 'membership_epoch')"
                )
            ).scalar_one()
            == 2
        )


def test_protocol_schema_rejects_noninitial_version_and_capability_values(test_engine):
    with _isolated_schema(test_engine, "stage5a_protocol_values") as (connection, _schema):
        _upgrade(connection, "0009_account_security")

        for statement in (
            "UPDATE security_protocol_state SET protocol_version = 2 WHERE singleton_id = 1",
            "UPDATE security_protocol_state SET schema_capability = 'account_security_v2' "
            "WHERE singleton_id = 1",
        ):
            with pytest.raises(IntegrityError) as exc_info:
                connection.execute(text(statement))
                connection.commit()
            assert exc_info.value.orig.sqlstate == "23514"
            connection.rollback()
            assert connection.execute(
                text(
                    "SELECT protocol_version, schema_capability, state "
                    "FROM security_protocol_state WHERE singleton_id = 1"
                )
            ).one() == (1, "account_security_v1", "prepared")

        assert _revision(connection) == "0009_account_security"


def test_concurrent_security_write_cannot_bypass_downgrade_refusal(test_engine):
    with _isolated_schema(test_engine, "stage5a_downgrade_race") as (setup, schema):
        _upgrade(setup, "0009_account_security")
        user_id = uuid4()
        setup.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:id, 'race@example.edu', 'hash', true, now())"
            ),
            {"id": user_id},
        )
        setup.commit()

        writer = test_engine.connect()
        migration_connection = test_engine.connect()
        observer = None
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            for connection in (writer, migration_connection):
                connection.exec_driver_sql(f'SET search_path TO "{schema}"')
                connection.commit()
            writer.execute(
                text("UPDATE users SET auth_version = 2 WHERE id = :id"),
                {"id": user_id},
            )
            migration_pid = migration_connection.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()
            migration_connection.commit()

            attempted = Event()

            def run_downgrade():
                attempted.set()
                try:
                    command.downgrade(
                        _alembic_config(migration_connection), "0008_evidence_reviews"
                    )
                    migration_connection.commit()
                    return "downgraded"
                except RuntimeError as exc:
                    migration_connection.rollback()
                    if "meaningful account security state" in str(exc):
                        return "refused"
                    raise

            future = executor.submit(run_downgrade)
            assert attempted.wait(timeout=3)
            deadline = time.monotonic() + 8
            waiting_on_user_lock = False
            while time.monotonic() < deadline:
                observer = test_engine.connect()
                try:
                    state = observer.execute(
                        text(
                            "SELECT activity.wait_event_type, relation.relname, "
                            "locks.mode, locks.granted "
                            "FROM pg_stat_activity AS activity "
                            "JOIN pg_locks AS locks ON locks.pid = activity.pid "
                            "JOIN pg_class AS relation ON relation.oid = locks.relation "
                            "JOIN pg_namespace AS namespace "
                            "ON namespace.oid = relation.relnamespace "
                            "WHERE activity.pid = :pid AND namespace.nspname = :schema "
                            "AND NOT locks.granted"
                        ),
                        {"pid": migration_pid, "schema": schema},
                    ).all()
                finally:
                    observer.close()
                    observer = None
                if any(
                    row.wait_event_type == "Lock"
                    and row.relname == "users"
                    and row.mode == "AccessExclusiveLock"
                    and not row.granted
                    for row in state
                ):
                    waiting_on_user_lock = True
                    break
                time.sleep(0.02)
            assert waiting_on_user_lock
            writer.commit()
            assert future.result(timeout=10) == "refused"

            with test_engine.connect() as verify:
                verify.exec_driver_sql(f'SET search_path TO "{schema}"')
                assert _revision(verify) == "0009_account_security"
                assert (
                    verify.execute(
                        text("SELECT auth_version FROM users WHERE id = :id"), {"id": user_id}
                    ).scalar_one()
                    == 2
                )
        finally:
            if writer.in_transaction():
                writer.rollback()
            executor.shutdown(wait=True, cancel_futures=True)
            for connection in (observer, migration_connection, writer):
                if connection is not None:
                    try:
                        if not connection.closed:
                            connection.rollback()
                            connection.exec_driver_sql("RESET search_path")
                            connection.exec_driver_sql("RESET lock_timeout")
                            connection.exec_driver_sql("RESET statement_timeout")
                            connection.commit()
                    except BaseException:
                        connection.invalidate()
                    finally:
                        connection.close()


def test_downgrade_lock_first_blocks_security_write_and_preserves_legacy_data(test_engine):
    with _isolated_schema(test_engine, "stage5a_downgrade_first") as (setup, schema):
        _upgrade(setup, "0009_account_security")
        user_id, project_id, membership_id, milestone_id, task_id = [uuid4() for _ in range(5)]
        setup.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:id, 'downgrade-first@example.edu', 'hash', true, now())"
            ),
            {"id": user_id},
        )
        setup.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Preserved project', '', :user, now())"
            ),
            {"id": project_id, "user": user_id},
        )
        setup.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                "VALUES (:id, :project, :user, 'leader', now())"
            ),
            {"id": membership_id, "project": project_id, "user": user_id},
        )
        setup.execute(
            text(
                "INSERT INTO milestones "
                "(id, project_id, name, description, target_date, position, status, "
                "created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, 'Preserved milestone', '', NULL, 0, 'planned', "
                ":user, now(), now())"
            ),
            {"id": milestone_id, "project": project_id, "user": user_id},
        )
        setup.execute(
            text(
                "INSERT INTO tasks "
                "(id, project_id, milestone_id, title, description, status, priority, "
                "assignee_user_id, created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, :milestone, 'Preserved task', '', 'todo', 'medium', "
                ":user, :user, now(), now())"
            ),
            {"id": task_id, "project": project_id, "milestone": milestone_id, "user": user_id},
        )
        setup.commit()

        migration_connection = test_engine.connect()
        writer = test_engine.connect()
        observer = None
        executor = ThreadPoolExecutor(max_workers=2)
        downgrade_ready = Event()
        release_downgrade = Event()
        writer_attempted = Event()
        futures = []
        try:
            for connection in (migration_connection, writer):
                connection.exec_driver_sql(f'SET search_path TO "{schema}"')
                connection.commit()

            migration_pid = migration_connection.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()
            writer_pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
            writer.commit()

            def run_downgrade():
                try:
                    command.downgrade(
                        _alembic_config(migration_connection), "0008_evidence_reviews"
                    )
                    downgrade_ready.set()
                    if not release_downgrade.wait(timeout=15):
                        raise TimeoutError("test did not release downgrade transaction")
                    migration_connection.commit()
                    return "downgraded"
                except BaseException:
                    migration_connection.rollback()
                    raise

            def write_security_state():
                writer_attempted.set()
                try:
                    writer.execute(
                        text("UPDATE users SET auth_version = 2 WHERE id = :id"),
                        {"id": user_id},
                    )
                    writer.commit()
                    return "committed"
                except Exception as exc:
                    writer.rollback()
                    sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
                    if sqlstate == "42703":
                        return sqlstate
                    raise

            downgrade_future = executor.submit(run_downgrade)
            futures.append(downgrade_future)
            assert downgrade_ready.wait(timeout=12)

            observer = test_engine.connect()
            held_locks = observer.execute(
                text(
                    "SELECT relation.relname, locks.mode, locks.granted "
                    "FROM pg_locks AS locks "
                    "JOIN pg_class AS relation ON relation.oid = locks.relation "
                    "JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace "
                    "WHERE locks.pid = :pid AND namespace.nspname = :schema "
                    "AND locks.mode = 'AccessExclusiveLock' AND locks.granted"
                ),
                {"pid": migration_pid, "schema": schema},
            ).all()
            observer.close()
            observer = None
            held_relations = {row.relname for row in held_locks}
            assert {"projects", "users", "memberships"}.issubset(held_relations)

            writer_future = executor.submit(write_security_state)
            futures.append(writer_future)
            assert writer_attempted.wait(timeout=3)

            deadline = time.monotonic() + 8
            writer_waiting = False
            while time.monotonic() < deadline:
                observer = test_engine.connect()
                try:
                    waits = observer.execute(
                        text(
                            "SELECT activity.wait_event_type, relation.relname, "
                            "locks.mode, locks.granted "
                            "FROM pg_stat_activity AS activity "
                            "JOIN pg_locks AS locks ON locks.pid = activity.pid "
                            "JOIN pg_class AS relation ON relation.oid = locks.relation "
                            "JOIN pg_namespace AS namespace "
                            "ON namespace.oid = relation.relnamespace "
                            "WHERE activity.pid = :pid AND namespace.nspname = :schema "
                            "AND NOT locks.granted"
                        ),
                        {"pid": writer_pid, "schema": schema},
                    ).all()
                finally:
                    observer.close()
                    observer = None
                if any(
                    row.wait_event_type == "Lock"
                    and row.relname == "users"
                    and row.mode == "RowExclusiveLock"
                    and not row.granted
                    for row in waits
                ):
                    writer_waiting = True
                    break
                time.sleep(0.02)
            assert writer_waiting

            release_downgrade.set()
            assert downgrade_future.result(timeout=15) == "downgraded"
            assert writer_future.result(timeout=15) == "42703"

            with test_engine.connect() as verify:
                verify.exec_driver_sql(f'SET search_path TO "{schema}"')
                assert _revision(verify) == "0008_evidence_reviews"
                assert verify.execute(text("SELECT to_regclass('users')")).scalar_one() is not None
                assert (
                    verify.execute(text("SELECT to_regclass('projects')")).scalar_one() is not None
                )
                assert verify.execute(text("SELECT to_regclass('tasks')")).scalar_one() is not None
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM information_schema.columns "
                            "WHERE table_schema = current_schema() AND table_name = 'users' "
                            "AND column_name = 'auth_version'"
                        )
                    ).scalar_one()
                    == 0
                )
                assert (
                    verify.execute(
                        text("SELECT id FROM users WHERE id = :id"), {"id": user_id}
                    ).scalar_one()
                    == user_id
                )
                assert verify.execute(
                    text("SELECT id, role FROM memberships WHERE id = :id"),
                    {"id": membership_id},
                ).one() == (membership_id, "leader")
                assert verify.execute(
                    text("SELECT id, project_id FROM milestones WHERE id = :id"),
                    {"id": milestone_id},
                ).one() == (milestone_id, project_id)
                assert verify.execute(
                    text("SELECT id, milestone_id, assignee_user_id FROM tasks WHERE id = :id"),
                    {"id": task_id},
                ).one() == (task_id, milestone_id, user_id)
        finally:
            release_downgrade.set()
            for future in futures:
                try:
                    future.result(timeout=20)
                except BaseException:
                    pass
            executor.shutdown(wait=True, cancel_futures=True)
            for connection in (observer, migration_connection, writer):
                if connection is not None:
                    try:
                        if not connection.closed:
                            connection.rollback()
                            connection.exec_driver_sql("RESET search_path")
                            connection.exec_driver_sql("RESET lock_timeout")
                            connection.exec_driver_sql("RESET statement_timeout")
                            connection.commit()
                    except BaseException:
                        connection.invalidate()
                    finally:
                        connection.close()
