import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import event, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlmodel import Session

from alembic import command
from backend.app.models import (
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceSubmission,
    Membership,
    Project,
    ProjectRole,
    Task,
    User,
    utc_now,
)

PYTHON_STRIP_WHITESPACE_CODEPOINTS = (
    9,
    10,
    11,
    12,
    13,
    28,
    29,
    30,
    31,
    32,
    133,
    160,
    5760,
    *range(8192, 8203),
    8232,
    8233,
    8239,
    8287,
    12288,
)


@contextmanager
def _schema_connection(test_engine, schema: str) -> Iterator:
    """Use a temporary search_path and never return it contaminated to the pool."""
    connection = test_engine.connect()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        yield connection
    except BaseException as original:
        try:
            _restore_and_close(connection)
        except BaseException as cleanup_error:
            original.add_note(f"Connection cleanup also failed: {cleanup_error!r}")
        raise
    else:
        _restore_and_close(connection)


def _restore_and_close(connection) -> None:
    """Reset session settings before pool return; discard the connection if unsure."""
    try:
        if not connection.closed:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql("RESET lock_timeout")
            connection.exec_driver_sql("RESET statement_timeout")
            connection.commit()
    except BaseException:
        connection.invalidate()
        raise
    finally:
        connection.close()


def _review_context(session: Session, label: str):
    reviewer = User(
        email=f"stage5-reviewer-{label}-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    submitter = User(
        email=f"stage5-submitter-{label}-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    session.add_all([reviewer, submitter])
    session.flush()
    project = Project(name=f"Review project {label}", created_by_user_id=reviewer.id)
    session.add(project)
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=reviewer.id,
            role=ProjectRole.LEADER,
        )
    )
    task = Task(
        project_id=project.id,
        title="Review task",
        assignee_user_id=submitter.id,
        created_by_user_id=submitter.id,
    )
    session.add(task)
    session.flush()
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=submitter.id,
        explanation="Evidence for review",
    )
    session.add(submission)
    session.commit()
    session.refresh(submission)
    return reviewer, submitter, project, submission


def _persist_review(session, reviewer, project, submission, decision, feedback=None):
    review = EvidenceReview(
        project_id=project.id,
        submission_id=submission.id,
        reviewer_user_id=reviewer.id,
        decision=decision,
        feedback=feedback,
    )
    session.add(review)
    session.commit()
    session.refresh(review)
    return review


@pytest.mark.parametrize(
    ("decision", "feedback"),
    [
        (EvidenceReviewDecision.APPROVED, None),
        (EvidenceReviewDecision.APPROVED, "Looks good"),
        (EvidenceReviewDecision.CHANGES_REQUESTED, "Please clarify the result"),
        (EvidenceReviewDecision.REJECTED, "The evidence does not meet the requirement"),
    ],
)
def test_valid_evidence_reviews_persist(session, decision, feedback):
    reviewer, _, project, submission = _review_context(session, "valid")
    review = _persist_review(session, reviewer, project, submission, decision, feedback)
    assert review.decision == decision
    assert review.feedback == feedback
    assert review.created_at.tzinfo is not None


@pytest.mark.parametrize(
    ("decision", "feedback"),
    [
        ("invalid", "reason"),
        ("changes_requested", None),
        ("rejected", ""),
        ("rejected", "   "),
        ("approved", " leading"),
        ("approved", "trailing "),
        ("approved", "\t"),
        ("approved", "x" * 5001),
    ],
)
def test_database_rejects_invalid_review_values(session, decision, feedback):
    reviewer, _, project, submission = _review_context(session, "invalid")
    session.add(
        EvidenceReview(
            project_id=project.id,
            submission_id=submission.id,
            reviewer_user_id=reviewer.id,
            decision=decision,
            feedback=feedback,
        )
    )
    with pytest.raises(DBAPIError):
        session.commit()
    session.rollback()


@pytest.mark.parametrize("length", [1, 5000])
def test_feedback_length_boundaries_are_accepted(session, length):
    reviewer, _, project, submission = _review_context(session, "length")
    review = _persist_review(session, reviewer, project, submission, "rejected", "x" * length)
    assert len(review.feedback) == length


def test_database_feedback_trimming_matches_python_strip_whitespace(session):
    reviewer, _, project, submission = _review_context(session, "unicode-trim")
    whitespace = tuple(chr(codepoint) for codepoint in PYTHON_STRIP_WHITESPACE_CODEPOINTS)
    assert all(character.isspace() for character in whitespace)
    assert set(whitespace) == {
        chr(codepoint) for codepoint in range(0x110000) if chr(codepoint).isspace()
    }

    def assert_direct_write_rejected(feedback):
        session.add(
            EvidenceReview(
                project_id=project.id,
                submission_id=submission.id,
                reviewer_user_id=reviewer.id,
                decision="rejected",
                feedback=feedback,
            )
        )
        with pytest.raises(DBAPIError):
            session.commit()
        session.rollback()

    # Direct DB writes must reject each Python-stripped character alone and
    # at either edge. This includes tabs, LF, CR, NBSP and Unicode separators.
    for character in whitespace:
        for feedback in (character, f"{character}value", f"value{character}"):
            assert feedback != feedback.strip()
            assert_direct_write_rejected(feedback)
    for feedback in (" \u00a0value\u202f ", "\t\nvalue\r"):
        assert feedback != feedback.strip()
        assert_direct_write_rejected(feedback)

    internal_whitespace = "left" + "".join(whitespace) + "right"
    assert internal_whitespace == internal_whitespace.strip()
    accepted = _persist_review(
        session, reviewer, project, submission, "changes_requested", internal_whitespace
    )
    assert accepted.feedback == internal_whitespace

    # U+200B is not Python whitespace; validation must not normalize it away.
    reviewer, _, project, submission = _review_context(session, "unicode-preserved")
    non_whitespace = "\u200bvalue\u200b"
    assert non_whitespace == non_whitespace.strip()
    accepted = _persist_review(session, reviewer, project, submission, "approved", non_whitespace)
    assert accepted.feedback == non_whitespace


def test_database_rejects_duplicate_review_for_submission(session):
    reviewer, _, project, submission = _review_context(session, "duplicate")
    _persist_review(session, reviewer, project, submission, "approved")
    session.add(
        EvidenceReview(
            project_id=project.id,
            submission_id=submission.id,
            reviewer_user_id=reviewer.id,
            decision="rejected",
            feedback="A second final decision",
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_rejects_cross_project_submission_reference(session):
    reviewer_a, _, project_a, _ = _review_context(session, "foreign-a")
    _, _, project_b, submission_b = _review_context(session, "foreign-b")
    session.add(
        EvidenceReview(
            project_id=project_a.id,
            submission_id=submission_b.id,
            reviewer_user_id=reviewer_a.id,
            decision="approved",
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    assert session.get(Project, project_b.id) is not None


@pytest.mark.parametrize("invalid_field", ["project_id", "submission_id", "reviewer_user_id"])
def test_database_rejects_invalid_review_foreign_keys(session, invalid_field):
    reviewer, _, project, submission = _review_context(session, "bad-fk")
    values = {
        "project_id": project.id,
        "submission_id": submission.id,
        "reviewer_user_id": reviewer.id,
        "decision": "approved",
    }
    values[invalid_field] = uuid4()
    session.add(EvidenceReview(**values))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_trigger_rejects_self_review(session):
    _, submitter, project, submission = _review_context(session, "self")
    session.add(
        EvidenceReview(
            project_id=project.id,
            submission_id=submission.id,
            reviewer_user_id=submitter.id,
            decision="approved",
        )
    )
    with pytest.raises(DBAPIError, match="cannot review"):
        session.commit()
    session.rollback()


def test_reviews_are_immutable_and_preserve_reviewer_identity(session):
    reviewer, _, project, submission = _review_context(session, "immutable")
    review = _persist_review(session, reviewer, project, submission, "approved")
    for statement in (
        "UPDATE evidence_reviews SET decision = 'rejected' WHERE id = :id",
        "DELETE FROM evidence_reviews WHERE id = :id",
        "TRUNCATE TABLE evidence_reviews",
        "TRUNCATE TABLE projects CASCADE",
    ):
        with pytest.raises(DBAPIError):
            session.execute(text(statement), {"id": review.id})
            session.commit()
        session.rollback()
    with pytest.raises(IntegrityError):
        session.execute(text("DELETE FROM users WHERE id = :id"), {"id": reviewer.id})
        session.commit()
    session.rollback()
    row = session.get(EvidenceReview, review.id)
    assert row is not None and row.reviewer_user_id == reviewer.id


def test_review_history_survives_reviewer_role_change_and_removal(session):
    reviewer, _, project, submission = _review_context(session, "membership-history")
    review = _persist_review(session, reviewer, project, submission, "approved")
    successor = User(
        email=f"stage5-successor-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    session.add(successor)
    session.flush()
    episode = session.scalars(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.user_id == reviewer.id,
            Membership.left_at.is_(None),
        )
    ).one()
    episode.left_at = utc_now()
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=successor.id,
            role=ProjectRole.LEADER,
        )
    )
    session.add(
        Membership(
            project_id=project.id,
            user_id=reviewer.id,
            role=ProjectRole.STUDENT,
        )
    )
    session.commit()

    current_episode = session.scalars(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.user_id == reviewer.id,
            Membership.left_at.is_(None),
        )
    ).one()
    current_episode.left_at = utc_now()
    session.commit()
    retained = session.get(EvidenceReview, review.id)
    assert retained is not None
    assert retained.reviewer_user_id == reviewer.id


def test_evidence_review_migration_upgrade_and_downgrade(test_engine):
    schema = f"stage5_review_migration_{uuid4().hex}"
    with test_engine.connect() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        connection.commit()
        try:
            connection.exec_driver_sql(f'SET search_path TO "{schema}"')
            connection.commit()
            config = Config("alembic.ini")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
            connection.commit()
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0025_notification_fanout_retry"
            )
            assert connection.execute(text("SELECT to_regclass('evidence_reviews')")).scalar_one()
            command.downgrade(config, "0007_identity_truncate_guard")
            connection.commit()
            assert (
                connection.execute(text("SELECT to_regclass('evidence_reviews')")).scalar_one()
                is None
            )
            command.upgrade(config, "head")
            connection.commit()
        finally:
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()


def _migration_schema(test_engine, prefix):
    schema = f"stage5_review_{prefix}_{uuid4().hex}"
    connection = test_engine.connect()
    try:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        connection.commit()
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        connection.commit()
        return connection, schema, config
    except BaseException as original:
        try:
            _restore_and_close(connection)
        except BaseException as cleanup_error:
            original.add_note(f"Migration setup connection cleanup failed: {cleanup_error!r}")
        try:
            with test_engine.begin() as cleanup:
                cleanup.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        except BaseException as cleanup_error:
            original.add_note(f"Migration setup schema cleanup failed: {cleanup_error!r}")
        raise


class _MigrationConcurrencyResources:
    """Own the isolated schema and every connection used by the lock test."""

    def __init__(self, test_engine):
        self.engine = test_engine
        self.schema = f"stage5_review_parent_lock_{uuid4().hex}"
        self.connections = []
        self.listeners = []
        self.primary = None

    def connect(self):
        connection = self.engine.connect()
        # Track before changing session state so even a failed SET is cleaned.
        self.connections.append(connection)
        connection.exec_driver_sql(f'SET search_path TO "{self.schema}"')
        connection.commit()
        return connection

    def add_listener(self, target, identifier, callback):
        event.listen(target, identifier, callback)
        self.listeners.append((target, identifier, callback))

    def prepare(self):
        with self.engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{self.schema}"')
        self.primary = self.connect()
        config = Config("alembic.ini")
        config.attributes["connection"] = self.primary
        command.upgrade(config, "head")
        self.primary.commit()

    def cleanup(self):
        errors = []
        for target, identifier, callback in self.listeners:
            try:
                event.remove(target, identifier, callback)
            except BaseException as exc:
                errors.append(exc)
        for connection in self.connections:
            try:
                _restore_and_close(connection)
            except BaseException as exc:
                errors.append(exc)
        # This name is generated by this test; cleanup never targets public or
        # another application schema, including after partial schema creation.
        try:
            with self.engine.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE')
        except BaseException as exc:
            errors.append(exc)
        return errors


@contextmanager
def _migration_concurrency_scope(test_engine) -> Iterator[_MigrationConcurrencyResources]:
    resources = _MigrationConcurrencyResources(test_engine)
    try:
        resources.prepare()
        yield resources
    except BaseException as original:
        cleanup_errors = resources.cleanup()
        if cleanup_errors:
            original.add_note(
                "Migration concurrency cleanup errors: "
                + "; ".join(repr(error) for error in cleanup_errors)
            )
        raise
    else:
        cleanup_errors = resources.cleanup()
        if cleanup_errors:
            primary_error = cleanup_errors[0]
            if len(cleanup_errors) > 1:
                primary_error.add_note(
                    "Additional migration concurrency cleanup errors: "
                    + "; ".join(repr(error) for error in cleanup_errors[1:])
                )
            raise primary_error


def test_exceptional_schema_connection_cleanup_does_not_leak_pool_search_path(test_engine):
    schema = f"stage5_review_cleanup_{uuid4().hex}"
    with test_engine.begin() as setup:
        setup.execute(text(f'CREATE SCHEMA "{schema}"'))
        setup.execute(text(f'CREATE TABLE "{schema}".pool_leak_marker (id integer)'))

    with pytest.raises(RuntimeError, match="injected migration failure"):
        with _schema_connection(test_engine, schema) as connection:
            connection.exec_driver_sql("SET lock_timeout = '5s'")
            connection.exec_driver_sql("SET statement_timeout = '15s'")
            connection.commit()
            raise RuntimeError("injected migration failure")

    # QueuePool normally checks the same connection back out first. Confirm its
    # session state was reset before that can happen and no deleted schema is
    # still ahead of the normal test schema.
    with test_engine.connect() as checkout:
        search_path = checkout.exec_driver_sql("SHOW search_path").scalar_one()
        assert schema not in search_path
        assert (
            checkout.exec_driver_sql("SELECT to_regclass('pool_leak_marker')").scalar_one() is None
        )
        assert checkout.exec_driver_sql("SHOW lock_timeout").scalar_one() == "0"
        assert checkout.exec_driver_sql("SHOW statement_timeout").scalar_one() == "0"
    with test_engine.begin() as cleanup:
        cleanup.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))


def test_migration_concurrency_setup_failure_cleans_all_acquired_resources(test_engine):
    resources = None
    acquired_connection = None
    with pytest.raises(RuntimeError, match="injected setup failure"):
        with _migration_concurrency_scope(test_engine) as resources:
            acquired_connection = resources.primary
            acquired_connection.exec_driver_sql("SET lock_timeout = '3s'")
            acquired_connection.exec_driver_sql("SET statement_timeout = '9s'")
            acquired_connection.commit()
            # Fail during setup, after the isolated schema, migration, and first
            # configured connection exist but before writer/migration workers.
            raise RuntimeError("injected setup failure")

    assert resources is not None
    assert len(resources.connections) == 1
    assert all(connection.closed for connection in resources.connections)
    with test_engine.connect() as checkout:
        assert (
            checkout.execute(
                text("SELECT to_regnamespace(:schema)"),
                {"schema": resources.schema},
            ).scalar_one()
            is None
        )
        search_path = checkout.exec_driver_sql("SHOW search_path").scalar_one()
        assert resources.schema not in search_path
        assert checkout.exec_driver_sql("SHOW lock_timeout").scalar_one() == "0"
        assert checkout.exec_driver_sql("SHOW statement_timeout").scalar_one() == "0"
        normal_revision = checkout.exec_driver_sql(
            "SELECT version_num FROM public.alembic_version"
        ).scalar_one()
        assert normal_revision == "0025_notification_fanout_retry"


def test_evidence_review_downgrade_refuses_existing_history(test_engine):
    connection, schema, config = _migration_schema(test_engine, "history")
    user_id, other_id, project_id, task_id, submission_id = [uuid4() for _ in range(5)]
    try:
        connection.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at, "
                "email_verification_state) VALUES (:id, :email, 'hash', true, now(), "
                "'legacy_unverified'), "
                "(:other, :other_email, 'hash', true, now(), 'legacy_unverified')"
            ),
            {
                "id": user_id,
                "email": f"migration-review-{user_id}@example.edu",
                "other": other_id,
                "other_email": f"migration-submit-{other_id}@example.edu",
            },
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Review test', '', :user, now())"
            ),
            {"id": project_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                "VALUES (:id, :project, :user, 'leader', now())"
            ),
            {"id": uuid4(), "project": project_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO tasks (id, project_id, title, description, status, priority, "
                "assignee_user_id, created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, 'task', '', 'todo', 'medium', :assignee, "
                ":creator, now(), now())"
            ),
            {"id": task_id, "project": project_id, "assignee": other_id, "creator": other_id},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_submissions (id, project_id, task_id, submitted_by_user_id, "
                "explanation, status, created_at) VALUES (:id, :project, :task, :submitter, "
                "'explanation', 'submitted', now())"
            ),
            {"id": submission_id, "project": project_id, "task": task_id, "submitter": other_id},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_reviews (id, project_id, submission_id, reviewer_user_id, "
                "decision, feedback, created_at) VALUES (:id, :project, :submission, :reviewer, "
                "'approved', NULL, now())"
            ),
            {
                "id": uuid4(),
                "project": project_id,
                "submission": submission_id,
                "reviewer": user_id,
            },
        )
        connection.commit()
        with pytest.raises(RuntimeError, match="review history exists"):
            command.downgrade(config, "0007_identity_truncate_guard")
        connection.rollback()
    finally:
        connection.exec_driver_sql("RESET search_path")
        connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        connection.commit()
        connection.close()


def test_review_downgrade_lock_blocks_concurrent_insertion(test_engine):
    connection, schema, config = _migration_schema(test_engine, "race")
    history_check_entered = Event()
    resume_downgrade = Event()

    def pause_history_check(conn, cursor, statement, parameters, context, executemany):
        del conn, cursor, parameters, context, executemany
        normalized = " ".join(statement.upper().split())
        if normalized == "SELECT EXISTS (SELECT 1 FROM EVIDENCE_REVIEWS)":
            history_check_entered.set()
            if not resume_downgrade.wait(timeout=10):
                raise TimeoutError("test did not resume review downgrade")

    event.listen(test_engine, "before_cursor_execute", pause_history_check)

    def downgrade():
        command.downgrade(config, "0007_identity_truncate_guard")
        connection.commit()

    def insert_review():
        with test_engine.connect() as writer:
            writer.exec_driver_sql(f'SET search_path TO "{schema}"')
            writer.commit()
            writer.exec_driver_sql("SET LOCAL lock_timeout = '1500ms'")
            try:
                writer.execute(
                    text(
                        "INSERT INTO evidence_reviews (id, project_id, submission_id, "
                        "reviewer_user_id, decision, created_at) "
                        "VALUES (:id, :project, :submission, :reviewer, 'approved', now())"
                    ),
                    {
                        "id": uuid4(),
                        "project": uuid4(),
                        "submission": uuid4(),
                        "reviewer": uuid4(),
                    },
                )
                writer.commit()
                return "inserted"
            except DBAPIError as error:
                writer.rollback()
                return getattr(error.orig, "sqlstate", None)
            finally:
                writer.exec_driver_sql("RESET search_path")
                writer.commit()

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            downgrade_future = executor.submit(downgrade)
            assert history_check_entered.wait(timeout=10)
            insert_future = executor.submit(insert_review)
            assert insert_future.result(timeout=5) == "55P03"
            resume_downgrade.set()
            downgrade_future.result(timeout=10)
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0007_identity_truncate_guard"
        )
    finally:
        resume_downgrade.set()
        event.remove(test_engine, "before_cursor_execute", pause_history_check)
        connection.exec_driver_sql("RESET search_path")
        connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        connection.commit()
        connection.close()


def test_review_downgrade_locks_project_before_review_table(test_engine):
    with _migration_concurrency_scope(test_engine) as resources:
        schema = resources.schema
        connection = resources.primary
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.downgrade(config, "0008_evidence_reviews")
        connection.commit()
        reviewer_id, submitter_id, project_id, task_id, submission_id = [uuid4() for _ in range(5)]
        connection.execute(
            text(
                "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                "VALUES (:reviewer, :reviewer_email, 'hash', true, now()), "
                "(:submitter, :submitter_email, 'hash', true, now())"
            ),
            {
                "reviewer": reviewer_id,
                "reviewer_email": f"lock-reviewer-{reviewer_id}@example.edu",
                "submitter": submitter_id,
                "submitter_email": f"lock-submitter-{submitter_id}@example.edu",
            },
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                "VALUES (:id, 'Lock order project', '', :reviewer, now())"
            ),
            {"id": project_id, "reviewer": reviewer_id},
        )
        connection.execute(
            text(
                "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                "VALUES (:id, :project, :reviewer, 'leader', now())"
            ),
            {"id": uuid4(), "project": project_id, "reviewer": reviewer_id},
        )
        connection.execute(
            text(
                "INSERT INTO tasks (id, project_id, title, description, status, priority, "
                "assignee_user_id, created_by_user_id, created_at, updated_at) "
                "VALUES (:id, :project, 'Lock task', '', 'todo', 'medium', :submitter, "
                ":submitter, now(), now())"
            ),
            {"id": task_id, "project": project_id, "submitter": submitter_id},
        )
        connection.execute(
            text(
                "INSERT INTO evidence_submissions (id, project_id, task_id, submitted_by_user_id, "
                "explanation, status, created_at) VALUES (:id, :project, :task, :submitter, "
                "'lock-order test', 'submitted', now())"
            ),
            {
                "id": submission_id,
                "project": project_id,
                "task": task_id,
                "submitter": submitter_id,
            },
        )
        connection.commit()

        writer = resources.connect()
        writer.execute(
            text("SELECT id FROM projects WHERE id = :id FOR UPDATE"),
            {"id": project_id},
        ).one()
        migration_connection = resources.connect()
        migration_connection.exec_driver_sql("SET lock_timeout = '5000ms'")
        migration_connection.exec_driver_sql("SET statement_timeout = '15000ms'")
        migration_connection.commit()
        migration_pid = migration_connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_attempted = Event()

        def observe_ordered_lock_attempt(conn, cursor, statement, parameters, context, executemany):
            del conn, cursor, parameters, context, executemany
            normalized = " ".join(statement.upper().split())
            if normalized.startswith(
                "LOCK TABLE PROJECTS, EVIDENCE_SUBMISSIONS, EVIDENCE_REVIEWS "
                "IN ACCESS EXCLUSIVE MODE"
            ):
                migration_attempted.set()

        resources.add_listener(test_engine, "before_cursor_execute", observe_ordered_lock_attempt)

        def downgrade():
            config = Config("alembic.ini")
            config.attributes["connection"] = migration_connection
            try:
                command.downgrade(config, "0007_identity_truncate_guard")
                migration_connection.commit()
                return "downgraded"
            except RuntimeError as exc:
                migration_connection.rollback()
                if "review history exists" in str(exc):
                    return "refused-existing-history"
                raise

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(downgrade)
            assert migration_attempted.wait(timeout=5)
            deadline = time.monotonic() + 5
            is_waiting_on_project = False
            while time.monotonic() < deadline:
                with test_engine.connect() as observer:
                    lock_waits = observer.execute(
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
                if any(
                    wait.wait_event_type == "Lock"
                    and wait.relname == "projects"
                    and wait.mode == "AccessExclusiveLock"
                    and wait.granted is False
                    for wait in lock_waits
                ):
                    is_waiting_on_project = True
                    break
                time.sleep(0.02)
            assert is_waiting_on_project

            # The migration is queued at the project lock. It must not yet own
            # the review lock, so an ordinary review writer can acquire it.
            with _schema_connection(test_engine, schema) as observer:
                observer.exec_driver_sql("LOCK TABLE evidence_reviews IN ROW EXCLUSIVE MODE NOWAIT")
                observer.commit()

            writer.execute(
                text(
                    "INSERT INTO evidence_reviews "
                    "(id, project_id, submission_id, reviewer_user_id, decision, created_at) "
                    "VALUES (:id, :project, :submission, :reviewer, 'approved', now())"
                ),
                {
                    "id": uuid4(),
                    "project": project_id,
                    "submission": submission_id,
                    "reviewer": reviewer_id,
                },
            )
            writer.commit()
            assert future.result(timeout=10) == "refused-existing-history"

        with _schema_connection(test_engine, schema) as verify:
            assert (
                verify.execute(
                    text("SELECT count(*) FROM evidence_reviews WHERE submission_id = :id"),
                    {"id": submission_id},
                ).scalar_one()
                == 1
            )
            assert (
                verify.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0008_evidence_reviews"
            )

    assert all(connection.closed for connection in resources.connections)
    with test_engine.connect() as verify_normal_schema:
        assert (
            verify_normal_schema.execute(
                text("SELECT version_num FROM public.alembic_version")
            ).scalar_one()
            == "0025_notification_fanout_retry"
        )
