import os
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlmodel import Session

from alembic import command
from backend.app.evidence_recovery import recover_orphaned_evidence
from backend.app.evidence_storage_admin import initialize_evidence_storage
from backend.app.models import (
    EvidenceFile,
    EvidenceScanStatus,
    EvidenceStorageIdentity,
    EvidenceSubmission,
    EvidenceSubmissionStatus,
    Project,
    Task,
    User,
)
from backend.app.schemas import ProjectCreate
from backend.app.services import create_project_with_leader
from backend.app.storage import EvidenceStorageError, PrivateEvidenceStorage


def create_project(session: Session, label: str) -> tuple[User, Project]:
    user = User(
        email=f"stage4-{label}-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    project, _ = create_project_with_leader(
        session, user, ProjectCreate(name=f"Evidence project {label}")
    )
    return user, project


def create_task(session: Session, user: User, project: Project) -> Task:
    task = Task(
        project_id=project.id,
        title="Evidence task",
        assignee_user_id=user.id,
        created_by_user_id=user.id,
    )
    session.add(task)
    session.commit()
    session.refresh(task)
    return task


def create_submission(
    session: Session, user: User, project: Project, task: Task
) -> EvidenceSubmission:
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=user.id,
        explanation="A valid evidence explanation",
    )
    session.add(submission)
    session.commit()
    session.refresh(submission)
    return submission


def test_evidence_records_persist_with_opaque_unique_keys_and_aware_timestamps(session):
    leader, project = create_project(session, "persist")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    evidence_file = EvidenceFile(
        submission_id=submission.id,
        storage_key=uuid4(),
        original_filename="prototype.pdf",
        media_type="application/pdf",
        byte_size=4,
        sha256="a" * 64,
        scan_status=EvidenceScanStatus.NOT_SCANNED,
    )
    session.add(evidence_file)
    session.commit()
    session.refresh(evidence_file)

    assert submission.status == EvidenceSubmissionStatus.SUBMITTED
    assert submission.created_at.tzinfo is not None
    assert evidence_file.created_at.tzinfo is not None
    assert evidence_file.byte_size == 4
    assert evidence_file.scan_status == EvidenceScanStatus.NOT_SCANNED
    assert evidence_file.storage_key != evidence_file.id


def test_evidence_submission_composite_task_project_foreign_key(session):
    first_user, first_project = create_project(session, "first")
    second_user, second_project = create_project(session, "second")
    foreign_task = create_task(session, second_user, second_project)

    session.add(
        EvidenceSubmission(
            project_id=first_project.id,
            task_id=foreign_task.id,
            submitted_by_user_id=first_user.id,
            explanation="Must not cross projects",
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_rejects_duplicate_opaque_storage_keys(session):
    leader, project = create_project(session, "duplicate-storage-key")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    storage_key = uuid4()
    for filename in ("one.txt", "two.txt"):
        session.add(
            EvidenceFile(
                submission_id=submission.id,
                storage_key=storage_key,
                original_filename=filename,
                media_type="text/plain",
                byte_size=1,
                sha256="e" * 64,
            )
        )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "approved"),
        ("explanation", "   "),
        ("explanation", "x" * 5001),
    ],
)
def test_database_rejects_invalid_evidence_submission_values(session, field, value):
    leader, project = create_project(session, f"invalid-submission-{field}")
    task = create_task(session, leader, project)
    invalid_values = {
        "project_id": project.id,
        "task_id": task.id,
        "submitted_by_user_id": leader.id,
        "explanation": "A valid explanation",
        "status": EvidenceSubmissionStatus.SUBMITTED,
    }
    invalid_values[field] = value
    session.add(EvidenceSubmission(**invalid_values))
    with pytest.raises(DBAPIError):
        session.commit()
    session.rollback()


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("media_type", "application/octet-stream"),
        ("byte_size", 0),
        ("sha256", "invalid"),
        ("scan_status", "safe"),
    ],
)
def test_database_rejects_invalid_evidence_file_metadata(session, column, value):
    leader, project = create_project(session, f"invalid-file-{column}")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    invalid_values = {
        "submission_id": submission.id,
        "storage_key": uuid4(),
        "original_filename": "valid.txt",
        "media_type": "text/plain",
        "byte_size": 1,
        "sha256": "b" * 64,
        "scan_status": EvidenceScanStatus.NOT_SCANNED,
    }
    invalid_values[column] = value
    session.add(EvidenceFile(**invalid_values))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_prevents_evidence_content_or_metadata_updates_and_deletes(session):
    leader, project = create_project(session, "immutable")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    evidence_file = EvidenceFile(
        submission_id=submission.id,
        storage_key=uuid4(),
        original_filename="immutable.txt",
        media_type="text/plain",
        byte_size=1,
        sha256="c" * 64,
    )
    session.add(evidence_file)
    session.commit()

    statements = (
        ("UPDATE evidence_submissions SET explanation = 'changed' WHERE id = :id", submission.id),
        ("UPDATE evidence_submissions SET status = 'submitted' WHERE id = :id", submission.id),
        ("DELETE FROM evidence_submissions WHERE id = :id", submission.id),
        (
            "UPDATE evidence_files SET original_filename = 'changed' WHERE id = :id",
            evidence_file.id,
        ),
        ("DELETE FROM evidence_files WHERE id = :id", evidence_file.id),
    )
    for statement, record_id in statements:
        with pytest.raises(DBAPIError):
            session.execute(text(statement), {"id": record_id})
            session.commit()
        session.rollback()

    for statement in (
        "TRUNCATE TABLE evidence_files",
        "TRUNCATE TABLE projects CASCADE",
    ):
        with pytest.raises(DBAPIError):
            session.execute(text(statement))
            session.commit()
        session.rollback()

    assert session.get(EvidenceSubmission, submission.id) is not None
    assert session.get(EvidenceFile, evidence_file.id) is not None


def test_evidence_foreign_keys_restrict_task_user_and_submission_deletion(session):
    leader, project = create_project(session, "restrict")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    evidence_file = EvidenceFile(
        submission_id=submission.id,
        storage_key=uuid4(),
        original_filename="retained.txt",
        media_type="text/plain",
        byte_size=1,
        sha256="d" * 64,
    )
    session.add(evidence_file)
    session.commit()

    for statement, record_id in (
        ("DELETE FROM evidence_submissions WHERE id = :id", submission.id),
        ("DELETE FROM tasks WHERE id = :id", task.id),
        ("DELETE FROM users WHERE id = :id", leader.id),
    ):
        with pytest.raises(DBAPIError):
            session.execute(text(statement), {"id": record_id})
            session.commit()
        session.rollback()


def test_evidence_migration_upgrade_downgrade_and_data_guard(test_engine):
    schema_name = f"stage4_migration_test_{uuid4().hex}"
    with test_engine.connect() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema_name}"')
        connection.commit()
        try:
            connection.exec_driver_sql(f'SET search_path TO "{schema_name}"')
            connection.commit()
            config = Config("alembic.ini")
            config.attributes["connection"] = connection

            command.upgrade(config, "head")
            connection.commit()
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0007_identity_truncate_guard"
            assert connection.execute(
                text("SELECT to_regclass('evidence_submissions')")
            ).scalar_one()
            assert connection.execute(
                text("SELECT to_regclass('evidence_files')")
            ).scalar_one()

            identity = uuid4()
            connection.execute(
                text(
                    "INSERT INTO evidence_storage_identities "
                    "(singleton_id, identity, created_at) VALUES (1, :identity, now())"
                ),
                {"identity": identity},
            )
            connection.commit()
            with pytest.raises(RuntimeError, match="identity"):
                command.downgrade(config, "0004_evidence_submissions")
            connection.rollback()
            # Remove this synthetic identity only inside the isolated migration
            # schema so the empty-history downgrade path can be exercised.
            connection.execute(
                text(
                    "ALTER TABLE evidence_storage_identities "
                    "DISABLE TRIGGER trg_evidence_storage_identity_immutable"
                )
            )
            connection.execute(
                text("DELETE FROM evidence_storage_identities WHERE singleton_id = 1")
            )
            connection.execute(
                text(
                    "ALTER TABLE evidence_storage_identities "
                    "ENABLE TRIGGER trg_evidence_storage_identity_immutable"
                )
            )
            connection.commit()

            command.downgrade(config, "0003_stage3_integrity")
            connection.commit()
            assert connection.execute(
                text("SELECT to_regclass('evidence_submissions')")
            ).scalar_one() is None
            command.upgrade(config, "head")
            connection.commit()

            user_id, project_id, membership_id, task_id, submission_id = [
                uuid4() for _ in range(5)
            ]
            connection.execute(
                text(
                    "INSERT INTO users (id, email, password_hash, is_active, created_at) "
                    "VALUES (:id, :email, 'hash', true, now())"
                ),
                {"id": user_id, "email": f"migration-{user_id}@example.edu"},
            )
            connection.execute(
                text(
                    "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                    "VALUES (:id, 'Migration project', '', :user_id, now())"
                ),
                {"id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                    "VALUES (:id, :project_id, :user_id, 'leader', now())"
                ),
                {"id": membership_id, "project_id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO tasks "
                    "(id, project_id, title, description, status, priority, assignee_user_id, "
                    "created_by_user_id, created_at, updated_at) "
                    "VALUES (:id, :project_id, 'Migration task', '', 'todo', 'medium', "
                    ":user_id, :user_id, now(), now())"
                ),
                {"id": task_id, "project_id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO evidence_submissions "
                    "(id, project_id, task_id, submitted_by_user_id, explanation, "
                    "status, created_at) "
                    "VALUES (:id, :project_id, :task_id, :user_id, 'Migration evidence', "
                    "'submitted', now())"
                ),
                {
                    "id": submission_id,
                    "project_id": project_id,
                    "task_id": task_id,
                    "user_id": user_id,
                },
            )
            connection.commit()

            with pytest.raises(RuntimeError, match="historical evidence exists"):
                command.downgrade(config, "0003_stage3_integrity")
            connection.rollback()
            assert connection.execute(
                text("SELECT count(*) FROM evidence_submissions WHERE id = :id"),
                {"id": submission_id},
            ).scalar_one() == 1
        finally:
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
            connection.commit()


def _ensure_storage_identity(session: Session):
    row = session.get(EvidenceStorageIdentity, 1)
    if row is None:
        row = EvidenceStorageIdentity(identity=uuid4())
        session.add(row)
        session.commit()
    return row


def test_storage_pair_initialization_is_idempotent_and_concurrency_safe(
    session, test_engine, tmp_path
):
    _ensure_storage_identity(session)
    root = tmp_path / "paired-evidence"
    start = Barrier(3)

    def initialize():
        start.wait(timeout=5)
        return initialize_evidence_storage(root, database_engine=test_engine)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(initialize)
        second = executor.submit(initialize)
        start.wait(timeout=5)
        identities = {first.result(timeout=15), second.result(timeout=15)}

    assert len(identities) == 1
    identity = identities.pop()
    assert PrivateEvidenceStorage(root, identity).root == root.resolve()
    assert session.get(EvidenceStorageIdentity, 1).identity == identity


def test_recovery_aborts_for_missing_or_mismatched_pairing_without_deleting_files(
    session, test_engine, tmp_path, monkeypatch
):
    from types import SimpleNamespace

    import backend.app.evidence_recovery as recovery

    row = _ensure_storage_identity(session)
    identity = row.identity
    monkeypatch.setattr(
        recovery,
        "get_settings",
        lambda: SimpleNamespace(evidence_orphan_grace_seconds=1),
    )

    missing_root = tmp_path / "missing-identity"
    PrivateEvidenceStorage.initialize_root(missing_root, identity)
    mismatch_root = tmp_path / "mismatch-identity"
    wrong_identity = uuid4()
    PrivateEvidenceStorage.initialize_root(mismatch_root, wrong_identity)
    roots_and_ids = ((missing_root, identity), (mismatch_root, wrong_identity))
    targets = []
    for root, expected in roots_and_ids:
        store = PrivateEvidenceStorage(root, expected)
        key = uuid4()
        target = store.objects_root / str(key)
        target.write_bytes(b"private")
        old = time.time() - 100
        os.utime(target, (old, old))
        targets.append(target)

    # This test-only operation simulates a missing identity in the dedicated
    # test database. Application roles never receive trigger-disable rights.
    with test_engine.begin() as connection:
        connection.execute(
            text(
                "ALTER TABLE evidence_storage_identities "
                "DISABLE TRIGGER trg_evidence_storage_identity_immutable"
            )
        )
        connection.execute(text("DELETE FROM evidence_storage_identities"))
        connection.execute(
            text(
                "ALTER TABLE evidence_storage_identities "
                "ENABLE TRIGGER trg_evidence_storage_identity_immutable"
            )
        )
    session.expire_all()
    with pytest.raises(RuntimeError, match="not initialized"):
        recovery.recover_orphaned_evidence(
            storage_root=missing_root, database_engine=test_engine
        )
    assert targets[0].exists()
    session.add(EvidenceStorageIdentity(identity=identity))
    session.commit()

    with pytest.raises(EvidenceStorageError, match="does not match"):
        recovery.recover_orphaned_evidence(
            storage_root=mismatch_root, database_engine=test_engine
        )
    assert targets[1].exists()


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_recovery_holds_storage_identity_lock_against_changes(
    session, test_engine, tmp_path, monkeypatch, operation
):
    from types import SimpleNamespace

    import backend.app.evidence_recovery as recovery
    from backend.app.storage import PrivateEvidenceStorage

    identity = _ensure_storage_identity(session).identity
    root = tmp_path / f"identity-lock-{operation}"
    PrivateEvidenceStorage.initialize_root(root, identity)
    entered_sweep = Barrier(2)
    release_sweep = Barrier(2)
    original_cleanup = PrivateEvidenceStorage.cleanup_orphans

    def paused_cleanup(storage, *args, **kwargs):
        entered_sweep.wait(timeout=10)
        release_sweep.wait(timeout=10)
        return original_cleanup(storage, *args, **kwargs)

    monkeypatch.setattr(PrivateEvidenceStorage, "cleanup_orphans", paused_cleanup)
    monkeypatch.setattr(
        recovery,
        "get_settings",
        lambda: SimpleNamespace(evidence_orphan_grace_seconds=10),
    )

    def recover():
        return recovery.recover_orphaned_evidence(
            storage_root=root, database_engine=test_engine
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        recovery_future = executor.submit(recover)
        entered_sweep.wait(timeout=10)
        with Session(test_engine) as concurrent:
            concurrent.exec(text("SET LOCAL lock_timeout = '250ms'"))
            statement = (
                "UPDATE evidence_storage_identities SET identity = :identity WHERE singleton_id = 1"
                if operation == "update"
                else "DELETE FROM evidence_storage_identities WHERE singleton_id = 1"
            )
            with pytest.raises(DBAPIError):
                concurrent.exec(text(statement), params={"identity": uuid4()})
            concurrent.rollback()
        release_sweep.wait(timeout=10)
        recovery_future.result(timeout=15)

    assert session.get(EvidenceStorageIdentity, 1).identity == identity


def test_recovery_identity_lock_blocks_concurrent_truncate(
    session, test_engine, tmp_path, monkeypatch
):
    from types import SimpleNamespace

    import backend.app.evidence_recovery as recovery
    from backend.app.storage import PrivateEvidenceStorage

    identity = _ensure_storage_identity(session).identity
    leader, project = create_project(session, "identity-truncate")
    task = create_task(session, leader, project)
    submission = create_submission(session, leader, project, task)
    key = uuid4()
    session.add(
        EvidenceFile(
            submission_id=submission.id,
            storage_key=key,
            original_filename="proof.txt",
            media_type="text/plain",
            byte_size=8,
            sha256="b" * 64,
            scan_status=EvidenceScanStatus.NOT_SCANNED,
        )
    )
    session.commit()

    root = tmp_path / "identity-truncate-lock"
    PrivateEvidenceStorage.initialize_root(root, identity)
    target = root / "objects" / str(key)
    target.write_bytes(b"preserve")
    old = time.time() - 100
    os.utime(target, (old, old))

    entered = Barrier(2)
    resume = Barrier(2)
    original_cleanup = PrivateEvidenceStorage.cleanup_orphans

    def paused_cleanup(storage, *args, **kwargs):
        entered.wait(timeout=10)
        resume.wait(timeout=10)
        return original_cleanup(storage, *args, **kwargs)

    monkeypatch.setattr(PrivateEvidenceStorage, "cleanup_orphans", paused_cleanup)
    monkeypatch.setattr(
        recovery, "get_settings", lambda: SimpleNamespace(evidence_orphan_grace_seconds=1)
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        recovery_future = executor.submit(
            recovery.recover_orphaned_evidence,
            storage_root=root,
            database_engine=test_engine,
        )
        entered.wait(timeout=10)
        with Session(test_engine) as concurrent:
            concurrent.exec(text("SET LOCAL lock_timeout = '250ms'"))
            with pytest.raises(DBAPIError) as error:
                concurrent.exec(text("TRUNCATE TABLE evidence_storage_identities"))
            sqlstate = getattr(error.value.orig, "sqlstate", None)
            assert sqlstate == "55P03"
            concurrent.rollback()
        resume.wait(timeout=10)
        recovery_future.result(timeout=15)

    assert target.exists()
    assert target.read_bytes() == b"preserve"
    with Session(test_engine) as after_recovery:
        with pytest.raises(DBAPIError, match="immutable"):
            after_recovery.exec(text("TRUNCATE TABLE evidence_storage_identities"))
        after_recovery.rollback()


def test_partial_storage_initialization_can_retry_without_adopting_unrelated_data(
    test_engine, tmp_path, monkeypatch
):
    root = tmp_path / "partial-initialization"
    original_initialize = PrivateEvidenceStorage.initialize_root
    calls = 0

    def fail_once(path, identity):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise EvidenceStorageError("injected marker failure")
        return original_initialize(path, identity)

    monkeypatch.setattr(PrivateEvidenceStorage, "initialize_root", fail_once)
    with pytest.raises(EvidenceStorageError, match="injected"):
        initialize_evidence_storage(root, database_engine=test_engine)
    # The database identity is durable, but no arbitrary contents are adopted.
    identity = initialize_evidence_storage(root, database_engine=test_engine)
    assert PrivateEvidenceStorage(root, identity).root == root.resolve()


def test_storage_identity_database_trigger_rejects_update_and_delete(session):
    identity = _ensure_storage_identity(session).identity
    with pytest.raises(DBAPIError, match="immutable"):
        session.exec(
            text(
                "UPDATE evidence_storage_identities SET identity = :identity "
                "WHERE singleton_id = 1"
            ),
            params={"identity": uuid4()},
        )
    session.rollback()
    with pytest.raises(DBAPIError, match="immutable"):
        session.exec(text("DELETE FROM evidence_storage_identities WHERE singleton_id = 1"))
    session.rollback()
    assert session.get(EvidenceStorageIdentity, 1).identity == identity


def test_recovery_fails_safely_when_database_is_unavailable(session, test_engine, tmp_path):
    row = _ensure_storage_identity(session)
    root = tmp_path / "database-unavailable"
    PrivateEvidenceStorage.initialize_root(root, row.identity)
    key = uuid4()
    target = root / "objects" / str(key)
    target.write_bytes(b"retain")
    old = time.time() - 100
    os.utime(target, (old, old))
    unavailable_engine = create_engine(
        "postgresql+psycopg://buildtrace_test@127.0.0.1:1/buildtrace_test",
        connect_args={"connect_timeout": 1},
    )
    try:
        with pytest.raises(OperationalError):
            recover_orphaned_evidence(
                storage_root=root, database_engine=unavailable_engine
            )
        assert target.exists()
    finally:
        unavailable_engine.dispose()


def test_downgrade_exclusive_locks_block_concurrent_submission(test_engine):
    schema_name = f"stage4_downgrade_race_{uuid4().hex}"
    with test_engine.connect() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema_name}"')
        connection.commit()
        connection.exec_driver_sql(f'SET search_path TO "{schema_name}"')
        connection.commit()
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        connection.commit()
        connection.exec_driver_sql("RESET search_path")
        connection.commit()

    check_started = Barrier(2)
    continue_downgrade = Barrier(2)
    insert_started = Barrier(2)

    def pause_at_history_check(conn, cursor, statement, parameters, context, executemany):
        del conn, cursor, parameters, context, executemany
        normalized = " ".join(statement.upper().split())
        if (
            "SELECT EXISTS (SELECT 1 FROM EVIDENCE_SUBMISSIONS)" in normalized
            and "EVIDENCE_STORAGE_IDENTITIES" not in normalized
        ):
            check_started.wait(timeout=10)
            continue_downgrade.wait(timeout=10)
        elif normalized.startswith("INSERT INTO EVIDENCE_SUBMISSIONS"):
            insert_started.wait(timeout=10)

    event.listen(test_engine, "before_cursor_execute", pause_at_history_check)

    def downgrade():
        with test_engine.connect() as migration_connection:
            migration_connection.exec_driver_sql(f'SET search_path TO "{schema_name}"')
            migration_connection.commit()
            migration_config = Config("alembic.ini")
            migration_config.attributes["connection"] = migration_connection
            command.downgrade(migration_config, "0003_stage3_integrity")
            migration_connection.commit()
            migration_connection.exec_driver_sql("RESET search_path")
            migration_connection.commit()

    def concurrent_insert():
        with test_engine.connect() as writer:
            writer.exec_driver_sql(f'SET search_path TO "{schema_name}"')
            writer.commit()
            try:
                writer.execute(
                    text(
                        "INSERT INTO evidence_submissions "
                        "(id, project_id, task_id, submitted_by_user_id, explanation, "
                        "status, created_at) VALUES "
                        "(:id, :project, :task, :user, 'race', 'submitted', now())"
                    ),
                    {
                        "id": uuid4(),
                        "project": uuid4(),
                        "task": uuid4(),
                        "user": uuid4(),
                    },
                )
                writer.commit()
                return "inserted"
            except DBAPIError:
                writer.rollback()
                return "blocked-by-downgrade"
            finally:
                writer.exec_driver_sql("RESET search_path")
                writer.commit()

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            downgrade_future = executor.submit(downgrade)
            check_started.wait(timeout=10)
            insert_future = executor.submit(concurrent_insert)
            insert_started.wait(timeout=10)
            continue_downgrade.wait(timeout=10)
            downgrade_future.result(timeout=20)
            assert insert_future.result(timeout=20) == "blocked-by-downgrade"
    finally:
        event.remove(test_engine, "before_cursor_execute", pause_at_history_check)
        with test_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
