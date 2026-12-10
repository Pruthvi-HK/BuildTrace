from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text, update
from sqlmodel import Session, select

import backend.app.routes as routes
import backend.app.services as services
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EvidenceReview,
    EvidenceStorageIdentity,
    EvidenceSubmission,
    Membership,
    ProjectRole,
    Task,
    TaskActivity,
    TaskStatus,
    User,
)
from backend.app.schemas import ProjectCreate, ProjectUpdate, TaskUpdate
from backend.app.security import AuthenticatedPrincipal, create_access_token
from backend.app.services import (
    ConflictError,
    NotFoundError,
    UnauthorizedError,
    add_project_member,
    create_evidence_review,
    create_project_with_leader,
    get_project_for_member,
    transfer_project_leadership,
    update_project,
    update_task,
)
from backend.app.storage import PrivateEvidenceStorage


def _fixture(session: Session):
    leader = User(email=f"auth-race-leader-{uuid4()}@example.edu", password_hash="unused")
    member = User(email=f"auth-race-member-{uuid4()}@example.edu", password_hash="unused")
    session.add_all([leader, member])
    session.commit()
    session.refresh(leader)
    session.refresh(member)
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name="Authorization race")
    )
    add_project_member(session, leader.id, project.id, member.id, ProjectRole.STUDENT)
    return member.id, project.id


@pytest.fixture(autouse=True)
def _clear_app_overrides():
    yield
    app.dependency_overrides.clear()


def _configure_test_app(test_engine, root, monkeypatch):
    def request_session():
        with Session(test_engine) as request:
            yield request

    app.dependency_overrides[get_session] = request_session
    settings = SimpleNamespace(
        app_environment="development",
        evidence_scanner_mode="development_unscanned",
        evidence_scanner_timeout_seconds=5.0,
        evidence_storage_root=root,
        evidence_max_attachments=5,
        evidence_max_file_size_bytes=1_000_000,
        evidence_max_aggregate_size_bytes=2_000_000,
        evidence_multipart_overhead_bytes=100_000,
        evidence_orphan_grace_seconds=3600,
    )
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    with Session(test_engine) as setup:
        identity_row = setup.get(EvidenceStorageIdentity, 1)
        if identity_row is None:
            identity_row = EvidenceStorageIdentity(identity=uuid4())
            setup.add(identity_row)
            setup.commit()
        identity = identity_row.identity
    PrivateEvidenceStorage.initialize_root(root, identity)
    storage = PrivateEvidenceStorage(root, identity)
    monkeypatch.setattr(routes, "get_private_evidence_storage", lambda _root, _identity: storage)
    return storage


def _assert_blocked(test_engine, blocker_pid: int, waiting_pid: int) -> None:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        with test_engine.connect() as connection:
            blocked = connection.execute(
                text(
                    "SELECT :blocker = ANY(pg_blocking_pids(:waiting)) "
                    "AND wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = :waiting"
                ),
                {"blocker": blocker_pid, "waiting": waiting_pid},
            ).scalar_one_or_none()
        if blocked:
            return
        sleep(0.025)
    pytest.fail("PostgreSQL did not expose the expected row-lock wait")


@pytest.mark.parametrize("field", ["is_active", "auth_version"])
def test_protected_read_lock_serializes_later_account_change(test_engine, session, field):
    member_id, project_id = _fixture(session)
    principal = AuthenticatedPrincipal(member_id, 1)
    reader_pid: list[int] = []
    read_ready = Event()
    release_read = Event()

    def read_request():
        with Session(test_engine) as reader:
            reader_pid.append(reader.exec(text("SELECT pg_backend_pid()")).one()[0])
            reader.info["authenticated_principal"] = principal
            result = get_project_for_member(reader, project_id, member_id)
            read_ready.set()
            assert release_read.wait(timeout=5)
            reader.commit()
            return result

    def account_change():
        with Session(test_engine) as writer:
            pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
            values = {"is_active": False} if field == "is_active" else {"auth_version": 2}
            writer.execute(update(User).where(User.id == member_id).values(**values))
            writer.commit()
            return pid

    with ThreadPoolExecutor(max_workers=2) as executor:
        read_future = executor.submit(read_request)
        assert read_ready.wait(timeout=5)
        change_pid: list[int] = []
        change_started = Event()
        change_done = Event()

        def delayed_change():
            with Session(test_engine) as writer:
                change_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                values = {"is_active": False} if field == "is_active" else {"auth_version": 2}
                change_started.set()
                writer.execute(update(User).where(User.id == member_id).values(**values))
                writer.commit()
                change_done.set()

        change_future = executor.submit(delayed_change)
        assert change_started.wait(timeout=5)
        _assert_blocked(test_engine, reader_pid[0], change_pid[0])
        assert not change_done.is_set()
        release_read.set()
        read_future.result(timeout=5)
        change_future.result(timeout=5)


@pytest.mark.parametrize("field", ["is_active", "auth_version"])
def test_account_change_lock_serializes_before_protected_read(test_engine, session, field):
    member_id, project_id = _fixture(session)
    principal = AuthenticatedPrincipal(member_id, 1)
    writer = Session(test_engine)
    writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
    values = {"is_active": False} if field == "is_active" else {"auth_version": 2}
    writer.execute(update(User).where(User.id == member_id).values(**values))
    reader_pid: list[int] = []
    waiting_for_account = Event()

    def observe_account_lock(connection, cursor, statement, parameters, context, executemany):
        del connection, cursor, parameters, context, executemany
        if "FROM users" in statement and "FOR SHARE" in statement:
            waiting_for_account.set()

    event.listen(test_engine, "before_cursor_execute", observe_account_lock)

    def read_request():
        with Session(test_engine) as reader:
            reader_pid.append(reader.exec(text("SELECT pg_backend_pid()")).one()[0])
            reader.info["authenticated_principal"] = principal
            return get_project_for_member(reader, project_id, member_id)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(read_request)
        try:
            assert waiting_for_account.wait(timeout=5)
            _assert_blocked(test_engine, writer_pid, reader_pid[0])
            writer.commit()
            with pytest.raises(UnauthorizedError):
                future.result(timeout=5)
        finally:
            event.remove(test_engine, "before_cursor_execute", observe_account_lock)
            writer.rollback()
            writer.close()


def test_project_listing_revalidates_candidates_after_membership_revocation(
    test_engine, session
):
    member_id, project_id = _fixture(session)
    candidate_discovered = Event()
    allow_listing = Event()

    def pause_after_candidate_query(
        connection, cursor, statement, parameters, context, executemany
    ):
        del connection, cursor, parameters, context, executemany
        normalized = " ".join(statement.lower().split())
        if normalized.startswith("select projects.id") and "join memberships" in normalized:
            candidate_discovered.set()
            assert allow_listing.wait(timeout=10)

    event.listen(test_engine, "after_cursor_execute", pause_after_candidate_query)

    def list_projects():
        with Session(test_engine) as reader:
            reader.info["authenticated_principal"] = AuthenticatedPrincipal(member_id, 1)
            return services.list_projects_for_user(reader, member_id)

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(list_projects)
    try:
        assert candidate_discovered.wait(timeout=5)
        with Session(test_engine) as revoker:
            project = revoker.get(services.Project, project_id)
            services.remove_project_member(
                revoker, project.created_by_user_id, project_id, member_id
            )
        allow_listing.set()
        assert future.result(timeout=10) == []
    finally:
        allow_listing.set()
        event.remove(test_engine, "after_cursor_execute", pause_after_candidate_query)
        executor.shutdown(wait=True)


def test_listing_candidate_project_locks_do_not_stabilize_account_state(
    test_engine, session
):
    member_id, project_id = _fixture(session)
    project_locked = Event()
    release_listing = Event()
    request_pid: list[int] = []
    app.dependency_overrides[get_session] = _session_dependency(test_engine, request_pid)

    def pause_after_project_lock(connection, cursor, statement, parameters, context, executemany):
        del connection, cursor, parameters, context, executemany
        normalized = " ".join(statement.lower().split())
        if "from projects" in normalized and "for share" in normalized:
            project_locked.set()
            assert release_listing.wait(timeout=10)

    event.listen(test_engine, "after_cursor_execute", pause_after_project_lock)
    token = create_access_token(member_id, 1)

    def list_projects():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.get(
                "/api/v1/projects", headers={"Authorization": f"Bearer {token}"}
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(list_projects)
        try:
            assert project_locked.wait(timeout=10)
            # The project candidate is locked, but the account row is not yet locked.
            with Session(test_engine) as revoker:
                revoker.execute(
                    update(User).where(User.id == member_id).values(is_active=False)
                )
                revoker.commit()
            release_listing.set()
            response = future.result(timeout=15)
        finally:
            release_listing.set()
            event.remove(test_engine, "after_cursor_execute", pause_after_project_lock)
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid or expired access token"}


def _session_dependency(test_engine, session_ids: list[int] | None = None):
    def request_session():
        with Session(test_engine) as request:
            if session_ids is not None:
                session_ids.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            yield request

    return request_session


def test_listing_account_lock_blocks_revocation_until_response_materialization(
    test_engine, session, monkeypatch
):
    member_id, project_id = _fixture(session)
    request_pid: list[int] = []
    app.dependency_overrides[get_session] = _session_dependency(test_engine, request_pid)
    account_checked = Event()
    release_listing = Event()
    query_order: list[str] = []
    locked_pid: list[int] = []
    original_account_authz = services._account_authz
    original_list = routes.list_projects_for_user

    def pause_after_account_check(db, user_id):
        account = original_account_authz(db, user_id)
        if user_id == member_id:
            locked_pid.append(db.exec(text("SELECT pg_backend_pid()")).one()[0])
            account_checked.set()
            assert release_listing.wait(timeout=10)
        return account

    def record_listing_queries(db, user_id):
        def capture(connection, cursor, statement, parameters, context, executemany):
            del connection, cursor, parameters, context, executemany
            normalized = " ".join(statement.lower().split())
            if "from projects" in normalized and "for share" in normalized:
                query_order.append("project")
            elif "from users" in normalized and "for share" in normalized:
                query_order.append("account")

        event.listen(test_engine, "before_cursor_execute", capture)
        try:
            return original_list(db, user_id)
        finally:
            event.remove(test_engine, "before_cursor_execute", capture)

    monkeypatch.setattr(services, "_account_authz", pause_after_account_check)
    monkeypatch.setattr(routes, "list_projects_for_user", record_listing_queries)
    token = create_access_token(member_id, 1)

    def list_projects():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.get(
                "/api/v1/projects", headers={"Authorization": f"Bearer {token}"}
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        listing = executor.submit(list_projects)
        assert account_checked.wait(timeout=10)
        writer_pid: list[int] = []
        writer_started = Event()
        writer_done = Event()

        def deactivate():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                writer_started.set()
                writer.execute(update(User).where(User.id == member_id).values(is_active=False))
                writer.commit()
                writer_done.set()

        revocation = executor.submit(deactivate)
        assert writer_started.wait(timeout=5)
        _assert_blocked(test_engine, locked_pid[0], writer_pid[0])
        assert not writer_done.is_set()
        release_listing.set()
        response = listing.result(timeout=15)
        revocation.result(timeout=5)
    assert response.status_code == 200
    assert [project["id"] for project in response.json()] == [str(project_id)]
    assert writer_done.is_set()
    assert query_order.index("project") < query_order.index("account")
    assert query_order.index("account") == len(query_order) - 1


@pytest.mark.parametrize("field", ["is_active", "auth_version", "membership_epoch"])
def test_account_revocation_before_project_mutation_is_rechecked(test_engine, session, field):
    member_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    actor_id = project.created_by_user_id
    writer = Session(test_engine)
    writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
    values = {
        "is_active": False,
        "auth_version": 2,
        "membership_epoch": 2,
    }
    writer.execute(update(User).where(User.id == actor_id).values(**{field: values[field]}))
    started = Event()
    requester_pid: list[int] = []

    def mutate_project():
        with Session(test_engine) as request:
            requester_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            request.info["authenticated_principal"] = AuthenticatedPrincipal(actor_id, 1)
            started.set()
            return update_project(
                request,
                actor_id,
                project_id,
                ProjectUpdate(name="Must be denied after revocation"),
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(mutate_project)
        try:
            assert started.wait(timeout=5)
            _assert_blocked(test_engine, writer_pid, requester_pid[0])
            writer.commit()
            expected = ConflictError if field == "membership_epoch" else UnauthorizedError
            with pytest.raises(expected):
                future.result(timeout=5)
        finally:
            writer.rollback()
            writer.close()
    session.refresh(project)
    assert project.name == "Authorization race"


@pytest.mark.parametrize("field", ["is_active", "auth_version", "membership_epoch"])
def test_project_mutation_first_serializes_before_account_change(
    test_engine, session, monkeypatch, field
):
    _member_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    leader_id = project.created_by_user_id
    acquired = Event()
    release = Event()
    operation_pid: list[int] = []
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if leader_id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)

    def mutate_project():
        with Session(test_engine) as request:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            request.info["authenticated_principal"] = AuthenticatedPrincipal(leader_id, 1)
            return update_project(
                request, leader_id, project_id, ProjectUpdate(name="Mutation wins")
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        operation = executor.submit(mutate_project)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        writer_started = Event()
        writer_done = Event()

        def change_account():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                values = {
                    "is_active": False,
                    "auth_version": 2,
                    "membership_epoch": 2,
                }
                writer_started.set()
                writer.execute(
                    update(User).where(User.id == leader_id).values(**{field: values[field]})
                )
                writer.commit()
                writer_done.set()

        writer = executor.submit(change_account)
        assert writer_started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        assert not writer_done.is_set()
        release.set()
        result = operation.result(timeout=5)
        writer.result(timeout=5)
    assert result[0].name == "Mutation wins"
    session.refresh(project)
    assert project.name == "Mutation wins"


def _project_with_task(session: Session):
    member_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    task = Task(
        project_id=project_id,
        title="Race task",
        status=TaskStatus.TODO,
        assignee_user_id=member_id,
        created_by_user_id=project.created_by_user_id,
    )
    session.add(task)
    session.commit()
    session.refresh(task)
    return member_id, project.created_by_user_id, project_id, task.id


@pytest.mark.parametrize("winner", ["leader_mutation", "leader_change"])
def test_leader_eligibility_and_student_task_mutation_serialize(
    test_engine, session, monkeypatch, winner
):
    student_id, leader_id, project_id, task_id = _project_with_task(session)
    if winner == "leader_change":
        writer = Session(test_engine)
        writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
        writer.execute(update(User).where(User.id == leader_id).values(is_active=False))
        operation_pid: list[int] = []
        operation_started = Event()

        def student_update():
            with Session(test_engine) as request:
                operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
                operation_started.set()
                request.info["authenticated_principal"] = AuthenticatedPrincipal(student_id, 1)
                return update_task(
                    request,
                    student_id,
                    project_id,
                    task_id,
                    TaskUpdate(status=TaskStatus.IN_PROGRESS),
                )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(student_update)
            try:
                assert operation_started.wait(timeout=5)
                _assert_blocked(test_engine, writer_pid, operation_pid[0])
                writer.commit()
                with pytest.raises(ConflictError, match="governance"):
                    future.result(timeout=5)
            finally:
                writer.rollback()
                writer.close()
        with Session(test_engine) as verify:
            task = verify.get(Task, task_id)
            leader_episode = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id,
                    Membership.user_id == leader_id,
                    Membership.left_at.is_(None),
                    Membership.role == ProjectRole.LEADER,
                )
            ).all()
            assert task.status == TaskStatus.TODO
            assert len(leader_episode) == 1
            assert leader_episode[0].user_id == leader_id
            assert verify.get(services.Project, project_id).archived_at is None
        with Session(test_engine) as historical_reader:
            historical = get_project_for_member(historical_reader, project_id, student_id)
            assert historical[0].id == project_id
        return

    acquired = Event()
    release = Event()
    operation_pid: list[int] = []
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if leader_id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)

    def student_update():
        with Session(test_engine) as request:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            request.info["authenticated_principal"] = AuthenticatedPrincipal(student_id, 1)
            return update_task(
                request,
                student_id,
                project_id,
                task_id,
                TaskUpdate(status=TaskStatus.IN_PROGRESS),
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        operation = executor.submit(student_update)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        started = Event()

        def inactivate_leader():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                writer.execute(update(User).where(User.id == leader_id).values(is_active=False))
                writer.commit()

        writer = executor.submit(inactivate_leader)
        assert started.wait(timeout=5)
        deadline = monotonic() + 5
        blocked = False
        while monotonic() < deadline:
            with test_engine.connect() as connection:
                blocked = connection.execute(
                    text(
                        "SELECT :blocker = ANY(pg_blocking_pids(:waiter)) "
                        "FROM pg_stat_activity WHERE pid=:waiter"
                    ),
                    {"blocker": operation_pid[0], "waiter": writer_pid[0]},
                ).scalar_one_or_none()
            if blocked:
                break
            sleep(0.025)
        assert blocked
        release.set()
        result = operation.result(timeout=5)
        writer.result(timeout=5)
    assert result.status == TaskStatus.IN_PROGRESS
    with Session(test_engine) as verify:
        current_leader = verify.exec(
            select(Membership).where(
                Membership.project_id == project_id,
                Membership.left_at.is_(None),
                Membership.role == ProjectRole.LEADER,
            )
        ).all()
        assert len(current_leader) == 1 and current_leader[0].user_id == leader_id


@pytest.mark.parametrize("winner", ["transfer", "successor_ineligible"])
def test_successor_account_change_and_leadership_transfer_serialize(
    test_engine, session, monkeypatch, winner
):
    successor_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    leader_id = project.created_by_user_id

    def transfer(request):
        request.info["authenticated_principal"] = AuthenticatedPrincipal(leader_id, 1)
        return transfer_project_leadership(request, leader_id, project_id, successor_id)

    if winner == "successor_ineligible":
        writer = Session(test_engine)
        writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
        writer.execute(update(User).where(User.id == successor_id).values(is_active=False))
        request_pid: list[int] = []
        started = Event()

        def attempted_transfer():
            with Session(test_engine) as request:
                request_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                return transfer(request)

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(attempted_transfer)
            try:
                assert started.wait(timeout=5)
                _assert_blocked(test_engine, writer_pid, request_pid[0])
                writer.commit()
                with pytest.raises(NotFoundError):
                    future.result(timeout=5)
            finally:
                writer.rollback()
                writer.close()
        with Session(test_engine) as verify:
            memberships = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id,
                    Membership.user_id.in_([leader_id, successor_id]),
                )
            ).all()
            current_leaders = [
                item
                for item in memberships
                if item.role == ProjectRole.LEADER and item.left_at is None
            ]
            assert len(memberships) == 2
            assert len(current_leaders) == 1 and current_leaders[0].user_id == leader_id
        return

    acquired = Event()
    release = Event()
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if successor_id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)
    operation_pid: list[int] = []

    def perform_transfer():
        with Session(test_engine) as request:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            return transfer(request)

    with ThreadPoolExecutor(max_workers=2) as executor:
        operation = executor.submit(perform_transfer)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        started = Event()

        def inactivate_successor():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                writer.execute(update(User).where(User.id == successor_id).values(is_active=False))
                writer.commit()

        writer = executor.submit(inactivate_successor)
        assert started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        release.set()
        new_leader, outgoing = operation.result(timeout=5)
        writer.result(timeout=5)
    assert new_leader.user_id == successor_id and new_leader.left_at is None
    assert outgoing.user_id == leader_id and outgoing.left_at is None
    with Session(test_engine) as verify:
        current_leaders = verify.exec(
            select(Membership).where(
                Membership.project_id == project_id,
                Membership.role == ProjectRole.LEADER,
                Membership.left_at.is_(None),
            )
        ).all()
        assert len(current_leaders) == 1
        assert current_leaders[0].user_id == successor_id


@pytest.mark.parametrize("winner", ["assignment", "assignee_ineligible"])
def test_assignee_account_change_and_task_assignment_serialize(
    test_engine, session, monkeypatch, winner
):
    current_id, leader_id, project_id, task_id = _project_with_task(session)
    target = User(email=f"new-assignee-{uuid4()}@example.edu", password_hash="unused")
    session.add(target)
    session.commit()
    session.refresh(target)
    add_project_member(session, leader_id, project_id, target.id, ProjectRole.STUDENT)

    def assign(request):
        request.info["authenticated_principal"] = AuthenticatedPrincipal(leader_id, 1)
        return update_task(
            request,
            leader_id,
            project_id,
            task_id,
            TaskUpdate(assignee_user_id=target.id),
        )

    if winner == "assignee_ineligible":
        writer = Session(test_engine)
        writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
        writer.execute(update(User).where(User.id == target.id).values(is_active=False))
        request_pid: list[int] = []
        started = Event()

        def attempted_assignment():
            with Session(test_engine) as request:
                request_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                return assign(request)

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(attempted_assignment)
            try:
                assert started.wait(timeout=5)
                _assert_blocked(test_engine, writer_pid, request_pid[0])
                writer.commit()
                with pytest.raises(NotFoundError):
                    future.result(timeout=5)
            finally:
                writer.rollback()
                writer.close()
        with Session(test_engine) as verify:
            assert verify.get(Task, task_id).assignee_user_id == current_id
            activities = verify.exec(
                select(TaskActivity).where(TaskActivity.task_id == task_id)
            ).all()
            assert activities == []
        return

    acquired = Event()
    release = Event()
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if target.id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)
    operation_pid: list[int] = []

    def perform_assignment():
        with Session(test_engine) as request:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            return assign(request)

    with ThreadPoolExecutor(max_workers=2) as executor:
        operation = executor.submit(perform_assignment)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        started = Event()

        def inactivate_target():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                writer.execute(update(User).where(User.id == target.id).values(is_active=False))
                writer.commit()

        writer = executor.submit(inactivate_target)
        assert started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        release.set()
        assigned = operation.result(timeout=5)
        writer.result(timeout=5)
    assert assigned.assignee_user_id == target.id
    with Session(test_engine) as verify:
        assert verify.get(Task, task_id).assignee_user_id == target.id
        assert verify.exec(select(TaskActivity).where(TaskActivity.task_id == task_id)).all()


def _review_fixture(session: Session):
    student_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    leader_id = project.created_by_user_id
    reviewer = User(email=f"mentor-{uuid4()}@example.edu", password_hash="unused")
    session.add(reviewer)
    session.commit()
    session.refresh(reviewer)
    add_project_member(session, leader_id, project_id, reviewer.id, ProjectRole.FACULTY_MENTOR)
    task = Task(
        project_id=project_id,
        title="Review task",
        status=TaskStatus.TODO,
        assignee_user_id=student_id,
        created_by_user_id=leader_id,
    )
    session.add(task)
    session.flush()
    submission = EvidenceSubmission(
        project_id=project_id,
        task_id=task.id,
        submitted_by_user_id=student_id,
        explanation="Review race record",
    )
    session.add(submission)
    session.commit()
    session.refresh(submission)
    return reviewer.id, project_id, task.id, submission.id


@pytest.mark.parametrize("winner", ["submission", "account_change"])
def test_final_evidence_submission_and_account_change_serialize(
    test_engine, session, tmp_path, monkeypatch, winner
):
    student_id, leader_id, project_id, task_id = _project_with_task(session)
    storage = _configure_test_app(test_engine, tmp_path / "submission-race", monkeypatch)
    final_call = Event()
    allow_final_call = Event()
    scan_started = Event()
    release_scan = Event()
    final_phase = Event()
    authorization_locked = Event()
    release_authorization = Event()
    operation_pid: list[int] = []
    final_error: list[BaseException] = []
    original_create = routes.create_evidence_submission
    original_scan = routes.scan_with_deadline
    original_lock_accounts = services.lock_accounts

    def pause_scan(scanner, path, timeout):
        scan_started.set()
        assert release_scan.wait(timeout=5)
        return original_scan(scanner, path, timeout)

    def gated_final_create(*args):
        final_call.set()
        if winner == "account_change":
            assert allow_final_call.wait(timeout=5)
        final_phase.set()
        try:
            return original_create(*args)
        except BaseException as error:
            final_error.append(error)
            raise

    def pause_final_authorization(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if winner == "submission" and final_phase.is_set() and student_id in account_ids:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            authorization_locked.set()
            assert release_authorization.wait(timeout=5)
        return rows

    monkeypatch.setattr(routes, "create_evidence_submission", gated_final_create)
    monkeypatch.setattr(routes, "scan_with_deadline", pause_scan)
    monkeypatch.setattr(services, "lock_accounts", pause_final_authorization)
    token = create_access_token(student_id, 1)

    def submit():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.post(
                f"/api/v1/projects/{project_id}/tasks/{task_id}/submissions",
                headers={"Authorization": f"Bearer {token}"},
                data={"explanation": "Race submission"},
                files=[("files", ("proof.txt", b"private submission bytes", "text/plain"))],
            )

    if winner == "account_change":
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(submit)
            try:
                assert scan_started.wait(timeout=10)
                with Session(test_engine) as writer:
                    writer.execute(
                        update(User).where(User.id == student_id).values(is_active=False)
                    )
                    writer.commit()
                release_scan.set()
                assert final_call.wait(timeout=10)
                allow_final_call.set()
                response = future.result(timeout=15)
            finally:
                release_scan.set()
                allow_final_call.set()
        assert response.status_code == 401, (response.text, final_error)
        with Session(test_engine) as verify:
            assert verify.exec(
                select(EvidenceSubmission).where(
                    EvidenceSubmission.project_id == project_id
                )
            ).all() == []
            assert verify.exec(
                select(services.EvidenceFile).where(
                    services.EvidenceFile.submission_id.in_(
                        select(EvidenceSubmission.id).where(
                            EvidenceSubmission.project_id == project_id
                        )
                    )
                )
            ).all() == []
        assert list((storage.root / ".staging").iterdir()) == []
        assert list((storage.root / "objects").iterdir()) == []
        return

    with ThreadPoolExecutor(max_workers=2) as executor:
        request = executor.submit(submit)
        assert scan_started.wait(timeout=10)
        # Scanning must hold neither project nor account authorization locks.
        with Session(test_engine) as probe:
            probe.exec(
                select(services.Project)
                .where(services.Project.id == project_id)
                .with_for_update(nowait=True)
            ).first()
            probe.exec(
                select(User).where(User.id == student_id).with_for_update(nowait=True)
            ).first()
            probe.rollback()
        release_scan.set()
        assert authorization_locked.wait(timeout=15)
        writer_pid: list[int] = []
        writer_started = Event()
        writer_done = Event()

        def deactivate_student():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                writer_started.set()
                writer.execute(update(User).where(User.id == student_id).values(is_active=False))
                writer.commit()
                writer_done.set()

        deactivation = executor.submit(deactivate_student)
        assert writer_started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        assert not writer_done.is_set()
        release_authorization.set()
        response = request.result(timeout=15)
        deactivation.result(timeout=10)
    assert response.status_code == 201, response.text
    with Session(test_engine) as verify:
        persisted = verify.exec(
            select(EvidenceSubmission).where(EvidenceSubmission.project_id == project_id)
        ).one()
        files = verify.exec(
            select(services.EvidenceFile).where(
                services.EvidenceFile.submission_id == persisted.id
            )
        ).all()
        assert len(files) == 1
        assert verify.get(Task, task_id).status == TaskStatus.TODO
    with storage.open_object(files[0].storage_key) as stored:
        assert stored.read() == b"private submission bytes"


@pytest.mark.parametrize("winner", ["download", "account_change"])
def test_account_change_and_authorized_file_open_serialize(
    test_engine, session, tmp_path, monkeypatch, winner
):
    student_id, leader_id, project_id, task_id = _project_with_task(session)
    root = tmp_path / "download-race"
    storage = _configure_test_app(test_engine, root, monkeypatch)
    staged = storage.stage_upload(
        BytesIO(b"authorized private bytes"), "proof.txt", "text/plain", max_bytes=100
    )
    submission = services.create_evidence_submission(
        session,
        student_id,
        project_id,
        task_id,
        "File opening race",
        [staged],
        storage,
    )
    file_id = submission.files[0].id
    token = create_access_token(student_id, 1)
    download_boundary = Event()
    allow_download = Event()
    opened = Event()
    allow_open_return = Event()
    stream_started = Event()
    allow_stream = Event()
    active_sessions: list[Session] = []
    operation_pid: list[int] = []
    original_download = routes.get_evidence_download
    original_open = storage.open_object
    opened_handles = []

    def request_session():
        with Session(test_engine) as request:
            active_sessions.append(request)
            yield request

    app.dependency_overrides[get_session] = request_session
    monkeypatch.setattr(routes, "get_evidence_download", lambda *args: gated_download(*args))

    def gated_download(*args):
        download_boundary.set()
        if winner == "account_change":
            assert allow_download.wait(timeout=10)
        return original_download(*args)

    class PausedStream:
        def __init__(self, file_handle):
            self.file_handle = file_handle
            self.closed = False

        def read(self, size=-1):
            stream_started.set()
            assert allow_stream.wait(timeout=10)
            return self.file_handle.read(size)

        def close(self):
            self.closed = True
            self.file_handle.close()

    def open_authorized(key):
        file_handle = original_open(key)
        opened_handles.append(PausedStream(file_handle))
        opened.set()
        if winner == "download":
            operation_pid.append(
                active_sessions[-1].exec(text("SELECT pg_backend_pid()")).one()[0]
            )
            assert allow_open_return.wait(timeout=10)
        return opened_handles[-1]

    monkeypatch.setattr(storage, "open_object", open_authorized)

    def download():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.get(
                f"/api/v1/projects/{project_id}/submissions/{submission.id}/files/{file_id}/download",
                headers={"Authorization": f"Bearer {token}"},
            )

    if winner == "account_change":
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(download)
            try:
                assert download_boundary.wait(timeout=10)
                with Session(test_engine) as writer:
                    writer.execute(
                        update(User).where(User.id == student_id).values(is_active=False)
                    )
                    writer.commit()
                allow_download.set()
                response = future.result(timeout=15)
            finally:
                allow_download.set()
        assert response.status_code == 401
        assert not opened.is_set()
        assert opened_handles == []
        return

    with ThreadPoolExecutor(max_workers=2) as executor:
        request = executor.submit(download)
        assert opened.wait(timeout=10)
        writer_pid: list[int] = []
        writer_started = Event()
        writer_done = Event()

        def deactivate_student():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                writer_started.set()
                writer.execute(update(User).where(User.id == student_id).values(is_active=False))
                writer.commit()
                writer_done.set()

        revocation = executor.submit(deactivate_student)
        assert writer_started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        assert not writer_done.is_set()
        allow_open_return.set()
        assert stream_started.wait(timeout=10)
        # The route must release authorization locks after file open, before streaming.
        revocation.result(timeout=5)
        assert writer_done.is_set()
        allow_stream.set()
        response = request.result(timeout=15)
    assert response.status_code == 200
    assert response.content == b"authorized private bytes"
    assert opened_handles[0].closed


@pytest.mark.parametrize("winner", ["review", "reviewer_ineligible"])
def test_reviewer_account_change_and_review_creation_serialize(
    test_engine, session, monkeypatch, winner
):
    reviewer_id, project_id, task_id, submission_id = _review_fixture(session)

    def create_review(request):
        request.info["authenticated_principal"] = AuthenticatedPrincipal(reviewer_id, 1)
        return create_evidence_review(
            request, reviewer_id, project_id, submission_id,
            services.EvidenceReviewCreate(decision="approved"),
        )

    if winner == "reviewer_ineligible":
        writer = Session(test_engine)
        writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
        writer.execute(update(User).where(User.id == reviewer_id).values(is_active=False))
        request_pid: list[int] = []
        started = Event()

        def attempted_review():
            with Session(test_engine) as request:
                request_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                return create_review(request)

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(attempted_review)
            try:
                assert started.wait(timeout=5)
                _assert_blocked(test_engine, writer_pid, request_pid[0])
                writer.commit()
                with pytest.raises(UnauthorizedError):
                    future.result(timeout=5)
            finally:
                writer.rollback()
                writer.close()
        with Session(test_engine) as verify:
            assert verify.exec(
                select(EvidenceReview).where(EvidenceReview.submission_id == submission_id)
            ).all() == []
            assert verify.get(Task, task_id).status == TaskStatus.TODO
        return

    acquired = Event()
    release = Event()
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if reviewer_id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)
    operation_pid: list[int] = []

    def perform_review():
        with Session(test_engine) as request:
            operation_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
            return create_review(request)

    with ThreadPoolExecutor(max_workers=2) as executor:
        operation = executor.submit(perform_review)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        started = Event()

        def inactivate_reviewer():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                started.set()
                writer.execute(update(User).where(User.id == reviewer_id).values(is_active=False))
                writer.commit()

        writer = executor.submit(inactivate_reviewer)
        assert started.wait(timeout=5)
        _assert_blocked(test_engine, operation_pid[0], writer_pid[0])
        release.set()
        review = operation.result(timeout=5)
        writer.result(timeout=5)
    assert review.submission_id == submission_id
    with Session(test_engine) as verify:
        assert len(verify.exec(
            select(EvidenceReview).where(EvidenceReview.submission_id == submission_id)
        ).all()) == 1
        assert verify.get(Task, task_id).status == TaskStatus.TODO


@pytest.mark.parametrize("winner", ["grant", "epoch_change"])
def test_membership_epoch_change_and_project_grant_serialize(
    test_engine, session, monkeypatch, winner
):
    member_id, project_id = _fixture(session)
    project = session.get(services.Project, project_id)
    leader_id = project.created_by_user_id
    services.remove_project_member(session, leader_id, project_id, member_id)

    if winner == "epoch_change":
        writer = Session(test_engine)
        writer_pid = writer.exec(text("SELECT pg_backend_pid()")).one()[0]
        writer.execute(update(User).where(User.id == member_id).values(membership_epoch=2))
        request_pid: list[int] = []
        request_started = Event()

        def grant():
            with Session(test_engine) as request:
                request_pid.append(request.exec(text("SELECT pg_backend_pid()")).one()[0])
                request_started.set()
                request.info["authenticated_principal"] = AuthenticatedPrincipal(leader_id, 1)
                return add_project_member(
                    request, leader_id, project_id, member_id, ProjectRole.STUDENT
                )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(grant)
            try:
                assert request_started.wait(timeout=5)
                deadline = monotonic() + 5
                while monotonic() < deadline:
                    with test_engine.connect() as connection:
                        waiting = connection.execute(
                            text(
                                "SELECT :blocker = ANY(pg_blocking_pids(:waiter)) "
                                "FROM pg_stat_activity WHERE pid=:waiter"
                            ),
                            {"blocker": writer_pid, "waiter": request_pid[0]},
                        ).scalar_one_or_none()
                    if waiting:
                        break
                    sleep(0.025)
                assert waiting
                writer.commit()
                membership = future.result(timeout=5)
            finally:
                writer.rollback()
                writer.close()
        assert membership.user_membership_epoch == 2
        return

    acquired = Event()
    release = Event()
    original_lock_accounts = services.lock_accounts

    def paused_lock_accounts(request, account_ids):
        rows = original_lock_accounts(request, account_ids)
        if member_id in account_ids:
            acquired.set()
            assert release.wait(timeout=5)
        return rows

    monkeypatch.setattr(services, "lock_accounts", paused_lock_accounts)
    with ThreadPoolExecutor(max_workers=2) as executor:
        def grant():
            with Session(test_engine) as request:
                return add_project_member(
                    request, leader_id, project_id, member_id, ProjectRole.STUDENT
                )

        future = executor.submit(grant)
        assert acquired.wait(timeout=5)
        writer_pid: list[int] = []
        update_started = Event()
        update_done = Event()

        def advance_epoch():
            with Session(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                update_started.set()
                writer.execute(update(User).where(User.id == member_id).values(membership_epoch=2))
                writer.commit()
                update_done.set()

        update_future = executor.submit(advance_epoch)
        assert update_started.wait(timeout=5)
        deadline = monotonic() + 5
        blocked = False
        while monotonic() < deadline:
            with test_engine.connect() as connection:
                blocked = connection.execute(
                    text(
                        "SELECT wait_event_type = 'Lock' FROM pg_stat_activity "
                        "WHERE pid=:pid"
                    ),
                    {"pid": writer_pid[0]},
                ).scalar_one_or_none()
            if blocked:
                break
            sleep(0.025)
        assert blocked and not update_done.is_set()
        release.set()
        membership = future.result(timeout=5)
        update_future.result(timeout=5)
    assert membership.user_membership_epoch == 1
