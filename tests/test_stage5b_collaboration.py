from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Event
from time import monotonic
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select
from test_stage5a_organization_migrations import (
    _config,
    _isolated_schema,
    _seed_legacy_project,
    _upgrade,
)

from alembic import command
from backend.app import collaboration
from backend.app.collaboration_models import TaskChecklistItem, TaskRelationship, TaskSchedule
from backend.app.collaboration_schemas import TemplateApply, TemplateCreate
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EmailVerificationState,
    OrganizationAuditEvent,
    OrganizationType,
    ProjectRole,
    ProjectType,
    Task,
    User,
)
from backend.app.organization_services import create_organization
from backend.app.schemas import ProjectCreate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, create_access_token
from backend.app.services import (
    ConflictError,
    NotFoundError,
    add_project_member,
    archive_project,
    create_project_with_leader,
    remove_project_member,
)


def _user(session):
    row = User(
        email=f"stage5b-{uuid4()}@example.test",
        password_hash="test-only",
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(row)
    session.commit()
    return row


def _tasks(session, organization_type=None):
    owner = _user(session)
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization_id = None
    if organization_type:
        organization_id = create_organization(
            session, principal, organization_type, f"Stage 5B {uuid4()}"
        ).id
    project, _ = create_project_with_leader(
        session,
        principal,
        ProjectCreate(
            name="Collaboration",
            organization_id=organization_id,
            project_type=ProjectType(organization_type or ProjectType.ACADEMIC),
        ),
    )
    first = collaboration_task(session, project.id, owner.id, "First")
    second = collaboration_task(session, project.id, owner.id, "Second")
    return owner, project, first, second


def collaboration_task(session, project_id, owner_id, title):
    from backend.app.services import create_task

    return create_task(
        session, owner_id, project_id, TaskCreate(title=title, assignee_user_id=owner_id)
    )


def test_stage5b_dependency_graph_handles_long_and_branching_paths():
    members = [uuid4() for _ in range(150)]
    unrelated = uuid4()
    edges = list(zip(members[:-1], members[1:], strict=True))
    edges.extend([(members[0], members[30]), (members[20], members[50])])
    assert collaboration.dependency_would_cycle(edges, members[-1], members[0])
    assert collaboration.dependency_would_cycle(edges, members[0], members[0])
    assert not collaboration.dependency_would_cycle(edges, unrelated, members[0])


def test_stage5b_migration_preserves_legacy_data_and_refuses_history_loss(test_engine):
    old = "0019_project_tenant_integrity"
    head = "0020_task_collaboration"
    with _isolated_schema(test_engine) as (conn, _):
        _upgrade(conn, old)
        owner, project, _ = _seed_legacy_project(conn)
        task_id = uuid4()
        conn.execute(
            text("""
            INSERT INTO tasks (id, project_id, title, description, assignee_user_id,
                               created_by_user_id, due_date, created_at, updated_at)
                VALUES (:id, :project, 'Legacy task', '', :owner, :owner, '2027-01-10',
                    statement_timestamp(), statement_timestamp())
        """),
            {"id": task_id, "owner": owner, "project": project},
        )
        conn.commit()
        _upgrade(conn, head)
        command.downgrade(_config(conn), old)
        conn.commit()
        assert (
            conn.execute(text("SELECT title FROM tasks WHERE id=:id"), {"id": task_id}).scalar_one()
            == "Legacy task"
        )
        conn.commit()
        _upgrade(conn, head)
        with pytest.raises(IntegrityError, match="start date cannot follow due date"):
            with conn.begin_nested():
                conn.execute(
                    text("""
                    INSERT INTO task_schedules (task_id, project_id, start_date)
                    VALUES (:id, :project, '2027-01-11')
                """),
                    {"id": task_id, "project": project},
                )
        conn.execute(
            text("""
            INSERT INTO task_schedules (task_id, project_id, start_date)
            VALUES (:id, :project, '2027-01-09')
        """),
            {"id": task_id, "project": project},
        )
        conn.commit()
        with pytest.raises(RuntimeError, match="task collaboration history"):
            command.downgrade(_config(conn), old)
        conn.rollback()
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == head
        assert conn.execute(text("SELECT count(*) FROM task_schedules")).scalar_one() == 1


def _client(session, monkeypatch, actor):
    engine = session.get_bind()
    headers = {"Authorization": f"Bearer {create_access_token(actor.id, actor.auth_version)}"}
    session.rollback()

    def request_session():
        with Session(bind=engine) as request:
            yield request

    monkeypatch.setitem(app.dependency_overrides, get_session, request_session)
    return TestClient(app, headers=headers)


@pytest.mark.parametrize("kind", [None, OrganizationType.ACADEMIC, OrganizationType.CORPORATE])
def test_stage5b_integrated_task_lifecycle(session, monkeypatch, kind):
    owner, project, first, second = _tasks(session, kind)
    owner_id, project_id = owner.id, project.id
    root = f"/api/v1/projects/{project_id}"
    task = f"{root}/tasks/{first.id}"
    client = _client(session, monkeypatch, owner)
    item = client.post(f"{task}/checklist", json={"label": " Verify "})
    assert item.status_code == 201
    item_id = item.json()["id"]
    item = client.patch(f"{task}/checklist/{item_id}", json={"completed": True})
    assert item.json()["completed_by_user_id"] == str(owner_id)
    assert client.post(f"{task}/checklist/reorder", json={"item_ids": [item_id]}).status_code == 200
    assert (
        client.patch(
            f"{task}/schedule",
            json={
                "start_date": "2027-01-01",
                "due_date": "2027-01-02",
            },
        ).status_code
        == 200
    )
    assert client.patch(task, json={"due_date": "2026-12-31"}).status_code == 409
    assert client.post(f"{task}/dependencies/{second.id}").status_code == 201
    assert client.post(f"{root}/tasks/{second.id}/dependencies/{first.id}").status_code == 409
    child = client.post(
        f"{task}/subtasks",
        json={
            "title": "Child",
            "assignee_user_id": str(owner_id),
        },
    )
    assert child.status_code == 201
    child_id = child.json()["id"]
    assert (
        client.post(
            f"{root}/tasks/{child_id}/subtasks",
            json={
                "title": "Too deep",
                "assignee_user_id": str(owner_id),
            },
        ).status_code
        == 409
    )
    state = client.get(f"{task}/collaboration").json()
    assert state["checklist_completed"] == 1 and state["blocked"] is True
    assert state["subtasks"][0]["task_id"] == child_id
    assert client.get(task).json()["status"] == "todo"
    assert client.delete(f"{task}/subtasks/{child_id}").status_code == 204
    assert client.get(f"{root}/tasks/{child_id}").status_code == 200
    assert client.post(f"{task}/watch").status_code == 204
    assert client.get(f"{task}/collaboration").json()["watching"] is True
    comment = client.post(
        f"{task}/comments",
        json={
            "body": "Review this",
            "mention_user_ids": [str(owner_id)] * 2,
        },
    )
    assert comment.status_code == 201 and comment.json()["mentioned_user_ids"] == [str(owner_id)]
    comment_id = comment.json()["id"]
    assert client.delete(f"{task}/comments/{comment_id}").status_code == 204
    assert client.get(f"{task}/comments").json()[0]["body"] is None
    template = client.post(
        f"{root}/task-templates",
        json={
            "name": "Reusable",
            "title": "From template",
            "checklist": ["Check"],
            "subtasks": [{"title": "Fresh child"}],
            "duration_days": 2,
        },
    )
    assert template.status_code == 201
    template_id = template.json()["id"]
    applied = client.post(
        f"{root}/task-templates/{template_id}/apply",
        json={
            "assignee_user_id": str(owner_id),
            "start_date": "2027-01-03",
        },
    )
    assert applied.status_code == 201 and applied.json()["due_date"] == "2027-01-05"
    fresh = applied.json()["id"]
    assert fresh != str(first.id)
    assert (
        client.get(f"{root}/tasks/{fresh}/collaboration").json()["checklist"][0]["label"] == "Check"
    )


def test_stage5b_collaborator_does_not_inherit_evidence_or_assignment(session, monkeypatch):
    owner, project, task, _ = _tasks(session)
    invitee, outsider = _user(session), _user(session)
    project_id, owner_id, invitee_id, outsider_id = project.id, owner.id, invitee.id, outsider.id
    add_project_member(session, owner_id, project_id, invitee_id, ProjectRole.STUDENT)
    path = f"/api/v1/projects/{project_id}/tasks/{task.id}"
    owner_client = _client(session, monkeypatch, owner)
    assert owner_client.post(f"{path}/collaborators/{outsider_id}").status_code == 404
    assert owner_client.post(f"{path}/collaborators/{invitee_id}").status_code == 204
    client = _client(session, monkeypatch, invitee)
    assert client.get(f"{path}/collaboration").status_code == 200
    assert client.get(f"{path}/submissions").status_code == 404
    assert client.patch(path, json={"status": "completed"}).status_code == 404
    assert client.post(f"{path}/checklist", json={"label": "Allowed"}).status_code == 201
    assert (
        client.post(
            f"{path}/comments",
            json={
                "body": "Hidden recipient",
                "mention_user_ids": [str(outsider_id)],
            },
        ).status_code
        == 404
    )
    member = session.get(User, invitee_id)
    member.membership_epoch += 1
    session.commit()
    assert client.get(f"{path}/collaboration").status_code == 404


def test_stage5b_template_rolls_back_after_later_mandatory_audit_failure(session, monkeypatch):
    owner, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    actor, project_id, org_id = owner.id, project.id, project.organization_id
    template = collaboration.create_template(
        session,
        project_id,
        actor,
        TemplateCreate(
            name="Rollback", title="Parent", checklist=["A"], subtasks=[{"title": "Child"}]
        ),
    )
    queries = [
        select(Task.id).where(Task.project_id == project_id),
        select(TaskChecklistItem.id).where(TaskChecklistItem.project_id == project_id),
        select(TaskRelationship.id).where(TaskRelationship.project_id == project_id),
        select(TaskSchedule.task_id).where(TaskSchedule.project_id == project_id),
        select(OrganizationAuditEvent.id).where(OrganizationAuditEvent.organization_id == org_id),
    ]
    before = [set(session.exec(query).all()) for query in queries]
    original = collaboration._organization_project_audit
    calls = 0

    def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("Injected collaboration audit failure")
        original(*args, **kwargs)

    monkeypatch.setattr(collaboration, "_organization_project_audit", fail_second)
    with pytest.raises(RuntimeError, match="Injected collaboration audit failure"):
        collaboration.apply_template(
            session,
            project_id,
            actor,
            template.id,
            TemplateApply(assignee_user_id=actor, start_date=datetime(2027, 1, 1).date()),
        )
    assert calls == 2
    assert [set(session.exec(query).all()) for query in queries] == before


@pytest.mark.usefixtures("session")
@pytest.mark.parametrize("boundary", ["archive", "revoke"])
def test_stage5b_checklist_write_serializes_with_authority_boundary(
    test_engine,
    monkeypatch,
    boundary,
):
    with Session(test_engine) as setup:
        owner, project, task, _ = _tasks(setup)
        project_id, owner_id = project.id, owner.id
        actor = owner_id
        if boundary == "revoke":
            actor = _user(setup).id
            add_project_member(setup, owner_id, project_id, actor, ProjectRole.STUDENT)
            collaboration.change_participation(
                setup, project_id, task.id, owner_id, actor, "collaborator", True
            )
    locked, release = Event(), Event()
    original = collaboration._new_item

    def pause(*args):
        row = original(*args)
        locked.set()
        assert release.wait(8)
        return row

    monkeypatch.setattr(collaboration, "_new_item", pause)
    pids = [Future(), Future()]

    def run(index, function):
        with Session(test_engine) as session:
            pids[index].set_result(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
            return function(session)

    def close_authority(session):
        if boundary == "archive":
            return archive_project(session, owner_id, project_id)
        return remove_project_member(session, owner_id, project_id, actor)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(
            run,
            0,
            lambda session: collaboration.add_checklist_item(
                session, project_id, task.id, actor, "Before boundary"
            ),
        )
        second = None
        try:
            assert locked.wait(5)
            second = pool.submit(run, 1, close_authority)
            _observe_waiter(test_engine, pids)
        finally:
            release.set()
            first.result(timeout=8)
            if second is not None:
                second.result(timeout=8)
    with Session(test_engine) as session:
        error = ConflictError if boundary == "archive" else NotFoundError
        with pytest.raises(error):
            collaboration.add_checklist_item(session, project_id, task.id, actor, "After boundary")
        state = collaboration.collaboration_detail(session, project_id, task.id, owner_id)
        assert [item.label for item in state.checklist] == ["Before boundary"]


def _observe_waiter(test_engine, pids):
    blocker, waiter = pids[0].result(timeout=1), pids[1].result(timeout=2)
    assert blocker != waiter
    deadline = monotonic() + 2
    while monotonic() < deadline:
        with test_engine.connect() as observer:
            blockers = observer.execute(
                text("SELECT pg_blocking_pids(:pid)"), {"pid": waiter}
            ).scalar_one()
        if blocker in blockers:
            return
        Event().wait(0.01)
    pytest.fail("PostgreSQL did not observe the competing transaction waiting")


@pytest.mark.usefixtures("session")
def test_stage5b_dependency_race_serializes_reciprocal_edges(test_engine, monkeypatch):
    with Session(test_engine) as setup:
        owner, project, first, second = _tasks(setup)
        actor, project_id = owner.id, project.id
    locked, release = Event(), Event()
    pids = [Future(), Future()]
    original = collaboration._new_relationship

    def pause(session, task, *args):
        if task.id == first.id:
            locked.set()
            assert release.wait(8)
        return original(session, task, *args)

    monkeypatch.setattr(collaboration, "_new_relationship", pause)

    def add(index, source, target):
        with Session(test_engine) as session:
            pids[index].set_result(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
            if index:
                with pytest.raises(ConflictError, match="cycle"):
                    collaboration.add_dependency(session, project_id, source, actor, target)
            else:
                collaboration.add_dependency(session, project_id, source, actor, target)

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(add, 0, first.id, second.id)
        b = None
        try:
            assert locked.wait(5)
            b = pool.submit(add, 1, second.id, first.id)
            _observe_waiter(test_engine, pids)
        finally:
            release.set()
            failures = []
            for worker in (a, b):
                if worker is not None:
                    try:
                        worker.result(timeout=8)
                    except BaseException as exc:
                        failures.append(exc)
            if failures:
                raise BaseExceptionGroup("Dependency race workers failed", failures)
    with Session(test_engine) as session:
        assert (
            collaboration.collaboration_detail(session, project_id, first.id, actor)
            .prerequisites[0]
            .task_id
            == second.id
        )
        assert not collaboration.collaboration_detail(
            session, project_id, second.id, actor
        ).prerequisites
