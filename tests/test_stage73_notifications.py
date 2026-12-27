import pytest
from sqlalchemy import func, update
from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks, _user

from backend.app.models import ProjectRole
from backend.app.notification_models import (
    NotificationEvent,
    NotificationJob,
    RecipientNotification,
)
from backend.app.notification_worker import process_notification_batch
from backend.app.schemas import TaskCreate
from backend.app.services import add_project_member, create_task


def test_notification_inbox_assignment_routes(session, monkeypatch):
    owner, project, _, _ = _tasks(session)
    worker, outsider = _user(session), _user(session)
    pid, oid, wid = project.id, owner.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    producer = _client(session, monkeypatch, owner)
    task_url = f"/api/v1/projects/{pid}/tasks"
    path = "/api/v1/notifications"
    assert producer.get(f"{path}/unread-count").json() == {"unread": 0}
    task = producer.post(task_url, json={"title": "First assignment", "assignee_user_id": str(wid)})
    assert task.status_code == 201
    assert producer.get(f"{path}/unread-count").json() == {"unread": 0}
    recipient = _client(session, monkeypatch, worker)
    assert recipient.get(path).json()["items"] == []
    assert process_notification_batch(session.get_bind()) == {"projected": 1}
    assert process_notification_batch(session.get_bind()) == {}
    first = recipient.get(path).json()["items"][0]
    assert first["task_id"] == task.json()["id"]
    assert first["kind"] == "task_assigned"
    assert first["read_at"] is None
    other = _client(session, monkeypatch, outsider)
    assert other.get(f"{path}/unread-count").json() == {"unread": 0}
    assert other.post(f"{path}/{first['id']}/read").status_code == 404

    def create(title):
        response = producer.post(task_url, json={"title": title, "assignee_user_id": str(wid)})
        assert response.status_code == 201
        assert process_notification_batch(session.get_bind()) == {"projected": 1}
        return response.json()["id"]

    second_task = create("Second assignment")
    newest = recipient.get(f"{path}?limit=1&state=unread&category=task_assigned").json()
    assert newest["more"] is True
    second = newest["items"][0]
    assert second["task_id"] == second_task
    earlier = recipient.get(
        path, params={"before": second["created_at"], "before_id": second["id"]}
    )
    assert [row["id"] for row in earlier.json()["items"]] == [first["id"]]
    third_task = create("Third assignment")
    forged = {"id": second["id"], "created_at": "2099-01-01T00:00:00Z"}
    assert recipient.post(f"{path}/read-all", json=forged).status_code == 204
    assert recipient.get(f"{path}/unread-count").json() == {"unread": 3}

    assert recipient.post(f"{path}/{first['id']}/read").status_code == 204
    assert recipient.post(f"{path}/{first['id']}/read").status_code == 204
    assert (
        recipient.post(
            f"{path}/read-all",
            json={
                "id": second["id"],
                "created_at": second["created_at"],
            },
        ).status_code
        == 204
    )
    assert recipient.get(f"{path}/unread-count").json() == {"unread": 1}
    assert [row["task_id"] for row in recipient.get(f"{path}?state=unread").json()["items"]] == [
        third_task
    ]
    reassigned = producer.patch(f"{task_url}/{third_task}", json={"assignee_user_id": str(oid)})
    assert reassigned.status_code == 200
    assert recipient.get(f"{path}/unread-count").json() == {"unread": 0}


def test_assignment_failure_rolls_back_task_and_inbox(session, monkeypatch):
    from backend.app import notifications

    owner, project, _, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid = owner.id, project.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    project_event = notifications.project_assignment_event

    def fail_after_insert(*args, **kwargs):
        assert project_event(*args, **kwargs) is not None
        raise RuntimeError("Projection failure")

    monkeypatch.setattr(notifications, "project_assignment_event", fail_after_insert)
    with pytest.raises(RuntimeError, match="Projection failure"):
        create_task(session, oid, pid, TaskCreate(title="Rolled back", assignee_user_id=wid))
    assert session.exec(select(NotificationEvent)).all() == []
    assert session.exec(select(RecipientNotification)).all() == []
    assert session.exec(select(NotificationJob)).all() == []


def test_notification_worker_retries_and_rolls_back_recipient(session, monkeypatch):
    from backend.app import notification_worker

    owner, project, _, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid = owner.id, project.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    create_task(session, oid, pid, TaskCreate(title="Retry assignment", assignee_user_id=wid))
    engine = session.get_bind()
    insert_recipient = notification_worker.insert_recipient

    def fail_after_insert(*args):
        insert_recipient(*args)
        raise RuntimeError("Interrupted projection")

    monkeypatch.setattr(notification_worker, "insert_recipient", fail_after_insert)
    for attempt in range(1, 6):
        assert process_notification_batch(engine) == (
            {"retry": 1} if attempt < 5 else {"failed": 1}
        )
        assert session.exec(select(RecipientNotification)).all() == []
        job = session.exec(select(NotificationJob).execution_options(populate_existing=True)).one()
        assert job.attempts == attempt
        assert job.state == ("pending" if attempt < 5 else "failed")
        session.rollback()
        assert process_notification_batch(engine) == {}
        if attempt < 5:
            session.execute(update(NotificationJob).values(next_attempt_at=func.now()))
            session.commit()


def test_notification_worker_suppresses_revoked_assignment(session):
    from backend.app.schemas import TaskUpdate
    from backend.app.services import update_task

    owner, project, _, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid = owner.id, project.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    task = create_task(session, oid, pid, TaskCreate(title="Reassigned", assignee_user_id=wid))
    update_task(session, oid, pid, task.id, TaskUpdate(assignee_user_id=oid))
    assert process_notification_batch(session.get_bind()) == {"suppressed": 1}
    assert session.exec(select(RecipientNotification)).all() == []


def test_notification_workers_project_once(session, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from backend.app import notification_worker

    owner, project, _, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid = owner.id, project.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    create_task(session, oid, pid, TaskCreate(title="Concurrent assignment", assignee_user_id=wid))
    engine = session.get_bind()
    start = Barrier(2)
    process = notification_worker._process

    def synchronized(*args):
        start.wait(timeout=5)
        return process(*args)

    monkeypatch.setattr(notification_worker, "_process", synchronized)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(process_notification_batch, engine, 1) for _ in range(2)]
        outcomes = [future.result(timeout=12) for future in futures]
    assert sum(result.get("projected", 0) for result in outcomes) == 1
    assert sum(result.get("skipped", 0) for result in outcomes) == 1
    assert len(session.exec(select(RecipientNotification)).all()) == 1


def test_notification_migration_empty_round_trip(test_engine):
    from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade

    from alembic import command

    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, "0022_notification_jobs")
        command.downgrade(_config(connection), "0021_reporting_notifications")
        _upgrade(connection, "0022_notification_jobs")
        assert (
            connection.exec_driver_sql("SELECT count(*) FROM notification_jobs").scalar_one() == 0
        )


def test_collaboration_assignment_routes_enqueue(session, monkeypatch):
    owner, project, parent, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid, parent_id = owner.id, project.id, worker.id, parent.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    producer = _client(session, monkeypatch, owner)
    project_url = f"/api/v1/projects/{pid}"
    child = producer.post(
        f"{project_url}/tasks/{parent_id}/subtasks",
        json={"title": "New child", "assignee_user_id": str(wid)},
    )
    assert child.status_code == 201
    templates = f"{project_url}/task-templates"
    template = producer.post(
        templates,
        json={"name": "Survey pack", "title": "Survey", "subtasks": [{"title": "Measure"}]},
    )
    assert template.status_code == 201
    applied = producer.post(
        f"{templates}/{template.json()['id']}/apply", json={"assignee_user_id": str(wid)}
    )
    assert applied.status_code == 201
    assert process_notification_batch(session.get_bind()) == {"projected": 3}
    assert process_notification_batch(session.get_bind()) == {}
    recipient = _client(session, monkeypatch, worker)
    payload = recipient.get("/api/v1/notifications").json()
    assert {row["title"] for row in payload["items"]} == {"New child", "Survey", "Measure"}
