from datetime import timedelta

import pytest
from sqlalchemy import event, text
from sqlmodel import Session, select
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage73_complete_catalogue import drain, inbox

from backend.app.models import ProjectRole
from backend.app.notification_models import NotificationEvent
from backend.app.notification_policy import utc_today
from backend.app.reminder_scheduler import evaluate_reminders


def test_deadline_windows_and_delivery(session, monkeypatch):
    leader, project, _, _ = _tasks(session)
    employee, outsider = _user(session), _user(session)
    leader_api = _client(session, monkeypatch, leader)
    employee_api = _client(session, monkeypatch, employee)
    outsider_api = _client(session, monkeypatch, outsider)
    root = f"/api/v1/projects/{project.id}"
    assert (
        leader_api.post(
            f"{root}/memberships", json={"user_id": str(employee.id), "role": ProjectRole.STUDENT}
        ).status_code
        == 201
    )
    today = session.exec(select(utc_today())).one()
    tasks = {}
    milestones = {}
    for offset in (-7, -6, -1, 0, 3, 4, None):
        deadline = (today + timedelta(days=offset)).isoformat() if offset is not None else None
        response = leader_api.post(
            f"{root}/tasks",
            json={
                "title": f"Task window {offset}",
                "assignee_user_id": str(employee.id),
                "due_date": deadline,
            },
        )
        assert response.status_code == 201, response.text
        tasks[offset] = response.json()["id"]
        response = leader_api.post(
            f"{root}/milestones",
            json={"name": f"Milestone window {offset}", "target_date": deadline},
        )
        assert response.status_code == 201, response.text
        milestones[offset] = response.json()["id"]
    engine = session.get_bind()
    session.rollback()
    assert evaluate_reminders(engine) == {"tasks": 5, "milestones": 5}
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
    drain(session)
    for client, kind, field, expected in (
        (employee_api, "task_due_soon", "task_id", [tasks[0], tasks[3]]),
        (employee_api, "task_overdue", "task_id", [tasks[-1], tasks[-6]]),
        (leader_api, "task_escalated", "task_id", [tasks[-7]]),
        (leader_api, "milestone_due_soon", "milestone_id", [milestones[0], milestones[3]]),
        (leader_api, "milestone_overdue", "milestone_id", [milestones[-1], milestones[-6]]),
        (leader_api, "milestone_escalated", "milestone_id", [milestones[-7]]),
    ):
        rows = inbox(client, kind)
        assert {row[field] for row in rows} == set(expected)
        assert all(row["deadline_on"] is not None for row in rows)
        assert inbox(outsider_api, kind) == []
    assert inbox(employee_api, "task_escalated") == []
    assert inbox(employee_api, "milestone_escalated") == []
    task = f"{root}/tasks/{tasks[0]}"
    assert (
        leader_api.patch(
            task, json={"due_date": (today + timedelta(days=1)).isoformat()}
        ).status_code
        == 200
    )
    assert {row["task_id"] for row in inbox(employee_api, "task_due_soon")} == {tasks[3]}
    assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 0}
    drain(session)
    assert {row["task_id"] for row in inbox(employee_api, "task_due_soon")} == {tasks[0], tasks[3]}


def test_deadline_batches_are_bounded_and_serialized(session, monkeypatch):
    leader, project, _, _ = _tasks(session)
    client = _client(session, monkeypatch, leader)
    today = session.exec(select(utc_today())).one()
    for i in range(3):
        response = client.post(
            f"/api/v1/projects/{project.id}/milestones",
            json={"name": f"Batch milestone {i}", "target_date": today.isoformat()},
        )
        assert response.status_code == 201
    engine = session.get_bind()
    session.rollback()
    with Session(engine) as lock, lock.begin():
        lock.execute(text("SELECT pg_advisory_xact_lock(70426)"))
        assert evaluate_reminders(engine, 1) == {"busy": 1}
    for _ in range(3):
        assert evaluate_reminders(engine, 1) == {"tasks": 0, "milestones": 1}
    assert evaluate_reminders(engine, 1) == {"tasks": 0, "milestones": 0}
    assert (
        len(
            session.exec(
                select(NotificationEvent).where(NotificationEvent.deadline_on == today)
            ).all()
        )
        == 3
    )


def test_reminder_staleness_rollback_and_plan(session, monkeypatch):
    from backend.app import reminder_scheduler
    from backend.app.notification_worker import process_notification_batch

    leader, project, _, _ = _tasks(session)
    worker = _user(session)
    leader_api = _client(session, monkeypatch, leader)
    worker_api = _client(session, monkeypatch, worker)
    root = f"/api/v1/projects/{project.id}"
    assert (
        leader_api.post(
            f"{root}/memberships", json={"user_id": str(worker.id), "role": "student"}
        ).status_code
        == 201
    )
    today = session.exec(select(utc_today())).one()
    deadline = (today - timedelta(days=2)).isoformat()
    response = leader_api.post(
        f"{root}/tasks",
        json={
            "title": "Check drill samples",
            "assignee_user_id": str(worker.id),
            "due_date": deadline,
        },
    )
    assert response.status_code == 201, response.text
    task = f"{root}/tasks/{response.json()['id']}"
    drain(session)
    engine = session.get_bind()
    old_queue = reminder_scheduler._queue_candidates

    def fail_second(session, *, tasks, limit):
        if not tasks:
            raise RuntimeError("simulated evaluator interruption")
        return old_queue(session, tasks=tasks, limit=limit)

    with monkeypatch.context() as patch:
        patch.setattr(reminder_scheduler, "_queue_candidates", fail_second)
        with pytest.raises(RuntimeError, match="simulated evaluator interruption"):
            evaluate_reminders(engine)
    assert (
        session.exec(
            select(NotificationEvent).where(NotificationEvent.deadline_on.is_not(None))
        ).all()
        == []
    )
    session.rollback()

    plans = []
    selection_statements = []

    def record(connection, cursor, statement, parameters, context, many):
        if statement.startswith("SELECT"):
            selection_statements.append(statement)
        if statement.startswith("INSERT INTO notification_events"):
            with connection.connection.driver_connection.cursor() as probe:
                probe.execute("EXPLAIN (FORMAT JSON) " + statement, parameters)
                plan = probe.fetchone()[0][0]["Plan"]
            plans.append(plan)

    event.listen(engine, "before_cursor_execute", record)
    try:
        assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 0}
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert len(selection_statements) == 1
    assert len(plans) == 2

    def plan_nodes(plan):
        yield plan["Node Type"]
        for child in plan.get("Plans", []):
            yield from plan_nodes(child)

    shapes = [list(plan_nodes(plan)) for plan in plans]
    assert all(shape[0] == "ModifyTable" and "Limit" in shape for shape in shapes), shapes
    print("Scheduler plan nodes", shapes)
    print("Scheduler SQL: one advisory SELECT and two bounded INSERT SELECT plans")

    # Confirm read state survives temporary ineligibility and reopening.
    assert process_notification_batch(engine, limit=1).get("projected") == 1
    notice = inbox(worker_api, "task_overdue")[0]
    assert worker_api.post(f"/api/v1/notifications/{notice['id']}/read").status_code == 204
    assert leader_api.patch(task, json={"status": "completed"}).status_code == 200
    assert inbox(worker_api, "task_overdue") == []
    assert worker_api.post(f"/api/v1/notifications/{notice['id']}/read").status_code == 404
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
    assert leader_api.patch(task, json={"status": "in_progress"}).status_code == 200
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
    assert inbox(worker_api, "task_overdue")[0]["read_at"] is not None
    assert leader_api.post(f"{root}/archive").status_code == 200
    assert inbox(worker_api, "task_overdue") == []
