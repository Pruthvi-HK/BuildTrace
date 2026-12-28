from datetime import timedelta

import pytest
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage73_complete_catalogue import drain, inbox

from alembic import command
from backend.app.account_lifecycle import deactivate_account
from backend.app.notification_models import NotificationEvent
from backend.app.notification_policy import utc_today
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.security import AuthenticatedPrincipal, hash_password


def test_reminder_reassignment_account_and_milestone_suppression(session, monkeypatch):
    leader, project, _, _ = _tasks(session)
    prior, current = _user(session), _user(session)
    prior.password_hash = hash_password("Deadline fixture password")
    session.add(prior)
    session.commit()
    leader_api = _client(session, monkeypatch, leader)
    prior_api = _client(session, monkeypatch, prior)
    current_api = _client(session, monkeypatch, current)
    root = f"/api/v1/projects/{project.id}"
    for member in (prior, current):
        assert (
            leader_api.post(
                f"{root}/memberships", json={"user_id": str(member.id), "role": "student"}
            ).status_code
            == 201
        )
    date = (session.exec(select(utc_today())).one() - timedelta(days=1)).isoformat()
    task = leader_api.post(
        f"{root}/tasks",
        json={
            "title": "Check foundation records",
            "assignee_user_id": str(prior.id),
            "due_date": date,
        },
    )
    assert task.status_code == 201, task.text
    milestone = leader_api.post(
        f"{root}/milestones", json={"name": "Review site report", "target_date": date}
    )
    assert milestone.status_code == 201, milestone.text
    engine = session.get_bind()
    session.rollback()
    assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 1}
    assert (
        leader_api.patch(
            f"{root}/tasks/{task.json()['id']}", json={"assignee_user_id": str(current.id)}
        ).status_code
        == 200
    )
    assert leader_api.post(f"{root}/milestones/{milestone.json()['id']}/archive").status_code == 200
    assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 0}
    drain(session)
    assert inbox(prior_api, "task_overdue") == []
    assert inbox(leader_api, "milestone_overdue") == []
    assert [row["task_id"] for row in inbox(current_api, "task_overdue")] == [task.json()["id"]]

    # A user without outstanding responsibility can deactivate under existing rules.
    deactivate_account(
        session,
        AuthenticatedPrincipal(prior.id, prior.auth_version),
        current_password="Deadline fixture password",
    )
    assert prior_api.get("/api/v1/notifications/unread-count").status_code == 401
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}


def test_reminder_downgrade_refuses_occurrence_history(test_engine):
    from backend.app.schemas import TaskCreate
    from backend.app.services import create_task

    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, "0026_deadline_reminders")
        with Session(bind=connection) as session:
            leader, project, _, _ = _tasks(session)
            today = session.exec(select(utc_today())).one()
            create_task(
                session,
                leader.id,
                project.id,
                TaskCreate(title="Retained deadline", assignee_user_id=leader.id, due_date=today),
            )
        assert evaluate_reminders(connection) == {"tasks": 1, "milestones": 0}
        with pytest.raises(RuntimeError, match="deadline notification history"):
            command.downgrade(_config(connection), "0025_notification_fanout_retry")
        connection.rollback()
        with Session(bind=connection) as session:
            rows = session.exec(
                select(NotificationEvent).where(NotificationEvent.deadline_on.is_not(None))
            ).all()
            assert len(rows) == 1
            assert rows[0].deadline_on == today
