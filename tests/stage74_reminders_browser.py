import secrets
from datetime import UTC, datetime, timedelta

from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks
from test_stage73_complete_catalogue import drain, inbox

from backend.app.models import EmailVerificationState, User
from backend.app.notification_policy import utc_today
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.security import hash_password
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_deadline_reminders(session, tmp_path, monkeypatch):
    leader, project, _, _ = _tasks(session)
    # The members API validates EmailStr when a task or milestone route loads.
    leader.email = leader.email.replace("@example.test", "@example.com")
    password = secrets.token_urlsafe(24)
    employee, mentor, outsider = [
        User(
            email=f"deadline-{secrets.token_hex(8)}@example.com",
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
            password_hash=hash_password(password),
        )
        for _ in range(3)
    ]
    session.add_all([employee, mentor, outsider])
    session.commit()
    pid = project.id
    root = f"/api/v1/projects/{pid}"
    leader_api = _client(session, monkeypatch, leader)
    employee_api = _client(session, monkeypatch, employee)
    mentor_api = _client(session, monkeypatch, mentor)
    outsider_api = _client(session, monkeypatch, outsider)
    for member, role in ((employee, "student"), (mentor, "faculty_mentor")):
        assert (
            leader_api.post(
                f"{root}/memberships", json={"user_id": str(member.id), "role": role}
            ).status_code
            == 201
        )
    today = session.exec(select(utc_today())).one()
    task = leader_api.post(
        f"{root}/tasks",
        json={
            "title": "Verify trial observations",
            "assignee_user_id": str(employee.id),
            "due_date": today.isoformat(),
        },
    )
    assert task.status_code == 201, task.text
    milestone_due = (today - timedelta(days=7)).isoformat()
    milestone = leader_api.post(
        f"{root}/milestones",
        json={"name": "Approve field record", "target_date": milestone_due},
    )
    assert milestone.status_code == 201, milestone.text
    task_id, milestone_id = task.json()["id"], milestone.json()["id"]
    engine = session.get_bind()
    session.rollback()
    assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 1}
    drain(session)
    assert [row["task_id"] for row in inbox(employee_api, "task_due_soon")] == [task_id]
    assert [row["milestone_id"] for row in inbox(mentor_api, "milestone_escalated")] == [
        milestone_id
    ]
    assert inbox(employee_api, "milestone_escalated") == []
    assert inbox(outsider_api, "task_due_soon") == []
    assert inbox(outsider_api, "milestone_escalated") == []
    assert employee_api.get(f"{root}/members").status_code == 200
    assert employee_api.get(f"{root}/tasks/{task_id}").json()["id"] == task_id
    assert mentor_api.get(f"{root}/milestones/{milestone_id}").json()["id"] == milestone_id
    run_live_smoke(
        session,
        tmp_path,
        {},
        notification_fixture={
            "scenario": "deadlinereminders",
            "email": employee.email,
            "password": password,
            "mentor_email": mentor.email,
            "outsider_email": outsider.email,
            "task_path": f"/projects/{pid}/tasks/{task_id}",
            "task_due": today.isoformat(),
            "milestone_path": f"/projects/{pid}/milestones/{milestone_id}",
            "milestone_due": milestone_due,
        },
    )
