import secrets
from datetime import UTC, datetime

from test_stage4_api import _multipart, _test_storage
from test_stage5b_collaboration import _client, _tasks
from test_stage73_complete_catalogue import drain, inbox

from backend.app import routes
from backend.app.models import EmailVerificationState, User
from backend.app.security import hash_password
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_notification_catalogue(session, tmp_path, monkeypatch):
    leader, project, _, _ = _tasks(session)
    leader.email = leader.email.replace("@example.test", "@example.com")
    password = secrets.token_urlsafe(24)
    employee, mentor, outsider = [
        User(
            email=f"catalogue-{secrets.token_hex(8)}@example.com",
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
    for member, role in ((employee, "student"), (mentor, "faculty_mentor")):
        assert (
            leader_api.post(
                f"{root}/memberships", json={"user_id": str(member.id), "role": role}
            ).status_code
            == 201
        )
    task = leader_api.post(
        f"{root}/tasks",
        json={"title": "Verify trial observations", "assignee_user_id": str(employee.id)},
    )
    assert task.status_code == 201
    task_id = task.json()["id"]
    task_route = f"{root}/tasks/{task_id}"
    assert (
        leader_api.post(
            f"{task_route}/comments",
            json={"body": "Please check the readings", "mention_user_ids": [str(employee.id)]},
        ).status_code
        == 201
    )
    milestone = leader_api.post(f"{root}/milestones", json={"name": "Approve field record"})
    assert milestone.status_code == 201
    milestone_id = milestone.json()["id"]
    assert (
        leader_api.patch(
            f"{root}/milestones/{milestone_id}", json={"status": "completed"}
        ).status_code
        == 200
    )
    storage = tmp_path / "notification-evidence"
    _test_storage(session, storage)
    settings = routes.get_settings().model_copy(update={"evidence_storage_root": storage})
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    evidence = employee_api.post(f"{task_route}/submissions", files=_multipart("Field notes"))
    assert evidence.status_code == 201, evidence.text
    submission = evidence.json()["id"]
    drain(session)
    assert len(inbox(mentor_api, "evidence_submitted")) == 1
    assert (
        mentor_api.post(
            f"{root}/submissions/{submission}/reviews", json={"decision": "approved"}
        ).status_code
        == 201
    )
    drain(session)
    run_live_smoke(
        session,
        tmp_path,
        {},
        notification_fixture={
            "scenario": "notificationcatalogue",
            "email": employee.email,
            "password": password,
            "mentor_email": mentor.email,
            "outsider_email": outsider.email,
            "submission_path": f"/projects/{pid}/submissions/{submission}",
            "milestone_path": f"/projects/{pid}/milestones/{milestone_id}",
        },
    )
    assert not any((storage / ".staging").iterdir())
