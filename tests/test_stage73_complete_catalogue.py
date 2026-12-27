import pytest
from sqlalchemy import func
from sqlmodel import select
from test_stage4_api import _multipart, _test_storage
from test_stage5b_collaboration import _client, _tasks, _user

from backend.app import routes
from backend.app.models import OrganizationType, ProjectRole
from backend.app.notification_models import NotificationEvent, NotificationJob
from backend.app.notification_worker import process_notification_batch
from backend.app.organization_services import accept_invitation, change_member, create_invitation
from backend.app.security import AuthenticatedPrincipal


def drain(session):
    session.rollback()
    for _ in range(12):
        process_notification_batch(session.get_bind())
    assert (
        session.exec(
            select(func.count())
            .select_from(NotificationEvent)
            .where(NotificationEvent.fanout_pending.is_(True))
        ).one()
        == 0
    )
    assert (
        session.exec(
            select(func.count())
            .select_from(NotificationJob)
            .where(NotificationJob.state.in_(("pending", "failed")))
        ).one()
        == 0
    )
    session.rollback()


def inbox(client, kind):
    result = client.get("/api/v1/notifications", params={"category": kind})
    assert result.status_code == 200, result.text
    return result.json()["items"]


@pytest.mark.parametrize("decision", ["approved", "rejected", "changes_requested"])
def test_catalogue_project_lifecycle(session, monkeypatch, tmp_path, decision):
    owner, project, _, _ = _tasks(session)
    employee, mentor, late = _user(session), _user(session), _user(session)
    pid = project.id
    root = f"/api/v1/projects/{pid}"
    owner_client = _client(session, monkeypatch, owner)
    employee_client = _client(session, monkeypatch, employee)
    mentor_client = _client(session, monkeypatch, mentor)
    late_client = _client(session, monkeypatch, late)
    for user, role in [(employee, ProjectRole.STUDENT), (mentor, ProjectRole.FACULTY_MENTOR)]:
        response = owner_client.post(
            f"{root}/memberships", json={"user_id": str(user.id), "role": role}
        )
        assert response.status_code == 201, response.text
    response = owner_client.post(
        f"{root}/tasks", json={"title": "Survey", "assignee_user_id": str(employee.id)}
    )
    assert response.status_code == 201, response.text
    task = f"{root}/tasks/{response.json()['id']}"
    assert mentor_client.post(f"{task}/watch").status_code == 204
    comment = employee_client.post(
        f"{task}/comments",
        json={
            "body": "Please inspect this",
            "mention_user_ids": [str(mentor.id)],
        },
    )
    assert comment.status_code == 201, comment.text
    assert employee_client.patch(task, json={"status": "in_progress"}).status_code == 200

    storage = tmp_path / "catalogue-storage"
    _test_storage(session, storage)
    settings = routes.get_settings().model_copy(update={"evidence_storage_root": storage})
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    submission = employee_client.post(f"{task}/submissions", files=_multipart("Original survey"))
    assert submission.status_code == 201, submission.text
    submission_id = submission.json()["id"]
    assert (
        owner_client.post(
            f"{root}/memberships",
            json={
                "user_id": str(late.id),
                "role": "faculty_mentor",
            },
        ).status_code
        == 201
    )
    milestone = owner_client.post(f"{root}/milestones", json={"name": "Signoff"})
    assert milestone.status_code == 201
    milestone_id = milestone.json()["id"]
    assert (
        owner_client.patch(
            f"{root}/milestones/{milestone_id}", json={"status": "completed"}
        ).status_code
        == 200
    )

    drain(session)
    assert len(inbox(employee_client, "project_member_added")) == 1
    assert len(inbox(mentor_client, "comment_mentioned")) == 1
    assert len(inbox(mentor_client, "watched_task_status")) == 1
    assert [row["submission_id"] for row in inbox(owner_client, "evidence_submitted")] == [
        submission_id
    ]
    assert [row["submission_id"] for row in inbox(mentor_client, "evidence_submitted")] == [
        submission_id
    ]
    assert inbox(late_client, "evidence_submitted") == []
    assert [row["milestone_id"] for row in inbox(mentor_client, "milestone_completed")] == [
        milestone_id
    ]
    review = mentor_client.post(
        f"{root}/submissions/{submission_id}/reviews",
        json={"decision": decision, "feedback": "Reviewed survey"},
    )
    assert review.status_code == 201, review.text
    drain(session)
    assert inbox(mentor_client, "evidence_submitted") == []
    assert [row["submission_id"] for row in inbox(employee_client, f"evidence_{decision}")] == [
        submission_id
    ]
    assert (
        owner_client.patch(f"{root}/members/{mentor.id}/role", json={"role": "student"}).status_code
        == 200
    )
    drain(session)
    assert len(inbox(mentor_client, "project_role_changed")) == 1
    assert inbox(mentor_client, "comment_mentioned") == []
    assert inbox(mentor_client, "watched_task_status") == []
    assert inbox(mentor_client, "milestone_completed") == []


def test_catalogue_organization_recipient_without_project_membership(session, monkeypatch):
    from backend.app.email_delivery import TestCaptureAdapter

    owner, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    org_id, project_id = project.organization_id, project.id
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    member = AuthenticatedPrincipal(recipient.id, recipient.auth_version)
    adapter = TestCaptureAdapter()
    create_invitation(session, org_id, principal, recipient.email, "catalogue", adapter)
    accept_invitation(session, adapter.messages[0].token, member)
    client = _client(session, monkeypatch, recipient)
    drain(session)
    added = inbox(client, "organization_member_added")
    assert len(added) == 1
    assert added[0]["organization_id"] == str(org_id)
    assert added[0]["project_id"] is None
    assert client.get(f"/api/v1/projects/{project_id}").status_code == 404
    assert client.post(f"/api/v1/notifications/{added[0]['id']}/read").status_code == 204
    from backend.app.models import OrganizationRole

    change_member(session, org_id, recipient.id, principal, "role", OrganizationRole.ADMIN)
    drain(session)
    assert inbox(client, "organization_member_added") == []
    assert len(inbox(client, "organization_role_changed")) == 1
    change_member(session, org_id, recipient.id, principal, "offboard")
    drain(session)
    assert inbox(client, "organization_role_changed") == []


def test_catalogue_fanout_retries_with_transactional_cursor(session, monkeypatch):
    from sqlalchemy import update

    from backend.app import notification_worker
    from backend.app.services import add_project_member

    owner, project, _, _ = _tasks(session)
    mentor = _user(session)
    pid = project.id
    add_project_member(session, owner.id, pid, mentor.id, ProjectRole.FACULTY_MENTOR)
    client = _client(session, monkeypatch, owner)
    path = f"/api/v1/projects/{pid}/milestones"
    created = client.post(path, json={"name": "Verify checkpoint"})
    assert created.status_code == 201
    assert (
        client.patch(f"{path}/{created.json()['id']}", json={"status": "completed"}).status_code
        == 200
    )
    engine = session.get_bind()
    expand = notification_worker._expand_one

    def interrupt(session, event):
        expand(session, event)
        session.flush()
        raise RuntimeError("Injected interruption")

    monkeypatch.setattr(notification_worker, "_expand_one", interrupt)
    for attempt in range(1, 6):
        assert process_notification_batch(engine) == (
            {"fanout_retry": 1} if attempt < 5 else {"fanout_failed": 1}
        )
        event = session.exec(select(NotificationEvent)).one()
        assert event.fanout_attempts == attempt
        assert event.fanout_pending is (attempt < 5)
        assert event.fanout_cursor is None
        assert session.exec(select(NotificationJob)).all() == []
        session.rollback()
        assert process_notification_batch(engine) == {}
        if attempt < 5:
            session.execute(update(NotificationEvent).values(fanout_next_at=func.now()))
            session.commit()
