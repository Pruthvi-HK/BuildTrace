from datetime import timedelta

from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage73_complete_catalogue import drain, inbox

from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import OrganizationRole, OrganizationType
from backend.app.notification_policy import utc_today
from backend.app.organization_services import (
    accept_invitation,
    change_member,
    create_invitation,
    transition_organization,
)
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.security import AuthenticatedPrincipal


def test_deadline_organization_and_episode_revocation(session, monkeypatch):
    leader, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    mentor, admin = _user(session), _user(session)
    organization, project_id = project.organization_id, project.id
    authority = AuthenticatedPrincipal(leader.id, leader.auth_version)
    for account in (mentor, admin):
        adapter = TestCaptureAdapter()
        create_invitation(session, organization, authority, account.email, "reminder", adapter)
        accept_invitation(
            session,
            adapter.messages[0].token,
            AuthenticatedPrincipal(account.id, account.auth_version),
        )
    change_member(session, organization, admin.id, authority, "role", OrganizationRole.ADMIN)
    leader_api = _client(session, monkeypatch, leader)
    mentor_api = _client(session, monkeypatch, mentor)
    admin_api = _client(session, monkeypatch, admin)
    root = f"/api/v1/projects/{project_id}"
    assert (
        leader_api.post(
            f"{root}/memberships", json={"user_id": str(mentor.id), "role": "faculty_mentor"}
        ).status_code
        == 201
    )
    date = (session.exec(select(utc_today())).one() - timedelta(days=7)).isoformat()
    milestone = leader_api.post(
        f"{root}/milestones", json={"name": "Verify western boundary", "target_date": date}
    )
    assert milestone.status_code == 201, milestone.text
    engine = session.get_bind()
    session.rollback()
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 1}
    drain(session)
    rows = inbox(mentor_api, "milestone_escalated")
    assert [row["milestone_id"] for row in rows] == [milestone.json()["id"]]
    assert rows[0]["project_type"] == "corporate"
    assert inbox(admin_api, "milestone_escalated") == []
    assert admin_api.get(f"{root}/milestones/{milestone.json()['id']}").status_code == 404

    transition_organization(
        session, organization, authority, lifecycle="suspended", reason_code="reminder_test"
    )
    assert inbox(mentor_api, "milestone_escalated") == []
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
    transition_organization(
        session, organization, authority, lifecycle="active", reason_code="reminder_test"
    )
    assert inbox(mentor_api, "milestone_escalated")[0]["id"] == rows[0]["id"]

    assert (
        leader_api.patch(f"{root}/members/{mentor.id}/role", json={"role": "student"}).status_code
        == 200
    )
    assert inbox(mentor_api, "milestone_escalated") == []
    assert (
        leader_api.patch(
            f"{root}/members/{mentor.id}/role", json={"role": "faculty_mentor"}
        ).status_code
        == 200
    )
    assert inbox(mentor_api, "milestone_escalated") == []
    assert mentor_api.post(f"/api/v1/notifications/{rows[0]['id']}/read").status_code == 404
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
