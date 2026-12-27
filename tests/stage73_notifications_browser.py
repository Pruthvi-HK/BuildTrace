import secrets
from datetime import UTC, datetime

from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks
from test_stage6_project_tenant import _organization_member

from backend.app.models import (
    EmailVerificationState,
    OrganizationRole,
    OrganizationType,
    ProjectRole,
    User,
)
from backend.app.notification_models import NotificationEvent, RecipientNotification
from backend.app.notification_worker import process_notification_batch
from backend.app.security import hash_password
from backend.app.services import add_project_member
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_notifications(session, tmp_path, monkeypatch):
    owner, project, _, _ = _tasks(session)
    project_id, owner_id = project.id, owner.id
    password = secrets.token_urlsafe(24)
    accounts = [
        User(
            email=f"notice-{secrets.token_hex(8)}@example.com",
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
            password_hash=hash_password(password),
        )
        for _ in range(2)
    ]
    session.add_all(accounts)
    session.commit()
    recipient, outsider = accounts
    add_project_member(session, owner_id, project_id, recipient.id, ProjectRole.STUDENT)
    manager, corporate, _, _ = _tasks(session, OrganizationType.CORPORATE)
    # The shared service fixture uses a reserved .test suffix. The live members
    # endpoint validates EmailStr, so use its accepted synthetic mail domain.
    owner.email = owner.email.replace("@example.test", "@example.com")
    manager.email = manager.email.replace("@example.test", "@example.com")
    session.commit()
    corporate_id, org_id, manager_id = corporate.id, corporate.organization_id, manager.id
    _organization_member(session, org_id, recipient, OrganizationRole.MEMBER)
    _organization_member(session, org_id, outsider, OrganizationRole.ADMIN)
    add_project_member(session, manager_id, corporate_id, recipient.id, ProjectRole.STUDENT)

    tasks = []
    for actor, pid, title in (
        (owner, project_id, "Verify survey baseline"),
        (manager, corporate_id, "Check control points"),
    ):
        client = _client(session, monkeypatch, actor)
        response = client.post(
            f"/api/v1/projects/{pid}/tasks",
            json={"title": title, "assignee_user_id": str(recipient.id)},
        )
        assert response.status_code == 201
        tasks.append(response.json())
    assert len(session.exec(select(NotificationEvent)).all()) == 2
    session.rollback()
    assert process_notification_batch(session.get_bind()) == {"projected": 2}
    assert process_notification_batch(session.get_bind()) == {}
    viewer = _client(session, monkeypatch, recipient)
    assert viewer.get(f"/api/v1/projects/{project_id}/members").status_code == 200
    run_live_smoke(
        session,
        tmp_path,
        {},
        notification_fixture={
            "email": recipient.email,
            "password": password,
            "outsider_email": outsider.email,
            "destination": f"/projects/{project_id}/tasks/{tasks[0]['id']}",
        },
    )
    rows = session.exec(select(RecipientNotification)).all()
    assert len(rows) == 2
    assert all(row.read_at is not None for row in rows)
