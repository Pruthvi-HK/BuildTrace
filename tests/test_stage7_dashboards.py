from datetime import date, timedelta
from uuid import uuid4

import pytest
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage6_project_tenant import _organization_member

from backend.app.models import OrganizationRole, OrganizationType, ProjectRole
from backend.app.organization_services import update_organization
from backend.app.schemas import TaskCreate
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import add_project_member, archive_project, create_task


@pytest.mark.parametrize("mode", [None, OrganizationType.CORPORATE])
def test_dashboard_project_scope_and_deadlines(session, monkeypatch, mode):
    owner, project, _, _ = _tasks(session, mode)
    owner_id, project_id, org_id = owner.id, project.id, project.organization_id
    worker = _user(session)
    worker_id = worker.id
    if org_id:
        _organization_member(session, org_id, worker, OrganizationRole.MEMBER)
    add_project_member(session, owner_id, project_id, worker_id, ProjectRole.STUDENT)
    leader = _client(session, monkeypatch, owner)
    path = f"/api/v1/projects/{project_id}/dashboard"
    initial = leader.get(path)
    assert initial.status_code == 200, initial.text
    today = date.fromisoformat(initial.json()["metrics"]["as_of"])
    for name, offset in [("Late", -1), ("Today", 0), ("Last day", 6), ("Outside", 7)]:
        create_task(
            session,
            owner_id,
            project_id,
            TaskCreate(
                title=name, assignee_user_id=worker_id, due_date=today + timedelta(days=offset)
            ),
        )
    leader_result = leader.get(path).json()
    assert leader_result["metrics"]["total"] == 6
    assert leader_result["role"] == "leader"
    assert leader_result["project_type"] == ("corporate" if mode else "academic")
    member = _client(session, monkeypatch, worker)
    result = member.get(path).json()
    assert result["role"] == "student"
    assert result["metrics"]["total"] == 4
    assert result["metrics"]["overdue"] == 1
    assert result["metrics"]["upcoming"] == 2
    assert [row["title"] for row in result["attention"]] == ["Late", "Today", "Last day"]
    assert result["pending_count"] is None
    assert result["milestone_count"] is None
    assert member.get("/api/v1/dashboard/personal").json()["metrics"] == result["metrics"]
    archive_project(session, owner_id, project_id)
    result = member.get(path).json()
    assert result["archived"] is True
    assert result["metrics"]["total"] == 4
    assert result["active"] == result["metrics"]["overdue"] == result["metrics"]["upcoming"] == 0
    assert result["attention"] == []


def test_dashboard_organization_admin_has_no_implicit_project_access(session, monkeypatch):
    owner, private, _, _ = _tasks(session, OrganizationType.CORPORATE)
    organization_id, private_id = private.organization_id, private.id
    admin = _user(session)
    _organization_member(session, organization_id, admin, OrganizationRole.ADMIN)
    client = _client(session, monkeypatch, admin)
    org_path = f"/api/v1/organizations/{organization_id}/dashboard"
    organization = client.get(org_path)
    assert organization.status_code == 200, organization.text
    assert organization.json()["active_members"] == 2
    assert organization.json()["role"] == "admin"
    assert str(private_id) not in organization.text
    assert client.get(f"/api/v1/projects/{private_id}/dashboard").status_code == 404
    assert client.get(f"/api/v1/organizations/{uuid4()}/dashboard").status_code == 404
    personal = client.get("/api/v1/dashboard/personal").json()
    assert personal["project_count"] == personal["metrics"]["total"] == 0
    assert personal["attention"] == personal["pending"] == personal["feedback"] == []
    update_organization(
        session,
        organization_id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        lifecycle="suspended",
    )
    assert client.get(org_path).json()["state"] == "suspended"
    leader = _client(session, monkeypatch, owner)
    assert leader.get(f"/api/v1/projects/{private_id}/dashboard").status_code == 404
    assert leader.get("/api/v1/dashboard/personal").json()["project_count"] == 0


def test_dashboard_bounds_and_current_membership(session, monkeypatch):
    owner, project, _, _ = _tasks(session)
    owner_id, project_id = owner.id, project.id
    student = _user(session)
    student_id = student.id
    add_project_member(session, owner_id, project_id, student_id, ProjectRole.STUDENT)
    client = _client(session, monkeypatch, student)
    path = f"/api/v1/projects/{project_id}/dashboard"
    today = client.get(path).json()["metrics"]["as_of"]
    for number in range(10):
        create_task(
            session,
            owner_id,
            project_id,
            TaskCreate(
                title=f"Task {number}",
                assignee_user_id=student_id,
                due_date=today,
            ),
        )
    result = client.get(path).json()
    assert result["metrics"]["total"] == 10
    assert len(result["attention"]) == 8
    ids = [row["id"] for row in result["attention"]]
    assert ids == sorted(ids)
    student.membership_epoch += 1
    session.add(student)
    session.commit()
    assert client.get(path).status_code == 404
    assert client.get("/api/v1/dashboard/personal").json()["project_count"] == 0
