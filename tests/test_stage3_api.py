from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier, Event
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

import backend.app.routes as project_routes
import backend.app.services as project_services
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    Membership,
    Milestone,
    MilestoneStatus,
    ProjectRole,
    Task,
    TaskActivity,
    TaskStatus,
    User,
)
from backend.app.schemas import MilestoneUpdate, ProjectCreate, TaskUpdate
from backend.app.security import create_access_token
from backend.app.services import (
    ConflictError,
    add_project_member,
    change_member_role,
    create_project_with_leader,
    remove_project_member,
    update_milestone,
    update_task,
)


def make_user(session: Session, email: str) -> User:
    user = User(email=email, password_hash="not-a-real-password-hash")
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def make_project(session: Session):
    leader = make_user(session, "stage3-api-leader@example.edu")
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name="Stage 3 API project")
    )
    return leader, project


def client_for(session: Session, user: User) -> TestClient:
    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    return TestClient(app)


@pytest.fixture(autouse=True)
def clear_dependency_overrides():
    yield
    app.dependency_overrides.clear()


def auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id)}"}


def test_milestone_endpoints_authorization_and_archive_history(session):
    leader, project = make_project(session)
    student = make_user(session, "stage3-api-student@example.edu")
    mentor = make_user(session, "stage3-api-mentor@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    add_project_member(session, leader.id, project.id, mentor.id, ProjectRole.FACULTY_MENTOR)
    leader_client = client_for(session, leader)
    student_client = client_for(session, student)
    mentor_client = client_for(session, mentor)

    created = leader_client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(leader),
        json={"name": "  Prototype  ", "position": 1},
    )
    assert created.status_code == 201
    milestone = created.json()
    assert milestone["name"] == "Prototype"
    assert milestone["status"] == "planned"

    assert student_client.get(
        f"/api/v1/projects/{project.id}/milestones", headers=auth(student)
    ).status_code == 200
    assert mentor_client.get(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(mentor),
    ).status_code == 200
    assert student_client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(student),
        json={"name": "Not allowed"},
    ).status_code == 403
    assert mentor_client.patch(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(mentor),
        json={"description": "Read-only role"},
    ).status_code == 403

    updated = leader_client.patch(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(leader),
        json={"target_date": "2027-08-01", "status": "completed"},
    )
    assert updated.status_code == 200
    archived = leader_client.post(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}/archive",
        headers=auth(leader),
    )
    assert archived.status_code == 200
    assert archived.json()["archived_at"] is not None
    listing = student_client.get(
        f"/api/v1/projects/{project.id}/milestones", headers=auth(student)
    )
    assert listing.status_code == 200
    assert listing.json()[0]["archived_at"] is not None
    assert leader_client.patch(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(leader),
        json={"name": "Archived edit"},
    ).status_code == 409
    assert leader_client.post(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}/archive",
        headers=auth(leader),
    ).status_code == 409


def test_milestone_completion_requires_all_tasks_and_cross_project_ids_are_hidden(session):
    leader, project = make_project(session)
    other_leader = make_user(session, "stage3-api-other@example.edu")
    other_project, _ = create_project_with_leader(
        session, other_leader, ProjectCreate(name="Other project")
    )
    client = client_for(session, leader)
    milestone = client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(leader),
        json={"name": "Implementation"},
    ).json()
    other_milestone = client.post(
        f"/api/v1/projects/{other_project.id}/milestones",
        headers=auth(other_leader),
        json={"name": "Private milestone"},
    ).json()
    assert client.get(
        f"/api/v1/projects/{project.id}/milestones/{other_milestone['id']}",
        headers=auth(leader),
    ).status_code == 404

    task = Task(
        project_id=project.id,
        milestone_id=UUID(milestone["id"]),
        title="Finish implementation",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()
    response = client.patch(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(leader),
        json={"status": "completed"},
    )
    assert response.status_code == 409

    task.status = TaskStatus.COMPLETED
    task.completed_at = datetime.now(UTC)
    session.add(task)
    session.commit()
    response = client.patch(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}",
        headers=auth(leader),
        json={"status": "completed"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "completed"


def test_task_visibility_permissions_assignment_and_activity_snapshots(session):
    leader, project = make_project(session)
    student = make_user(session, "task-api-student@example.edu")
    second_student = make_user(session, "task-api-second@example.edu")
    mentor = make_user(session, "task-api-mentor@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    add_project_member(
        session, leader.id, project.id, second_student.id, ProjectRole.STUDENT
    )
    add_project_member(
        session, leader.id, project.id, mentor.id, ProjectRole.FACULTY_MENTOR
    )
    leader_client = client_for(session, leader)
    student_client = client_for(session, student)
    mentor_client = client_for(session, mentor)

    own = leader_client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={
            "title": "  Build prototype  ",
            "assignee_user_id": str(student.id),
            "due_date": "2027-09-15",
        },
    )
    other = leader_client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={"title": "Second task", "assignee_user_id": str(second_student.id)},
    )
    assert own.status_code == 201
    assert own.json()["title"] == "Build prototype"
    assert own.json()["status"] == "todo"
    assert own.json()["priority"] == "medium"
    assert other.status_code == 201
    task_id = own.json()["id"]

    created_activity = leader_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task_id}/activity",
        headers=auth(leader),
    )
    assert created_activity.status_code == 200
    assert created_activity.json()["total"] == 1
    assert created_activity.json()["items"][0]["event_type"] == "created"
    assert created_activity.json()["items"][0]["new_values"]["title"] == "Build prototype"

    leader_list = leader_client.get(
        f"/api/v1/projects/{project.id}/tasks?limit=1&offset=0&sort_by=priority&sort_order=asc",
        headers=auth(leader),
    )
    assert leader_list.status_code == 200
    assert leader_list.json()["total"] == 2
    assert len(leader_list.json()["items"]) == 1
    student_list = student_client.get(
        f"/api/v1/projects/{project.id}/tasks", headers=auth(student)
    )
    assert student_list.status_code == 200
    assert student_list.json()["total"] == 1
    assert student_list.json()["items"][0]["id"] == task_id
    assert student_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(student),
        json={"status": "in_progress"},
    ).status_code == 200
    assert student_client.get(
        f"/api/v1/projects/{project.id}/tasks?assignee_user_id={second_student.id}",
        headers=auth(student),
    ).status_code == 403
    filtered = leader_client.get(
        f"/api/v1/projects/{project.id}/tasks?status=in_progress&assignee_user_id={student.id}",
        headers=auth(leader),
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert leader_client.get(
        f"/api/v1/projects/{project.id}/tasks?limit=101", headers=auth(leader)
    ).status_code == 422
    assert leader_client.get(
        f"/api/v1/projects/{project.id}/tasks?due_after=2027-10-01&due_before=2027-09-01",
        headers=auth(leader),
    ).status_code == 422
    assert mentor_client.get(
        f"/api/v1/projects/{project.id}/tasks", headers=auth(mentor)
    ).json()["total"] == 2
    assert mentor_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task_id}/activity",
        headers=auth(mentor),
    ).status_code == 200
    assert student_client.get(
        f"/api/v1/projects/{project.id}/tasks/{other.json()['id']}",
        headers=auth(student),
    ).status_code == 404
    assert student_client.get(
        f"/api/v1/projects/{project.id}/tasks/{other.json()['id']}/activity",
        headers=auth(student),
    ).status_code == 404

    assert mentor_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(mentor),
        json={"title": "Read-only"},
    ).status_code == 403
    assert student_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(student),
        json={"title": "Student cannot change title"},
    ).status_code == 403
    assert student_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(student),
        json={"assignee_user_id": str(second_student.id)},
    ).status_code == 403
    for restricted_client, restricted_user in (
        (student_client, student),
        (mentor_client, mentor),
    ):
        assert restricted_client.post(
            f"/api/v1/projects/{project.id}/tasks",
            headers=auth(restricted_user),
            json={"title": "Only Leader creates", "assignee_user_id": str(student.id)},
        ).status_code == 403

    updated = leader_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(leader),
        json={"title": "Prototype v2", "priority": "high", "due_date": None},
    )
    assert updated.status_code == 200
    assert updated.json()["due_date"] is None
    history = leader_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task_id}/activity?limit=1",
        headers=auth(leader),
    )
    assert history.status_code == 200
    assert history.json()["total"] == 3
    assert history.json()["items"][0]["event_type"] == "updated"
    assert history.json()["items"][0]["old_values"] == {
        "due_date": "2027-09-15",
        "priority": "medium",
        "title": "Build prototype",
    }
    assert history.json()["items"][0]["new_values"] == {
        "due_date": None,
        "priority": "high",
        "title": "Prototype v2",
    }

    reassigned = leader_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task_id}",
        headers=auth(leader),
        json={"assignee_user_id": str(second_student.id)},
    )
    assert reassigned.status_code == 200
    latest_activity = leader_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task_id}/activity?limit=1",
        headers=auth(leader),
    ).json()["items"][0]
    assert latest_activity["event_type"] == "assignee_changed"
    assert latest_activity["old_values"]["assignee_user_id"] == str(student.id)
    assert latest_activity["new_values"]["assignee_user_id"] == str(second_student.id)
    assert student_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task_id}", headers=auth(student)
    ).status_code == 404


@pytest.mark.parametrize("reader_role", [ProjectRole.LEADER, ProjectRole.FACULTY_MENTOR])
def test_assignee_filters_require_active_project_membership(session, reader_role):
    leader, project = make_project(session)
    reader = leader
    if reader_role == ProjectRole.FACULTY_MENTOR:
        reader = make_user(session, "filter-mentor@example.edu")
        add_project_member(session, leader.id, project.id, reader.id, reader_role)

    active_without_tasks = make_user(session, "filter-active@example.edu")
    former = make_user(session, "filter-former@example.edu")
    add_project_member(session, leader.id, project.id, active_without_tasks.id, ProjectRole.STUDENT)
    add_project_member(session, leader.id, project.id, former.id, ProjectRole.STUDENT)
    remove_project_member(session, leader.id, project.id, former.id)

    foreign_leader = make_user(session, "filter-foreign-leader@example.edu")
    foreign_project, _ = create_project_with_leader(
        session, foreign_leader, ProjectCreate(name="Filter foreign project")
    )
    foreign_user = make_user(session, "filter-foreign-member@example.edu")
    add_project_member(
        session, foreign_leader.id, foreign_project.id, foreign_user.id, ProjectRole.STUDENT
    )

    client = client_for(session, reader)
    base = f"/api/v1/projects/{project.id}/tasks"
    valid_empty = client.get(
        f"{base}?assignee_user_id={active_without_tasks.id}", headers=auth(reader)
    )
    assert valid_empty.status_code == 200
    assert valid_empty.json()["items"] == []
    assert valid_empty.json()["total"] == 0

    for invalid_user_id in (uuid4(), foreign_user.id, former.id):
        response = client.get(
            f"{base}?assignee_user_id={invalid_user_id}", headers=auth(reader)
        )
        assert response.status_code == 404


def test_combined_task_patch_records_events_and_rejects_incomplete_completed_milestone(
    session,
):
    leader, project = make_project(session)
    student = make_user(session, "combined-patch-student@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    client = client_for(session, leader)
    base = f"/api/v1/projects/{project.id}"
    source = client.post(
        f"{base}/milestones", headers=auth(leader), json={"name": "Source"}
    ).json()
    target = client.post(
        f"{base}/milestones", headers=auth(leader), json={"name": "Completed target"}
    ).json()
    target_url = f"{base}/milestones/{target['id']}"
    assert client.patch(
        target_url, headers=auth(leader), json={"status": "completed"}
    ).status_code == 200

    created = client.post(
        f"{base}/tasks",
        headers=auth(leader),
        json={
            "title": "Combined update",
            "assignee_user_id": str(student.id),
            "milestone_id": source["id"],
        },
    )
    assert created.status_code == 201
    task_id = created.json()["id"]
    task_url = f"{base}/tasks/{task_id}"

    rejected = client.patch(
        task_url,
        headers=auth(leader),
        json={
            "status": "in_progress",
            "milestone_id": target["id"],
            "assignee_user_id": str(leader.id),
        },
    )
    assert rejected.status_code == 409
    after_rollback = client.get(f"{task_url}/activity", headers=auth(leader)).json()
    assert after_rollback["total"] == 1
    unchanged = client.get(task_url, headers=auth(leader)).json()
    assert unchanged["status"] == "todo"
    assert unchanged["milestone_id"] == source["id"]
    assert unchanged["assignee_user_id"] == str(student.id)
    assert client.get(target_url, headers=auth(leader)).json()["status"] == "completed"

    accepted = client.patch(
        task_url,
        headers=auth(leader),
        json={
            "status": "completed",
            "milestone_id": target["id"],
            "assignee_user_id": str(leader.id),
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "completed"
    assert accepted.json()["milestone_id"] == target["id"]
    assert accepted.json()["assignee_user_id"] == str(leader.id)

    activities = client.get(f"{task_url}/activity", headers=auth(leader)).json()
    assert activities["total"] == 4
    by_type = {item["event_type"]: item for item in activities["items"]}
    assert by_type["status_changed"]["old_values"]["status"] == "todo"
    assert by_type["status_changed"]["new_values"]["status"] == "completed"
    assert by_type["status_changed"]["new_values"]["completed_at"] is not None
    assert by_type["assignee_changed"]["old_values"]["assignee_user_id"] == str(student.id)
    assert by_type["assignee_changed"]["new_values"]["assignee_user_id"] == str(leader.id)
    assert by_type["milestone_changed"]["old_values"]["milestone_id"] == source["id"]
    assert by_type["milestone_changed"]["new_values"]["milestone_id"] == target["id"]
    assert client.get(target_url, headers=auth(leader)).json()["status"] == "completed"


def test_task_status_graph_completion_milestone_reopen_and_archived_project(session):
    leader, project = make_project(session)
    client = client_for(session, leader)
    milestone = client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(leader),
        json={"name": "Release"},
    ).json()
    milestone_url = f"/api/v1/projects/{project.id}/milestones/{milestone['id']}"
    assert client.patch(
        milestone_url, headers=auth(leader), json={"status": "completed"}
    ).status_code == 200  # An empty milestone may be completed.

    create_in_completed = client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={
            "title": "Incomplete work",
            "assignee_user_id": str(leader.id),
            "milestone_id": milestone["id"],
        },
    )
    assert create_in_completed.status_code == 409

    # Return the milestone to planned, create work, then complete both explicitly.
    client.patch(milestone_url, headers=auth(leader), json={"status": "planned"})
    created = client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={
            "title": "Release task",
            "assignee_user_id": str(leader.id),
            "milestone_id": milestone["id"],
        },
    )
    assert created.status_code == 201
    task_id = created.json()["id"]
    task_url = f"/api/v1/projects/{project.id}/tasks/{task_id}"
    assert client.patch(
        milestone_url, headers=auth(leader), json={"status": "completed"}
    ).status_code == 409

    completed = client.patch(task_url, headers=auth(leader), json={"status": "completed"})
    assert completed.status_code == 200
    assert completed.json()["completed_at"] is not None
    assert client.get(milestone_url, headers=auth(leader)).json()["status"] == "planned"
    assert client.patch(
        milestone_url, headers=auth(leader), json={"status": "completed"}
    ).status_code == 200

    reopened = client.patch(task_url, headers=auth(leader), json={"status": "in_progress"})
    assert reopened.status_code == 200
    assert reopened.json()["completed_at"] is None
    assert client.get(milestone_url, headers=auth(leader)).json()["status"] == "in_progress"
    auto_reopen_event = client.get(
        f"{task_url}/activity?limit=1", headers=auth(leader)
    ).json()["items"][0]
    assert auto_reopen_event["event_type"] == "status_changed"
    assert auto_reopen_event["old_values"]["milestone_status"] == "completed"
    assert auto_reopen_event["new_values"]["milestone_status"] == "in_progress"

    # Completing a task never completes its milestone automatically.
    client.patch(task_url, headers=auth(leader), json={"status": "completed"})
    assert client.get(milestone_url, headers=auth(leader)).json()["status"] == "in_progress"

    invalid_transition = client.patch(task_url, headers=auth(leader), json={"status": "blocked"})
    assert invalid_transition.status_code == 409
    assert client.get(f"{task_url}/activity", headers=auth(leader)).json()["total"] == 4

    archive_project_response = client.post(
        f"/api/v1/projects/{project.id}/archive", headers=auth(leader)
    )
    assert archive_project_response.status_code == 200
    assert client.get(task_url, headers=auth(leader)).status_code == 200
    assert (
        client.patch(
            task_url, headers=auth(leader), json={"title": "No write"}
        ).status_code
        == 409
    )


def test_task_rejects_ineligible_assignees_milestones_and_cross_project_ids(session):
    leader, project = make_project(session)
    mentor = make_user(session, "ineligible-task-mentor@example.edu")
    unrelated = make_user(session, "nonmember-task-assignee@example.edu")
    inactive = make_user(session, "inactive-task-assignee@example.edu")
    add_project_member(session, leader.id, project.id, mentor.id, ProjectRole.FACULTY_MENTOR)
    add_project_member(session, leader.id, project.id, inactive.id, ProjectRole.STUDENT)
    inactive.is_active = False
    session.add(inactive)
    session.commit()
    other_leader = make_user(session, "task-other-project@example.edu")
    other_project, _ = create_project_with_leader(
        session, other_leader, ProjectCreate(name="Task other project")
    )
    client = client_for(session, leader)
    create_url = f"/api/v1/projects/{project.id}/tasks"

    ineligible = client.post(
        create_url,
        headers=auth(leader),
        json={"title": "No mentor assignment", "assignee_user_id": str(mentor.id)},
    )
    assert ineligible.status_code == 409
    for invalid_assignee in (unrelated, inactive):
        response = client.post(
            create_url,
            headers=auth(leader),
            json={"title": "Invalid active member", "assignee_user_id": str(invalid_assignee.id)},
        )
        assert response.status_code == 404
    other_milestone = client.post(
        f"/api/v1/projects/{other_project.id}/milestones",
        headers=auth(other_leader),
        json={"name": "Foreign milestone"},
    ).json()
    cross_project = client.post(
        create_url,
        headers=auth(leader),
        json={
            "title": "Cross-project milestone",
            "assignee_user_id": str(leader.id),
            "milestone_id": other_milestone["id"],
        },
    )
    assert cross_project.status_code == 404
    other_task = client.post(
        f"/api/v1/projects/{other_project.id}/tasks",
        headers=auth(other_leader),
        json={"title": "Foreign task", "assignee_user_id": str(other_leader.id)},
    ).json()
    assert client.get(
        f"/api/v1/projects/{project.id}/tasks/{other_task['id']}",
        headers=auth(leader),
    ).status_code == 404

    task = client.post(
        create_url,
        headers=auth(leader),
        json={"title": "Move off archived milestone", "assignee_user_id": str(leader.id)},
    ).json()
    milestone = client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(leader),
        json={"name": "Archive target"},
    ).json()
    task_url = f"{create_url}/{task['id']}"
    assert client.patch(
        task_url,
        headers=auth(leader),
        json={"milestone_id": milestone["id"]},
    ).status_code == 200
    assert client.post(
        f"/api/v1/projects/{project.id}/milestones/{milestone['id']}/archive",
        headers=auth(leader),
    ).status_code == 200
    assert client.post(
        create_url,
        headers=auth(leader),
        json={
            "title": "Archived milestone rejected",
            "assignee_user_id": str(leader.id),
            "milestone_id": milestone["id"],
        },
    ).status_code == 409
    unlinked_task = client.post(
        create_url,
        headers=auth(leader),
        json={"title": "Cannot link after archive", "assignee_user_id": str(leader.id)},
    ).json()
    archived_target_response = client.patch(
        f"{create_url}/{unlinked_task['id']}",
        headers=auth(leader),
        json={"milestone_id": milestone["id"]},
    )
    assert archived_target_response.status_code == 409
    assert client.patch(
        task_url,
        headers=auth(leader),
        json={"title": "Still readable"},
    ).status_code == 200
    assert client.patch(
        task_url,
        headers=auth(leader),
        json={"milestone_id": None},
    ).status_code == 200

    completed_milestone = client.post(
        f"/api/v1/projects/{project.id}/milestones",
        headers=auth(leader),
        json={"name": "Completed target"},
    ).json()
    assert client.patch(
        f"/api/v1/projects/{project.id}/milestones/{completed_milestone['id']}",
        headers=auth(leader),
        json={"status": "completed"},
    ).status_code == 200
    assert client.patch(
        task_url,
        headers=auth(leader),
        json={"milestone_id": completed_milestone["id"]},
    ).status_code == 409


def test_former_members_cannot_read_tasks_or_activity(session):
    leader, project = make_project(session)
    student = make_user(session, "former-task-member@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    leader_client = client_for(session, leader)
    task = leader_client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={"title": "Former member task", "assignee_user_id": str(student.id)},
    ).json()
    reassigned = leader_client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task['id']}",
        headers=auth(leader),
        json={"assignee_user_id": str(leader.id)},
    )
    assert reassigned.status_code == 200
    remove_project_member(session, leader.id, project.id, student.id)
    former_client = client_for(session, student)
    assert former_client.get(
        f"/api/v1/projects/{project.id}/tasks", headers=auth(student)
    ).status_code == 404
    assert former_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task['id']}", headers=auth(student)
    ).status_code == 404
    assert former_client.get(
        f"/api/v1/projects/{project.id}/tasks/{task['id']}/activity",
        headers=auth(student),
    ).status_code == 404


def test_member_role_change_and_removal_require_reassigning_all_tasks(session):
    leader, project = make_project(session)
    student = make_user(session, "assigned-role-change@example.edu")
    second_student = make_user(session, "assigned-removal@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    add_project_member(
        session, leader.id, project.id, second_student.id, ProjectRole.STUDENT
    )
    client = client_for(session, leader)
    base = f"/api/v1/projects/{project.id}/tasks"
    role_task = client.post(
        base,
        headers=auth(leader),
        json={"title": "Role reassignment", "assignee_user_id": str(student.id)},
    ).json()
    removal_task = client.post(
        base,
        headers=auth(leader),
        json={"title": "Removal reassignment", "assignee_user_id": str(second_student.id)},
    ).json()
    # Completed tasks still have assignments and must also be reassigned.
    completed_response = client.patch(
        f"{base}/{removal_task['id']}",
        headers=auth(leader),
        json={"status": "completed"},
    )
    assert completed_response.status_code == 200

    with pytest.raises(ConflictError):
        change_member_role(
            session, leader.id, project.id, student.id, ProjectRole.FACULTY_MENTOR
        )
    with pytest.raises(ConflictError):
        remove_project_member(session, leader.id, project.id, second_student.id)

    for task_id in (role_task["id"], removal_task["id"]):
        reassigned = client.patch(
            f"{base}/{task_id}",
            headers=auth(leader),
            json={"assignee_user_id": str(leader.id)},
        )
        assert reassigned.status_code == 200
    changed = change_member_role(
        session, leader.id, project.id, student.id, ProjectRole.FACULTY_MENTOR
    )
    assert changed.role == ProjectRole.FACULTY_MENTOR
    remove_project_member(session, leader.id, project.id, second_student.id)


def test_concurrent_reassignment_and_member_removal_preserve_assignment_invariant(
    session, test_engine
):
    leader, project = make_project(session)
    student = make_user(session, "concurrent-assignment-member@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    task = Task(
        project_id=project.id,
        title="Concurrent assignment",
        assignee_user_id=student.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()
    barrier = Barrier(2)

    def reassign():
        with Session(test_engine) as concurrent_session:
            barrier.wait(timeout=10)
            return update_task(
                concurrent_session,
                leader.id,
                project.id,
                task.id,
                TaskUpdate(assignee_user_id=leader.id),
            ).assignee_user_id

    def remove():
        with Session(test_engine) as concurrent_session:
            barrier.wait(timeout=10)
            try:
                remove_project_member(
                    concurrent_session, leader.id, project.id, student.id
                )
                return "removed"
            except ConflictError:
                return "still_assigned"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assignment_future = pool.submit(reassign)
        removal_future = pool.submit(remove)
        assert assignment_future.result(timeout=20) == leader.id
        removal_result = removal_future.result(timeout=20)

    with Session(test_engine) as verify_session:
        persisted_task = verify_session.get(Task, task.id)
        membership = verify_session.exec(
            select(Membership).where(
                Membership.project_id == project.id,
                Membership.user_id == student.id,
                Membership.left_at.is_(None),
            )
        ).first()
        assert persisted_task is not None
        assert persisted_task.assignee_user_id == leader.id
        assert (membership is None) == (removal_result == "removed")


def test_student_update_response_uses_own_committed_snapshot_before_reassignment(
    session, test_engine, monkeypatch
):
    leader, project = make_project(session)
    student = make_user(session, "response-race-student@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    task = Task(
        project_id=project.id,
        title="Response snapshot",
        assignee_user_id=student.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()

    def request_session():
        with Session(test_engine) as request_db:
            yield request_db

    app.dependency_overrides[get_session] = request_session
    student_client = TestClient(app)
    leader_client = TestClient(app)
    committed = Event()
    allow_response = Event()
    original_update = project_routes.update_task

    def pause_student_after_commit(db, actor_id, *args, **kwargs):
        result = original_update(db, actor_id, *args, **kwargs)
        if actor_id == student.id:
            committed.set()
            if not allow_response.wait(timeout=15):
                raise TimeoutError("response synchronization timed out")
        return result

    monkeypatch.setattr(project_routes, "update_task", pause_student_after_commit)
    task_url = f"/api/v1/projects/{project.id}/tasks/{task.id}"
    with ThreadPoolExecutor(max_workers=1) as pool:
        student_future = pool.submit(
            student_client.patch,
            task_url,
            headers=auth(student),
            json={"status": "in_progress"},
        )
        assert committed.wait(timeout=15), "Student mutation did not reach its commit point"
        try:
            reassigned = leader_client.patch(
                task_url,
                headers=auth(leader),
                json={"assignee_user_id": str(leader.id)},
            )
            assert reassigned.status_code == 200
        finally:
            allow_response.set()
        student_response = student_future.result(timeout=15)

    assert student_response.status_code == 200
    assert student_response.json()["status"] == "in_progress"
    assert student_response.json()["assignee_user_id"] == str(student.id)
    assert student_client.get(task_url, headers=auth(student)).status_code == 404


def test_concurrent_reassignment_and_student_to_mentor_change_preserve_eligibility(
    session, test_engine
):
    leader, project = make_project(session)
    student = make_user(session, "concurrent-role-student@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    task = Task(
        project_id=project.id,
        title="Concurrent role assignment",
        assignee_user_id=student.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()
    barrier = Barrier(2)

    def reassign_task():
        with Session(test_engine) as independent_session:
            barrier.wait(timeout=10)
            updated = update_task(
                independent_session,
                leader.id,
                project.id,
                task.id,
                TaskUpdate(assignee_user_id=leader.id),
            )
            return updated.assignee_user_id

    def change_role():
        with Session(test_engine) as independent_session:
            barrier.wait(timeout=10)
            try:
                change_member_role(
                    independent_session,
                    leader.id,
                    project.id,
                    student.id,
                    ProjectRole.FACULTY_MENTOR,
                )
                return "mentor"
            except ConflictError:
                return "student"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assignment_future = pool.submit(reassign_task)
        role_future = pool.submit(change_role)
        assert assignment_future.result(timeout=20) == leader.id
        role_result = role_future.result(timeout=20)

    with Session(test_engine) as verify_session:
        final_task = verify_session.get(Task, task.id)
        current_membership = verify_session.exec(
            select(Membership).where(
                Membership.project_id == project.id,
                Membership.user_id == student.id,
                Membership.left_at.is_(None),
            )
        ).one()
        assert final_task is not None
        assert final_task.assignee_user_id == leader.id
        if role_result == "mentor":
            assert current_membership.role == ProjectRole.FACULTY_MENTOR
            assert final_task.assignee_user_id != student.id
        else:
            assert current_membership.role == ProjectRole.STUDENT


def test_concurrent_task_reopen_and_milestone_completion_preserve_consistency(
    session, test_engine
):
    leader, project = make_project(session)
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="Concurrent completion",
        status=MilestoneStatus.COMPLETED,
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="Completed task",
        status=TaskStatus.COMPLETED,
        completed_at=datetime.now(UTC),
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()
    barrier = Barrier(2)

    def reopen_task():
        with Session(test_engine) as concurrent_session:
            barrier.wait(timeout=10)
            return update_task(
                concurrent_session,
                leader.id,
                project.id,
                task.id,
                TaskUpdate(status=TaskStatus.IN_PROGRESS),
            ).status

    def complete_milestone():
        with Session(test_engine) as concurrent_session:
            barrier.wait(timeout=10)
            try:
                update_milestone(
                    concurrent_session,
                    leader.id,
                    project.id,
                    milestone.id,
                    MilestoneUpdate(status=MilestoneStatus.COMPLETED),
                )
                return "completed"
            except ConflictError:
                return "incomplete_tasks"

    with ThreadPoolExecutor(max_workers=2) as pool:
        reopen_future = pool.submit(reopen_task)
        milestone_future = pool.submit(complete_milestone)
        assert reopen_future.result(timeout=20) == TaskStatus.IN_PROGRESS
        milestone_result = milestone_future.result(timeout=20)

    with Session(test_engine) as verify_session:
        final_task = verify_session.get(Task, task.id)
        final_milestone = verify_session.get(Milestone, milestone.id)
        assert final_task is not None and final_milestone is not None
        assert final_task.status == TaskStatus.IN_PROGRESS
        assert final_milestone.status == MilestoneStatus.IN_PROGRESS
        assert milestone_result in {"completed", "incomplete_tasks"}


def test_task_reopen_rolls_back_if_activity_record_fails(session, monkeypatch):
    leader, project = make_project(session)
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="Atomic milestone",
        status=MilestoneStatus.COMPLETED,
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="Atomic task",
        status=TaskStatus.COMPLETED,
        completed_at=datetime.now(UTC),
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()

    def fail_activity(*_args, **_kwargs):
        raise RuntimeError("simulated activity insert failure")

    monkeypatch.setattr(project_services, "_add_task_activity", fail_activity)
    with pytest.raises(RuntimeError, match="simulated activity insert failure"):
        update_task(
            session,
            leader.id,
            project.id,
            task.id,
            TaskUpdate(status=TaskStatus.IN_PROGRESS),
        )

    session.refresh(task)
    session.refresh(milestone)
    assert task.status == TaskStatus.COMPLETED
    assert milestone.status == MilestoneStatus.COMPLETED
    assert session.exec(
        select(TaskActivity).where(TaskActivity.task_id == task.id)
    ).all() == []


@pytest.mark.parametrize(
    ("transitions", "expected_statuses"),
    [
        (
            ["in_progress", "blocked", "in_progress", "completed", "in_progress"],
            [200, 200, 200, 200, 200],
        ),
        (["blocked", "completed"], [200, 200]),
        (["completed", "in_progress"], [200, 200]),
        (["in_progress", "todo"], [200, 409]),
        (["blocked", "todo"], [200, 409]),
        (["completed", "blocked"], [200, 409]),
    ],
)
def test_task_status_transition_graph(session, transitions, expected_statuses):
    leader, project = make_project(session)
    client = client_for(session, leader)
    created = client.post(
        f"/api/v1/projects/{project.id}/tasks",
        headers=auth(leader),
        json={"title": "Transition graph", "assignee_user_id": str(leader.id)},
    )
    assert created.status_code == 201
    task_url = f"/api/v1/projects/{project.id}/tasks/{created.json()['id']}"
    for next_status, expected_status in zip(transitions, expected_statuses, strict=True):
        response = client.patch(
            task_url, headers=auth(leader), json={"status": next_status}
        )
        assert response.status_code == expected_status
