from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EvidenceFile,
    EvidenceSubmission,
    Membership,
    Milestone,
    MilestoneStatus,
    ProjectRole,
    Task,
    TaskStatus,
    User,
)
from backend.app.schemas import ProjectCreate
from backend.app.security import create_access_token
from backend.app.services import add_project_member, create_project_with_leader


@pytest.fixture(autouse=True)
def clear_overrides():
    yield
    app.dependency_overrides.clear()


def _user(session: Session, suffix: str) -> User:
    user = User(email=f"stage5a-{suffix}-{uuid4()}@example.edu", password_hash="unused")
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def _client(session: Session) -> TestClient:
    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    return TestClient(app)


def _headers(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id, user.auth_version)}"}


def _project_with_student(session: Session):
    leader = _user(session, "leader")
    student = _user(session, "student")
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name="Epoch authorization")
    )
    membership = add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    milestone = Milestone(
        project_id=project.id,
        name="M1",
        status=MilestoneStatus.IN_PROGRESS,
        created_by_user_id=leader.id,
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="T1",
        status=TaskStatus.TODO,
        assignee_user_id=student.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.flush()
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=student.id,
        explanation="Historical proof",
    )
    session.add(submission)
    session.flush()
    evidence_file = EvidenceFile(
        submission_id=submission.id,
        storage_key=uuid4(),
        original_filename="proof.txt",
        media_type="text/plain",
        byte_size=4,
        sha256="a" * 64,
    )
    session.add(evidence_file)
    session.commit()
    return leader, student, project, membership, milestone, task, submission, evidence_file


def test_stale_epoch_is_hidden_across_protected_resource_families(session):
    leader, student, project, membership, milestone, task, submission, evidence_file = (
        _project_with_student(session)
    )
    student.membership_epoch = 2
    session.add(student)
    session.commit()
    client = _client(session)
    headers = _headers(student)

    assert client.get("/api/v1/projects", headers=headers).json() == []
    paths = [
        f"/api/v1/projects/{project.id}",
        f"/api/v1/projects/{project.id}/members",
        f"/api/v1/projects/{project.id}/memberships/history",
        f"/api/v1/projects/{project.id}/milestones",
        f"/api/v1/projects/{project.id}/milestones/{milestone.id}",
        f"/api/v1/projects/{project.id}/tasks",
        f"/api/v1/projects/{project.id}/tasks/{task.id}",
        f"/api/v1/projects/{project.id}/tasks/{task.id}/activity",
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        f"/api/v1/projects/{project.id}/submissions/{submission.id}",
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/files/{evidence_file.id}/download",
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        f"/api/v1/projects/{project.id}/review-queue",
    ]
    for path in paths:
        assert client.get(path, headers=headers).status_code == 404, path
    assert (
        client.post(
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            headers=headers,
            json={"decision": "approved"},
        ).status_code
        == 404
    )

    session.refresh(membership)
    assert membership.left_at is None
    assert membership.user_membership_epoch == 1


def test_stale_nonleader_episode_is_replaced_and_captures_current_epoch(session):
    leader, student, project, old_membership, *_ = _project_with_student(session)
    student.membership_epoch = 7
    session.add(student)
    session.commit()

    fresh = add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)

    session.refresh(old_membership)
    assert old_membership.left_at is not None
    assert fresh.id != old_membership.id
    assert fresh.user_membership_epoch == 7
    current = session.exec(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.user_id == student.id,
            Membership.left_at.is_(None),
        )
    ).all()
    assert [item.id for item in current] == [fresh.id]


def test_stale_leader_freezes_mutations_without_removing_leader_episode(session):
    leader, student, project, *_rest, task, _submission, _file = _project_with_student(session)
    leader.membership_epoch = 2
    session.add(leader)
    session.commit()
    client = _client(session)
    headers = _headers(student)

    assert client.get(f"/api/v1/projects/{project.id}", headers=headers).status_code == 200
    assert (
        client.get(f"/api/v1/projects/{project.id}/tasks/{task.id}", headers=headers).status_code
        == 200
    )
    response = client.patch(
        f"/api/v1/projects/{project.id}/tasks/{task.id}",
        headers=headers,
        json={"status": "in_progress"},
    )
    assert response.status_code == 409
    current_leaders = session.exec(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.left_at.is_(None),
            Membership.role == ProjectRole.LEADER,
        )
    ).all()
    assert len(current_leaders) == 1
    assert current_leaders[0].user_id == leader.id
    assert current_leaders[0].left_at is None


def test_authentication_version_and_account_state_are_rechecked(session):
    user = _user(session, "auth-version")
    client = _client(session)
    token = _headers(user)
    user.auth_version += 1
    session.add(user)
    session.commit()

    assert client.get("/api/v1/auth/me", headers=token).status_code == 401

    user.auth_version += 1
    user.security_held_at = user.created_at
    session.add(user)
    session.commit()
    assert client.get("/api/v1/auth/me", headers=_headers(user)).status_code == 401
