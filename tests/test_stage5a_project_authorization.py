from datetime import UTC, datetime
from uuid import UUID, uuid4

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
    engine = session.get_bind()

    def override_session():
        with Session(bind=engine) as request_session:
            yield request_session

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


def test_successor_api_authorization_and_failure_responses(session):
    leader, student, project, *_ = _project_with_student(session)
    other = _user(session, "other-nominee")
    nonmember = _user(session, "nonmember")
    add_project_member(session, leader.id, project.id, other.id, ProjectRole.STUDENT)
    client = _client(session)
    base = f"/api/v1/projects/{project.id}/emergency-successor"

    assert client.get(base).status_code == 401
    assert client.get(base, headers=_headers(nonmember)).status_code == 404
    assert (
        client.get(
            f"/api/v1/projects/{uuid4()}/emergency-successor",
            headers=_headers(student),
        ).status_code
        == 404
    )
    assert client.put(base, headers=_headers(leader), json={}).status_code == 422
    assert (
        client.put(
            base,
            headers=_headers(student),
            json={"successor_user_id": str(other.id)},
        ).status_code
        == 403
    )
    created = client.put(
        base,
        headers=_headers(leader),
        json={"successor_user_id": str(student.id)},
    )
    assert created.status_code == 201
    designation_id = created.json()["id"]
    assert client.get(base, headers=_headers(student)).json()["state"] == "pending"
    assert (
        client.post(
            f"{base}/{designation_id}/accept", headers=_headers(other)
        ).status_code
        == 403
    )
    accepted = client.post(f"{base}/{designation_id}/accept", headers=_headers(student))
    assert accepted.status_code == 200
    assert accepted.json()["state"] == "accepted"
    from sqlalchemy import event

    database_errors = []

    def capture_database_error(context):
        error = context.original_exception
        diagnostics = getattr(error, "diag", None)
        database_errors.append(
            (
                type(error).__name__,
                getattr(diagnostics, "constraint_name", None),
                getattr(diagnostics, "message_primary", str(error)),
                getattr(diagnostics, "message_detail", None),
            )
        )

    event.listen(session.bind, "handle_error", capture_database_error)
    try:
        withdrawal_response = client.post(
            f"{base}/{designation_id}/withdraw", headers=_headers(student)
        )
    finally:
        event.remove(session.bind, "handle_error", capture_database_error)
    assert withdrawal_response.status_code == 200, (
        withdrawal_response.text,
        database_errors[0][1] if database_errors else None,
    )
    assert withdrawal_response.json()["state"] == "withdrawn"

    declined_designation = client.put(
        base,
        headers=_headers(leader),
        json={"successor_user_id": str(other.id)},
    )
    assert declined_designation.status_code == 201
    declined_id = declined_designation.json()["id"]
    declined = client.post(
        f"{base}/{declined_id}/decline", headers=_headers(other)
    )
    assert declined.status_code == 200 and declined.json()["state"] == "declined"

    removable = client.put(
        base,
        headers=_headers(leader),
        json={"successor_user_id": str(student.id)},
    )
    assert removable.status_code == 201
    assert client.delete(base, headers=_headers(student)).status_code == 403
    assert client.delete(base, headers=_headers(leader)).status_code == 204

    assert client.post(
        f"{base}/{designation_id}/decline", headers=_headers(other)
    ).status_code == 403

    stale_leader_headers = _headers(leader)
    leader.auth_version += 1
    session.add(leader)
    session.commit()
    assert client.put(
        base,
        headers=stale_leader_headers,
        json={"successor_user_id": str(other.id)},
    ).status_code == 401

    archived_leader, archived_student, archived_project, *_ = _project_with_student(session)
    archived_project.archived_at = datetime.now(UTC)
    session.add(archived_project)
    session.commit()
    archived_path = f"/api/v1/projects/{archived_project.id}/emergency-successor"
    assert client.put(
        archived_path,
        headers=_headers(archived_leader),
        json={"successor_user_id": str(archived_student.id)},
    ).status_code == 409
    assert client.post(
        f"{base}/{uuid4()}/accept", headers=_headers(student)
    ).status_code == 404

    session.expire_all()
    from backend.app.models import ProjectEmergencySuccessorDesignation, ProjectSecurityEvent

    persisted = session.get(ProjectEmergencySuccessorDesignation, UUID(designation_id))
    assert persisted is not None and persisted.state == "withdrawn"
    assert session.exec(
        select(ProjectSecurityEvent).where(
            ProjectSecurityEvent.designation_id == persisted.id,
            ProjectSecurityEvent.event_type == "successor_withdrawn",
        )
    ).one()


def test_successor_consent_is_terminal_after_role_change_and_leader_replacement(session):
    from backend.app.models import ProjectEmergencySuccessorDesignation, ProjectSecurityEvent
    from backend.app.project_emergency import accept_project_successor, designate_project_successor
    from backend.app.services import (
        add_project_member,
        change_member_role,
        create_project_with_leader,
        transfer_project_leadership,
    )

    leader, first_nominee, second_nominee = (
        _user(session, "succession-leader"),
        _user(session, "succession-first"),
        _user(session, "succession-second"),
    )
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name="Permanent consent invalidation")
    )
    first_episode = add_project_member(
        session, leader.id, project.id, first_nominee.id, ProjectRole.STUDENT
    )
    add_project_member(session, leader.id, project.id, second_nominee.id, ProjectRole.STUDENT)

    first_designation = designate_project_successor(
        session,
        project_id=project.id,
        actor_user_id=leader.id,
        nominee_user_id=first_nominee.id,
    )
    session.commit()
    accept_project_successor(
        session,
        project_id=project.id,
        actor_user_id=first_nominee.id,
        designation_id=first_designation.id,
    )
    session.commit()
    updated_episode = change_member_role(
        session,
        leader.id,
        project.id,
        first_nominee.id,
        ProjectRole.FACULTY_MENTOR,
    )
    assert updated_episode.id != first_episode.id
    session.expire_all()
    assert (
        session.get(ProjectEmergencySuccessorDesignation, first_designation.id).state
        == "invalidated"
    )

    second_designation = designate_project_successor(
        session,
        project_id=project.id,
        actor_user_id=leader.id,
        nominee_user_id=second_nominee.id,
    )
    session.commit()
    accept_project_successor(
        session,
        project_id=project.id,
        actor_user_id=second_nominee.id,
        designation_id=second_designation.id,
    )
    session.commit()
    transfer_project_leadership(session, leader.id, project.id, second_nominee.id)
    session.expire_all()
    assert (
        session.get(ProjectEmergencySuccessorDesignation, second_designation.id).state
        == "invalidated"
    )
    current_leaders = session.exec(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.role == ProjectRole.LEADER,
            Membership.left_at.is_(None),
        )
    ).all()
    assert len(current_leaders) == 1 and current_leaders[0].user_id == second_nominee.id
    invalidations = session.exec(
        select(ProjectSecurityEvent).where(
            ProjectSecurityEvent.event_type == "successor_invalidated",
            ProjectSecurityEvent.project_id == project.id,
        )
    ).all()
    assert len(invalidations) == 2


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
    user.is_active = False
    session.add(user)
    session.commit()
    assert client.get("/api/v1/auth/me", headers=_headers(user)).status_code == 401
