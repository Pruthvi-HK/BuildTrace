from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session, select

import backend.app.routes as project_routes
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import Membership, ProjectRole, User
from backend.app.schemas import ProjectCreate, ProjectUpdate
from backend.app.security import create_access_token
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    add_project_member,
    archive_project,
    change_member_role,
    create_project_with_leader,
    get_project_for_member,
    list_active_project_members,
    list_membership_history,
    list_projects_for_user,
    remove_project_member,
    transfer_project_leadership,
    update_project,
)


def make_user(session: Session, email: str) -> User:
    user = User(email=email, password_hash="not-a-real-password-hash")
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def make_project(session: Session):
    leader = make_user(session, "leader@example.edu")
    project, membership = create_project_with_leader(
        session, leader, ProjectCreate(name="Robotics", description="Build a rover")
    )
    return leader, project, membership


def client_for(session: Session, user: User) -> TestClient:
    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    return TestClient(app)


def test_project_detail_and_mutation_authorization_for_each_role(session):
    leader, project, _ = make_project(session)
    student = make_user(session, "student@example.edu")
    mentor = make_user(session, "mentor@example.edu")
    for user, role in ((student, ProjectRole.STUDENT), (mentor, ProjectRole.FACULTY_MENTOR)):
        session.add(Membership(project_id=project.id, user_id=user.id, role=role))
    session.commit()

    try:
        for user in (leader, student, mentor):
            client = client_for(session, user)
            headers = {"Authorization": f"Bearer {create_access_token(user.id)}"}
            assert client.get(f"/api/v1/projects/{project.id}", headers=headers).status_code == 200
            members_response = client.get(
                f"/api/v1/projects/{project.id}/members", headers=headers
            )
            assert members_response.status_code == 200
            assert client.get(
                f"/api/v1/projects/{project.id}/memberships/history", headers=headers
            ).status_code == 200
            update_response = client.patch(
                f"/api/v1/projects/{project.id}",
                headers=headers,
                json={"name": "Updated"},
            )
            assert update_response.status_code == (200 if user.id == leader.id else 403)
    finally:
        app.dependency_overrides.clear()


def test_project_update_response_survives_membership_ending_after_commit(session, monkeypatch):
    leader, project, original_membership = make_project(session)
    successor = make_user(session, "successor@example.edu")
    add_project_member(session, leader.id, project.id, successor.id, ProjectRole.STUDENT)
    successor_id = successor.id
    actual_update = project_routes.update_project

    def update_then_transfer(session_arg, actor_id, project_id, data):
        updated_project, membership_id = actual_update(
            session_arg, actor_id, project_id, data
        )
        with Session(session_arg.get_bind()) as concurrent_session:
            transfer_project_leadership(
                concurrent_session, actor_id, project_id, successor_id
            )
        return updated_project, membership_id

    monkeypatch.setattr(project_routes, "update_project", update_then_transfer)
    client = client_for(session, leader)
    headers = {"Authorization": f"Bearer {create_access_token(leader.id)}"}
    try:
        response = client.patch(
            f"/api/v1/projects/{project.id}",
            headers=headers,
            json={"name": "Updated before transfer"},
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json()["name"] == "Updated before transfer"
    assert response.json()["current_membership_id"] == str(original_membership.id)
    session.refresh(original_membership)
    assert original_membership.left_at is not None


def test_former_member_loses_current_access_but_history_remains(session):
    leader, project, _ = make_project(session)
    student = make_user(session, "student@example.edu")
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    remove_project_member(session, leader.id, project.id, student.id)

    assert list_projects_for_user(session, student.id) == []
    with pytest.raises(NotFoundError):
        get_project_for_member(session, project.id, student.id)
    with pytest.raises(NotFoundError):
        list_membership_history(session, project.id, student.id)
    history = list_membership_history(session, project.id, leader.id)
    former = next(item for item in history if item.user_id == student.id)
    assert former.left_at is not None


def test_membership_episode_role_change_and_readd_preserve_history(session):
    leader, project, _ = make_project(session)
    student = make_user(session, "student@example.edu")
    original = add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    changed = change_member_role(
        session, leader.id, project.id, student.id, ProjectRole.FACULTY_MENTOR
    )
    assert changed.role == ProjectRole.FACULTY_MENTOR
    assert original.left_at is not None
    assert original.joined_at <= original.left_at
    with pytest.raises(ConflictError):
        add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    remove_project_member(session, leader.id, project.id, student.id)
    replacement = add_project_member(
        session, leader.id, project.id, student.id, ProjectRole.STUDENT
    )
    assert replacement.id != original.id
    episodes = [
        m
        for m in list_membership_history(session, project.id, leader.id)
        if m.user_id == student.id
    ]
    assert len(episodes) == 3


def test_project_mutations_reject_nonleaders_and_duplicate_member(session):
    leader, project, _ = make_project(session)
    student = make_user(session, "student@example.edu")
    other = make_user(session, "other@example.edu")
    student_membership = add_project_member(
        session, leader.id, project.id, student.id, ProjectRole.STUDENT
    )
    with pytest.raises(ConflictError):
        add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    with pytest.raises(ForbiddenError):
        add_project_member(session, student.id, project.id, other.id, ProjectRole.STUDENT)
    with pytest.raises(ConflictError):
        change_member_role(session, leader.id, project.id, leader.id, ProjectRole.STUDENT)
    assert student_membership.role == ProjectRole.STUDENT
    active, _ = list_active_project_members(session, project.id, leader.id)[0]
    assert active.project_id == project.id


def test_faculty_mentor_cannot_become_leader(session):
    leader, project, _ = make_project(session)
    mentor = make_user(session, "mentor@example.edu")
    add_project_member(session, leader.id, project.id, mentor.id, ProjectRole.FACULTY_MENTOR)
    with pytest.raises(ConflictError):
        transfer_project_leadership(session, leader.id, project.id, mentor.id)


def test_archive_allows_reads_and_rejects_all_normal_mutations(session):
    leader, project, _ = make_project(session)
    archived = archive_project(session, leader.id, project.id)
    assert archived.archived_at is not None
    assert get_project_for_member(session, project.id, leader.id)[0].archived_at is not None
    with pytest.raises(ConflictError):
        update_project(session, leader.id, project.id, ProjectUpdate(name="No change"))
    with pytest.raises(ConflictError):
        archive_project(session, leader.id, project.id)
    other = make_user(session, "other@example.edu")
    with pytest.raises(ConflictError):
        add_project_member(session, leader.id, project.id, other.id, ProjectRole.STUDENT)
    with pytest.raises(ConflictError):
        change_member_role(session, leader.id, project.id, other.id, ProjectRole.FACULTY_MENTOR)
    with pytest.raises(ConflictError):
        remove_project_member(session, leader.id, project.id, other.id)
    with pytest.raises(ConflictError):
        transfer_project_leadership(session, leader.id, project.id, other.id)


def test_leadership_transfer_creates_two_history_episodes_atomically(session):
    leader, project, old_leader = make_project(session)
    successor = make_user(session, "successor@example.edu")
    old_successor_episode = add_project_member(
        session, leader.id, project.id, successor.id, ProjectRole.STUDENT
    )

    new_leader, outgoing = transfer_project_leadership(
        session, leader.id, project.id, successor.id
    )
    assert new_leader.role == ProjectRole.LEADER
    assert new_leader.user_id == successor.id
    assert outgoing.role == ProjectRole.STUDENT
    assert outgoing.user_id == leader.id
    assert old_leader.left_at == old_successor_episode.left_at
    assert new_leader.joined_at == outgoing.joined_at
    active = session.exec(
        select(Membership).where(
            Membership.project_id == project.id, Membership.left_at.is_(None)
        )
    ).all()
    assert sum(m.role == ProjectRole.LEADER for m in active) == 1
    with pytest.raises(ForbiddenError):
        update_project(session, leader.id, project.id, ProjectUpdate(name="Former leader"))


def test_leadership_transfer_rolls_back_if_final_flush_fails(session):
    leader, project, _ = make_project(session)
    successor = make_user(session, "successor@example.edu")
    add_project_member(session, leader.id, project.id, successor.id, ProjectRole.STUDENT)

    class FailingSession:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.flush_count = 0

        def __getattr__(self, name):
            return getattr(self.wrapped, name)

        def flush(self, *args, **kwargs):
            self.flush_count += 1
            if self.flush_count == 2:
                raise RuntimeError("simulated successor insert failure")
            return self.wrapped.flush(*args, **kwargs)

    with pytest.raises(RuntimeError, match="simulated successor insert failure"):
        transfer_project_leadership(FailingSession(session), leader.id, project.id, successor.id)
    active = session.exec(
        select(Membership).where(
            Membership.project_id == project.id, Membership.left_at.is_(None)
        )
    ).all()
    assert {(m.user_id, m.role) for m in active} == {
        (leader.id, ProjectRole.LEADER),
        (successor.id, ProjectRole.STUDENT),
    }


def test_concurrent_leadership_transfers_leave_exactly_one_leader(test_engine):
    with test_engine.begin() as connection:
        connection.execute(text("TRUNCATE TABLE memberships, projects, users CASCADE"))
    try:
        leader_id, project_id = _seed_concurrent_project(test_engine)
        barrier = Barrier(2)

        def attempt(target_id):
            with Session(test_engine) as db:
                barrier.wait(timeout=10)
                try:
                    transfer_project_leadership(db, leader_id, project_id, target_id)
                    return "success"
                except (ForbiddenError, NotFoundError, ConflictError):
                    return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, _concurrent_targets(test_engine, project_id)))
        assert sorted(outcomes) == ["conflict", "success"]
        with test_engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT count(*) FROM memberships "
                    "WHERE project_id = :id AND left_at IS NULL AND role = 'leader'"
                ),
                {"id": project_id},
            ).scalar_one() == 1
    finally:
        with test_engine.begin() as connection:
            connection.execute(text("TRUNCATE TABLE memberships, projects, users CASCADE"))


def _seed_concurrent_project(test_engine):
    with Session(test_engine) as db:
        leader = User(email="parallel-leader@example.edu", password_hash="not-a-real-password-hash")
        first = User(email="parallel-first@example.edu", password_hash="not-a-real-password-hash")
        second = User(email="parallel-second@example.edu", password_hash="not-a-real-password-hash")
        db.add_all([leader, first, second])
        db.commit()
        db.refresh(leader)
        db.refresh(first)
        db.refresh(second)
        project, _ = create_project_with_leader(db, leader, ProjectCreate(name="Concurrent"))
        db.add_all([
            Membership(project_id=project.id, user_id=first.id, role=ProjectRole.STUDENT),
            Membership(project_id=project.id, user_id=second.id, role=ProjectRole.STUDENT),
        ])
        db.commit()
        db.refresh(project)
        return leader.id, project.id


def _concurrent_targets(test_engine, project_id):
    with Session(test_engine) as db:
        return list(
            db.exec(
                select(Membership.user_id).where(
                    Membership.project_id == project_id,
                    Membership.role == ProjectRole.STUDENT,
                    Membership.left_at.is_(None),
                )
            ).all()
        )
