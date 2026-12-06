from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import IntegrityError
from sqlmodel import select

from backend.app.models import Membership, Project, ProjectRole, User
from backend.app.schemas import ProjectCreate
from backend.app.services import create_project_with_leader, list_projects_for_user


def make_user(session, email: str = "leader@example.edu") -> User:
    user = User(email=email, password_hash="not-a-real-password-hash")
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def test_project_and_initial_leader_are_created_together(session):
    user = make_user(session)

    project, membership = create_project_with_leader(
        session, user, ProjectCreate(name="Robotics", description="Build a rover")
    )

    assert project.created_by_user_id == user.id
    assert membership.project_id == project.id
    assert membership.user_id == user.id
    assert membership.role == ProjectRole.LEADER
    assert membership.left_at is None


def test_failed_membership_rolls_back_project_creation(session):
    user = make_user(session)

    class BrokenSession:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def __getattr__(self, key):
            return getattr(self.wrapped, key)

        def add(self, value):
            if isinstance(value, Membership):
                raise RuntimeError("simulated membership failure")
            self.wrapped.add(value)

    proxy = BrokenSession(session)
    with pytest.raises(RuntimeError, match="simulated membership failure"):
        create_project_with_leader(proxy, user, ProjectCreate(name="Rollback"))
    session.rollback()
    assert session.exec(select(Project)).all() == []


def test_database_rejects_duplicate_active_memberships(session):
    user = make_user(session)
    project, _ = create_project_with_leader(session, user, ProjectCreate(name="Project"))
    session.add(Membership(project_id=project.id, user_id=user.id, role=ProjectRole.STUDENT))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_rejects_more_than_one_active_leader(session):
    first = make_user(session, "first@example.edu")
    second = make_user(session, "second@example.edu")
    project, _ = create_project_with_leader(session, first, ProjectCreate(name="Project"))
    session.add(Membership(project_id=project.id, user_id=second.id, role=ProjectRole.LEADER))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_database_rejects_non_archived_project_without_leader(session):
    user = make_user(session)
    session.add(Project(name="Leaderless", created_by_user_id=user.id))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_former_membership_does_not_grant_project_listing_access(session):
    leader = make_user(session, "leader@example.edu")
    former_member = make_user(session, "former@example.edu")
    project, _ = create_project_with_leader(session, leader, ProjectCreate(name="Project"))
    session.add(
        Membership(
            project_id=project.id,
            user_id=former_member.id,
            role=ProjectRole.STUDENT,
            left_at=datetime.now(UTC),
        )
    )
    session.commit()

    assert list_projects_for_user(session, former_member.id) == []
