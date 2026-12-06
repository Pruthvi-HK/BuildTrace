from uuid import UUID

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app.models import Membership, Project, ProjectRole, User
from backend.app.schemas import ProjectCreate


class DuplicateEmailError(Exception):
    pass


def register_user(session: Session, email: str, password_hash: str) -> User:
    user = User(email=email.lower(), password_hash=password_hash)
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise DuplicateEmailError from None
    session.refresh(user)
    return user


def create_project_with_leader(
    session: Session, actor: User, data: ProjectCreate
) -> tuple[Project, Membership]:
    """Create a project and its initial leader membership atomically."""
    project = Project(
        name=data.name,
        description=data.description,
        created_by_user_id=actor.id,
    )
    try:
        session.add(project)
        session.flush()
        membership = Membership(
            project_id=project.id,
            user_id=actor.id,
            role=ProjectRole.LEADER,
        )
        session.add(membership)
        session.commit()
    except Exception:
        session.rollback()
        raise
    session.refresh(project)
    session.refresh(membership)
    return project, membership


def list_projects_for_user(session: Session, user_id: UUID) -> list[Project]:
    statement = (
        select(Project)
        .join(Membership, Membership.project_id == Project.id)
        .where(Membership.user_id == user_id, Membership.left_at.is_(None))
        .order_by(Project.created_at.desc())
    )
    return list(session.exec(statement).all())
