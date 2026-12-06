from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app.models import Membership, Project, ProjectRole, User
from backend.app.schemas import ProjectCreate, ProjectUpdate


class DuplicateEmailError(Exception):
    pass


class ServiceError(Exception):
    status_code = 400

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class NotFoundError(ServiceError):
    status_code = 404


class ForbiddenError(ServiceError):
    status_code = 403


class ConflictError(ServiceError):
    status_code = 409


@contextmanager
def _atomic(session: Session) -> Iterator[None]:
    """Commit one service operation, rolling back every partial mutation on failure."""
    try:
        yield
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError("The operation conflicts with current project membership") from exc
    except Exception:
        session.rollback()
        raise


def _lock_project(session: Session, project_id: UUID) -> Project:
    project = session.exec(
        select(Project).where(Project.id == project_id).with_for_update()
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    return project


def _require_active_leader(session: Session, project_id: UUID, actor_id: UUID) -> Membership:
    membership = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == actor_id,
            Membership.left_at.is_(None),
        )
        .with_for_update()
    ).first()
    if membership is None:
        raise NotFoundError("Project not found")
    if membership.role != ProjectRole.LEADER:
        raise ForbiddenError("Only the active project Leader may make this change")
    return membership


def _require_writable(project: Project) -> None:
    if project.archived_at is not None:
        raise ConflictError("Archived projects cannot be modified")


def _lock_active_membership(
    session: Session, project_id: UUID, user_id: UUID
) -> Membership:
    membership = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
        )
        .with_for_update()
    ).first()
    if membership is None:
        raise NotFoundError("Active project membership not found")
    return membership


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


def get_project_for_member(
    session: Session, project_id: UUID, user_id: UUID
) -> tuple[Project, Membership]:
    membership = session.exec(
        select(Membership).where(
            Membership.project_id == project_id,
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
        )
    ).first()
    if membership is None:
        raise NotFoundError("Project not found")
    project = session.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found")
    return project, membership


def list_active_project_members(session: Session, project_id: UUID, actor_id: UUID):
    get_project_for_member(session, project_id, actor_id)
    statement = (
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.project_id == project_id, Membership.left_at.is_(None))
        .order_by(Membership.joined_at, User.email)
    )
    return list(session.exec(statement).all())


def list_membership_history(session: Session, project_id: UUID, actor_id: UUID):
    get_project_for_member(session, project_id, actor_id)
    statement = (
        select(Membership)
        .where(Membership.project_id == project_id)
        .order_by(Membership.joined_at.desc(), Membership.id)
    )
    return list(session.exec(statement).all())


def update_project(
    session: Session, actor_id: UUID, project_id: UUID, data: ProjectUpdate
) -> tuple[Project, UUID]:
    with _atomic(session):
        project = _lock_project(session, project_id)
        leader_membership = _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        leader_membership_id = leader_membership.id
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(project, field, value)
    session.refresh(project)
    return project, leader_membership_id


def archive_project(session: Session, actor_id: UUID, project_id: UUID) -> Project:
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        project.archived_at = datetime.now(UTC)
    session.refresh(project)
    return project


def add_project_member(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    user_id: UUID,
    role: ProjectRole,
) -> Membership:
    if role == ProjectRole.LEADER:
        raise ConflictError("A Leader can only be appointed through leadership transfer")
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        user = session.exec(
            select(User).where(User.id == user_id, User.is_active.is_(True)).with_for_update()
        ).first()
        if user is None:
            raise NotFoundError("Active registered user not found")
        duplicate = session.exec(
            select(Membership.id).where(
                Membership.project_id == project_id,
                Membership.user_id == user_id,
                Membership.left_at.is_(None),
            )
        ).first()
        if duplicate is not None:
            raise ConflictError("User is already an active project member")
        membership = Membership(project_id=project_id, user_id=user_id, role=role)
        session.add(membership)
    session.refresh(membership)
    return membership


def change_member_role(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    user_id: UUID,
    role: ProjectRole,
) -> Membership:
    if role == ProjectRole.LEADER:
        raise ConflictError("Leadership can only be changed through leadership transfer")
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        current = _lock_active_membership(session, project_id, user_id)
        if current.role == ProjectRole.LEADER:
            raise ConflictError("The current Leader must use leadership transfer")
        if current.role == role:
            raise ConflictError("Member already has this project role")
        changed_at = datetime.now(UTC)
        current.left_at = changed_at
        session.flush()
        updated = Membership(
            project_id=project_id,
            user_id=user_id,
            role=role,
            joined_at=changed_at,
        )
        session.add(updated)
    session.refresh(updated)
    return updated


def remove_project_member(
    session: Session, actor_id: UUID, project_id: UUID, user_id: UUID
) -> None:
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        current = _lock_active_membership(session, project_id, user_id)
        if current.role == ProjectRole.LEADER:
            raise ConflictError("Leadership must be transferred before the Leader can leave")
        current.left_at = datetime.now(UTC)


def transfer_project_leadership(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    successor_user_id: UUID,
) -> tuple[Membership, Membership]:
    if actor_id == successor_user_id:
        raise ConflictError("The current Leader is already the project Leader")
    with _atomic(session):
        project = _lock_project(session, project_id)
        current_leader = _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        successor = _lock_active_membership(session, project_id, successor_user_id)
        if successor.role == ProjectRole.FACULTY_MENTOR:
            raise ConflictError("Faculty Mentors cannot become project Leaders")
        if successor.role != ProjectRole.STUDENT:
            raise ConflictError("Leadership can only be transferred to an active Student")

        changed_at = datetime.now(UTC)
        current_leader.left_at = changed_at
        successor.left_at = changed_at
        session.flush()

        new_leader_membership = Membership(
            project_id=project_id,
            user_id=successor_user_id,
            role=ProjectRole.LEADER,
            joined_at=changed_at,
        )
        outgoing_leader_membership = Membership(
            project_id=project_id,
            user_id=actor_id,
            role=ProjectRole.STUDENT,
            joined_at=changed_at,
        )
        session.add_all([new_leader_membership, outgoing_leader_membership])
        session.flush()

    session.refresh(new_leader_membership)
    session.refresh(outgoing_leader_membership)
    return new_leader_membership, outgoing_leader_membership
