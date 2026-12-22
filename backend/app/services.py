from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime
from uuid import UUID

from sqlalchemy import func, text, true
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlmodel import Session, select

from backend.app.authorization import (
    AccountAuthorizationFailure,
    apply_request_deadlines,
    current_leader_membership,
    current_principal,
    lock_accounts,
    require_account_eligible,
)
from backend.app.config import get_settings
from backend.app.evidence_db import configure_evidence_transaction, is_evidence_database_timeout
from backend.app.models import (
    EvidenceFile,
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceSubmission,
    EvidenceSubmissionStatus,
    Membership,
    Milestone,
    MilestoneStatus,
    Project,
    ProjectRole,
    Task,
    TaskActivity,
    TaskActivityType,
    TaskPriority,
    TaskStatus,
    User,
)
from backend.app.project_access import is_organization_project, organization_projects_supported
from backend.app.schemas import (
    EvidenceFileRead,
    EvidenceReviewCreate,
    EvidenceReviewHistoryRead,
    EvidenceReviewQueueItem,
    EvidenceReviewQueuePage,
    EvidenceReviewRead,
    EvidenceReviewStatus,
    EvidenceSubmissionPage,
    EvidenceSubmissionRead,
    MilestoneCreate,
    MilestoneRead,
    MilestoneUpdate,
    ProjectCreate,
    ProjectUpdate,
    SortOrder,
    TaskCreate,
    TaskRead,
    TaskSortField,
    TaskUpdate,
)
from backend.app.security import AuthenticatedPrincipal
from backend.app.storage import (
    EvidenceStorageError,
    PrivateEvidenceStorage,
    StagedEvidenceFile,
)


class DuplicateEmailError(Exception):
    pass


class AccountSecurityUnavailableError(Exception):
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


class UnauthorizedError(ServiceError):
    status_code = 401


class ConflictError(ServiceError):
    status_code = 409


class EvidenceTooLargeError(ServiceError):
    status_code = 413


class EvidenceTypeError(ServiceError):
    status_code = 415


class EvidenceUnavailableError(ServiceError):
    status_code = 503


class EvidencePersistenceError(ServiceError):
    status_code = 500

    def __init__(self) -> None:
        super().__init__("Evidence review could not be saved")


def _is_duplicate_evidence_review_error(error: IntegrityError) -> bool:
    """Recognize only PostgreSQL's named one-review-per-submission constraint."""
    original = error.orig
    sqlstate = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
    diagnostics = getattr(original, "diag", None)
    constraint_name = getattr(diagnostics, "constraint_name", None)
    return sqlstate == "23505" and constraint_name == "uq_evidence_reviews_submission"


def _evidence_review_exists(session: Session, submission_id: UUID) -> bool:
    return (
        session.exec(
            select(EvidenceReview.id).where(EvidenceReview.submission_id == submission_id)
        ).first()
        is not None
    )


@contextmanager
def _atomic(session: Session) -> Iterator[None]:
    """Commit one service operation, rolling back every partial mutation on failure."""
    try:
        yield
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError("The operation conflicts with current project membership") from exc
    except DBAPIError as exc:
        session.rollback()
        if is_evidence_database_timeout(exc):
            raise EvidenceUnavailableError(
                "The service is temporarily busy; retry the request"
            ) from None
        raise
    except Exception:
        session.rollback()
        raise


def _lock_project(
    session: Session,
    project_id: UUID,
    extra_account_ids: set[UUID] | None = None,
    task_id: UUID | None = None,
) -> Project:
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    project = session.exec(
        select(Project)
        .where(Project.id == project_id)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    if is_organization_project(session, project):
        raise NotFoundError("Project not found")
    extras = set(extra_account_ids or ())
    if task_id is not None:
        assigned_user_id = session.exec(
            select(Task.assignee_user_id).where(Task.project_id == project_id, Task.id == task_id)
        ).first()
        if assigned_user_id is not None:
            extras.add(assigned_user_id)
    _lock_project_authority_accounts(session, project_id, extras)
    return project


def _account_authz(session: Session, user_id: UUID) -> User:
    try:
        return require_account_eligible(session, user_id)
    except AccountAuthorizationFailure as exc:
        if exc.authentication:
            raise UnauthorizedError("Invalid or expired access token") from None
        raise NotFoundError("Project not found") from None


def _lock_project_authority_accounts(
    session: Session, project_id: UUID, extra_account_ids: set[UUID] | None = None
) -> tuple[User, Membership | None]:
    leader_membership = current_leader_membership(session, project_id)
    principal = current_principal(session)
    account_ids = set(extra_account_ids or ())
    if principal is not None:
        account_ids.add(principal.user_id)
    if leader_membership is not None:
        account_ids.add(leader_membership.user_id)
    accounts = lock_accounts(session, account_ids)
    actor = principal.user_id if principal is not None else None
    if actor is not None and actor not in accounts:
        raise UnauthorizedError("Invalid or expired access token")
    for account_id in sorted(account_ids, key=str):
        user = accounts.get(account_id)
        if user is None:
            continue
        if actor == account_id:
            try:
                require_account_eligible(session, account_id, principal=principal)
            except AccountAuthorizationFailure:
                raise UnauthorizedError("Invalid or expired access token") from None
        elif (
            not user.is_active
            or user.security_held_at is not None
            or user.anonymized_at is not None
        ):
            continue
    if leader_membership is not None:
        leader = accounts.get(leader_membership.user_id)
        if (
            leader is None
            or not leader.is_active
            or leader.security_held_at is not None
            or leader.anonymized_at is not None
            or str(leader.email_verification_state) in {"pending_claim", "manual_review_required"}
            or leader_membership.user_membership_epoch != leader.membership_epoch
        ):
            raise ConflictError("Project governance is temporarily frozen")
    return accounts.get(actor) if actor is not None else None, leader_membership


def _project_for_active_member(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    extra_account_ids: set[UUID] | None = None,
) -> tuple[Project, Membership]:
    """Share-lock the project while authorizing a read against active membership."""
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    project = session.exec(
        select(Project)
        .where(Project.id == project_id)
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    if is_organization_project(session, project):
        raise NotFoundError("Project not found")
    lock_accounts(session, {actor_id, *(extra_account_ids or set())})
    actor = _account_authz(session, actor_id)
    membership = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == actor_id,
            Membership.left_at.is_(None),
        )
        .with_for_update(read=True)
    ).first()
    if membership is None or membership.user_membership_epoch != actor.membership_epoch:
        raise NotFoundError("Project not found")
    return project, membership


def _lock_milestone(session: Session, project_id: UUID, milestone_id: UUID) -> Milestone:
    milestone = session.exec(
        select(Milestone)
        .where(Milestone.id == milestone_id, Milestone.project_id == project_id)
        .with_for_update()
    ).first()
    if milestone is None:
        raise NotFoundError("Milestone not found")
    return milestone


def _lock_active_member(session: Session, project_id: UUID, user_id: UUID) -> Membership:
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
        raise NotFoundError("Project not found")
    user = session.exec(
        select(User).where(User.id == user_id).execution_options(populate_existing=True)
    ).first()
    if user is None or membership.user_membership_epoch != user.membership_epoch:
        raise NotFoundError("Project not found")
    return membership


def _require_eligible_assignee(session: Session, project_id: UUID, user_id: UUID) -> Membership:
    user = session.exec(
        select(User).where(User.id == user_id).execution_options(populate_existing=True)
    ).first()
    if (
        user is None
        or not user.is_active
        or user.security_held_at
        or user.anonymized_at
        or user.email_verification_state in {"pending_claim", "manual_review_required"}
    ):
        raise NotFoundError("Eligible active project assignee not found")
    membership = session.exec(
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
            Membership.user_membership_epoch == user.membership_epoch,
        )
        .with_for_update(of=Membership)
    ).first()
    if membership is None:
        raise NotFoundError("Eligible active project assignee not found")
    if membership.role not in {ProjectRole.LEADER, ProjectRole.STUDENT}:
        raise ConflictError("Task assignees must be active Leaders or Students")
    return membership


def _task_snapshot_value(value: object) -> object:
    if isinstance(value, (UUID,)):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if hasattr(value, "value"):
        return value.value
    return value


def _task_snapshot(task: Task, fields: tuple[str, ...]) -> dict[str, object]:
    return {field: _task_snapshot_value(getattr(task, field)) for field in fields}


def _milestone_response(milestone: Milestone) -> MilestoneRead:
    return MilestoneRead(
        id=milestone.id,
        project_id=milestone.project_id,
        name=milestone.name,
        description=milestone.description,
        target_date=milestone.target_date,
        position=milestone.position,
        status=milestone.status,
        created_by_user_id=milestone.created_by_user_id,
        created_at=milestone.created_at,
        updated_at=milestone.updated_at,
        archived_at=milestone.archived_at,
    )


def _task_response(task: Task) -> TaskRead:
    return TaskRead(
        id=task.id,
        project_id=task.project_id,
        milestone_id=task.milestone_id,
        title=task.title,
        description=task.description,
        status=task.status,
        priority=task.priority,
        due_date=task.due_date,
        assignee_user_id=task.assignee_user_id,
        created_by_user_id=task.created_by_user_id,
        created_at=task.created_at,
        updated_at=task.updated_at,
        completed_at=task.completed_at,
    )


def _add_task_activity(
    session: Session,
    task: Task,
    actor_id: UUID,
    event_type: TaskActivityType,
    old_values: dict[str, object],
    new_values: dict[str, object],
) -> None:
    session.add(
        TaskActivity(
            task_id=task.id,
            actor_user_id=actor_id,
            event_type=event_type,
            old_values=old_values,
            new_values=new_values,
        )
    )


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
    user = session.exec(
        select(User).where(User.id == actor_id).execution_options(populate_existing=True)
    ).first()
    if (
        membership.role != ProjectRole.LEADER
        or user is None
        or not user.is_active
        or user.security_held_at is not None
        or user.anonymized_at is not None
        or membership.user_membership_epoch != user.membership_epoch
    ):
        raise ForbiddenError("Only the active project Leader may make this change")
    return membership


def _require_writable(project: Project) -> None:
    if project.archived_at is not None:
        raise ConflictError("Archived projects cannot be modified")


def _lock_active_membership(session: Session, project_id: UUID, user_id: UUID) -> Membership:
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
    user = session.exec(
        select(User).where(User.id == user_id).execution_options(populate_existing=True)
    ).first()
    if user is None or membership.user_membership_epoch != user.membership_epoch:
        raise NotFoundError("Active project membership not found")
    return membership


def _require_no_assigned_tasks(session: Session, project_id: UUID, user_id: UUID) -> None:
    assigned_count = session.exec(
        select(func.count())
        .select_from(Task)
        .where(Task.project_id == project_id, Task.assignee_user_id == user_id)
    ).one()
    if assigned_count:
        raise ConflictError("Reassign all tasks before changing or removing this member")


def register_user(session: Session, email: str, password_hash: str) -> User:
    from backend.app.account_security import (
        AccountSecurityUnavailable,
        get_or_create_email_identity,
        issue_account_token,
    )
    from backend.app.models import AccountRecoveryTokenPurpose, EmailVerificationState

    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    capability = session.execute(
        text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id = 1")
    ).scalar_one_or_none()
    if capability not in {
        "account_security_v1",
        "account_security_v2",
        "account_security_v3",
        "account_security_v4",
    }:
        raise AccountSecurityUnavailableError
    normalized_email = email.strip().lower()
    from backend.app.account_lifecycle import is_reserved_synthetic_email

    if is_reserved_synthetic_email(normalized_email):
        raise DuplicateEmailError
    if capability in {"account_security_v2", "account_security_v3", "account_security_v4"}:
        # Serialize canonical-address creation with email changes before a user
        # row or unique-email index entry can be created.
        get_or_create_email_identity(session, normalized_email)
    if session.exec(select(User.id).where(func.lower(User.email) == normalized_email)).first():
        session.rollback()
        raise DuplicateEmailError
    if capability in {"account_security_v2", "account_security_v3", "account_security_v4"}:
        # No production delivery adapter is approved/configured in this subphase.
        # Fail before creating an account rather than creating an unclaimable account.
        if get_settings().app_environment != "test":
            raise AccountSecurityUnavailableError
        user = User(
            email=normalized_email,
            password_hash=password_hash,
            email_verification_state=EmailVerificationState.PENDING_CLAIM,
        )
    else:
        user = User(
            email=normalized_email,
            password_hash=password_hash,
            email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
        )
    session.add(user)
    try:
        if capability in {"account_security_v2", "account_security_v3", "account_security_v4"}:
            session.flush()
            issue_account_token(
                session,
                user=user,
                email=user.email,
                purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        original = getattr(exc, "orig", None)
        diagnostic = getattr(original, "diag", None)
        if (
            getattr(original, "sqlstate", None) == "23505"
            and getattr(diagnostic, "constraint_name", None) == "ix_users_email"
        ):
            raise DuplicateEmailError from None
        if capability in {"account_security_v2", "account_security_v3", "account_security_v4"}:
            raise AccountSecurityUnavailableError from None
        raise
    except Exception as exc:
        session.rollback()
        if isinstance(exc, AccountSecurityUnavailable):
            raise AccountSecurityUnavailableError from None
        raise
    session.refresh(user)
    return user


def create_project_with_leader(
    session: Session, actor: User | AuthenticatedPrincipal, data: ProjectCreate
) -> tuple[Project, Membership]:
    """Create a project and its initial leader membership atomically."""
    actor_id = actor.id if isinstance(actor, User) else actor.user_id
    account = _account_authz(session, actor_id)
    project = Project(
        name=data.name,
        description=data.description,
        created_by_user_id=account.id,
    )
    try:
        session.add(project)
        session.flush()
        membership = Membership(
            project_id=project.id,
            user_id=account.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=account.membership_epoch,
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
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    candidate_statement = (
        select(Project.id)
        .join(Membership, Membership.project_id == Project.id)
        .where(Membership.user_id == user_id, Membership.left_at.is_(None))
    )
    if organization_projects_supported(session):
        candidate_statement = candidate_statement.where(Project.organization_id.is_(None))
    candidate_ids = list(session.exec(candidate_statement.order_by(Project.id)).all())
    projects: dict[UUID, Project] = {}
    for project_id in sorted(set(candidate_ids), key=str):
        project = session.exec(
            select(Project)
            .where(Project.id == project_id)
            .execution_options(populate_existing=True)
            .with_for_update(read=True)
        ).first()
        if project is not None:
            if is_organization_project(session, project):
                continue
            projects[project_id] = project
    actor = _account_authz(session, user_id)
    memberships = (
        list(
            session.exec(
                select(Membership)
                .where(
                    Membership.user_id == user_id,
                    Membership.project_id.in_(list(projects)),
                    Membership.left_at.is_(None),
                )
                .order_by(Membership.project_id, Membership.id)
                .with_for_update(read=True)
            ).all()
        )
        if projects
        else []
    )
    authorized = {
        membership.project_id: membership.id
        for membership in memberships
        if membership.user_membership_epoch == actor.membership_epoch
    }
    session.info["authorized_project_memberships"] = authorized
    return sorted(
        (projects[project_id] for project_id in authorized),
        key=lambda project: (project.created_at, str(project.id)),
        reverse=True,
    )


def get_project_for_member(
    session: Session, project_id: UUID, user_id: UUID
) -> tuple[Project, Membership]:
    return _project_for_active_member(session, project_id, user_id)


def list_active_project_members(session: Session, project_id: UUID, actor_id: UUID):
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    project = session.exec(
        select(Project)
        .where(Project.id == project_id)
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    if is_organization_project(session, project):
        raise NotFoundError("Project not found")
    user_ids = list(
        session.exec(
            select(Membership.user_id)
            .where(Membership.project_id == project_id, Membership.left_at.is_(None))
            .order_by(Membership.user_id)
        ).all()
    )
    accounts = lock_accounts(session, [*user_ids, actor_id])
    principal = current_principal(session)
    try:
        actor = require_account_eligible(session, actor_id, principal=principal)
    except AccountAuthorizationFailure:
        raise UnauthorizedError("Invalid or expired access token") from None
    actor_membership = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == actor_id,
            Membership.left_at.is_(None),
        )
        .with_for_update(read=True)
    ).first()
    if actor_membership is None or actor_membership.user_membership_epoch != actor.membership_epoch:
        raise NotFoundError("Project not found")
    statement = (
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.project_id == project_id, Membership.left_at.is_(None))
        .order_by(Membership.user_id, Membership.id)
        .with_for_update(read=True, of=Membership)
    )
    return [
        (membership, user)
        for membership, user in session.exec(statement).all()
        if (account := accounts.get(user.id)) is not None
        and account.is_active
        and account.security_held_at is None
        and account.anonymized_at is None
        and str(account.email_verification_state) not in {"pending_claim", "manual_review_required"}
        and membership.user_membership_epoch == account.membership_epoch
    ]


def list_membership_history(session: Session, project_id: UUID, actor_id: UUID):
    get_project_for_member(session, project_id, actor_id)
    statement = (
        select(Membership)
        .where(Membership.project_id == project_id)
        .order_by(Membership.joined_at.desc(), Membership.id)
    )
    return list(session.exec(statement).all())


def list_project_milestones(session: Session, project_id: UUID, actor_id: UUID) -> list[Milestone]:
    _project_for_active_member(session, project_id, actor_id)
    return list(
        session.exec(
            select(Milestone)
            .where(Milestone.project_id == project_id)
            .order_by(Milestone.position, Milestone.created_at, Milestone.id)
        ).all()
    )


def get_project_milestone(
    session: Session, project_id: UUID, actor_id: UUID, milestone_id: UUID
) -> Milestone:
    _project_for_active_member(session, project_id, actor_id)
    milestone = session.exec(
        select(Milestone).where(Milestone.project_id == project_id, Milestone.id == milestone_id)
    ).first()
    if milestone is None:
        raise NotFoundError("Milestone not found")
    return milestone


def create_milestone(
    session: Session, actor_id: UUID, project_id: UUID, data: MilestoneCreate
) -> MilestoneRead:
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        milestone = Milestone(
            project_id=project_id,
            created_by_user_id=actor_id,
            name=data.name,
            description=data.description,
            target_date=data.target_date,
            position=data.position,
            status=MilestoneStatus.PLANNED,
        )
        session.add(milestone)
        session.flush()
        response = _milestone_response(milestone)
    return response


def update_milestone(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    milestone_id: UUID,
    data: MilestoneUpdate,
) -> MilestoneRead:
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        milestone = _lock_milestone(session, project_id, milestone_id)
        if milestone.archived_at is not None:
            raise ConflictError("Archived milestones cannot be modified")

        changes = data.model_dump(exclude_unset=True)
        if changes.get("status") == MilestoneStatus.COMPLETED:
            incomplete_count = session.exec(
                select(func.count())
                .select_from(Task)
                .where(
                    Task.project_id == project_id,
                    Task.milestone_id == milestone_id,
                    Task.status != TaskStatus.COMPLETED,
                )
            ).one()
            if incomplete_count:
                raise ConflictError("All milestone tasks must be completed first")
        for field, value in changes.items():
            setattr(milestone, field, value)
        milestone.updated_at = datetime.now(UTC)
        session.flush()
        response = _milestone_response(milestone)
    return response


def archive_milestone(
    session: Session, actor_id: UUID, project_id: UUID, milestone_id: UUID
) -> MilestoneRead:
    with _atomic(session):
        project = _lock_project(session, project_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        milestone = _lock_milestone(session, project_id, milestone_id)
        if milestone.archived_at is not None:
            raise ConflictError("Milestone is already archived")
        archived_at = datetime.now(UTC)
        milestone.archived_at = archived_at
        milestone.updated_at = archived_at
        session.flush()
        response = _milestone_response(milestone)
    return response


def _lock_task(session: Session, project_id: UUID, task_id: UUID) -> Task:
    task = session.exec(
        select(Task).where(Task.id == task_id, Task.project_id == project_id).with_for_update()
    ).first()
    if task is None:
        raise NotFoundError("Task not found")
    return task


def _task_for_active_member(
    session: Session, project_id: UUID, actor_id: UUID, task_id: UUID
) -> tuple[Membership, Task]:
    _, membership = _project_for_active_member(session, project_id, actor_id)
    task = session.exec(
        select(Task).where(Task.project_id == project_id, Task.id == task_id)
    ).first()
    if task is None:
        raise NotFoundError("Task not found")
    if membership.role == ProjectRole.STUDENT and task.assignee_user_id != actor_id:
        raise NotFoundError("Task not found")
    return membership, task


def _validate_task_milestone(
    session: Session,
    project_id: UUID,
    milestone_id: UUID | None,
    task_status: TaskStatus,
) -> Milestone | None:
    if milestone_id is None:
        return None
    milestone = _lock_milestone(session, project_id, milestone_id)
    if milestone.archived_at is not None:
        raise ConflictError("Tasks cannot be assigned to archived milestones")
    if milestone.status == MilestoneStatus.COMPLETED and task_status != TaskStatus.COMPLETED:
        raise ConflictError("Incomplete tasks cannot be assigned to completed milestones")
    return milestone


def create_task(session: Session, actor_id: UUID, project_id: UUID, data: TaskCreate) -> TaskRead:
    with _atomic(session):
        project = _lock_project(session, project_id, {data.assignee_user_id})
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        _require_eligible_assignee(session, project_id, data.assignee_user_id)
        _validate_task_milestone(session, project_id, data.milestone_id, TaskStatus.TODO)
        task = Task(
            project_id=project_id,
            milestone_id=data.milestone_id,
            title=data.title,
            description=data.description,
            priority=data.priority,
            due_date=data.due_date,
            assignee_user_id=data.assignee_user_id,
            created_by_user_id=actor_id,
            status=TaskStatus.TODO,
        )
        session.add(task)
        session.flush()
        _add_task_activity(
            session,
            task,
            actor_id,
            TaskActivityType.CREATED,
            {},
            _task_snapshot(
                task,
                (
                    "title",
                    "description",
                    "status",
                    "priority",
                    "due_date",
                    "assignee_user_id",
                    "milestone_id",
                ),
            ),
        )
        session.flush()
        response = _task_response(task)
    return response


def list_project_tasks(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    *,
    task_status: TaskStatus | None = None,
    assignee_user_id: UUID | None = None,
    milestone_id: UUID | None = None,
    priority: TaskPriority | None = None,
    due_before: date | None = None,
    due_after: date | None = None,
    sort_by: TaskSortField = "created_at",
    sort_order: SortOrder = "desc",
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Task], int]:
    _, membership = _project_for_active_member(
        session,
        project_id,
        actor_id,
        {assignee_user_id} if assignee_user_id is not None else set(),
    )
    if membership.role == ProjectRole.STUDENT and assignee_user_id not in {
        None,
        actor_id,
    }:
        raise ForbiddenError("Students can only filter their own assigned tasks")
    if membership.role != ProjectRole.STUDENT and assignee_user_id is not None:
        active_assignee = session.exec(
            select(Membership.id)
            .join(User, User.id == Membership.user_id)
            .where(
                Membership.project_id == project_id,
                Membership.user_id == assignee_user_id,
                Membership.left_at.is_(None),
                User.is_active.is_(True),
                User.security_held_at.is_(None),
                User.anonymized_at.is_(None),
                Membership.user_membership_epoch == User.membership_epoch,
            )
        ).first()
        if active_assignee is None:
            raise NotFoundError("Active project member not found")
    if (
        milestone_id is not None
        and session.exec(
            select(Milestone.id).where(
                Milestone.id == milestone_id, Milestone.project_id == project_id
            )
        ).first()
        is None
    ):
        raise NotFoundError("Milestone not found")

    filters = [Task.project_id == project_id]
    if membership.role == ProjectRole.STUDENT:
        filters.append(Task.assignee_user_id == actor_id)
    elif assignee_user_id is not None:
        filters.append(Task.assignee_user_id == assignee_user_id)
    if task_status is not None:
        filters.append(Task.status == task_status)
    if milestone_id is not None:
        filters.append(Task.milestone_id == milestone_id)
    if priority is not None:
        filters.append(Task.priority == priority)
    if due_before is not None:
        filters.append(Task.due_date <= due_before)
    if due_after is not None:
        filters.append(Task.due_date >= due_after)

    total = session.exec(select(func.count()).select_from(Task).where(*filters)).one()
    sort_columns = {
        "status": Task.status,
        "assignee": Task.assignee_user_id,
        "milestone": Task.milestone_id,
        "priority": Task.priority,
        "due_date": Task.due_date,
        "created_at": Task.created_at,
    }
    sort_column = sort_columns[sort_by]
    order_expression = sort_column.asc() if sort_order == "asc" else sort_column.desc()
    if sort_by == "due_date":
        order_expression = (
            sort_column.asc().nulls_last()
            if sort_order == "asc"
            else sort_column.desc().nulls_last()
        )
    tasks = list(
        session.exec(
            select(Task)
            .where(*filters)
            .order_by(order_expression, Task.id.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return tasks, total


def get_project_task(session: Session, project_id: UUID, actor_id: UUID, task_id: UUID) -> Task:
    _, task = _task_for_active_member(session, project_id, actor_id, task_id)
    return task


def list_task_activity(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    task_id: UUID,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[TaskActivity], int]:
    _task_for_active_member(session, project_id, actor_id, task_id)
    filters = [TaskActivity.task_id == task_id]
    total = session.exec(select(func.count()).select_from(TaskActivity).where(*filters)).one()
    activities = list(
        session.exec(
            select(TaskActivity)
            .where(*filters)
            .order_by(TaskActivity.created_at.desc(), TaskActivity.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return activities, total


_TASK_TRANSITIONS = {
    TaskStatus.TODO: {TaskStatus.IN_PROGRESS, TaskStatus.BLOCKED, TaskStatus.COMPLETED},
    TaskStatus.IN_PROGRESS: {TaskStatus.BLOCKED, TaskStatus.COMPLETED},
    TaskStatus.BLOCKED: {TaskStatus.IN_PROGRESS, TaskStatus.COMPLETED},
    TaskStatus.COMPLETED: {TaskStatus.IN_PROGRESS},
}

_TASK_ACTIVITY_FIELDS = (
    "title",
    "description",
    "status",
    "priority",
    "due_date",
    "assignee_user_id",
    "milestone_id",
    "completed_at",
)


def update_task(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    task_id: UUID,
    data: TaskUpdate,
) -> TaskRead:
    with _atomic(session):
        project = _lock_project(
            session,
            project_id,
            {data.assignee_user_id} if data.assignee_user_id is not None else set(),
            task_id=task_id,
        )
        membership = _lock_active_member(session, project_id, actor_id)
        _require_writable(project)
        task = _lock_task(session, project_id, task_id)
        if membership.role == ProjectRole.FACULTY_MENTOR:
            raise ForbiddenError("Faculty Mentors cannot modify tasks")

        changes = data.model_dump(exclude_unset=True)
        if membership.role == ProjectRole.STUDENT:
            if set(changes) != {"status"}:
                raise ForbiddenError("Students may only update their task status")
            if task.assignee_user_id != actor_id:
                raise NotFoundError("Task not found")

        old_snapshot = _task_snapshot(task, _TASK_ACTIVITY_FIELDS)
        current_milestone_id = task.milestone_id
        old_status = task.status
        requested_status = changes.get("status", old_status)
        if requested_status != old_status and requested_status not in _TASK_TRANSITIONS[old_status]:
            raise ConflictError("Invalid task status transition")

        if "assignee_user_id" in changes and changes["assignee_user_id"] != task.assignee_user_id:
            _require_eligible_assignee(session, project_id, changes["assignee_user_id"])

        final_milestone_id = changes.get("milestone_id", current_milestone_id)
        if final_milestone_id != current_milestone_id:
            target_milestone = _validate_task_milestone(
                session, project_id, final_milestone_id, requested_status
            )
        else:
            target_milestone = (
                _lock_milestone(session, project_id, current_milestone_id)
                if current_milestone_id is not None
                else None
            )

        auto_reopened_milestone: Milestone | None = None
        if (
            old_status == TaskStatus.COMPLETED
            and requested_status == TaskStatus.IN_PROGRESS
            and final_milestone_id == current_milestone_id
            and target_milestone is not None
            and target_milestone.status == MilestoneStatus.COMPLETED
        ):
            target_milestone.status = MilestoneStatus.IN_PROGRESS
            target_milestone.updated_at = datetime.now(UTC)
            auto_reopened_milestone = target_milestone
        elif (
            target_milestone is not None
            and target_milestone.status == MilestoneStatus.COMPLETED
            and requested_status != TaskStatus.COMPLETED
        ):
            raise ConflictError("Incomplete tasks cannot be assigned to completed milestones")

        for field, value in changes.items():
            setattr(task, field, value)
        if requested_status == TaskStatus.COMPLETED and old_status != TaskStatus.COMPLETED:
            task.completed_at = datetime.now(UTC)
        elif old_status == TaskStatus.COMPLETED and requested_status == TaskStatus.IN_PROGRESS:
            task.completed_at = None

        changed_fields = {
            field
            for field in changes
            if old_snapshot.get(field) != _task_snapshot_value(getattr(task, field))
        }
        if old_status != requested_status:
            changed_fields.add("status")
        if old_snapshot["completed_at"] != _task_snapshot_value(task.completed_at):
            changed_fields.add("completed_at")
        if changed_fields:
            task.updated_at = datetime.now(UTC)
            session.flush()
            new_snapshot = _task_snapshot(task, _TASK_ACTIVITY_FIELDS)
            if "status" in changed_fields:
                old_status_values = {
                    "status": old_snapshot["status"],
                    "completed_at": old_snapshot["completed_at"],
                }
                new_status_values = {
                    "status": new_snapshot["status"],
                    "completed_at": new_snapshot["completed_at"],
                }
                if auto_reopened_milestone is not None:
                    old_status_values["milestone_status"] = MilestoneStatus.COMPLETED.value
                    new_status_values["milestone_status"] = MilestoneStatus.IN_PROGRESS.value
                _add_task_activity(
                    session,
                    task,
                    actor_id,
                    TaskActivityType.STATUS_CHANGED,
                    old_status_values,
                    new_status_values,
                )
            if "assignee_user_id" in changed_fields:
                _add_task_activity(
                    session,
                    task,
                    actor_id,
                    TaskActivityType.ASSIGNEE_CHANGED,
                    {"assignee_user_id": old_snapshot["assignee_user_id"]},
                    {"assignee_user_id": new_snapshot["assignee_user_id"]},
                )
            if "milestone_id" in changed_fields:
                _add_task_activity(
                    session,
                    task,
                    actor_id,
                    TaskActivityType.MILESTONE_CHANGED,
                    {"milestone_id": old_snapshot["milestone_id"]},
                    {"milestone_id": new_snapshot["milestone_id"]},
                )
            generic_fields = changed_fields & {
                "title",
                "description",
                "priority",
                "due_date",
            }
            if generic_fields:
                fields = tuple(sorted(generic_fields))
                _add_task_activity(
                    session,
                    task,
                    actor_id,
                    TaskActivityType.UPDATED,
                    {field: old_snapshot[field] for field in fields},
                    {field: new_snapshot[field] for field in fields},
                )
        session.flush()
        response = _task_response(task)
    return response


def authorize_evidence_submission(
    session: Session, actor_id: UUID, project_id: UUID, task_id: UUID
) -> None:
    """Cheap authorization gate run before multipart data is parsed or staged."""
    try:
        configure_evidence_transaction(session)
        project, membership = _project_for_active_member(session, project_id, actor_id)
        if membership.role not in {ProjectRole.LEADER, ProjectRole.STUDENT}:
            raise ForbiddenError("Faculty Mentors cannot submit evidence")
        task = session.exec(
            select(Task).where(Task.id == task_id, Task.project_id == project_id)
        ).first()
        if task is None or task.assignee_user_id != actor_id:
            raise NotFoundError("Task not found")
        if project.archived_at is not None:
            raise ConflictError("Archived projects cannot accept evidence submissions")
    except Exception as exc:
        if is_evidence_database_timeout(exc):
            session.rollback()
            raise EvidenceUnavailableError(
                "Evidence service is temporarily busy; retry the request"
            ) from None
        raise


def _evidence_submission_response(
    submission: EvidenceSubmission,
    files: list[EvidenceFile],
    review_decision: EvidenceReviewDecision | str | None = None,
) -> EvidenceSubmissionRead:
    return EvidenceSubmissionRead(
        id=submission.id,
        project_id=submission.project_id,
        task_id=submission.task_id,
        submitted_by_user_id=submission.submitted_by_user_id,
        explanation=submission.explanation,
        status=submission.status,
        review_status=(
            EvidenceReviewStatus.SUBMITTED
            if review_decision is None
            else EvidenceReviewStatus(review_decision)
        ),
        created_at=submission.created_at,
        files=[
            EvidenceFileRead(
                id=file.id,
                original_filename=file.original_filename,
                media_type=file.media_type,
                byte_size=file.byte_size,
                sha256=file.sha256,
                scan_status=file.scan_status,
                created_at=file.created_at,
            )
            for file in files
        ],
    )


def _evidence_files_by_submission(
    session: Session, submission_ids: list[UUID]
) -> dict[UUID, list[EvidenceFile]]:
    if not submission_ids:
        return {}
    files = session.exec(
        select(EvidenceFile)
        .where(EvidenceFile.submission_id.in_(submission_ids))
        .order_by(EvidenceFile.submission_id, EvidenceFile.created_at, EvidenceFile.id)
    ).all()
    grouped: dict[UUID, list[EvidenceFile]] = {
        submission_id: [] for submission_id in submission_ids
    }
    for evidence_file in files:
        grouped[evidence_file.submission_id].append(evidence_file)
    return grouped


def _review_response(review: EvidenceReview) -> EvidenceReviewRead:
    return EvidenceReviewRead(
        id=review.id,
        project_id=review.project_id,
        submission_id=review.submission_id,
        reviewer_user_id=review.reviewer_user_id,
        decision=review.decision,
        feedback=review.feedback,
        created_at=review.created_at,
    )


def create_evidence_submission(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    task_id: UUID,
    explanation: str,
    staged_files: list[StagedEvidenceFile],
    storage: PrivateEvidenceStorage,
) -> EvidenceSubmissionRead:
    """Promote staged bytes, reauthorize under project lock, and commit atomically."""
    promoted: list[StagedEvidenceFile] = []
    try:
        for staged in staged_files:
            storage.promote(staged)
            promoted.append(staged)
    except Exception:
        session.rollback()
        for staged in staged_files:
            try:
                storage.discard(staged)
            except EvidenceStorageError:
                pass
        raise

    try:
        configure_evidence_transaction(session)
        project = _lock_project(session, project_id, task_id=task_id)
        # The actor id may come from a direct service caller without a JWT
        # principal bound to the Session. Revalidate the authoritative account
        # state here so a held account cannot submit evidence through that path.
        _account_authz(session, actor_id)
        membership = _lock_active_member(session, project_id, actor_id)
        task = session.exec(
            select(Task).where(Task.id == task_id, Task.project_id == project_id).with_for_update()
        ).first()
        if task is None:
            raise NotFoundError("Task not found")
        if membership.role not in {ProjectRole.LEADER, ProjectRole.STUDENT}:
            raise ForbiddenError("Faculty Mentors cannot submit evidence")
        if task.assignee_user_id != actor_id:
            raise NotFoundError("Task not found")
        _require_writable(project)
        if not 1 <= len(explanation) <= 5000 or explanation != explanation.strip():
            raise ValueError("Evidence explanation must contain 1 to 5000 trimmed characters")

        submission = EvidenceSubmission(
            project_id=project_id,
            task_id=task_id,
            submitted_by_user_id=actor_id,
            explanation=explanation,
            status=EvidenceSubmissionStatus.SUBMITTED,
        )
        session.add(submission)
        session.flush()
        files = [
            EvidenceFile(
                submission_id=submission.id,
                storage_key=staged.storage_key,
                original_filename=staged.original_filename,
                media_type=staged.media_type,
                byte_size=staged.byte_size,
                sha256=staged.sha256,
                scan_status=staged.scan_status,
            )
            for staged in staged_files
        ]
        session.add_all(files)
        session.flush()
        response = _evidence_submission_response(submission, files)
    except Exception as exc:
        session.rollback()
        for staged in promoted:
            try:
                storage.discard(staged)
            except EvidenceStorageError:
                pass
        if isinstance(exc, IntegrityError):
            raise ConflictError("Evidence submission conflicts with current project data") from exc
        if is_evidence_database_timeout(exc):
            raise EvidenceUnavailableError(
                "Evidence service is temporarily busy; retry the request"
            ) from None
        raise

    try:
        session.commit()
    except Exception:
        session.rollback()
        # Commit outcomes can be ambiguous after a connection failure. Keep bytes
        # for grace-period database-reference reconciliation; never guess-delete.
        for staged in promoted:
            storage.defer_ambiguous_commit(staged)
        raise EvidenceUnavailableError(
            "Evidence submission outcome could not be confirmed"
        ) from None

    for staged in promoted:
        storage.finalize_commit(staged)
    return response


def _authorized_evidence_scope(
    session: Session, project_id: UUID, actor_id: UUID
) -> tuple[Project, Membership]:
    return _project_for_active_member(session, project_id, actor_id)


def _active_review_actor(session: Session, actor_id: UUID) -> User:
    """Fail with 401 before project disclosure; this initial read takes no row lock."""
    account = session.exec(select(User).where(User.id == actor_id)).first()
    principal = current_principal(session)
    if (
        account is None
        or not account.is_active
        or account.security_held_at is not None
        or account.anonymized_at is not None
        or str(account.email_verification_state) in {"pending_claim", "manual_review_required"}
        or (principal is not None and principal.auth_version != account.auth_version)
    ):
        raise UnauthorizedError("An active account is required")
    return account


def _review_read_scope(
    session: Session, project_id: UUID, actor_id: UUID
) -> tuple[Project, Membership]:
    """Authorize reads in the project → account → membership lock order."""
    configure_evidence_transaction(session)
    project = session.exec(
        select(Project)
        .where(Project.id == project_id)
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    if is_organization_project(session, project):
        raise NotFoundError("Project not found")
    account = _account_authz(session, actor_id)
    membership = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id == actor_id,
            Membership.left_at.is_(None),
        )
        .with_for_update(read=True)
    ).first()
    if membership is None or membership.user_membership_epoch != account.membership_epoch:
        raise NotFoundError("Project not found")
    return project, membership


def list_evidence_submissions(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor_id: UUID,
    *,
    limit: int,
    offset: int,
) -> EvidenceSubmissionPage:
    _project, membership = _authorized_evidence_scope(session, project_id, actor_id)
    task = session.exec(
        select(Task).where(Task.id == task_id, Task.project_id == project_id)
    ).first()
    if task is None:
        raise NotFoundError("Task not found")
    filters = [
        EvidenceSubmission.project_id == project_id,
        EvidenceSubmission.task_id == task_id,
    ]
    if membership.role == ProjectRole.STUDENT:
        own_count = session.exec(
            select(func.count())
            .select_from(EvidenceSubmission)
            .where(
                EvidenceSubmission.project_id == project_id,
                EvidenceSubmission.task_id == task_id,
                EvidenceSubmission.submitted_by_user_id == actor_id,
            )
        ).one()
        if task.assignee_user_id != actor_id and own_count == 0:
            raise NotFoundError("Task not found")
        filters.append(EvidenceSubmission.submitted_by_user_id == actor_id)
    count_statement = select(func.count()).select_from(EvidenceSubmission).where(*filters)
    total = session.exec(count_statement).one()
    rows = session.exec(
        select(EvidenceSubmission, EvidenceReview.decision)
        .outerjoin(EvidenceReview, EvidenceReview.submission_id == EvidenceSubmission.id)
        .where(*filters)
        .order_by(EvidenceSubmission.created_at.desc(), EvidenceSubmission.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    files_by_submission = _evidence_files_by_submission(
        session, [submission.id for submission, _decision in rows]
    )
    result = [
        _evidence_submission_response(submission, files_by_submission[submission.id], decision)
        for submission, decision in rows
    ]
    return EvidenceSubmissionPage(items=result, total=total, limit=limit, offset=offset)


def get_evidence_submission(
    session: Session, project_id: UUID, actor_id: UUID, submission_id: UUID
) -> EvidenceSubmissionRead:
    _project, membership = _authorized_evidence_scope(session, project_id, actor_id)
    row = session.exec(
        select(EvidenceSubmission, EvidenceReview.decision)
        .outerjoin(EvidenceReview, EvidenceReview.submission_id == EvidenceSubmission.id)
        .where(
            EvidenceSubmission.id == submission_id,
            EvidenceSubmission.project_id == project_id,
        )
    ).first()
    if row is None or (
        membership.role == ProjectRole.STUDENT and row[0].submitted_by_user_id != actor_id
    ):
        raise NotFoundError("Evidence submission not found")
    submission, review_decision = row
    files = _evidence_files_by_submission(session, [submission.id])[submission.id]
    return _evidence_submission_response(submission, files, review_decision)


def create_evidence_review(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    submission_id: UUID,
    data: EvidenceReviewCreate,
) -> EvidenceReviewRead:
    """Create a final review, serializing with project and membership changes."""
    try:
        configure_evidence_transaction(session)
        _active_review_actor(session, actor_id)
        project = _lock_project(session, project_id, {actor_id})
        account = session.exec(
            select(User)
            .where(User.id == actor_id)
            .execution_options(populate_existing=True)
            .with_for_update(read=True)
        ).first()
        if (
            account is None
            or not account.is_active
            or account.security_held_at is not None
            or account.anonymized_at is not None
            or str(account.email_verification_state) in {"pending_claim", "manual_review_required"}
        ):
            raise UnauthorizedError("An active account is required")
        membership = _lock_active_member(session, project_id, actor_id)
        if membership.role == ProjectRole.STUDENT:
            raise ForbiddenError("Students cannot review evidence")
        submission = session.exec(
            select(EvidenceSubmission)
            .where(
                EvidenceSubmission.id == submission_id,
                EvidenceSubmission.project_id == project_id,
            )
            .with_for_update()
        ).first()
        if submission is None:
            raise NotFoundError("Evidence submission not found")
        if project.archived_at is not None:
            raise ConflictError("Archived projects are read-only")
        if submission.submitted_by_user_id == actor_id:
            raise ForbiddenError("Users cannot review their own submissions")
        if _evidence_review_exists(session, submission_id):
            raise ConflictError("Evidence submission has already been reviewed")

        review = EvidenceReview(
            project_id=project_id,
            submission_id=submission.id,
            reviewer_user_id=actor_id,
            decision=data.decision,
            feedback=data.feedback,
        )
        session.add(review)
        session.flush()
        response = _review_response(review)
        session.commit()
        return response
    except IntegrityError as exc:
        session.rollback()
        if _is_duplicate_evidence_review_error(exc):
            raise ConflictError("Evidence submission has already been reviewed") from None
        raise EvidencePersistenceError() from None
    except Exception as exc:
        session.rollback()
        if is_evidence_database_timeout(exc):
            raise EvidenceUnavailableError(
                "Evidence service is temporarily busy; retry the request"
            ) from None
        raise


def get_evidence_review_history(
    session: Session, project_id: UUID, actor_id: UUID, submission_id: UUID
) -> EvidenceReviewHistoryRead:
    try:
        _project, membership = _review_read_scope(session, project_id, actor_id)
        submission = session.exec(
            select(EvidenceSubmission).where(
                EvidenceSubmission.id == submission_id,
                EvidenceSubmission.project_id == project_id,
            )
        ).first()
        if submission is None or (
            membership.role == ProjectRole.STUDENT and submission.submitted_by_user_id != actor_id
        ):
            raise NotFoundError("Evidence submission not found")
        reviews = session.exec(
            select(EvidenceReview)
            .where(
                EvidenceReview.project_id == project_id,
                EvidenceReview.submission_id == submission_id,
            )
            .order_by(EvidenceReview.created_at, EvidenceReview.id)
        ).all()
        return EvidenceReviewHistoryRead(
            submission_id=submission_id,
            items=[_review_response(review) for review in reviews],
        )
    except Exception as exc:
        session.rollback()
        if is_evidence_database_timeout(exc):
            raise EvidenceUnavailableError(
                "Evidence service is temporarily busy; retry the request"
            ) from None
        raise


def list_pending_evidence_reviews(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    *,
    task_id: UUID | None = None,
    limit: int = 50,
    offset: int = 0,
) -> EvidenceReviewQueuePage:
    if not 1 <= limit <= 100 or offset < 0:
        raise ValueError("Queue pagination is outside the allowed bounds")
    try:
        _project, membership = _review_read_scope(session, project_id, actor_id)
        if membership.role == ProjectRole.STUDENT:
            raise ForbiddenError("Students cannot access the review queue")
        if (
            task_id is not None
            and session.exec(
                select(Task.id).where(Task.id == task_id, Task.project_id == project_id)
            ).first()
            is None
        ):
            raise NotFoundError("Task not found")

        filters = [
            EvidenceSubmission.project_id == project_id,
            EvidenceReview.id.is_(None),
        ]
        if task_id is not None:
            filters.append(EvidenceSubmission.task_id == task_id)
        base = (
            select(
                EvidenceSubmission.id.label("submission_id"),
                EvidenceSubmission.project_id.label("project_id"),
                EvidenceSubmission.task_id.label("task_id"),
                Task.title.label("task_title"),
                EvidenceSubmission.submitted_by_user_id.label("submitted_by_user_id"),
                EvidenceSubmission.explanation.label("explanation"),
                EvidenceSubmission.created_at.label("submitted_at"),
            )
            .join(Task, Task.id == EvidenceSubmission.task_id)
            .outerjoin(EvidenceReview, EvidenceReview.submission_id == EvidenceSubmission.id)
            .where(*filters)
        )
        total = select(func.count().label("total")).select_from(base.subquery()).cte("queue_total")
        page = (
            base.order_by(EvidenceSubmission.created_at, EvidenceSubmission.id)
            .limit(limit)
            .offset(offset)
            .cte("queue_page")
        )
        page_columns = (
            "submission_id",
            "project_id",
            "task_id",
            "task_title",
            "submitted_by_user_id",
            "explanation",
            "submitted_at",
        )
        statement = select(total.c.total, *(page.c[name] for name in page_columns)).select_from(
            total.outerjoin(page, true())
        )
        rows = session.exec(statement).all()
        if not rows:
            return EvidenceReviewQueuePage(items=[], total=0, limit=limit, offset=offset)
        total_count = rows[0][0]
        page_rows = [row[1:] for row in rows if row[1] is not None]
        files_by_submission = _evidence_files_by_submission(session, [row[0] for row in page_rows])
        items = [
            EvidenceReviewQueueItem(
                submission_id=row[0],
                project_id=row[1],
                task_id=row[2],
                task_title=row[3],
                submitted_by_user_id=row[4],
                explanation=row[5],
                submitted_at=row[6],
                files=[
                    EvidenceFileRead(
                        id=file.id,
                        original_filename=file.original_filename,
                        media_type=file.media_type,
                        byte_size=file.byte_size,
                        sha256=file.sha256,
                        scan_status=file.scan_status,
                        created_at=file.created_at,
                    )
                    for file in files_by_submission[row[0]]
                ],
            )
            for row in page_rows
        ]
        return EvidenceReviewQueuePage(items=items, total=total_count, limit=limit, offset=offset)
    except Exception as exc:
        session.rollback()
        if is_evidence_database_timeout(exc):
            raise EvidenceUnavailableError(
                "Evidence service is temporarily busy; retry the request"
            ) from None
        raise


def get_evidence_download(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    submission_id: UUID,
    file_id: UUID,
) -> tuple[EvidenceFile, UUID]:
    _project, membership = _authorized_evidence_scope(session, project_id, actor_id)
    row = session.exec(
        select(EvidenceSubmission, EvidenceFile)
        .join(EvidenceFile, EvidenceFile.submission_id == EvidenceSubmission.id)
        .where(
            EvidenceSubmission.id == submission_id,
            EvidenceSubmission.project_id == project_id,
            EvidenceFile.id == file_id,
        )
    ).first()
    if row is None:
        raise NotFoundError("Evidence file not found")
    submission, evidence_file = row
    if membership.role == ProjectRole.STUDENT and submission.submitted_by_user_id != actor_id:
        raise NotFoundError("Evidence file not found")
    return evidence_file, evidence_file.storage_key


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
        from backend.app.project_emergency import invalidate_designation_for_membership_change

        leader = _require_active_leader(session, project_id, actor_id)
        invalidate_designation_for_membership_change(
            session,
            project_id=project_id,
            membership_id=leader.id,
            actor_user_id=actor_id,
            reason="project_archived",
        )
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
        project = _lock_project(session, project_id, {user_id})
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        user = session.exec(
            select(User).where(User.id == user_id).execution_options(populate_existing=True)
        ).first()
        if (
            user is None
            or not user.is_active
            or user.security_held_at is not None
            or user.anonymized_at is not None
            or user.email_verification_state in {"pending_claim", "manual_review_required"}
        ):
            raise NotFoundError("Active registered user not found")
        current = session.exec(
            select(Membership)
            .where(
                Membership.project_id == project_id,
                Membership.user_id == user_id,
                Membership.left_at.is_(None),
            )
            .with_for_update()
        ).first()
        if current is not None:
            if current.role == ProjectRole.LEADER:
                raise ConflictError(
                    "A structurally current Leader cannot be replaced by member creation"
                )
            if current.user_membership_epoch == user.membership_epoch:
                raise ConflictError("User is already an active project member")
            from backend.app.project_emergency import invalidate_designation_for_membership_change

            invalidate_designation_for_membership_change(
                session,
                project_id=project_id,
                membership_id=current.id,
                actor_user_id=actor_id,
                reason="membership_episode_replaced",
            )
            current.left_at = datetime.now(UTC)
            session.flush()
        membership = Membership(
            project_id=project_id,
            user_id=user_id,
            role=role,
            user_membership_epoch=user.membership_epoch,
        )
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
        project = _lock_project(session, project_id, {user_id})
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        current = _lock_active_membership(session, project_id, user_id)
        if current.role == ProjectRole.LEADER:
            raise ConflictError("The current Leader must use leadership transfer")
        if current.role == role:
            raise ConflictError("Member already has this project role")
        if current.role == ProjectRole.STUDENT and role == ProjectRole.FACULTY_MENTOR:
            _require_no_assigned_tasks(session, project_id, user_id)
        from backend.app.project_emergency import invalidate_designation_for_membership_change

        invalidate_designation_for_membership_change(
            session,
            project_id=project_id,
            membership_id=current.id,
            actor_user_id=actor_id,
            reason="membership_role_changed",
        )
        changed_at = datetime.now(UTC)
        current.left_at = changed_at
        session.flush()
        updated = Membership(
            project_id=project_id,
            user_id=user_id,
            role=role,
            user_membership_epoch=current.user_membership_epoch,
            joined_at=changed_at,
        )
        session.add(updated)
    session.refresh(updated)
    return updated


def remove_project_member(
    session: Session, actor_id: UUID, project_id: UUID, user_id: UUID
) -> None:
    with _atomic(session):
        project = _lock_project(session, project_id, {user_id})
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        current = _lock_active_membership(session, project_id, user_id)
        if current.role == ProjectRole.LEADER:
            raise ConflictError("Leadership must be transferred before the Leader can leave")
        _require_no_assigned_tasks(session, project_id, user_id)
        from backend.app.project_emergency import invalidate_designation_for_membership_change

        invalidate_designation_for_membership_change(
            session,
            project_id=project_id,
            membership_id=current.id,
            actor_user_id=actor_id,
            reason="membership_ended",
        )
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
        project = _lock_project(session, project_id, {successor_user_id})
        current_leader = _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        successor = _lock_active_membership(session, project_id, successor_user_id)
        _require_eligible_assignee(session, project_id, successor_user_id)
        if successor.role == ProjectRole.FACULTY_MENTOR:
            raise ConflictError("Faculty Mentors cannot become project Leaders")
        if successor.role != ProjectRole.STUDENT:
            raise ConflictError("Leadership can only be transferred to an active Student")

        from backend.app.project_emergency import invalidate_designation_for_membership_change

        invalidate_designation_for_membership_change(
            session,
            project_id=project_id,
            membership_id=current_leader.id,
            actor_user_id=actor_id,
            reason="designating_leader_episode_replaced",
        )
        invalidate_designation_for_membership_change(
            session,
            project_id=project_id,
            membership_id=successor.id,
            actor_user_id=actor_id,
            reason="nominee_membership_episode_replaced",
        )

        changed_at = datetime.now(UTC)
        current_leader.left_at = changed_at
        successor.left_at = changed_at
        session.flush()

        new_leader_membership = Membership(
            project_id=project_id,
            user_id=successor_user_id,
            role=ProjectRole.LEADER,
            user_membership_epoch=successor.user_membership_epoch,
            joined_at=changed_at,
        )
        outgoing_leader_membership = Membership(
            project_id=project_id,
            user_id=actor_id,
            role=ProjectRole.STUDENT,
            user_membership_epoch=current_leader.user_membership_epoch,
            joined_at=changed_at,
        )
        session.add_all([new_leader_membership, outgoing_leader_membership])
        session.flush()

    session.refresh(new_leader_membership)
    session.refresh(outgoing_leader_membership)
    return new_leader_membership, outgoing_leader_membership
