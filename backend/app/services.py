from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from itertools import batched
from uuid import UUID, uuid4

from sqlalchemy import exists, func, or_, text, true
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import undefer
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
from backend.app.demonstration import require_full_deployment
from backend.app.evidence_db import configure_evidence_transaction, is_evidence_database_timeout
from backend.app.models import (
    Department,
    EvidenceFile,
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceSubmission,
    EvidenceSubmissionStatus,
    Membership,
    Milestone,
    MilestoneStatus,
    Organization,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationState,
    Project,
    ProjectRole,
    Task,
    TaskActivity,
    TaskActivityType,
    TaskPriority,
    TaskStatus,
    Team,
    User,
)
from backend.app.project_access import (
    current_project_membership_provenance,
    is_organization_project,
    lock_current_organization_membership,
    lock_current_organization_membership_for_org,
    lock_project_organization,
    organization_projects_supported,
    project_membership_matches_tenant,
    project_membership_tenant_current,
    structural_organization_owner_id,
)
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


def _database_now(session: Session) -> datetime:
    """Capture authoritative PostgreSQL time after the service's lock boundary."""
    return session.execute(text("SELECT clock_timestamp()")).scalar_one()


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
    actor_id: UUID | None = None,
    *,
    grant_recipient_id: UUID | None = None,
    require_actor_membership: bool = False,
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
    linked = is_organization_project(session, project)
    organization = lock_project_organization(session, project)
    if linked and organization is None:
        raise NotFoundError("Project not found")
    extras = set(extra_account_ids or ())
    if actor_id is not None:
        extras.add(actor_id)
    if task_id is not None:
        assigned_user_id = session.exec(
            select(Task.assignee_user_id).where(Task.project_id == project_id, Task.id == task_id)
        ).first()
        if assigned_user_id is not None:
            extras.add(assigned_user_id)
    # A grant recipient needs account and tenant locks in the same order as
    # everyone else. Only add_project_member inspects their old grant, after
    # authorizing the leader. Actor and assignee checks always use extras.
    accounts = extras | ({grant_recipient_id} if grant_recipient_id is not None else set())
    owner_id = structural_organization_owner_id(session, organization.id) if organization else None
    locked_accounts, leader_membership = _lock_project_authority_accounts(
        session, project_id, accounts | ({owner_id} if owner_id is not None else set())
    )
    if not linked and require_actor_membership:
        if actor_id is None:
            raise NotFoundError("Project not found")
        _account_authz(session, actor_id)
        _lock_active_member(session, project_id, actor_id)
    if linked:
        if actor_id is None:
            raise NotFoundError("Project not found")
        actor = _account_authz(session, actor_id)
        tenant_users = set(accounts)
        if leader_membership is not None:
            tenant_users.add(leader_membership.user_id)
        tenant = {}
        for user_id in sorted(tenant_users, key=str):
            tenant[user_id] = lock_current_organization_membership(session, project, user_id)
        if any(tenant[user_id] is None for user_id in accounts):
            raise NotFoundError("Project not found")
        for user_id in sorted(extras, key=str):
            current = session.exec(
                select(Membership)
                .where(
                    Membership.project_id == project_id,
                    Membership.user_id == user_id,
                    Membership.left_at.is_(None),
                )
                .execution_options(populate_existing=True)
                .with_for_update(read=True)
            ).first()
            if user_id == actor_id and (
                current is None or current.user_membership_epoch != actor.membership_epoch
            ):
                raise NotFoundError("Project not found")
            if current is not None and not project_membership_tenant_current(
                session, project, user_id, current, tenant[user_id]
            ):
                raise NotFoundError("Project not found")
        actor_tenant = tenant[actor_id]
        owner = locked_accounts.get(owner_id) if owner_id is not None else None
        if (
            actor_tenant is not None
            and actor_tenant[1].role == OrganizationRole.ADMIN
            and (owner is None or owner.security_held_at is not None)
        ):
            raise ForbiddenError("Organization is limited to containment operations")
        if leader_membership is not None and (
            tenant.get(leader_membership.user_id) is None
            or not project_membership_tenant_current(
                session,
                project,
                leader_membership.user_id,
                leader_membership,
                tenant[leader_membership.user_id],
            )
        ):
            raise ConflictError("Project governance is temporarily frozen")
    if leader_membership is not None:
        leader = locked_accounts.get(leader_membership.user_id)
        if (
            leader is None
            or not leader.is_active
            or leader.security_held_at is not None
            or leader.anonymized_at is not None
            or str(leader.email_verification_state) in {"pending_claim", "manual_review_required"}
            or leader_membership.user_membership_epoch != leader.membership_epoch
        ):
            raise ConflictError("Project governance is temporarily frozen")
    return project


def _account_authz(session: Session, user_id: UUID) -> User:
    principal = current_principal(session)
    if principal is not None and principal.user_id != user_id:
        raise NotFoundError("Project not found")
    try:
        return require_account_eligible(session, user_id, principal=principal)
    except AccountAuthorizationFailure as exc:
        if exc.authentication:
            raise UnauthorizedError("Invalid or expired access token") from None
        raise NotFoundError("Project not found") from None


def _organization_project_audit(
    session: Session,
    project: Project,
    actor_id: UUID,
    event_type: OrganizationAuditType,
    *,
    target_user_id: UUID | None = None,
    metadata: dict[str, object] | None = None,
) -> None:
    """Append bounded organization audit in the current project transaction."""
    if not is_organization_project(session, project):
        return
    actor_current = lock_current_organization_membership(session, project, actor_id)
    if actor_current is None:
        raise NotFoundError("Project not found")
    target_current = (
        lock_current_organization_membership(session, project, target_user_id)
        if target_user_id is not None
        else None
    )
    if target_user_id is not None and target_current is None:
        raise NotFoundError("Project not found")
    _organization, actor_episode = actor_current
    target_episode = target_current[1] if target_current is not None else None
    occurred_at = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    session.add(
        OrganizationAuditEvent(
            organization_id=project.organization_id,
            actor_kind="member",
            actor_user_id=actor_id,
            actor_membership_episode_id=actor_episode.id,
            actor_generation=actor_episode.generation,
            event_type=event_type,
            target_user_id=target_episode.user_id if target_episode else None,
            target_membership_episode_id=target_episode.id if target_episode else None,
            target_generation=target_episode.generation if target_episode else None,
            correlation_id=uuid4(),
            occurred_at=occurred_at,
            event_metadata=metadata or {},
        )
    )


def _lock_project_authority_accounts(
    session: Session, project_id: UUID, extra_account_ids: set[UUID] | None = None
) -> tuple[dict[UUID, User], Membership | None]:
    leader_membership = current_leader_membership(session, project_id)
    principal = current_principal(session)
    account_ids = set(extra_account_ids or ())
    if principal is not None:
        account_ids.add(principal.user_id)
    if leader_membership is not None:
        account_ids.add(leader_membership.user_id)
    accounts = lock_accounts(session, account_ids)
    if principal is not None:
        _account_authz(session, principal.user_id)
    return accounts, leader_membership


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
    linked = is_organization_project(session, project)
    organization = lock_project_organization(session, project, allow_archived=True)
    if linked and organization is None:
        raise NotFoundError("Project not found")
    locked_accounts = lock_accounts(session, {actor_id, *(extra_account_ids or set())})
    actor = _account_authz(session, actor_id)
    tenant_context = {}
    if linked:
        for user_id in sorted({actor_id, *(extra_account_ids or set())}, key=str):
            tenant_context[user_id] = lock_current_organization_membership(
                session, project, user_id
            )
        if any(current is None for current in tenant_context.values()):
            raise NotFoundError("Project not found")
    tenant = tenant_context.get(actor_id) if linked else None
    if linked and tenant is None:
        raise NotFoundError("Project not found")
    memberships = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id.in_({actor_id, *(extra_account_ids or set())}),
            Membership.left_at.is_(None),
        )
        .order_by(Membership.user_id, Membership.id)
        .with_for_update(read=True)
    ).all()
    membership_by_user = {row.user_id: row for row in memberships}
    membership = membership_by_user.get(actor_id)
    if (
        membership is None
        or membership.user_membership_epoch != actor.membership_epoch
        or not project_membership_tenant_current(session, project, actor_id, membership, tenant)
    ):
        raise NotFoundError("Project not found")
    if linked:
        for user_id in sorted(set(extra_account_ids or ()) - {actor_id}, key=str):
            extra_membership = membership_by_user.get(user_id)
            if extra_membership is not None and (
                extra_membership.user_membership_epoch != locked_accounts[user_id].membership_epoch
                or not project_membership_tenant_current(
                    session, project, user_id, extra_membership, tenant_context[user_id]
                )
            ):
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
    project = session.exec(
        select(Project).where(Project.id == project_id).execution_options(populate_existing=True)
    ).first()
    if project is None or not project_membership_tenant_current(
        session, project, user_id, membership
    ):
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
    project = session.exec(
        select(Project).where(Project.id == project_id).execution_options(populate_existing=True)
    ).first()
    if project is None or not project_membership_tenant_current(
        session, project, user_id, membership
    ):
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


def _notification_schema_revision(session: Session) -> str | None:
    return session.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()


def _add_task_activity(
    session: Session,
    task: Task,
    actor_id: UUID,
    event_type: TaskActivityType,
    old_values: dict[str, object],
    new_values: dict[str, object],
    *,
    notify: bool = False,
) -> None:
    activity = TaskActivity(
        task_id=task.id,
        actor_user_id=actor_id,
        event_type=event_type,
        old_values=old_values,
        new_values=new_values,
    )
    session.add(activity)
    if event_type == TaskActivityType.STATUS_CHANGED:
        from backend.app.notification_catalogue import record_event
        from backend.app.notification_models import NotificationKind

        record_event(
            session,
            NotificationKind.WATCHED_TASK_STATUS,
            actor_id,
            project_id=task.project_id,
            task_id=task.id,
            activity_id=activity.id,
            fanout_pending=True,
        )
    if (
        notify
        and event_type in {TaskActivityType.CREATED, TaskActivityType.ASSIGNEE_CHANGED}
        and task.assignee_user_id != actor_id
        and task.assignee_user_id is not None
        and _notification_schema_revision(session)
        in {
            "0022_notification_jobs",
            "0023_milestone_status_history",
            "0024_notification_catalogue",
            "0025_notification_fanout_retry",
            "0026_deadline_reminders",
            "0027_github_connections",
            "0028_github_authorization",
            "0029_github_webhooks",
            "0030_github_development",
            "0031_invitation_outbox",
        }
    ):
        from backend.app.notifications import project_assignment_event

        session.flush()
        project_assignment_event(session, task.project_id, activity.id, actor_id, enqueue=True)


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
    project = session.exec(
        select(Project).where(Project.id == project_id).execution_options(populate_existing=True)
    ).first()
    if project is None or not project_membership_tenant_current(
        session, project, user_id, membership
    ):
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
    require_full_deployment()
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
        from backend.app.smtp_delivery import issuance_available

        if not issuance_available(
            session, settings, purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
        ):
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
    bound = current_principal(session)
    principal = actor if isinstance(actor, AuthenticatedPrincipal) else bound
    if bound is not None and (bound.user_id != actor_id or bound != principal):
        if data.organization_id is not None:
            raise NotFoundError("Organization not found")
        raise UnauthorizedError("Invalid or expired access token")
    phase6_schema = organization_projects_supported(session)
    if (
        data.organization_id is not None
        or data.department_id is not None
        or data.team_id is not None
    ) and not phase6_schema:
        raise NotFoundError("Organization project not found")
    organization = None
    organization_episode = None
    if data.organization_id is not None:
        settings = get_settings()
        apply_request_deadlines(
            session,
            lock_ms=settings.evidence_db_lock_timeout_ms,
            statement_ms=settings.evidence_db_statement_timeout_ms,
        )
        organization = session.exec(
            select(Organization)
            .where(Organization.id == data.organization_id)
            .execution_options(populate_existing=True)
            .with_for_update()
        ).first()
        if organization is None or organization.state != OrganizationState.ACTIVE:
            raise NotFoundError("Organization not found")
        # The organization lock stabilizes structural ownership. Lock the
        # owner and creator accounts together so a hold cannot race onboarding.
        owner_id = session.exec(
            select(OrganizationMembership.user_id)
            .join(
                OrganizationMembershipEpisode,
                OrganizationMembershipEpisode.membership_id == OrganizationMembership.id,
            )
            .where(
                OrganizationMembership.organization_id == organization.id,
                OrganizationMembershipEpisode.role == OrganizationRole.OWNER,
                OrganizationMembershipEpisode.generation
                == OrganizationMembership.authorization_generation,
                OrganizationMembershipEpisode.state.in_(
                    [OrganizationMembershipState.ACTIVE, OrganizationMembershipState.SUSPENDED]
                ),
            )
        ).one_or_none()
        if owner_id is None:
            raise NotFoundError("Organization not found")
        locked = lock_accounts(session, {actor_id, owner_id})
        owner = locked.get(owner_id)
        if owner is None or owner.security_held_at is not None:
            raise NotFoundError("Organization not found")
        try:
            account = require_account_eligible(session, actor_id, principal=principal)
        except AccountAuthorizationFailure:
            raise NotFoundError("Organization not found") from None
        if account.email_verification_state != "verified":
            raise ForbiddenError("Verified email is required")
        org_current = lock_current_organization_membership_for_org(
            session, organization.id, actor_id
        )
        if org_current is None or org_current[1].role not in {
            OrganizationRole.OWNER,
            OrganizationRole.ADMIN,
        }:
            raise NotFoundError("Organization not found")
        organization_episode = org_current[1]
        if data.department_id is not None:
            department = session.exec(
                select(Department).where(
                    Department.id == data.department_id,
                    Department.organization_id == organization.id,
                    Department.state == "active",
                )
            ).first()
            if department is None:
                raise NotFoundError("Organization division not found")
        if data.team_id is not None:
            team = session.exec(
                select(Team).where(
                    Team.id == data.team_id,
                    Team.organization_id == organization.id,
                    Team.state == "active",
                )
            ).first()
            if team is None:
                raise NotFoundError("Organization division not found")
            if (
                data.department_id is not None
                and team.department_id is not None
                and team.department_id != data.department_id
            ):
                raise ConflictError("Project division associations do not match")
    else:
        account = _account_authz(session, actor_id)
        if principal is not None and principal.auth_version != account.auth_version:
            raise UnauthorizedError("Invalid or expired access token")
    project_values = dict(
        name=data.name,
        description=data.description,
        created_by_user_id=account.id,
        organization_id=data.organization_id,
        project_type=data.project_type,
    )
    if phase6_schema:
        project_values.update(department_id=data.department_id, team_id=data.team_id)
    project = Project(**project_values)
    try:
        now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        project.created_at = now
        session.add(project)
        session.flush()
        membership_values = dict(
            project_id=project.id,
            user_id=account.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=account.membership_epoch,
            joined_at=now,
        )
        if phase6_schema:
            membership_values.update(
                organization_id=organization.id if organization else None,
                organization_membership_id=org_current[0].id if organization is not None else None,
                organization_authorization_generation=(
                    org_current[0].authorization_generation if organization is not None else None
                ),
            )
        membership = Membership(**membership_values)
        session.add(membership)
        if organization is not None and organization_episode is not None:
            session.add(
                OrganizationAuditEvent(
                    organization_id=organization.id,
                    actor_kind="member",
                    actor_user_id=account.id,
                    actor_membership_episode_id=organization_episode.id,
                    actor_generation=organization_episode.generation,
                    event_type=OrganizationAuditType.PROJECT_CREATED,
                    target_user_id=None,
                    target_membership_episode_id=None,
                    target_generation=None,
                    correlation_id=uuid4(),
                    occurred_at=now,
                    event_metadata={
                        "project_id": str(project.id),
                        "project_type": str(data.project_type),
                    },
                )
            )
        session.commit()
    except Exception:
        session.rollback()
        raise
    session.refresh(project)
    session.refresh(membership)
    return project, membership


def list_projects_for_user(
    session: Session, user_id: UUID, *, candidate_budget: int | None = None
) -> list[Project]:
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    tenant_supported = organization_projects_supported(session)
    candidate_statement = select(Project.id).join(Membership, Membership.project_id == Project.id)
    if tenant_supported:
        current_tenant = exists(
            select(1)
            .select_from(Organization)
            .join(
                OrganizationMembership,
                OrganizationMembership.organization_id == Organization.id,
            )
            .join(
                OrganizationMembershipEpisode,
                OrganizationMembershipEpisode.membership_id == OrganizationMembership.id,
            )
            .where(
                Organization.id == Project.organization_id,
                Organization.state.in_([OrganizationState.ACTIVE, OrganizationState.ARCHIVED]),
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.id == Membership.organization_membership_id,
                OrganizationMembership.authorization_generation
                == Membership.organization_authorization_generation,
                OrganizationMembershipEpisode.generation
                == Membership.organization_authorization_generation,
                OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
                Membership.organization_id == Project.organization_id,
            )
        )
        candidate_statement = candidate_statement.where(
            or_(Project.organization_id.is_(None), current_tenant)
        )
    candidate_statement = candidate_statement.where(
        Membership.user_id == user_id,
        Membership.left_at.is_(None),
        Membership.user_membership_epoch
        == select(User.membership_epoch).where(User.id == user_id).scalar_subquery(),
    )
    if candidate_budget is not None:
        candidate_statement = candidate_statement.limit(candidate_budget + 1)
    candidate_ids = list(session.exec(candidate_statement.order_by(Project.id)).all())
    if candidate_budget is not None and len(candidate_ids) > candidate_budget:
        _account_authz(session, user_id)
        raise ConflictError("Personal reporting scope exceeds the project budget")
    projects: dict[UUID, Project] = {}
    locked_projects = (
        select(Project).execution_options(populate_existing=True).with_for_update(read=True)
    )
    if tenant_supported and candidate_budget is None:
        locked_projects = locked_projects.options(
            undefer(Project.department_id), undefer(Project.team_id)
        )
    # Bound each ordered lock statement without truncating the project register.
    for project_ids in batched(sorted(set(candidate_ids)), 100):
        rows = session.exec(locked_projects.where(Project.id.in_(project_ids)).order_by(Project.id))
        projects.update((project.id, project) for project in rows)
    if tenant_supported:
        organization_ids = sorted(
            {project.organization_id for project in projects.values() if project.organization_id},
            key=str,
        )
        organizations = (
            session.exec(
                select(Organization)
                .where(Organization.id.in_(organization_ids))
                .order_by(Organization.id)
                .execution_options(populate_existing=True)
                .with_for_update(read=True)
            ).all()
            if organization_ids
            else []
        )
        active_organization_ids = {
            org.id
            for org in organizations
            if org.state in {OrganizationState.ACTIVE, OrganizationState.ARCHIVED}
        }
        projects = {
            project_id: project
            for project_id, project in projects.items()
            if project.organization_id is None or project.organization_id in active_organization_ids
        }
    actor = _account_authz(session, user_id)
    tenant_context: dict[UUID, object] = {}
    for organization_id in sorted(
        {project.organization_id for project in projects.values() if project.organization_id},
        key=str,
    ):
        tenant_context[organization_id] = lock_current_organization_membership_for_org(
            session, organization_id, user_id
        )
    membership_query = (
        select(Membership)
        .where(
            Membership.user_id == user_id,
            Membership.project_id.in_(projects),
            Membership.left_at.is_(None),
        )
        .order_by(Membership.project_id, Membership.id)
        .with_for_update(read=True)
    )
    if tenant_supported:
        # These columns are deferred on the model for older supported schemas.
        membership_query = membership_query.options(
            undefer(Membership.organization_id),
            undefer(Membership.organization_membership_id),
            undefer(Membership.organization_authorization_generation),
        )
    memberships = session.exec(membership_query).all() if projects else []
    authorized: dict[UUID, UUID] = {}
    by_project = {membership.project_id: membership for membership in memberships}
    for project_id, project in projects.items():
        membership = by_project.get(project_id)
        if membership is None or membership.user_membership_epoch != actor.membership_epoch:
            continue
        tenant = tenant_context.get(project.organization_id) if project.organization_id else None
        if project_membership_matches_tenant(project, membership, tenant_supported, tenant):
            authorized[project_id] = membership.id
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
    linked = is_organization_project(session, project)
    organization = lock_project_organization(session, project, allow_archived=True)
    if linked and organization is None:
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
    if principal is not None and principal.user_id != actor_id:
        raise NotFoundError("Project not found")
    try:
        actor = require_account_eligible(session, actor_id, principal=principal)
    except AccountAuthorizationFailure:
        raise UnauthorizedError("Invalid or expired access token") from None
    tenant = {}
    if linked:
        for user_id in sorted(set(user_ids), key=str):
            tenant[user_id] = lock_current_organization_membership(session, project, user_id)
        if tenant.get(actor_id) is None:
            raise NotFoundError("Project not found")
    rows = session.exec(
        select(Membership)
        .where(Membership.project_id == project_id, Membership.left_at.is_(None))
        .order_by(Membership.user_id, Membership.id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).all()
    actor_membership = next((row for row in rows if row.user_id == actor_id), None)
    if (
        actor_membership is None
        or actor_membership.user_membership_epoch != actor.membership_epoch
        or not project_membership_tenant_current(
            session, project, actor_id, actor_membership, tenant.get(actor_id)
        )
    ):
        raise NotFoundError("Project not found")
    return [
        (membership, accounts[membership.user_id])
        for membership in rows
        if membership.user_id in accounts
        and accounts[membership.user_id].is_active
        and accounts[membership.user_id].security_held_at is None
        and accounts[membership.user_id].anonymized_at is None
        and str(accounts[membership.user_id].email_verification_state)
        not in {"pending_claim", "manual_review_required"}
        and membership.user_membership_epoch == accounts[membership.user_id].membership_epoch
        and project_membership_tenant_current(
            session,
            project,
            membership.user_id,
            membership,
            tenant.get(membership.user_id),
        )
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
        project = _lock_project(session, project_id, actor_id=actor_id)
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
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "milestone", "resource_state": "created"},
        )
        response = _milestone_response(milestone)
    return response


def _record_milestone_transition(
    session: Session, milestone: Milestone, previous: MilestoneStatus, actor_id: UUID
) -> None:
    if milestone.status == previous:
        return
    if _notification_schema_revision(session) not in {
        "0023_milestone_status_history",
        "0024_notification_catalogue",
        "0025_notification_fanout_retry",
        "0026_deadline_reminders",
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }:
        return
    from backend.app.notification_models import MilestoneStatusTransition

    transition = MilestoneStatusTransition(
        project_id=milestone.project_id,
        milestone_id=milestone.id,
        actor_user_id=actor_id,
        previous_status=previous,
        new_status=milestone.status,
        occurred_at=milestone.updated_at,
    )
    session.add(transition)
    if milestone.status == MilestoneStatus.COMPLETED:
        from backend.app.notification_catalogue import record_event
        from backend.app.notification_models import NotificationKind

        record_event(
            session,
            NotificationKind.MILESTONE_COMPLETED,
            actor_id,
            project_id=milestone.project_id,
            milestone_transition_id=transition.id,
            fanout_pending=True,
        )


def update_milestone(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    milestone_id: UUID,
    data: MilestoneUpdate,
) -> MilestoneRead:
    with _atomic(session):
        project = _lock_project(session, project_id, actor_id=actor_id)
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
        previous = milestone.status
        for field, value in changes.items():
            setattr(milestone, field, value)
        milestone.updated_at = _database_now(session)
        _record_milestone_transition(session, milestone, previous, actor_id)
        session.flush()
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "milestone", "resource_state": "updated"},
        )
        response = _milestone_response(milestone)
    return response


def archive_milestone(
    session: Session, actor_id: UUID, project_id: UUID, milestone_id: UUID
) -> MilestoneRead:
    with _atomic(session):
        project = _lock_project(session, project_id, actor_id=actor_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        milestone = _lock_milestone(session, project_id, milestone_id)
        if milestone.archived_at is not None:
            raise ConflictError("Milestone is already archived")
        archived_at = _database_now(session)
        milestone.archived_at = archived_at
        milestone.updated_at = archived_at
        session.flush()
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "milestone", "resource_state": "archived"},
        )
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


def _create_task_locked(
    session: Session, project: Project, actor_id: UUID, data: TaskCreate, *, notify: bool = False
) -> Task:
    project_id = project.id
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
        notify=notify,
    )
    session.flush()
    _organization_project_audit(
        session,
        project,
        actor_id,
        OrganizationAuditType.PROJECT_CHANGED,
        target_user_id=data.assignee_user_id,
        metadata={"resource_kind": "task", "resource_state": "created"},
    )
    return task


def create_task(session: Session, actor_id: UUID, project_id: UUID, data: TaskCreate) -> TaskRead:
    with _atomic(session):
        project = _lock_project(session, project_id, {data.assignee_user_id}, actor_id=actor_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        _require_eligible_assignee(session, project_id, data.assignee_user_id)
        response = _task_response(
            _create_task_locked(session, project, actor_id, data, notify=True)
        )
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
            actor_id=actor_id,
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
        transition_time = _database_now(session)

        auto_reopened_milestone: Milestone | None = None
        if (
            old_status == TaskStatus.COMPLETED
            and requested_status == TaskStatus.IN_PROGRESS
            and final_milestone_id == current_milestone_id
            and target_milestone is not None
            and target_milestone.status == MilestoneStatus.COMPLETED
        ):
            target_milestone.status = MilestoneStatus.IN_PROGRESS
            target_milestone.updated_at = transition_time
            _record_milestone_transition(
                session, target_milestone, MilestoneStatus.COMPLETED, actor_id
            )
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
            task.completed_at = transition_time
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
            task.updated_at = transition_time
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
                    notify=True,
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
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            target_user_id=task.assignee_user_id,
            metadata={"resource_kind": "task", "resource_state": "updated"},
        )
        response = _task_response(task)
    return response


def authorize_evidence_submission(
    session: Session, actor_id: UUID, project_id: UUID, task_id: UUID
) -> None:
    """Cheap authorization gate run before multipart data is parsed or staged."""
    require_full_deployment()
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
    require_full_deployment()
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
        project = _lock_project(session, project_id, task_id=task_id, actor_id=actor_id)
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
        from backend.app.notification_catalogue import record_event
        from backend.app.notification_models import NotificationKind

        record_event(
            session,
            NotificationKind.EVIDENCE_SUBMITTED,
            actor_id,
            project_id=project_id,
            submission_id=submission.id,
            fanout_pending=True,
        )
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
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            target_user_id=actor_id,
            metadata={"resource_kind": "evidence", "resource_state": "submitted"},
        )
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
        or (
            principal is not None
            and (principal.user_id != actor_id or principal.auth_version != account.auth_version)
        )
    ):
        raise UnauthorizedError("An active account is required")
    return account


def _review_read_scope(
    session: Session, project_id: UUID, actor_id: UUID
) -> tuple[Project, Membership]:
    """Use the same tenant-aware boundary for review reads and queue access."""
    configure_evidence_transaction(session)
    return _project_for_active_member(session, project_id, actor_id)


def list_evidence_submissions(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor_id: UUID,
    *,
    limit: int,
    offset: int,
) -> EvidenceSubmissionPage:
    require_full_deployment()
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
    require_full_deployment()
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
    require_full_deployment()
    try:
        configure_evidence_transaction(session)
        _active_review_actor(session, actor_id)
        project = _lock_project(session, project_id, {actor_id}, actor_id=actor_id)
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
        from backend.app.notification_catalogue import record_event
        from backend.app.notification_models import NotificationKind

        record_event(
            session,
            NotificationKind("evidence_" + review.decision),
            actor_id,
            project_id=project_id,
            review_id=review.id,
            fanout_pending=True,
        )
        session.flush()
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "evidence_review", "resource_state": "created"},
        )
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
    require_full_deployment()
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
    require_full_deployment()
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
    require_full_deployment()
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
        project = _lock_project(session, project_id, actor_id=actor_id)
        leader_membership = _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        leader_membership_id = leader_membership.id
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(project, field, value)
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "project", "resource_state": "updated"},
        )
    session.refresh(project)
    return project, leader_membership_id


def archive_project(session: Session, actor_id: UUID, project_id: UUID) -> Project:
    with _atomic(session):
        project = _lock_project(session, project_id, actor_id=actor_id)
        _require_active_leader(session, project_id, actor_id)
        _require_writable(project)
        project.archived_at = _database_now(session)
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "project", "resource_state": "archived"},
        )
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


def _obsolete_recipient_grant(
    grant: Membership,
    project: Project,
    actor_id: UUID,
    recipient_id: UUID,
    identity: OrganizationMembership,
    episode: OrganizationMembershipEpisode,
) -> bool:
    """Recognize replaceable history only. Never use this to authorize project access."""
    generation = grant.organization_authorization_generation
    return (
        actor_id != recipient_id
        and grant.project_id == project.id
        and grant.user_id == identity.user_id == episode.user_id == recipient_id
        and project.organization_id is not None
        and grant.organization_id == project.organization_id == identity.organization_id
        and episode.organization_id == project.organization_id
        and grant.organization_membership_id == identity.id == episode.membership_id
        and episode.state == OrganizationMembershipState.ACTIVE
        and generation is not None
        and 0 < generation < identity.authorization_generation == episode.generation
        and grant.role != ProjectRole.LEADER
        and grant.left_at is None
    )


def add_project_member(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    user_id: UUID,
    role: ProjectRole,
    *,
    notify: bool = False,
) -> Membership:
    if role == ProjectRole.LEADER:
        raise ConflictError("A Leader can only be appointed through leadership transfer")
    with _atomic(session):
        project = _lock_project(session, project_id, actor_id=actor_id, grant_recipient_id=user_id)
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
            .execution_options(populate_existing=True)
        ).first()
        if current is not None:
            if current.role == ProjectRole.LEADER:
                raise ConflictError(
                    "A structurally current Leader cannot be replaced by member creation"
                )
            current_tenant = project_membership_tenant_current(session, project, user_id, current)
            if not current_tenant:
                tenant = lock_current_organization_membership(session, project, user_id)
                if tenant is None or not _obsolete_recipient_grant(
                    current, project, actor_id, user_id, *tenant
                ):
                    raise NotFoundError("Project not found")
            if current.user_membership_epoch == user.membership_epoch and current_tenant:
                raise ConflictError("User is already an active project member")
            from backend.app.project_emergency import invalidate_designation_for_membership_change

            invalidate_designation_for_membership_change(
                session,
                project_id=project_id,
                membership_id=current.id,
                actor_user_id=actor_id,
                reason="membership_episode_replaced",
            )
            current.left_at = _database_now(session)
            session.flush()
        membership = Membership(
            project_id=project_id,
            user_id=user_id,
            role=role,
            user_membership_epoch=user.membership_epoch,
            **current_project_membership_provenance(session, project, user_id),
        )
        if project.organization_id is not None and membership.organization_membership_id is None:
            raise NotFoundError("Project not found")
        session.add(membership)
        if notify:
            from backend.app.notification_catalogue import enqueue_member_notice
            from backend.app.notification_models import NotificationKind

            enqueue_member_notice(
                session, NotificationKind.PROJECT_MEMBER_ADDED, actor_id, membership
            )
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_MEMBER_CHANGED,
            target_user_id=user_id,
            metadata={"project_role": role.value},
        )
    session.refresh(membership)
    return membership


def change_member_role(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    user_id: UUID,
    role: ProjectRole,
    *,
    notify: bool = False,
) -> Membership:
    if role == ProjectRole.LEADER:
        raise ConflictError("Leadership can only be changed through leadership transfer")
    with _atomic(session):
        project = _lock_project(session, project_id, {user_id}, actor_id=actor_id)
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
        changed_at = _database_now(session)
        current.left_at = changed_at
        session.flush()
        updated = Membership(
            project_id=project_id,
            user_id=user_id,
            role=role,
            user_membership_epoch=current.user_membership_epoch,
            joined_at=changed_at,
            **current_project_membership_provenance(session, project, user_id),
        )
        session.add(updated)
        if notify:
            from backend.app.notification_catalogue import enqueue_member_notice
            from backend.app.notification_models import NotificationKind

            enqueue_member_notice(session, NotificationKind.PROJECT_ROLE_CHANGED, actor_id, updated)
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_MEMBER_CHANGED,
            target_user_id=user_id,
            metadata={"project_role": role.value},
        )
    session.refresh(updated)
    return updated


def remove_project_member(
    session: Session, actor_id: UUID, project_id: UUID, user_id: UUID
) -> None:
    with _atomic(session):
        project = _lock_project(session, project_id, {user_id}, actor_id=actor_id)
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
        current.left_at = _database_now(session)
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_MEMBER_CHANGED,
            target_user_id=user_id,
            metadata={"resource_state": "removed"},
        )


def transfer_project_leadership(
    session: Session,
    actor_id: UUID,
    project_id: UUID,
    successor_user_id: UUID,
    *,
    notify: bool = False,
) -> tuple[Membership, Membership]:
    if actor_id == successor_user_id:
        raise ConflictError("The current Leader is already the project Leader")
    with _atomic(session):
        project = _lock_project(session, project_id, {successor_user_id}, actor_id=actor_id)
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

        changed_at = _database_now(session)
        current_leader.left_at = changed_at
        successor.left_at = changed_at
        session.flush()

        new_leader_membership = Membership(
            project_id=project_id,
            user_id=successor_user_id,
            role=ProjectRole.LEADER,
            user_membership_epoch=successor.user_membership_epoch,
            joined_at=changed_at,
            **current_project_membership_provenance(session, project, successor_user_id),
        )
        outgoing_leader_membership = Membership(
            project_id=project_id,
            user_id=actor_id,
            role=ProjectRole.STUDENT,
            user_membership_epoch=current_leader.user_membership_epoch,
            joined_at=changed_at,
            **current_project_membership_provenance(session, project, actor_id),
        )
        session.add_all([new_leader_membership, outgoing_leader_membership])
        session.flush()
        if notify:
            from backend.app.notification_catalogue import enqueue_member_notice
            from backend.app.notification_models import NotificationKind

            enqueue_member_notice(
                session, NotificationKind.PROJECT_ROLE_CHANGED, actor_id, new_leader_membership
            )
        _organization_project_audit(
            session,
            project,
            actor_id,
            OrganizationAuditType.PROJECT_LEADERSHIP_TRANSFERRED,
            target_user_id=successor_user_id,
            metadata={"project_role": ProjectRole.LEADER.value},
        )

    session.refresh(new_leader_membership)
    session.refresh(outgoing_leader_membership)
    return new_leader_membership, outgoing_leader_membership
