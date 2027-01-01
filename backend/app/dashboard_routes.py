"""Read-only dashboard contracts backed by authorized project and organization reads."""

from datetime import date, timedelta
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import case, func, or_, true
from sqlalchemy.orm import aliased
from sqlmodel import Session, select

from backend.app.collaboration_models import TaskRelationship
from backend.app.demonstration import is_demonstration
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.models import (
    Department,
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceSubmission,
    Membership,
    Milestone,
    MilestoneStatus,
    OrganizationDivisionState,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationState,
    Project,
    ProjectRole,
    ProjectType,
    Task,
    TaskStatus,
    Team,
)
from backend.app.organization_services import _authorize, _lock_org
from backend.app.reporting import ProjectTaskSummary, summarize_tasks
from backend.app.services import _project_for_active_member, list_projects_for_user

router = APIRouter(prefix="/api/v1")
ATTENTION_LIMIT = 8
PERSONAL_PROJECT_BUDGET = 100


class AttentionTask(BaseModel):
    id: UUID
    project_id: UUID
    title: str
    status: TaskStatus
    due_date: date | None
    incomplete_prerequisites: bool


class ReviewLink(BaseModel):
    id: UUID
    project_id: UUID
    task_title: str
    decision: EvidenceReviewDecision | None = None


class MilestoneProgress(BaseModel):
    id: UUID
    name: str
    status: MilestoneStatus
    target_date: date | None
    total: int
    completed: int


class WorkDashboard(BaseModel):
    metrics: ProjectTaskSummary
    active: int
    attention: list[AttentionTask]
    pending_count: int | None
    pending: list[ReviewLink]
    feedback: list[ReviewLink]


class PersonalDashboard(WorkDashboard):
    project_count: int


class ProjectDashboard(WorkDashboard):
    id: UUID
    name: str
    project_type: ProjectType
    role: ProjectRole
    archived: bool
    milestones: list[MilestoneProgress]
    milestone_count: int | None


class OrganizationDashboard(BaseModel):
    id: UUID
    name: str
    state: OrganizationState
    role: OrganizationRole
    active_members: int
    suspended_members: int
    active_departments: int
    active_teams: int


def _review_links(session: Session, project_ids: list[UUID], actor_id: UUID, *, feedback: bool):
    query = (
        select(
            EvidenceSubmission.id,
            EvidenceSubmission.project_id,
            Task.title,
            EvidenceReview.decision,
        )
        .join(Task, Task.id == EvidenceSubmission.task_id)
        .outerjoin(EvidenceReview, EvidenceReview.submission_id == EvidenceSubmission.id)
        .where(EvidenceSubmission.project_id.in_(project_ids))
    )
    if feedback:
        query = query.where(
            EvidenceSubmission.submitted_by_user_id == actor_id,
            EvidenceReview.feedback.is_not(None),
        ).order_by(EvidenceReview.created_at.desc(), EvidenceReview.id.desc())
        total = None
    else:
        query = query.where(
            EvidenceReview.id.is_(None), EvidenceSubmission.submitted_by_user_id != actor_id
        ).order_by(EvidenceSubmission.created_at, EvidenceSubmission.id)
        total = session.exec(
            select(func.count()).select_from(query.order_by(None).subquery())
        ).one()
    links = [
        ReviewLink(id=id_, project_id=project, task_title=title, decision=decision)
        for id_, project, title, decision in session.exec(query.limit(ATTENTION_LIMIT)).all()
    ]
    return links, total


def _work(
    session: Session,
    projects: list[Project],
    actor_id: UUID,
    *,
    own: bool,
    review_ids: list[UUID] | None,
) -> WorkDashboard:
    ids = [project.id for project in projects]
    active_ids = [project.id for project in projects if project.archived_at is None]
    metrics = summarize_tasks(session, ids, active_ids, actor_id if own else None)
    scope = Task.assignee_user_id == actor_id if own else true()
    active_scope = (Task.project_id.in_(active_ids), Task.status != TaskStatus.COMPLETED, scope)
    active = session.exec(select(func.count()).select_from(Task).where(*active_scope)).one()
    prerequisite = aliased(Task)
    incomplete = (
        select(1)
        .select_from(TaskRelationship)
        .join(prerequisite, prerequisite.id == TaskRelationship.related_task_id)
        .where(
            TaskRelationship.task_id == Task.id,
            TaskRelationship.project_id == Task.project_id,
            TaskRelationship.kind == "dependency",
            TaskRelationship.ended_at.is_(None),
            prerequisite.status != TaskStatus.COMPLETED,
            prerequisite.assignee_user_id == actor_id if own else true(),
        )
        .exists()
    )
    overdue = Task.due_date < metrics.as_of
    attention = [
        AttentionTask(
            id=id_,
            project_id=project,
            title=title,
            status=status,
            due_date=due,
            incomplete_prerequisites=blocked,
        )
        for id_, project, title, status, due, blocked in session.exec(
            select(Task.id, Task.project_id, Task.title, Task.status, Task.due_date, incomplete)
            .where(
                *active_scope,
                or_(
                    Task.status == TaskStatus.BLOCKED,
                    incomplete,
                    Task.due_date < metrics.as_of + timedelta(days=7),
                ),
            )
            .order_by(
                case(
                    (overdue, 0), (or_(Task.status == TaskStatus.BLOCKED, incomplete), 1), else_=2
                ),
                Task.due_date.asc().nulls_last(),
                Task.id,
            )
            .limit(ATTENTION_LIMIT)
        ).all()
    ]
    demonstration = is_demonstration()
    pending, count = (
        _review_links(session, review_ids or [], actor_id, feedback=False)
        if review_ids is not None and not demonstration
        else ([], None)
    )
    feedback, _ = (
        ([], None) if demonstration else _review_links(session, ids, actor_id, feedback=True)
    )
    return WorkDashboard(
        metrics=metrics,
        active=active,
        attention=attention,
        pending_count=count,
        pending=pending,
        feedback=feedback,
    )


@router.get("/dashboard/personal", response_model=PersonalDashboard)
def personal_dashboard(session: SessionDep, user: CurrentUser) -> PersonalDashboard:
    projects = list_projects_for_user(
        session, user.user_id, candidate_budget=PERSONAL_PROJECT_BUDGET
    )
    membership_ids = list(session.info["authorized_project_memberships"].values())
    reviewer_ids = set(
        session.exec(
            select(Membership.project_id).where(
                Membership.id.in_(membership_ids), Membership.role != ProjectRole.STUDENT
            )
        ).all()
    )
    work = _work(
        session,
        projects,
        user.user_id,
        own=True,
        review_ids=[
            project.id
            for project in projects
            if project.archived_at is None and project.id in reviewer_ids
        ],
    )
    return PersonalDashboard(**work.model_dump(), project_count=len(projects))


@router.get("/projects/{project_id}/dashboard", response_model=ProjectDashboard)
def project_dashboard(project_id: UUID, session: SessionDep, user: CurrentUser) -> ProjectDashboard:
    project, membership = _project_for_active_member(session, project_id, user.user_id)
    own = membership.role == ProjectRole.STUDENT
    work = _work(
        session,
        [project],
        user.user_id,
        own=own,
        review_ids=(None if own else [] if project.archived_at else [project_id]),
    )
    milestones = []
    total = None
    if not own:
        milestone_scope = (Milestone.project_id == project_id, Milestone.archived_at.is_(None))
        total = session.exec(
            select(func.count()).select_from(Milestone).where(*milestone_scope)
        ).one()
        milestones = [
            MilestoneProgress(
                id=id_,
                name=name,
                status=status,
                target_date=target,
                total=count,
                completed=completed,
            )
            for id_, name, status, target, count, completed in session.exec(
                select(
                    Milestone.id,
                    Milestone.name,
                    Milestone.status,
                    Milestone.target_date,
                    func.count(Task.id),
                    func.count(Task.id).filter(Task.status == TaskStatus.COMPLETED),
                )
                .outerjoin(Task, Task.milestone_id == Milestone.id)
                .where(*milestone_scope)
                .group_by(Milestone.id)
                .order_by(Milestone.position, Milestone.id)
                .limit(ATTENTION_LIMIT)
            ).all()
        ]
    return ProjectDashboard(
        **work.model_dump(),
        id=project.id,
        name=project.name,
        project_type=project.project_type,
        role=membership.role,
        archived=project.archived_at is not None,
        milestones=milestones,
        milestone_count=total,
    )


@router.get("/organizations/{organization_id}/dashboard", response_model=OrganizationDashboard)
def organization_dashboard(
    organization_id: UUID, session: SessionDep, user: CurrentUser
) -> OrganizationDashboard:
    org = _lock_org(session, organization_id)
    _, _, episode = _authorize(session, org, user)
    count = func.count()
    active, suspended = session.exec(
        select(
            count.filter(OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE),
            count.filter(
                OrganizationMembershipEpisode.state == OrganizationMembershipState.SUSPENDED
            ),
        )
        .select_from(OrganizationMembershipEpisode)
        .join(
            OrganizationMembership,
            OrganizationMembership.id == OrganizationMembershipEpisode.membership_id,
        )
        .where(
            OrganizationMembershipEpisode.organization_id == org.id,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
        )
    ).one()
    departments = session.exec(
        select(count)
        .select_from(Department)
        .where(
            Department.organization_id == org.id,
            Department.state == OrganizationDivisionState.ACTIVE,
        )
    ).one()
    teams = session.exec(
        select(count)
        .select_from(Team)
        .where(Team.organization_id == org.id, Team.state == OrganizationDivisionState.ACTIVE)
    ).one()
    return OrganizationDashboard(
        id=org.id,
        name=org.name,
        state=org.state,
        role=episode.role,
        active_members=active,
        suspended_members=suspended,
        active_departments=departments,
        active_teams=teams,
    )
