"""Internal, project-scoped reporting queries."""

from dataclasses import dataclass
from datetime import date, timedelta
from uuid import UUID

from sqlalchemy import Date, cast, func, true
from sqlmodel import Session, select

from backend.app.models import ProjectRole, Task, TaskStatus
from backend.app.services import _project_for_active_member


@dataclass(frozen=True)
class ProjectTaskSummary:
    as_of: date
    total: int
    todo: int
    in_progress: int
    blocked: int
    completed: int
    overdue: int
    upcoming: int


def project_task_summary(session: Session, project_id: UUID, actor_id: UUID) -> ProjectTaskSummary:
    """Aggregate the same rows visible in the task register, under its access locks."""
    project, membership = _project_for_active_member(session, project_id, actor_id)
    return summarize_tasks(
        session,
        [project_id],
        [] if project.archived_at else [project_id],
        actor_id if membership.role == ProjectRole.STUDENT else None,
    )


def task_deadline_window(today: date):
    """Shared dashboard and report boundaries for an eligible unfinished task."""
    return Task.due_date < today, (Task.due_date >= today) & (
        Task.due_date < today + timedelta(days=7)
    )


def summarize_tasks(
    session: Session, project_ids: list[UUID], active_ids: list[UUID], assignee: UUID | None
) -> ProjectTaskSummary:
    today = session.exec(select(cast(func.timezone("UTC", func.statement_timestamp()), Date))).one()
    overdue, upcoming = task_deadline_window(today)
    count = func.count()
    status_counts = [count.filter(Task.status == status) for status in TaskStatus]
    actionable = Task.project_id.in_(active_ids) & (Task.status != TaskStatus.COMPLETED)
    statement = (
        select(
            count,
            *status_counts,
            count.filter(actionable, overdue),
            count.filter(actionable, upcoming),
        )
        .select_from(Task)
        .where(
            Task.project_id.in_(project_ids),
            Task.assignee_user_id == assignee if assignee else true(),
        )
    )
    total, todo, in_progress, blocked, completed, overdue, upcoming = session.exec(statement).one()
    return ProjectTaskSummary(
        today, total, todo, in_progress, blocked, completed, overdue, upcoming
    )
