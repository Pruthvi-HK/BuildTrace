"""Internal, project-scoped reporting queries."""

from dataclasses import dataclass
from datetime import date, timedelta
from uuid import UUID

from sqlalchemy import Date, cast, func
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
    today = session.exec(select(cast(func.timezone("UTC", func.statement_timestamp()), Date))).one()
    count = func.count()
    status_counts = [count.filter(Task.status == status) for status in TaskStatus]
    actionable = project.archived_at is None and Task.status != TaskStatus.COMPLETED
    statement = (
        select(
            count,
            *status_counts,
            count.filter(actionable, Task.due_date < today),
            count.filter(
                actionable, Task.due_date >= today, Task.due_date < today + timedelta(days=7)
            ),
        )
        .select_from(Task)
        .where(Task.project_id == project_id)
    )
    if membership.role == ProjectRole.STUDENT:
        statement = statement.where(Task.assignee_user_id == actor_id)
    total, todo, in_progress, blocked, completed, overdue, upcoming = session.exec(statement).one()
    return ProjectTaskSummary(
        today, total, todo, in_progress, blocked, completed, overdue, upcoming
    )
