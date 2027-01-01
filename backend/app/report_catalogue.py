"""Authorized project report materialization shared by previews and downloads."""

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import case, func
from sqlmodel import Session, select

from backend.app.demonstration import require_full_deployment
from backend.app.models import (
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceSubmission,
    Membership,
    Milestone,
    ProjectRole,
    Task,
    TaskActivity,
    TaskPriority,
    TaskStatus,
)
from backend.app.reporting import summarize_tasks, task_deadline_window
from backend.app.services import _project_for_active_member

Catalogue = Literal[
    "progress",
    "milestones",
    "tasks",
    "workload",
    "deadlines",
    "blocked",
    "evidence",
    "reviews",
    "membership",
    "activity",
]
MAX_ROWS = 500


class Filters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    milestone: UUID | None = None
    assignee: UUID | None = None
    status: TaskStatus | None = None
    priority: TaskPriority | None = None
    start: date | None = None
    end: date | None = None
    deadline: Literal["upcoming", "overdue", "undated"] | None = None
    review: EvidenceReviewDecision | Literal["pending"] | None = None
    archived: bool | None = None


@dataclass(frozen=True)
class Snapshot:
    title: str
    project: str
    mode: str
    generated_at: datetime
    filters: dict
    columns: tuple[str, ...]
    rows: tuple[tuple, ...]
    more: bool
    authorization: UUID | tuple[UUID, ...] | None = None


def _invalid(message: str):
    raise HTTPException(422, message)


def _validate(category: Catalogue, filters: Filters):
    date_fields = {"start", "end"}
    task_fields = {"milestone", "assignee", "status", "priority"}
    allowed = {
        "progress": set(),
        "milestones": {"archived"},
        "tasks": task_fields | date_fields,
        "workload": task_fields,
        "deadlines": task_fields | date_fields | {"deadline"},
        "blocked": task_fields - {"status"},
        "evidence": date_fields | {"review"},
        "reviews": date_fields | {"review"},
        "membership": date_fields,
        "activity": date_fields,
    }
    if filters.end == date.max:
        _invalid("The final date is outside the supported range.")
    if filters.model_dump(exclude_none=True).keys() - allowed[category]:
        _invalid("A selected filter does not apply to this report.")
    if (filters.start and not filters.end) or (filters.end and not filters.start):
        _invalid("Enter both dates for a reporting range.")
    if (
        filters.start
        and filters.end
        and (filters.end < filters.start or filters.end - filters.start > timedelta(days=366))
    ):
        _invalid("Choose an ordered date range of at most 367 calendar days.")


def materialize(
    session: Session,
    project_id: UUID,
    actor_id: UUID,
    category: Catalogue,
    filters: Filters,
    *,
    limit: int,
    offset: int = 0,
) -> Snapshot:
    if category in {"evidence", "reviews"}:
        require_full_deployment()
    _validate(category, filters)
    project, membership = _project_for_active_member(session, project_id, actor_id)
    personal = membership.role == ProjectRole.STUDENT
    if personal and category == "membership":
        raise HTTPException(403, "This report requires a project management or mentor role.")
    now = session.exec(select(func.statement_timestamp())).one().astimezone(UTC)
    task_scope = [Task.project_id == project_id]
    if personal:
        task_scope.append(Task.assignee_user_id == actor_id)
    known_filters = (
        (Task.milestone_id, filters.milestone),
        (Task.assignee_user_id, filters.assignee),
        (Task.status, filters.status),
        (Task.priority, filters.priority),
    )
    task_scope.extend(field == value for field, value in known_filters if value is not None)
    if category == "progress":
        summary = summarize_tasks(
            session,
            [project_id],
            [] if project.archived_at else [project_id],
            actor_id if personal else None,
        )
        return Snapshot(
            "Project progress",
            project.name,
            project.project_type,
            now,
            {},
            ("Tasks", "To do", "In progress", "Blocked", "Completed", "Overdue", "Upcoming"),
            (
                (
                    summary.total,
                    summary.todo,
                    summary.in_progress,
                    summary.blocked,
                    summary.completed,
                    summary.overdue,
                    summary.upcoming,
                ),
            ),
            False,
            membership.id,
        )
    if category == "milestones":
        count = func.count(Task.id)
        query = (
            select(
                Milestone.name,
                Milestone.status,
                Milestone.target_date,
                Milestone.archived_at,
                count,
                count.filter(Task.status == TaskStatus.COMPLETED),
            )
            .outerjoin(Task, (Task.milestone_id == Milestone.id) & _all(task_scope))
            .where(Milestone.project_id == project_id)
            .group_by(Milestone.id)
            .order_by(Milestone.position, Milestone.id)
        )
        if filters.archived is not None:
            query = query.where(
                Milestone.archived_at.is_not(None)
                if filters.archived
                else Milestone.archived_at.is_(None)
            )
        title, columns, date_field = (
            "Milestone progress",
            ("Milestone", "Status", "Target date", "Archived at", "Tasks", "Completed"),
            None,
        )
    elif category in {"evidence", "reviews"}:
        decision = func.coalesce(EvidenceReview.decision, "pending")
        query = (
            select(
                EvidenceSubmission.id,
                Task.title,
                EvidenceSubmission.submitted_by_user_id,
                EvidenceSubmission.created_at,
                decision,
                EvidenceReview.reviewer_user_id,
                EvidenceReview.created_at,
            )
            .join(Task, Task.id == EvidenceSubmission.task_id)
            .outerjoin(EvidenceReview, EvidenceReview.submission_id == EvidenceSubmission.id)
            .where(EvidenceSubmission.project_id == project_id)
            .order_by(EvidenceSubmission.created_at.desc(), EvidenceSubmission.id.desc())
        )
        if personal:
            query = query.where(EvidenceSubmission.submitted_by_user_id == actor_id)
        if filters.review is not None:
            query = query.where(decision == filters.review)
        title = "Evidence submissions" if category == "evidence" else "Review decisions"
        columns = (
            "Submission",
            "Task",
            "Submitted by",
            "Submitted at",
            "Decision",
            "Reviewer",
            "Reviewed at",
        )
        date_field = EvidenceSubmission.created_at
    elif category == "membership":
        role = case(
            (
                Membership.role == ProjectRole.LEADER,
                "Project Manager" if project.project_type == "corporate" else "Project Leader",
            ),
            (
                Membership.role == ProjectRole.FACULTY_MENTOR,
                "Supervisor" if project.project_type == "corporate" else "Faculty Mentor",
            ),
            else_="Employee" if project.project_type == "corporate" else "Student",
        )
        query = (
            select(Membership.user_id, role, Membership.joined_at, Membership.left_at)
            .where(Membership.project_id == project_id)
            .order_by(Membership.joined_at.desc(), Membership.id.desc())
        )
        title, columns, date_field = (
            "Project membership",
            ("Member", "Role", "Joined at", "Left at"),
            Membership.joined_at,
        )
    elif category == "activity":
        query = (
            select(
                Task.title,
                TaskActivity.event_type,
                TaskActivity.actor_user_id,
                TaskActivity.created_at,
            )
            .join(Task, Task.id == TaskActivity.task_id)
            .where(*task_scope)
            .order_by(TaskActivity.created_at.desc(), TaskActivity.id.desc())
        )
        title, columns, date_field = (
            "Task activity",
            ("Task", "Change", "Actor", "Recorded at"),
            TaskActivity.created_at,
        )
    elif category == "workload":
        count = func.count()
        query = (
            select(
                Task.assignee_user_id,
                count,
                count.filter(Task.status != TaskStatus.COMPLETED),
                count.filter(Task.status == TaskStatus.COMPLETED),
            )
            .where(*task_scope)
            .group_by(Task.assignee_user_id)
            .order_by(Task.assignee_user_id)
        )
        title, columns, date_field = (
            "Accountable workload",
            ("Assignee", "Tasks", "Active", "Completed"),
            None,
        )
    else:
        query = (
            select(Task.title, Task.status, Task.priority, Task.assignee_user_id, Task.due_date)
            .where(*task_scope)
            .order_by(Task.due_date.asc().nulls_last(), Task.id)
        )
        title = {
            "tasks": "Task register",
            "deadlines": "Task deadlines",
            "blocked": "Blocked tasks",
        }[category]
        columns, date_field = ("Task", "Status", "Priority", "Assignee", "Due date"), Task.due_date
        if category == "blocked":
            query = query.where(Task.status == TaskStatus.BLOCKED)
        if category == "deadlines":
            if project.archived_at:
                query = query.where(False)
            query = query.where(Task.status != TaskStatus.COMPLETED)
            overdue, upcoming = task_deadline_window(now.date())
            if filters.deadline == "upcoming":
                query = query.where(upcoming)
            elif filters.deadline == "overdue":
                query = query.where(overdue)
            elif filters.deadline == "undated":
                query = query.where(Task.due_date.is_(None))
            else:
                query = query.where(Task.due_date.is_not(None))
    if filters.start is not None and filters.end is not None:
        query = query.where(
            date_field >= filters.start, date_field < filters.end + timedelta(days=1)
        )
    data = session.exec(query.offset(offset).limit(limit + 1)).all()
    return Snapshot(
        title,
        project.name,
        project.project_type,
        now,
        filters.model_dump(exclude_none=True, mode="json"),
        columns,
        tuple(tuple(row) for row in data[:limit]),
        len(data) > limit,
        membership.id,
    )


def _all(filters):
    from sqlalchemy import and_

    return and_(*filters)
