"""Bounded request and response contracts for task collaboration."""

from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field, StringConstraints

from backend.app.models import TaskPriority, TaskStatus

Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=240)]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class ChecklistCreate(BaseModel):
    label: Label


class ChecklistUpdate(BaseModel):
    label: Label | None = None
    completed: bool | None = None


class ChecklistOrder(BaseModel):
    item_ids: list[UUID] = Field(max_length=100)


class ChecklistItemRead(BaseModel):
    id: UUID
    label: str
    position: int
    completed_at: datetime | None
    completed_by_user_id: UUID | None


class Schedule(BaseModel):
    start_date: date | None
    due_date: date | None = None


class RelatedTask(BaseModel):
    id: UUID
    task_id: UUID
    title: str
    status: TaskStatus
    position: int


class TaskCollaborationRead(BaseModel):
    task_id: UUID
    checklist: list[ChecklistItemRead]
    checklist_completed: int
    subtasks: list[RelatedTask]
    prerequisites: list[RelatedTask]
    blocked: bool
    blocked_scope: Literal["visible_prerequisites"] = "visible_prerequisites"
    watching: bool
    collaborator_user_ids: list[UUID]
    schedule: Schedule


class CommentCreate(BaseModel):
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
    mention_user_ids: list[UUID] = Field(default_factory=list, max_length=16)


class CommentEdit(BaseModel):
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


class CommentRead(BaseModel):
    id: UUID
    author_user_id: UUID
    body: str | None
    created_at: datetime
    edited_at: datetime | None
    removed_at: datetime | None
    mentioned_user_ids: list[UUID]


class TemplateTask(BaseModel):
    title: Title
    description: str = Field(default="", max_length=5000)
    priority: TaskPriority = TaskPriority.MEDIUM
    checklist: list[Label] = Field(default_factory=list, max_length=20)


class TemplateCreate(TemplateTask):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
    subtasks: list[TemplateTask] = Field(default_factory=list, max_length=8)
    duration_days: int | None = Field(default=None, ge=0, le=365)


class TemplateApply(BaseModel):
    assignee_user_id: UUID
    start_date: date | None = None


class TemplateRead(TemplateCreate):
    id: UUID


ParticipationKind = Literal["collaborator", "watcher"]
