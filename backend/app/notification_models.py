"""Project-bound notification records for the first internal event projection."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
)
from sqlmodel import Field, SQLModel

from backend.app.models import utc_now


class NotificationKind(StrEnum):
    TASK_ASSIGNED = "task_assigned"


class NotificationEvent(SQLModel, table=True):
    __tablename__ = "notification_events"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_notification_event_project_id"),
        ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            name="fk_notification_event_task",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["activity_id", "task_id"],
            ["task_activities.id", "task_activities.task_id"],
            name="fk_notification_event_activity",
            ondelete="RESTRICT",
        ),
        CheckConstraint("kind = 'task_assigned'", name="ck_notification_event_kind"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    task_id: UUID
    activity_id: UUID = Field(unique=True)
    kind: NotificationKind = Field(sa_column=Column(String(32), nullable=False))


class RecipientNotification(SQLModel, table=True):
    __tablename__ = "recipient_notifications"
    __table_args__ = (
        UniqueConstraint("event_id", "membership_id", name="uq_notification_recipient_episode"),
        ForeignKeyConstraint(
            ["project_id", "event_id"],
            ["notification_events.project_id", "notification_events.id"],
            name="fk_notification_recipient_event",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_notification_recipient_membership",
            ondelete="RESTRICT",
        ),
        CheckConstraint("read_at IS NULL OR read_at >= created_at", name="ck_notification_read_at"),
        Index("ix_notification_recipient_order", "user_id", "project_id", "created_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    event_id: UUID
    membership_id: UUID
    user_id: UUID
    created_at: datetime = Field(
        default_factory=utc_now, sa_column=Column(DateTime(timezone=True), nullable=False)
    )
    read_at: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True)))
