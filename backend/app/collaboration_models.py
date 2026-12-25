"""Project-bound records for Stage 5B task collaboration."""

from datetime import date, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel


def task_ref(table: str, column: str = "task_id") -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        [column, "project_id"],
        ["tasks.id", "tasks.project_id"],
        name=f"fk_{table}_{column}_project",
        ondelete="RESTRICT",
    )


def episode_ref(table: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["project_id", "membership_id", "user_id"],
        ["memberships.project_id", "memberships.id", "memberships.user_id"],
        name=f"fk_{table}_membership",
        ondelete="RESTRICT",
    )


class TaskSchedule(SQLModel, table=True):
    __tablename__ = "task_schedules"
    __table_args__ = (task_ref("task_schedules"),)

    task_id: UUID = Field(primary_key=True)
    project_id: UUID
    start_date: date


class TaskRelationship(SQLModel, table=True):
    __tablename__ = "task_relationships"
    __table_args__ = (
        task_ref("task_relationships"),
        task_ref("task_relationships", "related_task_id"),
        CheckConstraint("task_id <> related_task_id", name="ck_task_relationship_not_self"),
        CheckConstraint("kind IN ('subtask', 'dependency')", name="ck_task_relationship_kind"),
        CheckConstraint(
            "position >= 0 AND (kind = 'subtask' OR position = 0)",
            name="ck_task_relationship_position",
        ),
        Index(
            "uq_task_relationship_open",
            "project_id",
            "kind",
            "task_id",
            "related_task_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
        Index(
            "uq_task_subtask_open_parent",
            "project_id",
            "related_task_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL AND kind = 'subtask'"),
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    task_id: UUID
    related_task_id: UUID
    kind: str = Field(max_length=16)
    position: int = 0
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    created_at: datetime = Field(sa_type=DateTime(timezone=True))
    ended_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class TaskChecklistItem(SQLModel, table=True):
    __tablename__ = "task_checklist_items"
    __table_args__ = (
        task_ref("task_checklist_items"),
        CheckConstraint("position >= 0", name="ck_task_checklist_position"),
        CheckConstraint("length(btrim(label)) > 0", name="ck_task_checklist_label"),
        CheckConstraint(
            "(completed_at IS NULL) = (completed_by_user_id IS NULL)",
            name="ck_task_checklist_completion",
        ),
        Index("ix_task_checklist_order", "project_id", "task_id", "position", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    task_id: UUID
    label: str = Field(max_length=240)
    position: int
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    created_at: datetime = Field(sa_type=DateTime(timezone=True))
    completed_by_user_id: UUID | None = Field(
        default=None, foreign_key="users.id", ondelete="RESTRICT"
    )
    completed_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    removed_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class TaskParticipant(SQLModel, table=True):
    __tablename__ = "task_participants"
    __table_args__ = (
        task_ref("task_participants"),
        episode_ref("task_participants"),
        CheckConstraint("kind IN ('collaborator', 'watcher')", name="ck_task_participant_kind"),
        Index(
            "uq_task_participant_open",
            "project_id",
            "task_id",
            "kind",
            "membership_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    task_id: UUID
    membership_id: UUID
    user_id: UUID
    kind: str = Field(max_length=16)
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    created_at: datetime = Field(sa_type=DateTime(timezone=True))
    ended_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class TaskComment(SQLModel, table=True):
    __tablename__ = "task_comments"
    __table_args__ = (
        task_ref("task_comments"),
        ForeignKeyConstraint(
            ["project_id", "author_membership_id", "author_user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_task_comment_author_episode",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("id", "task_id", "project_id", name="uq_task_comment_scope"),
        CheckConstraint("length(btrim(body)) > 0", name="ck_task_comment_body"),
        Index("ix_task_comment_order", "project_id", "task_id", "created_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    task_id: UUID
    author_user_id: UUID
    author_membership_id: UUID
    body: str = Field(max_length=4000)
    created_at: datetime = Field(sa_type=DateTime(timezone=True))
    edited_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    removed_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class TaskMention(SQLModel, table=True):
    __tablename__ = "task_mentions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["comment_id", "task_id", "project_id"],
            ["task_comments.id", "task_comments.task_id", "task_comments.project_id"],
            name="fk_task_mention_comment",
            ondelete="RESTRICT",
        ),
        episode_ref("task_mentions"),
    )

    comment_id: UUID = Field(primary_key=True)
    user_id: UUID = Field(primary_key=True)
    project_id: UUID
    task_id: UUID
    membership_id: UUID
    created_at: datetime = Field(sa_type=DateTime(timezone=True))


class TaskTemplate(SQLModel, table=True):
    __tablename__ = "task_templates"
    __table_args__ = (
        CheckConstraint("length(btrim(name)) > 0", name="ck_task_template_name"),
        CheckConstraint(
            "jsonb_typeof(blueprint) = 'object' AND octet_length(blueprint::text) <= 65536",
            name="ck_task_template_blueprint",
        ),
        Index("ix_task_template_order", "project_id", "name", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(foreign_key="projects.id", ondelete="RESTRICT")
    name: str = Field(max_length=160)
    blueprint: dict = Field(sa_column=Column(JSONB, nullable=False))
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    created_at: datetime = Field(sa_type=DateTime(timezone=True))
    archived_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
