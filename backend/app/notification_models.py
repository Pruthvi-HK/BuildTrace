"""Project-bound notification records for the first internal event projection."""

from datetime import date, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    false,
    text,
)
from sqlmodel import Field, SQLModel

from backend.app.models import MilestoneStatus, utc_now


class NotificationKind(StrEnum):
    TASK_ASSIGNED = "task_assigned"
    PROJECT_MEMBER_ADDED = "project_member_added"
    PROJECT_ROLE_CHANGED = "project_role_changed"
    ORGANIZATION_MEMBER_ADDED = "organization_member_added"
    ORGANIZATION_ROLE_CHANGED = "organization_role_changed"
    EVIDENCE_SUBMITTED = "evidence_submitted"
    EVIDENCE_APPROVED = "evidence_approved"
    EVIDENCE_REJECTED = "evidence_rejected"
    EVIDENCE_CHANGES_REQUESTED = "evidence_changes_requested"
    COMMENT_MENTIONED = "comment_mentioned"
    WATCHED_TASK_STATUS = "watched_task_status"
    MILESTONE_COMPLETED = "milestone_completed"
    TASK_DUE_SOON = "task_due_soon"
    TASK_OVERDUE = "task_overdue"
    TASK_ESCALATED = "task_escalated"
    MILESTONE_DUE_SOON = "milestone_due_soon"
    MILESTONE_OVERDUE = "milestone_overdue"
    MILESTONE_ESCALATED = "milestone_escalated"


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
        ForeignKeyConstraint(
            ["project_id", "membership_source_id"],
            ["memberships.project_id", "memberships.id"],
            name="fk_notice_src_membership_source_id",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "organization_source_id"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
            ],
            name="fk_notice_src_organization_source_id",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "submission_id"],
            ["evidence_submissions.project_id", "evidence_submissions.id"],
            name="fk_notice_src_submission_id",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "review_id"],
            ["evidence_reviews.project_id", "evidence_reviews.id"],
            name="fk_notice_src_review_id",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["comment_id", "task_id", "project_id"],
            ["task_comments.id", "task_comments.task_id", "task_comments.project_id"],
            name="fk_notice_src_comment_id",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "milestone_transition_id"],
            ["milestone_status_transitions.project_id", "milestone_status_transitions.id"],
            name="fk_notice_src_milestone_transition_id",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("kind", "membership_source_id", name="uq_notice_src_membership_source_id"),
        UniqueConstraint(
            "kind", "organization_source_id", name="uq_notice_src_organization_source_id"
        ),
        UniqueConstraint("kind", "submission_id", name="uq_notice_src_submission_id"),
        UniqueConstraint("kind", "review_id", name="uq_notice_src_review_id"),
        UniqueConstraint("kind", "comment_id", name="uq_notice_src_comment_id"),
        UniqueConstraint(
            "kind", "milestone_transition_id", name="uq_notice_src_milestone_transition_id"
        ),
        ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name="fk_notice_actor", ondelete="RESTRICT"
        ),
        UniqueConstraint("kind", "activity_id", name="uq_notice_kind_activity"),
        UniqueConstraint("organization_id", "id", name="uq_notice_org_event"),
        Index("ix_notice_fanout", "fanout_pending", "id"),
        CheckConstraint(
            "fanout_attempts BETWEEN 0 AND 5 AND (fanout_attempts < 5 OR NOT fanout_pending)",
            name="ck_notification_fanout_attempts",
        ),
        ForeignKeyConstraint(
            ["deadline_milestone_id", "project_id"],
            ["milestones.id", "milestones.project_id"],
            name="fk_notice_deadline_milestone",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["deadline_assignee_id"],
            ["users.id"],
            name="fk_notice_deadline_assignee",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "kind", "task_id", "deadline_on", "deadline_assignee_id", name="uq_notice_task_deadline"
        ),
        UniqueConstraint(
            "kind", "deadline_milestone_id", "deadline_on", name="uq_notice_milestone_deadline"
        ),
        CheckConstraint(
            "((num_nonnulls(activity_id, membership_source_id, organization_source_id, "
            "submission_id, review_id, comment_id, milestone_transition_id) = 1 AND "
            "((kind = 'project_member_added' AND membership_source_id IS NOT NULL) OR "
            "(kind = 'project_role_changed' AND membership_source_id IS NOT NULL) OR "
            "(kind = 'organization_member_added' AND organization_source_id IS NOT NULL) "
            "OR (kind = 'organization_role_changed' AND organization_source_id IS NOT "
            "NULL) OR (kind = 'evidence_submitted' AND submission_id IS NOT NULL) OR "
            "(kind = 'evidence_approved' AND review_id IS NOT NULL) OR (kind = "
            "'evidence_rejected' AND review_id IS NOT NULL) OR (kind = "
            "'evidence_changes_requested' AND review_id IS NOT NULL) OR (kind = "
            "'comment_mentioned' AND comment_id IS NOT NULL) OR (kind = "
            "'watched_task_status' AND activity_id IS NOT NULL) OR (kind = "
            "'milestone_completed' AND milestone_transition_id IS NOT NULL) OR (kind = "
            "'task_assigned' AND activity_id IS NOT NULL)) AND ((organization_source_id "
            "IS NULL AND project_id IS NOT NULL AND organization_id IS NULL) OR "
            "(organization_source_id IS NOT NULL AND organization_id IS NOT NULL AND "
            "project_id IS NULL)) AND ((task_id IS NOT NULL) = (activity_id IS NOT NULL "
            "OR comment_id IS NOT NULL)) AND (kind = 'task_assigned' OR (actor_user_id "
            "IS NOT NULL AND occurred_at IS NOT NULL))) AND deadline_on IS NULL AND "
            "deadline_milestone_id IS NULL AND deadline_assignee_id IS NULL) OR "
            "(num_nonnulls(activity_id, membership_source_id, organization_source_id, "
            "submission_id, review_id, comment_id, milestone_transition_id) = 0 AND "
            "project_id IS NOT NULL AND organization_id IS NULL AND actor_user_id IS "
            "NULL AND occurred_at IS NOT NULL AND deadline_on IS NOT NULL AND ((kind IN "
            "('task_due_soon', 'task_overdue', 'task_escalated') AND task_id IS NOT NULL "
            "AND deadline_milestone_id IS NULL AND deadline_assignee_id IS NOT NULL) OR "
            "(kind IN ('milestone_due_soon', 'milestone_overdue', 'milestone_escalated') "
            "AND task_id IS NULL AND deadline_milestone_id IS NOT NULL AND "
            "deadline_assignee_id IS NULL)))",
            name="ck_notification_event_kind",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID | None = None
    task_id: UUID | None = None
    activity_id: UUID | None = None
    organization_id: UUID | None = None
    actor_user_id: UUID | None = None
    occurred_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    fanout_pending: bool = Field(
        default=False, sa_column=Column(Boolean, nullable=False, server_default=false())
    )
    fanout_cursor: UUID | None = None
    fanout_attempts: int = Field(
        default=0, sa_column=Column(Integer, nullable=False, server_default=text("0"))
    )
    fanout_next_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    membership_source_id: UUID | None = None
    organization_source_id: UUID | None = None
    submission_id: UUID | None = None
    review_id: UUID | None = None
    comment_id: UUID | None = None
    milestone_transition_id: UUID | None = None
    deadline_on: date | None = None
    deadline_milestone_id: UUID | None = None
    deadline_assignee_id: UUID | None = None
    kind: NotificationKind = Field(sa_column=Column(String(32), nullable=False))


class RecipientNotification(SQLModel, table=True):
    __tablename__ = "recipient_notifications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_episode_id", "user_id", "organization_generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_recipient_notifications_org_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["notification_events.organization_id", "notification_events.id"],
            name="fk_recipient_notifications_org_event",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(project_id IS NOT NULL AND membership_id IS NOT NULL AND organization_id IS NULL "
            "AND organization_epoch IS NULL AND organization_episode_id IS NULL AND "
            "organization_generation IS NULL) OR (project_id IS NULL AND membership_id IS NULL "
            "AND organization_id IS NOT NULL AND organization_epoch IS NOT NULL AND "
            "organization_epoch > 0 AND organization_episode_id IS NOT NULL AND "
            "organization_generation IS NOT NULL)",
            name="ck_recipient_notifications_scope",
        ),
        UniqueConstraint("event_id", "organization_episode_id", name="uq_notice_org_recipient"),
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
    project_id: UUID | None = None
    event_id: UUID
    membership_id: UUID | None = None
    user_id: UUID
    organization_id: UUID | None = None
    organization_episode_id: UUID | None = None
    organization_generation: int | None = Field(default=None, sa_type=BigInteger)
    organization_epoch: int | None = Field(default=None, sa_type=BigInteger)
    created_at: datetime = Field(
        default_factory=utc_now, sa_column=Column(DateTime(timezone=True), nullable=False)
    )
    read_at: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True)))


class NotificationJob(SQLModel, table=True):
    __tablename__ = "notification_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_episode_id", "user_id", "organization_generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_notification_jobs_org_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["notification_events.organization_id", "notification_events.id"],
            name="fk_notification_jobs_org_event",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(project_id IS NOT NULL AND membership_id IS NOT NULL AND organization_id IS NULL "
            "AND organization_epoch IS NULL AND organization_episode_id IS NULL AND "
            "organization_generation IS NULL) OR (project_id IS NULL AND membership_id IS NULL "
            "AND organization_id IS NOT NULL AND organization_epoch IS NOT NULL AND "
            "organization_epoch > 0 AND organization_episode_id IS NOT NULL AND "
            "organization_generation IS NOT NULL)",
            name="ck_notification_jobs_scope",
        ),
        ForeignKeyConstraint(
            ["project_id", "event_id"],
            ["notification_events.project_id", "notification_events.id"],
            name="fk_notification_job_event",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_notification_job_membership",
            ondelete="RESTRICT",
        ),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_notification_job_attempts"),
        CheckConstraint(
            "state IN ('pending', 'projected', 'suppressed', 'failed') "
            "AND ((attempts = 5) = (state = 'failed'))",
            name="ck_notification_job_state",
        ),
        Index("ix_notification_job_due", "state", "next_attempt_at", "event_id"),
    )

    event_id: UUID = Field(primary_key=True)
    project_id: UUID | None = None
    membership_id: UUID | None = None
    user_id: UUID = Field(primary_key=True)
    organization_id: UUID | None = None
    organization_episode_id: UUID | None = None
    organization_generation: int | None = Field(default=None, sa_type=BigInteger)
    organization_epoch: int | None = Field(default=None, sa_type=BigInteger)
    state: str = Field(default="pending", max_length=16)
    attempts: int = 0
    next_attempt_at: datetime = Field(
        default_factory=utc_now, sa_column=Column(DateTime(timezone=True), nullable=False)
    )


class MilestoneStatusTransition(SQLModel, table=True):
    __tablename__ = "milestone_status_transitions"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_milestone_transition_project_id"),
        ForeignKeyConstraint(
            ["milestone_id", "project_id"],
            ["milestones.id", "milestones.project_id"],
            name="fk_milestone_transition_milestone",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "previous_status IN ('planned', 'in_progress', 'completed') "
            "AND new_status IN ('planned', 'in_progress', 'completed') "
            "AND previous_status <> new_status",
            name="ck_milestone_transition_status",
        ),
        Index("ix_milestone_transition_history", "project_id", "milestone_id", "occurred_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID
    milestone_id: UUID
    actor_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    previous_status: MilestoneStatus = Field(sa_column=Column(String(20), nullable=False))
    new_status: MilestoneStatus = Field(sa_column=Column(String(20), nullable=False))
    occurred_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
