from datetime import UTC, date, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel


def utc_now() -> datetime:
    return datetime.now(UTC)


class ProjectRole(StrEnum):
    LEADER = "leader"
    FACULTY_MENTOR = "faculty_mentor"
    STUDENT = "student"


class MilestoneStatus(StrEnum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


class TaskStatus(StrEnum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    COMPLETED = "completed"


class TaskPriority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class TaskActivityType(StrEnum):
    CREATED = "created"
    UPDATED = "updated"
    STATUS_CHANGED = "status_changed"
    ASSIGNEE_CHANGED = "assignee_changed"
    MILESTONE_CHANGED = "milestone_changed"


class EvidenceSubmissionStatus(StrEnum):
    SUBMITTED = "submitted"


class EvidenceReviewDecision(StrEnum):
    APPROVED = "approved"
    CHANGES_REQUESTED = "changes_requested"
    REJECTED = "rejected"


# Python 3.12 str.strip()/str.isspace() whitespace code points (Unicode 15.0).
# Keep this explicit in SQL so database validation does not depend on lc_ctype.
PYTHON_STRIP_WHITESPACE_SQL = " || ".join(
    f"chr({codepoint})"
    for codepoint in (
        9, 10, 11, 12, 13, 28, 29, 30, 31, 32, 133, 160, 5760,
        *range(8192, 8203), 8232, 8233, 8239, 8287, 12288,
    )
)


class EvidenceScanStatus(StrEnum):
    NOT_SCANNED = "not_scanned"
    CLEAN = "clean"


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    email: str = Field(max_length=320, unique=True, index=True)
    password_hash: str = Field(max_length=255)
    is_active: bool = Field(default=True, nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class Project(SQLModel, table=True):
    __tablename__ = "projects"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    name: str = Field(max_length=160, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    created_by_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


class Membership(SQLModel, table=True):
    __tablename__ = "memberships"
    __table_args__ = (
        CheckConstraint(
            "role IN ('leader', 'faculty_mentor', 'student')", name="ck_memberships_valid_role"
        ),
        Index(
            "uq_memberships_active_project_user",
            "project_id",
            "user_id",
            unique=True,
            postgresql_where=text("left_at IS NULL"),
        ),
        Index(
            "uq_memberships_active_project_leader",
            "project_id",
            unique=True,
            postgresql_where=text("left_at IS NULL AND role = 'leader'"),
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(
        foreign_key="projects.id", ondelete="RESTRICT", nullable=False, index=True
    )
    user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False, index=True
    )
    role: ProjectRole = Field(sa_column=Column(String(20), nullable=False))
    joined_at: datetime = Field(default_factory=utc_now, nullable=False)
    left_at: datetime | None = Field(default=None)


class Milestone(SQLModel, table=True):
    __tablename__ = "milestones"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_milestones_id_project"),
        CheckConstraint(
            "status IN ('planned', 'in_progress', 'completed')",
            name="ck_milestones_valid_status",
        ),
        CheckConstraint("position >= 0", name="ck_milestones_nonnegative_position"),
        CheckConstraint(
            "length(name) > 0 AND name = btrim(name)",
            name="ck_milestones_trimmed_nonempty_name",
        ),
        Index(
            "ix_milestones_project_archive_position",
            "project_id",
            "archived_at",
            "position",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(
        foreign_key="projects.id", ondelete="RESTRICT", nullable=False
    )
    name: str = Field(max_length=160, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    target_date: date | None = Field(default=None)
    position: int = Field(default=0, nullable=False)
    status: MilestoneStatus = Field(
        default=MilestoneStatus.PLANNED,
        sa_column=Column(
            String(20), nullable=False, server_default=text("'planned'")
        ),
    )
    created_by_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


class Task(SQLModel, table=True):
    __tablename__ = "tasks"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_tasks_id_project"),
        ForeignKeyConstraint(
            ["milestone_id", "project_id"],
            ["milestones.id", "milestones.project_id"],
            name="fk_tasks_milestone_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('todo', 'in_progress', 'blocked', 'completed')",
            name="ck_tasks_valid_status",
        ),
        CheckConstraint(
            "priority IN ('low', 'medium', 'high')", name="ck_tasks_valid_priority"
        ),
        CheckConstraint(
            "length(title) > 0 AND title = btrim(title)",
            name="ck_tasks_trimmed_nonempty_title",
        ),
        Index("ix_tasks_project_status", "project_id", "status"),
        Index("ix_tasks_project_assignee", "project_id", "assignee_user_id"),
        Index("ix_tasks_project_milestone", "project_id", "milestone_id"),
        Index("ix_tasks_project_priority", "project_id", "priority"),
        Index("ix_tasks_project_due_date", "project_id", "due_date"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(
        foreign_key="projects.id", ondelete="RESTRICT", nullable=False
    )
    milestone_id: UUID | None = Field(default=None)
    title: str = Field(max_length=200, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    status: TaskStatus = Field(
        default=TaskStatus.TODO,
        sa_column=Column(String(20), nullable=False, server_default=text("'todo'")),
    )
    priority: TaskPriority = Field(
        default=TaskPriority.MEDIUM,
        sa_column=Column(String(20), nullable=False, server_default=text("'medium'")),
    )
    due_date: date | None = Field(default=None)
    assignee_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    created_by_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    completed_at: datetime | None = Field(default=None)


class EvidenceSubmission(SQLModel, table=True):
    __tablename__ = "evidence_submissions"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_evidence_submissions_id_project"),
        ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            name="fk_evidence_submissions_task_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('submitted')", name="ck_evidence_submissions_valid_status"
        ),
        CheckConstraint(
            "char_length(explanation) BETWEEN 1 AND 5000 "
            "AND explanation = btrim(explanation) "
            "AND char_length(btrim(explanation)) > 0",
            name="ck_evidence_submissions_valid_explanation",
        ),
        Index(
            "ix_evidence_submissions_project_task_created",
            "project_id",
            "task_id",
            "created_at",
        ),
        Index(
            "ix_evidence_submissions_project_submitter_created",
            "project_id",
            "submitted_by_user_id",
            "created_at",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(nullable=False)
    task_id: UUID = Field(nullable=False)
    submitted_by_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False, index=True
    )
    explanation: str = Field(max_length=5000, nullable=False)
    status: EvidenceSubmissionStatus = Field(
        default=EvidenceSubmissionStatus.SUBMITTED,
        sa_column=Column(String(24), nullable=False, server_default=text("'submitted'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EvidenceFile(SQLModel, table=True):
    __tablename__ = "evidence_files"
    __table_args__ = (
        CheckConstraint(
            "media_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')",
            name="ck_evidence_files_valid_media_type",
        ),
        CheckConstraint("byte_size > 0", name="ck_evidence_files_positive_size"),
        CheckConstraint(
            "sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_files_valid_sha256"
        ),
        CheckConstraint(
            "length(original_filename) BETWEEN 1 AND 255",
            name="ck_evidence_files_valid_filename_length",
        ),
        CheckConstraint(
            "scan_status IN ('not_scanned', 'clean')",
            name="ck_evidence_files_valid_scan_status",
        ),
        UniqueConstraint("storage_key", name="uq_evidence_files_storage_key"),
        Index("ix_evidence_files_submission_created", "submission_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    submission_id: UUID = Field(
        foreign_key="evidence_submissions.id", ondelete="RESTRICT", nullable=False
    )
    storage_key: UUID = Field(default_factory=uuid4, nullable=False)
    original_filename: str = Field(max_length=255, nullable=False)
    media_type: str = Field(max_length=64, nullable=False)
    byte_size: int = Field(sa_column=Column(BigInteger, nullable=False))
    sha256: str = Field(max_length=64, nullable=False)
    scan_status: EvidenceScanStatus = Field(
        default=EvidenceScanStatus.NOT_SCANNED,
        sa_column=Column(String(24), nullable=False, server_default=text("'not_scanned'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EvidenceStorageIdentity(SQLModel, table=True):
    """Stable identity shared by one database and its private evidence directory."""

    __tablename__ = "evidence_storage_identities"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_evidence_storage_identity_singleton"),
        UniqueConstraint("identity", name="uq_evidence_storage_identity"),
    )

    singleton_id: int = Field(
        sa_column=Column(SmallInteger, primary_key=True, default=1)
    )
    identity: UUID = Field(default_factory=uuid4, nullable=False)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class EvidenceReview(SQLModel, table=True):
    """One immutable final review decision for an evidence submission."""

    __tablename__ = "evidence_reviews"
    __table_args__ = (
        UniqueConstraint("submission_id", name="uq_evidence_reviews_submission"),
        ForeignKeyConstraint(
            ["submission_id", "project_id"],
            ["evidence_submissions.id", "evidence_submissions.project_id"],
            name="fk_evidence_reviews_submission_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "decision IN ('approved', 'changes_requested', 'rejected')",
            name="ck_evidence_reviews_valid_decision",
        ),
        CheckConstraint(
            "feedback IS NULL OR (char_length(feedback) BETWEEN 1 AND 5000 "
            f"AND feedback = btrim(feedback, {PYTHON_STRIP_WHITESPACE_SQL}) "
            f"AND char_length(btrim(feedback, {PYTHON_STRIP_WHITESPACE_SQL})) > 0)",
            name="ck_evidence_reviews_valid_feedback",
        ),
        CheckConstraint(
            "decision = 'approved' OR feedback IS NOT NULL",
            name="ck_evidence_reviews_feedback_required",
        ),
        Index("ix_evidence_reviews_project_created", "project_id", "created_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(
        foreign_key="projects.id", ondelete="RESTRICT", nullable=False
    )
    submission_id: UUID = Field(nullable=False)
    reviewer_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    decision: EvidenceReviewDecision = Field(sa_column=Column(String(32), nullable=False))
    feedback: str | None = Field(default=None, max_length=5000)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class TaskActivity(SQLModel, table=True):
    __tablename__ = "task_activities"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('created', 'updated', 'status_changed', "
            "'assignee_changed', 'milestone_changed')",
            name="ck_task_activities_valid_event_type",
        ),
        Index("ix_task_activities_task_created", "task_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    task_id: UUID = Field(
        foreign_key="tasks.id", ondelete="RESTRICT", nullable=False
    )
    actor_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False
    )
    event_type: TaskActivityType = Field(
        sa_column=Column(String(32), nullable=False)
    )
    old_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    new_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
