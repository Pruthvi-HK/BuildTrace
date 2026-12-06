from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, Column, Index, String, text
from sqlmodel import Field, SQLModel


def utc_now() -> datetime:
    return datetime.now(UTC)


class ProjectRole(StrEnum):
    LEADER = "leader"
    FACULTY_MENTOR = "faculty_mentor"
    STUDENT = "student"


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
