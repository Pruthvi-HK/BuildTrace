"""Project-bound GitHub repository connection history."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    text,
)
from sqlmodel import Field, SQLModel


class RepositoryState(StrEnum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    REVOKED = "revoked"


class GitHubRepositoryConnection(SQLModel, table=True):
    __tablename__ = "github_repository_connections"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "consent_membership_id", "consent_user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_github_connection_authority",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "app_id > 0 AND installation_id > 0 AND repository_id > 0 "
            "AND owner_id > 0 AND github_authorizer_id > 0",
            name="ck_github_connection_external_ids",
        ),
        CheckConstraint(
            "((state = 'connected' AND ended_at IS NULL) OR "
            "(state IN ('revoked', 'disconnected') AND ended_at IS NOT NULL "
            "AND ended_at >= authorized_at))",
            name="ck_github_connection_lifecycle",
        ),
        Index(
            "uq_github_project_active_repository",
            "project_id",
            "repository_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
        Index("ix_github_project_connection_history", "project_id", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(foreign_key="projects.id", ondelete="RESTRICT")
    consent_membership_id: UUID
    consent_user_id: UUID
    app_id: int = Field(sa_type=BigInteger)
    installation_id: int = Field(sa_type=BigInteger)
    repository_id: int = Field(sa_type=BigInteger)
    owner_id: int = Field(sa_type=BigInteger)
    github_authorizer_id: int = Field(sa_type=BigInteger)
    repository_name: str = Field(max_length=100)
    owner_login: str = Field(max_length=100)
    private: bool
    state: RepositoryState = Field(sa_type=String(16))
    authorized_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    ended_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
