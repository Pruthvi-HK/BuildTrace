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
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import declared_attr, deferred
from sqlmodel import Field, SQLModel


class RepositoryState(StrEnum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    REVOKED = "revoked"


class GitHubRepositoryConnection(SQLModel, table=True):
    __tablename__ = "github_repository_connections"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_github_connection_project"),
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
        Index(
            "ix_github_webhook_installation",
            "app_id",
            "installation_id",
            "repository_id",
            "id",
            postgresql_where=text("ended_at IS NULL"),
        ),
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


class GitHubAuthorizationAttempt(SQLModel, table=True):
    __tablename__ = "github_authorization_attempts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_github_attempt_authority",
            ondelete="RESTRICT",
        ),
    )

    project_id: UUID = Field(primary_key=True)
    membership_id: UUID
    user_id: UUID
    state_digest: str = Field(max_length=64)
    session_digest: str = Field(max_length=64)
    challenge: str = Field(max_length=43)
    purpose: str = Field(max_length=12)
    installation_id: int = Field(sa_type=BigInteger)
    page: int
    selected_repository_id: int | None = Field(default=None, sa_type=BigInteger)
    expires_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))


class GitHubSyncJob(SQLModel, table=True):
    __tablename__ = "github_sync_jobs"
    __table_args__ = (
        Index(
            "uq_github_connection_pending_sync",
            "connection_id",
            unique=True,
            postgresql_where=text("state IN ('pending', 'running')"),
        ),
        Index(
            "ix_github_sync_ready",
            "due_at",
            "id",
            postgresql_where=text("state IN ('pending', 'running')"),
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    connection_id: UUID = Field(foreign_key="github_repository_connections.id", ondelete="RESTRICT")
    state: str = Field(default="pending", max_length=12)
    stream: str = Field(default="commit", max_length=16)
    page: int = 1
    review_number: int = Field(default=0, sa_type=BigInteger)
    pages_processed: int = 0
    commit_tip: str | None = Field(default=None, max_length=40)
    failures: int = 0
    fence: UUID | None = None
    requested_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    due_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    lease_until: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    finished_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class GitHubImportedResource(SQLModel, table=True):
    __tablename__ = "github_imported_resources"
    __table_args__ = (
        Index("ix_github_imported_resource_number", "connection_id", "kind", "number"),
        Index("ix_github_resource_contributor", "connection_id", "actor_id"),
    )

    connection_id: UUID = Field(
        foreign_key="github_repository_connections.id", ondelete="RESTRICT", primary_key=True
    )
    kind: str = Field(primary_key=True, max_length=16)
    external_id: str = Field(primary_key=True, max_length=40)
    actor_id: int | None = Field(default=None, sa_type=BigInteger)
    number: int | None = Field(default=None, sa_type=BigInteger)
    parent_number: int | None = Field(default=None, sa_type=BigInteger)
    state: str | None = Field(default=None, max_length=20)
    provenance: str = Field(max_length=16)
    provider_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    imported_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))

    snapshot_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))

    @declared_attr.directive
    def __mapper_args__(cls):
        # This column arrived in 0029 and older prepared schemas still support reads.
        return {"properties": {"snapshot_at": deferred(cls.__table__.c.snapshot_at)}}
