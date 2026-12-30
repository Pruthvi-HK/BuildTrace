"""GitHub contributor observations, verified account ownership and task link history."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    text,
)
from sqlmodel import Field, SQLModel


class GitHubContributor(SQLModel, table=True):
    __tablename__ = "github_contributors"

    provider_id: int = Field(primary_key=True, sa_type=BigInteger)
    login: str = Field(max_length=100)
    account_type: str = Field(max_length=16)
    provenance: str = Field(max_length=16)
    observed_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))


class GitHubIdentityAttempt(SQLModel, table=True):
    __tablename__ = "github_identity_attempts"

    user_id: UUID = Field(primary_key=True, foreign_key="users.id", ondelete="RESTRICT")
    state_digest: str = Field(max_length=64)
    session_digest: str = Field(max_length=64)
    challenge: str = Field(max_length=43)
    expires_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))


class GitHubIdentityMapping(SQLModel, table=True):
    __tablename__ = "github_identity_mappings"
    __table_args__ = (
        Index(
            "uq_github_mapping_user",
            "user_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
        Index(
            "uq_github_mapping_provider",
            "provider_id",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
        CheckConstraint(
            "ended_at IS NULL OR ended_at >= verified_at",
            name="ck_github_mapping_end",
        ),
    )

    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT")
    provider_id: int = Field(
        foreign_key="github_contributors.provider_id", ondelete="RESTRICT", sa_type=BigInteger
    )
    membership_epoch: int = Field(sa_type=BigInteger)
    verified_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    ended_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class GitHubTaskLink(SQLModel, table=True):
    __tablename__ = "github_task_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            ondelete="RESTRICT",
            name="fk_github_link_task",
        ),
        ForeignKeyConstraint(
            ["connection_id", "project_id"],
            ["github_repository_connections.id", "github_repository_connections.project_id"],
            ondelete="RESTRICT",
            name="fk_github_link_connection",
        ),
        ForeignKeyConstraint(
            ["connection_id", "kind", "external_id"],
            [
                "github_imported_resources.connection_id",
                "github_imported_resources.kind",
                "github_imported_resources.external_id",
            ],
            ondelete="RESTRICT",
            name="fk_github_link_resource",
        ),
        ForeignKeyConstraint(
            ["project_id", "created_membership_id", "created_by"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_github_link_created_by",
        ),
        ForeignKeyConstraint(
            ["project_id", "removed_membership_id", "removed_by"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_github_link_removed_by",
        ),
        CheckConstraint(
            "(removed_at IS NULL AND removed_by IS NULL AND removed_membership_id IS NULL) OR "
            "(removed_at >= created_at AND removed_at IS NOT NULL AND removed_by IS NOT NULL "
            "AND removed_membership_id IS NOT NULL)",
            name="ck_github_link_removal",
        ),
        Index(
            "uq_github_link_active",
            "task_id",
            "connection_id",
            "kind",
            "external_id",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
        Index("ix_github_task_link_history", "task_id", "id"),
    )

    id: UUID = Field(primary_key=True, default_factory=uuid4)
    project_id: UUID
    task_id: UUID
    connection_id: UUID
    kind: str = Field(max_length=16)
    external_id: str = Field(max_length=40)
    created_by: UUID
    created_membership_id: UUID
    created_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    removed_by: UUID | None = None
    removed_membership_id: UUID | None = None
    removed_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
