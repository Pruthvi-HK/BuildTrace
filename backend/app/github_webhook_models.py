"""Privacy-minimized GitHub delivery history and per-connection work."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, CheckConstraint, Column, DateTime, Index, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel


class GitHubDelivery(SQLModel, table=True):
    __tablename__ = "github_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint("app_id", "provider_id", name="uq_github_delivery_identity"),
        UniqueConstraint("app_id", "body_digest", name="uq_github_delivery_body"),
        CheckConstraint("octet_length(observation::text) <= 16384", name="ck_github_delivery_size"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    app_id: int = Field(sa_type=BigInteger)
    provider_id: UUID
    body_digest: str = Field(max_length=64)
    event: str = Field(max_length=32)
    installation_id: int = Field(sa_type=BigInteger)
    received_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    observation: dict = Field(sa_column=Column(JSONB, nullable=False))


WORK_SHAPE = (
    "(state = 'running' AND fence IS NOT NULL AND finished_at IS NULL) OR "
    "(state = 'pending' AND fence IS NULL AND finished_at IS NULL) OR "
    "(state IN ('completed','suppressed','failed') AND fence IS NULL AND finished_at IS NOT NULL)"
)


class GitHubDeliveryTarget(SQLModel, table=True):
    __tablename__ = "github_webhook_targets"
    __table_args__ = (
        CheckConstraint(WORK_SHAPE, name="ck_github_webhook_work_state"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_github_webhook_work_attempts"),
        Index(
            "ix_github_webhook_ready",
            "due_at",
            "delivery_id",
            "connection_id",
            postgresql_where=text("state IN ('pending', 'running')"),
        ),
        Index("ix_github_webhook_connection", "connection_id", "delivery_id"),
    )

    delivery_id: UUID = Field(
        primary_key=True, foreign_key="github_webhook_deliveries.id", ondelete="RESTRICT"
    )
    connection_id: UUID = Field(
        primary_key=True, foreign_key="github_repository_connections.id", ondelete="RESTRICT"
    )
    state: str = Field(default="pending", max_length=12)
    attempts: int = 0
    fence: UUID | None = None
    due_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    finished_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
