"""Organization invitation delivery persistence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    LargeBinary,
    SmallInteger,
    UniqueConstraint,
)
from sqlmodel import Field, SQLModel

from backend.app.models import utc_now


class InvitationDelivery(SQLModel, table=True):
    __tablename__ = "organization_invitation_outbox"
    __table_args__ = (
        CheckConstraint("key_version > 0", name="ck_invitation_outbox_key"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_invitation_outbox_nonce"),
        CheckConstraint(
            "ciphertext IS NULL OR octet_length(ciphertext) BETWEEN 17 AND 8192",
            name="ck_invitation_outbox_ciphertext",
        ),
        CheckConstraint("attempts BETWEEN 0 AND 8", name="ck_invitation_outbox_attempts"),
        CheckConstraint(
            "(state = 'pending' AND ciphertext IS NOT NULL AND fence IS NULL "
            "AND lease_until IS NULL) OR "
            "(state = 'leased' AND ciphertext IS NOT NULL AND fence IS NOT NULL "
            "AND lease_until IS NOT NULL) OR "
            "(state IN ('sent', 'terminal') AND ciphertext IS NULL AND fence IS NULL "
            "AND lease_until IS NULL)",
            name="ck_invitation_outbox_state",
        ),
        UniqueConstraint("invitation_id", name="uq_invitation_outbox_invitation"),
        UniqueConstraint("key_version", "nonce", name="uq_invitation_outbox_nonce"),
        Index("ix_invitation_outbox_due", "state", "due_at", "id"),
    )

    id: UUID = Field(primary_key=True, default_factory=uuid4)
    invitation_id: UUID = Field(foreign_key="organization_invitations.id", ondelete="RESTRICT")
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    nonce: bytes = Field(sa_column=Column(LargeBinary, nullable=False), repr=False)
    ciphertext: bytes | None = Field(default=None, sa_column=Column(LargeBinary), repr=False)
    state: str = Field(default="pending", max_length=16)
    attempts: int = Field(default=0, sa_column=Column(SmallInteger, nullable=False))
    due_at: datetime = Field(
        default_factory=utc_now, sa_column=Column(DateTime(timezone=True), nullable=False)
    )
    fence: UUID | None = None
    lease_until: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True)))
