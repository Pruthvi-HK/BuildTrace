"""Pair private evidence storage with its database and block table truncation.

Revision ID: 0005_evidence_storage_identity
Revises: 0004_evidence_submissions
"""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0005_evidence_storage_identity"
down_revision: str | None = "0004_evidence_submissions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "evidence_storage_identities",
        sa.Column("singleton_id", sa.SmallInteger(), nullable=False),
        sa.Column("identity", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "singleton_id = 1", name="ck_evidence_storage_identity_singleton"
        ),
        sa.PrimaryKeyConstraint("singleton_id"),
        sa.UniqueConstraint("identity", name="uq_evidence_storage_identity"),
    )
    op.execute(
        """
        CREATE FUNCTION reject_evidence_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'evidence history cannot be truncated';
        END;
        $$;
        """
    )
    for table in ("evidence_submissions", "evidence_files"):
        op.execute(
            f"CREATE TRIGGER trg_{table}_no_truncate "
            f"BEFORE TRUNCATE ON {table} FOR EACH STATEMENT "
            "EXECUTE FUNCTION reject_evidence_truncate()"
        )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text(
            "LOCK TABLE evidence_submissions, evidence_files, "
            "evidence_storage_identities IN ACCESS EXCLUSIVE MODE"
        )
    )
    has_evidence = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM evidence_submissions) "
            "OR EXISTS (SELECT 1 FROM evidence_files) "
            "OR EXISTS (SELECT 1 FROM evidence_storage_identities)"
        )
    ).scalar_one()
    if has_evidence:
        raise RuntimeError(
            "Refusing to downgrade: historical evidence exists or storage identity exists"
        )
    op.execute("DROP TRIGGER trg_evidence_files_no_truncate ON evidence_files")
    op.execute("DROP TRIGGER trg_evidence_submissions_no_truncate ON evidence_submissions")
    op.drop_table("evidence_storage_identities")
    op.execute("DROP FUNCTION reject_evidence_truncate()")
