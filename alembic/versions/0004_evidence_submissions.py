"""Add immutable evidence submissions and private file metadata.

Revision ID: 0004_evidence_submissions
Revises: 0003_stage3_integrity
"""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004_evidence_submissions"
down_revision: str | None = "0003_stage3_integrity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_unique_constraint("uq_tasks_id_project", "tasks", ["id", "project_id"])

    op.create_table(
        "evidence_submissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("task_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submitted_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("explanation", sa.String(length=5000), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'submitted'"),
            nullable=False,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False
        ),
        sa.CheckConstraint(
            "status IN ('submitted')", name="ck_evidence_submissions_valid_status"
        ),
        sa.CheckConstraint(
            "char_length(explanation) BETWEEN 1 AND 5000 "
            "AND explanation = btrim(explanation) "
            "AND char_length(btrim(explanation)) > 0",
            name="ck_evidence_submissions_valid_explanation",
        ),
        sa.ForeignKeyConstraint(
            ["submitted_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            name="fk_evidence_submissions_task_project",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "project_id", name="uq_evidence_submissions_id_project"),
    )
    op.create_index(
        "ix_evidence_submissions_submitted_by_user_id",
        "evidence_submissions",
        ["submitted_by_user_id"],
    )
    op.create_index(
        "ix_evidence_submissions_project_task_created",
        "evidence_submissions",
        ["project_id", "task_id", "created_at"],
    )
    op.create_index(
        "ix_evidence_submissions_project_submitter_created",
        "evidence_submissions",
        ["project_id", "submitted_by_user_id", "created_at"],
    )

    op.create_table(
        "evidence_files",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("storage_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("media_type", sa.String(length=64), nullable=False),
        sa.Column("byte_size", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "scan_status",
            sa.String(length=24),
            server_default=sa.text("'not_scanned'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "media_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')",
            name="ck_evidence_files_valid_media_type",
        ),
        sa.CheckConstraint("byte_size > 0", name="ck_evidence_files_positive_size"),
        sa.CheckConstraint(
            "sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_files_valid_sha256"
        ),
        sa.CheckConstraint(
            "length(original_filename) BETWEEN 1 AND 255",
            name="ck_evidence_files_valid_filename_length",
        ),
        sa.CheckConstraint(
            "scan_status IN ('not_scanned', 'clean')",
            name="ck_evidence_files_valid_scan_status",
        ),
        sa.ForeignKeyConstraint(
            ["submission_id"], ["evidence_submissions.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("storage_key", name="uq_evidence_files_storage_key"),
    )
    op.create_index(
        "ix_evidence_files_submission_created",
        "evidence_files",
        ["submission_id", "created_at"],
    )

    op.execute(
        """
        CREATE FUNCTION reject_evidence_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'evidence records are immutable';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_evidence_submissions_immutable
        BEFORE UPDATE OR DELETE ON evidence_submissions
        FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_evidence_files_immutable
        BEFORE UPDATE OR DELETE ON evidence_files
        FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    # Match submission write order (submission row, then file rows) and hold
    # both locks through the existence check and DROP statements.
    bind.execute(
        sa.text(
            "LOCK TABLE evidence_submissions, evidence_files "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    has_evidence = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM evidence_submissions) "
            "OR EXISTS (SELECT 1 FROM evidence_files)"
        )
    ).scalar_one()
    if has_evidence:
        raise RuntimeError(
            "Refusing to downgrade evidence schema while historical evidence exists"
        )

    op.drop_table("evidence_files")
    op.drop_table("evidence_submissions")
    op.drop_constraint("uq_tasks_id_project", "tasks", type_="unique")
    op.execute("DROP FUNCTION reject_evidence_mutation()")
