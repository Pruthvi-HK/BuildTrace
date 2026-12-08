"""Add immutable final evidence reviews.

Revision ID: 0008_evidence_reviews
Revises: 0007_identity_truncate_guard
"""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0008_evidence_reviews"
down_revision: str | None = "0007_identity_truncate_guard"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "evidence_reviews",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("reviewer_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("feedback", sa.String(length=5000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "decision IN ('approved', 'changes_requested', 'rejected')",
            name="ck_evidence_reviews_valid_decision",
        ),
        sa.CheckConstraint(
            "feedback IS NULL OR (char_length(feedback) BETWEEN 1 AND 5000 "
            "AND feedback = btrim(feedback, "
            "chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || "
            "chr(28) || chr(29) || chr(30) || chr(31) || chr(32) || "
            "chr(133) || chr(160) || chr(5760) || "
            "chr(8192) || chr(8193) || chr(8194) || chr(8195) || "
            "chr(8196) || chr(8197) || chr(8198) || chr(8199) || "
            "chr(8200) || chr(8201) || chr(8202) || "
            "chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288)) "
            "AND char_length(btrim(feedback, "
            "chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || "
            "chr(28) || chr(29) || chr(30) || chr(31) || chr(32) || "
            "chr(133) || chr(160) || chr(5760) || "
            "chr(8192) || chr(8193) || chr(8194) || chr(8195) || "
            "chr(8196) || chr(8197) || chr(8198) || chr(8199) || "
            "chr(8200) || chr(8201) || chr(8202) || "
            "chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288))) > 0)",
            name="ck_evidence_reviews_valid_feedback",
        ),
        sa.CheckConstraint(
            "decision = 'approved' OR feedback IS NOT NULL",
            name="ck_evidence_reviews_feedback_required",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"],
            name="fk_evidence_reviews_project_id_projects", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_user_id"], ["users.id"],
            name="fk_evidence_reviews_reviewer_user_id_users", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["submission_id", "project_id"],
            ["evidence_submissions.id", "evidence_submissions.project_id"],
            name="fk_evidence_reviews_submission_project", ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("submission_id", name="uq_evidence_reviews_submission"),
    )
    op.create_index(
        "ix_evidence_reviews_project_created",
        "evidence_reviews",
        ["project_id", "created_at", "id"],
        unique=False,
    )
    op.execute(
        """
        CREATE FUNCTION reject_evidence_self_review() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE submitter_id uuid;
        BEGIN
            SELECT submitted_by_user_id INTO submitter_id
            FROM evidence_submissions
            WHERE id = NEW.submission_id AND project_id = NEW.project_id;
            IF submitter_id IS NOT NULL AND submitter_id = NEW.reviewer_user_id THEN
                RAISE EXCEPTION 'evidence submitters cannot review their own submission'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_evidence_reviews_no_self_review
        BEFORE INSERT ON evidence_reviews
        FOR EACH ROW EXECUTE FUNCTION reject_evidence_self_review();
        CREATE TRIGGER trg_evidence_reviews_immutable
        BEFORE UPDATE OR DELETE ON evidence_reviews
        FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();
        CREATE TRIGGER trg_evidence_reviews_no_truncate
        BEFORE TRUNCATE ON evidence_reviews
        FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_truncate();
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    # Hold the relation lock from the history check through DROP so inserts
    # cannot race a successful downgrade.
    # Match project-scoped writes: their first lock is the project row. DROP
    # TABLE also needs exclusive locks on its FK parent relations, so acquire
    # those first and in order to prevent a parent/review lock cycle.
    bind.execute(
        sa.text(
            "LOCK TABLE projects, evidence_submissions, evidence_reviews "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    has_reviews = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM evidence_reviews)")
    ).scalar_one()
    if has_reviews:
        raise RuntimeError("Refusing to downgrade: evidence review history exists")
    op.drop_index("ix_evidence_reviews_project_created", table_name="evidence_reviews")
    op.drop_table("evidence_reviews")
    op.execute("DROP FUNCTION reject_evidence_self_review()")
