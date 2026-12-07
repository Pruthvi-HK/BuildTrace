"""Keep the evidence database/storage pairing identity immutable.

Revision ID: 0006_immutable_storage_identity
Revises: 0005_evidence_storage_identity
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006_immutable_storage_identity"
down_revision: str | None = "0005_evidence_storage_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION reject_evidence_storage_identity_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'evidence storage identity is immutable';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_evidence_storage_identity_immutable
        BEFORE UPDATE OR DELETE ON evidence_storage_identities
        FOR EACH ROW EXECUTE FUNCTION reject_evidence_storage_identity_change()
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text("LOCK TABLE evidence_storage_identities IN ACCESS EXCLUSIVE MODE")
    )
    has_identity = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM evidence_storage_identities)")
    ).scalar_one()
    if has_identity:
        raise RuntimeError(
            "Refusing to downgrade: the initialized storage identity must remain immutable"
        )
    op.execute(
        "DROP TRIGGER trg_evidence_storage_identity_immutable "
        "ON evidence_storage_identities"
    )
    op.execute("DROP FUNCTION reject_evidence_storage_identity_change()")
