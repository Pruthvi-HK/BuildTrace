"""Protect the permanent evidence storage identity from TRUNCATE.

Revision ID: 0007_identity_truncate_guard
Revises: 0006_immutable_storage_identity
"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0007_identity_truncate_guard"
down_revision: str | None = "0006_immutable_storage_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TRIGGER trg_evidence_storage_identity_no_truncate "
        "BEFORE TRUNCATE ON evidence_storage_identities "
        "FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_storage_identity_change()"
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("LOCK TABLE evidence_storage_identities IN ACCESS EXCLUSIVE MODE"))
    has_identity = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM evidence_storage_identities)")
    ).scalar_one()
    if has_identity:
        raise RuntimeError(
            "Refusing to downgrade: the initialized storage identity must remain immutable"
        )
    op.execute(
        "DROP TRIGGER trg_evidence_storage_identity_no_truncate "
        "ON evidence_storage_identities"
    )
