"""Add durable encrypted organization invitation delivery."""

import sqlalchemy as sa

from alembic import op

revision = "0031_invitation_outbox"
down_revision = "0030_github_development"
branch_labels = None
depends_on = None


OLD = "'0030_github_development')"
NEW = "'0030_github_development', '0031_invitation_outbox')"


def _guard(old, new):
    connection = op.get_bind()
    connection.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
    connection.exec_driver_sql(
        "LOCK TABLE platform_security_governance, security_protocol_state IN ACCESS EXCLUSIVE MODE"
    )
    definition = connection.exec_driver_sql("""
        SELECT pg_get_functiondef(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = current_schema()
          AND p.proname = 'guard_security_protocol_activation' AND p.pronargs = 0
    """).scalar_one()
    if definition.count(old) != 1:
        raise RuntimeError("Unexpected security protocol revision guard")
    connection.exec_driver_sql(definition.replace(old, new, 1))
    return connection


def upgrade() -> None:
    _guard(OLD, NEW)
    op.create_table(
        "organization_invitation_outbox",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "invitation_id",
            sa.Uuid(),
            sa.ForeignKey("organization_invitations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary()),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("attempts", sa.SmallInteger(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fence", sa.Uuid()),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint("key_version > 0", name="ck_invitation_outbox_key"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_invitation_outbox_nonce"),
        sa.CheckConstraint(
            "ciphertext IS NULL OR octet_length(ciphertext) BETWEEN 17 AND 8192",
            name="ck_invitation_outbox_ciphertext",
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND 8", name="ck_invitation_outbox_attempts"),
        sa.CheckConstraint(
            "(state = 'pending' AND ciphertext IS NOT NULL AND fence IS NULL "
            "AND lease_until IS NULL) OR "
            "(state = 'leased' AND ciphertext IS NOT NULL AND fence IS NOT NULL "
            "AND lease_until IS NOT NULL) OR "
            "(state IN ('sent', 'terminal') AND ciphertext IS NULL AND fence IS NULL "
            "AND lease_until IS NULL)",
            name="ck_invitation_outbox_state",
        ),
        sa.UniqueConstraint("invitation_id", name="uq_invitation_outbox_invitation"),
        sa.UniqueConstraint("key_version", "nonce", name="uq_invitation_outbox_nonce"),
    )
    op.create_index(
        "ix_invitation_outbox_due", "organization_invitation_outbox", ["state", "due_at", "id"]
    )


def downgrade() -> None:
    connection = op.get_bind()
    connection.exec_driver_sql("LOCK TABLE organization_invitation_outbox IN ACCESS EXCLUSIVE MODE")
    if connection.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM organization_invitation_outbox)"
    ).scalar_one():
        raise RuntimeError("Refusing to discard organization invitation delivery history")
    op.drop_table("organization_invitation_outbox")
    _guard(NEW, OLD)
