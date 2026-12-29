"""Durable signed webhook observations and connection-scoped processing."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0029_github_webhooks"
down_revision = "0028_github_authorization"
branch_labels = None
depends_on = None

OLD = "'0028_github_authorization')"
NEW = "'0028_github_authorization', '0029_github_webhooks')"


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


def upgrade():
    _guard(OLD, NEW)
    op.add_column("github_imported_resources", sa.Column("snapshot_at", sa.DateTime(timezone=True)))
    op.create_table(
        "github_webhook_deliveries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("app_id", sa.BigInteger(), nullable=False),
        sa.Column("provider_id", sa.Uuid(), nullable=False),
        sa.Column("body_digest", sa.String(64), nullable=False),
        sa.Column("event", sa.String(32), nullable=False),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observation", JSONB, nullable=False),
        sa.UniqueConstraint("app_id", "provider_id", name="uq_github_delivery_identity"),
        sa.UniqueConstraint("app_id", "body_digest", name="uq_github_delivery_body"),
        sa.CheckConstraint(
            "octet_length(observation::text) <= 16384", name="ck_github_delivery_size"
        ),
    )
    op.create_table(
        "github_webhook_targets",
        sa.Column("delivery_id", sa.Uuid(), primary_key=True),
        sa.Column("connection_id", sa.Uuid(), primary_key=True),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("fence", sa.Uuid()),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["delivery_id"], ["github_webhook_deliveries.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["connection_id"], ["github_repository_connections.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "(state = 'running' AND fence IS NOT NULL AND finished_at IS NULL) OR "
            "(state = 'pending' AND fence IS NULL AND finished_at IS NULL) OR "
            "(state IN ('completed','suppressed','failed') AND fence IS NULL "
            "AND finished_at IS NOT NULL)",
            name="ck_github_webhook_work_state",
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_github_webhook_work_attempts"),
    )
    op.create_index(
        "ix_github_webhook_ready",
        "github_webhook_targets",
        ["due_at", "delivery_id", "connection_id"],
        postgresql_where=sa.text("state IN ('pending', 'running')"),
    )
    op.create_index(
        "ix_github_webhook_connection", "github_webhook_targets", ["connection_id", "delivery_id"]
    )
    op.create_index(
        "ix_github_webhook_installation",
        "github_repository_connections",
        ["app_id", "installation_id", "repository_id", "id"],
        postgresql_where=sa.text("ended_at IS NULL"),
    )


def downgrade():
    connection = _guard(NEW, OLD)
    connection.exec_driver_sql("LOCK TABLE github_webhook_deliveries IN ACCESS EXCLUSIVE MODE")
    if connection.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM github_webhook_deliveries) OR "
        "EXISTS (SELECT 1 FROM github_imported_resources WHERE snapshot_at IS NOT NULL)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with GitHub webhook history")
    op.drop_index("ix_github_webhook_installation", table_name="github_repository_connections")
    op.drop_table("github_webhook_targets")
    op.drop_table("github_webhook_deliveries")
    op.drop_column("github_imported_resources", "snapshot_at")
