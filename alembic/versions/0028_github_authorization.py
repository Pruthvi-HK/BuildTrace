"""Persist single-use, credential-free GitHub authorization attempts."""

import sqlalchemy as sa

from alembic import op

revision = "0028_github_authorization"
down_revision = "0027_github_connections"
branch_labels = None
depends_on = None

OLD = "'0027_github_connections')"
NEW = "'0027_github_connections', '0028_github_authorization')"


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


def upgrade():
    _guard(OLD, NEW)
    op.create_table(
        "github_authorization_attempts",
        sa.Column("project_id", sa.Uuid(), primary_key=True),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("state_digest", sa.String(64), nullable=False),
        sa.Column("session_digest", sa.String(64), nullable=False),
        sa.Column("challenge", sa.String(43), nullable=False),
        sa.Column("purpose", sa.String(12), nullable=False),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("page", sa.Integer(), nullable=False),
        sa.Column("selected_repository_id", sa.BigInteger()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_github_attempt_authority",
            ondelete="RESTRICT",
        ),
    )

    op.create_table(
        "github_sync_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("connection_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("stream", sa.String(16), nullable=False),
        sa.Column("page", sa.Integer(), nullable=False),
        sa.Column("review_number", sa.BigInteger(), nullable=False),
        sa.Column("pages_processed", sa.Integer(), nullable=False),
        sa.Column("commit_tip", sa.String(40)),
        sa.Column("failures", sa.Integer(), nullable=False),
        sa.Column("fence", sa.Uuid()),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["connection_id"], ["github_repository_connections.id"], ondelete="RESTRICT"
        ),
    )
    active = sa.text("state IN ('pending', 'running')")
    op.create_index(
        "uq_github_connection_pending_sync",
        "github_sync_jobs",
        ["connection_id"],
        unique=True,
        postgresql_where=active,
    )
    op.create_index(
        "ix_github_sync_ready",
        "github_sync_jobs",
        ["due_at", "id"],
        postgresql_where=active,
    )
    op.create_table(
        "github_imported_resources",
        sa.Column("connection_id", sa.Uuid(), primary_key=True),
        sa.Column("kind", sa.String(16), primary_key=True),
        sa.Column("external_id", sa.String(40), primary_key=True),
        sa.Column("actor_id", sa.BigInteger()),
        sa.Column("number", sa.BigInteger()),
        sa.Column("parent_number", sa.BigInteger()),
        sa.Column("state", sa.String(20)),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("provider_at", sa.DateTime(timezone=True)),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["connection_id"], ["github_repository_connections.id"], ondelete="RESTRICT"
        ),
    )
    op.create_index(
        "ix_github_imported_resource_number",
        "github_imported_resources",
        ["connection_id", "kind", "number"],
    )


def downgrade():
    _guard(NEW, OLD)
    connection = op.get_bind()
    connection.exec_driver_sql(
        "LOCK TABLE github_sync_jobs, github_imported_resources IN ACCESS EXCLUSIVE MODE"
    )
    if connection.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM github_sync_jobs) OR "
        "EXISTS (SELECT 1 FROM github_imported_resources)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with GitHub synchronization history")
    op.drop_table("github_imported_resources")
    op.drop_table("github_sync_jobs")
    # Pending attempts are ephemeral and must be reinitiated after rollback.
    op.drop_table("github_authorization_attempts")
