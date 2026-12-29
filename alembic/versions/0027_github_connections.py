"""Create project-scoped GitHub repository connection history."""

import sqlalchemy as sa

from alembic import op

revision = "0027_github_connections"
down_revision = "0026_deadline_reminders"
branch_labels = None
depends_on = None

OLD = "'0026_deadline_reminders')"
NEW = "'0026_deadline_reminders', '0027_github_connections')"
TABLE = "github_repository_connections"


def _guard(old, new):
    bind = op.get_bind()
    bind.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
    bind.exec_driver_sql(
        "LOCK TABLE platform_security_governance, security_protocol_state IN ACCESS EXCLUSIVE MODE"
    )
    definition = bind.exec_driver_sql("""
        SELECT pg_get_functiondef(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = current_schema()
          AND p.proname = 'guard_security_protocol_activation' AND p.pronargs = 0
    """).scalar_one()
    if definition.count(old) != 1:
        raise RuntimeError("Unexpected security protocol revision guard")
    bind.exec_driver_sql(definition.replace(old, new, 1))
    return bind


def upgrade():
    bind = _guard(OLD, NEW)
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("consent_membership_id", sa.Uuid(), nullable=False),
        sa.Column("consent_user_id", sa.Uuid(), nullable=False),
        *[
            sa.Column(name, sa.BigInteger(), nullable=False)
            for name in (
                "app_id",
                "installation_id",
                "repository_id",
                "owner_id",
                "github_authorizer_id",
            )
        ],
        sa.Column("repository_name", sa.String(100), nullable=False),
        sa.Column("owner_login", sa.String(100), nullable=False),
        sa.Column("private", sa.Boolean(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["project_id", "consent_membership_id", "consent_user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_github_connection_authority",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "app_id > 0 AND installation_id > 0 AND repository_id > 0 "
            "AND owner_id > 0 AND github_authorizer_id > 0",
            name="ck_github_connection_external_ids",
        ),
        sa.CheckConstraint(
            "((state = 'connected' AND ended_at IS NULL) OR "
            "(state IN ('revoked', 'disconnected') AND ended_at IS NOT NULL "
            "AND ended_at >= authorized_at))",
            name="ck_github_connection_lifecycle",
        ),
    )
    op.create_index(
        "uq_github_project_active_repository",
        TABLE,
        ["project_id", "repository_id"],
        unique=True,
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.create_index("ix_github_project_connection_history", TABLE, ["project_id", "id"])
    bind.exec_driver_sql("""
        CREATE FUNCTION preserve_github_connection() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF OLD.ended_at IS NULL AND
                   (to_jsonb(NEW) - ARRAY['state', 'ended_at']) =
                   (to_jsonb(OLD) - ARRAY['state', 'ended_at']) THEN
                    RETURN NEW;
                END IF;
            END IF;
            RAISE EXCEPTION 'GitHub connection history is immutable'
                USING ERRCODE = 'integrity_constraint_violation';
        END;
        $$;
        CREATE TRIGGER preserve_github_connection_row
            BEFORE UPDATE OR DELETE ON github_repository_connections
            FOR EACH ROW EXECUTE FUNCTION preserve_github_connection();
        CREATE TRIGGER preserve_github_connection_table
            BEFORE TRUNCATE ON github_repository_connections
            FOR EACH STATEMENT EXECUTE FUNCTION preserve_github_connection();
    """)


def downgrade():
    bind = _guard(NEW, OLD)
    bind.exec_driver_sql("LOCK TABLE github_repository_connections IN ACCESS EXCLUSIVE MODE")
    if bind.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM github_repository_connections)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with GitHub connection history")
    op.drop_table(TABLE)
    bind.exec_driver_sql("DROP FUNCTION preserve_github_connection()")
