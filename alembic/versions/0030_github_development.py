"""Task links and verified GitHub contributor ownership."""

import sqlalchemy as sa

from alembic import op

revision = "0030_github_development"
down_revision = "0029_github_webhooks"
branch_labels = None
depends_on = None

OLD = "'0029_github_webhooks')"
NEW = "'0029_github_webhooks', '0030_github_development')"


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
    connection = _guard(OLD, NEW)
    op.create_index(
        "ix_github_resource_contributor", "github_imported_resources", ["connection_id", "actor_id"]
    )
    op.create_unique_constraint(
        "uq_github_connection_project", "github_repository_connections", ["id", "project_id"]
    )
    op.create_table(
        "github_contributors",
        sa.Column("provider_id", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("login", sa.String(100), nullable=False),
        sa.Column("account_type", sa.String(16), nullable=False),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "github_identity_attempts",
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True
        ),
        sa.Column("state_digest", sa.String(64), nullable=False),
        sa.Column("session_digest", sa.String(64), nullable=False),
        sa.Column("challenge", sa.String(43), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "github_identity_mappings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
        ),
        sa.Column(
            "provider_id",
            sa.BigInteger(),
            sa.ForeignKey("github_contributors.provider_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("membership_epoch", sa.BigInteger(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= verified_at", name="ck_github_mapping_end"
        ),
    )
    active = sa.text("ended_at IS NULL")
    op.create_index(
        "uq_github_mapping_user",
        "github_identity_mappings",
        ["user_id"],
        unique=True,
        postgresql_where=active,
    )
    op.create_index(
        "uq_github_mapping_provider",
        "github_identity_mappings",
        ["provider_id"],
        unique=True,
        postgresql_where=active,
    )
    op.create_table(
        "github_task_links",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *[
            sa.Column(name, sa.Uuid(), nullable=False)
            for name in (
                "project_id",
                "task_id",
                "connection_id",
                "created_by",
                "created_membership_id",
            )
        ],
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("external_id", sa.String(40), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_by", sa.Uuid()),
        sa.Column("removed_membership_id", sa.Uuid()),
        sa.Column("removed_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            ondelete="RESTRICT",
            name="fk_github_link_task",
        ),
        sa.ForeignKeyConstraint(
            ["connection_id", "project_id"],
            ["github_repository_connections.id", "github_repository_connections.project_id"],
            ondelete="RESTRICT",
            name="fk_github_link_connection",
        ),
        sa.ForeignKeyConstraint(
            ["connection_id", "kind", "external_id"],
            [
                "github_imported_resources.connection_id",
                "github_imported_resources.kind",
                "github_imported_resources.external_id",
            ],
            ondelete="RESTRICT",
            name="fk_github_link_resource",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "created_membership_id", "created_by"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_github_link_created_by",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "removed_membership_id", "removed_by"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_github_link_removed_by",
        ),
        sa.CheckConstraint(
            "(removed_at IS NULL AND removed_by IS NULL AND removed_membership_id IS NULL) OR "
            "(removed_at >= created_at AND removed_at IS NOT NULL AND removed_by IS NOT NULL "
            "AND removed_membership_id IS NOT NULL)",
            name="ck_github_link_removal",
        ),
    )
    op.create_index(
        "uq_github_link_active",
        "github_task_links",
        ["task_id", "connection_id", "kind", "external_id"],
        unique=True,
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.create_index("ix_github_task_link_history", "github_task_links", ["task_id", "id"])
    connection.exec_driver_sql("""
        CREATE FUNCTION end_github_attribution() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF TG_TABLE_NAME = 'github_task_links' THEN
                    IF OLD.removed_at IS NULL AND NEW.removed_at IS NOT NULL
                       AND (to_jsonb(OLD)
                             - ARRAY['removed_at','removed_by','removed_membership_id'])
                         = (to_jsonb(NEW)
                             - ARRAY['removed_at','removed_by','removed_membership_id'])
                    THEN RETURN NEW; END IF;
                ELSIF OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL
                      AND (to_jsonb(OLD) - 'ended_at') = (to_jsonb(NEW) - 'ended_at')
                THEN RETURN NEW;
                END IF;
            END IF;
            RAISE EXCEPTION 'GitHub attribution history is immutable'
              USING ERRCODE = 'integrity_constraint_violation';
        END;
        $$;
        CREATE TRIGGER preserve_github_task_link BEFORE UPDATE OR DELETE ON github_task_links
            FOR EACH ROW EXECUTE FUNCTION end_github_attribution();
        CREATE TRIGGER preserve_github_identity_mapping
            BEFORE UPDATE OR DELETE ON github_identity_mappings
            FOR EACH ROW EXECUTE FUNCTION end_github_attribution();
    """)


def downgrade():
    connection = _guard(NEW, OLD)
    connection.exec_driver_sql(
        "LOCK TABLE github_task_links, github_identity_mappings, github_contributors "
        "IN ACCESS EXCLUSIVE MODE"
    )
    if connection.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM github_task_links) OR "
        "EXISTS (SELECT 1 FROM github_identity_mappings) OR "
        "EXISTS (SELECT 1 FROM github_contributors)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with GitHub development history")
    op.drop_index("ix_github_resource_contributor", table_name="github_imported_resources")
    op.drop_table("github_task_links")
    op.drop_table("github_identity_mappings")
    op.drop_table("github_identity_attempts")
    op.drop_table("github_contributors")
    connection.exec_driver_sql("DROP FUNCTION end_github_attribution()")
    op.drop_constraint(
        "uq_github_connection_project", "github_repository_connections", type_="unique"
    )
