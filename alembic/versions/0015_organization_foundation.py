"""Add organization, membership-generation, tenant and audit foundations."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0015_organization_foundation"
down_revision: str | None = "0014_protocol_activation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, memberships, "
            "security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    state = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v4' AND state IN ('prepared','active') "
            "AND ((state = 'prepared' AND activation_case_id IS NULL "
            "AND activation_attestation_id IS NULL) OR "
            "(state = 'active' AND activation_case_id IS NOT NULL "
            "AND activation_attestation_id IS NOT NULL))) FROM security_protocol_state"
        )
    ).scalar_one()
    current_revision = bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
    if not state or current_revision != "0014_protocol_activation":
        raise RuntimeError("Refusing organization foundation upgrade: unsupported protocol state")

    # The v4 activation contract remains the provenance authority at 0015.
    # Extend its database guard to accept the additive organization revision,
    # while still requiring every attestation to bind to the current Alembic head.
    function_definition = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = current_schema() AND p.proname = "
            "'guard_security_protocol_activation' AND p.pronargs = 0"
        )
    ).scalar_one_or_none()
    old_guard = "version_num = '0014_protocol_activation'"
    new_guard = "version_num IN ('0014_protocol_activation', '0015_organization_foundation')"
    if function_definition is None or old_guard not in function_definition:
        raise RuntimeError("Refusing organization upgrade: activation guard is unsupported")
    bind.exec_driver_sql(function_definition.replace(old_guard, new_guard, 1))

    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_type", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="active", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "organization_type IN ('academic', 'corporate')", name="ck_organizations_valid_type"
        ),
        sa.CheckConstraint(
            "state IN ('active', 'suspended', 'archived')", name="ck_organizations_valid_state"
        ),
        sa.CheckConstraint(
            "length(name) BETWEEN 1 AND 160 AND name = btrim(name)",
            name="ck_organizations_name_trimmed_nonempty",
        ),
        sa.CheckConstraint(
            "created_at <= updated_at AND "
            "((state = 'active' AND suspended_at IS NULL AND archived_at IS NULL) OR "
            "(state = 'suspended' AND suspended_at IS NOT NULL AND archived_at IS NULL) OR "
            "(state = 'archived' AND archived_at IS NOT NULL))",
            name="ck_organizations_lifecycle_timestamps",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_organizations_state_created", "organizations", ["state", "created_at", "id"]
    )

    op.create_table(
        "organization_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("authorization_generation", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "created_at <= updated_at", name="ck_organization_memberships_timestamps"
        ),
        sa.CheckConstraint(
            "authorization_generation > 0",
            name="ck_organization_memberships_positive_generation",
        ),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id", "user_id", name="uq_organization_memberships_org_user"
        ),
        sa.UniqueConstraint(
            "organization_id", "id", "user_id", name="uq_organization_memberships_identity_binding"
        ),
    )
    op.create_index(
        "ix_organization_memberships_user",
        "organization_memberships",
        ["user_id", "organization_id"],
    )

    op.create_table(
        "organization_membership_episodes",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="active", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("offboarded_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "role IN ('owner', 'admin', 'member')", name="ck_org_membership_episodes_valid_role"
        ),
        sa.CheckConstraint(
            "state IN ('active', 'suspended', 'offboarded')",
            name="ck_org_membership_episodes_valid_state",
        ),
        sa.CheckConstraint("generation > 0", name="ck_org_membership_episodes_positive_generation"),
        sa.CheckConstraint(
            "created_at <= updated_at AND "
            "((state = 'active' AND suspended_at IS NULL AND offboarded_at IS NULL) OR "
            "(state = 'suspended' AND suspended_at IS NOT NULL AND offboarded_at IS NULL) OR "
            "(state = 'offboarded' AND offboarded_at IS NOT NULL))",
            name="ck_org_membership_episodes_lifecycle_timestamps",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "membership_id", "user_id"],
            [
                "organization_memberships.organization_id",
                "organization_memberships.id",
                "organization_memberships.user_id",
            ],
            name="fk_org_membership_episode_identity",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "membership_id", "generation", name="uq_org_membership_episode_generation"
        ),
        sa.UniqueConstraint(
            "organization_id",
            "id",
            "user_id",
            "generation",
            name="uq_org_membership_episode_provenance_binding",
        ),
    )
    op.create_index(
        "uq_org_membership_one_current_episode",
        "organization_membership_episodes",
        ["membership_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('active', 'suspended')"),
    )
    op.create_index(
        "uq_org_one_current_owner",
        "organization_membership_episodes",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("role = 'owner' AND state IN ('active', 'suspended')"),
    )
    op.create_index(
        "ix_org_membership_episode_user_generation",
        "organization_membership_episodes",
        ["organization_id", "user_id", "generation"],
    )

    op.create_table(
        "organization_audit_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_kind", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_membership_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_generation", sa.BigInteger(), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_membership_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_generation", sa.BigInteger(), nullable=True),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.clock_timestamp(),
            nullable=False,
        ),
        sa.Column(
            "metadata", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.CheckConstraint(
            "event_type IN ('organization.created', 'organization.lifecycle_changed', "
            "'organization.member.joined', 'organization.member.role_changed', "
            "'organization.member.suspended', 'organization.member.restored', "
            "'organization.member.offboarded', 'organization.owner.transferred')",
            name="ck_organization_audit_events_valid_type",
        ),
        sa.CheckConstraint(
            "actor_kind IN ('member', 'system') AND "
            "((actor_kind = 'system' AND actor_user_id IS NULL "
            "AND actor_membership_episode_id IS NULL AND actor_generation IS NULL) OR "
            "(actor_kind = 'member' AND actor_user_id IS NOT NULL "
            "AND actor_membership_episode_id IS NOT NULL AND actor_generation > 0))",
            name="ck_organization_audit_events_actor_binding",
        ),
        sa.CheckConstraint(
            "(target_user_id IS NULL AND target_membership_episode_id IS NULL "
            "AND target_generation IS NULL) OR "
            "(target_user_id IS NOT NULL AND target_membership_episode_id IS NOT NULL "
            "AND target_generation > 0)",
            name="ck_organization_audit_events_target_binding",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 4096 "
            "AND metadata - ARRAY['organization_type', 'from_state', 'to_state', 'from_role', "
            "'to_role', 'reason_code', 'old_generation', 'new_generation']::text[] = '{}'::jsonb "
            "AND (metadata->>'organization_type' IS NULL OR "
            "metadata->>'organization_type' IN ('academic', 'corporate')) "
            "AND (metadata->>'from_state' IS NULL OR "
            "metadata->>'from_state' IN ('active', 'suspended', 'archived')) "
            "AND (metadata->>'to_state' IS NULL OR "
            "metadata->>'to_state' IN ('active', 'suspended', 'archived')) "
            "AND (metadata->>'from_role' IS NULL OR "
            "metadata->>'from_role' IN ('owner', 'admin', 'member')) "
            "AND (metadata->>'to_role' IS NULL OR "
            "metadata->>'to_role' IN ('owner', 'admin', 'member')) "
            "AND (metadata->>'reason_code' IS NULL OR "
            "metadata->>'reason_code' IN ('member_request', 'policy', 'security', "
            "'organization_closure')) "
            "AND (metadata->'old_generation' IS NULL OR "
            "(jsonb_typeof(metadata->'old_generation') = 'number' "
            "AND (metadata->>'old_generation')::bigint > 0)) "
            "AND (metadata->'new_generation' IS NULL OR "
            "(jsonb_typeof(metadata->'new_generation') = 'number' "
            "AND (metadata->>'new_generation')::bigint > 0))",
            name="ck_organization_audit_events_metadata_shape",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_org_audit_organization",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name="fk_org_audit_actor_user", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["target_user_id"], ["users.id"], name="fk_org_audit_target_user", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "actor_membership_episode_id", "actor_user_id", "actor_generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_org_audit_actor_episode",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organization_id",
                "target_membership_episode_id",
                "target_user_id",
                "target_generation",
            ],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_org_audit_target_episode",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_organization_audit_events_org_time",
        "organization_audit_events",
        ["organization_id", "occurred_at", "id"],
    )
    op.create_index(
        "ix_organization_audit_events_actor_time",
        "organization_audit_events",
        ["actor_user_id", "occurred_at", "id"],
    )

    op.add_column(
        "projects",
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "projects",
        sa.Column("project_type", sa.String(length=16), server_default="academic", nullable=False),
    )
    op.create_check_constraint(
        "ck_projects_valid_project_type", "projects", "project_type IN ('academic', 'corporate')"
    )
    op.create_foreign_key(
        "fk_projects_organization",
        "projects",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_projects_id_organization_id", "projects", ["id", "organization_id"]
    )
    op.create_index("ix_projects_organization_id", "projects", ["organization_id"])

    op.execute(
        """
        CREATE FUNCTION guard_organization_lifecycle() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'organization history cannot be deleted'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.organization_type IS DISTINCT FROM OLD.organization_type
               OR NEW.created_at IS DISTINCT FROM OLD.created_at
               OR OLD.state = 'archived'
               OR (NEW.state <> OLD.state AND NOT (
                   (OLD.state = 'active' AND NEW.state IN ('suspended', 'archived'))
                   OR (OLD.state = 'suspended' AND NEW.state IN ('active', 'archived'))
               )) THEN
                RAISE EXCEPTION 'invalid organization lifecycle transition'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_organizations_lifecycle
        BEFORE UPDATE OR DELETE ON organizations
        FOR EACH ROW EXECUTE FUNCTION guard_organization_lifecycle();

        CREATE FUNCTION guard_organization_membership_identity() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'organization membership identities are retained'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
               OR NEW.user_id IS DISTINCT FROM OLD.user_id
               OR NEW.created_at IS DISTINCT FROM OLD.created_at
               OR NEW.authorization_generation < OLD.authorization_generation
               OR NEW.authorization_generation > OLD.authorization_generation + 1 THEN
                RAISE EXCEPTION 'invalid organization membership identity mutation'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.authorization_generation = OLD.authorization_generation + 1 AND (
                EXISTS (
                    SELECT 1 FROM organization_membership_episodes e
                    WHERE e.membership_id = OLD.id AND e.state IN ('active', 'suspended')
                ) OR NOT EXISTS (
                    SELECT 1 FROM organization_membership_episodes e
                    WHERE e.membership_id = OLD.id AND e.generation = OLD.authorization_generation
                      AND e.state = 'offboarded'
                )
            ) THEN
                RAISE EXCEPTION 'membership generation advances only after permanent offboarding'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_organization_membership_identity
        BEFORE UPDATE OR DELETE ON organization_memberships
        FOR EACH ROW EXECUTE FUNCTION guard_organization_membership_identity();

        CREATE FUNCTION guard_organization_membership_episode() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            current_generation bigint;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'organization membership episodes are immutable history'
                    USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                SELECT authorization_generation INTO current_generation
                FROM organization_memberships
                WHERE id = NEW.membership_id AND organization_id = NEW.organization_id
                  AND user_id = NEW.user_id;
                IF current_generation IS NULL OR current_generation <> NEW.generation THEN
                    RAISE EXCEPTION 'membership episode generation is stale'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
               OR NEW.membership_id IS DISTINCT FROM OLD.membership_id
               OR NEW.user_id IS DISTINCT FROM OLD.user_id
               OR NEW.generation IS DISTINCT FROM OLD.generation
               OR NEW.created_at IS DISTINCT FROM OLD.created_at
               OR OLD.state = 'offboarded'
               OR (NEW.state <> OLD.state AND NOT (
                   (OLD.state = 'active' AND NEW.state IN ('suspended', 'offboarded'))
                   OR (OLD.state = 'suspended' AND NEW.state IN ('active', 'offboarded'))
               )) THEN
                RAISE EXCEPTION 'invalid organization membership episode transition'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_organization_membership_episode
        BEFORE INSERT OR UPDATE OR DELETE ON organization_membership_episodes
        FOR EACH ROW EXECUTE FUNCTION guard_organization_membership_episode();

        CREATE FUNCTION guard_organization_audit_history() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' OR TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
                RAISE EXCEPTION 'organization audit history is immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.event_type = 'organization.created' AND (
               NEW.metadata->>'organization_type' IS NULL
               OR NEW.metadata - ARRAY['organization_type']::text[] <> '{}'::jsonb) THEN
                RAISE EXCEPTION 'organization creation audit metadata is incomplete'
                    USING ERRCODE = '23514';
            ELSIF NEW.event_type = 'organization.lifecycle_changed' AND
               (NEW.metadata->>'from_state' IS NULL OR NEW.metadata->>'to_state' IS NULL
                OR NEW.metadata - ARRAY['from_state', 'to_state']::text[] <> '{}'::jsonb) THEN
                RAISE EXCEPTION 'organization lifecycle audit metadata is incomplete'
                    USING ERRCODE = '23514';
            ELSIF NEW.event_type = 'organization.member.role_changed' AND
               (NEW.metadata->>'from_role' IS NULL OR NEW.metadata->>'to_role' IS NULL
                OR NEW.metadata - ARRAY['from_role', 'to_role']::text[] <> '{}'::jsonb) THEN
                RAISE EXCEPTION 'membership role audit metadata is incomplete'
                    USING ERRCODE = '23514';
            ELSIF NEW.event_type IN (
                'organization.member.suspended', 'organization.member.offboarded'
            ) AND (
               NEW.metadata->>'reason_code' IS NULL
               OR NEW.metadata - ARRAY['reason_code']::text[] <> '{}'::jsonb) THEN
                RAISE EXCEPTION 'membership terminal audit metadata is incomplete'
                    USING ERRCODE = '23514';
            ELSIF NEW.event_type = 'organization.owner.transferred' AND
               (NEW.metadata->>'old_generation' IS NULL
                OR NEW.metadata->>'new_generation' IS NULL
                OR NEW.metadata - ARRAY['old_generation', 'new_generation']::text[] <> '{}'::jsonb
               ) THEN
                RAISE EXCEPTION 'ownership transfer audit metadata is incomplete'
                    USING ERRCODE = '23514';
            ELSIF NEW.event_type IN (
                'organization.member.joined', 'organization.member.restored'
            ) AND
               NEW.metadata <> '{}'::jsonb THEN
                RAISE EXCEPTION 'membership audit metadata must be empty'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_organization_audit_immutable
        BEFORE UPDATE OR DELETE ON organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION guard_organization_audit_history();
        CREATE FUNCTION reject_organization_audit_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'organization audit history cannot be truncated'
                USING ERRCODE = '23514';
        END;
        $$;
        CREATE TRIGGER trg_organization_audit_no_truncate
        BEFORE TRUNCATE ON organization_audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION reject_organization_audit_truncate();

        CREATE FUNCTION enforce_one_current_organization_owner() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            affected_ids uuid[];
            affected_id uuid;
            org_state text;
            owner_count integer;
        BEGIN
            IF TG_TABLE_NAME = 'organizations' THEN
                IF TG_OP = 'DELETE' THEN
                    affected_ids := ARRAY[OLD.id];
                ELSE
                    affected_ids := ARRAY[NEW.id];
                END IF;
            ELSIF TG_OP = 'UPDATE' AND OLD.organization_id IS DISTINCT FROM NEW.organization_id THEN
                affected_ids := ARRAY[OLD.organization_id, NEW.organization_id];
            ELSIF TG_OP = 'DELETE' THEN
                affected_ids := ARRAY[OLD.organization_id];
            ELSE
                affected_ids := ARRAY[NEW.organization_id];
            END IF;
            FOREACH affected_id IN ARRAY affected_ids LOOP
                SELECT state INTO org_state FROM organizations WHERE id = affected_id;
                IF FOUND AND org_state <> 'archived' THEN
                    SELECT count(*) INTO owner_count
                    FROM organization_membership_episodes e
                    JOIN organization_memberships m
                      ON m.id = e.membership_id AND m.organization_id = e.organization_id
                     AND m.user_id = e.user_id AND m.authorization_generation = e.generation
                    WHERE e.organization_id = affected_id AND e.role = 'owner'
                      AND e.state IN ('active', 'suspended');
                    IF owner_count <> 1 THEN
                        RAISE EXCEPTION
                            'non-archived organization must have exactly one current owner'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
            END LOOP;
            RETURN NULL;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER ck_organization_has_one_owner
        AFTER INSERT OR UPDATE OR DELETE ON organizations
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION enforce_one_current_organization_owner();
        CREATE CONSTRAINT TRIGGER ck_org_membership_preserves_owner
        AFTER INSERT OR UPDATE OR DELETE ON organization_membership_episodes
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION enforce_one_current_organization_owner();
        CREATE CONSTRAINT TRIGGER ck_org_membership_identity_preserves_owner
        AFTER UPDATE OR DELETE ON organization_memberships
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION enforce_one_current_organization_owner();
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, memberships, "
            "organizations, organization_memberships, organization_membership_episodes, "
            "organization_audit_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    history = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM organizations) OR "
            "EXISTS (SELECT 1 FROM organization_memberships) OR "
            "EXISTS (SELECT 1 FROM organization_membership_episodes) OR "
            "EXISTS (SELECT 1 FROM organization_audit_events) OR "
            "EXISTS (SELECT 1 FROM projects WHERE organization_id IS NOT NULL "
            "OR project_type <> 'academic')"
        )
    ).scalar_one()
    if history:
        raise RuntimeError("Refusing organization downgrade with meaningful tenant history")

    function_definition = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = current_schema() AND p.proname = "
            "'guard_security_protocol_activation' AND p.pronargs = 0"
        )
    ).scalar_one_or_none()
    new_guard = "version_num IN ('0014_protocol_activation', '0015_organization_foundation')"
    old_guard = "version_num = '0014_protocol_activation'"
    if function_definition is None or new_guard not in function_definition:
        raise RuntimeError("Refusing organization downgrade: activation guard is unsupported")
    bind.exec_driver_sql(function_definition.replace(new_guard, old_guard, 1))

    op.execute(
        "DROP TRIGGER ck_org_membership_identity_preserves_owner ON organization_memberships"
    )
    op.execute("DROP TRIGGER ck_org_membership_preserves_owner ON organization_membership_episodes")
    op.execute("DROP TRIGGER ck_organization_has_one_owner ON organizations")
    op.execute("DROP TRIGGER trg_organization_audit_no_truncate ON organization_audit_events")
    op.execute("DROP TRIGGER trg_organization_audit_immutable ON organization_audit_events")
    op.execute(
        "DROP TRIGGER trg_organization_membership_episode ON organization_membership_episodes"
    )
    op.execute("DROP TRIGGER trg_organization_membership_identity ON organization_memberships")
    op.execute("DROP TRIGGER trg_organizations_lifecycle ON organizations")
    op.execute("DROP FUNCTION enforce_one_current_organization_owner()")
    op.execute("DROP FUNCTION reject_organization_audit_truncate()")
    op.execute("DROP FUNCTION guard_organization_audit_history()")
    op.execute("DROP FUNCTION guard_organization_membership_episode()")
    op.execute("DROP FUNCTION guard_organization_membership_identity()")
    op.execute("DROP FUNCTION guard_organization_lifecycle()")
    op.drop_index("ix_projects_organization_id", table_name="projects")
    op.drop_constraint("uq_projects_id_organization_id", "projects", type_="unique")
    op.drop_constraint("fk_projects_organization", "projects", type_="foreignkey")
    op.drop_constraint("ck_projects_valid_project_type", "projects", type_="check")
    op.drop_column("projects", "project_type")
    op.drop_column("projects", "organization_id")
    op.drop_table("organization_audit_events")
    op.drop_table("organization_membership_episodes")
    op.drop_index("ix_organization_memberships_user", table_name="organization_memberships")
    op.drop_table("organization_memberships")
    op.drop_index("ix_organizations_state_created", table_name="organizations")
    op.drop_table("organizations")
