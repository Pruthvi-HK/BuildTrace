"""Add tenant-bound project divisions and membership provenance."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0019_project_tenant_integrity"
down_revision: str | None = "0018_invitation_integrity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_REVISIONS = (
    "version_num IN ('0014_protocol_activation', '0015_organization_foundation', "
    "'0016_organization_operations', '0017_invitation_rate_limits', '0018_invitation_integrity')"
)
NEW_REVISIONS = (
    "version_num IN ('0014_protocol_activation', '0015_organization_foundation', "
    "'0016_organization_operations', '0017_invitation_rate_limits', "
    "'0018_invitation_integrity', '0019_project_tenant_integrity')"
)
OLD_AUDIT_TYPES = (
    "event_type IN ('organization.created', 'organization.lifecycle_changed', "
    "'organization.member.joined', 'organization.member.role_changed', "
    "'organization.member.suspended', 'organization.member.restored', "
    "'organization.member.offboarded', 'organization.owner.transferred', "
    "'organization.department.changed', 'organization.team.changed', "
    "'organization.invitation.created', 'organization.invitation.cancelled', "
    "'organization.invitation.accepted')"
)
NEW_AUDIT_TYPES = (
    "event_type IN ('organization.created', 'organization.lifecycle_changed', "
    "'organization.member.joined', 'organization.member.role_changed', "
    "'organization.member.suspended', 'organization.member.restored', "
    "'organization.member.offboarded', 'organization.owner.transferred', "
    "'organization.department.changed', 'organization.team.changed', "
    "'organization.invitation.created', 'organization.invitation.cancelled', "
    "'organization.invitation.accepted', 'organization.project.created', "
    "'organization.project.changed', 'organization.project.member_changed', "
    "'organization.project.leadership_transferred', 'organization.project.cleanup')"
)


def _replace_guard(bind: sa.Connection, expected: str, replacement: str) -> None:
    function = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid=p.pronamespace "
            "WHERE n.nspname=current_schema() "
            "AND p.proname='guard_security_protocol_activation' AND p.pronargs=0"
        )
    ).scalar_one_or_none()
    if function is None or expected not in function:
        raise RuntimeError("Refusing Phase 6 migration: protocol revision guard is unsupported")
    bind.exec_driver_sql(function.replace(expected, replacement, 1))


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout='5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout='60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, security_protocol_state, projects, "
            "memberships, organizations, organization_memberships, "
            "organization_membership_episodes, organization_audit_events, teams, departments "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    current = bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
    if current != "0018_invitation_integrity":
        raise RuntimeError("Refusing project tenant migration at unsupported revision")
    preexisting_linked_projects = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM projects WHERE organization_id IS NOT NULL)")
    ).scalar_one()
    if preexisting_linked_projects:
        raise RuntimeError(
            "Refusing to infer historical tenant project grants without recorded provenance"
        )
    _replace_guard(bind, OLD_REVISIONS, NEW_REVISIONS)
    op.create_unique_constraint(
        "uq_organization_memberships_org_id",
        "organization_memberships",
        ["organization_id", "id"],
    )

    op.add_column("projects", sa.Column("department_id", sa.Uuid(), nullable=True))
    op.add_column("projects", sa.Column("team_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_projects_department_tenant",
        "projects",
        "departments",
        ["organization_id", "department_id"],
        ["organization_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_projects_team_tenant",
        "projects",
        "teams",
        ["organization_id", "team_id"],
        ["organization_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_projects_divisions_require_organization",
        "projects",
        "(organization_id IS NULL AND department_id IS NULL AND team_id IS NULL) OR "
        "organization_id IS NOT NULL",
    )
    op.execute(
        """
        CREATE FUNCTION guard_project_division_association() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE team_department UUID;
        BEGIN
          IF NEW.organization_id IS NULL AND (
            NEW.department_id IS NOT NULL OR NEW.team_id IS NOT NULL
          ) THEN
            RAISE EXCEPTION 'independent projects cannot bind organization divisions'
              USING ERRCODE='23514';
          END IF;
          IF NEW.team_id IS NOT NULL AND NEW.department_id IS NOT NULL THEN
            SELECT department_id INTO team_department FROM teams
            WHERE organization_id=NEW.organization_id AND id=NEW.team_id
            FOR SHARE;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'project team is outside its organization'
                USING ERRCODE='23503';
            END IF;
            IF team_department IS NOT NULL
              AND team_department IS DISTINCT FROM NEW.department_id THEN
              RAISE EXCEPTION 'project department does not match its team department'
                USING ERRCODE='23514';
            END IF;
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER trg_project_division_association
          BEFORE INSERT OR UPDATE OF organization_id, department_id, team_id ON projects
          FOR EACH ROW EXECUTE FUNCTION guard_project_division_association();
        CREATE FUNCTION guard_team_project_association() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM 1 FROM projects p WHERE p.organization_id=NEW.organization_id
            AND p.team_id=NEW.id ORDER BY p.id FOR UPDATE;
          IF NEW.department_id IS NOT NULL AND EXISTS (
            SELECT 1 FROM projects p WHERE p.organization_id=NEW.organization_id
              AND p.team_id=NEW.id AND p.department_id IS NOT NULL
              AND p.department_id IS DISTINCT FROM NEW.department_id
          ) THEN
            RAISE EXCEPTION 'team department conflicts with a project association'
              USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER trg_team_project_association
          BEFORE UPDATE OF organization_id, department_id ON teams
          FOR EACH ROW EXECUTE FUNCTION guard_team_project_association();
        """
    )

    op.add_column("memberships", sa.Column("organization_id", sa.Uuid(), nullable=True))
    op.add_column("memberships", sa.Column("organization_membership_id", sa.Uuid(), nullable=True))
    op.add_column(
        "memberships",
        sa.Column("organization_authorization_generation", sa.BigInteger(), nullable=True),
    )
    bind.execute(
        sa.text(
            "UPDATE memberships AS m SET organization_id=p.organization_id "
            "FROM projects AS p WHERE p.id=m.project_id AND p.organization_id IS NOT NULL"
        )
    )
    op.create_foreign_key(
        "fk_memberships_project_tenant",
        "memberships",
        "projects",
        ["project_id", "organization_id"],
        ["id", "organization_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_memberships_org_identity",
        "memberships",
        "organization_memberships",
        ["organization_id", "organization_membership_id", "user_id"],
        ["organization_id", "id", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_memberships_tenant_provenance_shape",
        "memberships",
        "(organization_id IS NULL AND organization_membership_id IS NULL AND "
        "organization_authorization_generation IS NULL) OR "
        "(organization_id IS NOT NULL AND ((organization_membership_id IS NULL AND "
        "organization_authorization_generation IS NULL) OR "
        "(organization_membership_id IS NOT NULL AND "
        "organization_authorization_generation IS NOT NULL AND "
        "organization_authorization_generation > 0)))",
    )
    op.create_index(
        "ix_memberships_org_generation",
        "memberships",
        ["organization_id", "organization_membership_id", "organization_authorization_generation"],
        postgresql_where=sa.text("organization_id IS NOT NULL AND left_at IS NULL"),
    )
    op.execute(
        """
        CREATE FUNCTION guard_project_membership_tenant_generation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE current_generation BIGINT;
        BEGIN
          IF NEW.organization_id IS NULL THEN
            IF NEW.organization_membership_id IS NOT NULL
              OR NEW.organization_authorization_generation IS NOT NULL THEN
              RAISE EXCEPTION 'independent project membership cannot carry tenant provenance'
                USING ERRCODE='23514';
            END IF;
            RETURN NEW;
          END IF;
          IF NEW.left_at IS NOT NULL THEN
            RETURN NEW;
          END IF;
          IF NEW.organization_membership_id IS NULL
            OR NEW.organization_authorization_generation IS NULL THEN
            RAISE EXCEPTION 'active organization project membership requires tenant provenance'
              USING ERRCODE='23514';
          END IF;
          SELECT authorization_generation INTO current_generation
          FROM organization_memberships
          WHERE organization_id=NEW.organization_id
            AND id=NEW.organization_membership_id AND user_id=NEW.user_id;
          IF current_generation IS NULL
            OR NEW.organization_authorization_generation <> current_generation THEN
            RAISE EXCEPTION 'project membership tenant generation is stale'
              USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER trg_project_membership_tenant_generation "
        "BEFORE INSERT OR UPDATE OF project_id, user_id, organization_id, "
        "organization_membership_id, organization_authorization_generation, left_at "
        "ON memberships FOR EACH ROW "
        "EXECUTE FUNCTION guard_project_membership_tenant_generation()"
    )

    op.create_table(
        "organization_lifecycle_operations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_membership_id", sa.Uuid(), nullable=False),
        sa.Column("target_generation", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("cursor_project_id", sa.Uuid(), nullable=True),
        sa.Column("attempt_count", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_token", sa.Uuid(), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("safe_failure_code", sa.String(32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "state IN ('pending', 'leased', 'retry', 'completed', 'terminal')",
            name="ck_org_lifecycle_state",
        ),
        sa.CheckConstraint(
            "target_generation > 0 AND attempt_count BETWEEN 0 AND 32",
            name="ck_org_lifecycle_generation_attempts",
        ),
        sa.CheckConstraint(
            "updated_at >= created_at AND available_at >= created_at AND "
            "(completed_at IS NULL OR completed_at >= created_at)",
            name="ck_org_lifecycle_timestamps",
        ),
        sa.CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_org_lifecycle_lease_shape",
        ),
        sa.CheckConstraint(
            "(state = 'completed' AND completed_at IS NOT NULL AND safe_failure_code IS NULL) OR "
            "(state = 'terminal' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state = 'retry' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state IN ('pending', 'leased') AND completed_at IS NULL "
            "AND safe_failure_code IS NULL)",
            name="ck_org_lifecycle_terminal_shape",
        ),
        sa.CheckConstraint(
            "safe_failure_code IS NULL OR safe_failure_code IN "
            "('invariant_violation', 'attempts_exhausted', 'retryable_failure')",
            name="ck_org_lifecycle_failure_code",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_membership_id"],
            ["organization_memberships.organization_id", "organization_memberships.id"],
            ondelete="RESTRICT",
            name="fk_org_lifecycle_identity",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "organization_membership_id",
            "target_generation",
            name="uq_org_lifecycle_generation",
        ),
    )
    op.create_index(
        "ix_org_lifecycle_due",
        "organization_lifecycle_operations",
        ["state", "available_at", "created_at", "id"],
    )

    op.drop_constraint(
        "ck_organization_audit_events_valid_type", "organization_audit_events", type_="check"
    )
    op.drop_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_organization_audit_events_valid_type",
        "organization_audit_events",
        NEW_AUDIT_TYPES,
    )
    op.create_check_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        "jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 4096 "
        "AND metadata - ARRAY['organization_type', 'from_state', 'to_state', 'from_role', "
        "'to_role', 'reason_code', 'old_generation', 'new_generation', 'resource_kind', "
        "'resource_state', 'role', 'project_type', 'project_role', 'project_id']::text[] "
        "= '{}'::jsonb",
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout='5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout='60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, security_protocol_state, projects, "
            "memberships, organizations, organization_memberships, "
            "organization_membership_episodes, organization_audit_events, "
            "organization_lifecycle_operations, teams, departments "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    revision_row = bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
    if revision_row != "0019_project_tenant_integrity":
        raise RuntimeError("Refusing project tenant downgrade at unsupported revision")
    meaningful = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM organization_lifecycle_operations) OR "
            "EXISTS (SELECT 1 FROM projects WHERE department_id IS NOT NULL "
            "OR team_id IS NOT NULL) OR "
            "EXISTS (SELECT 1 FROM memberships WHERE organization_id IS NOT NULL) OR "
            "EXISTS (SELECT 1 FROM organization_audit_events "
            "WHERE event_type LIKE 'organization.project.%')"
        )
    ).scalar_one()
    if meaningful:
        raise RuntimeError("Refusing Phase 6 downgrade with meaningful project tenant history")
    _replace_guard(bind, NEW_REVISIONS, OLD_REVISIONS)
    op.execute(
        "DROP TRIGGER trg_project_membership_tenant_generation ON memberships; "
        "DROP FUNCTION guard_project_membership_tenant_generation()"
    )
    op.execute(
        "DROP TRIGGER trg_team_project_association ON teams; "
        "DROP FUNCTION guard_team_project_association(); "
        "DROP TRIGGER trg_project_division_association ON projects; "
        "DROP FUNCTION guard_project_division_association()"
    )
    op.drop_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        type_="check",
    )
    op.drop_constraint(
        "ck_organization_audit_events_valid_type", "organization_audit_events", type_="check"
    )
    op.create_check_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        "jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 4096 "
        "AND metadata - ARRAY['organization_type', 'from_state', 'to_state', 'from_role', "
        "'to_role', 'reason_code', 'old_generation', 'new_generation', 'resource_kind', "
        "'resource_state', 'role']::text[] = '{}'::jsonb",
    )
    op.create_check_constraint(
        "ck_organization_audit_events_valid_type",
        "organization_audit_events",
        OLD_AUDIT_TYPES,
    )
    op.drop_index("ix_org_lifecycle_due", table_name="organization_lifecycle_operations")
    op.drop_table("organization_lifecycle_operations")
    op.drop_index("ix_memberships_org_generation", table_name="memberships")
    op.drop_constraint("ck_memberships_tenant_provenance_shape", "memberships", type_="check")
    op.drop_constraint("fk_memberships_org_identity", "memberships", type_="foreignkey")
    op.drop_constraint("fk_memberships_project_tenant", "memberships", type_="foreignkey")
    op.drop_column("memberships", "organization_authorization_generation")
    op.drop_column("memberships", "organization_membership_id")
    op.drop_column("memberships", "organization_id")
    op.drop_constraint("ck_projects_divisions_require_organization", "projects", type_="check")
    op.drop_constraint("fk_projects_team_tenant", "projects", type_="foreignkey")
    op.drop_constraint("fk_projects_department_tenant", "projects", type_="foreignkey")
    op.drop_column("projects", "team_id")
    op.drop_column("projects", "department_id")
    op.drop_constraint(
        "uq_organization_memberships_org_id", "organization_memberships", type_="unique"
    )
