"""Organization services: divisions, historical associations and invitations."""

# Raw PostgreSQL trigger bodies below intentionally contain long SQL predicates.
# Keep Python lines formatted while leaving those statements readable as SQL.
# ruff: noqa: E501

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0016_organization_operations"
down_revision: str | None = "0015_organization_foundation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

AUDIT_TYPES = (
    "organization.created",
    "organization.lifecycle_changed",
    "organization.member.joined",
    "organization.member.role_changed",
    "organization.member.suspended",
    "organization.member.restored",
    "organization.member.offboarded",
    "organization.owner.transferred",
    "organization.department.changed",
    "organization.team.changed",
    "organization.invitation.created",
    "organization.invitation.cancelled",
    "organization.invitation.accepted",
)


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE organizations, organization_memberships, organization_membership_episodes, organization_audit_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    revision_now = bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
    state = bind.execute(
        sa.text(
            "SELECT schema_capability = 'account_security_v4' AND state IN ('prepared','active') FROM security_protocol_state WHERE singleton_id = 1"
        )
    ).scalar_one_or_none()
    if revision_now != "0015_organization_foundation" or state is not True:
        raise RuntimeError("Refusing organization operations upgrade on unsupported database state")
    definition = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema() AND p.proname='guard_security_protocol_activation' AND p.pronargs=0"
        )
    ).scalar_one_or_none()
    old = "version_num IN ('0014_protocol_activation', '0015_organization_foundation')"
    new = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations')"
    if definition is None or old not in definition:
        raise RuntimeError("Refusing migration: protocol revision guard is unsupported")
    bind.exec_driver_sql(definition.replace(old, new, 1))

    # Role changes need a new immutable episode while preserving the tenant
    # generation; the 0015 one-row-per-generation uniqueness contradicted that
    # accepted contract. Current-episode uniqueness and generation guards stay.
    op.drop_constraint(
        "uq_org_membership_episode_generation", "organization_membership_episodes", type_="unique"
    )
    op.create_unique_constraint(
        "uq_org_membership_episode_division_binding",
        "organization_membership_episodes",
        ["organization_id", "id", "membership_id", "user_id", "generation"],
    )

    op.create_table(
        "departments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("name_key", sa.String(120), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("organization_id", "id", name="uq_departments_org_id"),
        sa.UniqueConstraint("organization_id", "name_key", name="uq_departments_org_name"),
        sa.CheckConstraint("state IN ('active','archived')", name="ck_departments_state"),
        sa.CheckConstraint(
            "length(name) BETWEEN 1 AND 120 AND name=btrim(name)", name="ck_departments_name"
        ),
        sa.CheckConstraint(
            "(state='active' AND archived_at IS NULL) OR (state='archived' AND archived_at IS NOT NULL)",
            name="ck_departments_archive_time",
        ),
    )
    op.create_index(
        "ix_departments_org_state", "departments", ["organization_id", "state", "name_key"]
    )
    op.create_table(
        "teams",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True)),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("name_key", sa.String(120), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["organization_id", "department_id"],
            ["departments.organization_id", "departments.id"],
            name="fk_teams_department_tenant",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organization_id", "id", name="uq_teams_org_id"),
        sa.UniqueConstraint("organization_id", "name_key", name="uq_teams_org_name"),
        sa.CheckConstraint("state IN ('active','archived')", name="ck_teams_state"),
        sa.CheckConstraint(
            "length(name) BETWEEN 1 AND 120 AND name=btrim(name)", name="ck_teams_name"
        ),
        sa.CheckConstraint(
            "(state='active' AND archived_at IS NULL) OR (state='archived' AND archived_at IS NOT NULL)",
            name="ck_teams_archive_time",
        ),
    )
    op.create_index("ix_teams_org_state", "teams", ["organization_id", "state", "name_key"])

    for table, table_id, fkname, idxname in (
        (
            "department_membership_episodes",
            "department_id",
            "fk_department_episode_membership_tenant",
            "uq_department_member_current",
        ),
        (
            "team_membership_episodes",
            "team_id",
            "fk_team_episode_membership_tenant",
            "uq_team_member_current",
        ),
    ):
        target = "departments" if table.startswith("department") else "teams"
        op.create_table(
            table,
            sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
            sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column(table_id, postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("membership_episode_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
            sa.Column("generation", sa.BigInteger(), nullable=False),
            sa.Column("state", sa.String(16), server_default="active", nullable=False),
            sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("ended_at", sa.DateTime(timezone=True)),
            sa.ForeignKeyConstraint(
                ["organization_id", table_id],
                [f"{target}.organization_id", f"{target}.id"],
                ondelete="RESTRICT",
            ),
            sa.ForeignKeyConstraint(
                [
                    "organization_id",
                    "membership_episode_id",
                    "membership_id",
                    "user_id",
                    "generation",
                ],
                [
                    "organization_membership_episodes.organization_id",
                    "organization_membership_episodes.id",
                    "organization_membership_episodes.membership_id",
                    "organization_membership_episodes.user_id",
                    "organization_membership_episodes.generation",
                ],
                name=fkname,
                ondelete="RESTRICT",
            ),
            sa.CheckConstraint(
                "generation > 0 AND state IN ('active','ended')",
                name=f"ck_{table}_state_generation",
            ),
            sa.CheckConstraint(
                "(state='active' AND ended_at IS NULL) OR (state='ended' AND ended_at IS NOT NULL)",
                name=f"ck_{table}_ended_time",
            ),
        )
        op.create_index(
            idxname,
            table,
            [table_id, "membership_id"],
            unique=True,
            postgresql_where=sa.text("state='active'"),
        )
        op.create_index(
            f"ix_{table}_org_episode", table, ["organization_id", "membership_episode_id"]
        )

    op.create_table(
        "organization_invitations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_generation", sa.BigInteger(), nullable=False),
        sa.Column("recipient_digest", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("recipient_user_id", postgresql.UUID(as_uuid=True)),
        sa.Column("role", sa.String(16), server_default="member", nullable=False),
        sa.Column("inviter_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True)),
        sa.Column("cancelled_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["email_identity_id"], ["email_identity_generations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["recipient_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["inviter_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("role='member'", name="ck_organization_invitations_member_role"),
        sa.CheckConstraint(
            "state IN ('pending','accepted','cancelled','expired')",
            name="ck_organization_invitations_state",
        ),
        sa.CheckConstraint(
            "octet_length(token_digest)=32 AND octet_length(recipient_digest)=32",
            name="ck_organization_invitations_digest_lengths",
        ),
        sa.CheckConstraint(
            "key_version>0 AND identity_generation>0 AND expires_at>created_at",
            name="ck_organization_invitations_bounds",
        ),
        sa.UniqueConstraint(
            "key_version", "token_digest", name="uq_organization_invitation_token_digest"
        ),
    )
    op.create_index(
        "uq_organization_invitation_pending_recipient",
        "organization_invitations",
        ["organization_id", "key_version", "recipient_digest"],
        unique=True,
        postgresql_where=sa.text("state='pending'"),
    )
    op.create_index(
        "ix_organization_invitation_expiry", "organization_invitations", ["state", "expires_at"]
    )

    op.drop_constraint(
        "ck_organization_audit_events_valid_type", "organization_audit_events", type_="check"
    )
    quoted = ", ".join("'" + value + "'" for value in AUDIT_TYPES)
    op.create_check_constraint(
        "ck_organization_audit_events_valid_type",
        "organization_audit_events",
        f"event_type IN ({quoted})",
    )
    op.drop_constraint(
        "ck_organization_audit_events_metadata_shape", "organization_audit_events", type_="check"
    )
    op.create_check_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        "jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=4096 AND metadata - ARRAY['organization_type','from_state','to_state','from_role','to_role','reason_code','old_generation','new_generation','resource_kind','resource_state','role']::text[] = '{}'::jsonb",
    )

    op.execute("""
        CREATE FUNCTION guard_organization_division_history() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_OP='DELETE' THEN RAISE EXCEPTION 'organization division history is retained' USING ERRCODE='23514'; END IF;
          IF NEW.id IS DISTINCT FROM OLD.id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id OR NEW.created_at IS DISTINCT FROM OLD.created_at OR OLD.state='archived' OR (OLD.state='active' AND NEW.state NOT IN ('active','archived')) OR (OLD.state='archived' AND NEW.state<>'archived') THEN
            RAISE EXCEPTION 'invalid organization division mutation' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER trg_department_history BEFORE UPDATE OR DELETE ON departments FOR EACH ROW EXECUTE FUNCTION guard_organization_division_history();
        CREATE TRIGGER trg_team_history BEFORE UPDATE OR DELETE ON teams FOR EACH ROW EXECUTE FUNCTION guard_organization_division_history();
        CREATE FUNCTION guard_division_membership_episode() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_OP='DELETE' THEN RAISE EXCEPTION 'division membership history is retained' USING ERRCODE='23514'; END IF;
          IF (to_jsonb(NEW) - 'state' - 'ended_at') IS DISTINCT FROM (to_jsonb(OLD) - 'state' - 'ended_at') OR NOT (OLD.state='active' AND NEW.state='ended' AND NEW.ended_at IS NOT NULL) THEN
            RAISE EXCEPTION 'invalid division membership history mutation' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER trg_department_membership_history BEFORE UPDATE OR DELETE ON department_membership_episodes FOR EACH ROW EXECUTE FUNCTION guard_division_membership_episode();
        CREATE TRIGGER trg_team_membership_history BEFORE UPDATE OR DELETE ON team_membership_episodes FOR EACH ROW EXECUTE FUNCTION guard_division_membership_episode();
        CREATE FUNCTION guard_organization_invitation_history() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_OP='DELETE' THEN RAISE EXCEPTION 'organization invitation history is retained' USING ERRCODE='23514'; END IF;
          IF NEW.id IS DISTINCT FROM OLD.id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id OR NEW.email_identity_id IS DISTINCT FROM OLD.email_identity_id OR NEW.identity_generation IS DISTINCT FROM OLD.identity_generation OR NEW.recipient_digest IS DISTINCT FROM OLD.recipient_digest OR NEW.key_version IS DISTINCT FROM OLD.key_version OR NEW.recipient_user_id IS DISTINCT FROM OLD.recipient_user_id OR NEW.role IS DISTINCT FROM OLD.role OR NEW.inviter_user_id IS DISTINCT FROM OLD.inviter_user_id OR NEW.token_digest IS DISTINCT FROM OLD.token_digest OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR OLD.state<>'pending' OR NEW.state NOT IN ('accepted','cancelled','expired') THEN
            RAISE EXCEPTION 'invalid organization invitation transition' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER trg_organization_invitation_history BEFORE UPDATE OR DELETE ON organization_invitations FOR EACH ROW EXECUTE FUNCTION guard_organization_invitation_history();
    """)


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout='5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout='60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, organizations, "
            "organization_memberships, organization_membership_episodes, departments, teams, "
            "department_membership_episodes, team_membership_episodes, organization_invitations, "
            "organization_audit_events, users, memberships, platform_security_operators, "
            "emergency_custodians, platform_security_cases, platform_security_case_targets, "
            "platform_security_approvals, platform_security_events, account_lifecycle_operations, "
            "emergency_custodian_bootstrap, emergency_custodian_bootstrap_recipients, "
            "account_security_holds, emergency_operation_snapshots, "
            "emergency_identity_clearances, emergency_restoration_challenges, "
            "project_emergency_successor_designations, project_security_events, "
            "email_identity_generations, account_recovery_tokens, security_key_registry, "
            "security_redemption_reservations, security_email_outbox, "
            "account_security_events, security_rate_limit_buckets, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    has_history = bind.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM departments) OR EXISTS(SELECT 1 FROM teams) OR EXISTS(SELECT 1 FROM department_membership_episodes) OR EXISTS(SELECT 1 FROM team_membership_episodes) OR EXISTS(SELECT 1 FROM organization_invitations) OR EXISTS(SELECT 1 FROM organization_audit_events WHERE event_type IN ('organization.department.changed','organization.team.changed','organization.invitation.created','organization.invitation.cancelled','organization.invitation.accepted'))"
        )
    ).scalar_one()
    if has_history:
        raise RuntimeError("Refusing organization operations downgrade with meaningful history")
    definition = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema() AND p.proname='guard_security_protocol_activation' AND p.pronargs=0"
        )
    ).scalar_one_or_none()
    new = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations')"
    old = "version_num IN ('0014_protocol_activation', '0015_organization_foundation')"
    if definition is None or new not in definition:
        raise RuntimeError("Refusing downgrade: protocol revision guard is unsupported")
    bind.exec_driver_sql(definition.replace(new, old, 1))
    duplicate_generation = bind.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM organization_membership_episodes GROUP BY membership_id, generation HAVING count(*) > 1)"
        )
    ).scalar_one()
    if duplicate_generation:
        raise RuntimeError(
            "Refusing downgrade: role-change episode history requires repeated generations"
        )
    op.execute("DROP TRIGGER trg_organization_invitation_history ON organization_invitations")
    op.execute("DROP TRIGGER trg_department_membership_history ON department_membership_episodes")
    op.execute("DROP TRIGGER trg_team_membership_history ON team_membership_episodes")
    op.execute("DROP TRIGGER trg_department_history ON departments")
    op.execute("DROP TRIGGER trg_team_history ON teams")
    op.execute("DROP FUNCTION guard_organization_invitation_history()")
    op.execute("DROP FUNCTION guard_division_membership_episode()")
    op.execute("DROP FUNCTION guard_organization_division_history()")
    op.drop_index("ix_organization_invitation_expiry", table_name="organization_invitations")
    op.drop_index(
        "uq_organization_invitation_pending_recipient", table_name="organization_invitations"
    )
    op.drop_table("organization_invitations")
    op.drop_index("ix_team_membership_episodes_org_episode", table_name="team_membership_episodes")
    op.drop_index("uq_team_member_current", table_name="team_membership_episodes")
    op.drop_table("team_membership_episodes")
    op.drop_index(
        "ix_department_membership_episodes_org_episode", table_name="department_membership_episodes"
    )
    op.drop_index("uq_department_member_current", table_name="department_membership_episodes")
    op.drop_table("department_membership_episodes")
    op.drop_index("ix_teams_org_state", table_name="teams")
    op.drop_table("teams")
    op.drop_index("ix_departments_org_state", table_name="departments")
    op.drop_table("departments")
    op.drop_constraint(
        "uq_org_membership_episode_division_binding",
        "organization_membership_episodes",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_org_membership_episode_generation",
        "organization_membership_episodes",
        ["membership_id", "generation"],
    )
    op.drop_constraint(
        "ck_organization_audit_events_metadata_shape", "organization_audit_events", type_="check"
    )
    op.create_check_constraint(
        "ck_organization_audit_events_metadata_shape",
        "organization_audit_events",
        "jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 4096 AND metadata - ARRAY['organization_type', 'from_state', 'to_state', 'from_role', 'to_role', 'reason_code', 'old_generation', 'new_generation']::text[] = '{}'::jsonb",
    )
    op.drop_constraint(
        "ck_organization_audit_events_valid_type", "organization_audit_events", type_="check"
    )
    original = ", ".join("'" + value + "'" for value in AUDIT_TYPES[:8])
    op.create_check_constraint(
        "ck_organization_audit_events_valid_type",
        "organization_audit_events",
        f"event_type IN ({original})",
    )
