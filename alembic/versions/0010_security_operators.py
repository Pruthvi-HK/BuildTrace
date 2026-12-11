"""Add dormant platform operator and two-person case foundations."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0010_security_operators"
down_revision: str | None = "0009_account_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    # Project-first for existing application writers. Operator services do not
    # run until this migration commits, and then acquire governance first.
    bind.execute(sa.text("LOCK TABLE projects, users IN ACCESS EXCLUSIVE MODE"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )

    op.create_table(
        "platform_security_governance",
        sa.Column("singleton_id", sa.SmallInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("bootstrap_completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("singleton_id = 1", name="ck_platform_security_governance_singleton"),
        sa.CheckConstraint(
            "bootstrap_completed_at IS NULL OR bootstrap_completed_at >= created_at",
            name="ck_platform_security_governance_bootstrap_timestamp",
        ),
        sa.PrimaryKeyConstraint("singleton_id"),
    )
    op.execute(
        "INSERT INTO platform_security_governance "
        "(singleton_id, created_at, updated_at, bootstrap_completed_at) "
        "VALUES (1, now(), now(), NULL)"
    )

    op.create_table(
        "platform_security_operators",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("grant_case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoke_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.CheckConstraint(
            "generation > 0", name="ck_platform_security_operators_positive_generation"
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= granted_at",
            name="ck_platform_security_operators_revocation_timestamp",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoke_case_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoke_case_id IS NOT NULL)",
            name="ck_platform_security_operators_revocation_consistent",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id", "generation", name="uq_platform_security_operators_user_generation"
        ),
        sa.UniqueConstraint(
            "id", "generation", name="uq_platform_security_operators_id_generation"
        ),
        sa.UniqueConstraint(
            "id", "generation", "user_id", name="uq_platform_security_operators_episode_identity"
        ),
        sa.UniqueConstraint(
            "id",
            "generation",
            "user_id",
            "provider_id",
            "human_subject_id",
            name="uq_platform_security_operators_verified_identity",
        ),
    )
    op.create_index(
        "uq_platform_security_operators_current_user",
        "platform_security_operators",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "platform_security_cases",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operation_type", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("requester_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requester_human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requester_provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requester_verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requester_assurance", sa.String(length=16), nullable=False),
        sa.Column("requester_payload_digest", sa.LargeBinary(), nullable=False),
        sa.Column("requester_operator_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requester_operator_generation", sa.BigInteger(), nullable=True),
        sa.Column("idempotency_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator')",
            name="ck_platform_security_cases_operation_type",
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'completed', 'rejected', 'cancelled', 'expired')",
            name="ck_platform_security_cases_state",
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_platform_security_cases_expiry"),
        sa.CheckConstraint(
            "(state = 'pending' AND resolved_at IS NULL) OR "
            "(state <> 'pending' AND resolved_at IS NOT NULL)",
            name="ck_platform_security_cases_resolution_state",
        ),
        sa.CheckConstraint(
            "((requester_operator_episode_id IS NULL) = "
            "(requester_operator_generation IS NULL)) AND "
            "((operation_type = 'bootstrap' AND requester_operator_episode_id IS NULL) OR "
            "(operation_type <> 'bootstrap' AND requester_operator_episode_id IS NOT NULL))",
            name="ck_platform_security_cases_requester_episode_consistent",
        ),
        sa.CheckConstraint(
            "requester_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_cases_requester_assurance",
        ),
        sa.CheckConstraint(
            "octet_length(requester_payload_digest) = 32",
            name="ck_platform_security_cases_requester_payload_digest",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object' "
            "AND metadata = jsonb_build_object('target_count', metadata->'target_count') "
            "AND metadata->>'target_count' = CASE WHEN operation_type = 'bootstrap' "
            "THEN '2' ELSE '1' END",
            name="ck_platform_security_cases_safe_metadata_shape",
        ),
        sa.ForeignKeyConstraint(["requester_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["requester_operator_episode_id", "requester_operator_generation", "requester_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_cases_requester_episode",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "requester_user_id", "idempotency_key", name="uq_platform_security_cases_idempotency"
        ),
        sa.UniqueConstraint(
            "requester_provider_id",
            "requester_verification_event_id",
            name="uq_platform_security_cases_requester_verification_event",
        ),
        sa.UniqueConstraint(
            "id",
            "requester_user_id",
            "requester_provider_id",
            "requester_verification_event_id",
            name="uq_platform_security_cases_requester_identity",
        ),
    )
    op.create_index(
        "ix_platform_security_cases_state_expiry",
        "platform_security_cases",
        ["state", "expires_at"],
    )

    op.create_table(
        "platform_security_case_targets",
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expected_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("target_human_subject_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_provider_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_verification_event_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_assurance", sa.String(length=16), nullable=True),
        sa.Column("expected_operator_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("expected_operator_generation", sa.BigInteger(), nullable=True),
        sa.CheckConstraint(
            "expected_auth_version > 0",
            name="ck_platform_security_case_targets_positive_auth_version",
        ),
        sa.CheckConstraint(
            "(expected_operator_episode_id IS NULL) = (expected_operator_generation IS NULL)",
            name="ck_platform_security_case_targets_expected_episode_consistent",
        ),
        sa.CheckConstraint(
            "expected_operator_generation IS NULL OR expected_operator_generation > 0",
            name="ck_platform_security_case_targets_positive_generation",
        ),
        sa.CheckConstraint(
            "((expected_operator_episode_id IS NULL AND target_human_subject_id IS NOT NULL "
            "AND target_provider_id IS NOT NULL AND target_verification_event_id IS NOT NULL "
            "AND target_assurance IN ('strong_mfa', 'hardware_mfa')) OR "
            "(expected_operator_episode_id IS NOT NULL AND target_human_subject_id IS NULL "
            "AND target_provider_id IS NULL AND target_verification_event_id IS NULL "
            "AND target_assurance IS NULL))",
            name="ck_platform_security_case_targets_identity_shape",
        ),
        sa.CheckConstraint(
            "target_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_case_targets_assurance",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["expected_operator_episode_id", "expected_operator_generation", "target_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_case_targets_expected_episode",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("case_id", "target_user_id"),
        sa.UniqueConstraint(
            "target_provider_id",
            "target_verification_event_id",
            name="uq_platform_security_case_targets_verification_event",
        ),
    )
    op.create_index(
        "ix_platform_security_case_targets_target",
        "platform_security_case_targets",
        ["target_user_id"],
    )

    op.create_table(
        "platform_security_approvals",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approver_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approver_human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operator_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("operator_generation", sa.BigInteger(), nullable=True),
        sa.Column("verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assurance", sa.String(length=16), nullable=False),
        sa.Column("decision", sa.String(length=8), nullable=False),
        sa.Column("payload_digest", sa.LargeBinary(), nullable=False),
        sa.Column("authenticated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "decision IN ('approve', 'reject')", name="ck_platform_security_approvals_decision"
        ),
        sa.CheckConstraint(
            "assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_approvals_assurance",
        ),
        sa.CheckConstraint(
            "octet_length(payload_digest) = 32",
            name="ck_platform_security_approvals_payload_digest",
        ),
        sa.CheckConstraint(
            "(operator_episode_id IS NULL) = (operator_generation IS NULL)",
            name="ck_platform_security_approvals_operator_episode_consistent",
        ),
        sa.CheckConstraint(
            "operator_generation IS NULL OR operator_generation > 0",
            name="ck_platform_security_approvals_positive_generation",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["approver_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["operator_episode_id", "operator_generation", "approver_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_approvals_operator_episode",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id", "approver_human_subject_id", name="uq_platform_security_approvals_case_human"
        ),
        sa.UniqueConstraint(
            "provider_id",
            "verification_event_id",
            name="uq_platform_security_approvals_verification_event",
        ),
        sa.UniqueConstraint(
            "case_id",
            "approver_user_id",
            "provider_id",
            "verification_event_id",
            name="uq_platform_security_approvals_case_identity",
        ),
    )
    op.create_index(
        "ix_platform_security_approvals_case_created",
        "platform_security_approvals",
        ["case_id", "created_at"],
    )

    op.create_foreign_key(
        "fk_platform_security_operators_grant_case",
        "platform_security_operators",
        "platform_security_cases",
        ["grant_case_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_operators_revoke_case",
        "platform_security_operators",
        "platform_security_cases",
        ["revoke_case_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    op.add_column(
        "platform_security_events",
        sa.Column(
            "actor_attribution_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.alter_column(
        "platform_security_events",
        "actor_kind",
        existing_type=sa.String(length=16),
        type_=sa.String(length=24),
        existing_nullable=False,
    )
    op.alter_column(
        "platform_security_events",
        "actor_attribution_version",
        existing_type=sa.SmallInteger(),
        server_default=sa.text("0"),
    )
    for name, column in (
        ("actor_operator_episode_id", postgresql.UUID(as_uuid=True)),
        ("actor_operator_generation", sa.BigInteger()),
        ("actor_human_subject_id", postgresql.UUID(as_uuid=True)),
        ("actor_provider_id", postgresql.UUID(as_uuid=True)),
        ("actor_verification_event_id", postgresql.UUID(as_uuid=True)),
        ("approver_user_id", postgresql.UUID(as_uuid=True)),
        ("approver_operator_episode_id", postgresql.UUID(as_uuid=True)),
        ("approver_operator_generation", sa.BigInteger()),
        ("approver_human_subject_id", postgresql.UUID(as_uuid=True)),
        ("approver_provider_id", postgresql.UUID(as_uuid=True)),
        ("approver_verification_event_id", postgresql.UUID(as_uuid=True)),
    ):
        op.add_column("platform_security_events", sa.Column(name, column, nullable=True))
    op.drop_constraint(
        "ck_platform_security_events_valid_actor_kind", "platform_security_events", type_="check"
    )
    op.drop_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_actor_attribution_version",
        "platform_security_events",
        "actor_attribution_version IN (0, 1)",
    )
    op.create_check_constraint(
        "ck_platform_security_events_versioned_case_required",
        "platform_security_events",
        "actor_attribution_version = 0 OR case_id IS NOT NULL",
    )
    op.create_check_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        "actor_kind IN ('operator', 'bootstrap_custodian', 'system')",
    )
    op.create_check_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        "(actor_attribution_version = 0 AND ((actor_kind = 'operator' "
        "AND actor_user_id IS NOT NULL) "
        "OR (actor_kind = 'system' AND actor_user_id IS NULL)) "
        "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
        "AND actor_human_subject_id IS NULL AND actor_provider_id IS NULL "
        "AND actor_verification_event_id IS NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'operator' AND actor_user_id IS NOT NULL "
        "AND actor_operator_episode_id IS NOT NULL AND actor_operator_generation IS NOT NULL "
        "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
        "AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_custodian' "
        "AND actor_user_id IS NOT NULL "
        "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
        "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
        "AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'system' AND actor_user_id IS NULL "
        "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
        "AND actor_human_subject_id IS NULL AND actor_provider_id IS NULL "
        "AND actor_verification_event_id IS NULL)",
    )
    op.create_check_constraint(
        "ck_platform_security_events_approver_identity_consistent",
        "platform_security_events",
        "(approver_user_id IS NULL AND approver_operator_episode_id IS NULL "
        "AND approver_operator_generation IS NULL AND approver_human_subject_id IS NULL "
        "AND approver_provider_id IS NULL AND approver_verification_event_id IS NULL) OR "
        "(approver_user_id IS NOT NULL AND approver_human_subject_id IS NOT NULL "
        "AND approver_provider_id IS NOT NULL AND approver_verification_event_id IS NOT NULL "
        "AND ((approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL) "
        "OR (approver_operator_episode_id IS NOT NULL "
        "AND approver_operator_generation IS NOT NULL)))",
    )
    op.create_foreign_key(
        "fk_platform_security_events_actor_operator_episode",
        "platform_security_events",
        "platform_security_operators",
        ["actor_operator_episode_id", "actor_operator_generation", "actor_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_approver_user",
        "platform_security_events",
        "users",
        ["approver_user_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_approver_operator_episode",
        "platform_security_events",
        "platform_security_operators",
        ["approver_operator_episode_id", "approver_operator_generation", "approver_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_actor_case_identity",
        "platform_security_events",
        "platform_security_cases",
        ["case_id", "actor_user_id", "actor_provider_id", "actor_verification_event_id"],
        ["id", "requester_user_id", "requester_provider_id", "requester_verification_event_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_approver_case_identity",
        "platform_security_events",
        "platform_security_approvals",
        ["case_id", "approver_user_id", "approver_provider_id", "approver_verification_event_id"],
        ["case_id", "approver_user_id", "provider_id", "verification_event_id"],
        ondelete="RESTRICT",
    )
    op.create_index(
        "ix_platform_security_events_actor_operator_time",
        "platform_security_events",
        ["actor_operator_episode_id", "occurred_at", "id"],
    )
    op.create_index(
        "ix_platform_security_events_case_time",
        "platform_security_events",
        ["case_id", "occurred_at", "id"],
    )

    op.execute(
        r"""
        CREATE FUNCTION guard_platform_security_operator_update() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.user_id IS DISTINCT FROM OLD.user_id
               OR NEW.generation IS DISTINCT FROM OLD.generation
               OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
               OR NEW.human_subject_id IS DISTINCT FROM OLD.human_subject_id
               OR NEW.granted_at IS DISTINCT FROM OLD.granted_at
               OR NEW.grant_case_id IS DISTINCT FROM OLD.grant_case_id THEN
                RAISE EXCEPTION 'operator grant identity is immutable';
            END IF;
            IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
               OR NEW.revoke_case_id IS NULL OR NEW.revoked_at < OLD.granted_at THEN
                RAISE EXCEPTION 'operator episode cannot be reopened or rewritten';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION guard_platform_security_case_update() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.operation_type IS DISTINCT FROM OLD.operation_type
               OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id
               OR NEW.requester_human_subject_id IS DISTINCT FROM OLD.requester_human_subject_id
               OR NEW.requester_provider_id IS DISTINCT FROM OLD.requester_provider_id
               OR NEW.requester_verification_event_id IS DISTINCT FROM
                  OLD.requester_verification_event_id
               OR NEW.requester_assurance IS DISTINCT FROM OLD.requester_assurance
               OR NEW.requester_payload_digest IS DISTINCT FROM OLD.requester_payload_digest
               OR NEW.requester_operator_episode_id IS DISTINCT FROM
                  OLD.requester_operator_episode_id
               OR NEW.requester_operator_generation IS DISTINCT FROM
                  OLD.requester_operator_generation
               OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
               OR NEW.created_at IS DISTINCT FROM OLD.created_at
               OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
               OR NEW.metadata IS DISTINCT FROM OLD.metadata THEN
                RAISE EXCEPTION 'security case request is immutable';
            END IF;
            IF OLD.state <> 'pending' OR NEW.state = 'pending'
               OR NEW.resolved_at IS NULL OR NEW.resolved_at < OLD.created_at THEN
                RAISE EXCEPTION 'security case is terminal or transition is invalid';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION reject_platform_security_history_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'platform security history is immutable';
        END;
        $$;
        CREATE FUNCTION reject_platform_security_history_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'platform security history cannot be truncated';
        END;
        $$;
        CREATE FUNCTION validate_platform_security_event_case() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.actor_attribution_version = 1 AND NOT EXISTS (
                SELECT 1 FROM platform_security_cases WHERE id = NEW.case_id
            ) THEN
                RAISE EXCEPTION 'versioned platform event requires an existing case';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION guard_platform_security_governance_update() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.singleton_id IS DISTINCT FROM OLD.singleton_id
               OR (OLD.bootstrap_completed_at IS NOT NULL
                   AND NEW.bootstrap_completed_at IS DISTINCT FROM OLD.bootstrap_completed_at)
               OR (OLD.bootstrap_completed_at IS NULL AND NEW.bootstrap_completed_at IS NULL)
               OR NEW.created_at IS DISTINCT FROM OLD.created_at
               OR NEW.updated_at < OLD.updated_at THEN
                RAISE EXCEPTION 'platform security governance state is not resettable';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION validate_platform_security_case_shape() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            case_row platform_security_cases%ROWTYPE;
            target_count integer;
            approval_count integer;
            valid_approval boolean;
            case_key uuid;
        BEGIN
            IF TG_TABLE_NAME = 'platform_security_cases' THEN
                case_key := NEW.id;
            ELSE
                case_key := NEW.case_id;
            END IF;
            SELECT * INTO case_row FROM platform_security_cases WHERE id = case_key;
            SELECT count(*) INTO target_count
            FROM platform_security_case_targets WHERE case_id = case_key;
            IF (case_row.operation_type = 'bootstrap' AND target_count <> 2)
               OR (case_row.operation_type <> 'bootstrap' AND target_count <> 1) THEN
                RAISE EXCEPTION 'security case target set is incomplete';
            END IF;
            IF case_row.operation_type = 'bootstrap' AND EXISTS (
                SELECT 1 FROM platform_security_case_targets
                WHERE case_id = case_key AND expected_operator_episode_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'bootstrap targets must not have prior operator episodes';
            END IF;
            IF case_row.operation_type = 'provision_operator' AND EXISTS (
                SELECT 1 FROM platform_security_case_targets
                WHERE case_id = case_key AND expected_operator_episode_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'provision target must not have a current operator episode';
            END IF;
            IF case_row.operation_type = 'revoke_operator' AND EXISTS (
                SELECT 1 FROM platform_security_case_targets
                WHERE case_id = case_key AND expected_operator_episode_id IS NULL
            ) THEN
                RAISE EXCEPTION 'revoke target must capture its current operator episode';
            END IF;
            SELECT count(*), coalesce(bool_and(
                decision = CASE case_row.state WHEN 'completed' THEN 'approve' ELSE 'reject' END
                AND approver_user_id <> case_row.requester_user_id
                AND approver_human_subject_id <> case_row.requester_human_subject_id
            ), false) INTO approval_count, valid_approval
            FROM platform_security_approvals WHERE case_id = case_key;
            IF case_row.state = 'completed' AND (approval_count <> 1 OR NOT valid_approval) THEN
                RAISE EXCEPTION 'completed case requires independent approval';
            END IF;
            IF case_row.state = 'rejected' AND (approval_count <> 1 OR NOT valid_approval) THEN
                RAISE EXCEPTION 'rejected case requires independent decision';
            END IF;
            IF case_row.state IN ('pending', 'cancelled', 'expired') AND approval_count <> 0 THEN
                RAISE EXCEPTION 'case state is inconsistent with approval history';
            END IF;
            IF EXISTS (
                SELECT 1 FROM platform_security_approvals
                WHERE case_id = case_key
                  AND payload_digest <> case_row.requester_payload_digest
            ) THEN
                RAISE EXCEPTION 'approval is not bound to the requested operation';
            END IF;
            IF case_row.operation_type = 'bootstrap' AND case_row.state <> 'pending'
               AND (SELECT count(DISTINCT (target_provider_id, target_human_subject_id))
                    FROM platform_security_case_targets WHERE case_id = case_key) <> 2 THEN
                RAISE EXCEPTION 'bootstrap targets must represent distinct verified humans';
            END IF;
            RETURN NULL;
        END;
        $$;
        CREATE TRIGGER trg_platform_security_operators_immutable
        BEFORE UPDATE ON platform_security_operators
        FOR EACH ROW EXECUTE FUNCTION guard_platform_security_operator_update();
        CREATE TRIGGER trg_platform_security_operators_no_delete
        BEFORE DELETE ON platform_security_operators
        FOR EACH ROW EXECUTE FUNCTION reject_platform_security_history_change();
        CREATE TRIGGER trg_platform_security_operators_no_truncate
        BEFORE TRUNCATE ON platform_security_operators
        FOR EACH STATEMENT EXECUTE FUNCTION reject_platform_security_history_truncate();
        CREATE TRIGGER trg_platform_security_governance_update
        BEFORE UPDATE ON platform_security_governance
        FOR EACH ROW EXECUTE FUNCTION guard_platform_security_governance_update();
        CREATE TRIGGER trg_platform_security_events_case_required
        BEFORE INSERT ON platform_security_events
        FOR EACH ROW EXECUTE FUNCTION validate_platform_security_event_case();
        CREATE TRIGGER trg_platform_security_governance_no_delete
        BEFORE DELETE ON platform_security_governance
        FOR EACH ROW EXECUTE FUNCTION reject_platform_security_history_change();
        CREATE TRIGGER trg_platform_security_governance_no_truncate
        BEFORE TRUNCATE ON platform_security_governance
        FOR EACH STATEMENT EXECUTE FUNCTION reject_platform_security_history_truncate();
        CREATE TRIGGER trg_platform_security_cases_update
        BEFORE UPDATE ON platform_security_cases
        FOR EACH ROW EXECUTE FUNCTION guard_platform_security_case_update();
        CREATE TRIGGER trg_platform_security_cases_no_delete
        BEFORE DELETE ON platform_security_cases
        FOR EACH ROW EXECUTE FUNCTION reject_platform_security_history_change();
        CREATE TRIGGER trg_platform_security_cases_no_truncate
        BEFORE TRUNCATE ON platform_security_cases
        FOR EACH STATEMENT EXECUTE FUNCTION reject_platform_security_history_truncate();
        CREATE TRIGGER trg_platform_security_targets_no_update
        BEFORE UPDATE OR DELETE ON platform_security_case_targets
        FOR EACH ROW EXECUTE FUNCTION reject_platform_security_history_change();
        CREATE TRIGGER trg_platform_security_targets_no_truncate
        BEFORE TRUNCATE ON platform_security_case_targets
        FOR EACH STATEMENT EXECUTE FUNCTION reject_platform_security_history_truncate();
        CREATE TRIGGER trg_platform_security_approvals_no_update
        BEFORE UPDATE OR DELETE ON platform_security_approvals
        FOR EACH ROW EXECUTE FUNCTION reject_platform_security_history_change();
        CREATE TRIGGER trg_platform_security_approvals_no_truncate
        BEFORE TRUNCATE ON platform_security_approvals
        FOR EACH STATEMENT EXECUTE FUNCTION reject_platform_security_history_truncate();
        CREATE CONSTRAINT TRIGGER trg_platform_security_cases_validate_shape
        AFTER INSERT OR UPDATE ON platform_security_cases
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION validate_platform_security_case_shape();
        CREATE CONSTRAINT TRIGGER trg_platform_security_targets_validate_shape
        AFTER INSERT ON platform_security_case_targets
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION validate_platform_security_case_shape();
        CREATE CONSTRAINT TRIGGER trg_platform_security_approvals_validate_shape
        AFTER INSERT ON platform_security_approvals
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION validate_platform_security_case_shape();
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '30s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, "
            "platform_security_operators, platform_security_cases, "
            "platform_security_case_targets, platform_security_approvals, "
            "platform_security_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    protocol_is_compatible = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v1' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    governance_is_initial = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND bootstrap_completed_at IS NULL) "
            "FROM platform_security_governance"
        )
    ).scalar_one()
    history_exists = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM platform_security_operators) "
            "OR EXISTS (SELECT 1 FROM platform_security_cases) "
            "OR EXISTS (SELECT 1 FROM platform_security_case_targets) "
            "OR EXISTS (SELECT 1 FROM platform_security_approvals) "
            "OR EXISTS (SELECT 1 FROM platform_security_events WHERE "
            "actor_attribution_version = 1 OR event_type LIKE 'operator.%' "
            "OR event_type LIKE 'platform.bootstrap.%')"
        )
    ).scalar_one()
    if not protocol_is_compatible or not governance_is_initial or history_exists:
        raise RuntimeError("Refusing to downgrade: platform security history or state exists")

    for table, trigger in (
        ("platform_security_cases", "trg_platform_security_cases_validate_shape"),
        ("platform_security_case_targets", "trg_platform_security_targets_validate_shape"),
        ("platform_security_approvals", "trg_platform_security_approvals_validate_shape"),
        ("platform_security_approvals", "trg_platform_security_approvals_no_truncate"),
        ("platform_security_approvals", "trg_platform_security_approvals_no_update"),
        ("platform_security_case_targets", "trg_platform_security_targets_no_truncate"),
        ("platform_security_case_targets", "trg_platform_security_targets_no_update"),
        ("platform_security_cases", "trg_platform_security_cases_no_truncate"),
        ("platform_security_cases", "trg_platform_security_cases_no_delete"),
        ("platform_security_cases", "trg_platform_security_cases_update"),
        ("platform_security_operators", "trg_platform_security_operators_no_truncate"),
        ("platform_security_operators", "trg_platform_security_operators_no_delete"),
        ("platform_security_operators", "trg_platform_security_operators_immutable"),
        ("platform_security_governance", "trg_platform_security_governance_no_truncate"),
        ("platform_security_governance", "trg_platform_security_governance_no_delete"),
        ("platform_security_governance", "trg_platform_security_governance_update"),
        ("platform_security_events", "trg_platform_security_events_case_required"),
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {trigger} ON {table}")
    for function in (
        "validate_platform_security_case_shape",
        "validate_platform_security_event_case",
        "reject_platform_security_history_truncate",
        "reject_platform_security_history_change",
        "guard_platform_security_case_update",
        "guard_platform_security_operator_update",
        "guard_platform_security_governance_update",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS {function}()")

    op.drop_index("ix_platform_security_events_case_time", table_name="platform_security_events")
    op.drop_index(
        "ix_platform_security_events_actor_operator_time", table_name="platform_security_events"
    )
    for constraint in (
        "fk_platform_security_events_approver_case_identity",
        "fk_platform_security_events_actor_case_identity",
        "fk_platform_security_events_approver_operator_episode",
        "fk_platform_security_events_approver_user",
        "fk_platform_security_events_actor_operator_episode",
    ):
        op.drop_constraint(constraint, "platform_security_events", type_="foreignkey")
    op.drop_constraint(
        "ck_platform_security_events_approver_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.execute(
        "ALTER TABLE platform_security_events "
        "DROP CONSTRAINT IF EXISTS ck_platform_security_events_versioned_case_required"
    )
    op.drop_constraint(
        "ck_platform_security_events_actor_attribution_version",
        "platform_security_events",
        type_="check",
    )
    op.drop_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.drop_constraint(
        "ck_platform_security_events_valid_actor_kind", "platform_security_events", type_="check"
    )
    op.create_check_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        "actor_kind IN ('operator', 'system')",
    )
    op.create_check_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        "(actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
        "(actor_kind = 'system' AND actor_user_id IS NULL)",
    )
    for column in (
        "approver_human_subject_id",
        "approver_verification_event_id",
        "approver_provider_id",
        "approver_operator_generation",
        "approver_operator_episode_id",
        "approver_user_id",
        "actor_human_subject_id",
        "actor_verification_event_id",
        "actor_provider_id",
        "actor_operator_generation",
        "actor_operator_episode_id",
        "actor_attribution_version",
    ):
        op.drop_column("platform_security_events", column)
    op.alter_column(
        "platform_security_events",
        "actor_kind",
        existing_type=sa.String(length=24),
        type_=sa.String(length=16),
        existing_nullable=False,
    )

    op.drop_index(
        "uq_platform_security_operators_current_user", table_name="platform_security_operators"
    )
    op.drop_index(
        "ix_platform_security_case_targets_target", table_name="platform_security_case_targets"
    )
    op.drop_index(
        "ix_platform_security_approvals_case_created", table_name="platform_security_approvals"
    )
    op.drop_index("ix_platform_security_cases_state_expiry", table_name="platform_security_cases")
    op.execute(
        "ALTER TABLE platform_security_cases "
        "DROP CONSTRAINT IF EXISTS ck_platform_security_cases_safe_metadata_shape"
    )
    op.drop_table("platform_security_approvals")
    op.drop_table("platform_security_case_targets")
    op.drop_constraint(
        "fk_platform_security_operators_revoke_case",
        "platform_security_operators",
        type_="foreignkey",
    )
    op.drop_constraint(
        "fk_platform_security_operators_grant_case",
        "platform_security_operators",
        type_="foreignkey",
    )
    op.drop_table("platform_security_cases")
    op.drop_table("platform_security_operators")
    op.drop_table("platform_security_governance")
