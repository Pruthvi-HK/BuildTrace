"""Add prepared-mode emergency security and leadership continuity."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0013_emergency_security"
down_revision: str | None = "0012_account_lifecycle"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    # Global lock order is explicit; no application transaction may request a
    # Project lock after holding an Account lock.
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, memberships, "
            "platform_security_operators, platform_security_cases, platform_security_case_targets, "
            "platform_security_approvals, platform_security_events, account_lifecycle_operations, "
            "email_identity_generations, account_recovery_tokens, security_email_outbox, "
            "account_security_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    supported = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v3' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    if not supported:
        raise RuntimeError("Refusing emergency security upgrade: unsupported protocol state")

    op.create_check_constraint(
        "ck_users_anonymized_not_security_held",
        "users",
        "NOT (anonymized_at IS NOT NULL AND security_held_at IS NOT NULL)",
    )
    op.drop_constraint(
        "ck_account_recovery_tokens_valid_purpose", "account_recovery_tokens", type_="check"
    )
    op.create_check_constraint(
        "ck_account_recovery_tokens_valid_purpose",
        "account_recovery_tokens",
        "purpose IN ('password_recovery', 'new_account_claim', 'email_change_verification', "
        "'account_reactivation', 'account_emergency_restoration')",
    )
    op.create_unique_constraint(
        "uq_account_recovery_tokens_emergency_binding",
        "account_recovery_tokens",
        ["id", "user_id", "purpose", "email_identity_id", "issued_auth_version"],
    )
    op.drop_constraint(
        "ck_account_lifecycle_operations_type", "account_lifecycle_operations", type_="check"
    )
    op.create_check_constraint(
        "ck_account_lifecycle_operations_type",
        "account_lifecycle_operations",
        "operation_type IN ('deactivation', 'anonymization', 'emergency_hold', "
        "'emergency_restoration')",
    )
    op.drop_constraint(
        "ck_account_lifecycle_operations_membership_generation",
        "account_lifecycle_operations",
        type_="check",
    )
    op.create_check_constraint(
        "ck_account_lifecycle_operations_membership_generation",
        "account_lifecycle_operations",
        "source_membership_epoch > 0 AND ((operation_type IN ('deactivation', 'anonymization') "
        "AND target_membership_epoch = source_membership_epoch + 1) OR "
        "(operation_type IN ('emergency_hold', 'emergency_restoration') "
        "AND target_membership_epoch = source_membership_epoch))",
    )
    op.drop_constraint(
        "ck_platform_security_cases_operation_type", "platform_security_cases", type_="check"
    )
    op.create_check_constraint(
        "ck_platform_security_cases_operation_type",
        "platform_security_cases",
        "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator', "
        "'account_hold', 'account_restoration', 'emergency_transfer', 'custodian_change', "
        "'custodian_bootstrap')",
    )
    op.drop_constraint("ck_platform_security_cases_state", "platform_security_cases", type_="check")
    op.create_check_constraint(
        "ck_platform_security_cases_state",
        "platform_security_cases",
        "state IN ('pending', 'approved', 'completed', 'rejected', 'cancelled', 'expired')",
    )
    op.create_check_constraint(
        "ck_platform_security_cases_approved_restoration_only",
        "platform_security_cases",
        "state <> 'approved' OR operation_type = 'account_restoration'",
    )
    op.create_unique_constraint(
        "uq_platform_security_cases_id_operation",
        "platform_security_cases",
        ["id", "operation_type"],
    )
    op.add_column(
        "platform_security_cases",
        sa.Column("requester_custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "platform_security_cases",
        sa.Column("requester_custodian_generation", sa.BigInteger(), nullable=True),
    )
    op.drop_constraint(
        "ck_platform_security_cases_requester_episode_consistent",
        "platform_security_cases",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_cases_requester_episode_consistent",
        "platform_security_cases",
        "((requester_operator_episode_id IS NULL) = "
        "(requester_operator_generation IS NULL)) AND "
        "((requester_custodian_id IS NULL) = "
        "(requester_custodian_generation IS NULL)) AND "
        "NOT (requester_operator_episode_id IS NOT NULL AND "
        "requester_custodian_id IS NOT NULL) AND "
        "((operation_type = 'bootstrap' AND requester_operator_episode_id IS NULL "
        "AND requester_custodian_id IS NULL) OR "
        "(operation_type = 'custodian_bootstrap' AND requester_operator_episode_id IS NULL "
        "AND requester_custodian_id IS NULL) OR "
        "(operation_type <> 'bootstrap' AND operation_type <> 'custodian_bootstrap' AND "
        "((requester_operator_episode_id IS NOT NULL) <> "
        "(requester_custodian_id IS NOT NULL))))",
    )
    payload_constraint = bind.execute(
        sa.text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid='platform_security_cases'::regclass "
            "AND conname='uq_platform_security_cases_id_payload_digest'"
        )
    ).scalar_one_or_none()
    if payload_constraint is None:
        op.create_unique_constraint(
            "uq_platform_security_cases_id_payload_digest",
            "platform_security_cases",
            ["id", "requester_payload_digest"],
        )
    elif payload_constraint != "UNIQUE (id, requester_payload_digest)":
        raise RuntimeError("Existing payload constraint has an incompatible definition")
    op.drop_constraint(
        "ck_platform_security_cases_safe_metadata_shape", "platform_security_cases", type_="check"
    )
    op.create_check_constraint(
        "ck_platform_security_cases_safe_metadata_shape",
        "platform_security_cases",
        "jsonb_typeof(metadata) = 'object' AND "
        "metadata = jsonb_build_object('target_count', metadata->'target_count') AND "
        "((operation_type = 'custodian_change' AND metadata->>'target_count' IN ('0','1')) OR "
        "(operation_type <> 'custodian_change' AND metadata->>'target_count' = CASE "
        "WHEN operation_type = 'bootstrap' THEN '2' "
        "WHEN operation_type = 'custodian_bootstrap' THEN '3' "
        "WHEN operation_type = 'account_hold' THEN '0' ELSE '1' END))",
    )
    target_generation_column = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_schema=current_schema() AND table_name='platform_security_case_targets' "
            "AND column_name='target_identity_generation')"
        )
    ).scalar_one()
    if not target_generation_column:
        op.add_column(
            "platform_security_case_targets",
            sa.Column("target_identity_generation", sa.BigInteger(), nullable=True),
        )
    target_identity_constraint = bind.execute(
        sa.text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid='platform_security_case_targets'::regclass "
            "AND conname='uq_platform_security_case_target_verified_identity'"
        )
    ).scalar_one_or_none()
    target_identity_definition = (
        "UNIQUE (case_id, target_user_id, target_human_subject_id, target_provider_id, "
        "target_verification_event_id, expected_auth_version, target_identity_generation)"
    )
    if target_identity_constraint is None:
        op.create_unique_constraint(
            "uq_platform_security_case_target_verified_identity",
            "platform_security_case_targets",
            [
                "case_id",
                "target_user_id",
                "target_human_subject_id",
                "target_provider_id",
                "target_verification_event_id",
                "expected_auth_version",
                "target_identity_generation",
            ],
        )
    elif target_identity_constraint != target_identity_definition:
        raise RuntimeError("Existing target identity constraint has an incompatible definition")
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability IN ('account_security_v1', 'account_security_v2', "
        "'account_security_v3', 'account_security_v4')",
    )

    op.add_column(
        "platform_security_operators",
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "platform_security_operators",
        sa.Column("suspension_case_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.drop_index(
        "uq_platform_security_operators_current_user", table_name="platform_security_operators"
    )
    op.create_index(
        "uq_platform_security_operators_current_user",
        "platform_security_operators",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL AND suspended_at IS NULL"),
    )
    op.create_check_constraint(
        "ck_platform_security_operators_suspension_consistent",
        "platform_security_operators",
        "(suspended_at IS NULL AND suspension_case_id IS NULL) OR "
        "(suspended_at IS NOT NULL AND suspension_case_id IS NOT NULL "
        "AND suspended_at >= granted_at)",
    )
    op.create_foreign_key(
        "fk_platform_security_operators_suspension_case",
        "platform_security_operators",
        "platform_security_cases",
        ["suspension_case_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    # Stage 2.5's trigger only admitted a revocation UPDATE. Emergency holds
    # add a one-way suspension transition, so extend the trigger without
    # weakening grant identity or terminal revocation immutability.
    op.execute(
        r"""
        CREATE OR REPLACE FUNCTION guard_platform_security_operator_update() RETURNS trigger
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
            IF OLD.revoked_at IS NOT NULL
               AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                    OR NEW.revoke_case_id IS DISTINCT FROM OLD.revoke_case_id) THEN
                RAISE EXCEPTION 'operator revocation is immutable';
            END IF;
            IF (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
                AND (NEW.revoke_case_id IS NULL OR NEW.revoked_at < OLD.granted_at))
               OR (NEW.revoked_at IS NULL AND NEW.revoke_case_id IS NOT NULL) THEN
                RAISE EXCEPTION 'invalid operator revocation transition';
            END IF;
            IF OLD.suspended_at IS NOT NULL
               AND (NEW.suspended_at IS DISTINCT FROM OLD.suspended_at
                    OR NEW.suspension_case_id IS DISTINCT FROM OLD.suspension_case_id) THEN
                RAISE EXCEPTION 'operator suspension is immutable';
            END IF;
            IF (OLD.suspended_at IS NULL AND NEW.suspended_at IS NOT NULL
                AND (NEW.suspension_case_id IS NULL OR NEW.suspended_at < OLD.granted_at))
               OR (NEW.suspended_at IS NULL AND NEW.suspension_case_id IS NOT NULL)
               OR (NEW.suspended_at IS NOT NULL AND NEW.revoked_at IS NOT NULL) THEN
                RAISE EXCEPTION 'invalid operator suspension transition';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )

    op.add_column(
        "platform_security_approvals",
        sa.Column("custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "platform_security_approvals",
        sa.Column("custodian_generation", sa.BigInteger(), nullable=True),
    )
    op.create_check_constraint(
        "ck_platform_security_approvals_authority_consistent",
        "platform_security_approvals",
        "(custodian_id IS NULL) = (custodian_generation IS NULL) AND "
        "NOT (operator_episode_id IS NOT NULL AND custodian_id IS NOT NULL)",
    )
    op.create_unique_constraint(
        "uq_platform_security_approvals_id_case",
        "platform_security_approvals",
        ["id", "case_id"],
    )
    op.add_column(
        "platform_security_events",
        sa.Column("approver_custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "platform_security_events",
        sa.Column("approver_custodian_generation", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "platform_security_events",
        sa.Column("actor_custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "platform_security_events",
        sa.Column("actor_custodian_generation", sa.BigInteger(), nullable=True),
    )
    op.drop_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        "actor_kind IN ('operator', 'bootstrap_custodian', 'bootstrap_authority', "
        "'custodian', 'system')",
    )
    op.drop_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        "(actor_attribution_version = 0 AND "
        "((actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
        "(actor_kind = 'system' AND actor_user_id IS NULL)) AND "
        "actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL AND "
        "actor_custodian_id IS NULL AND actor_custodian_generation IS NULL AND "
        "actor_human_subject_id IS NULL AND actor_provider_id IS NULL AND "
        "actor_verification_event_id IS NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'operator' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NOT NULL AND "
        "actor_operator_generation IS NOT NULL AND actor_custodian_id IS NULL AND "
        "actor_custodian_generation IS NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_custodian' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL AND "
        "actor_operator_generation IS NULL AND actor_custodian_id IS NULL AND "
        "actor_custodian_generation IS NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_authority' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL AND "
        "actor_operator_generation IS NULL AND actor_custodian_id IS NULL AND "
        "actor_custodian_generation IS NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'custodian' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL AND "
        "actor_operator_generation IS NULL AND actor_custodian_id IS NOT NULL AND "
        "actor_custodian_generation IS NOT NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'system' AND actor_user_id IS NULL AND "
        "actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL AND "
        "actor_custodian_id IS NULL AND actor_custodian_generation IS NULL AND "
        "actor_human_subject_id IS NULL AND actor_provider_id IS NULL AND "
        "actor_verification_event_id IS NULL)",
    )
    op.drop_constraint(
        "ck_platform_security_events_approver_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_approver_identity_consistent",
        "platform_security_events",
        "(approver_user_id IS NULL AND approver_operator_episode_id IS NULL "
        "AND approver_operator_generation IS NULL AND approver_human_subject_id IS NULL "
        "AND approver_provider_id IS NULL AND approver_verification_event_id IS NULL "
        "AND approver_custodian_id IS NULL AND approver_custodian_generation IS NULL) OR "
        "(approver_user_id IS NOT NULL AND approver_human_subject_id IS NOT NULL "
        "AND approver_provider_id IS NOT NULL AND approver_verification_event_id IS NOT NULL "
        "AND ((approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL "
        "AND approver_custodian_id IS NULL AND approver_custodian_generation IS NULL) OR "
        "(approver_operator_episode_id IS NOT NULL "
        "AND approver_operator_generation IS NOT NULL AND approver_custodian_id IS NULL "
        "AND approver_custodian_generation IS NULL) OR "
        "(approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL "
        "AND approver_custodian_id IS NOT NULL "
        "AND approver_custodian_generation IS NOT NULL)))",
    )
    op.create_unique_constraint("uq_memberships_project_id_id", "memberships", ["project_id", "id"])
    op.create_unique_constraint(
        "uq_memberships_project_id_id_user", "memberships", ["project_id", "id", "user_id"]
    )
    op.create_unique_constraint(
        "uq_memberships_project_id_id_user_epoch",
        "memberships",
        ["project_id", "id", "user_id", "user_membership_epoch"],
    )

    op.create_table(
        "emergency_custodian_bootstrap",
        sa.Column("singleton_id", sa.SmallInteger(), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "operation_type", sa.String(32), server_default="custodian_bootstrap", nullable=False
        ),
        sa.Column("target_set_digest", sa.LargeBinary(), nullable=False),
        sa.Column("approval_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_assurance", sa.String(16), nullable=False),
        sa.Column("first_assertion_digest", sa.LargeBinary(), nullable=False),
        sa.Column("second_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("second_provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("second_human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("second_verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("second_assurance", sa.String(16), nullable=False),
        sa.Column("second_assertion_digest", sa.LargeBinary(), nullable=False),
        sa.Column("first_valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("second_valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("singleton_id = 1", name="ck_emergency_bootstrap_singleton"),
        sa.CheckConstraint(
            "operation_type = 'custodian_bootstrap'", name="ck_emergency_bootstrap_operation"
        ),
        sa.CheckConstraint(
            "octet_length(target_set_digest) = 32", name="ck_emergency_bootstrap_target_digest"
        ),
        sa.CheckConstraint(
            "first_user_id <> second_user_id", name="ck_emergency_bootstrap_distinct_users"
        ),
        sa.CheckConstraint(
            "first_human_subject_id <> second_human_subject_id",
            name="ck_emergency_bootstrap_distinct_humans",
        ),
        sa.CheckConstraint(
            "first_assurance IN ('strong_mfa', 'hardware_mfa') AND "
            "second_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_emergency_bootstrap_assurance",
        ),
        sa.CheckConstraint(
            "octet_length(first_assertion_digest) = 32 AND "
            "octet_length(second_assertion_digest) = 32",
            name="ck_emergency_bootstrap_digest",
        ),
        sa.UniqueConstraint(
            "first_provider_id",
            "first_verification_event_id",
            name="uq_emergency_bootstrap_first_event",
        ),
        sa.UniqueConstraint(
            "second_provider_id",
            "second_verification_event_id",
            name="uq_emergency_bootstrap_second_event",
        ),
        sa.UniqueConstraint("approval_id", name="uq_emergency_bootstrap_approval"),
        sa.ForeignKeyConstraint(["first_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["second_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["case_id", "operation_type"],
            ["platform_security_cases.id", "platform_security_cases.operation_type"],
            name="fk_emergency_bootstrap_exact_case_type",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "target_set_digest"],
            ["platform_security_cases.id", "platform_security_cases.requester_payload_digest"],
            name="fk_emergency_bootstrap_exact_case_digest",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["approval_id", "case_id"],
            ["platform_security_approvals.id", "platform_security_approvals.case_id"],
            name="fk_emergency_bootstrap_exact_approval",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("singleton_id"),
    )
    op.create_table(
        "emergency_custodian_bootstrap_recipients",
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expected_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("target_identity_generation", sa.BigInteger(), nullable=False),
        sa.Column("assurance", sa.String(16), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload_digest", sa.LargeBinary(), nullable=False),
        sa.CheckConstraint(
            "target_identity_generation > 0", name="ck_custodian_recipient_identity_generation"
        ),
        sa.CheckConstraint("valid_until > verified_at", name="ck_custodian_recipient_validity"),
        sa.CheckConstraint(
            "octet_length(payload_digest) = 32", name="ck_custodian_recipient_payload_digest"
        ),
        sa.CheckConstraint(
            "assurance IN ('strong_mfa', 'hardware_mfa')", name="ck_custodian_recipient_assurance"
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            [
                "case_id",
                "target_user_id",
                "target_human_subject_id",
                "target_provider_id",
                "target_verification_event_id",
                "expected_auth_version",
                "target_identity_generation",
            ],
            [
                "platform_security_case_targets.case_id",
                "platform_security_case_targets.target_user_id",
                "platform_security_case_targets.target_human_subject_id",
                "platform_security_case_targets.target_provider_id",
                "platform_security_case_targets.target_verification_event_id",
                "platform_security_case_targets.expected_auth_version",
                "platform_security_case_targets.target_identity_generation",
            ],
            name="fk_custodian_recipient_exact_case_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("case_id", "target_user_id"),
        sa.UniqueConstraint(
            "case_id", "target_human_subject_id", name="uq_custodian_bootstrap_recipient_human"
        ),
        sa.UniqueConstraint(
            "target_provider_id",
            "target_verification_event_id",
            name="uq_custodian_bootstrap_recipient_event",
        ),
        sa.UniqueConstraint(
            "case_id",
            "target_user_id",
            "target_provider_id",
            "target_human_subject_id",
            name="uq_custodian_bootstrap_recipient_identity",
        ),
    )
    op.create_table(
        "emergency_custodians",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("grant_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("bootstrap_id", sa.SmallInteger(), nullable=True),
        sa.Column("bootstrap_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("suspension_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoke_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("generation > 0", name="ck_emergency_custodians_generation"),
        sa.CheckConstraint(
            "state IN ('active', 'suspended', 'revoked')", name="ck_emergency_custodians_state"
        ),
        sa.CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name="ck_emergency_custodians_revocation_state",
        ),
        sa.CheckConstraint(
            "state <> 'suspended' OR suspension_case_id IS NOT NULL",
            name="ck_emergency_custodians_suspension_case",
        ),
        sa.CheckConstraint(
            "(grant_case_id IS NULL) <> (bootstrap_id IS NULL)",
            name="ck_emergency_custodians_grant_source",
        ),
        sa.CheckConstraint(
            "(bootstrap_id IS NULL AND bootstrap_case_id IS NULL) OR "
            "(bootstrap_id IS NOT NULL AND bootstrap_case_id IS NOT NULL)",
            name="ck_emergency_custodians_bootstrap_binding",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["grant_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["bootstrap_id"], ["emergency_custodian_bootstrap.singleton_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["bootstrap_case_id", "user_id", "provider_id", "human_subject_id"],
            [
                "emergency_custodian_bootstrap_recipients.case_id",
                "emergency_custodian_bootstrap_recipients.target_user_id",
                "emergency_custodian_bootstrap_recipients.target_provider_id",
                "emergency_custodian_bootstrap_recipients.target_human_subject_id",
            ],
            name="fk_emergency_custodian_exact_bootstrap_recipient",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["suspension_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["revoke_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id", "generation", name="uq_emergency_custodians_user_generation"
        ),
        sa.UniqueConstraint(
            "id", "generation", "user_id", name="uq_emergency_custodians_episode_identity"
        ),
        sa.UniqueConstraint(
            "provider_id",
            "human_subject_id",
            "generation",
            name="uq_emergency_custodians_human_generation",
        ),
    )
    op.create_index(
        "uq_emergency_custodians_current_user",
        "emergency_custodians",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_index(
        "uq_emergency_custodians_current_human",
        "emergency_custodians",
        ["human_subject_id"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_foreign_key(
        "fk_platform_security_approvals_custodian",
        "platform_security_approvals",
        "emergency_custodians",
        ["custodian_id", "custodian_generation", "approver_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_approver_custodian",
        "platform_security_events",
        "emergency_custodians",
        ["approver_custodian_id", "approver_custodian_generation", "approver_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_events_actor_custodian",
        "platform_security_events",
        "emergency_custodians",
        ["actor_custodian_id", "actor_custodian_generation", "actor_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_platform_security_cases_requester_custodian",
        "platform_security_cases",
        "emergency_custodians",
        ["requester_custodian_id", "requester_custodian_generation", "requester_user_id"],
        ["id", "generation", "user_id"],
        ondelete="RESTRICT",
    )

    op.create_table(
        "project_emergency_successor_designations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("designating_leader_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "designating_leader_membership_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("nominee_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("nominee_membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("nominee_membership_epoch", sa.BigInteger(), nullable=False),
        sa.Column("designated_hold_generation", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted_hold_generation", sa.BigInteger(), nullable=True),
        sa.CheckConstraint(
            "state IN ('pending', 'accepted', 'declined', 'withdrawn', "
            "'replaced', 'removed', 'invalidated', 'consumed', 'expired')",
            name="ck_project_successor_designations_state",
        ),
        sa.CheckConstraint("nominee_membership_epoch > 0", name="ck_project_successor_epoch"),
        sa.CheckConstraint(
            "designated_hold_generation >= 0",
            name="ck_project_successor_designated_hold_generation",
        ),
        sa.CheckConstraint(
            "accepted_hold_generation IS NULL OR accepted_hold_generation >= 0",
            name="ck_project_successor_hold_generation",
        ),
        sa.CheckConstraint(
            "(state <> 'accepted' OR accepted_at IS NOT NULL) AND "
            "(state <> 'pending' OR accepted_at IS NULL)",
            name="ck_project_successor_acceptance_timestamp",
        ),
        sa.CheckConstraint(
            "(state IN ('pending', 'accepted')) = (resolved_at IS NULL)",
            name="ck_project_successor_resolution_timestamp",
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_project_successor_expiry_order"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["designating_leader_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["nominee_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["project_id", "designating_leader_membership_id", "designating_leader_user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "nominee_membership_id", "nominee_user_id", "nominee_membership_epoch"],
            [
                "memberships.project_id",
                "memberships.id",
                "memberships.user_id",
                "memberships.user_membership_epoch",
            ],
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_project_successor_open",
        "project_emergency_successor_designations",
        ["project_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('pending', 'accepted')"),
    )
    op.create_index(
        "ix_project_successor_nominee",
        "project_emergency_successor_designations",
        ["nominee_user_id", "state"],
    )

    op.create_table(
        "account_security_holds",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hold_case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operation_type", sa.String(32), server_default="account_hold", nullable=False),
        sa.Column("source_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("held_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("prior_membership_epoch", sa.BigInteger(), nullable=False),
        sa.Column("prior_state", sa.String(32), nullable=False),
        sa.Column("hold_generation", sa.BigInteger(), nullable=False),
        sa.Column("cleanup_operation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("held_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_status", sa.String(16), server_default="pending", nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewer_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewer_custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("review_decision_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("release_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("restoration_cleanup_operation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.CheckConstraint(
            "source_auth_version > 0 AND held_auth_version = source_auth_version + 1",
            name="ck_account_security_holds_auth_generation",
        ),
        sa.CheckConstraint(
            "operation_type = 'account_hold'",
            name="ck_account_security_holds_operation_type",
        ),
        sa.CheckConstraint("prior_membership_epoch > 0", name="ck_account_security_holds_epoch"),
        sa.CheckConstraint("hold_generation > 0", name="ck_account_security_holds_generation"),
        sa.CheckConstraint(
            "prior_state IN ('active_verified', 'active_legacy_unverified', "
            "'pending_claim', 'manual_review_required', 'deactivated_verified', "
            "'deactivated_legacy_unverified')",
            name="ck_account_security_holds_prior_state",
        ),
        sa.CheckConstraint(
            "review_status IN ('pending', 'confirmed', 'rejected')",
            name="ck_account_security_holds_review_status",
        ),
        sa.CheckConstraint("review_due_at > held_at", name="ck_account_security_holds_review_due"),
        sa.CheckConstraint(
            "(review_status = 'pending' AND reviewed_at IS NULL) OR "
            "(review_status IN ('confirmed', 'rejected') AND reviewed_at IS NOT NULL)",
            name="ck_account_security_holds_review_timestamp",
        ),
        sa.CheckConstraint(
            "(released_at IS NULL AND release_case_id IS NULL) OR "
            "(released_at IS NOT NULL AND release_case_id IS NOT NULL "
            "AND released_at >= held_at)",
            name="ck_account_security_holds_release_state",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["hold_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["cleanup_operation_id"], ["account_lifecycle_operations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["restoration_cleanup_operation_id"],
            ["account_lifecycle_operations.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["reviewer_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["reviewer_custodian_id"], ["emergency_custodians.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["release_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("hold_case_id", name="uq_account_security_holds_case"),
        sa.UniqueConstraint(
            "id",
            "user_id",
            "hold_case_id",
            "held_auth_version",
            "hold_generation",
            name="uq_account_security_holds_emergency_binding",
        ),
        sa.UniqueConstraint(
            "user_id", "hold_generation", name="uq_account_security_holds_generation"
        ),
    )
    op.create_index(
        "uq_account_security_holds_active_user",
        "account_security_holds",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("released_at IS NULL"),
    )
    op.create_index(
        "ix_account_security_holds_review_due",
        "account_security_holds",
        ["review_status", "review_due_at"],
    )

    op.create_table(
        "emergency_operation_snapshots",
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operation_type", sa.String(32), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expected_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("expected_membership_epoch", sa.BigInteger(), nullable=True),
        sa.Column("custodian_action", sa.String(8), nullable=True),
        sa.Column("custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("custodian_generation", sa.BigInteger(), nullable=True),
        sa.Column("hold_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("outgoing_membership_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("nominee_membership_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("designation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("payload_digest", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "operation_type IN ('account_hold', 'account_restoration', "
            "'emergency_transfer', 'custodian_change')",
            name="ck_emergency_operation_snapshots_type",
        ),
        sa.CheckConstraint("expected_auth_version > 0", name="ck_emergency_snapshot_auth_version"),
        sa.CheckConstraint(
            "octet_length(payload_digest) = 32", name="ck_emergency_snapshot_payload_digest"
        ),
        sa.CheckConstraint(
            "expected_membership_epoch IS NULL OR expected_membership_epoch > 0",
            name="ck_emergency_snapshot_membership_epoch",
        ),
        sa.CheckConstraint(
            "operation_type <> 'account_hold' OR expected_membership_epoch IS NOT NULL",
            name="ck_emergency_hold_snapshot_epoch_required",
        ),
        sa.CheckConstraint(
            "(operation_type = 'custodian_change' AND "
            "((custodian_action = 'grant' AND custodian_id IS NULL "
            "AND custodian_generation IS NULL) OR "
            "(custodian_action = 'revoke' AND custodian_id IS NOT NULL "
            "AND custodian_generation > 0))) OR "
            "(operation_type <> 'custodian_change' AND custodian_action IS NULL "
            "AND custodian_id IS NULL AND custodian_generation IS NULL)",
            name="ck_emergency_snapshot_custodian_shape",
        ),
        sa.CheckConstraint(
            "(operation_type = 'emergency_transfer' AND project_id IS NOT NULL "
            "AND outgoing_membership_id IS NOT NULL AND nominee_membership_id IS NOT NULL "
            "AND designation_id IS NOT NULL) OR (operation_type <> 'emergency_transfer' "
            "AND project_id IS NULL AND outgoing_membership_id IS NULL "
            "AND nominee_membership_id IS NULL AND designation_id IS NULL)",
            name="ck_emergency_snapshot_project_shape",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "operation_type"],
            ["platform_security_cases.id", "platform_security_cases.operation_type"],
            name="fk_emergency_snapshot_exact_case_type",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["custodian_id", "custodian_generation", "target_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_emergency_snapshot_exact_custodian",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["hold_id"], ["account_security_holds.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["outgoing_membership_id"], ["memberships.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["nominee_membership_id"], ["memberships.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["designation_id"], ["project_emergency_successor_designations.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("case_id"),
        sa.UniqueConstraint(
            "case_id",
            "operation_type",
            "target_user_id",
            "expected_auth_version",
            "expected_membership_epoch",
            name="uq_emergency_snapshot_exact_subject",
        ),
    )
    op.create_unique_constraint(
        "uq_platform_security_case_target_identity",
        "platform_security_case_targets",
        ["case_id", "target_user_id", "target_provider_id", "target_human_subject_id"],
    )
    op.create_foreign_key(
        "fk_emergency_custodian_exact_grant_target",
        "emergency_custodians",
        "platform_security_case_targets",
        ["grant_case_id", "user_id", "provider_id", "human_subject_id"],
        ["case_id", "target_user_id", "target_provider_id", "target_human_subject_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_emergency_hold_exact_subject_snapshot",
        "account_security_holds",
        "emergency_operation_snapshots",
        [
            "hold_case_id",
            "operation_type",
            "user_id",
            "source_auth_version",
            "prior_membership_epoch",
        ],
        [
            "case_id",
            "operation_type",
            "target_user_id",
            "expected_auth_version",
            "expected_membership_epoch",
        ],
        ondelete="RESTRICT",
    )

    op.create_table(
        "emergency_identity_clearances",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hold_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expected_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("human_subject_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("verification_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assurance", sa.String(16), nullable=False),
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_generation", sa.BigInteger(), nullable=False),
        sa.Column("clearance_provider_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("clearance_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assertion_digest", sa.LargeBinary(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("expected_auth_version > 0", name="ck_emergency_clearance_auth_version"),
        sa.CheckConstraint(
            "identity_generation > 0", name="ck_emergency_clearance_identity_generation"
        ),
        sa.CheckConstraint(
            "assurance IN ('strong_mfa', 'hardware_mfa')", name="ck_emergency_clearance_assurance"
        ),
        sa.CheckConstraint("expires_at > verified_at", name="ck_emergency_clearance_expiry"),
        sa.CheckConstraint(
            "octet_length(assertion_digest) = 32", name="ck_emergency_clearance_assertion_digest"
        ),
        sa.UniqueConstraint(
            "provider_id", "verification_event_id", name="uq_emergency_clearance_verification_event"
        ),
        sa.UniqueConstraint(
            "clearance_provider_id",
            "clearance_event_id",
            name="uq_emergency_clearance_incident_event",
        ),
        sa.UniqueConstraint(
            "id",
            "case_id",
            "hold_id",
            "target_user_id",
            "identity_id",
            "identity_generation",
            "expected_auth_version",
            name="uq_emergency_clearance_exact_binding",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["hold_id"], ["account_security_holds.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["identity_id"], ["email_identity_generations.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "emergency_restoration_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hold_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hold_case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_purpose", sa.String(32), nullable=False),
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("clearance_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approval_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hold_generation", sa.BigInteger(), nullable=False),
        sa.Column("identity_generation", sa.BigInteger(), nullable=False),
        sa.Column("expected_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("approved_by_authority_generation", sa.BigInteger(), nullable=False),
        sa.Column("approver_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approver_operator_episode_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("approver_custodian_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "token_purpose = 'account_emergency_restoration'",
            name="ck_emergency_challenge_token_purpose",
        ),
        sa.CheckConstraint("expected_auth_version > 0", name="ck_emergency_challenge_auth_version"),
        sa.CheckConstraint(
            "identity_generation > 0", name="ck_emergency_challenge_identity_generation"
        ),
        sa.CheckConstraint(
            "(approver_operator_episode_id IS NULL) <> (approver_custodian_id IS NULL)",
            name="ck_emergency_challenge_exactly_one_approver_authority",
        ),
        sa.UniqueConstraint("token_id", name="uq_emergency_restoration_challenges_token"),
        sa.ForeignKeyConstraint(
            ["token_id", "target_user_id", "token_purpose", "identity_id", "expected_auth_version"],
            [
                "account_recovery_tokens.id",
                "account_recovery_tokens.user_id",
                "account_recovery_tokens.purpose",
                "account_recovery_tokens.email_identity_id",
                "account_recovery_tokens.issued_auth_version",
            ],  # noqa: E501
            name="fk_emergency_challenge_exact_token_binding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "hold_id",
                "target_user_id",
                "hold_case_id",
                "expected_auth_version",
                "hold_generation",
            ],
            [
                "account_security_holds.id",
                "account_security_holds.user_id",
                "account_security_holds.hold_case_id",
                "account_security_holds.held_auth_version",
                "account_security_holds.hold_generation",
            ],  # noqa: E501
            name="fk_emergency_challenge_exact_hold_binding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            [
                "clearance_id",
                "case_id",
                "hold_id",
                "target_user_id",
                "identity_id",
                "identity_generation",
                "expected_auth_version",
            ],  # noqa: E501
            [
                "emergency_identity_clearances.id",
                "emergency_identity_clearances.case_id",
                "emergency_identity_clearances.hold_id",
                "emergency_identity_clearances.target_user_id",
                "emergency_identity_clearances.identity_id",
                "emergency_identity_clearances.identity_generation",
                "emergency_identity_clearances.expected_auth_version",
            ],  # noqa: E501
            name="fk_emergency_challenge_exact_clearance_binding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["approval_id", "case_id"],
            ["platform_security_approvals.id", "platform_security_approvals.case_id"],
            name="fk_emergency_challenge_exact_approval",
            ondelete="RESTRICT",
        ),  # noqa: E501
        sa.ForeignKeyConstraint(
            [
                "approver_operator_episode_id",
                "approved_by_authority_generation",
                "approver_user_id",
            ],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_emergency_challenge_approver_operator",
            ondelete="RESTRICT",
        ),  # noqa: E501
        sa.ForeignKeyConstraint(
            ["approver_custodian_id", "approved_by_authority_generation", "approver_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_emergency_challenge_approver_custodian",
            ondelete="RESTRICT",
        ),  # noqa: E501
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "project_security_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(48), nullable=False),
        sa.Column("designation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_type IN ('successor_designated', 'successor_accepted', "
            "'successor_declined', 'successor_withdrawn', 'successor_replaced', "
            "'successor_removed', 'successor_invalidated', "
            "'emergency_leadership_transferred')",
            name="ck_project_security_events_type",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name="ck_project_security_events_object"
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["designation_id"], ["project_emergency_successor_designations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_project_security_events_project_time",
        "project_security_events",
        ["project_id", "occurred_at", "id"],
    )

    bind.execute(
        sa.text(
            "CREATE FUNCTION reject_emergency_history_mutation() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'emergency history is immutable' "
            "USING ERRCODE = 'check_violation'; END; $$; "
            "CREATE TRIGGER trg_emergency_operation_snapshot_immutable "
            "BEFORE UPDATE OR DELETE ON emergency_operation_snapshots FOR EACH ROW "
            "EXECUTE FUNCTION reject_emergency_history_mutation(); "
            "CREATE TRIGGER trg_emergency_operation_snapshot_no_truncate "
            "BEFORE TRUNCATE ON emergency_operation_snapshots FOR EACH STATEMENT "
            "EXECUTE FUNCTION reject_emergency_history_mutation(); "
            "CREATE TRIGGER trg_project_security_events_immutable "
            "BEFORE UPDATE OR DELETE ON project_security_events FOR EACH ROW "
            "EXECUTE FUNCTION reject_emergency_history_mutation(); "
            "CREATE TRIGGER trg_project_security_events_no_truncate "
            "BEFORE TRUNCATE ON project_security_events FOR EACH STATEMENT "
            "EXECUTE FUNCTION reject_emergency_history_mutation(); "
            "CREATE TRIGGER trg_emergency_bootstrap_immutable BEFORE UPDATE OR DELETE "
            "ON emergency_custodian_bootstrap FOR EACH ROW EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_bootstrap_no_truncate BEFORE TRUNCATE "
            "ON emergency_custodian_bootstrap FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_bootstrap_recipient_immutable BEFORE UPDATE OR DELETE "
            "ON emergency_custodian_bootstrap_recipients FOR EACH ROW EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_bootstrap_recipient_no_truncate BEFORE TRUNCATE "
            "ON emergency_custodian_bootstrap_recipients FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_clearance_immutable BEFORE UPDATE OR DELETE "
            "ON emergency_identity_clearances FOR EACH ROW EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_clearance_no_truncate BEFORE TRUNCATE "
            "ON emergency_identity_clearances FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_challenge_immutable BEFORE UPDATE OR DELETE "
            "ON emergency_restoration_challenges FOR EACH ROW EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_challenge_no_truncate BEFORE TRUNCATE "
            "ON emergency_restoration_challenges FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_hold_no_truncate BEFORE TRUNCATE "
            "ON account_security_holds FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_custodian_no_truncate BEFORE TRUNCATE "
            "ON emergency_custodians FOR EACH STATEMENT EXECUTE FUNCTION reject_emergency_history_mutation(); "  # noqa: E501
            "CREATE TRIGGER trg_emergency_designation_no_truncate BEFORE TRUNCATE "
            "ON project_emergency_successor_designations FOR EACH STATEMENT "
            "EXECUTE FUNCTION reject_emergency_history_mutation(); "
            "CREATE FUNCTION guard_emergency_hold_history() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'emergency hold history is immutable' "
            "USING ERRCODE='check_violation'; END IF; "
            "IF NEW.id IS DISTINCT FROM OLD.id OR NEW.user_id IS DISTINCT FROM OLD.user_id OR "
            "NEW.hold_case_id IS DISTINCT FROM OLD.hold_case_id OR "
            "NEW.source_auth_version IS DISTINCT FROM OLD.source_auth_version OR "
            "NEW.held_auth_version IS DISTINCT FROM OLD.held_auth_version OR "
            "NEW.prior_membership_epoch IS DISTINCT FROM OLD.prior_membership_epoch OR "
            "NEW.prior_state IS DISTINCT FROM OLD.prior_state OR "
            "NEW.hold_generation IS DISTINCT FROM OLD.hold_generation OR "
            "NEW.cleanup_operation_id IS DISTINCT FROM OLD.cleanup_operation_id OR "
            "NEW.held_at IS DISTINCT FROM OLD.held_at OR "
            "NEW.review_due_at IS DISTINCT FROM OLD.review_due_at OR "
            "(OLD.review_status <> 'pending' AND NEW.review_status IS DISTINCT FROM OLD.review_status) OR "  # noqa: E501
            "(OLD.released_at IS NOT NULL AND (NEW.released_at IS DISTINCT FROM OLD.released_at OR "
            "NEW.release_case_id IS DISTINCT FROM OLD.release_case_id)) OR "
            "(OLD.restoration_cleanup_operation_id IS NOT NULL AND "
            "NEW.restoration_cleanup_operation_id IS DISTINCT FROM OLD.restoration_cleanup_operation_id) "  # noqa: E501
            "THEN RAISE EXCEPTION 'invalid emergency hold history transition' "
            "USING ERRCODE='check_violation'; END IF; RETURN NEW; END; $$; "
            "CREATE TRIGGER trg_emergency_hold_history BEFORE UPDATE OR DELETE "
            "ON account_security_holds FOR EACH ROW EXECUTE FUNCTION guard_emergency_hold_history(); "  # noqa: E501
            "CREATE FUNCTION enforce_account_active_hold_consistency() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ DECLARE account_uuid uuid; held boolean; active_hold boolean; "
            "BEGIN IF TG_TABLE_NAME = 'users' THEN account_uuid := COALESCE(NEW.id, OLD.id); "
            "ELSE account_uuid := COALESCE(NEW.user_id, OLD.user_id); END IF; "
            "SELECT security_held_at IS NOT NULL INTO held FROM users WHERE id = account_uuid; "
            "SELECT EXISTS (SELECT 1 FROM account_security_holds WHERE user_id = account_uuid "
            "AND released_at IS NULL) INTO active_hold; "
            "IF COALESCE(held, false) <> active_hold THEN RAISE EXCEPTION "
            "'account security hold history mismatch' USING ERRCODE = 'check_violation'; END IF; "
            "RETURN NULL; END; $$; "
            "CREATE CONSTRAINT TRIGGER trg_users_active_hold_consistency "
            "AFTER INSERT OR UPDATE OF security_held_at OR DELETE ON users "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
            "EXECUTE FUNCTION enforce_account_active_hold_consistency(); "
            "CREATE CONSTRAINT TRIGGER trg_holds_active_hold_consistency "
            "AFTER INSERT OR UPDATE OF released_at OR DELETE ON account_security_holds "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
            "EXECUTE FUNCTION enforce_account_active_hold_consistency(); "
            "CREATE FUNCTION guard_emergency_custodian_history() RETURNS trigger LANGUAGE plpgsql AS $$ "  # noqa: E501
            "BEGIN IF TG_OP='DELETE' OR NEW.id IS DISTINCT FROM OLD.id OR "
            "NEW.user_id IS DISTINCT FROM OLD.user_id OR NEW.provider_id IS DISTINCT FROM OLD.provider_id OR "  # noqa: E501
            "NEW.human_subject_id IS DISTINCT FROM OLD.human_subject_id OR "
            "NEW.generation IS DISTINCT FROM OLD.generation OR NEW.grant_case_id IS DISTINCT FROM OLD.grant_case_id OR "  # noqa: E501
            "NEW.bootstrap_id IS DISTINCT FROM OLD.bootstrap_id OR "
            "NEW.bootstrap_case_id IS DISTINCT FROM OLD.bootstrap_case_id OR "
            "NEW.created_at IS DISTINCT FROM OLD.created_at OR "  # noqa: E501
            "(OLD.state <> 'active' AND NEW.state IS DISTINCT FROM OLD.state) OR "
            "(OLD.suspension_case_id IS NOT NULL AND NEW.suspension_case_id IS DISTINCT FROM OLD.suspension_case_id) OR "  # noqa: E501
            "(OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR "
            "NEW.revoke_case_id IS DISTINCT FROM OLD.revoke_case_id)) OR "
            "NOT ((OLD.state='active' AND NEW.state IN ('active','suspended','revoked')) OR "
            "(OLD.state='suspended' AND NEW.state IN ('suspended','revoked'))) "
            "THEN RAISE EXCEPTION 'invalid emergency custodian transition' USING ERRCODE='check_violation'; "  # noqa: E501
            "END IF; RETURN NEW; END; $$; "
            "CREATE TRIGGER trg_emergency_custodian_history BEFORE UPDATE OR DELETE "
            "ON emergency_custodians FOR EACH ROW EXECUTE FUNCTION guard_emergency_custodian_history(); "  # noqa: E501
            "CREATE FUNCTION bind_emergency_custodian_change() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ "
            "DECLARE operation text; case_state text; action text; target uuid; episode uuid; "
            "generation_value bigint; BEGIN "
            "IF TG_OP='INSERT' AND NEW.grant_case_id IS NOT NULL THEN "
            "SELECT c.operation_type,c.state,s.custodian_action,s.target_user_id "
            "INTO operation,case_state,action,target "
            "FROM platform_security_cases c JOIN emergency_operation_snapshots s ON s.case_id=c.id "
            "WHERE c.id=NEW.grant_case_id; "
            "IF operation IS DISTINCT FROM 'custodian_change' "
            "OR case_state IS DISTINCT FROM 'completed' "
            "OR action IS DISTINCT FROM 'grant' OR target IS DISTINCT FROM NEW.user_id "
            "THEN RAISE EXCEPTION 'custodian grant lacks exact approved case snapshot' "
            "USING ERRCODE='check_violation'; END IF; END IF; "
            "IF TG_OP='UPDATE' AND OLD.revoke_case_id IS NULL "
            "AND NEW.revoke_case_id IS NOT NULL THEN "
            "SELECT c.operation_type,c.state,s.custodian_action,s.target_user_id,s.custodian_id, "
            "s.custodian_generation INTO operation,case_state,action,target,episode,"
            "generation_value "
            "FROM platform_security_cases c JOIN emergency_operation_snapshots s ON s.case_id=c.id "
            "WHERE c.id=NEW.revoke_case_id; "
            "IF operation IS DISTINCT FROM 'custodian_change' "
            "OR case_state IS DISTINCT FROM 'completed' "
            "OR action IS DISTINCT FROM 'revoke' OR target IS DISTINCT FROM NEW.user_id "
            "OR episode IS DISTINCT FROM NEW.id "
            "OR generation_value IS DISTINCT FROM NEW.generation "
            "THEN RAISE EXCEPTION 'custodian revocation lacks exact approved case snapshot' "
            "USING ERRCODE='check_violation'; END IF; END IF; RETURN NEW; END; $$; "
            "CREATE TRIGGER trg_emergency_custodian_case_binding BEFORE INSERT OR UPDATE "
            "ON emergency_custodians FOR EACH ROW "
            "EXECUTE FUNCTION bind_emergency_custodian_change(); "
            "CREATE FUNCTION guard_project_successor_history() RETURNS trigger LANGUAGE plpgsql AS $$ "  # noqa: E501
            "BEGIN IF TG_OP='DELETE' OR NEW.id IS DISTINCT FROM OLD.id OR "
            "NEW.project_id IS DISTINCT FROM OLD.project_id OR "
            "NEW.designating_leader_user_id IS DISTINCT FROM OLD.designating_leader_user_id OR "
            "NEW.designating_leader_membership_id IS DISTINCT FROM OLD.designating_leader_membership_id OR "  # noqa: E501
            "NEW.nominee_user_id IS DISTINCT FROM OLD.nominee_user_id OR "
            "NEW.nominee_membership_id IS DISTINCT FROM OLD.nominee_membership_id OR "
            "NEW.nominee_membership_epoch IS DISTINCT FROM OLD.nominee_membership_epoch OR "
            "NEW.designated_hold_generation IS DISTINCT FROM OLD.designated_hold_generation OR "
            "NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR "  # noqa: E501
            "(OLD.accepted_at IS NOT NULL AND NEW.accepted_at IS DISTINCT FROM OLD.accepted_at) OR "
            "(OLD.accepted_hold_generation IS NOT NULL AND "
            "NEW.accepted_hold_generation IS DISTINCT FROM OLD.accepted_hold_generation) OR "
            "NOT ((OLD.state='pending' AND NEW.state IN ('pending','accepted','declined','replaced',"  # noqa: E501
            "'removed','invalidated','expired')) OR (OLD.state='accepted' AND NEW.state IN "
            "('accepted','withdrawn','replaced','removed','invalidated','consumed'))) "
            "THEN RAISE EXCEPTION 'invalid project successor transition' USING ERRCODE='check_violation'; "  # noqa: E501
            "END IF; RETURN NEW; END; $$; "
            "CREATE TRIGGER trg_project_successor_history BEFORE UPDATE OR DELETE "
            "ON project_emergency_successor_designations FOR EACH ROW "
            "EXECUTE FUNCTION guard_project_successor_history()"
        )
    )
    bind.execute(
        sa.text(
            "CREATE FUNCTION guard_emergency_approver_provenance() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ DECLARE operation text; BEGIN "
            "IF NEW.approver_user_id IS NOT NULL AND NEW.approver_operator_episode_id IS NULL "
            "AND NEW.approver_custodian_id IS NULL THEN "
            "SELECT operation_type INTO operation FROM platform_security_cases "
            "WHERE id = NEW.case_id; IF operation NOT IN ('bootstrap','custodian_bootstrap') THEN "
            "RAISE EXCEPTION 'emergency approver authority missing' "
            "USING ERRCODE = 'check_violation'; END IF; END IF; RETURN NEW; END; $$; "
            "CREATE TRIGGER trg_emergency_approver_provenance BEFORE INSERT "
            "ON platform_security_events FOR EACH ROW "
            "EXECUTE FUNCTION guard_emergency_approver_provenance()"
        )
    )
    bind.execute(
        sa.text(
            "CREATE OR REPLACE FUNCTION guard_platform_security_case_update() "
            "RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
            "IF NEW.id IS DISTINCT FROM OLD.id OR NEW.operation_type IS DISTINCT FROM OLD.operation_type "  # noqa: E501
            "OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id "
            "OR NEW.requester_human_subject_id IS DISTINCT FROM OLD.requester_human_subject_id "
            "OR NEW.requester_provider_id IS DISTINCT FROM OLD.requester_provider_id "
            "OR NEW.requester_verification_event_id IS DISTINCT FROM OLD.requester_verification_event_id "  # noqa: E501
            "OR NEW.requester_assurance IS DISTINCT FROM OLD.requester_assurance "
            "OR NEW.requester_payload_digest IS DISTINCT FROM OLD.requester_payload_digest "
            "OR NEW.requester_operator_episode_id IS DISTINCT FROM OLD.requester_operator_episode_id "  # noqa: E501
            "OR NEW.requester_operator_generation IS DISTINCT FROM OLD.requester_operator_generation "  # noqa: E501
            "OR NEW.requester_custodian_id IS DISTINCT FROM OLD.requester_custodian_id "
            "OR NEW.requester_custodian_generation IS DISTINCT FROM OLD.requester_custodian_generation "  # noqa: E501
            "OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key "
            "OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at "  # noqa: E501
            "OR NEW.metadata IS DISTINCT FROM OLD.metadata THEN "
            "RAISE EXCEPTION 'security case request is immutable'; END IF; "
            "IF NOT ((OLD.state='pending' AND NEW.state IN ('approved','completed','rejected','cancelled','expired')) "  # noqa: E501
            "OR (OLD.state='approved' AND NEW.state='completed')) "
            "OR NEW.resolved_at IS NULL OR NEW.resolved_at < OLD.created_at THEN "
            "RAISE EXCEPTION 'security case is terminal or transition is invalid'; END IF; "
            "RETURN NEW; END; $$"
        )
    )
    bind.execute(
        sa.text(
            "CREATE OR REPLACE FUNCTION validate_platform_security_case_shape() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ DECLARE case_row platform_security_cases%ROWTYPE; "
            "target_count integer; snapshot_count integer; approval_count integer; "
            "recipient_count integer; grant_count integer; "
            "valid_approval boolean; case_key uuid; BEGIN "
            "IF TG_TABLE_NAME = 'platform_security_cases' THEN case_key := NEW.id; "
            "ELSE case_key := NEW.case_id; END IF; "
            "SELECT * INTO case_row FROM platform_security_cases WHERE id = case_key; "
            "SELECT count(*) INTO target_count FROM platform_security_case_targets "
            "WHERE case_id = case_key; "
            "SELECT count(*) INTO snapshot_count FROM emergency_operation_snapshots "
            "WHERE case_id = case_key AND operation_type IN "
            "('account_hold','custodian_change','emergency_transfer'); "
            "SELECT count(*) INTO recipient_count FROM emergency_custodian_bootstrap_recipients "
            "WHERE case_id = case_key; "
            "IF (case_row.operation_type = 'bootstrap' AND target_count <> 2) OR "
            "(case_row.operation_type = 'custodian_bootstrap' AND "
            "(target_count <> 3 OR recipient_count <> 3 OR snapshot_count <> 0)) OR "
            "(case_row.operation_type = 'account_hold' AND "
            "(target_count <> 0 OR snapshot_count <> 1)) OR "
            "(case_row.operation_type = 'custodian_change' AND (snapshot_count <> 1 OR "
            "((SELECT custodian_action FROM emergency_operation_snapshots "
            "WHERE case_id=case_key)='grant' AND target_count <> 1) OR "
            "((SELECT custodian_action FROM emergency_operation_snapshots "
            "WHERE case_id=case_key)='revoke' AND target_count <> 0))) OR "
            "(case_row.operation_type = 'emergency_transfer' AND "
            "(snapshot_count <> 1 OR target_count <> 0)) OR "
            "(case_row.operation_type NOT IN "
            "('bootstrap','custodian_bootstrap','account_hold','custodian_change',"
            "'emergency_transfer') "
            "AND target_count <> 1) "
            "THEN RAISE EXCEPTION 'security case target set is incomplete'; END IF; "
            "IF case_row.operation_type = 'bootstrap' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NOT NULL) THEN "
            "RAISE EXCEPTION 'bootstrap targets must not have prior operator episodes'; END IF; "
            "IF case_row.operation_type = 'custodian_bootstrap' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND (expected_operator_episode_id IS NOT NULL OR target_identity_generation IS NULL)) "
            "THEN RAISE EXCEPTION 'custodian bootstrap requires identity-verified recipients'; "
            "END IF; "
            "IF case_row.operation_type = 'provision_operator' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NOT NULL) THEN "
            "RAISE EXCEPTION 'provision target must not have a current operator episode'; END IF; "
            "IF case_row.operation_type = 'revoke_operator' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NULL) THEN "
            "RAISE EXCEPTION 'revoke target must capture its current operator episode'; END IF; "
            "SELECT count(*), coalesce(bool_and(decision = CASE "
            "WHEN case_row.state IN ('approved','completed') THEN 'approve' ELSE 'reject' END AND "
            "approver_user_id <> case_row.requester_user_id AND "
            "approver_human_subject_id <> case_row.requester_human_subject_id), false) "
            "INTO approval_count, valid_approval FROM platform_security_approvals "
            "WHERE case_id = case_key; "
            "IF case_row.state IN ('approved','completed') "
            "AND (approval_count <> 1 OR NOT valid_approval) THEN "
            "RAISE EXCEPTION 'approved case requires independent approval'; END IF; "
            "IF case_row.state = 'rejected' AND (approval_count <> 1 OR NOT valid_approval) THEN "
            "RAISE EXCEPTION 'rejected case requires independent decision'; END IF; "
            "IF case_row.state IN ('pending','cancelled','expired') AND approval_count <> 0 THEN "
            "RAISE EXCEPTION 'case state is inconsistent with approval history'; END IF; "
            "IF EXISTS (SELECT 1 FROM platform_security_approvals WHERE case_id = case_key "
            "AND payload_digest <> case_row.requester_payload_digest) THEN "
            "RAISE EXCEPTION 'approval is not bound to the requested operation'; END IF; "
            "IF case_row.operation_type = 'custodian_bootstrap' AND "
            "case_row.state = 'completed' THEN "
            "IF NOT EXISTS (SELECT 1 FROM emergency_custodian_bootstrap "
            "WHERE case_id=case_key AND target_set_digest=case_row.requester_payload_digest) "
            "THEN RAISE EXCEPTION 'custodian bootstrap completion lacks immutable provenance'; "
            "END IF; "
            "SELECT count(*) INTO grant_count FROM emergency_custodians "
            "WHERE bootstrap_case_id=case_key AND state='active'; "
            "IF grant_count <> 3 THEN RAISE EXCEPTION 'custodian bootstrap must grant "
            "exactly three custodians'; "
            "END IF; "
            "IF EXISTS (SELECT 1 FROM platform_security_approvals a "
            "JOIN emergency_custodian_bootstrap b ON b.case_id=a.case_id "
            "JOIN emergency_custodian_bootstrap_recipients r ON r.case_id=a.case_id "
            "WHERE a.case_id=case_key AND (a.approver_human_subject_id=r.target_human_subject_id "
            "OR case_row.requester_human_subject_id=r.target_human_subject_id "
            "OR a.approver_human_subject_id=case_row.requester_human_subject_id)) "
            "THEN RAISE EXCEPTION 'custodian bootstrap requires five distinct humans'; END IF; "
            "END IF; "
            "IF case_row.operation_type = 'bootstrap' AND case_row.state <> 'pending' AND "
            "(SELECT count(DISTINCT (target_provider_id,target_human_subject_id)) "
            "FROM platform_security_case_targets WHERE case_id = case_key) <> 2 THEN "
            "RAISE EXCEPTION 'bootstrap targets must represent distinct verified humans'; END IF; "
            "RETURN NULL; END; $$"
        )
    )
    bind.execute(
        sa.text(
            "UPDATE security_protocol_state SET schema_capability = 'account_security_v4', "
            "updated_at = now() WHERE singleton_id = 1"
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '30s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, memberships, "
            "platform_security_operators, platform_security_cases, platform_security_case_targets, "
            "platform_security_approvals, platform_security_events, account_lifecycle_operations, "
            "emergency_custodian_bootstrap, "
            "emergency_custodians, account_security_holds, "
            "emergency_operation_snapshots, emergency_identity_clearances, "
            "emergency_restoration_challenges, project_emergency_successor_designations, "
            "project_security_events, email_identity_generations, account_recovery_tokens, "
            "security_email_outbox, account_security_events, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    if bind.execute(
        sa.text("SELECT to_regclass('emergency_custodian_bootstrap_recipients') IS NOT NULL")
    ).scalar_one():
        bind.execute(
            sa.text("LOCK TABLE emergency_custodian_bootstrap_recipients IN ACCESS EXCLUSIVE MODE")
        )
    supported = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v4' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    meaningful = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM account_security_holds) "
            "OR EXISTS (SELECT 1 FROM emergency_custodians) "
            "OR EXISTS (SELECT 1 FROM emergency_custodian_bootstrap) "
            "OR EXISTS (SELECT 1 FROM emergency_operation_snapshots) "
            "OR EXISTS (SELECT 1 FROM emergency_identity_clearances) "
            "OR EXISTS (SELECT 1 FROM emergency_restoration_challenges) "
            "OR EXISTS (SELECT 1 FROM project_emergency_successor_designations) "
            "OR EXISTS (SELECT 1 FROM project_security_events) "
            "OR EXISTS (SELECT 1 FROM platform_security_operators WHERE suspended_at IS NOT NULL) "
            "OR EXISTS (SELECT 1 FROM users WHERE security_held_at IS NOT NULL) "
            "OR EXISTS (SELECT 1 FROM platform_security_cases WHERE operation_type IN "
            "('account_hold', 'account_restoration', 'emergency_transfer', 'custodian_change', "
            "'custodian_bootstrap')) "
            "OR EXISTS (SELECT 1 FROM platform_security_events WHERE event_type LIKE 'platform.account_%' "  # noqa: E501
            "OR event_type LIKE 'platform.emergency_%' OR event_type LIKE 'platform.custodian_%') "
            "OR EXISTS (SELECT 1 FROM account_lifecycle_operations WHERE operation_type "
            "IN ('emergency_hold', 'emergency_restoration')) "
            "OR EXISTS (SELECT 1 FROM account_recovery_tokens WHERE purpose = "
            "'account_emergency_restoration') "
            "OR EXISTS (SELECT 1 FROM account_security_events WHERE event_type LIKE "
            "'account.security_hold_%')"
        )
    ).scalar_one()
    if bind.execute(
        sa.text("SELECT to_regclass('emergency_custodian_bootstrap_recipients') IS NOT NULL")
    ).scalar_one():
        meaningful = meaningful or bool(
            bind.execute(
                sa.text("SELECT EXISTS (SELECT 1 FROM emergency_custodian_bootstrap_recipients)")
            ).scalar_one()
        )
    if not supported or meaningful:
        raise RuntimeError("Refusing downgrade: meaningful emergency security history exists")

    approved_state_constraint = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid="
            "'platform_security_cases'::regclass AND conname="
            "'ck_platform_security_cases_approved_restoration_only')"
        )
    ).scalar_one()
    if approved_state_constraint:
        op.drop_constraint(
            "ck_platform_security_cases_approved_restoration_only",
            "platform_security_cases",
            type_="check",
        )
    op.drop_constraint("ck_platform_security_cases_state", "platform_security_cases", type_="check")
    op.create_check_constraint(
        "ck_platform_security_cases_state",
        "platform_security_cases",
        "state IN ('pending', 'completed', 'rejected', 'cancelled', 'expired')",
    )
    bind.execute(
        sa.text(
            "CREATE OR REPLACE FUNCTION guard_platform_security_case_update() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ BEGIN "
            "IF NEW.id IS DISTINCT FROM OLD.id OR NEW.operation_type IS DISTINCT FROM OLD.operation_type "  # noqa: E501
            "OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id "
            "OR NEW.requester_human_subject_id IS DISTINCT FROM OLD.requester_human_subject_id "
            "OR NEW.requester_provider_id IS DISTINCT FROM OLD.requester_provider_id "
            "OR NEW.requester_verification_event_id IS DISTINCT FROM OLD.requester_verification_event_id "  # noqa: E501
            "OR NEW.requester_assurance IS DISTINCT FROM OLD.requester_assurance "
            "OR NEW.requester_payload_digest IS DISTINCT FROM OLD.requester_payload_digest "
            "OR NEW.requester_operator_episode_id IS DISTINCT FROM OLD.requester_operator_episode_id "  # noqa: E501
            "OR NEW.requester_operator_generation IS DISTINCT FROM OLD.requester_operator_generation "  # noqa: E501
            "OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key "
            "OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at "  # noqa: E501
            "OR NEW.metadata IS DISTINCT FROM OLD.metadata THEN "
            "RAISE EXCEPTION 'security case request is immutable'; END IF; "
            "IF OLD.state <> 'pending' OR NEW.state = 'pending' OR NEW.resolved_at IS NULL "
            "OR NEW.resolved_at < OLD.created_at THEN "
            "RAISE EXCEPTION 'security case is terminal or transition is invalid'; END IF; "
            "RETURN NEW; END; $$"
        )
    )
    bind.execute(
        sa.text(
            "CREATE OR REPLACE FUNCTION validate_platform_security_case_shape() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ DECLARE case_row platform_security_cases%ROWTYPE; "
            "target_count integer; approval_count integer; valid_approval boolean; case_key uuid; "
            "BEGIN IF TG_TABLE_NAME = 'platform_security_cases' THEN case_key := NEW.id; "
            "ELSE case_key := NEW.case_id; END IF; "
            "SELECT * INTO case_row FROM platform_security_cases WHERE id = case_key; "
            "SELECT count(*) INTO target_count FROM platform_security_case_targets "
            "WHERE case_id = case_key; "
            "IF (case_row.operation_type = 'bootstrap' AND target_count <> 2) OR "
            "(case_row.operation_type <> 'bootstrap' AND target_count <> 1) THEN "
            "RAISE EXCEPTION 'security case target set is incomplete'; END IF; "
            "IF case_row.operation_type = 'bootstrap' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NOT NULL) THEN "
            "RAISE EXCEPTION 'bootstrap targets must not have prior operator episodes'; END IF; "
            "IF case_row.operation_type = 'provision_operator' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NOT NULL) THEN "
            "RAISE EXCEPTION 'provision target must not have a current operator episode'; END IF; "
            "IF case_row.operation_type = 'revoke_operator' AND EXISTS (SELECT 1 "
            "FROM platform_security_case_targets WHERE case_id = case_key "
            "AND expected_operator_episode_id IS NULL) THEN "
            "RAISE EXCEPTION 'revoke target must capture its current operator episode'; END IF; "
            "SELECT count(*), coalesce(bool_and(decision = CASE case_row.state "
            "WHEN 'completed' THEN 'approve' ELSE 'reject' END AND "
            "approver_user_id <> case_row.requester_user_id AND "
            "approver_human_subject_id <> case_row.requester_human_subject_id), false) "
            "INTO approval_count, valid_approval FROM platform_security_approvals "
            "WHERE case_id = case_key; "
            "IF case_row.state = 'completed' AND (approval_count <> 1 OR NOT valid_approval) THEN "
            "RAISE EXCEPTION 'completed case requires independent approval'; END IF; "
            "IF case_row.state = 'rejected' AND (approval_count <> 1 OR NOT valid_approval) THEN "
            "RAISE EXCEPTION 'rejected case requires independent decision'; END IF; "
            "IF case_row.state IN ('pending','cancelled','expired') AND approval_count <> 0 THEN "
            "RAISE EXCEPTION 'case state is inconsistent with approval history'; END IF; "
            "IF EXISTS (SELECT 1 FROM platform_security_approvals WHERE case_id = case_key "
            "AND payload_digest <> case_row.requester_payload_digest) THEN "
            "RAISE EXCEPTION 'approval is not bound to the requested operation'; END IF; "
            "IF case_row.operation_type = 'bootstrap' AND case_row.state <> 'pending' AND "
            "(SELECT count(DISTINCT (target_provider_id,target_human_subject_id)) "
            "FROM platform_security_case_targets WHERE case_id = case_key) <> 2 THEN "
            "RAISE EXCEPTION 'bootstrap targets must represent distinct verified humans'; END IF; "
            "RETURN NULL; END; $$"
        )
    )

    if bind.execute(
        sa.text("SELECT to_regclass('emergency_custodian_bootstrap_recipients') IS NOT NULL")
    ).scalar_one():
        bind.execute(
            sa.text(
                "DROP TRIGGER IF EXISTS trg_emergency_bootstrap_recipient_no_truncate "
                "ON emergency_custodian_bootstrap_recipients; "
                "DROP TRIGGER IF EXISTS trg_emergency_bootstrap_recipient_immutable "
                "ON emergency_custodian_bootstrap_recipients"
            )
        )
    bind.execute(
        sa.text(
            "DROP TRIGGER IF EXISTS trg_project_security_events_no_truncate ON project_security_events; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_project_security_events_immutable ON project_security_events; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_approver_provenance ON platform_security_events; "
            "DROP TRIGGER IF EXISTS trg_project_successor_history ON project_emergency_successor_designations; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_designation_no_truncate ON project_emergency_successor_designations; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_custodian_history ON emergency_custodians; "
            "DROP TRIGGER IF EXISTS trg_emergency_custodian_no_truncate ON emergency_custodians; "
            "DROP TRIGGER IF EXISTS trg_emergency_custodian_case_binding ON emergency_custodians; "
            "DROP TRIGGER IF EXISTS trg_emergency_hold_history ON account_security_holds; "
            "DROP TRIGGER IF EXISTS trg_emergency_hold_no_truncate ON account_security_holds; "
            "DROP TRIGGER IF EXISTS trg_holds_active_hold_consistency ON account_security_holds; "
            "DROP TRIGGER IF EXISTS trg_users_active_hold_consistency ON users; "
            "DROP TRIGGER IF EXISTS trg_emergency_challenge_no_truncate ON emergency_restoration_challenges; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_challenge_immutable ON emergency_restoration_challenges; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_clearance_no_truncate ON emergency_identity_clearances; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_clearance_immutable ON emergency_identity_clearances; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_bootstrap_no_truncate ON emergency_custodian_bootstrap; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_bootstrap_immutable ON emergency_custodian_bootstrap; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_operation_snapshot_no_truncate ON emergency_operation_snapshots; "  # noqa: E501
            "DROP TRIGGER IF EXISTS trg_emergency_operation_snapshot_immutable ON emergency_operation_snapshots; "  # noqa: E501
            "DROP FUNCTION IF EXISTS guard_project_successor_history(); "
            "DROP FUNCTION IF EXISTS guard_emergency_custodian_history(); "
            "DROP FUNCTION IF EXISTS bind_emergency_custodian_change(); "
            "DROP FUNCTION IF EXISTS guard_emergency_hold_history(); "
            "DROP FUNCTION IF EXISTS guard_emergency_approver_provenance(); "
            "DROP FUNCTION IF EXISTS enforce_account_active_hold_consistency(); "
            "DROP FUNCTION IF EXISTS reject_emergency_history_mutation()"
        )
    )
    op.drop_index("ix_project_security_events_project_time", table_name="project_security_events")
    op.drop_table("project_security_events")
    op.drop_table("emergency_restoration_challenges")
    op.drop_table("emergency_identity_clearances")
    bind.execute(
        sa.text(
            "ALTER TABLE account_security_holds DROP CONSTRAINT IF EXISTS "
            "fk_emergency_hold_exact_subject_snapshot"
        )
    )
    op.drop_table("emergency_operation_snapshots")
    op.drop_index("ix_account_security_holds_review_due", table_name="account_security_holds")
    op.drop_index("uq_account_security_holds_active_user", table_name="account_security_holds")
    op.drop_table("account_security_holds")
    op.drop_index(
        "ix_project_successor_nominee", table_name="project_emergency_successor_designations"
    )
    op.drop_index(
        "uq_project_successor_open", table_name="project_emergency_successor_designations"
    )
    op.drop_table("project_emergency_successor_designations")
    bind.execute(
        sa.text(
            "ALTER TABLE memberships DROP CONSTRAINT IF EXISTS "
            "uq_memberships_project_id_id_user_epoch"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE memberships DROP CONSTRAINT IF EXISTS uq_memberships_project_id_id_user"
        )
    )
    op.drop_constraint(
        "fk_platform_security_events_approver_custodian",
        "platform_security_events",
        type_="foreignkey",
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_events DROP CONSTRAINT IF EXISTS "
            "fk_platform_security_events_actor_custodian"
        )
    )
    op.drop_constraint(
        "fk_platform_security_approvals_custodian",
        "platform_security_approvals",
        type_="foreignkey",
    )
    op.drop_constraint(
        "ck_platform_security_events_approver_identity_consistent",
        "platform_security_events",
        type_="check",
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
    op.drop_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_actor_identity_consistent",
        "platform_security_events",
        "(actor_attribution_version = 0 AND "
        "((actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
        "(actor_kind = 'system' AND actor_user_id IS NULL)) AND "
        "actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL AND "
        "actor_human_subject_id IS NULL AND actor_provider_id IS NULL AND "
        "actor_verification_event_id IS NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'operator' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NOT NULL AND "
        "actor_operator_generation IS NOT NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_custodian' AND "
        "actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL AND "
        "actor_operator_generation IS NULL AND actor_human_subject_id IS NOT NULL AND "
        "actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
        "(actor_attribution_version = 1 AND actor_kind = 'system' AND actor_user_id IS NULL AND "
        "actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL AND "
        "actor_human_subject_id IS NULL AND actor_provider_id IS NULL AND "
        "actor_verification_event_id IS NULL)",
    )
    op.drop_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        type_="check",
    )
    op.create_check_constraint(
        "ck_platform_security_events_valid_actor_kind",
        "platform_security_events",
        "actor_kind IN ('operator', 'bootstrap_custodian', 'system')",
    )
    op.drop_constraint(
        "ck_platform_security_approvals_authority_consistent",
        "platform_security_approvals",
        type_="check",
    )
    op.drop_column("platform_security_events", "approver_custodian_generation")
    op.drop_column("platform_security_events", "approver_custodian_id")
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_events DROP COLUMN IF EXISTS actor_custodian_generation"
        )
    )
    bind.execute(
        sa.text("ALTER TABLE platform_security_events DROP COLUMN IF EXISTS actor_custodian_id")
    )
    op.drop_column("platform_security_approvals", "custodian_generation")
    op.drop_column("platform_security_approvals", "custodian_id")
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP CONSTRAINT IF EXISTS "
            "fk_platform_security_cases_requester_custodian"
        )
    )
    op.drop_index("uq_emergency_custodians_current_human", table_name="emergency_custodians")
    op.drop_index("uq_emergency_custodians_current_user", table_name="emergency_custodians")
    op.drop_table("emergency_custodians")
    if bind.execute(
        sa.text("SELECT to_regclass('emergency_custodian_bootstrap_recipients') IS NOT NULL")
    ).scalar_one():
        op.drop_table("emergency_custodian_bootstrap_recipients")
    op.drop_table("emergency_custodian_bootstrap")
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_approvals DROP CONSTRAINT IF EXISTS "
            "uq_platform_security_approvals_id_case"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP CONSTRAINT IF EXISTS "
            "ck_platform_security_cases_requester_episode_consistent"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP COLUMN IF EXISTS "
            "requester_custodian_generation"
        )
    )
    bind.execute(
        sa.text("ALTER TABLE platform_security_cases DROP COLUMN IF EXISTS requester_custodian_id")
    )
    op.create_check_constraint(
        "ck_platform_security_cases_requester_episode_consistent",
        "platform_security_cases",
        "((requester_operator_episode_id IS NULL) = "
        "(requester_operator_generation IS NULL)) AND "
        "((operation_type = 'bootstrap' AND requester_operator_episode_id IS NULL) OR "
        "(operation_type <> 'bootstrap' AND requester_operator_episode_id IS NOT NULL))",
    )
    op.drop_constraint(
        "fk_platform_security_operators_suspension_case",
        "platform_security_operators",
        type_="foreignkey",
    )
    op.drop_constraint(
        "ck_platform_security_operators_suspension_consistent",
        "platform_security_operators",
        type_="check",
    )
    op.drop_index(
        "uq_platform_security_operators_current_user", table_name="platform_security_operators"
    )
    op.create_index(
        "uq_platform_security_operators_current_user",
        "platform_security_operators",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    # Restore the exact pre-0013 function before removing the columns it now
    # references, so a safe downgrade retains the legacy operator contract.
    op.execute(
        r"""
        CREATE OR REPLACE FUNCTION guard_platform_security_operator_update() RETURNS trigger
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
        """
    )
    op.drop_column("platform_security_operators", "suspension_case_id")
    op.drop_column("platform_security_operators", "suspended_at")
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_case_targets DROP CONSTRAINT IF EXISTS "
            "uq_platform_security_case_target_identity"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_case_targets DROP CONSTRAINT IF EXISTS "
            "uq_platform_security_case_target_verified_identity"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_case_targets DROP COLUMN IF EXISTS "
            "target_identity_generation"
        )
    )
    op.drop_constraint("uq_memberships_project_id_id", "memberships", type_="unique")
    op.drop_constraint(
        "ck_platform_security_cases_operation_type", "platform_security_cases", type_="check"
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP CONSTRAINT IF EXISTS "
            "uq_platform_security_cases_id_operation"
        )
    )
    op.create_check_constraint(
        "ck_platform_security_cases_operation_type",
        "platform_security_cases",
        "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator')",
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP CONSTRAINT IF EXISTS "
            "uq_platform_security_cases_id_payload_digest"
        )
    )
    op.drop_constraint(
        "ck_account_lifecycle_operations_membership_generation",
        "account_lifecycle_operations",
        type_="check",
    )
    op.create_check_constraint(
        "ck_account_lifecycle_operations_membership_generation",
        "account_lifecycle_operations",
        "source_membership_epoch > 0 AND target_membership_epoch = source_membership_epoch + 1",
    )
    op.drop_constraint(
        "ck_account_lifecycle_operations_type", "account_lifecycle_operations", type_="check"
    )
    op.create_check_constraint(
        "ck_account_lifecycle_operations_type",
        "account_lifecycle_operations",
        "operation_type IN ('deactivation', 'anonymization')",
    )
    op.drop_constraint(
        "ck_account_recovery_tokens_valid_purpose", "account_recovery_tokens", type_="check"
    )
    bind.execute(
        sa.text(
            "ALTER TABLE account_recovery_tokens DROP CONSTRAINT IF EXISTS "
            "uq_account_recovery_tokens_emergency_binding"
        )
    )
    op.create_check_constraint(
        "ck_account_recovery_tokens_valid_purpose",
        "account_recovery_tokens",
        "purpose IN ('password_recovery', 'new_account_claim', "
        "'email_change_verification', 'account_reactivation')",
    )
    op.drop_constraint("ck_users_anonymized_not_security_held", "users", type_="check")
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    bind.execute(
        sa.text(
            "UPDATE security_protocol_state SET schema_capability = 'account_security_v3', "
            "updated_at = now() WHERE singleton_id = 1"
        )
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability IN ('account_security_v1', 'account_security_v2', "
        "'account_security_v3')",
    )
