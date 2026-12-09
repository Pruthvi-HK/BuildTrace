"""Add dormant account security schema foundations.

Revision ID: 0009_account_security
Revises: 0008_evidence_reviews
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0009_account_security"
down_revision: str | None = "0008_evidence_reviews"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))

    # Constant server defaults keep legacy application inserts compatible.
    # No authorization or lifecycle behavior is activated by these values.
    op.add_column(
        "users",
        sa.Column("auth_version", sa.BigInteger(), server_default=sa.text("1"), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("membership_epoch", sa.BigInteger(), server_default=sa.text("1"), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column(
            "email_verification_state",
            sa.String(length=32),
            server_default=sa.text("'legacy_unverified'"),
            nullable=True,
        ),
    )
    op.add_column(
        "users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("users", sa.Column("security_held_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("deactivated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("anonymized_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "memberships",
        sa.Column(
            "user_membership_epoch", sa.BigInteger(), server_default=sa.text("1"), nullable=True
        ),
    )

    op.execute("UPDATE users SET auth_version = 1 WHERE auth_version IS NULL")
    op.execute("UPDATE users SET membership_epoch = 1 WHERE membership_epoch IS NULL")
    op.execute(
        "UPDATE users SET email_verification_state = 'legacy_unverified' "
        "WHERE email_verification_state IS NULL AND anonymized_at IS NULL"
    )
    op.execute(
        "UPDATE memberships SET user_membership_epoch = 1 WHERE user_membership_epoch IS NULL"
    )
    for table, column in (
        ("users", "auth_version"),
        ("users", "membership_epoch"),
        ("memberships", "user_membership_epoch"),
    ):
        op.alter_column(
            table,
            column,
            existing_type=sa.BigInteger(),
            nullable=False,
        )

    op.create_check_constraint("ck_users_positive_auth_version", "users", "auth_version > 0")
    op.create_check_constraint(
        "ck_users_positive_membership_epoch", "users", "membership_epoch > 0"
    )
    op.create_check_constraint(
        "ck_users_verification_state_required",
        "users",
        "email_verification_state IS NOT NULL OR anonymized_at IS NOT NULL",
    )
    op.create_check_constraint(
        "ck_users_valid_email_verification_state",
        "users",
        "email_verification_state IS NULL OR email_verification_state IN "
        "('pending_claim', 'verified', 'legacy_unverified', 'manual_review_required')",
    )
    op.create_check_constraint(
        "ck_users_verification_lifecycle_consistent",
        "users",
        "(anonymized_at IS NOT NULL AND is_active = false "
        "AND email_verification_state IS NULL AND email_verified_at IS NULL) "
        "OR (anonymized_at IS NULL AND email_verification_state IS NOT NULL "
        "AND email_verification_state IN ('pending_claim', 'verified', "
        "'legacy_unverified', 'manual_review_required') AND "
        "((email_verification_state = 'verified' AND email_verified_at IS NOT NULL) "
        "OR (email_verification_state <> 'verified' AND email_verified_at IS NULL)))",
    )
    op.create_check_constraint(
        "ck_users_deactivation_timestamp_consistent",
        "users",
        "deactivated_at IS NULL OR is_active = false",
    )
    op.alter_column(
        "users", "auth_version", existing_type=sa.BigInteger(), server_default=sa.text("1")
    )
    op.alter_column(
        "users", "membership_epoch", existing_type=sa.BigInteger(), server_default=sa.text("1")
    )
    op.alter_column(
        "users",
        "email_verification_state",
        existing_type=sa.String(32),
        server_default=sa.text("'legacy_unverified'"),
        nullable=True,
    )
    op.create_check_constraint(
        "ck_memberships_positive_user_membership_epoch",
        "memberships",
        "user_membership_epoch > 0",
    )
    op.alter_column(
        "memberships",
        "user_membership_epoch",
        existing_type=sa.BigInteger(),
        server_default=sa.text("1"),
    )

    op.create_table(
        "email_identity_generations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identifier_digest", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("generation", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "octet_length(identifier_digest) = 32",
            name="ck_email_identity_generations_digest_length",
        ),
        sa.CheckConstraint(
            "key_version > 0", name="ck_email_identity_generations_positive_key_version"
        ),
        sa.CheckConstraint(
            "generation > 0", name="ck_email_identity_generations_positive_generation"
        ),
        sa.CheckConstraint(
            "updated_at >= created_at", name="ck_email_identity_generations_timestamp_order"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "key_version", "identifier_digest", name="uq_email_identity_generations_key_digest"
        ),
    )

    op.create_table(
        "account_recovery_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recipient_generation", sa.BigInteger(), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "purpose IN ('password_recovery', 'new_account_claim', 'email_change_verification')",
            name="ck_account_recovery_tokens_valid_purpose",
        ),
        sa.CheckConstraint(
            "octet_length(token_digest) = 32",
            name="ck_account_recovery_tokens_digest_length",
        ),
        sa.CheckConstraint(
            "recipient_generation > 0",
            name="ck_account_recovery_tokens_positive_recipient_generation",
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="ck_account_recovery_tokens_expiry_after_creation",
        ),
        sa.CheckConstraint(
            "(consumed_at IS NULL OR consumed_at >= created_at) AND "
            "(revoked_at IS NULL OR revoked_at >= created_at) AND "
            "NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)",
            name="ck_account_recovery_tokens_terminal_state_consistent",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["email_identity_id"], ["email_identity_generations.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_digest", name="uq_account_recovery_tokens_digest"),
    )
    op.create_index(
        "ix_account_recovery_tokens_email_identity",
        "account_recovery_tokens",
        ["email_identity_id"],
    )
    op.create_index(
        "ix_account_recovery_tokens_user_purpose_expiry",
        "account_recovery_tokens",
        ["user_id", "purpose", "expires_at"],
    )

    op.create_table(
        "account_security_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("subject_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "length(event_type) BETWEEN 1 AND 64",
            name="ck_account_security_events_event_type_length",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'",
            name="ck_account_security_events_metadata_object",
        ),
        sa.ForeignKeyConstraint(["subject_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_account_security_events_subject_time",
        "account_security_events",
        ["subject_user_id", "occurred_at", "id"],
    )
    op.create_index(
        "ix_account_security_events_actor_time",
        "account_security_events",
        ["actor_user_id", "occurred_at", "id"],
    )

    op.create_table(
        "platform_security_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_kind", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("subject_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "actor_kind IN ('operator', 'system')",
            name="ck_platform_security_events_valid_actor_kind",
        ),
        sa.CheckConstraint(
            "(actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
            "(actor_kind = 'system' AND actor_user_id IS NULL)",
            name="ck_platform_security_events_actor_identity_consistent",
        ),
        sa.CheckConstraint(
            "length(event_type) BETWEEN 1 AND 64",
            name="ck_platform_security_events_event_type_length",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'",
            name="ck_platform_security_events_metadata_object",
        ),
        sa.CheckConstraint(
            "correlation_id IS NOT NULL OR case_id IS NOT NULL",
            name="ck_platform_security_events_correlation_or_case",
        ),
        sa.ForeignKeyConstraint(["subject_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_platform_security_events_subject_time",
        "platform_security_events",
        ["subject_user_id", "occurred_at", "id"],
    )
    op.create_index(
        "ix_platform_security_events_project_time",
        "platform_security_events",
        ["project_id", "occurred_at", "id"],
    )

    op.create_table(
        "security_protocol_state",
        sa.Column("singleton_id", sa.SmallInteger(), nullable=False),
        sa.Column("protocol_version", sa.Integer(), nullable=False),
        sa.Column("schema_capability", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("singleton_id = 1", name="ck_security_protocol_state_singleton"),
        sa.CheckConstraint(
            "protocol_version = 1", name="ck_security_protocol_state_protocol_version"
        ),
        sa.CheckConstraint(
            "schema_capability = 'account_security_v1'",
            name="ck_security_protocol_state_schema_capability",
        ),
        sa.CheckConstraint(
            "state IN ('prepared', 'active')", name="ck_security_protocol_state_valid_state"
        ),
        sa.PrimaryKeyConstraint("singleton_id"),
    )
    op.execute(
        "INSERT INTO security_protocol_state "
        "(singleton_id, protocol_version, schema_capability, state, updated_at) "
        "VALUES (1, 1, 'account_security_v1', 'prepared', now())"
    )

    op.execute(
        """
        CREATE FUNCTION reject_security_audit_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'security audit events are append-only';
        END;
        $$;
        CREATE FUNCTION reject_security_audit_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'security audit events cannot be truncated';
        END;
        $$;
        CREATE TRIGGER trg_account_security_events_immutable
        BEFORE UPDATE OR DELETE ON account_security_events
        FOR EACH ROW EXECUTE FUNCTION reject_security_audit_mutation();
        CREATE TRIGGER trg_account_security_events_no_truncate
        BEFORE TRUNCATE ON account_security_events
        FOR EACH STATEMENT EXECUTE FUNCTION reject_security_audit_truncate();
        CREATE TRIGGER trg_platform_security_events_immutable
        BEFORE UPDATE OR DELETE ON platform_security_events
        FOR EACH ROW EXECUTE FUNCTION reject_security_audit_mutation();
        CREATE TRIGGER trg_platform_security_events_no_truncate
        BEFORE TRUNCATE ON platform_security_events
        FOR EACH STATEMENT EXECUTE FUNCTION reject_security_audit_truncate();
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '30s'"))

    # Match the established project-first protocol. Acquire every relation lock
    # needed by checks and DROP/ALTER before inspecting state, then retain them
    # until Alembic commits or rolls the downgrade back.
    bind.execute(
        sa.text(
            "LOCK TABLE projects, users, memberships, email_identity_generations, "
            "account_recovery_tokens, account_security_events, platform_security_events, "
            "security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    meaningful_user_state = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM users WHERE auth_version <> 1 "
            "OR membership_epoch <> 1 "
            "OR email_verification_state IS DISTINCT FROM 'legacy_unverified' "
            "OR email_verified_at IS NOT NULL OR security_held_at IS NOT NULL "
            "OR deactivated_at IS NOT NULL OR anonymized_at IS NOT NULL)"
        )
    ).scalar_one()
    meaningful_membership_state = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM memberships WHERE user_membership_epoch <> 1)")
    ).scalar_one()
    meaningful_records = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM account_recovery_tokens) "
            "OR EXISTS (SELECT 1 FROM email_identity_generations) "
            "OR EXISTS (SELECT 1 FROM account_security_events) "
            "OR EXISTS (SELECT 1 FROM platform_security_events)"
        )
    ).scalar_one()
    protocol_state_is_initial = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 "
            "AND protocol_version = 1 AND schema_capability = 'account_security_v1' "
            "AND state = 'prepared') FROM security_protocol_state"
        )
    ).scalar_one()
    if (
        meaningful_user_state
        or meaningful_membership_state
        or meaningful_records
        or not protocol_state_is_initial
    ):
        raise RuntimeError("Refusing to downgrade: meaningful account security state exists")

    op.drop_table("account_recovery_tokens")
    op.drop_table("email_identity_generations")
    op.drop_index("ix_account_security_events_subject_time", table_name="account_security_events")
    op.drop_index("ix_account_security_events_actor_time", table_name="account_security_events")
    op.drop_index("ix_platform_security_events_subject_time", table_name="platform_security_events")
    op.drop_index("ix_platform_security_events_project_time", table_name="platform_security_events")
    op.drop_table("account_security_events")
    op.drop_table("platform_security_events")
    op.drop_table("security_protocol_state")
    op.execute("DROP FUNCTION reject_security_audit_mutation()")
    op.execute("DROP FUNCTION reject_security_audit_truncate()")

    op.drop_constraint(
        "ck_memberships_positive_user_membership_epoch", "memberships", type_="check"
    )
    op.drop_column("memberships", "user_membership_epoch")
    for name in (
        "ck_users_positive_auth_version",
        "ck_users_positive_membership_epoch",
        "ck_users_verification_state_required",
        "ck_users_valid_email_verification_state",
        "ck_users_verification_lifecycle_consistent",
        "ck_users_deactivation_timestamp_consistent",
    ):
        op.drop_constraint(name, "users", type_="check")
    for column in (
        "anonymized_at",
        "deactivated_at",
        "security_held_at",
        "email_verified_at",
        "email_verification_state",
        "membership_epoch",
        "auth_version",
    ):
        op.drop_column("users", column)
