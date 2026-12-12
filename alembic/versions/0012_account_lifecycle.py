"""Add bounded account lifecycle cleanup and reactivation tokens."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0012_account_lifecycle"
down_revision: str | None = "0011_account_recovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE users, email_identity_generations, account_recovery_tokens, "
            "security_email_outbox, account_security_events, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    protocol = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v2' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    if not protocol:
        raise RuntimeError("Refusing lifecycle upgrade: unsupported protocol state")

    op.drop_constraint(
        "ck_account_recovery_tokens_valid_purpose", "account_recovery_tokens", type_="check"
    )
    op.create_check_constraint(
        "ck_account_recovery_tokens_valid_purpose",
        "account_recovery_tokens",
        "purpose IN ('password_recovery', 'new_account_claim', "
        "'email_change_verification', 'account_reactivation')",
    )
    op.create_table(
        "account_lifecycle_operations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("operation_type", sa.String(length=24), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("source_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("target_auth_version", sa.BigInteger(), nullable=False),
        sa.Column("source_membership_epoch", sa.BigInteger(), nullable=False),
        sa.Column("target_membership_epoch", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempt_count", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column("safe_failure_code", sa.String(length=48), nullable=True),
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "operation_type IN ('deactivation', 'anonymization')",
            name="ck_account_lifecycle_operations_type",
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'leased', 'retry', 'completed', 'terminal')",
            name="ck_account_lifecycle_operations_state",
        ),
        sa.CheckConstraint(
            "source_auth_version > 0 AND target_auth_version = source_auth_version + 1",
            name="ck_account_lifecycle_operations_auth_generation",
        ),
        sa.CheckConstraint(
            "source_membership_epoch > 0 AND target_membership_epoch = source_membership_epoch + 1",
            name="ck_account_lifecycle_operations_membership_generation",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 0 AND 32", name="ck_account_lifecycle_operations_attempts"
        ),
        sa.CheckConstraint(
            "updated_at >= created_at AND available_at >= created_at "
            "AND (completed_at IS NULL OR completed_at >= created_at)",
            name="ck_account_lifecycle_operations_timestamps",
        ),
        sa.CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_account_lifecycle_operations_lease_state",
        ),
        sa.CheckConstraint(
            "(state = 'completed' AND completed_at IS NOT NULL AND safe_failure_code IS NULL) OR "
            "(state = 'terminal' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state = 'retry' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state IN ('pending', 'leased') AND completed_at IS NULL "
            "AND safe_failure_code IS NULL)",
            name="ck_account_lifecycle_operations_terminal_state",
        ),
        sa.CheckConstraint(
            "safe_failure_code IS NULL OR safe_failure_code IN "
            "('leader_responsibility', 'cleanup_invariant', 'attempts_exhausted')",
            name="ck_account_lifecycle_operations_failure_code",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id", "operation_type", "target_auth_version", "target_membership_epoch",
            name="uq_account_lifecycle_operations_generation",
        ),
    )
    op.create_index(
        "ix_account_lifecycle_operations_due",
        "account_lifecycle_operations",
        ["state", "available_at", "created_at", "id"],
    )
    op.execute(
        """
        CREATE FUNCTION enforce_account_lifecycle_operation_history() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'lifecycle operation history is immutable'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id OR NEW.user_id IS DISTINCT FROM OLD.user_id OR
               NEW.operation_type IS DISTINCT FROM OLD.operation_type OR
               NEW.source_auth_version IS DISTINCT FROM OLD.source_auth_version OR
               NEW.target_auth_version IS DISTINCT FROM OLD.target_auth_version OR
               NEW.source_membership_epoch IS DISTINCT FROM OLD.source_membership_epoch OR
               NEW.target_membership_epoch IS DISTINCT FROM OLD.target_membership_epoch OR
               NEW.created_at IS DISTINCT FROM OLD.created_at OR
               OLD.state IN ('completed', 'terminal') THEN
                RAISE EXCEPTION 'invalid lifecycle operation transition'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_account_lifecycle_operation_history
        BEFORE UPDATE OR DELETE ON account_lifecycle_operations
        FOR EACH ROW EXECUTE FUNCTION enforce_account_lifecycle_operation_history();
        CREATE FUNCTION reject_account_lifecycle_operation_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'lifecycle operation history cannot be truncated'
                USING ERRCODE = 'check_violation';
        END;
        $$;
        CREATE TRIGGER trg_account_lifecycle_operation_no_truncate
        BEFORE TRUNCATE ON account_lifecycle_operations
        FOR EACH STATEMENT EXECUTE FUNCTION reject_account_lifecycle_operation_truncate();
        """
    )
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability IN ('account_security_v1', 'account_security_v2', "
        "'account_security_v3')",
    )
    op.execute(
        "UPDATE security_protocol_state SET schema_capability = 'account_security_v3', "
        "updated_at = now() WHERE singleton_id = 1"
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '30s'"))
    bind.execute(sa.text("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"))
    bind.execute(
        sa.text(
            "LOCK TABLE email_identity_generations, account_recovery_tokens, "
            "security_email_outbox, account_security_events, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    protocol_ok = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v3' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    meaningful = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM account_lifecycle_operations) "
            "OR EXISTS (SELECT 1 FROM account_security_events WHERE event_type IN "
            "('account.password_changed', 'account.deactivated', 'account.reactivated', "
            "'account.anonymized')) "
            "OR EXISTS (SELECT 1 FROM account_recovery_tokens "
            "WHERE purpose = 'account_reactivation') "
            "OR EXISTS (SELECT 1 FROM account_security_events "
            "WHERE event_type = 'account.recovery_token_issued' "
            "AND metadata->>'purpose' = 'account_reactivation') "
            "OR EXISTS (SELECT 1 FROM security_email_outbox o "
            "JOIN account_recovery_tokens t ON t.id = o.token_id "
            "WHERE t.purpose = 'account_reactivation')"
        )
    ).scalar_one()
    if not protocol_ok or meaningful:
        raise RuntimeError("Refusing to downgrade: meaningful account lifecycle state exists")
    op.execute(
        "DROP TRIGGER trg_account_lifecycle_operation_no_truncate ON account_lifecycle_operations;"
        "DROP TRIGGER trg_account_lifecycle_operation_history ON account_lifecycle_operations;"
        "DROP FUNCTION reject_account_lifecycle_operation_truncate();"
        "DROP FUNCTION enforce_account_lifecycle_operation_history();"
    )
    op.drop_index("ix_account_lifecycle_operations_due", table_name="account_lifecycle_operations")
    op.drop_table("account_lifecycle_operations")
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    op.execute(
        "UPDATE security_protocol_state SET schema_capability = 'account_security_v2', "
        "updated_at = now() WHERE singleton_id = 1"
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability IN ('account_security_v1', 'account_security_v2')",
    )
    op.drop_constraint(
        "ck_account_recovery_tokens_valid_purpose", "account_recovery_tokens", type_="check"
    )
    op.create_check_constraint(
        "ck_account_recovery_tokens_valid_purpose",
        "account_recovery_tokens",
        "purpose IN ('password_recovery', 'new_account_claim', 'email_change_verification')",
    )
