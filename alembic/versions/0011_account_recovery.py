"""Add transactional account recovery, rate limits, and encrypted delivery outbox."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0011_account_recovery"
down_revision: str | None = "0010_security_operators"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE projects, users, memberships, email_identity_generations, "
            "account_recovery_tokens, account_security_events, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )

    op.add_column(
        "account_recovery_tokens", sa.Column("issued_auth_version", sa.BigInteger(), nullable=True)
    )
    op.create_check_constraint(
        "ck_account_recovery_tokens_positive_issued_auth_version",
        "account_recovery_tokens",
        "issued_auth_version IS NULL OR issued_auth_version > 0",
    )
    op.execute("""
        CREATE FUNCTION enforce_new_token_auth_version() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' AND NEW.issued_auth_version IS NULL THEN
                RAISE EXCEPTION 'new security token requires auth version'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF TG_OP = 'UPDATE' AND (
                NEW.issued_auth_version IS DISTINCT FROM OLD.issued_auth_version OR
                NEW.user_id IS DISTINCT FROM OLD.user_id OR
                NEW.email_identity_id IS DISTINCT FROM OLD.email_identity_id OR
                NEW.recipient_generation IS DISTINCT FROM OLD.recipient_generation OR
                NEW.purpose IS DISTINCT FROM OLD.purpose OR
                NEW.token_digest IS DISTINCT FROM OLD.token_digest OR
                NEW.created_at IS DISTINCT FROM OLD.created_at OR
                NEW.expires_at IS DISTINCT FROM OLD.expires_at
            ) THEN
                RAISE EXCEPTION 'issued auth version is immutable'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_account_recovery_tokens_auth_version
        BEFORE INSERT OR UPDATE ON account_recovery_tokens
        FOR EACH ROW EXECUTE FUNCTION enforce_new_token_auth_version();
    """)

    op.execute("""
        CREATE FUNCTION enforce_email_identity_key_version() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE configured_version smallint;
        BEGIN
            SELECT identity_key_version INTO configured_version
              FROM security_protocol_state WHERE singleton_id = 1;
            IF configured_version IS NULL OR NEW.key_version <> configured_version THEN
                RAISE EXCEPTION 'unsupported email identity key version'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_email_identity_key_version
        BEFORE INSERT ON email_identity_generations
        FOR EACH ROW EXECUTE FUNCTION enforce_email_identity_key_version();
    """)
    op.execute("""
        CREATE FUNCTION enforce_email_identity_generation_update() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id OR
               NEW.identifier_digest IS DISTINCT FROM OLD.identifier_digest OR
               NEW.key_version IS DISTINCT FROM OLD.key_version OR
               NEW.created_at IS DISTINCT FROM OLD.created_at OR
               NEW.generation <> OLD.generation + 1 OR
               NEW.updated_at < OLD.updated_at THEN
                RAISE EXCEPTION 'invalid email identity generation transition'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_email_identity_generation_update
        BEFORE UPDATE ON email_identity_generations
        FOR EACH ROW EXECUTE FUNCTION enforce_email_identity_generation_update();
    """)
    op.create_table(
        "security_rate_limit_buckets",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("key_digest", sa.LargeBinary(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("counter", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("counter_limit", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "scope IN ('recipient_hour', 'source_minute', 'source_hour', "
            "'redeem_15m', 'redeem_hour')",
            name="ck_security_rate_buckets_scope",
        ),
        sa.CheckConstraint("key_version > 0", name="ck_security_rate_buckets_positive_key_version"),
        sa.CheckConstraint(
            "octet_length(key_digest) = 32", name="ck_security_rate_buckets_digest_length"
        ),
        sa.CheckConstraint(
            "counter >= 0 AND counter <= counter_limit",
            name="ck_security_rate_buckets_counter_bounds",
        ),
        sa.CheckConstraint("counter_limit > 0", name="ck_security_rate_buckets_positive_limit"),
        sa.CheckConstraint(
            "window_end > window_start", name="ck_security_rate_buckets_window_order"
        ),
        sa.CheckConstraint("expires_at >= window_end", name="ck_security_rate_buckets_expiry"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "scope",
            "key_version",
            "key_digest",
            "window_start",
            name="uq_security_rate_buckets_identity_window",
        ),
    )
    op.create_index(
        "ix_security_rate_buckets_expiry", "security_rate_limit_buckets", ["expires_at", "id"]
    )
    op.create_table(
        "security_redemption_reservations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("quarter_bucket_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hour_bucket_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "expires_at > created_at", name="ck_security_redemption_reservations_expiry"
        ),
        sa.ForeignKeyConstraint(
            ["quarter_bucket_id"], ["security_rate_limit_buckets.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["hour_bucket_id"], ["security_rate_limit_buckets.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_redemption_reservations_expiry",
        "security_redemption_reservations",
        ["expires_at", "id"],
    )

    op.execute("CREATE SEQUENCE security_email_outbox_nonce_seq AS BIGINT NO CYCLE")
    op.create_table(
        "security_email_outbox",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("attempt_count", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("terminal_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("safe_failure_code", sa.String(48), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("key_version > 0", name="ck_security_email_outbox_positive_key_version"),
        sa.CheckConstraint(
            "octet_length(nonce) = 12", name="ck_security_email_outbox_nonce_length"
        ),
        sa.CheckConstraint(
            "(octet_length(ciphertext) BETWEEN 17 AND 8192) OR ciphertext IS NULL",
            name="ck_security_email_outbox_ciphertext_length",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 0 AND 8", name="ck_security_email_outbox_attempt_bounds"
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'leased', 'sent', 'terminal')",
            name="ck_security_email_outbox_state",
        ),
        sa.CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL "
            "AND ciphertext IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_security_email_outbox_lease_state",
        ),
        sa.CheckConstraint(
            "(state IN ('pending', 'leased') AND ciphertext IS NOT NULL AND sent_at IS NULL "
            "AND terminal_at IS NULL) OR "
            "(state = 'sent' AND ciphertext IS NULL AND sent_at IS NOT NULL "
            "AND terminal_at IS NULL) OR "
            "(state = 'terminal' AND ciphertext IS NULL AND terminal_at IS NOT NULL "
            "AND sent_at IS NULL)",
            name="ck_security_email_outbox_terminal_state",
        ),
        sa.CheckConstraint(
            "attempt_count = 0 OR last_attempt_at IS NOT NULL",
            name="ck_security_email_outbox_attempt_timestamp",
        ),
        sa.CheckConstraint(
            "(state = 'terminal' AND safe_failure_code IS NOT NULL) OR "
            "(state <> 'terminal' AND safe_failure_code IS NULL)",
            name="ck_security_email_outbox_failure_state",
        ),
        sa.ForeignKeyConstraint(["token_id"], ["account_recovery_tokens.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_id", name="uq_security_email_outbox_token"),
        sa.UniqueConstraint("key_version", "nonce", name="uq_security_email_outbox_key_nonce"),
    )
    op.create_index(
        "ix_security_email_outbox_due",
        "security_email_outbox",
        ["state", "available_at", "lease_expires_at"],
    )

    op.add_column(
        "security_protocol_state",
        sa.Column("identity_key_version", sa.SmallInteger(), server_default="1", nullable=False),
    )
    op.execute("""
        CREATE FUNCTION reject_identity_key_version_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.identity_key_version IS DISTINCT FROM OLD.identity_key_version THEN
                RAISE EXCEPTION 'email identity key rotation is unsupported'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_security_protocol_identity_key_immutable
        BEFORE UPDATE OF identity_key_version ON security_protocol_state
        FOR EACH ROW EXECUTE FUNCTION reject_identity_key_version_change();
    """)
    op.create_check_constraint(
        "ck_security_protocol_state_positive_identity_key_version",
        "security_protocol_state",
        "identity_key_version > 0",
    )
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability IN ('account_security_v1', 'account_security_v2')",
    )
    op.execute(
        "UPDATE security_protocol_state SET schema_capability = 'account_security_v2', "
        "updated_at = now() WHERE singleton_id = 1 "
        "AND schema_capability = 'account_security_v1'"
    )
    op.alter_column(
        "users",
        "email_verification_state",
        existing_type=sa.String(32),
        server_default=sa.text("'pending_claim'"),
    )
    op.create_table(
        "security_key_registry",
        sa.Column("purpose", sa.String(24), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("key_fingerprint", sa.LargeBinary(), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "purpose IN ('email_identity_hmac', 'rate_limit_hmac', 'outbox_aead')",
            name="ck_security_key_registry_purpose",
        ),
        sa.CheckConstraint("key_version > 0", name="ck_security_key_registry_positive_version"),
        sa.CheckConstraint(
            "octet_length(key_fingerprint) = 32", name="ck_security_key_registry_fingerprint_length"
        ),
        sa.PrimaryKeyConstraint("purpose"),
    )
    op.execute("""
        CREATE FUNCTION reject_security_key_registry_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'security key registry is immutable'
                USING ERRCODE = 'check_violation';
        END;
        $$;
        CREATE TRIGGER trg_security_key_registry_immutable
        BEFORE UPDATE OR DELETE ON security_key_registry
        FOR EACH ROW EXECUTE FUNCTION reject_security_key_registry_mutation();
    """)
    op.execute("""
        CREATE FUNCTION enforce_outbox_context_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id OR
               NEW.token_id IS DISTINCT FROM OLD.token_id OR
               NEW.key_version IS DISTINCT FROM OLD.key_version OR
               NEW.nonce IS DISTINCT FROM OLD.nonce OR
               NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'email outbox context is immutable'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_security_email_outbox_context_immutable
        BEFORE UPDATE ON security_email_outbox
        FOR EACH ROW EXECUTE FUNCTION enforce_outbox_context_immutable();
    """)


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '30s'"))
    has_key_registry = sa.inspect(bind).has_table("security_key_registry")
    has_reservations = sa.inspect(bind).has_table("security_redemption_reservations")
    bind.execute(sa.text("LOCK TABLE projects, users IN ACCESS EXCLUSIVE MODE"))
    if has_key_registry:
        bind.execute(sa.text("LOCK TABLE security_key_registry IN ACCESS EXCLUSIVE MODE"))
    bind.execute(
        sa.text(
            "LOCK TABLE memberships, email_identity_generations, account_recovery_tokens, "
            "security_rate_limit_buckets, "
            "security_email_outbox, account_security_events, "
            "security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    if has_reservations:
        bind.execute(
            sa.text("LOCK TABLE security_redemption_reservations IN ACCESS EXCLUSIVE MODE")
        )
    protocol_ok = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v2' AND state = 'prepared' "
            "AND identity_key_version = 1) FROM security_protocol_state"
        )
    ).scalar_one()
    state_sql = (
        "SELECT EXISTS (SELECT 1 FROM security_rate_limit_buckets) "
        "OR EXISTS (SELECT 1 FROM security_email_outbox) "
        "OR EXISTS (SELECT 1 FROM account_recovery_tokens WHERE issued_auth_version IS NOT NULL) "
        "OR EXISTS (SELECT 1 FROM users WHERE email_verification_state = 'pending_claim') "
        "OR EXISTS (SELECT 1 FROM account_security_events WHERE event_type IN "
        "('account.recovery_completed', 'account.email_claimed', 'account.email_changed', "
        "'account.recovery_token_issued', 'account.claim_token_issued', "
        "'account.email_change_token_issued'))"
    )
    if has_key_registry:
        state_sql += " OR EXISTS (SELECT 1 FROM security_key_registry)"
    if has_reservations:
        state_sql += " OR EXISTS (SELECT 1 FROM security_redemption_reservations)"
    state_exists = bind.execute(sa.text(state_sql)).scalar_one()
    if not protocol_ok or state_exists:
        raise RuntimeError("Refusing to downgrade: meaningful account recovery state exists")

    op.execute(
        "DROP TRIGGER IF EXISTS trg_security_protocol_identity_key_immutable "
        "ON security_protocol_state"
    )
    op.execute("DROP FUNCTION IF EXISTS reject_identity_key_version_change()")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_email_identity_generation_update ON email_identity_generations"
    )
    op.execute("DROP FUNCTION IF EXISTS enforce_email_identity_generation_update()")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_email_identity_key_version ON email_identity_generations"
    )
    op.execute("DROP FUNCTION IF EXISTS enforce_email_identity_key_version()")
    if has_key_registry:
        op.drop_table("security_key_registry")
        op.execute("DROP FUNCTION IF EXISTS reject_security_key_registry_mutation()")
    op.drop_index("ix_security_email_outbox_due", table_name="security_email_outbox")
    op.drop_table("security_email_outbox")
    op.execute("DROP FUNCTION IF EXISTS enforce_outbox_context_immutable()")
    op.execute("DROP SEQUENCE security_email_outbox_nonce_seq")
    if has_reservations:
        op.drop_index(
            "ix_security_redemption_reservations_expiry",
            table_name="security_redemption_reservations",
        )
        op.drop_table("security_redemption_reservations")
    op.drop_index("ix_security_rate_buckets_expiry", table_name="security_rate_limit_buckets")
    op.drop_table("security_rate_limit_buckets")
    op.drop_constraint(
        "ck_security_protocol_state_schema_capability", "security_protocol_state", type_="check"
    )
    op.execute(
        "UPDATE security_protocol_state SET schema_capability = 'account_security_v1', "
        "updated_at = now() WHERE singleton_id = 1"
    )
    op.create_check_constraint(
        "ck_security_protocol_state_schema_capability",
        "security_protocol_state",
        "schema_capability = 'account_security_v1'",
    )
    op.drop_constraint(
        "ck_security_protocol_state_positive_identity_key_version",
        "security_protocol_state",
        type_="check",
    )
    op.drop_column("security_protocol_state", "identity_key_version")
    op.alter_column(
        "users",
        "email_verification_state",
        existing_type=sa.String(32),
        server_default=sa.text("'legacy_unverified'"),
    )
    op.execute("DROP TRIGGER trg_account_recovery_tokens_auth_version ON account_recovery_tokens")
    op.execute("DROP FUNCTION enforce_new_token_auth_version()")
    op.drop_constraint(
        "ck_account_recovery_tokens_positive_issued_auth_version",
        "account_recovery_tokens",
        type_="check",
    )
    op.drop_column("account_recovery_tokens", "issued_auth_version")
