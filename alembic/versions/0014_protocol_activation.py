"""Add governed, monotonic security protocol activation provenance."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0014_protocol_activation"
down_revision: str | None = "0013_emergency_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE platform_security_governance, projects, users, memberships, "
            "platform_security_operators, emergency_custodians, platform_security_cases, "
            "platform_security_case_targets, platform_security_approvals, "
            "platform_security_events, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    state = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(singleton_id = 1 AND protocol_version = 1 "
            "AND schema_capability = 'account_security_v4' AND state = 'prepared') "
            "FROM security_protocol_state"
        )
    ).scalar_one()
    if not state:
        raise RuntimeError("Refusing protocol activation migration: unsupported protocol state")

    # These are NOLOGIN capability roles. Deployment provisioning grants their
    # membership only to separately managed readiness and activation logins.
    for role in (
        "buildtrace_protocol_activation_owner",
        "buildtrace_protocol_activation_executor",
        "buildtrace_protocol_readiness_attestor",
    ):
        exists = bind.execute(
            sa.text("SELECT 1 FROM pg_roles WHERE rolname=:role"), {"role": role}
        ).scalar_one_or_none()
        if exists is None:
            bind.exec_driver_sql(
                f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOINHERIT NOREPLICATION NOBYPASSRLS"
            )

    op.create_table(
        "protocol_activation_deployment",
        sa.Column("singleton_id", sa.SmallInteger(), primary_key=True),
        sa.Column("deployment_id", postgresql.UUID(as_uuid=True), nullable=False, unique=True),
        sa.Column(
            "configured_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
        sa.CheckConstraint("singleton_id = 1", name="ck_protocol_activation_deployment_singleton"),
    )
    op.create_table(
        "protocol_activation_attestations",
        sa.Column("attestation_id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False, index=True),
        sa.Column("deployment_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attestor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("schema_revision", sa.String(length=64), nullable=False),
        sa.Column("schema_capability", sa.String(length=32), nullable=False),
        sa.Column("protocol_version", sa.Integer(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("prerequisites", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("assertion_digest", sa.LargeBinary(), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["platform_security_cases.id"],
            name="fk_protocol_activation_attestation_case",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["deployment_id"],
            ["protocol_activation_deployment.deployment_id"],
            name="fk_protocol_activation_attestation_deployment",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "schema_revision = '0014_protocol_activation'",
            name="ck_protocol_activation_attestation_revision",
        ),
        sa.CheckConstraint(
            "schema_capability = 'account_security_v4'",
            name="ck_protocol_activation_attestation_capability",
        ),
        sa.CheckConstraint(
            "protocol_version = 1", name="ck_protocol_activation_attestation_version"
        ),
        sa.CheckConstraint(
            "valid_until > issued_at", name="ck_protocol_activation_attestation_order"
        ),
        sa.CheckConstraint(
            "valid_until - issued_at <= interval '300 seconds'",
            name="ck_protocol_activation_attestation_window",
        ),
        sa.CheckConstraint(
            "octet_length(assertion_digest) = 32", name="ck_protocol_activation_attestation_digest"
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR consumed_at >= issued_at",
            name="ck_protocol_activation_attestation_consumed",
        ),
    )

    op.drop_constraint(
        "ck_platform_security_cases_operation_type", "platform_security_cases", type_="check"
    )
    op.create_check_constraint(
        "ck_platform_security_cases_operation_type",
        "platform_security_cases",
        "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator', "
        "'account_hold', 'account_restoration', 'emergency_transfer', 'custodian_change', "
        "'custodian_bootstrap', 'activate_protocol')",
    )
    op.add_column(
        "platform_security_cases",
        sa.Column("requester_authenticated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "platform_security_cases",
        sa.Column("requester_authentication_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "platform_security_approvals",
        sa.Column("authentication_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_platform_security_cases_activation_authentication",
        "platform_security_cases",
        "(operation_type = 'activate_protocol' AND requester_authenticated_at IS NOT NULL "
        "AND requester_authentication_expires_at > requester_authenticated_at) OR "
        "(operation_type <> 'activate_protocol' AND requester_authenticated_at IS NULL "
        "AND requester_authentication_expires_at IS NULL)",
    )
    op.create_check_constraint(
        "ck_platform_security_approvals_authentication_expiry",
        "platform_security_approvals",
        "authentication_expires_at IS NULL OR authentication_expires_at > authenticated_at",
    )
    op.create_check_constraint(
        "ck_platform_security_events_activation_provenance",
        "platform_security_events",
        "event_type <> 'platform.protocol.activated' OR "
        "(metadata->>'operation_type' = 'activate_protocol' "
        "AND metadata->>'schema_revision' = '0014_protocol_activation' "
        "AND metadata->>'protocol_version' = '1' "
        "AND length(metadata->>'deployment_id') = 36 "
        "AND metadata->>'readiness_digest' ~ '^[0-9a-f]{64}$' "
        "AND length(metadata->>'attestation_id') = 36 "
        "AND length(metadata->>'attestor_id') = 36)",
    )
    op.add_column(
        "security_protocol_state",
        sa.Column("activation_case_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "security_protocol_state",
        sa.Column("activation_attestation_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_security_protocol_state_activation_case",
        "security_protocol_state",
        "platform_security_cases",
        ["activation_case_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_security_protocol_state_activation_provenance",
        "security_protocol_state",
        "(state = 'prepared' AND activation_case_id IS NULL "
        "AND activation_attestation_id IS NULL) OR "
        "(state = 'active' AND activation_case_id IS NOT NULL "
        "AND activation_attestation_id IS NOT NULL)",
    )
    op.create_foreign_key(
        "fk_security_protocol_state_activation_attestation",
        "security_protocol_state",
        "protocol_activation_attestations",
        ["activation_attestation_id"],
        ["attestation_id"],
        ondelete="RESTRICT",
    )
    schema = bind.execute(sa.text("SELECT current_schema()")).scalar_one()
    q_schema = bind.dialect.identifier_preparer.quote(schema)
    op.execute(
        f"""
        CREATE FUNCTION {q_schema}.lock_activation_accounts(p_user_ids uuid[])
        RETURNS SETOF {q_schema}.users
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog
        AS $$
        BEGIN
            IF p_user_ids IS NULL OR pg_catalog.cardinality(p_user_ids) > 128 THEN
                RAISE EXCEPTION 'invalid activation account lock set'
                    USING ERRCODE = '22023';
            END IF;
            RETURN QUERY
                SELECT u.* FROM {q_schema}.users u
                WHERE u.id = ANY(p_user_ids)
                ORDER BY u.id
                FOR SHARE;
        END;
        $$;
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION {q_schema}.guard_security_protocol_activation() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog
        AS $$
        DECLARE
            valid_activation boolean;
            eligible_operator_humans integer;
            eligible_custodian_humans integer;
            operator_custodian_overlap integer;
            operator_custodian_user_overlap integer;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.state = 'active' THEN
                    RAISE EXCEPTION 'active security protocol state is immutable'
                        USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;

            IF OLD.state = 'active' THEN
                IF NEW.state IS DISTINCT FROM OLD.state
                   OR NEW.protocol_version IS DISTINCT FROM OLD.protocol_version
                   OR NEW.schema_capability IS DISTINCT FROM OLD.schema_capability
                   OR NEW.activation_case_id IS DISTINCT FROM OLD.activation_case_id
                   OR NEW.activation_attestation_id IS DISTINCT FROM
                      OLD.activation_attestation_id THEN
                    RAISE EXCEPTION 'active security protocol state cannot be downgraded'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;

            IF NEW.protocol_version < OLD.protocol_version THEN
                RAISE EXCEPTION 'security protocol version cannot decrease'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.identity_key_version < OLD.identity_key_version THEN
                RAISE EXCEPTION 'identity key version cannot decrease'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.schema_capability IS DISTINCT FROM OLD.schema_capability
               AND NOT (
                   (OLD.schema_capability = 'account_security_v1' AND
                    NEW.schema_capability IN (
                        'account_security_v2','account_security_v3','account_security_v4'
                    ))
                   OR (OLD.schema_capability = 'account_security_v2' AND
                    NEW.schema_capability IN ('account_security_v3','account_security_v4'))
                   OR (OLD.schema_capability = 'account_security_v3' AND
                    NEW.schema_capability = 'account_security_v4')
               ) THEN
                    RAISE EXCEPTION 'security schema capability cannot decrease'
                    USING ERRCODE = '23514';
            END IF;

            IF NEW.state = 'active' AND OLD.state = 'prepared' THEN
                IF NOT pg_has_role(
                    session_user, 'buildtrace_protocol_activation_executor', 'member'
                ) THEN
                    RAISE EXCEPTION
                        'protocol activation requires the restricted activation executor'
                        USING ERRCODE = '42501';
                END IF;
                SELECT EXISTS (
                    SELECT 1
                    FROM {q_schema}.platform_security_cases c
                    JOIN {q_schema}.platform_security_approvals a ON a.case_id = c.id
                    JOIN {q_schema}.platform_security_operators requester
                      ON requester.id = c.requester_operator_episode_id
                     AND requester.generation = c.requester_operator_generation
                     AND requester.user_id = c.requester_user_id
                    JOIN {q_schema}.platform_security_operators approver
                      ON approver.id = a.operator_episode_id
                     AND approver.generation = a.operator_generation
                     AND approver.user_id = a.approver_user_id
                    JOIN {q_schema}.users requester_account
                      ON requester_account.id = c.requester_user_id
                    JOIN {q_schema}.users approver_account
                      ON approver_account.id = a.approver_user_id
                    JOIN {q_schema}.platform_security_events e
                      ON e.case_id = c.id AND e.event_type = 'platform.protocol.activated'
                    WHERE c.id = NEW.activation_case_id
                      AND c.operation_type = 'activate_protocol'
                      AND c.state = 'completed'
                      AND a.decision = 'approve'
                      AND a.custodian_id IS NULL
                      AND c.requester_user_id <> a.approver_user_id
                      AND c.requester_human_subject_id <> a.approver_human_subject_id
                      AND c.requester_operator_episode_id <> a.operator_episode_id
                      AND c.expires_at > c.resolved_at
                      AND c.requester_authenticated_at <= c.resolved_at
                      AND c.requester_authentication_expires_at > c.resolved_at
                      AND a.authenticated_at <= c.resolved_at
                      AND a.authentication_expires_at > c.resolved_at
                      AND requester.revoked_at IS NULL AND requester.suspended_at IS NULL
                      AND approver.revoked_at IS NULL AND approver.suspended_at IS NULL
                      AND requester_account.is_active
                      AND requester_account.security_held_at IS NULL
                      AND requester_account.anonymized_at IS NULL
                      AND requester_account.email_verification_state = 'verified'
                      AND requester_account.email_verified_at IS NOT NULL
                      AND approver_account.is_active
                      AND approver_account.security_held_at IS NULL
                      AND approver_account.anonymized_at IS NULL
                      AND approver_account.email_verification_state = 'verified'
                      AND approver_account.email_verified_at IS NOT NULL
                      AND (SELECT count(*) FROM {q_schema}.platform_security_case_targets t
                           WHERE t.case_id = c.id) = 1
                      AND EXISTS (
                          SELECT 1 FROM {q_schema}.platform_security_case_targets t
                          WHERE t.case_id = c.id AND t.target_user_id = c.requester_user_id
                            AND t.expected_auth_version = requester_account.auth_version
                            AND t.expected_operator_episode_id = requester.id
                            AND t.expected_operator_generation = requester.generation
                      )
                      AND requester.provider_id = c.requester_provider_id
                      AND requester.human_subject_id = c.requester_human_subject_id
                      AND approver.provider_id = a.provider_id
                      AND approver.human_subject_id = a.approver_human_subject_id
                      AND e.actor_user_id = c.requester_user_id
                      AND e.actor_operator_episode_id = c.requester_operator_episode_id
                      AND e.actor_operator_generation = c.requester_operator_generation
                      AND e.actor_human_subject_id = c.requester_human_subject_id
                      AND e.approver_user_id = a.approver_user_id
                      AND e.approver_operator_episode_id = a.operator_episode_id
                      AND e.approver_operator_generation = a.operator_generation
                      AND e.approver_human_subject_id = a.approver_human_subject_id
                      AND e.metadata->>'attestation_id' = NEW.activation_attestation_id::text
                      AND e.metadata->>'deployment_id' = (
                          SELECT deployment_id::text
                          FROM {q_schema}.protocol_activation_attestations
                          WHERE attestation_id = NEW.activation_attestation_id
                      )
                      AND EXISTS (
                          SELECT 1
                          FROM {q_schema}.protocol_activation_attestations ra
                          JOIN {q_schema}.protocol_activation_deployment d
                            ON d.singleton_id = 1 AND d.deployment_id = ra.deployment_id
                          WHERE ra.attestation_id = NEW.activation_attestation_id
                            AND ra.case_id = c.id
                            AND ra.attestor_id::text = e.metadata->>'attestor_id'
                            AND ra.schema_revision = '0014_protocol_activation'
                            AND ra.schema_capability = 'account_security_v4'
                            AND ra.protocol_version = 1
                            AND ra.consumed_at IS NULL
                            AND ra.issued_at <= pg_catalog.clock_timestamp()
                            AND pg_catalog.clock_timestamp() - ra.issued_at < interval '300 seconds'
                            AND ra.valid_until > pg_catalog.clock_timestamp()
                            AND ra.valid_until - ra.issued_at <= interval '300 seconds'
                            AND ra.assertion_digest = pg_catalog.decode(
                              e.metadata->>'readiness_digest', 'hex'
                            )
                            AND ra.prerequisites @> ARRAY[
                              'trusted_administrative_authentication',
                              'old_workers_drained_and_fenced',
                              'bounded_cleanup_scheduler', 'offline_authority_recovery',
                              'independent_identity_verification', 'incident_clearance',
                              'secure_email_delivery_and_keys', 'account_recovery_and_restoration'
                            ]::text[]
                      )
                      AND EXISTS (SELECT 1 FROM {q_schema}.alembic_version
                                  WHERE version_num = '0014_protocol_activation')
                ) INTO valid_activation;
                IF NOT COALESCE(valid_activation, false) THEN
                    RAISE EXCEPTION 'protocol activation lacks governed provenance';
                END IF;
                IF NEW.schema_capability <> 'account_security_v4'
                   OR NEW.protocol_version <> 1 THEN
                    RAISE EXCEPTION 'protocol activation requires the supported security schema';
                END IF;
                SELECT count(DISTINCT o.human_subject_id)
                INTO eligible_operator_humans
                FROM {q_schema}.platform_security_operators o
                JOIN {q_schema}.users u ON u.id = o.user_id
                WHERE o.revoked_at IS NULL AND o.suspended_at IS NULL
                  AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                  AND u.email_verification_state = 'verified' AND u.email_verified_at IS NOT NULL;
                SELECT count(DISTINCT c.human_subject_id)
                INTO eligible_custodian_humans
                FROM {q_schema}.emergency_custodians c
                JOIN {q_schema}.users u ON u.id = c.user_id
                WHERE c.state = 'active'
                  AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                  AND u.email_verification_state = 'verified' AND u.email_verified_at IS NOT NULL;
                SELECT count(*) INTO operator_custodian_overlap
                FROM (
                    SELECT o.human_subject_id
                    FROM {q_schema}.platform_security_operators o
                    JOIN {q_schema}.users u ON u.id = o.user_id
                    WHERE o.revoked_at IS NULL AND o.suspended_at IS NULL
                      AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                      AND u.email_verification_state = 'verified'
                      AND u.email_verified_at IS NOT NULL
                    INTERSECT
                    SELECT c.human_subject_id
                    FROM {q_schema}.emergency_custodians c
                    JOIN {q_schema}.users u ON u.id = c.user_id
                    WHERE c.state = 'active'
                      AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                      AND u.email_verification_state = 'verified'
                      AND u.email_verified_at IS NOT NULL
                ) distinct_humans;
                SELECT count(*) INTO operator_custodian_user_overlap
                FROM (
                    SELECT o.user_id
                    FROM {q_schema}.platform_security_operators o
                    JOIN {q_schema}.users u ON u.id = o.user_id
                    WHERE o.revoked_at IS NULL AND o.suspended_at IS NULL
                      AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                      AND u.email_verification_state = 'verified'
                      AND u.email_verified_at IS NOT NULL
                    INTERSECT
                    SELECT c.user_id
                    FROM {q_schema}.emergency_custodians c
                    JOIN {q_schema}.users u ON u.id = c.user_id
                    WHERE c.state = 'active'
                      AND u.is_active AND u.security_held_at IS NULL AND u.anonymized_at IS NULL
                      AND u.email_verification_state = 'verified'
                      AND u.email_verified_at IS NOT NULL
                ) distinct_users;
                IF eligible_operator_humans < 2 OR eligible_custodian_humans < 3
                   OR operator_custodian_overlap <> 0 OR operator_custodian_user_overlap <> 0 THEN
                    RAISE EXCEPTION 'protocol activation authority quorum is not eligible'
                        USING ERRCODE = '23514';
                END IF;
                UPDATE {q_schema}.protocol_activation_attestations
                SET consumed_at = pg_catalog.clock_timestamp()
                WHERE attestation_id = NEW.activation_attestation_id AND consumed_at IS NULL;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'protocol activation readiness evidence was already consumed'
                        USING ERRCODE = '23514';
                END IF;
            ELSIF NEW.activation_case_id IS DISTINCT FROM OLD.activation_case_id THEN
                RAISE EXCEPTION 'activation provenance may only be set during activation';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_security_protocol_activation
        BEFORE UPDATE OR DELETE ON {q_schema}.security_protocol_state
        FOR EACH ROW EXECUTE FUNCTION {q_schema}.guard_security_protocol_activation();
        CREATE FUNCTION {q_schema}.guard_security_protocol_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {q_schema}.security_protocol_state WHERE state = 'active') THEN
                RAISE EXCEPTION 'active security protocol state cannot be truncated';
            END IF;
            RETURN NULL;
        END;
        $$;
        CREATE TRIGGER trg_security_protocol_activation_no_truncate
        BEFORE TRUNCATE ON {q_schema}.security_protocol_state
        FOR EACH STATEMENT EXECUTE FUNCTION {q_schema}.guard_security_protocol_truncate();
        CREATE FUNCTION {q_schema}.guard_protocol_activation_evidence() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog
        AS $$
        BEGIN
            IF TG_TABLE_NAME = 'protocol_activation_deployment' THEN
                RAISE EXCEPTION 'activation deployment binding is immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE'
               OR current_user <> 'buildtrace_protocol_activation_owner'
               OR OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL
               OR NEW.attestation_id IS DISTINCT FROM OLD.attestation_id
               OR NEW.case_id IS DISTINCT FROM OLD.case_id
               OR NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
               OR NEW.attestor_id IS DISTINCT FROM OLD.attestor_id
               OR NEW.schema_revision IS DISTINCT FROM OLD.schema_revision
               OR NEW.schema_capability IS DISTINCT FROM OLD.schema_capability
               OR NEW.protocol_version IS DISTINCT FROM OLD.protocol_version
               OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
               OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
               OR NEW.prerequisites IS DISTINCT FROM OLD.prerequisites
               OR NEW.assertion_digest IS DISTINCT FROM OLD.assertion_digest THEN
                RAISE EXCEPTION 'activation readiness evidence is immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_protocol_activation_deployment_immutable
        BEFORE UPDATE OR DELETE ON {q_schema}.protocol_activation_deployment
        FOR EACH ROW EXECUTE FUNCTION {q_schema}.guard_protocol_activation_evidence();
        CREATE TRIGGER trg_protocol_activation_attestation_immutable
        BEFORE UPDATE OR DELETE ON {q_schema}.protocol_activation_attestations
        FOR EACH ROW EXECUTE FUNCTION {q_schema}.guard_protocol_activation_evidence();
        """
    )
    op.execute(
        f"""
        GRANT USAGE ON SCHEMA {q_schema}
          TO buildtrace_protocol_activation_owner,
             buildtrace_protocol_activation_executor,
             buildtrace_protocol_readiness_attestor;
        ALTER TABLE {q_schema}.security_protocol_state
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER TABLE {q_schema}.protocol_activation_deployment
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER TABLE {q_schema}.protocol_activation_attestations
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER FUNCTION {q_schema}.guard_security_protocol_activation()
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER FUNCTION {q_schema}.guard_security_protocol_truncate()
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER FUNCTION {q_schema}.guard_protocol_activation_evidence()
          OWNER TO buildtrace_protocol_activation_owner;
        ALTER FUNCTION {q_schema}.lock_activation_accounts(uuid[])
          OWNER TO buildtrace_protocol_activation_owner;
        GRANT UPDATE (id) ON {q_schema}.users
          TO buildtrace_protocol_activation_owner;
        REVOKE ALL ON {q_schema}.security_protocol_state FROM PUBLIC;
        GRANT SELECT ON {q_schema}.security_protocol_state TO PUBLIC;
        GRANT SELECT, UPDATE ON {q_schema}.security_protocol_state
          TO buildtrace_protocol_activation_executor;
        GRANT SELECT ON {q_schema}.platform_security_governance,
          {q_schema}.platform_security_cases,
          {q_schema}.platform_security_case_targets,
          {q_schema}.platform_security_approvals,
          {q_schema}.platform_security_operators,
          {q_schema}.emergency_custodians,
          {q_schema}.emergency_operation_snapshots,
          {q_schema}.emergency_custodian_bootstrap,
          {q_schema}.emergency_custodian_bootstrap_recipients,
          {q_schema}.users,
          {q_schema}.alembic_version
          TO buildtrace_protocol_activation_executor;
        GRANT UPDATE (singleton_id) ON {q_schema}.platform_security_governance
          TO buildtrace_protocol_activation_executor;
        GRANT UPDATE (state, resolved_at) ON {q_schema}.platform_security_cases
          TO buildtrace_protocol_activation_executor;
        GRANT INSERT ON {q_schema}.platform_security_approvals,
          {q_schema}.platform_security_events
          TO buildtrace_protocol_activation_executor;
        REVOKE ALL ON {q_schema}.protocol_activation_deployment FROM PUBLIC;
        REVOKE ALL ON {q_schema}.protocol_activation_attestations FROM PUBLIC;
        GRANT SELECT, INSERT ON {q_schema}.protocol_activation_deployment
          TO buildtrace_protocol_readiness_attestor;
        GRANT SELECT, INSERT ON {q_schema}.protocol_activation_attestations
          TO buildtrace_protocol_readiness_attestor;
        GRANT SELECT ON {q_schema}.platform_security_cases,
          {q_schema}.platform_security_approvals,
          {q_schema}.platform_security_operators,
          {q_schema}.emergency_custodians,
          {q_schema}.platform_security_events,
          {q_schema}.platform_security_case_targets,
          {q_schema}.users,
          {q_schema}.alembic_version
          TO buildtrace_protocol_activation_owner;
        REVOKE ALL ON FUNCTION {q_schema}.guard_security_protocol_activation() FROM PUBLIC;
        REVOKE ALL ON FUNCTION {q_schema}.guard_security_protocol_truncate() FROM PUBLIC;
        REVOKE ALL ON FUNCTION {q_schema}.guard_protocol_activation_evidence() FROM PUBLIC;
        REVOKE ALL ON FUNCTION {q_schema}.lock_activation_accounts(uuid[]) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION {q_schema}.lock_activation_accounts(uuid[])
          TO buildtrace_protocol_activation_executor;
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '60s'"))
    existing_tables = (
        bind.execute(
            sa.text(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname=current_schema() AND c.relkind IN ('r','p')"
            )
        )
        .scalars()
        .all()
    )
    required_lock_order = (
        "platform_security_governance",
        "projects",
        "users",
        "memberships",
        "platform_security_operators",
        "emergency_custodians",
        "platform_security_cases",
        "platform_security_case_targets",
        "platform_security_approvals",
        "platform_security_events",
        "security_protocol_state",
        "protocol_activation_deployment",
        "protocol_activation_attestations",
    )
    lock_tables = [name for name in required_lock_order if name in existing_tables]
    if lock_tables:
        quoted_tables = ", ".join(
            bind.dialect.identifier_preparer.quote(name) for name in lock_tables
        )
        bind.exec_driver_sql(f"LOCK TABLE {quoted_tables} IN ACCESS EXCLUSIVE MODE")
    state_columns = set(
        bind.execute(
            sa.text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema=current_schema() AND table_name='security_protocol_state'"
            )
        ).scalars()
    )
    attestation_state = (
        " AND activation_attestation_id IS NULL"
        if "activation_attestation_id" in state_columns
        else ""
    )
    state = bind.execute(
        sa.text(
            "SELECT count(*) = 1 AND bool_and(state = 'prepared' AND activation_case_id IS NULL"
            f"{attestation_state}) FROM security_protocol_state"
        )
    ).scalar_one()
    attestation_history = (
        " OR EXISTS (SELECT 1 FROM protocol_activation_attestations)"
        if "protocol_activation_attestations" in existing_tables
        else ""
    )
    history = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM platform_security_cases "
            "WHERE operation_type = 'activate_protocol') OR EXISTS ("
            "SELECT 1 FROM platform_security_events "
            "WHERE event_type = 'platform.protocol.activated')"
            f"{attestation_history}"
        )
    ).scalar_one()
    if not state or history:
        raise RuntimeError("Refusing downgrade with active protocol or activation history")

    schema = bind.execute(sa.text("SELECT current_schema()")).scalar_one()
    q_schema = bind.dialect.identifier_preparer.quote(schema)
    bind.execute(
        sa.text(
            f"REVOKE ALL ON {q_schema}.security_protocol_state FROM "
            "buildtrace_protocol_activation_executor, buildtrace_protocol_activation_owner, PUBLIC"
        )
    )
    bind.execute(
        sa.text(
            f"REVOKE ALL ON {q_schema}.platform_security_governance, "
            f"{q_schema}.platform_security_cases, {q_schema}.platform_security_case_targets, "
            f"{q_schema}.platform_security_approvals, {q_schema}.platform_security_operators, "
            f"{q_schema}.emergency_custodians, {q_schema}.users, {q_schema}.alembic_version, "
            f"{q_schema}.platform_security_events FROM buildtrace_protocol_activation_executor, "
            "buildtrace_protocol_activation_owner"
        )
    )
    bind.execute(
        sa.text(
            f"REVOKE USAGE ON SCHEMA {q_schema} FROM "
            "buildtrace_protocol_activation_owner, buildtrace_protocol_activation_executor, "
            "buildtrace_protocol_readiness_attestor"
        )
    )
    op.execute(
        f"DROP TRIGGER IF EXISTS trg_security_protocol_activation "
        f"ON {q_schema}.security_protocol_state"
    )
    op.execute(
        f"DROP TRIGGER IF EXISTS trg_security_protocol_activation_no_truncate "
        f"ON {q_schema}.security_protocol_state"
    )
    if "protocol_activation_deployment" in existing_tables:
        op.execute(
            f"DROP TRIGGER IF EXISTS trg_protocol_activation_deployment_immutable "
            f"ON {q_schema}.protocol_activation_deployment"
        )
    if "protocol_activation_attestations" in existing_tables:
        op.execute(
            f"DROP TRIGGER IF EXISTS trg_protocol_activation_attestation_immutable "
            f"ON {q_schema}.protocol_activation_attestations"
        )
    op.execute(f"DROP FUNCTION IF EXISTS {q_schema}.guard_protocol_activation_evidence()")
    op.execute(f"DROP FUNCTION IF EXISTS {q_schema}.lock_activation_accounts(uuid[])")
    op.execute(f"DROP FUNCTION IF EXISTS {q_schema}.guard_security_protocol_truncate()")
    op.execute(f"DROP FUNCTION IF EXISTS {q_schema}.guard_security_protocol_activation()")
    op.execute(f"ALTER TABLE {q_schema}.security_protocol_state OWNER TO CURRENT_USER")
    op.drop_constraint(
        "ck_security_protocol_state_activation_provenance", "security_protocol_state", type_="check"
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_approvals DROP CONSTRAINT IF EXISTS "
            "ck_platform_security_approvals_authentication_expiry"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_events DROP CONSTRAINT IF EXISTS "
            "ck_platform_security_events_activation_provenance"
        )
    )
    bind.execute(
        sa.text(
            "ALTER TABLE platform_security_cases DROP CONSTRAINT IF EXISTS "
            "ck_platform_security_cases_activation_authentication"
        )
    )
    op.drop_column("platform_security_approvals", "authentication_expires_at")
    op.drop_column("platform_security_cases", "requester_authentication_expires_at")
    op.drop_column("platform_security_cases", "requester_authenticated_at")
    op.drop_constraint(
        "fk_security_protocol_state_activation_case", "security_protocol_state", type_="foreignkey"
    )
    op.drop_column("security_protocol_state", "activation_case_id")
    if "activation_attestation_id" in state_columns:
        if bind.execute(
            sa.text(
                "SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname="
                "'fk_security_protocol_state_activation_attestation' AND "
                "conrelid='security_protocol_state'::regclass)"
            )
        ).scalar_one():
            op.drop_constraint(
                "fk_security_protocol_state_activation_attestation",
                "security_protocol_state",
                type_="foreignkey",
            )
        op.drop_column("security_protocol_state", "activation_attestation_id")
    if "protocol_activation_attestations" in existing_tables:
        op.drop_table("protocol_activation_attestations")
    if "protocol_activation_deployment" in existing_tables:
        op.drop_table("protocol_activation_deployment")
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
