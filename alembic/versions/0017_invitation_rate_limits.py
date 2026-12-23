"""Add the two bounded organization invitation rate-limit scopes."""

# SQL constraint literals are kept intact for exact migration reversibility.
# ruff: noqa: E501

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0017_invitation_rate_limits"
down_revision: str | None = "0016_organization_operations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_PROTOCOL_REVISIONS = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations')"
_NEW_PROTOCOL_REVISIONS = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations', '0017_invitation_rate_limits')"
_BASE_SCOPES = (
    "scope IN ('recipient_hour','source_minute','source_hour','redeem_15m','redeem_hour')"
)
_INVITATION_SCOPES = "scope IN ('recipient_hour','source_minute','source_hour','redeem_15m','redeem_hour','org_invitation_actor_hour','org_invitation_source_hour')"


def _activation_guard(bind, expected: str, replacement: str) -> None:
    definition = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid=p.pronamespace "
            "WHERE n.nspname=current_schema() "
            "AND p.proname='guard_security_protocol_activation' AND p.pronargs=0"
        )
    ).scalar_one_or_none()
    if definition is None or expected not in definition:
        raise RuntimeError("Refusing migration: protocol revision guard is unsupported")
    bind.exec_driver_sql(definition.replace(expected, replacement, 1))


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout='5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout='60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE security_rate_limit_buckets, security_protocol_state "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    if (
        bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
        != "0016_organization_operations"
    ):
        raise RuntimeError("Refusing invitation rate-limit migration at an unsupported revision")
    _activation_guard(bind, _OLD_PROTOCOL_REVISIONS, _NEW_PROTOCOL_REVISIONS)
    op.drop_constraint(
        "ck_security_rate_buckets_scope", "security_rate_limit_buckets", type_="check"
    )
    op.create_check_constraint(
        "ck_security_rate_buckets_scope", "security_rate_limit_buckets", _INVITATION_SCOPES
    )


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
    history = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM security_rate_limit_buckets "
            "WHERE scope IN ('org_invitation_actor_hour','org_invitation_source_hour'))"
        )
    ).scalar_one()
    if history:
        raise RuntimeError("Refusing invitation rate-limit downgrade with meaningful records")
    _activation_guard(bind, _NEW_PROTOCOL_REVISIONS, _OLD_PROTOCOL_REVISIONS)
    op.drop_constraint(
        "ck_security_rate_buckets_scope", "security_rate_limit_buckets", type_="check"
    )
    op.create_check_constraint(
        "ck_security_rate_buckets_scope", "security_rate_limit_buckets", _BASE_SCOPES
    )
