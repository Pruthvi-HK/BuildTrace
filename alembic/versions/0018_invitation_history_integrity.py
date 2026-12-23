"""Enforce terminal timestamp consistency for organization invitations."""

# Long immutable revision-guard SQL literals are kept exact for migration checks.
# ruff: noqa: E501

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0018_invitation_integrity"
down_revision: str | None = "0017_invitation_rate_limits"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_REVISIONS = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations', '0017_invitation_rate_limits')"
NEW_REVISIONS = "version_num IN ('0014_protocol_activation', '0015_organization_foundation', '0016_organization_operations', '0017_invitation_rate_limits', '0018_invitation_integrity')"
TERMINAL_CHECK = (
    "(state='pending' AND accepted_at IS NULL AND cancelled_at IS NULL) OR "
    "(state='accepted' AND accepted_at IS NOT NULL AND cancelled_at IS NULL) OR "
    "(state='cancelled' AND accepted_at IS NULL AND cancelled_at IS NOT NULL) OR "
    "(state='expired' AND accepted_at IS NULL AND cancelled_at IS NULL)"
)


def _update_protocol_guard(bind, expected: str, replacement: str) -> None:
    function = bind.execute(
        sa.text(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid=p.pronamespace "
            "WHERE n.nspname=current_schema() "
            "AND p.proname='guard_security_protocol_activation' AND p.pronargs=0"
        )
    ).scalar_one_or_none()
    if function is None or expected not in function:
        raise RuntimeError("Refusing migration: protocol revision guard is unsupported")
    bind.exec_driver_sql(function.replace(expected, replacement, 1))


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("SET LOCAL lock_timeout='5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout='60s'"))
    bind.execute(
        sa.text(
            "LOCK TABLE organization_invitations, security_protocol_state IN ACCESS EXCLUSIVE MODE"
        )
    )
    if (
        bind.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
        != "0017_invitation_rate_limits"
    ):
        raise RuntimeError("Refusing invitation integrity migration at unsupported revision")
    _update_protocol_guard(bind, OLD_REVISIONS, NEW_REVISIONS)
    op.create_check_constraint(
        "ck_organization_invitations_terminal_time",
        "organization_invitations",
        TERMINAL_CHECK,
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
        sa.text("SELECT EXISTS (SELECT 1 FROM organization_invitations)")
    ).scalar_one()
    if history:
        raise RuntimeError("Refusing invitation integrity downgrade with meaningful history")
    _update_protocol_guard(bind, NEW_REVISIONS, OLD_REVISIONS)
    op.drop_constraint(
        "ck_organization_invitations_terminal_time",
        "organization_invitations",
        type_="check",
    )
