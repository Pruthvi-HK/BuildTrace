"""Persist bounded notification projection jobs."""

import sqlalchemy as sa

from alembic import op

revision = "0022_notification_jobs"
down_revision = "0021_reporting_notifications"
branch_labels = None
depends_on = None

OLD_GUARD = "'0021_reporting_notifications')"
NEW_GUARD = "'0021_reporting_notifications', '0022_notification_jobs')"


def _guard(old, new):
    bind = op.get_bind()
    bind.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
    bind.exec_driver_sql(
        "LOCK TABLE platform_security_governance, security_protocol_state IN ACCESS EXCLUSIVE MODE"
    )
    definition = bind.exec_driver_sql("""
        SELECT pg_get_functiondef(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = current_schema()
          AND p.proname = 'guard_security_protocol_activation' AND p.pronargs = 0
    """).scalar_one()
    if definition.count(old) != 1:
        raise RuntimeError("Unexpected security protocol revision guard")
    bind.exec_driver_sql(definition.replace(old, new, 1))
    return bind


def upgrade():
    _guard(OLD_GUARD, NEW_GUARD)
    op.create_table(
        "notification_jobs",
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id", "event_id"],
            ["notification_events.project_id", "notification_events.id"],
            name="fk_notification_job_event",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_notification_job_membership",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_notification_job_attempts"),
        sa.CheckConstraint(
            "state IN ('pending', 'projected', 'suppressed', 'failed') "
            "AND ((attempts = 5) = (state = 'failed'))",
            name="ck_notification_job_state",
        ),
    )
    op.create_index(
        "ix_notification_job_due", "notification_jobs", ["state", "next_attempt_at", "event_id"]
    )


def downgrade():
    bind = _guard(NEW_GUARD, OLD_GUARD)
    bind.exec_driver_sql("LOCK TABLE notification_jobs IN ACCESS EXCLUSIVE MODE")
    if bind.exec_driver_sql("SELECT EXISTS (SELECT 1 FROM notification_jobs)").scalar_one():
        raise RuntimeError("Refusing downgrade with notification jobs")
    op.drop_table("notification_jobs")
