"""Add project-bound assignment notifications without backfilling history."""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0021_reporting_notifications"
down_revision = "0020_task_collaboration"
branch_labels = None
depends_on = None

OLD_GUARD = "'0019_project_tenant_integrity', '0020_task_collaboration')"
NEW_GUARD = (
    "'0019_project_tenant_integrity', '0020_task_collaboration', '0021_reporting_notifications')"
)


def _replace_protocol_guard(old, new):
    bind = op.get_bind()
    definition = bind.exec_driver_sql("""
        SELECT pg_get_functiondef(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = current_schema()
          AND p.proname = 'guard_security_protocol_activation' AND p.pronargs = 0
    """).scalar_one()
    if definition.count(old) != 1:
        raise RuntimeError("Unexpected security protocol revision guard")
    bind.exec_driver_sql(definition.replace(old, new, 1))


def _lock():
    bind = op.get_bind()
    bind.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
    bind.exec_driver_sql(
        "LOCK TABLE platform_security_governance, security_protocol_state, projects, "
        "memberships, tasks, task_activities IN ACCESS EXCLUSIVE MODE"
    )
    return bind


def upgrade():
    _lock()
    _replace_protocol_guard(OLD_GUARD, NEW_GUARD)
    op.create_unique_constraint("uq_task_activity_id_task", "task_activities", ["id", "task_id"])
    op.create_table(
        "notification_events",
        sa.Column("id", postgresql.UUID(), primary_key=True),
        sa.Column("project_id", postgresql.UUID(), nullable=False),
        sa.Column("task_id", postgresql.UUID(), nullable=False),
        sa.Column("activity_id", postgresql.UUID(), nullable=False, unique=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.UniqueConstraint("project_id", "id", name="uq_notification_event_project_id"),
        sa.ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            name="fk_notification_event_task",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["activity_id", "task_id"],
            ["task_activities.id", "task_activities.task_id"],
            name="fk_notification_event_activity",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("kind = 'task_assigned'", name="ck_notification_event_kind"),
    )
    op.create_table(
        "recipient_notifications",
        sa.Column("id", postgresql.UUID(), primary_key=True),
        sa.Column("project_id", postgresql.UUID(), nullable=False),
        sa.Column("event_id", postgresql.UUID(), nullable=False),
        sa.Column("membership_id", postgresql.UUID(), nullable=False),
        sa.Column("user_id", postgresql.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("event_id", "membership_id", name="uq_notification_recipient_episode"),
        sa.ForeignKeyConstraint(
            ["project_id", "event_id"],
            ["notification_events.project_id", "notification_events.id"],
            name="fk_notification_recipient_event",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "membership_id", "user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            name="fk_notification_recipient_membership",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "read_at IS NULL OR read_at >= created_at", name="ck_notification_read_at"
        ),
    )
    op.create_index(
        "ix_notification_recipient_order",
        "recipient_notifications",
        ["user_id", "project_id", "created_at", "id"],
    )


def downgrade():
    bind = _lock()
    bind.exec_driver_sql(
        "LOCK TABLE notification_events, recipient_notifications IN ACCESS EXCLUSIVE MODE"
    )
    if bind.exec_driver_sql("SELECT EXISTS (SELECT 1 FROM notification_events)").scalar_one():
        raise RuntimeError("Refusing downgrade with notification history")
    _replace_protocol_guard(NEW_GUARD, OLD_GUARD)
    op.drop_table("recipient_notifications")
    op.drop_table("notification_events")
    op.drop_constraint("uq_task_activity_id_task", "task_activities", type_="unique")
