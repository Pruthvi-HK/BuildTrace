"""Bound failures of notification fan-out pages."""

import sqlalchemy as sa

from alembic import op

revision = "0025_notification_fanout_retry"
down_revision = "0024_notification_catalogue"
branch_labels = None
depends_on = None

OLD = "'0024_notification_catalogue')"
NEW = "'0024_notification_catalogue', '0025_notification_fanout_retry')"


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
    _guard(OLD, NEW)
    op.add_column(
        "notification_events",
        sa.Column(
            "fanout_attempts",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column("notification_events", sa.Column("fanout_next_at", sa.DateTime(timezone=True)))
    op.create_check_constraint(
        "ck_notification_fanout_attempts",
        "notification_events",
        "fanout_attempts BETWEEN 0 AND 5 AND (fanout_attempts < 5 OR NOT fanout_pending)",
    )


def downgrade():
    bind = _guard(NEW, OLD)
    bind.exec_driver_sql("LOCK TABLE notification_events IN ACCESS EXCLUSIVE MODE")
    if bind.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM notification_events WHERE fanout_attempts > 0)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with notification fan-out retry history")
    op.drop_constraint("ck_notification_fanout_attempts", "notification_events", type_="check")
    op.drop_column("notification_events", "fanout_next_at")
    op.drop_column("notification_events", "fanout_attempts")
