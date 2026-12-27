"""Persist attributed milestone status changes without backfilling history."""

import sqlalchemy as sa

from alembic import op

revision = "0023_milestone_status_history"
down_revision = "0022_notification_jobs"
branch_labels = None
depends_on = None

OLD_GUARD = "'0022_notification_jobs')"
NEW_GUARD = "'0022_notification_jobs', '0023_milestone_status_history')"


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
        "milestone_status_transitions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("milestone_id", sa.Uuid(), nullable=False),
        sa.Column(
            "actor_user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("previous_status", sa.String(20), nullable=False),
        sa.Column("new_status", sa.String(20), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "id", name="uq_milestone_transition_project_id"),
        sa.ForeignKeyConstraint(
            ["milestone_id", "project_id"],
            ["milestones.id", "milestones.project_id"],
            name="fk_milestone_transition_milestone",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "previous_status IN ('planned', 'in_progress', 'completed') "
            "AND new_status IN ('planned', 'in_progress', 'completed') "
            "AND previous_status <> new_status",
            name="ck_milestone_transition_status",
        ),
    )
    op.create_index(
        "ix_milestone_transition_history",
        "milestone_status_transitions",
        ["project_id", "milestone_id", "occurred_at", "id"],
    )
    op.execute("""
        CREATE FUNCTION reject_milestone_transition_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Milestone transitions are append-only' USING ERRCODE = '23514';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER trg_milestone_transitions_immutable
        BEFORE UPDATE OR DELETE ON milestone_status_transitions
        FOR EACH ROW EXECUTE FUNCTION reject_milestone_transition_mutation()
    """)
    op.execute("""
        CREATE TRIGGER trg_milestone_transitions_no_truncate
        BEFORE TRUNCATE ON milestone_status_transitions
        FOR EACH STATEMENT EXECUTE FUNCTION reject_milestone_transition_mutation()
    """)


def downgrade():
    bind = _guard(NEW_GUARD, OLD_GUARD)
    bind.exec_driver_sql("LOCK TABLE milestone_status_transitions IN ACCESS EXCLUSIVE MODE")
    if bind.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM milestone_status_transitions)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with milestone transition history")
    op.drop_table("milestone_status_transitions")
    op.execute("DROP FUNCTION reject_milestone_transition_mutation()")
