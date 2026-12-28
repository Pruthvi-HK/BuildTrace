"""Persist typed, deduplicated deadline notification occurrences."""

import sqlalchemy as sa

from alembic import op

revision = "0026_deadline_reminders"
down_revision = "0025_notification_fanout_retry"
branch_labels = None
depends_on = None

OLD = "'0025_notification_fanout_retry')"
NEW = "'0025_notification_fanout_retry', '0026_deadline_reminders')"
LEGACY_CHECK = (
    "num_nonnulls(activity_id, membership_source_id, organization_source_id, "
    "submission_id, review_id, comment_id, milestone_transition_id) = 1 AND "
    "((kind = 'project_member_added' AND membership_source_id IS NOT NULL) OR "
    "(kind = 'project_role_changed' AND membership_source_id IS NOT NULL) OR "
    "(kind = 'organization_member_added' AND organization_source_id IS NOT NULL) "
    "OR (kind = 'organization_role_changed' AND organization_source_id IS NOT "
    "NULL) OR (kind = 'evidence_submitted' AND submission_id IS NOT NULL) OR "
    "(kind = 'evidence_approved' AND review_id IS NOT NULL) OR (kind = "
    "'evidence_rejected' AND review_id IS NOT NULL) OR (kind = "
    "'evidence_changes_requested' AND review_id IS NOT NULL) OR (kind = "
    "'comment_mentioned' AND comment_id IS NOT NULL) OR (kind = "
    "'watched_task_status' AND activity_id IS NOT NULL) OR (kind = "
    "'milestone_completed' AND milestone_transition_id IS NOT NULL) OR (kind = "
    "'task_assigned' AND activity_id IS NOT NULL)) AND ((organization_source_id "
    "IS NULL AND project_id IS NOT NULL AND organization_id IS NULL) OR "
    "(organization_source_id IS NOT NULL AND organization_id IS NOT NULL AND "
    "project_id IS NULL)) AND ((task_id IS NOT NULL) = (activity_id IS NOT NULL "
    "OR comment_id IS NOT NULL)) AND (kind = 'task_assigned' OR (actor_user_id "
    "IS NOT NULL AND occurred_at IS NOT NULL))"
)
DEADLINE_CHECK = (
    "((num_nonnulls(activity_id, membership_source_id, organization_source_id, "
    "submission_id, review_id, comment_id, milestone_transition_id) = 1 AND "
    "((kind = 'project_member_added' AND membership_source_id IS NOT NULL) OR "
    "(kind = 'project_role_changed' AND membership_source_id IS NOT NULL) OR "
    "(kind = 'organization_member_added' AND organization_source_id IS NOT NULL) "
    "OR (kind = 'organization_role_changed' AND organization_source_id IS NOT "
    "NULL) OR (kind = 'evidence_submitted' AND submission_id IS NOT NULL) OR "
    "(kind = 'evidence_approved' AND review_id IS NOT NULL) OR (kind = "
    "'evidence_rejected' AND review_id IS NOT NULL) OR (kind = "
    "'evidence_changes_requested' AND review_id IS NOT NULL) OR (kind = "
    "'comment_mentioned' AND comment_id IS NOT NULL) OR (kind = "
    "'watched_task_status' AND activity_id IS NOT NULL) OR (kind = "
    "'milestone_completed' AND milestone_transition_id IS NOT NULL) OR (kind = "
    "'task_assigned' AND activity_id IS NOT NULL)) AND ((organization_source_id "
    "IS NULL AND project_id IS NOT NULL AND organization_id IS NULL) OR "
    "(organization_source_id IS NOT NULL AND organization_id IS NOT NULL AND "
    "project_id IS NULL)) AND ((task_id IS NOT NULL) = (activity_id IS NOT NULL "
    "OR comment_id IS NOT NULL)) AND (kind = 'task_assigned' OR (actor_user_id "
    "IS NOT NULL AND occurred_at IS NOT NULL))) AND deadline_on IS NULL AND "
    "deadline_milestone_id IS NULL AND deadline_assignee_id IS NULL) OR "
    "(num_nonnulls(activity_id, membership_source_id, organization_source_id, "
    "submission_id, review_id, comment_id, milestone_transition_id) = 0 AND "
    "project_id IS NOT NULL AND organization_id IS NULL AND actor_user_id IS "
    "NULL AND occurred_at IS NOT NULL AND deadline_on IS NOT NULL AND ((kind IN "
    "('task_due_soon', 'task_overdue', 'task_escalated') AND task_id IS NOT NULL "
    "AND deadline_milestone_id IS NULL AND deadline_assignee_id IS NOT NULL) OR "
    "(kind IN ('milestone_due_soon', 'milestone_overdue', 'milestone_escalated') "
    "AND task_id IS NULL AND deadline_milestone_id IS NOT NULL AND "
    "deadline_assignee_id IS NULL)))"
)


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
    op.add_column("notification_events", sa.Column("deadline_on", sa.Date()))
    op.add_column("notification_events", sa.Column("deadline_milestone_id", sa.Uuid()))
    op.add_column("notification_events", sa.Column("deadline_assignee_id", sa.Uuid()))
    op.create_foreign_key(
        "fk_notice_deadline_milestone",
        "notification_events",
        "milestones",
        ["deadline_milestone_id", "project_id"],
        ["id", "project_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_deadline_assignee",
        "notification_events",
        "users",
        ["deadline_assignee_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_notice_task_deadline",
        "notification_events",
        ["kind", "task_id", "deadline_on", "deadline_assignee_id"],
    )
    op.create_unique_constraint(
        "uq_notice_milestone_deadline",
        "notification_events",
        ["kind", "deadline_milestone_id", "deadline_on"],
    )
    op.drop_constraint("ck_notification_event_kind", "notification_events", type_="check")
    op.create_check_constraint("ck_notification_event_kind", "notification_events", DEADLINE_CHECK)
    for table, column, predicate in (
        ("tasks", "due_date", "status <> 'completed'"),
        ("milestones", "target_date", "status <> 'completed' AND archived_at IS NULL"),
    ):
        op.create_index(
            f"ix_{table}_reminder_candidates",
            table,
            [column, "id"],
            postgresql_where=sa.text(f"{column} IS NOT NULL AND {predicate}"),
        )


def downgrade():
    bind = _guard(NEW, OLD)
    bind.exec_driver_sql("LOCK TABLE notification_events IN ACCESS EXCLUSIVE MODE")
    if bind.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM notification_events WHERE deadline_on IS NOT NULL)"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with deadline notification history")
    op.drop_index("ix_milestones_reminder_candidates", table_name="milestones")
    op.drop_index("ix_tasks_reminder_candidates", table_name="tasks")
    op.drop_constraint("ck_notification_event_kind", "notification_events", type_="check")
    op.create_check_constraint("ck_notification_event_kind", "notification_events", LEGACY_CHECK)
    for name, kind in (
        ("uq_notice_task_deadline", "unique"),
        ("uq_notice_milestone_deadline", "unique"),
        ("fk_notice_deadline_milestone", "foreignkey"),
        ("fk_notice_deadline_assignee", "foreignkey"),
    ):
        op.drop_constraint(name, "notification_events", type_=kind)
    for column in ("deadline_assignee_id", "deadline_milestone_id", "deadline_on"):
        op.drop_column("notification_events", column)
