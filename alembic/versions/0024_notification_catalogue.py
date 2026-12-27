"""Generalize notification event sources and recipient identities."""

import sqlalchemy as sa

from alembic import op

revision = "0024_notification_catalogue"
down_revision = "0023_milestone_status_history"
branch_labels = None
depends_on = None

OLD_GUARD = "'0023_milestone_status_history')"
NEW_GUARD = "'0023_milestone_status_history', '0024_notification_catalogue')"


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
    op.create_unique_constraint(
        "uq_org_notice_source_scope", "organization_membership_episodes", ["organization_id", "id"]
    )
    op.create_unique_constraint(
        "uq_evidence_notice_review_scope", "evidence_reviews", ["project_id", "id"]
    )
    op.drop_constraint("ck_notification_event_kind", "notification_events", type_="check")
    for name in ("project_id", "task_id", "activity_id"):
        op.alter_column("notification_events", name, nullable=True)
    op.add_column("notification_events", sa.Column("organization_id", sa.Uuid()))
    op.add_column("notification_events", sa.Column("actor_user_id", sa.Uuid()))
    op.create_foreign_key(
        "fk_notice_actor",
        "notification_events",
        "users",
        ["actor_user_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.add_column("notification_events", sa.Column("occurred_at", sa.DateTime(timezone=True)))
    op.add_column(
        "notification_events",
        sa.Column("fanout_pending", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column("notification_events", sa.Column("fanout_cursor", sa.Uuid()))
    op.create_index("ix_notice_fanout", "notification_events", ["fanout_pending", "id"])
    op.create_unique_constraint(
        "uq_notice_org_event", "notification_events", ["organization_id", "id"]
    )
    op.add_column("notification_events", sa.Column("membership_source_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_membership_source_id",
        "notification_events",
        ["kind", "membership_source_id"],
    )
    op.add_column("notification_events", sa.Column("organization_source_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_organization_source_id",
        "notification_events",
        ["kind", "organization_source_id"],
    )
    op.add_column("notification_events", sa.Column("submission_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_submission_id", "notification_events", ["kind", "submission_id"]
    )
    op.add_column("notification_events", sa.Column("review_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_review_id", "notification_events", ["kind", "review_id"]
    )
    op.add_column("notification_events", sa.Column("comment_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_comment_id", "notification_events", ["kind", "comment_id"]
    )
    op.add_column("notification_events", sa.Column("milestone_transition_id", sa.Uuid()))
    op.create_unique_constraint(
        "uq_notice_src_milestone_transition_id",
        "notification_events",
        ["kind", "milestone_transition_id"],
    )
    op.create_foreign_key(
        "fk_notice_src_membership_source_id",
        "notification_events",
        "memberships",
        ["project_id", "membership_source_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_src_organization_source_id",
        "notification_events",
        "organization_membership_episodes",
        ["organization_id", "organization_source_id"],
        ["organization_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_src_submission_id",
        "notification_events",
        "evidence_submissions",
        ["project_id", "submission_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_src_review_id",
        "notification_events",
        "evidence_reviews",
        ["project_id", "review_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_src_comment_id",
        "notification_events",
        "task_comments",
        ["comment_id", "task_id", "project_id"],
        ["id", "task_id", "project_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_notice_src_milestone_transition_id",
        "notification_events",
        "milestone_status_transitions",
        ["project_id", "milestone_transition_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_notice_kind_activity", "notification_events", ["kind", "activity_id"]
    )
    op.drop_constraint("notification_events_activity_id_key", "notification_events", type_="unique")
    op.create_check_constraint(
        "ck_notification_event_kind",
        "notification_events",
        "num_nonnulls(activity_id, membership_source_id, organization_source_id, "
        "submission_id, review_id, comment_id, milestone_transition_id) = 1 AND ((kind = "
        "'project_member_added' AND membership_source_id IS NOT NULL) OR (kind = "
        "'project_role_changed' AND membership_source_id IS NOT NULL) OR (kind = "
        "'organization_member_added' AND organization_source_id IS NOT NULL) OR (kind = "
        "'organization_role_changed' AND organization_source_id IS NOT NULL) OR (kind = "
        "'evidence_submitted' AND submission_id IS NOT NULL) OR (kind = 'evidence_approved' "
        "AND review_id IS NOT NULL) OR (kind = 'evidence_rejected' AND review_id IS NOT "
        "NULL) OR (kind = 'evidence_changes_requested' AND review_id IS NOT NULL) OR (kind "
        "= 'comment_mentioned' AND comment_id IS NOT NULL) OR (kind = 'watched_task_status' "
        "AND activity_id IS NOT NULL) OR (kind = 'milestone_completed' AND "
        "milestone_transition_id IS NOT NULL) OR (kind = 'task_assigned' AND activity_id IS "
        "NOT NULL)) AND ((organization_source_id IS NULL AND project_id IS NOT NULL AND "
        "organization_id IS NULL) OR (organization_source_id IS NOT NULL AND "
        "organization_id IS NOT NULL AND project_id IS NULL)) AND ((task_id IS NOT NULL) = "
        "(activity_id IS NOT NULL OR comment_id IS NOT NULL)) AND (kind = 'task_assigned' "
        "OR (actor_user_id IS NOT NULL AND occurred_at IS NOT NULL))",
    )
    op.drop_constraint("notification_jobs_pkey", "notification_jobs", type_="primary")
    op.create_primary_key("notification_jobs_pkey", "notification_jobs", ["event_id", "user_id"])
    for table in ("notification_jobs", "recipient_notifications"):
        for name in ("project_id", "membership_id"):
            op.alter_column(table, name, nullable=True)
        op.add_column(table, sa.Column("organization_id", sa.Uuid()))
        op.add_column(table, sa.Column("organization_episode_id", sa.Uuid()))
        op.add_column(table, sa.Column("organization_generation", sa.BigInteger()))
        op.add_column(table, sa.Column("organization_epoch", sa.BigInteger()))
        op.create_foreign_key(
            f"fk_{table}_org_episode",
            table,
            "organization_membership_episodes",
            ["organization_id", "organization_episode_id", "user_id", "organization_generation"],
            ["organization_id", "id", "user_id", "generation"],
            ondelete="RESTRICT",
        )
        op.create_foreign_key(
            f"fk_{table}_org_event",
            table,
            "notification_events",
            ["organization_id", "event_id"],
            ["organization_id", "id"],
            ondelete="RESTRICT",
        )
        op.create_check_constraint(
            f"ck_{table}_scope",
            table,
            "(project_id IS NOT NULL AND membership_id IS NOT NULL AND organization_id IS NULL "
            "AND organization_epoch IS NULL AND organization_episode_id IS NULL AND "
            "organization_generation IS NULL) OR (project_id IS NULL AND membership_id IS NULL "
            "AND organization_id IS NOT NULL AND organization_epoch IS NOT NULL AND "
            "organization_epoch > 0 AND organization_episode_id IS NOT NULL AND "
            "organization_generation IS NOT NULL)",
        )
    op.create_unique_constraint(
        "uq_notice_org_recipient",
        "recipient_notifications",
        ["event_id", "organization_episode_id"],
    )


def downgrade():
    bind = _guard(NEW_GUARD, OLD_GUARD)
    bind.exec_driver_sql(
        "LOCK TABLE notification_events, notification_jobs, recipient_notifications "
        "IN ACCESS EXCLUSIVE MODE"
    )
    if bind.exec_driver_sql("""
        SELECT EXISTS (SELECT 1 FROM notification_events WHERE kind <> 'task_assigned')
            OR EXISTS (SELECT 1 FROM notification_jobs GROUP BY event_id HAVING count(*) > 1)
    """).scalar_one():
        raise RuntimeError("Refusing downgrade with catalogue notification history")
    op.drop_constraint("uq_notice_org_recipient", "recipient_notifications", type_="unique")
    for table in ("notification_jobs", "recipient_notifications"):
        op.drop_constraint(f"ck_{table}_scope", table, type_="check")
        op.drop_constraint(f"fk_{table}_org_episode", table, type_="foreignkey")
        op.drop_constraint(f"fk_{table}_org_event", table, type_="foreignkey")
        for name in (
            "organization_id",
            "organization_episode_id",
            "organization_generation",
            "organization_epoch",
        ):
            op.drop_column(table, name)
        for name in ("project_id", "membership_id"):
            op.alter_column(table, name, nullable=False)
    op.drop_constraint("notification_jobs_pkey", "notification_jobs", type_="primary")
    op.create_primary_key("notification_jobs_pkey", "notification_jobs", ["event_id"])
    op.drop_constraint("ck_notification_event_kind", "notification_events", type_="check")
    for name in (
        "membership_source_id",
        "organization_source_id",
        "submission_id",
        "review_id",
        "comment_id",
        "milestone_transition_id",
    ):
        op.drop_constraint(f"fk_notice_src_{name}", "notification_events", type_="foreignkey")
        op.drop_constraint(f"uq_notice_src_{name}", "notification_events", type_="unique")
        op.drop_column("notification_events", name)
    op.drop_constraint("uq_notice_org_event", "notification_events", type_="unique")
    op.drop_constraint("uq_notice_kind_activity", "notification_events", type_="unique")
    op.drop_constraint("fk_notice_actor", "notification_events", type_="foreignkey")
    op.drop_index("ix_notice_fanout", table_name="notification_events")
    for name in (
        "organization_id",
        "actor_user_id",
        "occurred_at",
        "fanout_pending",
        "fanout_cursor",
    ):
        op.drop_column("notification_events", name)
    for name in ("project_id", "task_id", "activity_id"):
        op.alter_column("notification_events", name, nullable=False)
    op.create_unique_constraint(
        "notification_events_activity_id_key", "notification_events", ["activity_id"]
    )
    op.create_check_constraint(
        "ck_notification_event_kind", "notification_events", "kind = 'task_assigned'"
    )
    op.drop_constraint("uq_evidence_notice_review_scope", "evidence_reviews", type_="unique")
    op.drop_constraint(
        "uq_org_notice_source_scope", "organization_membership_episodes", type_="unique"
    )
