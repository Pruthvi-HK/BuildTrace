"""Launch only Stage 7.1 checks using the SHA-pinned Stage 5B guard definitions."""

import hashlib
import json
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from alembic import command

OLD = "0030_github_development"
NEW = "0031_invitation_outbox"
TABLES = {"notification_events", "recipient_notifications"}
JOB_TABLES = TABLES | {"notification_jobs"}
CATALOGUE_TABLES = JOB_TABLES | {"milestone_status_transitions"}
PREFIX = "tests/test_stage7_reporting_notifications.py::"
NODES = [
    PREFIX + name
    for name in (
        "test_summary_scope_and_archive[None]",
        "test_summary_scope_and_archive[academic]",
        "test_summary_scope_and_archive[corporate]",
        "test_summary_employee_visibility_and_empty_scope",
        "test_summary_suspended_organization",
        "test_organization_admin_requires_explicit_current_project_episode",
        "test_rolled_back_task_leaves_no_notification",
        "test_assignment_rollback_deduplication_and_inbox_ownership",
        "test_reporting_migration_round_trip",
        "test_reporting_downgrade_refuses_notification_history",
    )
]


# Head-sensitive regressions whose expected revision changed in this phase.
NODES += [
    "tests/test_stage3_models.py::test_connected_alembic_metadata_and_upgrade_revision",
    "tests/test_stage3_models.py::test_migration_upgrade_and_downgrade_in_isolated_test_schema",
    "tests/test_stage4_evidence.py::test_evidence_migration_upgrade_downgrade_and_data_guard",
    "tests/test_stage5_review_models.py::test_evidence_review_migration_upgrade_and_downgrade",
    "tests/test_stage5_review_models.py::test_migration_concurrency_setup_failure_cleans_all_acquired_resources",
    "tests/test_stage5_review_models.py::test_review_downgrade_locks_project_before_review_table",
    "tests/test_stage5a_emergency_migrations.py::test_emergency_security_upgrade_is_additive_and_keeps_protocol_prepared",
]


DASHBOARD_NODES = [
    "tests/test_stage7_dashboards.py::" + name
    for name in (
        "test_dashboard_project_scope_and_deadlines[None]",
        "test_dashboard_project_scope_and_deadlines[corporate]",
        "test_dashboard_organization_admin_has_no_implicit_project_access",
        "test_dashboard_bounds_and_current_membership",
    )
]


DASHBOARD_CLOSURE = [
    "tests/test_stage7_dashboard_closure.py::" + name
    for name in (
        "test_dashboard_waits_for_committed_authorization_change[remove]",
        "test_dashboard_waits_for_committed_authorization_change[demote]",
        "test_dashboard_waits_for_committed_authorization_change[offboard]",
        "test_dashboard_waits_for_committed_authorization_change[personal-remove]",
        "test_dashboard_waits_for_committed_authorization_change[personal-offboard]",
        "test_personal_project_batch_locks_in_uuid_order",
        "test_personal_dashboard_waits_for_committed_account_deactivation",
        "test_personal_candidate_limit_and_reporting_plans",
    )
]


NOTIFICATION_NODES = [
    "tests/test_stage94_operations.py::test_worker_profile_and_queue_metrics",
    "tests/test_stage93_invitation_delivery.py::test_expired_invitation_clears_payload_without_sending",
    "tests/test_stage93_invitation_migration.py::"
    "test_invitation_outbox_migration_preserves_populated_invitation",
    "tests/test_stage93_invitation_migration.py::"
    "test_complete_smtp_configuration_does_not_enable_prepared_issuance",
    "tests/test_stage93_production_grants.py::test_positive_api_grants",
    "tests/test_stage93_production_grants.py::test_positive_invitation_worker_grants",
    "tests/test_stage93_production_grants.py::test_positive_account_delivery_worker_grants",
    "tests/test_stage93_production_grants.py::test_restricted_worker_profile_boundaries",
    "tests/test_stage93_production_grants.py::test_restricted_cleanup_workers",
    "tests/test_stage93_production_grants.py::test_restricted_notification_workers",
    "tests/test_stage93_production_grants.py::test_restricted_github_workers",
    "tests/test_stage5a_security_operators.py::"
    "test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[restricted_delivery]",
    "tests/test_stage5a_security_operators.py::"
    "test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[restricted_exhaustion]",
    "tests/test_stage5a_security_operators.py::"
    "test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[expiry_wait]",
    "tests/test_stage5a_security_operators.py::"
    "test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[identity_replayed_case]",
    "tests/test_stage93_invitation_delivery.py::test_durable_invitation_delivery_and_acceptance",
    "tests/test_stage93_invitation_delivery.py::test_invitation_replacement_cancellation_and_exhaustion",
    "tests/test_stage93_invitation_delivery.py::test_stale_invitation_worker_cannot_finalize",
    "tests/test_stage93_production_boundary.py::test_runtime_database_role_gate",
    "tests/test_stage5a_protocol_activation_migrations.py::test_restricted_activation_roles_reject_ordinary_sql_and_bare_executor_transition",
    "tests/test_stage5a_protocol_activation.py::test_unconfigured_readiness_fails_closed_and_scanner_can_only_be_unavailable",
    "tests/test_stage5a_recovery.py::test_v2_registration_fails_closed_when_production_delivery_is_unconfigured",
    "tests/test_stage5a_recovery.py::test_test_delivery_worker_leases_sends_and_clears_ciphertext",
    "tests/test_stage5a_recovery.py::test_stale_delivery_worker_cannot_finalize_reclaimed_lease",
    "tests/test_stage5a_recovery.py::test_delivery_terminal_failure_revokes_only_its_token",
    "tests/test_stage4_api.py::test_production_attachment_without_operational_scanner_fails_closed",
    "tests/test_stage4_api.py::test_production_accepts_attachment_only_after_configured_scanner_approves",
    "tests/test_stage92_github_scale.py::test_github_activity_scale",
    *(
        f"tests/test_stage86_github_acceptance.py::test_development_authorization_across_workflows[{mode}]"
        for mode in ("academic", "corporate")
    ),
    "tests/test_stage84_github_development.py::test_role_change_during_provider_verification",
    "tests/test_stage84_github_development.py::test_owned_identity_conflict_rename_and_revocation",
    "tests/test_stage84_github_development.py::test_link_history_isolation_and_register",
    "tests/test_stage84_github_development.py::test_migration_preserves_connection_and_blocks_history_loss",
    "tests/test_stage84_github_development.py::test_concurrent_links_and_provider_revocation",
    "tests/test_stage84_github_development.py::test_identity_expiry_and_callback_revocation",
    "tests/test_stage83_github_webhooks.py::test_durable_fanout_dedup_and_reconciliation",
    "tests/test_stage83_github_webhooks.py::test_concurrent_delivery_and_lifecycle_fencing",
    "tests/test_stage83_github_webhooks.py::test_retry_and_atomic_failure",
    "tests/test_stage83_github_webhooks.py::test_observation_reads_lifecycle_and_plans",
    "tests/test_stage83_github_webhooks.py::test_migration_preserves_sync_and_blocks_loss",
    "tests/test_stage82_github_workflow.py::test_connection_and_sync",
    "tests/test_stage82_github_workflow.py::test_callback_binding_and_revocation",
    "tests/test_stage82_github_workflow.py::test_worker_leases",
    "tests/test_stage82_github_workflow.py::test_additive_migration",
    "tests/test_stage82_github_workflow.py::test_retry_policy_and_query_plans",
    "tests/test_stage82_github_workflow.py::test_expired_attempt_and_cancellation",
    "tests/test_stage81_github_foundation.py::test_capability[independent]",
    "tests/test_stage81_github_foundation.py::test_capability[corporate]",
    "tests/test_stage81_github_foundation.py::test_connection_integrity",
    "tests/test_stage81_github_foundation.py::test_migration_round_trip",
    "tests/test_stage76_integration.py::test_stage7_integrated_authorization[academic]",
    "tests/test_stage76_integration.py::test_stage7_integrated_authorization[corporate]",
    "tests/test_stage75_reports.py::test_personal_and_organization_report_scopes",
    "tests/test_stage75_reports.py::test_report_limits_are_exact_and_preview_order_is_stable",
    "tests/test_stage75_reports.py::test_export_revalidates_episode_after_render",
    "tests/test_stage75_reports.py::test_project_report_preview_export_and_isolation",
    "tests/test_stage74_reminder_history.py::test_reminder_reassignment_account_and_milestone_suppression",
    "tests/test_stage74_reminder_history.py::test_reminder_downgrade_refuses_occurrence_history",
    "tests/test_stage74_reminder_access.py::test_deadline_organization_and_episode_revocation",
    "tests/test_stage74_reminders.py::test_reminder_staleness_rollback_and_plan",
    "tests/test_stage74_reminders.py::test_deadline_windows_and_delivery",
    "tests/test_stage74_reminders.py::test_deadline_batches_are_bounded_and_serialized",
    "tests/test_stage5a_organization_operations.py::test_pending_claim_mandatory_audit_failure_rolls_back_claim_atomically",
    "tests/test_stage5a_organization_operations.py::test_pre_registration_invitation_claim_resets_existing_pending_account",
    "tests/test_stage5a_organization_operations.py::test_role_change_preserves_generation_and_owner_transfer_is_atomic",
    "tests/test_stage73_complete_catalogue.py::test_catalogue_fanout_retries_with_transactional_cursor",
    "tests/test_stage73_catalogue_migration.py::test_catalogue_migration_preserves_assignment_state",
    "tests/test_stage73_complete_catalogue.py::test_catalogue_project_lifecycle[approved]",
    "tests/test_stage73_complete_catalogue.py::test_catalogue_project_lifecycle[rejected]",
    "tests/test_stage73_complete_catalogue.py::test_catalogue_project_lifecycle[changes_requested]",
    "tests/test_stage73_complete_catalogue.py::test_catalogue_organization_recipient_without_project_membership",
    "tests/test_stage3_api.py::test_task_status_graph_completion_milestone_reopen_and_archived_project",
    "tests/test_stage73_catalogue_preservation.py::test_history_migration_preserves_populated_assignment_tables",
    "tests/test_stage73_catalogue_history.py::test_milestone_transition_history_is_attributed_and_immutable",
    "tests/test_stage73_catalogue_history.py::test_milestone_history_empty_downgrade",
    "tests/test_stage73_notifications.py::test_notification_inbox_assignment_routes",
    "tests/test_stage73_notifications.py::test_assignment_failure_rolls_back_task_and_inbox",
    "tests/test_stage73_notifications.py::test_notification_worker_retries_and_rolls_back_recipient",
    "tests/test_stage73_notifications.py::test_notification_worker_suppresses_revoked_assignment",
    "tests/test_stage73_notifications.py::test_notification_workers_project_once",
    "tests/test_stage73_notifications.py::test_notification_migration_empty_round_trip",
    "tests/test_stage73_notifications.py::test_collaboration_assignment_routes_enqueue",
    "tests/test_stage73_notification_plans.py::test_notification_query_shape",
]


STAGE7_BROWSER = [
    "tests/stage76_integrated_browser.py::test_stage7_integrated_browser[academic]",
    "tests/stage76_integrated_browser.py::test_stage7_integrated_browser[corporate]",
]
REPORTS_BROWSER = "tests/stage75_reports_browser.py::test_live_project_reports"
REMINDERS_BROWSER = "tests/stage74_reminders_browser.py::test_live_deadline_reminders"
CATALOGUE_BROWSER = "tests/stage73_catalogue_browser.py::test_live_notification_catalogue"
NOTIFICATION_BROWSER = "tests/stage73_notifications_browser.py::test_live_notifications"
DASHBOARD_BROWSER = "tests/stage72_dashboard_browser.py::test_live_dashboards"


def main():
    stage, directory, original, guard_path, runner, validator, *requested = sys.argv[1:]
    selected = requested or NODES
    if len(set(selected)) != len(selected) or not set(selected).issubset(
        NODES
        + DASHBOARD_NODES
        + DASHBOARD_CLOSURE
        + NOTIFICATION_NODES
        + STAGE7_BROWSER
        + [
            "tests/stage85_github_browser.py::test_live_github_development",
            "tests/stage85_github_browser.py::test_live_github_zoom",
            "tests/stage85_github_browser.py::test_live_github_integrated_academic",
            "tests/stage85_github_browser.py::test_live_github_integrated_corporate",
            DASHBOARD_BROWSER,
            NOTIFICATION_BROWSER,
            CATALOGUE_BROWSER,
            REMINDERS_BROWSER,
            REPORTS_BROWSER,
        ]
    ):
        raise RuntimeError("Unexpected focused selection")
    evidence, repo, guard = map(Path, (directory, original, guard_path))
    raw = guard.read_bytes()
    if hashlib.sha256(raw).hexdigest().upper() != (
        "BE4ACBE1059746DAE8090753CAE88E7F5A797D372DCA414172C23AC70E3645D8"
    ):
        raise RuntimeError("Unexpected guard fingerprint")
    source = raw.decode("utf-8-sig")
    start = source.index("import json")
    end = source.index("gate, stage, directory, original, runner_path, validator_path")
    definitions = (
        source[start:end]
        .replace(
            "COLLABORATION_TABLES if revision == NEW",
            "COLLABORATION_TABLES if revision in {OLD, NEW}",
        )
        .replace("if revision == NEW:", "if revision in {OLD, NEW}:")
    )
    scope = {}
    exec(compile(definitions, str(guard), "exec"), scope)
    scope.update(
        OLD=OLD,
        NEW=NEW,
        gate="Phase7",
        stage=stage,
        evidence=evidence,
        repo=repo,
        root_evidence=evidence,
        runner=Path(runner),
        validator=Path(validator),
        expected=selected,
        selection=selected,
    )
    require = scope["require"]
    save = scope["save"]
    require(stage in {"migration", "collection", "focused", "post"}, "Unexpected stage")

    def verify_source():
        manifest = json.loads((evidence / "manifest.json").read_text(encoding="utf-8-sig"))
        for name, sha in manifest.items():
            for base in (repo, Path.cwd()):
                require(
                    hashlib.sha256((base / name).read_bytes()).hexdigest().upper() == sha,
                    "Source mismatch: " + name,
                )
        scripts = ScriptDirectory.from_config(Config("alembic.ini"))
        require(
            scripts.get_heads() == [NEW] and scripts.get_revision(NEW).down_revision == OLD,
            "Unexpected Stage 7 migration chain",
        )

    def state(conn, allowed):
        result = scope["gate_a"](conn, allowed)
        scope["include_auxiliary_counts"](conn, result)
        visible = {
            table
            for table in CATALOGUE_TABLES
            if conn.execute(
                text("SELECT to_regclass(:name) IS NOT NULL"), {"name": "public." + table}
            ).scalar_one()
        }
        require(
            visible == CATALOGUE_TABLES,
            "Notification tables disagree with revision",
        )
        result["notification_counts"] = {
            table: conn.exec_driver_sql(f'SELECT count(*) FROM public."{table}"').scalar_one()
            for table in sorted(visible)
        }
        require(not any(result["notification_counts"].values()), "Unexpected notification residue")
        has_github_table = conn.exec_driver_sql(
            "SELECT to_regclass('public.github_repository_connections') IS NOT NULL"
        ).scalar_one()
        require(has_github_table, "GitHub table disagrees with revision")
        if has_github_table:
            result["github_connection_count"] = conn.exec_driver_sql(
                "SELECT count(*) FROM public.github_repository_connections"
            ).scalar_one()
            require(result["github_connection_count"] == 0, "Unexpected GitHub connection residue")
        for table in (
            "github_authorization_attempts",
            "github_imported_resources",
            "github_sync_jobs",
        ):
            exists = conn.execute(
                text("SELECT to_regclass(:name) IS NOT NULL"), {"name": "public." + table}
            ).scalar_one()
            require(exists, "Unexpected GitHub schema")
            if exists:
                count = conn.exec_driver_sql(f'SELECT count(*) FROM public."{table}"').scalar_one()
                require(count == 0, "Unexpected GitHub verification residue")
                result[table + "_count"] = count
        for table in ("github_webhook_deliveries", "github_webhook_targets"):
            exists = conn.execute(
                text("SELECT to_regclass(:name) IS NOT NULL"), {"name": "public." + table}
            ).scalar_one()
            require(exists, "Unexpected GitHub webhook schema")
            if exists:
                count = conn.exec_driver_sql(f'SELECT count(*) FROM public."{table}"').scalar_one()
                require(count == 0, "Unexpected GitHub webhook verification residue")
                result[table + "_count"] = count
        for table in (
            "github_contributors",
            "github_identity_attempts",
            "github_identity_mappings",
            "github_task_links",
        ):
            exists = conn.execute(
                text("SELECT to_regclass(:name) IS NOT NULL"), {"name": "public." + table}
            ).scalar_one()
            require(exists, "Unexpected GitHub development schema")
            if exists:
                count = conn.exec_driver_sql(f'SELECT count(*) FROM public."{table}"').scalar_one()
                require(count == 0, "Unexpected GitHub development verification residue")
                result[table + "_count"] = count
        invitation_outbox = conn.exec_driver_sql(
            "SELECT to_regclass('public.organization_invitation_outbox') IS NOT NULL"
        ).scalar_one()
        require(invitation_outbox == (result["revision"] == NEW), "Unexpected invitation schema")
        if invitation_outbox:
            count = conn.exec_driver_sql(
                "SELECT count(*) FROM public.organization_invitation_outbox"
            ).scalar_one()
            require(count == 0, "Unexpected invitation delivery residue")
            result["organization_invitation_outbox_count"] = count
        result["temporary_delivery_roles"] = conn.exec_driver_sql(
            "SELECT count(*) FROM pg_roles WHERE "
            "rolname ~ '^bt_(invitation_delivery|account_delivery|emergency_delivery|"
            "emergency_redemption|account_cleanup|organization_cleanup|notification|reminders|"
            "github_processing|evidence_recovery)_[0-9a-f]{20}$'"
        ).scalar_one()
        require(result["temporary_delivery_roles"] == 0, "Synthetic delivery roles remain")
        result["outbox_rls_enabled"] = conn.exec_driver_sql("""
            SELECT relrowsecurity FROM pg_class
            WHERE oid = 'public.security_email_outbox'::regclass
        """).scalar_one()
        require(not result["outbox_rls_enabled"], "Synthetic outbox RLS configuration remains")
        return result

    verify_source()
    engine = create_engine(
        scope["guarded_url"](),
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={"connect_timeout": 3},
    )
    try:
        with engine.begin() as conn:
            scope["configure_transaction"](conn, read_only=True)
            before = state(conn, {OLD, NEW} if stage == "migration" else {NEW})
            if before["revision"] == NEW:
                command.check(scope["alembic_config"](conn))
                require(state(conn, {NEW}) == before, "Schema check altered guarded state")
            save(stage + "-preflight.json", before)
        if stage == "migration" and before["revision"] == OLD:
            with engine.begin() as conn:
                scope["configure_transaction"](conn, read_only=False)
                require(state(conn, {OLD}) == before, "Guarded state changed before migration")
                command.upgrade(scope["alembic_config"](conn), NEW)
                save("after-migration.json", state(conn, {NEW}))
        if stage in {"collection", "focused"}:
            scope["execute"]()
        verify_source()
    except scope["GateFailure"] as error:
        print("Guard check failed:", error, file=sys.stderr)
        raise
    finally:
        engine.dispose()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Do not print an exception payload that may contain connection information.
        print("Stage 7.1 stopped:", type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None
