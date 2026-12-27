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

OLD = "0020_task_collaboration"
NEW = "0021_reporting_notifications"
TABLES = {"notification_events", "recipient_notifications"}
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
        "test_personal_candidate_limit_and_reporting_plans",
    )
]


DASHBOARD_BROWSER = "tests/stage72_dashboard_browser.py::test_live_dashboards"


def main():
    stage, directory, original, guard_path, runner, validator, *requested = sys.argv[1:]
    selected = requested or NODES
    if len(set(selected)) != len(selected) or not set(selected).issubset(
        NODES + DASHBOARD_NODES + DASHBOARD_CLOSURE + [DASHBOARD_BROWSER]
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
            for table in TABLES
            if conn.execute(
                text("SELECT to_regclass(:name) IS NOT NULL"), {"name": "public." + table}
            ).scalar_one()
        }
        require(
            visible == (TABLES if result["revision"] == NEW else set()),
            "Notification tables disagree with revision",
        )
        result["notification_counts"] = {
            table: conn.exec_driver_sql(f'SELECT count(*) FROM public."{table}"').scalar_one()
            for table in sorted(visible)
        }
        require(not any(result["notification_counts"].values()), "Unexpected notification residue")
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
