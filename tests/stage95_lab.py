"""Run a synthetic capacity and restore drill on a disposable local Docker database."""

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "buildtrace_capacity"
RECOVERY = "buildtrace_recovery"
LABEL = "com.buildtrace.stage95"
HEAD = "0031_invitation_outbox"
VARCHAR_LITERAL = r"'(?:[^']|'')*'::character varying"
TEXT_ARRAY_CAST = re.compile(
    rf"(?:\(ARRAY\[({VARCHAR_LITERAL}(?:, {VARCHAR_LITERAL})*)\]\)"
    rf"|ARRAY\[({VARCHAR_LITERAL}(?:, {VARCHAR_LITERAL})*)\])::text\[\]"
)


def normalize_catalog_definition(definition: str) -> str:
    """Normalize only pg_dump's equivalent expansion of literal varchar array casts."""
    definition = re.sub(rf"({VARCHAR_LITERAL})::text(?![\w\[])", r"(\1)::text", definition)
    return TEXT_ARRAY_CAST.sub(
        lambda array: (
            "ARRAY["
            + ", ".join(
                f"({item.group()})::text"
                for item in re.finditer(VARCHAR_LITERAL, array[1] or array[2])
            )
            + "]"
        ),
        definition,
    )


def run(*command: str, timeout: int = 45, env=None) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env)
    if result.returncode:
        # Tool diagnostics may contain synthetic secrets or data.
        raise RuntimeError(f"{command[0]} {command[1]} exited {result.returncode}")
    return result.stdout.strip()


def local_docker() -> None:
    if os.getenv("DOCKER_HOST") or os.getenv("DOCKER_CONTEXT"):
        raise RuntimeError("Use the local Docker context without an override")
    endpoint = run("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith(("npipe://", "unix://")):
        raise RuntimeError("The lab requires a local Docker daemon")


def start_database(name: str, marker: str, password: str) -> str:
    output = run(
        "docker",
        "run",
        "--detach",
        "--pull=never",
        "--name",
        name,
        "--label",
        f"{LABEL}={marker}",
        "--cpus",
        "2",
        "--memory",
        "768m",
        "--pids-limit",
        "128",
        "--publish",
        "127.0.0.1::5432",
        "--env",
        "POSTGRES_PASSWORD",
        "--env",
        f"POSTGRES_DB={SOURCE}",
        "postgres:18",
        "-c",
        "max_connections=24",
        "-c",
        "shared_buffers=96MB",
        env=os.environ | {"POSTGRES_PASSWORD": password},
    )
    if not re.fullmatch(r"[0-9a-f]{64}", output):
        raise RuntimeError("Unexpected Docker container identity")
    return output


def verify_container(container: str, marker: str) -> None:
    label = run(
        "docker", "inspect", "--format", '{{ index .Config.Labels "' + LABEL + '" }}', container
    )
    if label != marker:
        raise RuntimeError("Refusing operation outside the synthetic lab")


def remove_database(container: str, marker: str) -> None:
    verify_container(container, marker)
    run("docker", "rm", "--force", "--volumes", container)


def database_outage(container: str, marker: str, engine) -> dict:
    from fastapi.testclient import TestClient

    from backend.app import main

    verify_container(container, marker)
    main.engine = engine
    engine.dispose()
    client = TestClient(main.app)
    assert client.get("/ready").status_code == 200
    # Probe a fresh connection during the pause. An already connected socket
    # could wait for a response from a suspended server beyond connect_timeout.
    engine.dispose()
    started = time.monotonic()
    run("docker", "pause", container)
    try:
        unavailable = client.get("/ready").status_code
    finally:
        run("docker", "unpause", container)
        wait_for_database(container)
    assert run("docker", "port", container, "5432/tcp") == f"127.0.0.1:{engine.url.port}"
    ready = client.get("/ready").status_code
    client.close()
    assert (unavailable, ready) == (503, 200)
    return {"unavailable": unavailable, "recovered": ready, "elapsed_s": time.monotonic() - started}


def engine_for(container: str, password: str, database: str, role: str = "postgres"):
    if database not in {SOURCE, RECOVERY}:
        raise ValueError("Unexpected lab database")
    address = run("docker", "port", container, "5432/tcp")
    matched = re.fullmatch(r"127\.0\.0\.1:([0-9]+)", address)
    if not matched or int(matched[1]) <= 5433:
        raise RuntimeError("Unexpected lab port")
    url = URL.create("postgresql+psycopg", role, password, "127.0.0.1", int(matched[1]), database)
    return create_engine(
        url,
        hide_parameters=True,
        pool_size=4,
        max_overflow=0,
        pool_timeout=4,
        connect_args={
            "connect_timeout": 2,
            "options": "-c statement_timeout=10000 -c lock_timeout=4000",
        },
    )


def wait_for_database(container: str) -> None:
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            run(
                "docker",
                "exec",
                container,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                "postgres",
                "-d",
                SOURCE,
                timeout=4,
            )
            return
        except RuntimeError:
            time.sleep(0.4)
    raise RuntimeError("Synthetic PostgreSQL did not start")


def inventory(engine) -> dict[str, dict[str, int | str]]:
    tables = {}
    with engine.connect() as connection:
        names = (
            connection.execute(
                text("""
            SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename
        """)
            )
            .scalars()
            .all()
        )
        quote = connection.dialect.identifier_preparer.quote_identifier
        for name in names:
            rows = connection.exec_driver_sql(
                f"SELECT to_jsonb(item)::text FROM public.{quote(name)} item ORDER BY 1"
            )
            digest = hashlib.sha256()
            count = 0
            for (row,) in rows:
                digest.update(row.encode() + b"\n")
                count += 1
            tables[name] = {"count": count, "sha256": digest.hexdigest()}
    return tables


def object_inventory(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise RuntimeError("Linked evidence entry in lab copy")
        if path.is_file():
            with path.open("rb") as stream:
                result[path.relative_to(root).as_posix()] = hashlib.file_digest(
                    stream, "sha256"
                ).hexdigest()
    return result


def migrate(engine) -> str:
    from alembic.config import Config

    from alembic import command

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        if connection.execute(text("SELECT current_database()")).scalar_one() != SOURCE:
            raise RuntimeError("Wrong synthetic migration target")
        version = connection.execute(text("SHOW server_version")).scalar_one()
        command.upgrade(cfg, HEAD)
        command.check(cfg)
    return version


def recover(container: str, source, restored, root: Path) -> dict:
    from backend.app.storage import PrivateEvidenceStorage

    start = time.monotonic()
    source_snapshot = inventory(source)
    source_catalog = catalog(source)
    evidence_snapshot = object_inventory(root)
    with source.connect() as connection:
        identity = connection.execute(
            text("SELECT identity FROM evidence_storage_identities")
        ).scalar_one()
    started = time.monotonic()
    run(
        "docker",
        "exec",
        container,
        "sh",
        "-c",
        "umask 077; exec pg_dump -U postgres -Fc -f /tmp/buildtrace-lab.dump buildtrace_capacity",
    )
    database_backup_s = time.monotonic() - started
    dump_bytes = int(
        run("docker", "exec", container, "stat", "-c", "%s", "/tmp/buildtrace-lab.dump")
    )
    started = time.monotonic()
    staging = root.with_name("backup-evidence")
    PrivateEvidenceStorage.initialize_root(staging, identity)
    shutil.copytree(root, staging, dirs_exist_ok=True)
    evidence_backup_s = time.monotonic() - started

    started = time.monotonic()
    run("docker", "exec", container, "createdb", "-U", "postgres", RECOVERY)
    run(
        "docker",
        "exec",
        container,
        "pg_restore",
        "-U",
        "postgres",
        "--exit-on-error",
        "--single-transaction",
        "-d",
        RECOVERY,
        "/tmp/buildtrace-lab.dump",
    )
    database_restore_s = time.monotonic() - started
    started = time.monotonic()
    recovery_root = root.with_name("restored-evidence")
    PrivateEvidenceStorage.initialize_root(recovery_root, identity)
    shutil.copytree(staging, recovery_root, dirs_exist_ok=True)
    evidence_restore_s = time.monotonic() - started
    started = time.monotonic()
    differences = []
    restored_snapshot = inventory(restored)
    if restored_snapshot != source_snapshot:
        differences.append(
            {
                "tables": sorted(
                    name
                    for name in source_snapshot.keys() | restored_snapshot.keys()
                    if source_snapshot.get(name) != restored_snapshot.get(name)
                )
            }
        )
    restored_catalog = catalog(restored)
    for name in source_catalog:
        original = set(source_catalog[name])
        recovered = set(restored_catalog[name])
        if original != recovered:
            differences.append(
                {
                    "catalog": name,
                    "missing": sorted(original - recovered)[:3],
                    "added": sorted(recovered - original)[:3],
                }
            )
    if object_inventory(recovery_root) != evidence_snapshot:
        differences.append({"evidence": "content mismatch"})
    if differences:
        raise RuntimeError(f"Paired restore verification failed: {differences}")
    with restored.connect() as connection:
        assert connection.execute(text("SELECT current_database()")).scalar_one() == RECOVERY
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == HEAD
        )
        assert (
            connection.execute(text("SELECT state FROM security_protocol_state")).scalar_one()
            == "prepared"
        )
    return {
        "database_backup_s": database_backup_s,
        "database_restore_s": database_restore_s,
        "evidence_backup_s": evidence_backup_s,
        "evidence_restore_s": evidence_restore_s,
        "verification_s": time.monotonic() - started,
        "total_s": time.monotonic() - start,
        "archive_bytes": dump_bytes,
        "tables_compared": len(source_snapshot),
        "catalog_entries_compared": {
            label: len(entries) for label, entries in source_catalog.items()
        },
        "rows_compared": sum(int(item["count"]) for item in source_snapshot.values()),
        "evidence_files_compared": len(evidence_snapshot),
        "table_counts": {
            name: item["count"] for name, item in source_snapshot.items() if item["count"]
        },
    }


def catalog(engine, *, role_prefix: str = "lab_") -> dict[str, list[tuple]]:
    queries = {
        "indexes": """
            SELECT pg_get_indexdef(i.indexrelid), i.indisvalid, i.indisready
            FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
            WHERE c.relnamespace='public'::regnamespace ORDER BY 1
        """,
        "constraints": """
            SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid, true), convalidated,
                   conenforced
            FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY 1, 2
        """,
        "triggers": """
            SELECT pg_get_triggerdef(t.oid), t.tgenabled FROM pg_trigger t
            JOIN pg_class c ON c.oid=t.tgrelid
            WHERE NOT t.tgisinternal AND c.relnamespace='public'::regnamespace ORDER BY 1
        """,
        "policies": """
            SELECT tablename, policyname, roles::text, cmd, qual, with_check
            FROM pg_policies WHERE schemaname='public' ORDER BY 1, 2
        """,
        "row_security": """
            SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
            WHERE relnamespace='public'::regnamespace AND relkind IN ('r', 'p') ORDER BY 1
        """,
        "functions": """
            SELECT p.proname, pg_get_function_identity_arguments(p.oid),
                   pg_get_functiondef(p.oid), pg_get_userbyid(p.proowner),
                   coalesce(p.proacl::text, '')
            FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
              AND p.prokind IN ('f', 'p') ORDER BY 1, 2
        """,
        "grants": """
            SELECT grantee, table_name, column_name, privilege_type, is_grantable
            FROM information_schema.column_privileges
            WHERE table_schema='public' AND starts_with(grantee, :role_prefix) ORDER BY 1, 2, 3, 4
        """,
    }
    with engine.connect() as connection:
        definition_columns = {"constraints": 2, "indexes": 0}
        return {
            label: [
                tuple(
                    normalize_catalog_definition(value)
                    if index == definition_columns.get(label)
                    else value
                    for index, value in enumerate(row)
                )
                for row in connection.execute(text(query), {"role_prefix": role_prefix})
            ]
            for label, query in queries.items()
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projects", type=int, choices=range(3, 101), default=12, metavar="3..100")
    parser.add_argument("--tasks", type=int, choices=range(2, 501), default=16, metavar="2..500")
    parser.add_argument(
        "--requests", type=int, choices=range(12, 241), default=60, metavar="12..240"
    )
    parser.add_argument("--reports-only", action="store_true")
    parser.add_argument("--max-report", action="store_true")
    parser.add_argument("--register-only", action="store_true")
    parser.add_argument("--recovery-only", action="store_true")
    parser.add_argument("--outage-drill", action="store_true")
    parser.add_argument("--worker-drill", action="store_true")
    parser.add_argument("--load-only", action="store_true")
    parser.add_argument(
        "--revision", help="Reference SHA for a source archive with no Git metadata"
    )
    parser.add_argument("--seed", type=int, default=9501)
    args = parser.parse_args()
    if args.max_report and not args.reports_only:
        parser.error("Use --max-report with --reports-only")
    if args.projects * args.tasks + (500 - args.tasks if args.max_report else 0) > 2500:
        parser.error("At most 2,500 initial tasks per lab run")
    local_docker()
    if args.revision and not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("--revision must be a full Git SHA")
    commit = args.revision or run("git", "rev-parse", "HEAD")
    marker = secrets.token_hex(12)
    password = secrets.token_urlsafe(24)
    container = start_database(f"buildtrace-stage95-{marker}", marker, password)
    try:
        wait_for_database(container)
        with tempfile.TemporaryDirectory(prefix="BuildTrace-Stage95-") as directory:
            with tempfile.TemporaryDirectory(prefix="BuildTrace-Stage95-Cwd-") as cwd:
                os.chdir(cwd)
                try:
                    execute(container, marker, password, Path(directory), args, commit)
                finally:
                    os.chdir(ROOT)
    finally:
        remove_database(container, marker)
        print("Disposable database and evidence artifacts removed.", flush=True)


def execute(container: str, marker: str, password: str, directory: Path, args, commit: str) -> None:
    verify_container(container, marker)
    root = directory / "source-evidence"
    engine = engine_for(container, password, SOURCE)
    restored = engine_for(container, password, RECOVERY)
    try:
        os.environ.pop("BUILDTRACE_TEST_DATABASE_URL", None)
        os.environ.update(
            DATABASE_URL=engine.url.render_as_string(hide_password=False),
            APP_ENVIRONMENT="test",
            JWT_SECRET=secrets.token_urlsafe(48),
            ACCOUNT_IDENTITY_HMAC_KEY=secrets.token_hex(32),
            ACCOUNT_RATE_LIMIT_HMAC_KEY=secrets.token_hex(32),
            ACCOUNT_OUTBOX_AEAD_KEY=secrets.token_hex(32),
            ACCOUNT_IDENTITY_HMAC_KEY_VERSION="1",
            ACCOUNT_RATE_LIMIT_HMAC_KEY_VERSION="1",
            ACCOUNT_OUTBOX_AEAD_KEY_VERSION="1",
            EVIDENCE_STORAGE_ROOT=str(root),
            EVIDENCE_SCANNER_MODE="disabled",
            GITHUB_INTEGRATION_ENABLED="false",
            GITHUB_WEBHOOK_ENABLED="false",
        )
        print("Migrating disposable source.", flush=True)
        version = migrate(engine)
        from tests.stage95_workload import (
            drain_notifications,
            drive,
            scoped_engine,
            seed,
            verify_report_boundary,
            verify_restored,
        )

        dataset = seed(engine, root, args)
        print("Dataset ready. Running bounded application load.", flush=True)
        api = scoped_engine(engine, dataset, "api")
        notification = scoped_engine(engine, dataset, "notification")
        reminders = scoped_engine(engine, dataset, "reminders")
        try:
            workload = (
                {}
                if args.recovery_only
                else drive(
                    api,
                    dataset,
                    args.requests,
                    reports_only=args.reports_only,
                    register_only=args.register_only,
                )
            )
            print(json.dumps({"measured_workload": workload}), flush=True)
            if args.load_only:
                return
            boundary = verify_report_boundary(api, dataset) if args.max_report else None
            workers = (
                {}
                if args.recovery_only or args.register_only
                else drain_notifications(notification, reminders)
            )
            if args.worker_drill:
                from tests.stage95_workers import cleanup_drill, provider_drill

                workers["github"] = provider_drill(engine, api, dataset)
                workers["cleanup"] = cleanup_drill(engine, root, dataset)
            outage = database_outage(container, marker, api) if args.outage_drill else None
        finally:
            for scoped in (api, notification, reminders):
                scoped.dispose()
        resources = json.loads(
            run("docker", "stats", "--no-stream", "--format", "{{json .}}", container, timeout=15)
        )
        print("Workload stopped. Copying the quiescent database and evidence pair.", flush=True)
        evidence = recover(container, engine, restored, root)
        evidence["application"] = verify_restored(
            restored, root.with_name("restored-evidence"), dataset
        )
        print(
            json.dumps(
                {
                    "commit": commit,
                    "os": platform.platform(),
                    "host_cpus": os.cpu_count(),
                    "postgres": version,
                    "docker_limits": {"cpus": 2, "memory_mib": 768},
                    "pool_size": 4,
                    "pool_overflow": 0,
                    "api": "in-process ASGI, concurrent clients",
                    "seed": args.seed,
                    "dataset": dataset["counts"],
                    "seed_seconds": dataset["seconds"],
                    "workload": workload,
                    "report_boundary": boundary,
                    "workers": workers,
                    "database_outage": outage,
                    "database_container_sample": {
                        key: resources[key] for key in ("CPUPerc", "MemUsage", "PIDs", "BlockIO")
                    },
                    "recovery": evidence,
                },
                indent=2,
            ),
            flush=True,
        )
    finally:
        engine.dispose()
        restored.dispose()


if __name__ == "__main__":
    main()
