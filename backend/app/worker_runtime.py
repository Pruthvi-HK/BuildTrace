"""Run one bounded batch using the configured workload database login."""

import os
from collections.abc import Callable
from threading import Event

import httpx
from sqlalchemy import Engine, text
from sqlmodel import Session, create_engine

from backend.app.config import Settings, get_settings
from backend.app.production_database import validate_runtime_database_role
from backend.app.worker_metrics import batch_counters, stop_requested

FAMILIES = (
    "account_delivery",
    "invitation_delivery",
    "emergency_delivery",
    "account_cleanup",
    "organization_cleanup",
    "evidence_recovery",
    "notification",
    "reminders",
    "github_sync",
    "github_webhook",
)
BATCH_LIMIT = 20
SCHEMA_HEAD = "0031_invitation_outbox"

# SELECT probes also supply the fixed queue identifiers used for metrics.
QUEUES = {
    "account_delivery": (
        "security_email_outbox",
        "available_at",
        "lease_expires_at",
        "leased",
        "terminal",
    ),
    "invitation_delivery": (
        "organization_invitation_outbox",
        "due_at",
        "lease_until",
        "leased",
        "terminal",
    ),
    "account_cleanup": (
        "account_lifecycle_operations",
        "available_at",
        "lease_expires_at",
        "leased",
        "terminal",
    ),
    "organization_cleanup": (
        "organization_lifecycle_operations",
        "available_at",
        "lease_expires_at",
        "leased",
        "terminal",
    ),
    "notification": ("notification_jobs", "next_attempt_at", None, None, "failed"),
    "github_sync": ("github_sync_jobs", "due_at", "lease_until", "running", "failed"),
    "github_webhook": ("github_webhook_targets", "due_at", None, "running", "failed"),
}
PROFILE_PROBES = {
    "account_delivery": ("security_email_outbox", "state", "UPDATE"),
    "invitation_delivery": ("organization_invitation_outbox", "state", "UPDATE"),
    "account_cleanup": ("account_lifecycle_operations", "state", "UPDATE"),
    "organization_cleanup": ("organization_lifecycle_operations", "state", "UPDATE"),
    "notification": ("notification_jobs", "state", "UPDATE"),
    "reminders": ("notification_events", "id", "INSERT"),
    "evidence_recovery": ("evidence_storage_identities", "singleton_id", "UPDATE"),
    "github_sync": ("github_sync_jobs", "state", "UPDATE"),
    "github_webhook": ("github_webhook_targets", "state", "UPDATE"),
}


class WorkerUnavailable(RuntimeError):
    pass


def validate_worker(session: Session, family: str) -> None:
    try:
        validate_runtime_database_role(session)
    except RuntimeError:
        raise WorkerUnavailable("identity") from None
    login = os.environ.get("BUILDTRACE_WORKER_LOGIN")
    current = session.execute(text("SELECT session_user")).scalar_one()
    if not login or current != login:
        raise WorkerUnavailable("identity")
    table, column, privilege = PROFILE_PROBES[family]
    if (
        session.execute(
            text("""
        SELECT has_column_privilege(to_regclass(:table), :column, :privilege)
           AND NOT has_column_privilege(current_user, 'public.users', 'password_hash', 'UPDATE')
        """),
            {"table": "public." + table, "column": column, "privilege": privilege},
        ).scalar_one()
        is not True
    ):
        raise WorkerUnavailable("profile")
    if (
        family == "account_delivery"
        and not session.execute(
            text("""
        SELECT row_security_active('public.security_email_outbox') AND EXISTS (
          SELECT 1 FROM pg_policy JOIN pg_roles ON rolname = current_user
          WHERE polrelid = 'public.security_email_outbox'::regclass
            AND polroles = ARRAY[pg_roles.oid]
            AND pg_get_expr(polqual, polrelid) LIKE '%<>%account_emergency_restoration%'
        )
        """)
        ).scalar_one()
    ):
        raise WorkerUnavailable("profile")
    if (
        session.execute(
            text("SELECT has_table_privilege('public.alembic_version', 'SELECT')")
        ).scalar_one()
        and session.execute(
            text("SELECT version_num FROM public.alembic_version")
        ).scalar_one_or_none()
        != SCHEMA_HEAD
    ):
        raise WorkerUnavailable("schema")


def queue_metrics(session: Session, family: str) -> dict[str, int]:
    if family not in QUEUES:
        return {}
    table, due, lease, active, terminal = QUEUES[family]
    ripe = f"state IN ('pending','retry') AND {due} <= statement_timestamp()"
    expired = (
        f"state = '{active}' AND {lease or due} <= statement_timestamp()" if active else "false"
    )
    row = (
        session.execute(
            text(f"""
        SELECT count(*) FILTER (WHERE {ripe}) AS eligible,
               count(*) FILTER (WHERE {expired}) AS expired_leases,
               count(*) FILTER (WHERE state = '{terminal}') AS terminal,
               coalesce(greatest(0, extract(epoch FROM statement_timestamp()
                 - min({due}) FILTER (WHERE {ripe}))), 0)::bigint AS oldest_eligible_seconds
        FROM (
          SELECT state, {due}{", " + lease if lease else ""}
          FROM public.{table}
          WHERE ({ripe}) OR ({expired}) OR state = '{terminal}'
          ORDER BY {due}
          LIMIT 1001
        ) AS sample
    """)
        )
        .mappings()
        .one()
    )
    result = {key: int(value) for key, value in row.items()}
    result["sample_capped"] = int(
        sum(result[key] for key in ("eligible", "expired_leases", "terminal")) == 1001
    )
    return result


def _cleanup_organization(session: Session) -> bool:
    from backend.app.organization_services import (
        claim_organization_lifecycle_operation,
        process_organization_lifecycle_operation,
    )

    claim = claim_organization_lifecycle_operation(session)
    if claim is None:
        return False
    process_organization_lifecycle_operation(session, *claim)
    return True


def _process_session_jobs(engine: Engine, service: Callable[[Session], bool], limit: int) -> int:
    processed = 0
    for _ in range(limit):
        if stop_requested():
            break
        with Session(engine) as session:
            if not service(session):
                break
            processed += 1
    return processed


def _delivery(engine: Engine, family: str, limit: int) -> dict[str, int]:
    from backend.app.email_delivery import deliver_one, expire_one_delivery
    from backend.app.invitation_delivery import deliver_invitation
    from backend.app.smtp_delivery import configured_delivery

    with Session(engine) as session:
        adapter = configured_delivery(session)
    if adapter is None:
        raise WorkerUnavailable("delivery")
    operation = deliver_one if family == "account_delivery" else deliver_invitation
    expired = (
        _process_session_jobs(engine, expire_one_delivery, 1) if family == "account_delivery" else 0
    )
    processed = _process_session_jobs(
        engine, lambda session: operation(session, adapter), limit - expired
    )
    return {"processed": processed, "expired": expired}


def _github(engine: Engine, settings: Settings, family: str, limit: int) -> dict[str, int]:
    from backend.app import github_sync, github_webhook_worker
    from backend.app.github_provider import GitHubApp

    operation = github_sync.run if family == "github_sync" else github_webhook_worker.run
    with httpx.Client(trust_env=False) as client:
        return {"processed": operation(engine, GitHubApp(settings, client), limit=limit)}


def _run(engine: Engine, settings: Settings, family: str, limit: int) -> dict[str, int]:
    if stop_requested():
        return {}
    if family in {"account_delivery", "invitation_delivery"}:
        return _delivery(engine, family, limit)
    if family.startswith("github_"):
        return _github(engine, settings, family, limit)
    if family == "notification":
        from backend.app.notification_worker import process_notification_batch

        return process_notification_batch(engine, limit)
    if family == "reminders":
        from backend.app.reminder_scheduler import evaluate_reminders

        return evaluate_reminders(engine, limit)
    if family == "evidence_recovery":
        from backend.app.evidence_recovery import recover_orphaned_evidence

        with engine.connect() as lock:
            if not lock.execute(text("SELECT pg_try_advisory_xact_lock(9040031)")).scalar_one():
                return {"busy": 1}
            return recover_orphaned_evidence(database_engine=engine)
    from backend.app.account_lifecycle import cleanup_one

    operation = cleanup_one if family == "account_cleanup" else _cleanup_organization
    return {"processed": _process_session_jobs(engine, operation, limit)}


def run_batch(family: str, limit: int, *, stop: Event | None = None) -> dict[str, int]:
    if family not in FAMILIES or not 1 <= limit <= BATCH_LIMIT:
        raise WorkerUnavailable("configuration")
    settings = get_settings()
    if settings.app_environment == "demonstration":
        raise WorkerUnavailable("configuration")
    if family == "emergency_delivery":
        raise WorkerUnavailable("restricted_transport")
    if family.startswith("github_") and (
        not settings.github_integration_enabled
        or family == "github_webhook"
        and not settings.github_webhook_enabled
    ):
        raise WorkerUnavailable("optional_disabled")
    engine = create_engine(
        settings.database_url,
        hide_parameters=True,
        pool_pre_ping=True,
        pool_size=3,
        max_overflow=0,
        pool_timeout=3,
        connect_args={
            "connect_timeout": 5,
            "options": "-c statement_timeout=5000 -c lock_timeout=2000",
        },
    )
    try:
        with Session(engine) as session:
            validate_worker(session, family)
        with batch_counters(stop) as counters:
            result = _run(engine, settings, family, limit) | dict(counters)
        with Session(engine) as session:
            return result | queue_metrics(session, family)
    finally:
        engine.dispose()
