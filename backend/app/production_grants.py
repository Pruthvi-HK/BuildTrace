"""Explicit positive grants for the API and dedicated worker identities."""

from typing import Literal

from sqlalchemy import Connection, text

Profile = Literal[
    "api",
    "invitation_delivery",
    "account_delivery",
    "emergency_delivery",
    "emergency_redemption",
    "account_cleanup",
    "organization_cleanup",
    "notification",
    "reminders",
    "github_processing",
    "evidence_recovery",
]

_MAIL_READ = """users email_identity_generations account_recovery_tokens
security_email_outbox security_key_registry security_protocol_state""".split()
_MAIL_FIELDS = (
    "state, ciphertext, attempt_count, available_at, last_attempt_at, "
    "lease_token, lease_expires_at, sent_at, terminal_at, safe_failure_code"
)
_TENANT_LOCKS = """
users projects organizations memberships organization_memberships organization_membership_episodes
""".split()
_EMERGENCY_LOCKS = """
platform_security_cases platform_security_approvals platform_security_operators
emergency_custodians account_security_holds
emergency_identity_clearances emergency_restoration_challenges
""".split()
_EMERGENCY_PURPOSE = "account_emergency_restoration"


def _scope_outbox(connection: Connection, role: str, identifier: str, *, profile: Profile) -> None:
    """Install a purpose fence in the same transaction as the workload grants."""
    connection.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
    connection.exec_driver_sql("LOCK TABLE public.security_email_outbox IN ACCESS EXCLUSIVE MODE")
    connection.exec_driver_sql("ALTER TABLE public.security_email_outbox ENABLE ROW LEVEL SECURITY")
    oid = connection.execute(
        text("SELECT oid FROM pg_roles WHERE rolname = :role"), {"role": role}
    ).scalar_one()
    operator = "=" if profile in ("emergency_delivery", "emergency_redemption") else "<>"
    scope = f"""EXISTS (SELECT FROM public.account_recovery_tokens AS token
        WHERE token.id = security_email_outbox.token_id
          AND token.purpose {operator} '{_EMERGENCY_PURPOSE}')"""
    if profile == "account_cleanup":
        scope = "true"
    policy = f"buildtrace_outbox_{oid}"
    connection.exec_driver_sql(f"DROP POLICY IF EXISTS {policy} ON public.security_email_outbox")
    connection.exec_driver_sql(f"""
        CREATE POLICY {policy} ON public.security_email_outbox TO {identifier}
        USING ({scope})
    """)


_WORKERS: dict[str, tuple[tuple[str, list[str]], ...]] = {
    "account_delivery": (
        ("SELECT", _MAIL_READ),
        ("UPDATE (id)", ["users", "email_identity_generations"]),
        ("UPDATE (revoked_at)", ["account_recovery_tokens"]),
        (f"UPDATE ({_MAIL_FIELDS})", ["security_email_outbox"]),
        ("INSERT", ["account_security_events"]),
    ),
    "emergency_delivery": (
        (
            "SELECT",
            _MAIL_READ
            + _EMERGENCY_LOCKS
            + ["platform_security_governance", "emergency_operation_snapshots"],
        ),
        ("UPDATE (id)", ["users", "email_identity_generations"] + _EMERGENCY_LOCKS),
        ("UPDATE (singleton_id)", ["platform_security_governance"]),
        ("UPDATE (case_id)", ["emergency_operation_snapshots"]),
        ("UPDATE (revoked_at)", ["account_recovery_tokens"]),
        (f"UPDATE ({_MAIL_FIELDS})", ["security_email_outbox"]),
        ("INSERT", ["account_security_events"]),
    ),
    "emergency_redemption": (
        (
            "SELECT",
            _EMERGENCY_LOCKS
            + [
                "users",
                "email_identity_generations",
                "account_recovery_tokens",
                "security_protocol_state",
                "platform_security_governance",
                "emergency_operation_snapshots",
            ],
        ),
        # The deferred security-case shape trigger reads these fields at commit.
        (
            "SELECT (case_id, expected_operator_episode_id, target_identity_generation, "
            "target_provider_id, target_human_subject_id)",
            ["platform_security_case_targets"],
        ),
        ("SELECT (case_id)", ["emergency_custodian_bootstrap_recipients"]),
        ("SELECT (id, token_id)", ["security_email_outbox"]),
        ("UPDATE (id)", _EMERGENCY_LOCKS + ["email_identity_generations", "security_email_outbox"]),
        ("UPDATE (singleton_id)", ["platform_security_governance"]),
        ("UPDATE (case_id)", ["emergency_operation_snapshots"]),
        ("UPDATE (consumed_at)", ["account_recovery_tokens"]),
        ("UPDATE (password_hash, auth_version, security_held_at)", ["users"]),
        (
            "UPDATE (released_at, release_case_id, restoration_cleanup_operation_id)",
            ["account_security_holds"],
        ),
        ("UPDATE (state, resolved_at)", ["platform_security_cases"]),
        (
            "INSERT",
            ["account_lifecycle_operations", "account_security_events", "platform_security_events"],
        ),
    ),
    "account_cleanup": (
        (
            "SELECT",
            _MAIL_READ
            + _TENANT_LOCKS[1:]
            + ["alembic_version", "account_lifecycle_operations", "tasks"],
        ),
        (
            "UPDATE (id)",
            [
                "users",
                "email_identity_generations",
                "projects",
                "organizations",
                "organization_memberships",
                "organization_membership_episodes",
            ],
        ),
        ("UPDATE (left_at)", ["memberships"]),
        ("UPDATE (revoked_at)", ["account_recovery_tokens"]),
        (f"UPDATE ({_MAIL_FIELDS})", ["security_email_outbox"]),
        ("UPDATE", ["account_lifecycle_operations"]),
        ("INSERT", ["account_security_events", "organization_audit_events"]),
    ),
    "organization_cleanup": (
        (
            "SELECT",
            _TENANT_LOCKS
            + [
                "organization_lifecycle_operations",
                "tasks",
                "alembic_version",
                "security_protocol_state",
            ],
        ),
        ("UPDATE (id)", _TENANT_LOCKS[:-3] + _TENANT_LOCKS[-2:]),
        ("UPDATE (left_at)", ["memberships"]),
        ("UPDATE", ["organization_lifecycle_operations"]),
        ("INSERT", ["organization_audit_events"]),
    ),
    "notification": (
        (
            "SELECT",
            _TENANT_LOCKS
            + """
alembic_version security_protocol_state tasks task_activities task_participants task_mentions
task_comments
evidence_submissions evidence_reviews milestones milestone_status_transitions
notification_events notification_jobs recipient_notifications
""".split(),
        ),
        ("UPDATE (id)", _TENANT_LOCKS),
        (
            "UPDATE (fanout_pending, fanout_cursor, fanout_attempts, fanout_next_at)",
            ["notification_events"],
        ),
        ("INSERT, UPDATE", ["notification_jobs"]),
        ("INSERT", ["recipient_notifications"]),
    ),
    "reminders": (
        ("SELECT", ["tasks", "milestones", "projects", "organizations", "notification_events"]),
        ("INSERT", ["notification_events"]),
    ),
    "github_processing": (
        (
            "SELECT",
            _TENANT_LOCKS
            + ["alembic_version", "security_protocol_state", "github_webhook_deliveries"],
        ),
        ("UPDATE (id)", _TENANT_LOCKS),
        (
            "SELECT, UPDATE",
            ["github_repository_connections", "github_sync_jobs", "github_webhook_targets"],
        ),
        ("SELECT, INSERT, UPDATE", ["github_contributors", "github_imported_resources"]),
    ),
    "evidence_recovery": (
        ("SELECT", ["evidence_files", "evidence_storage_identities"]),
        ("UPDATE (singleton_id)", ["evidence_storage_identities"]),
    ),
}

# Only write-capable business objects used by ordinary API routes.
_API_MUTABLE = """
users projects organizations organization_memberships organization_membership_episodes
departments teams department_membership_episodes team_membership_episodes
organization_invitations memberships organization_lifecycle_operations
email_identity_generations security_rate_limit_buckets
account_lifecycle_operations milestones tasks evidence_storage_identities
task_schedules task_relationships task_checklist_items task_participants task_comments
task_mentions task_templates recipient_notifications notification_events notification_jobs
github_repository_connections github_sync_jobs github_identity_mappings
github_task_links github_authorization_attempts github_identity_attempts
""".split()
_API_APPEND = """
account_security_events organization_audit_events task_activities milestone_status_transitions
evidence_submissions evidence_files evidence_reviews security_key_registry
security_redemption_reservations organization_invitation_outbox
""".split()
_API_READ = """
alembic_version security_protocol_state project_security_events
github_contributors github_imported_resources github_webhook_deliveries github_webhook_targets
""".split()


def grant_runtime_profile(connection: Connection, role: str, profile: Profile) -> None:
    """Apply to a newly created unprivileged login, using the migration owner."""
    identifier = connection.dialect.identifier_preparer.quote_identifier(role)

    def tables(privileges: str, names: list[str]) -> None:
        relations = ", ".join("public." + name for name in names)
        connection.exec_driver_sql(f"GRANT {privileges} ON TABLE {relations} TO {identifier}")

    if profile not in ("api", "invitation_delivery") and profile not in _WORKERS:
        raise ValueError("Unknown runtime privilege profile")
    connection.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {identifier}")
    if profile == "api":
        tables("SELECT, INSERT, UPDATE", _API_MUTABLE)
        tables("SELECT, INSERT", ["account_recovery_tokens", "security_email_outbox"])
        tables("UPDATE (consumed_at, revoked_at)", ["account_recovery_tokens"])
        tables(f"UPDATE ({_MAIL_FIELDS})", ["security_email_outbox"])
        _scope_outbox(connection, role, identifier, profile=profile)
        tables("SELECT, INSERT", _API_APPEND)
        # PostgreSQL requires an UPDATE privilege to lock the submission during
        # review. Its immutable-row trigger still rejects every actual update.
        tables("UPDATE (id)", ["evidence_submissions"])
        tables("SELECT", _API_READ)
        tables("UPDATE (id)", ["security_redemption_reservations"])
        tables(
            "DELETE",
            [
                "github_authorization_attempts",
                "github_identity_attempts",
                "security_redemption_reservations",
                "task_mentions",
                "task_checklist_items",
            ],
        )
        connection.exec_driver_sql(
            f"GRANT USAGE ON SEQUENCE public.security_email_outbox_nonce_seq TO {identifier}"
        )
    elif profile == "invitation_delivery":
        tables(
            "SELECT",
            [
                "organization_invitations",
                "organizations",
                "organization_memberships",
                "organization_membership_episodes",
                "users",
                "email_identity_generations",
                "security_key_registry",
                "security_protocol_state",
                "organization_invitation_outbox",
            ],
        )
        tables(
            "UPDATE (state, ciphertext, attempts, due_at, fence, lease_until)",
            ["organization_invitation_outbox"],
        )
    else:
        for privileges, relations in _WORKERS[profile]:
            tables(privileges, relations)
        if profile in (
            "account_delivery",
            "account_cleanup",
            "emergency_delivery",
            "emergency_redemption",
        ):
            _scope_outbox(connection, role, identifier, profile=profile)
