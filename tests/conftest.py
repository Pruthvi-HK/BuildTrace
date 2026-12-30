import hashlib
import os
import secrets
from uuid import uuid4

import pytest
from alembic.config import Config
from dotenv import dotenv_values
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from alembic import command


def require_test_database_url() -> str:
    database_url = os.environ.get("BUILDTRACE_TEST_DATABASE_URL")
    if not database_url:
        database_url = dotenv_values(".env", interpolate=True).get("BUILDTRACE_TEST_DATABASE_URL")
    if not database_url:
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL is required; refusing to run tests without it")
    url = make_url(database_url)
    expected_port_value = os.environ.get("BUILDTRACE_TEST_DATABASE_PORT", "5433")
    try:
        expected_port = int(expected_port_value)
    except ValueError:
        pytest.exit("BUILDTRACE_TEST_DATABASE_PORT must be 5432 or 5433")
    if expected_port not in {5432, 5433}:
        pytest.exit("BUILDTRACE_TEST_DATABASE_PORT must be 5432 or 5433")

    # Local Compose owns the test database as buildtrace; CI uses its dedicated
    # buildtrace_test role. Limit configuration to those known test roles.
    expected_username = os.environ.get("BUILDTRACE_TEST_DATABASE_USER", "buildtrace")
    if expected_username not in {"buildtrace", "buildtrace_test"}:
        pytest.exit("BUILDTRACE_TEST_DATABASE_USER must be a recognized test database role")
    if (expected_port, expected_username) not in {
        (5433, "buildtrace"),
        (5432, "buildtrace_test"),
    }:
        pytest.exit("Test database port and username must use a matching local or CI pair")

    if not url.drivername.startswith("postgresql"):
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL must use PostgreSQL")
    if (
        url.host not in {"localhost", "127.0.0.1"}
        or url.port != expected_port
        or url.database != "buildtrace_test"
        or url.username != expected_username
    ):
        pytest.exit(
            "BUILDTRACE_TEST_DATABASE_URL must target the configured test role "
            f"on localhost:{expected_port}/buildtrace_test"
        )
    if not url.password or "${" in url.password or url.password.startswith("replace-with-"):
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL must use the local PostgreSQL password")
    return database_url


def pytest_sessionstart(session: pytest.Session) -> None:
    test_database_url = require_test_database_url()
    # Keep app imports and Alembic subprocesses on the dedicated test database.
    os.environ["BUILDTRACE_TEST_DATABASE_URL"] = test_database_url
    os.environ["DATABASE_URL"] = test_database_url
    os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(32))
    os.environ.setdefault("APP_ENVIRONMENT", "test")
    os.environ.setdefault(
        "ACCOUNT_IDENTITY_HMAC_KEY",
        hashlib.sha256(b"buildtrace pytest identity key only").hexdigest(),
    )
    os.environ.setdefault(
        "ACCOUNT_RATE_LIMIT_HMAC_KEY",
        hashlib.sha256(b"buildtrace pytest rate key only").hexdigest(),
    )
    os.environ.setdefault(
        "ACCOUNT_OUTBOX_AEAD_KEY",
        hashlib.sha256(b"buildtrace pytest outbox key only").hexdigest(),
    )
    os.environ.setdefault("ACCOUNT_IDENTITY_HMAC_KEY_VERSION", "1")
    os.environ.setdefault("ACCOUNT_RATE_LIMIT_HMAC_KEY_VERSION", "1")
    os.environ.setdefault("ACCOUNT_OUTBOX_AEAD_KEY_VERSION", "1")


@pytest.fixture(scope="session")
def test_engine():
    database_url = require_test_database_url()
    engine = create_engine(database_url, connect_args={"connect_timeout": 5})
    with engine.connect() as connection:
        database_name = connection.execute(text("SELECT current_database()")).scalar_one()
        database_parts = database_name.lower().replace("-", "_").split("_")
        if "test" not in database_parts:
            pytest.exit("Connected database is not a test database; refusing destructive setup")
        alembic_config = Config("alembic.ini")
        alembic_config.attributes["connection"] = connection
        command.upgrade(alembic_config, "head")
        connection.execute(
            text(
                "INSERT INTO security_protocol_state "
                "(singleton_id, protocol_version, schema_capability, identity_key_version, "
                "state, updated_at, activation_case_id, activation_attestation_id) "
                "VALUES (1, 1, 'account_security_v4', 1, 'prepared', clock_timestamp(), "
                "NULL, NULL) "
                "ON CONFLICT (singleton_id) DO NOTHING"
            )
        )
        connection.commit()
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def protocol_activation_role_engines(test_engine):
    """Temporary non-superuser logins for activation privilege regressions."""
    database_url = require_test_database_url()
    base_url = make_url(database_url)
    suffix = uuid4().hex
    executor_role = f"bt_activation_exec_{suffix}"
    attestor_role = f"bt_activation_attest_{suffix}"
    app_role = f"bt_activation_app_{suffix}"
    executor_password = secrets.token_urlsafe(32)
    attestor_password = secrets.token_urlsafe(32)
    app_password = secrets.token_urlsafe(32)
    worker_roles = {
        profile: (f"bt_{profile}_{suffix[:20]}", secrets.token_urlsafe(32))
        for profile in (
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
        )
    }
    with test_engine.begin() as connection:
        outbox_rls_before = connection.exec_driver_sql("""
            SELECT relrowsecurity FROM pg_class
            WHERE oid = 'public.security_email_outbox'::regclass
        """).scalar_one()
        quote = connection.dialect.identifier_preparer.quote
        for role, password, membership in (
            (executor_role, executor_password, "buildtrace_protocol_activation_executor"),
            (attestor_role, attestor_password, "buildtrace_protocol_readiness_attestor"),
            (app_role, app_password, None),
            *((role, password, None) for role, password in worker_roles.values()),
        ):
            connection.exec_driver_sql(
                f"CREATE ROLE {quote(role)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                f"NOREPLICATION NOBYPASSRLS PASSWORD '{password}'"
            )
            if membership:
                connection.exec_driver_sql(f"GRANT {quote(membership)} TO {quote(role)}")
    engines = {
        "executor": create_engine(
            base_url.set(username=executor_role, password=executor_password),
            connect_args={
                "connect_timeout": 5,
                "options": "-c role=buildtrace_protocol_activation_executor",
            },
        ),
        "attestor": create_engine(
            base_url.set(username=attestor_role, password=attestor_password),
            connect_args={
                "connect_timeout": 5,
                "options": "-c role=buildtrace_protocol_readiness_attestor",
            },
        ),
        "ordinary": create_engine(
            base_url.set(username=app_role, password=app_password),
            connect_args={"connect_timeout": 5},
        ),
    }
    for profile, (role, password) in worker_roles.items():
        engines[profile] = create_engine(
            base_url.set(username=role, password=password), connect_args={"connect_timeout": 5}
        )
    try:
        yield engines
    finally:
        for engine in engines.values():
            engine.dispose()
        with test_engine.begin() as connection:
            quote = connection.dialect.identifier_preparer.quote
            for role, membership in (
                (executor_role, "buildtrace_protocol_activation_executor"),
                (attestor_role, "buildtrace_protocol_readiness_attestor"),
            ):
                connection.exec_driver_sql(f"REVOKE {quote(membership)} FROM {quote(role)}")
            for role in (
                executor_role,
                attestor_role,
                app_role,
                *(role for role, _ in worker_roles.values()),
            ):
                oid = connection.execute(
                    text("SELECT oid FROM pg_roles WHERE rolname = :role"), {"role": role}
                ).scalar_one()
                connection.exec_driver_sql(
                    f"DROP POLICY IF EXISTS buildtrace_outbox_{oid} ON public.security_email_outbox"
                )
                connection.exec_driver_sql(f"DROP OWNED BY {quote(role)}")
                connection.exec_driver_sql(f"DROP ROLE {quote(role)}")
            if not outbox_rls_before:
                connection.exec_driver_sql(
                    "ALTER TABLE public.security_email_outbox DISABLE ROW LEVEL SECURITY"
                )


@pytest.fixture
def reset_test_database(test_engine):
    """Return a test-only cleanup operation for tests using test_engine directly."""

    def reset():
        _truncate_test_data(test_engine)

    return reset


def _truncate_test_data(test_engine):
    with test_engine.begin() as connection:
        # Test-only cleanup for this dedicated database. Temporarily remove only
        # the evidence TRUNCATE guards inside this cleanup transaction; the
        # transaction restores them before returning and application code never
        # receives a trigger-bypass setting or privilege.
        guarded_triggers = (
            ("github_repository_connections", "preserve_github_connection_table"),
            ("milestone_status_transitions", "trg_milestone_transitions_no_truncate"),
            ("evidence_files", "trg_evidence_files_no_truncate"),
            ("evidence_submissions", "trg_evidence_submissions_no_truncate"),
            ("evidence_reviews", "trg_evidence_reviews_no_truncate"),
            ("account_security_events", "trg_account_security_events_no_truncate"),
            ("platform_security_events", "trg_platform_security_events_no_truncate"),
            ("platform_security_operators", "trg_platform_security_operators_no_truncate"),
            ("platform_security_cases", "trg_platform_security_cases_no_truncate"),
            ("platform_security_case_targets", "trg_platform_security_targets_no_truncate"),
            ("platform_security_approvals", "trg_platform_security_approvals_no_truncate"),
            ("platform_security_governance", "trg_platform_security_governance_update"),
            ("security_protocol_state", "trg_security_protocol_activation"),
            ("security_protocol_state", "trg_security_protocol_activation_no_truncate"),
            (
                "protocol_activation_attestations",
                "trg_protocol_activation_attestation_immutable",
            ),
            ("account_lifecycle_operations", "trg_account_lifecycle_operation_history"),
            ("account_lifecycle_operations", "trg_account_lifecycle_operation_no_truncate"),
            ("emergency_custodian_bootstrap", "trg_emergency_bootstrap_no_truncate"),
            (
                "emergency_custodian_bootstrap_recipients",
                "trg_emergency_bootstrap_recipient_no_truncate",
            ),
            ("emergency_custodians", "trg_emergency_custodian_no_truncate"),
            ("account_security_holds", "trg_emergency_hold_no_truncate"),
            ("emergency_operation_snapshots", "trg_emergency_operation_snapshot_no_truncate"),
            ("emergency_identity_clearances", "trg_emergency_clearance_no_truncate"),
            ("emergency_restoration_challenges", "trg_emergency_challenge_no_truncate"),
            (
                "project_emergency_successor_designations",
                "trg_emergency_designation_no_truncate",
            ),
            ("project_security_events", "trg_project_security_events_no_truncate"),
            ("organization_audit_events", "trg_organization_audit_no_truncate"),
        )
        for table, trigger in guarded_triggers:
            connection.execute(text(f'ALTER TABLE "{table}" DISABLE TRIGGER "{trigger}"'))
        try:
            connection.execute(
                text(
                    "TRUNCATE TABLE github_contributors, github_webhook_deliveries, "
                    "protocol_activation_attestations, "
                    "organization_audit_events, organization_invitations, "
                    "organization_lifecycle_operations, "
                    "team_membership_episodes, department_membership_episodes, "
                    "teams, departments, organization_membership_episodes, "
                    "organization_memberships, organizations, projects, "
                    "users, memberships, "
                    "account_lifecycle_operations, "
                    "email_identity_generations, security_rate_limit_buckets, "
                    "security_key_registry CASCADE"
                )
            )
            connection.execute(
                text(
                    "UPDATE platform_security_governance SET bootstrap_completed_at = NULL, "
                    "updated_at = now() WHERE singleton_id = 1"
                )
            )
            connection.execute(
                text(
                    "UPDATE security_protocol_state SET state = 'prepared', "
                    "activation_case_id = NULL, activation_attestation_id = NULL, "
                    "updated_at = clock_timestamp() "
                    "WHERE singleton_id = 1"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO security_protocol_state "
                    "(singleton_id, protocol_version, schema_capability, identity_key_version, "
                    "state, updated_at, activation_case_id, activation_attestation_id) "
                    "VALUES (1, 1, 'account_security_v4', 1, 'prepared', "
                    "clock_timestamp(), NULL, NULL) ON CONFLICT (singleton_id) DO UPDATE SET "
                    "protocol_version=1, schema_capability='account_security_v4', "
                    "identity_key_version=1, state='prepared', updated_at=clock_timestamp(), "
                    "activation_case_id=NULL, activation_attestation_id=NULL"
                )
            )
        finally:
            for table, trigger in reversed(guarded_triggers):
                connection.execute(text(f'ALTER TABLE "{table}" ENABLE TRIGGER "{trigger}"'))


@pytest.fixture
def session(test_engine):
    from sqlmodel import Session

    with Session(test_engine) as db_session:
        yield db_session
        db_session.rollback()
    _truncate_test_data(test_engine)
