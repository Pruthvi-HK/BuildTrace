"""Seed only a fresh, owner-authorized Neon buildtrace-portfolio branch."""

import getpass
import os
import re
import secrets
import tempfile
import warnings
from pathlib import Path
from uuid import uuid4

import httpx
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool
from sqlmodel import Session

BRANCH = "buildtrace-portfolio"
DATABASE = "buildtrace_demonstration"
MIGRATION_ROLE = "buildtrace_migration"
HEAD = "0031_invitation_outbox"
HOST_PATTERN = r"ep-[a-z0-9-]+(?:\.[a-z0-9-]+)*\.neon\.tech"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def attest_branch(project, host, production_host, key):
    require(re.fullmatch(r"[a-z0-9-]{3,100}", project), "Invalid project identifier")
    require(
        all(
            re.fullmatch(HOST_PATTERN, item) and "-pooler" not in item.split(".")[0]
            for item in (host, production_host)
        )
        and host != production_host,
        "A distinct direct portfolio endpoint is required",
    )
    with httpx.Client(
        base_url=f"https://console.neon.tech/api/v2/projects/{project}/",
        headers={"Authorization": f"Bearer {key}"},
        timeout=10,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        branches = client.get("branches").raise_for_status().json()["branches"]
        endpoints = client.get("endpoints").raise_for_status().json()["endpoints"]
    approved = [row["id"] for row in branches if row["name"] == BRANCH and row["default"] is False]
    matching = [row for row in endpoints if row["host"] == host and row["type"] == "read_write"]
    require(
        len(approved) == len(matching) == 1 and matching[0]["branch_id"] == approved[0],
        "Endpoint does not belong to the expected disposable portfolio branch",
    )


def seed(connection):
    """The caller owns the outer transaction. Services commit only savepoints."""
    from backend.app.collaboration import create_comment
    from backend.app.collaboration_schemas import CommentCreate
    from backend.app.demonstration import PORTFOLIO_GUEST_EMAIL
    from backend.app.models import AccountSecurityEvent, EmailVerificationState, ProjectRole, User
    from backend.app.schemas import MilestoneCreate, ProjectCreate, TaskCreate
    from backend.app.security import hash_password
    from backend.app.services import (
        add_project_member,
        create_milestone,
        create_project_with_leader,
        create_task,
    )

    with Session(connection, join_transaction_mode="create_savepoint") as session:
        require(
            session.execute(
                text("""
                SELECT pg_try_advisory_xact_lock(82197, 9314)
                   AND current_database() = 'buildtrace_demonstration'
                   AND (SELECT version_num FROM public.alembic_version) = :head
                   AND EXISTS (
                        SELECT 1 FROM public.security_protocol_state
                        WHERE singleton_id=1 AND state='prepared'
                          AND schema_capability='account_security_v4'
                   )
                   AND NOT EXISTS (SELECT 1 FROM public.users)
                   AND NOT EXISTS (SELECT 1 FROM public.projects)
                   AND NOT EXISTS (SELECT 1 FROM public.organizations)
            """),
                {"head": HEAD},
            ).scalar_one(),
            "Expected a fresh, guarded portfolio database",
        )
        # Synthetic fixtures have no mailbox verification and no retained password.
        owner = User(
            email="facilitator@demo.buildtrace.example",
            password_hash=hash_password(secrets.token_urlsafe(32)),
            email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
        )
        guest = User(
            email=PORTFOLIO_GUEST_EMAIL,
            password_hash=hash_password(secrets.token_urlsafe(32)),
            email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
        )
        session.add(owner)
        session.add(guest)
        session.flush()
        correlation = uuid4()
        for account in (owner, guest):
            session.add(
                AccountSecurityEvent(
                    subject_user_id=account.id,
                    event_type="account.portfolio_seeded",
                    correlation_id=correlation,
                    event_metadata={"scope": "synthetic_read_only"},
                )
            )
        guest_id = guest.id
        for mode, name, gate, samples in (
            (
                "academic",
                "Campus energy study",
                "Field research",
                (
                    "Review the survey protocol",
                    "Summarize baseline observations",
                    "Draft the faculty briefing",
                ),
            ),
            (
                "corporate",
                "Service desk rollout",
                "Pilot release",
                (
                    "Map pilot feedback",
                    "Validate the support playbook",
                    "Schedule the readiness review",
                ),
            ),
        ):
            project, _ = create_project_with_leader(
                session,
                owner,
                ProjectCreate(
                    name=name,
                    project_type=mode,
                    description="Synthetic sample project for exploring the BuildTrace workflow.",
                ),
            )
            add_project_member(session, owner.id, project.id, guest.id, ProjectRole.STUDENT)
            milestone = create_milestone(session, owner.id, project.id, MilestoneCreate(name=gate))
            for title in samples:
                task = create_task(
                    session,
                    owner.id,
                    project.id,
                    TaskCreate(
                        title=title,
                        assignee_user_id=guest.id,
                        milestone_id=milestone.id,
                    ),
                )
                create_comment(
                    session,
                    project.id,
                    task.id,
                    owner.id,
                    CommentCreate(
                        body="Confirm the outcome before the milestone update.",
                    ),
                )
        session.commit()
        return guest_id


def run():
    project = input("Approved Neon project ID: ").strip()
    production = input("Direct production hostname to deny: ").strip()
    ca = Path(input("Absolute trusted PEM CA bundle path: ").strip().strip('"'))
    require(ca.is_absolute() and ca.is_file(), "Trusted CA bundle required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        raw_url = getpass.getpass("Fresh portfolio migration URL (hidden): ")
        api_key = getpass.getpass("Project-scoped Neon API key (hidden): ")
    url = make_url(raw_url)
    require(
        url.drivername in {"postgresql", "postgresql+psycopg"}
        and url.database == DATABASE
        and url.username == MIGRATION_ROLE
        and bool(url.password)
        and url.port in {None, 5432}
        and bool(url.host),
        "Expected the dedicated migration identity and direct database",
    )
    attest_branch(project, url.host, production, api_key)
    require(
        input("Type seed buildtrace-portfolio to authorize the fresh target: ")
        == "seed buildtrace-portfolio",
        "Confirmation required",
    )
    url = url.set(drivername="postgresql+psycopg", query={})
    engine = create_engine(
        url,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={
            "sslmode": "verify-full",
            "sslrootcert": str(ca),
            "channel_binding": "require",
            "gssencmode": "disable",
            "connect_timeout": 5,
            "options": "-c statement_timeout=10000 -c lock_timeout=3000",
        },
    )
    # Service imports use isolated demo settings. The only live connection is the explicit engine.
    os.environ.update(
        APP_ENVIRONMENT="demonstration",
        DATABASE_URL="postgresql+psycopg://unused:unused@unused.invalid/buildtrace_demonstration?sslmode=verify-full",
        FRONTEND_ORIGIN="https://pages.example.org",
        DEMONSTRATION_API_ORIGIN="https://api.example.org",
        JWT_SECRET=secrets.token_hex(32),
        ACCOUNT_IDENTITY_HMAC_KEY=secrets.token_hex(32),
        ACCOUNT_RATE_LIMIT_HMAC_KEY=secrets.token_hex(32),
        EVIDENCE_SCANNER_MODE="disabled",
    )
    original = Path.cwd()
    try:
        with tempfile.TemporaryDirectory(prefix="buildtrace-portfolio-seed-") as workspace:
            os.chdir(workspace)
            try:
                with engine.begin() as connection:
                    guest_id = seed(connection)
            finally:
                os.chdir(original)
        print(f"PORTFOLIO_GUEST_ID={guest_id}")
    finally:
        engine.dispose()


if __name__ == "__main__":
    try:
        run()
    except Exception as error:
        print(f"Portfolio seed stopped ({type(error).__name__}). Review before retrying.")
        raise SystemExit(1) from None
