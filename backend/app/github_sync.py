"""Bounded GitHub synchronization, with one provider page per fenced claim."""

from datetime import timedelta
from typing import cast
from uuid import uuid4

import httpx
from fastapi import HTTPException
from sqlalchemy import Engine, func
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select, text

from backend.app.config import get_settings
from backend.app.github_authorization import require_admin
from backend.app.github_contributors import save_contributors
from backend.app.github_imports import (
    ImportedRecord,
    Repository,
    ResourceType,
    normalize,
    records,
    repository,
)
from backend.app.github_models import (
    GitHubImportedResource,
    GitHubRepositoryConnection,
    GitHubSyncJob,
    RepositoryState,
)
from backend.app.github_provider import GitHubApp, ProviderFailure, document
from backend.app.services import ServiceError

MAX_PAGES = 500
MAX_FAILURES = 5
NEXT_STREAM = {"commit": "pull_request", "pull_request": "issue", "issue": "review"}


def current_repository(
    app: GitHubApp, connection: GitHubRepositoryConnection
) -> tuple[Repository, str]:
    if connection.app_id != app.app_id:
        raise ProviderFailure(access_lost=True)
    token = app.installation_token(connection.installation_id, connection.repository_id)
    payload, _ = app.get("/installation/repositories", token.value, {"per_page": 2})
    matches = records(document(payload).get("repositories"))
    if len(matches) != 1:
        raise ProviderFailure(access_lost=True)
    current = repository(matches[0])
    if current.id != connection.repository_id or current.owner_id != connection.owner_id:
        raise ProviderFailure(access_lost=True)
    if connection.private is False and current.visibility != "public":
        raise ProviderFailure(access_lost=True)
    return current, token.value


def authorized_connection(session: Session, connection_id):
    row = session.get(GitHubRepositoryConnection, connection_id)
    if row is None or row.state != RepositoryState.CONNECTED:
        return None
    membership = require_admin(session, row.project_id, row.consent_user_id)
    return lock_consented_connection(session, connection_id, membership)


def lock_consented_connection(session, connection_id, membership):
    """Lock the connection for an already authorized, locked leadership episode."""
    return session.exec(
        select(GitHubRepositoryConnection)
        .where(
            GitHubRepositoryConnection.id == connection_id,
            GitHubRepositoryConnection.project_id == membership.project_id,
            GitHubRepositoryConnection.consent_user_id == membership.user_id,
            GitHubRepositoryConnection.consent_membership_id == membership.id,
            GitHubRepositoryConnection.state == RepositoryState.CONNECTED,
        )
        .execution_options(populate_existing=True)
        .with_for_update()
    ).one_or_none()


def claim(engine: Engine):
    with Session(engine, expire_on_commit=False) as session:
        job = session.exec(
            select(GitHubSyncJob)
            .where(
                GitHubSyncJob.state.in_(("pending", "running")),
                GitHubSyncJob.due_at <= func.clock_timestamp(),
            )
            .order_by(GitHubSyncJob.due_at, GitHubSyncJob.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).one_or_none()
        if job is None:
            return None
        now = session.exec(select(func.clock_timestamp())).one()
        if job.failures >= MAX_FAILURES:
            finish(job, "failed", now)
        else:
            job.failures += 1
            job.state = "running"
            job.fence = uuid4()
            job.lease_until = now + timedelta(seconds=90)
            job.due_at = job.lease_until
        session.commit()
        return job


def finish(job: GitHubSyncJob, status: str, now):
    job.state = status
    job.fence = None
    job.lease_until = None
    job.due_at = now
    job.finished_at = now


def work_plan(engine: Engine, job: GitHubSyncJob):
    with Session(engine) as session:
        connection = authorized_connection(session, job.connection_id)
        if connection is None:
            return None, None
        pull = None
        if job.stream == "review":
            condition = (
                GitHubImportedResource.number >= job.review_number
                if job.page > 1
                else GitHubImportedResource.number > job.review_number
            )
            pull = session.exec(
                select(GitHubImportedResource.number)
                .where(
                    GitHubImportedResource.connection_id == connection.id,
                    GitHubImportedResource.kind == "pull_request",
                    condition,
                )
                .order_by(GitHubImportedResource.number)
                .limit(1)
            ).first()
        session.expunge(connection)
        return connection, pull


def fetch_page(app: GitHubApp, connection, job: GitHubSyncJob, pull: int | None):
    repo, token = current_repository(app, connection)
    if job.stream == "review" and pull is None:
        return [], None
    paths = {
        "commit": ("commits", {"sha": job.commit_tip or repo.default_branch}),
        "pull_request": ("pulls", {"state": "all", "sort": "created", "direction": "desc"}),
        "issue": ("issues", {"state": "all", "sort": "created", "direction": "desc"}),
        "review": (f"pulls/{pull}/reviews", {}),
    }
    path, params = paths[job.stream]
    items, next_page = app.page(
        f"{repo.api_path}/{path}",
        token,
        job.page,
        repository_alias=f"/repositories/{repo.id}/{path}",
        **params,
    )
    return normalize(cast(ResourceType, job.stream), items, pull_number=pull), next_page


def save_page(
    session: Session,
    job: GitHubSyncJob,
    items: list[ImportedRecord],
    next_page: int | None,
    pull: int | None,
    now,
):
    if items:
        # Deduplicate within a provider page before the single PostgreSQL upsert.
        entries = {row.external_id: row for row in items}
        revision = session.exec(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()
        if revision in {"0030_github_development", "0031_invitation_outbox"}:
            save_contributors(
                session, [item.profile for item in items if item.profile], now, "historical_api"
            )
        supports_versions = revision in {
            "0029_github_webhooks",
            "0030_github_development",
            "0031_invitation_outbox",
        }
        values = ["actor_id", "state", "provider_at", "imported_at", "provenance"]
        if supports_versions:
            values.append("snapshot_at")
        statement = insert(GitHubImportedResource).values(
            [
                dict(**item.model_dump(), connection_id=job.connection_id, imported_at=now)
                | ({"snapshot_at": item.snapshot_at} if supports_versions else {})
                for item in entries.values()
            ]
        )
        eligible = (GitHubImportedResource.provenance == "state_snapshot") | (
            (GitHubImportedResource.provenance == "webhook")
            & (GitHubImportedResource.kind != "commit")
        )
        if supports_versions:
            eligible &= GitHubImportedResource.snapshot_at.is_(None) | (
                statement.excluded.snapshot_at > GitHubImportedResource.snapshot_at
            )
        session.execute(
            statement.on_conflict_do_update(
                index_elements=["connection_id", "kind", "external_id"],
                set_={name: getattr(statement.excluded, name) for name in values},
                where=eligible,
            )
        )
    if job.stream == "commit" and job.commit_tip is None and items:
        job.commit_tip = items[0].external_id
    job.pages_processed += 1
    if job.stream == "review" and pull is None:
        finish(job, "completed", now)
        return
    if job.pages_processed >= MAX_PAGES:
        finish(job, "limited", now)
        return
    job.page = next_page or 1
    if job.stream == "review":
        job.review_number = pull
    elif next_page is None:
        job.stream = NEXT_STREAM[job.stream]
    job.state = "pending"
    job.failures = 0
    job.due_at = now
    job.fence = None
    job.lease_until = None


def settle(engine, claimed, items, next_page, pull, error, *, fetched):
    with Session(engine) as session:
        try:
            connection = authorized_connection(session, claimed.connection_id)
        except (ServiceError, HTTPException):
            session.rollback()
            connection = None
        job = session.exec(
            select(GitHubSyncJob)
            .where(
                GitHubSyncJob.id == claimed.id,
                GitHubSyncJob.fence == claimed.fence,
                GitHubSyncJob.lease_until > func.clock_timestamp(),
            )
            .with_for_update()
        ).one_or_none()
        if job is None:
            return
        now = session.exec(select(func.clock_timestamp())).one()
        if connection is None or not fetched:
            finish(job, "cancelled", now)
        elif error is not None:
            if error.access_lost:
                connection.state = RepositoryState.REVOKED
                connection.ended_at = now
                finish(job, "cancelled", now)
            elif job.failures >= MAX_FAILURES:
                finish(job, "failed", now)
            else:
                job.state = "pending"
                job.due_at = now + timedelta(
                    seconds=max(error.retry_after or 0, 60 * 2 ** (job.failures - 1))
                )
                job.fence = None
                job.lease_until = None
        else:
            save_page(session, job, items, next_page, pull, now)
        session.commit()


def run(engine: Engine, app: GitHubApp, *, limit: int = 10) -> int:
    from backend.app.worker_metrics import record, stop_requested

    if not 1 <= limit <= 25:
        raise ValueError("Synchronization batch limit must be between 1 and 25")
    count = 0
    for _ in range(limit):
        if stop_requested():
            break
        job = claim(engine)
        if job is None:
            break
        count += 1
        record("claimed")
        if job.state == "failed":
            continue
        items, next_page, pull, error = [], None, None, None
        try:
            connection, pull = work_plan(engine, job)
        except (ServiceError, HTTPException):
            connection = None
        if connection is not None:
            try:
                items, next_page = fetch_page(app, connection, job, pull)
            except ProviderFailure as exc:
                error = exc
                record(
                    "provider_rate_limited" if exc.retry_after is not None else "provider_failure"
                )
        settle(engine, job, items, next_page, pull, error, fetched=connection is not None)
    return count


def main():
    from backend.app.db import engine

    settings = get_settings()
    if not settings.github_integration_enabled:
        raise SystemExit("GitHub integration is disabled")
    with httpx.Client(trust_env=False) as client:
        try:
            app = GitHubApp(settings, client)
        except ProviderFailure:
            raise SystemExit("GitHub integration is unavailable") from None
        print(f"Processed claims: {run(engine, app)}")


if __name__ == "__main__":
    main()
