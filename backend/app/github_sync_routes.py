"""Project-scoped synchronization controls and verified metadata reads."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import Query, Response
from pydantic import AwareDatetime, BaseModel
from sqlalchemy import func
from sqlmodel import select, text

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.github_authorization import PATH, configured_app, require_admin, router
from backend.app.github_imports import ImportedRecord, Repository
from backend.app.github_models import (
    GitHubImportedResource,
    GitHubRepositoryConnection,
    GitHubSyncJob,
)
from backend.app.github_sync import authorized_connection, current_repository
from backend.app.github_webhook_models import GitHubDelivery, GitHubDeliveryTarget
from backend.app.services import NotFoundError

CONNECTION = PATH + "/connections/{connection_id}"


class SyncStatus(BaseModel):
    id: UUID
    state: str
    requested_at: datetime
    due_at: datetime
    finished_at: datetime | None


class ImportSummary(ImportedRecord):
    imported_at: datetime
    url: str


class ImportPage(BaseModel):
    items: list[ImportSummary]
    next_after: str | None


def connection_for_project(session, project_id, connection_id):
    row = session.exec(
        select(GitHubRepositoryConnection).where(
            GitHubRepositoryConnection.id == connection_id,
            GitHubRepositoryConnection.project_id == project_id,
        )
    ).one_or_none()
    if row is None:
        raise NotFoundError("Repository connection not found")
    return row


def current_connection(session, project_id, connection_id, user_id):
    require_admin(session, project_id, user_id)
    row = connection_for_project(session, project_id, connection_id)
    if row.consent_user_id != user_id:
        # This verification API is intentionally limited to the current consent actor.
        raise NotFoundError("Repository connection not found")
    row = authorized_connection(session, connection_id)
    if row is None:
        raise NotFoundError("Repository connection not found")
    return row


def verified_repository(session, project_id, connection_id, user_id):
    row = current_connection(session, project_id, connection_id, user_id)
    session.expunge(row)
    session.rollback()
    with configured_app() as app:
        current, _ = current_repository(app, row)
    current_connection(session, project_id, connection_id, user_id)
    return current


@router.get(CONNECTION + "/repository", response_model=Repository)
def refresh_repository(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
):
    response.headers["Cache-Control"] = "private, no-store"
    return verified_repository(session, project_id, connection_id, user.user_id)


@router.post(CONNECTION + "/synchronizations", response_model=SyncStatus, status_code=202)
def request_sync(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
):
    verified_repository(session, project_id, connection_id, user.user_id)
    job = session.exec(
        select(GitHubSyncJob).where(
            GitHubSyncJob.connection_id == connection_id,
            GitHubSyncJob.state.in_(("pending", "running")),
        )
    ).one_or_none()
    if job is None:
        now = session.exec(select(func.clock_timestamp())).one()
        job = GitHubSyncJob(connection_id=connection_id, requested_at=now, due_at=now)
        session.add(job)
        session.flush()
    result = SyncStatus.model_validate(job, from_attributes=True)
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    return result


@router.get(CONNECTION + "/synchronizations/{job_id}", response_model=SyncStatus)
def synchronization_status(
    project_id: UUID,
    connection_id: UUID,
    job_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
):
    require_admin(session, project_id, user.user_id)
    connection_for_project(session, project_id, connection_id)
    job = session.exec(
        select(GitHubSyncJob).where(
            GitHubSyncJob.connection_id == connection_id, GitHubSyncJob.id == job_id
        )
    ).one_or_none()
    if job is None:
        raise NotFoundError("Synchronization not found")
    response.headers["Cache-Control"] = "private, no-store"
    return SyncStatus.model_validate(job, from_attributes=True)


def resource_url(repo: Repository, record: GitHubImportedResource) -> str:
    root = f"https://github.com/{repo.full_name}"
    if record.kind == "commit":
        return f"{root}/commit/{record.external_id}"
    if record.kind == "issue":
        return f"{root}/issues/{record.number}"
    if record.kind == "review":
        return f"{root}/pull/{record.parent_number}#pullrequestreview-{record.external_id}"
    return f"{root}/pull/{record.number}"


@router.get(CONNECTION + "/activity", response_model=ImportPage)
def imported_activity(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
    limit: int = Query(default=25, ge=1, le=100),
    after: str | None = Query(default=None, max_length=57, pattern=r"^[a-z_]+:[0-9a-f]+$"),
):
    repo = verified_repository(session, project_id, connection_id, user.user_id)
    query = select(GitHubImportedResource).where(
        GitHubImportedResource.connection_id == connection_id
    )
    if after:
        kind, external_id = after.split(":")
        query = query.where(
            (GitHubImportedResource.kind > kind)
            | (
                (GitHubImportedResource.kind == kind)
                & (GitHubImportedResource.external_id > external_id)
            )
        )
    rows = session.exec(
        query.order_by(GitHubImportedResource.kind, GitHubImportedResource.external_id).limit(
            limit + 1
        )
    ).all()
    response.headers["Cache-Control"] = "private, no-store"
    return ImportPage(
        items=[
            ImportSummary(
                kind=row.kind,
                external_id=row.external_id,
                actor_id=row.actor_id,
                provider_at=row.provider_at,
                provenance=row.provenance,
                number=row.number,
                parent_number=row.parent_number,
                state=row.state,
                imported_at=row.imported_at,
                url=resource_url(repo, row),
            )
            for row in rows[:limit]
        ],
        next_after=f"{rows[limit - 1].kind}:{rows[limit - 1].external_id}"
        if len(rows) > limit
        else None,
    )


class WebhookObservation(BaseModel):
    id: UUID
    event: str
    provenance: Literal["webhook"] = "webhook"
    received_at: datetime
    processed_at: datetime
    observation: dict


class WebhookObservationPage(BaseModel):
    items: list[WebhookObservation]
    next_after: UUID | None


@router.get(CONNECTION + "/webhook-observations", response_model=WebhookObservationPage)
def webhook_observations(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
    limit: int = Query(default=25, ge=1, le=100),
    after: UUID | None = None,
    branch: str | None = Query(None, min_length=1, max_length=240),
    received_since: AwareDatetime | None = None,
    received_until: AwareDatetime | None = None,
):
    verified_repository(session, project_id, connection_id, user.user_id)
    revision = session.exec(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision not in {"0029_github_webhooks", "0030_github_development"}:
        raise NotFoundError("GitHub webhook observations unavailable")
    query = (
        select(GitHubDelivery, GitHubDeliveryTarget.finished_at)
        .join(GitHubDeliveryTarget, GitHubDeliveryTarget.delivery_id == GitHubDelivery.id)
        .where(
            GitHubDeliveryTarget.connection_id == connection_id,
            GitHubDeliveryTarget.state == "completed",
        )
    )
    if branch is not None:
        query = query.where(
            GitHubDelivery.event == "push",
            GitHubDelivery.observation["ref"].as_string() == f"refs/heads/{branch}",
        )
    if received_since is not None:
        query = query.where(GitHubDelivery.received_at >= received_since)
    if received_until is not None:
        query = query.where(GitHubDelivery.received_at < received_until)
    if after:
        query = query.where(GitHubDelivery.id > after)
    rows = session.exec(query.order_by(GitHubDelivery.id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "private, no-store"
    return WebhookObservationPage(
        items=[
            WebhookObservation(
                id=row.id,
                event=row.event,
                received_at=row.received_at,
                processed_at=finished,
                observation=row.observation,
            )
            for row, finished in rows[:limit]
        ],
        next_after=rows[limit - 1][0].id if len(rows) > limit else None,
    )
