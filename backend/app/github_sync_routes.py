"""Project-scoped synchronization controls and verified metadata reads."""

from datetime import datetime
from uuid import UUID

from fastapi import Query, Response
from pydantic import BaseModel
from sqlalchemy import func
from sqlmodel import select

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.github_authorization import PATH, configured_app, require_admin, router
from backend.app.github_imports import ImportedRecord, Repository
from backend.app.github_models import (
    GitHubImportedResource,
    GitHubRepositoryConnection,
    GitHubSyncJob,
)
from backend.app.github_sync import authorized_connection, current_repository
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
                **ImportedRecord.model_validate(row, from_attributes=True).model_dump(),
                imported_at=row.imported_at,
                url=resource_url(repo, row),
            )
            for row in rows[:limit]
        ],
        next_after=f"{rows[limit - 1].kind}:{rows[limit - 1].external_id}"
        if len(rows) > limit
        else None,
    )
