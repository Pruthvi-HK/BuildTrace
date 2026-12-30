"""Task associations and scoped development activity reads."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Query, Response
from pydantic import AwareDatetime, BaseModel, Field, model_validator
from sqlalchemy import func
from sqlmodel import select

from backend.app.authorization import require_account_eligible
from backend.app.collaboration import _read_scope, _write_scope
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.github_authorization import configured_app
from backend.app.github_development_models import GitHubContributor, GitHubTaskLink
from backend.app.github_identity_routes import active_mapping, require_schema
from backend.app.github_imports import ResourceType
from backend.app.github_models import GitHubImportedResource, GitHubRepositoryConnection
from backend.app.github_sync import current_repository, lock_consented_connection
from backend.app.github_sync_routes import (
    CONNECTION,
    current_connection,
    resource_url,
    router,
)
from backend.app.models import ProjectRole
from backend.app.services import NotFoundError

TASK = "/{project_id}/tasks/{task_id}/github-links"
Cursor = Annotated[str | None, Query(max_length=57, pattern=r"^[a-z_]+:[0-9a-f]+$")]


class LinkCreate(BaseModel):
    connection_id: UUID
    kind: ResourceType
    external_id: str = Field(pattern=r"^[0-9a-f]{1,40}$")

    @model_validator(mode="after")
    def verify_external_id(self):
        if self.kind == "commit":
            if len(self.external_id) != 40:
                raise ValueError("Expected a GitHub commit SHA")
        elif not self.external_id.isdecimal() or not 0 < int(self.external_id) < 2**63:
            raise ValueError("Expected a GitHub resource identifier")
        return self


class LinkHistory(BaseModel):
    id: UUID
    task_id: UUID
    created_by: UUID
    created_at: datetime
    removed_by: UUID | None
    removed_at: datetime | None
    availability: Literal["requires_verification", "disconnected", "revoked"]


class LinkPage(BaseModel):
    items: list[LinkHistory]
    next_after: UUID | None


class DevelopmentItem(BaseModel):
    kind: ResourceType
    external_id: str
    description: str
    provider_at: datetime | None
    imported_at: datetime
    snapshot_state: str | None
    provenance: Literal["webhook", "historical_api", "state_snapshot"]
    contributor_id: int | None
    contributor_login: str | None
    contributor_type: str | None
    mapped_to_requester: bool
    url: str
    link: LinkHistory | None = None


class DevelopmentPage(BaseModel):
    items: list[DevelopmentItem]
    next_after: str | None


class ContributorRead(BaseModel):
    provider_id: int
    login: str | None
    account_type: str | None
    mapped_to_requester: bool


class ContributorPage(BaseModel):
    items: list[ContributorRead]
    next_after: int | None


def _read_task(session, project_id, task_id, user_id):
    project, member, task = _read_scope(session, project_id, task_id, user_id)
    if member.role == ProjectRole.STUDENT and task.assignee_user_id != user_id:
        raise NotFoundError("Task not found")
    return project, task


def _provider_check(session, project_id, connection_id, user_id):
    require_schema(session)
    row = current_connection(session, project_id, connection_id, user_id)
    session.expunge(row)
    session.rollback()
    with configured_app() as app:
        repo, _ = current_repository(app, row)
    return repo


def _history(row, state):
    return LinkHistory(
        id=row.id,
        task_id=row.task_id,
        created_by=row.created_by,
        created_at=row.created_at,
        removed_by=row.removed_by,
        removed_at=row.removed_at,
        availability="requires_verification" if state == "connected" else state,
    )


@router.post(TASK, response_model=LinkHistory)
def link_resource(
    project_id: UUID,
    task_id: UUID,
    body: LinkCreate,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
):
    _read_task(session, project_id, task_id, user.user_id)
    _provider_check(session, project_id, body.connection_id, user.user_id)
    _, membership, _ = _write_scope(session, project_id, task_id, user.user_id, leader=True)
    require_schema(session)
    if lock_consented_connection(session, body.connection_id, membership) is None:
        raise NotFoundError("Repository connection not found")
    identity = (body.connection_id, body.kind, body.external_id)
    if session.get(GitHubImportedResource, identity) is None:
        raise NotFoundError("Imported GitHub resource not found")
    row = session.exec(
        select(GitHubTaskLink).where(
            GitHubTaskLink.task_id == task_id,
            GitHubTaskLink.connection_id == body.connection_id,
            GitHubTaskLink.kind == body.kind,
            GitHubTaskLink.external_id == body.external_id,
            GitHubTaskLink.removed_at.is_(None),
        )
    ).one_or_none()
    if row is None:
        row = GitHubTaskLink(
            **body.model_dump(),
            project_id=project_id,
            task_id=task_id,
            created_by=user.user_id,
            created_membership_id=membership.id,
            created_at=session.exec(select(func.clock_timestamp())).one(),
        )
        session.add(row)
    result = _history(row, "connected")
    session.commit()
    response.headers["Cache-Control"] = "private, no-store"
    return result


@router.delete(TASK + "/{link_id}", status_code=204)
def remove_link(
    project_id: UUID,
    task_id: UUID,
    link_id: UUID,
    user: CurrentUser,
    session: SessionDep,
):
    require_schema(session)
    _, membership, _ = _write_scope(session, project_id, task_id, user.user_id, leader=True)
    row = session.exec(
        select(GitHubTaskLink)
        .where(
            GitHubTaskLink.id == link_id,
            GitHubTaskLink.task_id == task_id,
            GitHubTaskLink.project_id == project_id,
        )
        .with_for_update()
    ).one_or_none()
    if row is None:
        raise NotFoundError("GitHub task link not found")
    if row.removed_at is None:
        row.removed_at = session.exec(select(func.clock_timestamp())).one()
        row.removed_by = user.user_id
        row.removed_membership_id = membership.id
    session.commit()
    return Response(status_code=204)


@router.get(TASK, response_model=LinkPage)
def read_link_history(
    project_id: UUID,
    task_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
    limit: int = Query(25, ge=1, le=100),
    after: UUID | None = None,
):
    require_schema(session)
    _read_task(session, project_id, task_id, user.user_id)
    query = (
        select(GitHubTaskLink, GitHubRepositoryConnection.state)
        .join(
            GitHubRepositoryConnection,
            GitHubRepositoryConnection.id == GitHubTaskLink.connection_id,
        )
        .where(GitHubTaskLink.project_id == project_id, GitHubTaskLink.task_id == task_id)
    )
    if after is not None:
        query = query.where(GitHubTaskLink.id > after)
    rows = session.exec(query.order_by(GitHubTaskLink.id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "private, no-store"
    return LinkPage(
        items=[_history(link, state) for link, state in rows[:limit]],
        next_after=rows[limit - 1][0].id if len(rows) > limit else None,
    )


def _requester_mapping(session, user_id):
    account = require_account_eligible(session, user_id)
    mine = active_mapping(session, user_id)
    return mine.provider_id if mine and mine.membership_epoch == account.membership_epoch else None


def _development_item(record, profile, link, repo, mapped_id):
    if record.kind == "commit":
        description = f"Commit {record.external_id[:12]}"
    elif record.kind == "review":
        description = f"Pull request review for #{record.parent_number}"
    elif record.kind == "pull_request":
        description = f"Pull request #{record.number}"
    else:
        description = f"Issue #{record.number}"
    return DevelopmentItem(
        kind=record.kind,
        external_id=record.external_id,
        description=description,
        provider_at=record.provider_at,
        imported_at=record.imported_at,
        snapshot_state=record.state,
        provenance=record.provenance,
        contributor_id=record.actor_id,
        contributor_login=profile.login if profile else None,
        contributor_type=profile.account_type if profile else None,
        mapped_to_requester=mapped_id is not None and record.actor_id == mapped_id,
        url=resource_url(repo, record),
        link=_history(link, "connected") if link else None,
    )


@router.get(CONNECTION + "/development", response_model=DevelopmentPage)
def development_register(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
    limit: int = Query(25, ge=1, le=100),
    after: Cursor = None,
    linked_task_id: UUID | None = None,
    kind: ResourceType | None = None,
    contributor_id: int | None = Query(None, gt=0, lt=2**63),
    mapped_to_me: bool = False,
    state: str | None = Query(None, max_length=20),
    provenance: Literal["webhook", "historical_api", "state_snapshot"] | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
):
    if linked_task_id:
        _read_task(session, project_id, linked_task_id, user.user_id)
    repo = _provider_check(session, project_id, connection_id, user.user_id)
    if linked_task_id:
        _read_task(session, project_id, linked_task_id, user.user_id)
    current_connection(session, project_id, connection_id, user.user_id)
    mapped_id = _requester_mapping(session, user.user_id)
    resource = GitHubImportedResource
    query = (
        select(resource, GitHubContributor)
        .outerjoin(GitHubContributor, GitHubContributor.provider_id == resource.actor_id)
        .where(resource.connection_id == connection_id)
    )
    if linked_task_id:
        query = query.add_columns(GitHubTaskLink).join(
            GitHubTaskLink,
            (GitHubTaskLink.connection_id == resource.connection_id)
            & (GitHubTaskLink.kind == resource.kind)
            & (GitHubTaskLink.external_id == resource.external_id)
            & (GitHubTaskLink.task_id == linked_task_id)
            & GitHubTaskLink.removed_at.is_(None),
        )
    for column, value in (
        (resource.kind, kind),
        (resource.actor_id, contributor_id),
        (resource.state, state),
        (resource.provenance, provenance),
    ):
        if value is not None:
            query = query.where(column == value)
    if mapped_to_me:
        query = query.where(resource.actor_id == mapped_id if mapped_id else False)
    if since is not None:
        query = query.where(resource.provider_at >= since)
    if until is not None:
        query = query.where(resource.provider_at < until)
    if after is not None:
        after_kind, after_id = after.split(":")
        query = query.where(
            (resource.kind > after_kind)
            | ((resource.kind == after_kind) & (resource.external_id > after_id))
        )
    rows = session.exec(query.order_by(resource.kind, resource.external_id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "private, no-store"
    return DevelopmentPage(
        items=[
            _development_item(row[0], row[1], row[2] if linked_task_id else None, repo, mapped_id)
            for row in rows[:limit]
        ],
        next_after=f"{rows[limit - 1][0].kind}:{rows[limit - 1][0].external_id}"
        if len(rows) > limit
        else None,
    )


@router.get(CONNECTION + "/contributors", response_model=ContributorPage)
def contributors(
    project_id: UUID,
    connection_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    response: Response,
    limit: int = Query(25, ge=1, le=100),
    after: int = Query(0, ge=0, lt=2**63),
):
    _provider_check(session, project_id, connection_id, user.user_id)
    current_connection(session, project_id, connection_id, user.user_id)
    mapped_id = _requester_mapping(session, user.user_id)
    actors = (
        select(GitHubImportedResource.actor_id)
        .where(
            GitHubImportedResource.connection_id == connection_id,
            GitHubImportedResource.actor_id > after,
        )
        .distinct()
        .order_by(GitHubImportedResource.actor_id)
        .limit(limit + 1)
        .subquery()
    )
    rows = session.exec(
        select(actors.c.actor_id, GitHubContributor)
        .outerjoin(GitHubContributor, GitHubContributor.provider_id == actors.c.actor_id)
        .order_by(actors.c.actor_id)
    ).all()
    response.headers["Cache-Control"] = "private, no-store"
    return ContributorPage(
        items=[
            ContributorRead(
                provider_id=actor,
                login=profile.login if profile else None,
                account_type=profile.account_type if profile else None,
                mapped_to_requester=actor == mapped_id,
            )
            for actor, profile in rows[:limit]
        ],
        next_after=rows[limit - 1][0] if len(rows) > limit else None,
    )
