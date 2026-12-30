"""Read-only integration capability and connection history."""

from datetime import datetime
from typing import Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Query, Response
from pydantic import BaseModel
from sqlmodel import select, text

from backend.app.config import get_settings
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.github_models import GitHubRepositoryConnection, RepositoryState
from backend.app.github_provider import GitHubApp, ProviderFailure
from backend.app.models import ProjectRole
from backend.app.services import ForbiddenError, _project_for_active_member

router = APIRouter(prefix="/api/v1/projects")


class ConnectionStatus(BaseModel):
    id: UUID
    state: RepositoryState
    authorized_at: datetime
    ended_at: datetime | None


class GitHubCapability(BaseModel):
    capability: Literal["disabled", "unavailable", "available"]
    archived: bool
    connections: list[ConnectionStatus]
    next_cursor: UUID | None


@router.get("/{project_id}/integrations/github", response_model=GitHubCapability)
def github_capability(
    project_id: UUID,
    session: SessionDep,
    user: CurrentUser,
    response: Response,
    after: UUID | None = None,
    limit: int = Query(default=25, ge=1, le=100),
):
    project, membership = _project_for_active_member(session, project_id, user.user_id)
    if membership.role != ProjectRole.LEADER:
        raise ForbiddenError(
            "Project leadership is required to view repository connection settings"
        )
    query = select(GitHubRepositoryConnection).where(
        GitHubRepositoryConnection.project_id == project_id
    )
    if after is not None:
        query = query.where(GitHubRepositoryConnection.id > after)
    revision = session.exec(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    schema_available = revision in {
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }
    rows = (
        session.exec(query.order_by(GitHubRepositoryConnection.id).limit(limit + 1)).all()
        if schema_available
        else []
    )
    settings = get_settings()
    capability = "disabled"
    if settings.github_integration_enabled:
        capability = "unavailable"
        if revision in {
            "0028_github_authorization",
            "0029_github_webhooks",
            "0030_github_development",
            "0031_invitation_outbox",
        }:
            with httpx.Client(trust_env=False) as client:
                try:
                    GitHubApp(settings, client)
                except ProviderFailure:
                    pass
                else:
                    capability = "available"
    response.headers["Cache-Control"] = "private, no-store"
    return GitHubCapability(
        capability=capability,
        archived=project.archived_at is not None,
        connections=[
            ConnectionStatus(
                id=row.id,
                state=row.state,
                authorized_at=row.authorized_at,
                ended_at=row.ended_at,
            )
            for row in rows[:limit]
        ],
        next_cursor=rows[limit - 1].id if len(rows) > limit else None,
    )
