"""Authenticated project report previews and directly generated downloads."""

import logging
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from threading import BoundedSemaphore
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Response
from sqlmodel import Session

from backend.app.dashboard_routes import PERSONAL_PROJECT_BUDGET, organization_dashboard
from backend.app.demonstration import require_full_deployment
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.organization_services import _authorize, _lock_org
from backend.app.report_catalogue import MAX_ROWS, Catalogue, Filters, Snapshot, materialize
from backend.app.report_exports import MEDIA, Format, render_report
from backend.app.reporting import summarize_tasks
from backend.app.services import _project_for_active_member, list_projects_for_user, lock_accounts

router = APIRouter(prefix="/api/v1")
render_slots = BoundedSemaphore(2)
audit = logging.getLogger("uvicorn.error")
PRIVATE = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}


@router.post("/projects/{project_id}/reports/{category}/preview")
def preview(
    project_id: UUID,
    category: Catalogue,
    filters: Filters,
    session: SessionDep,
    user: CurrentUser,
    response: Response,
    limit: int = Query(25, ge=1, le=50),
    offset: int = Query(0, ge=0, le=10000),
):
    data = materialize(
        session, project_id, user.user_id, category, filters, limit=limit, offset=offset
    )
    return _preview(data, response)


@router.post("/projects/{project_id}/reports/{category}/export/{format}")
def export(
    project_id: UUID,
    category: Catalogue,
    format: Format,
    filters: Filters,
    session: SessionDep,
    user: CurrentUser,
):
    def reauthorize():
        return _project_for_active_member(session, project_id, user.user_id)[1].id

    return _download(
        session,
        user,
        "project",
        project_id,
        category,
        format,
        lambda: materialize(session, project_id, user.user_id, category, filters, limit=MAX_ROWS),
        reauthorize,
    )


def _preview(snapshot: Snapshot, response: Response):
    response.headers.update(PRIVATE)
    body = asdict(snapshot)
    del body["authorization"]
    return body


def _download(
    session: Session,
    user: CurrentUser,
    scope: str,
    scope_id: UUID,
    category: str,
    format: Format,
    load: Callable[[], Snapshot],
    reauthorize: Callable[[], UUID | tuple[UUID, ...] | None],
):
    if format == "pdf":
        require_full_deployment()
    if not render_slots.acquire(blocking=False):
        raise HTTPException(503, "Report generation is busy. Try again shortly.")
    outcome = "failed"
    try:
        data = load()
        session.rollback()
        if data.more:
            outcome = "limit"
            raise HTTPException(413, f"Export exceeds {MAX_ROWS} rows. Narrow the filters.")
        try:
            payload = render_report(data, format)
        except TimeoutError as error:
            raise HTTPException(503, "Report generation timed out. Narrow the filters.") from error
        except ValueError as error:
            raise HTTPException(
                413, "Report cannot fit this format. Narrow the filters."
            ) from error
        if reauthorize() != data.authorization:
            raise HTTPException(404, "Project report unavailable.")
        session.rollback()
        outcome = "generated"
        return Response(
            payload,
            media_type=MEDIA[format],
            headers={
                **PRIVATE,
                "Content-Disposition": f'attachment; filename="buildtrace-{category}.{format}"',
            },
        )
    finally:
        render_slots.release()
        audit.info(
            "report_export at=%s actor=%s scope=%s scope_id=%s category=%s format=%s outcome=%s",
            datetime.now(UTC).isoformat(),
            user.user_id,
            scope,
            scope_id,
            category,
            format,
            outcome,
        )


def _personal_scope(session: Session, actor_id: UUID):
    projects = list_projects_for_user(session, actor_id, candidate_budget=PERSONAL_PROJECT_BUDGET)
    bindings = tuple(sorted(session.info["authorized_project_memberships"].values()))
    return projects, bindings


def _personal_summary(session: Session, actor_id: UUID):
    projects, bindings = _personal_scope(session, actor_id)
    summary = summarize_tasks(
        session,
        [p.id for p in projects],
        [p.id for p in projects if p.archived_at is None],
        actor_id,
    )
    return Snapshot(
        "Personal work summary",
        "My work across authorized projects",
        "personal",
        datetime.now(UTC),
        {},
        (
            "Projects",
            "Tasks",
            "To do",
            "In progress",
            "Blocked",
            "Completed",
            "Overdue",
            "Upcoming",
        ),
        (
            (
                len(projects),
                summary.total,
                summary.todo,
                summary.in_progress,
                summary.blocked,
                summary.completed,
                summary.overdue,
                summary.upcoming,
            ),
        ),
        False,
        bindings,
    )


@router.post("/reports/personal/preview")
def personal_preview(session: SessionDep, user: CurrentUser, response: Response):
    return _preview(_personal_summary(session, user.user_id), response)


@router.post("/reports/personal/export/{format}")
def personal_export(session: SessionDep, user: CurrentUser, format: Format):
    return _download(
        session,
        user,
        "personal",
        user.user_id,
        "personal-work",
        format,
        lambda: _personal_summary(session, user.user_id),
        lambda: _personal_scope(session, user.user_id)[1],
    )


def _organization_episode(session: Session, user: CurrentUser, org_id: UUID):
    org = _lock_org(session, org_id)
    lock_accounts(session, {user.user_id})
    return _authorize(session, org, user)[2].id


def _organization_summary(session: Session, user: CurrentUser, org_id: UUID):
    episode = _organization_episode(session, user, org_id)
    dashboard = organization_dashboard(org_id, session, user)
    return Snapshot(
        "Organization directory summary",
        dashboard.name,
        "organization",
        datetime.now(UTC),
        {},
        ("State", "Active members", "Suspended members", "Active departments", "Active teams"),
        (
            (
                dashboard.state,
                dashboard.active_members,
                dashboard.suspended_members,
                dashboard.active_departments,
                dashboard.active_teams,
            ),
        ),
        False,
        episode,
    )


@router.post("/organizations/{organization_id}/reports/preview")
def organization_preview(
    organization_id: UUID, session: SessionDep, user: CurrentUser, response: Response
):
    return _preview(_organization_summary(session, user, organization_id), response)


@router.post("/organizations/{organization_id}/reports/export/{format}")
def organization_export(
    organization_id: UUID, session: SessionDep, user: CurrentUser, format: Format
):
    return _download(
        session,
        user,
        "organization",
        organization_id,
        "organization-directory",
        format,
        lambda: _organization_summary(session, user, organization_id),
        lambda: _organization_episode(session, user, organization_id),
    )
