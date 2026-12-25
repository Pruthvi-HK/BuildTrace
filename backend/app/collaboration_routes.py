"""Versioned task collaboration endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Response

from backend.app import collaboration as service
from backend.app.collaboration_schemas import (
    ChecklistCreate,
    ChecklistItemRead,
    ChecklistOrder,
    ChecklistUpdate,
    CommentCreate,
    CommentEdit,
    CommentRead,
    RelatedTask,
    Schedule,
    TaskCollaborationRead,
    TemplateApply,
    TemplateCreate,
    TemplateRead,
)
from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.schemas import TaskCreate, TaskRead

router = APIRouter(prefix="/api/v1/projects", tags=["task collaboration"])
TASK = "/{project_id}/tasks/{task_id}"
TEMPLATES = "/{project_id}/task-templates"
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=10000)]


@router.get(TASK + "/collaboration", response_model=TaskCollaborationRead)
def collaboration_detail(project_id: UUID, task_id: UUID, user: CurrentUser, session: SessionDep):
    return service.collaboration_detail(session, project_id, task_id, user.id)


@router.patch(TASK + "/schedule", response_model=Schedule)
def update_schedule(
    project_id: UUID, task_id: UUID, data: Schedule, user: CurrentUser, session: SessionDep
):
    return service.update_schedule(session, project_id, task_id, user.id, data)


@router.post(TASK + "/subtasks", response_model=TaskRead, status_code=201)
def create_subtask(
    project_id: UUID, task_id: UUID, data: TaskCreate, user: CurrentUser, session: SessionDep
):
    return service.create_subtask(session, project_id, task_id, user.id, data)


@router.delete(TASK + "/subtasks/{child_id}", status_code=204)
def detach_subtask(
    project_id: UUID, task_id: UUID, child_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.remove_relationship(session, project_id, task_id, user.id, child_id, "subtask")
    return Response(status_code=204)


@router.post(TASK + "/dependencies/{prerequisite_id}", response_model=RelatedTask, status_code=201)
def add_dependency(
    project_id: UUID, task_id: UUID, prerequisite_id: UUID, user: CurrentUser, session: SessionDep
):
    return service.add_dependency(session, project_id, task_id, user.id, prerequisite_id)


@router.delete(TASK + "/dependencies/{prerequisite_id}", status_code=204)
def remove_dependency(
    project_id: UUID, task_id: UUID, prerequisite_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.remove_relationship(
        session, project_id, task_id, user.id, prerequisite_id, "dependency"
    )
    return Response(status_code=204)


@router.post(TASK + "/checklist", response_model=ChecklistItemRead, status_code=201)
def add_checklist(
    project_id: UUID, task_id: UUID, data: ChecklistCreate, user: CurrentUser, session: SessionDep
):
    return service.add_checklist_item(session, project_id, task_id, user.id, data.label)


@router.post(TASK + "/checklist/reorder", response_model=list[ChecklistItemRead])
def reorder_checklist(
    project_id: UUID, task_id: UUID, data: ChecklistOrder, user: CurrentUser, session: SessionDep
):
    return service.reorder_checklist(session, project_id, task_id, user.id, data.item_ids)


@router.patch(TASK + "/checklist/{item_id}", response_model=ChecklistItemRead)
def update_checklist(
    project_id: UUID,
    task_id: UUID,
    item_id: UUID,
    data: ChecklistUpdate,
    user: CurrentUser,
    session: SessionDep,
):
    return service.update_checklist_item(session, project_id, task_id, user.id, item_id, data)


@router.delete(TASK + "/checklist/{item_id}", status_code=204)
def remove_checklist(
    project_id: UUID, task_id: UUID, item_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.update_checklist_item(session, project_id, task_id, user.id, item_id, None)
    return Response(status_code=204)


@router.post(TASK + "/collaborators/{member_id}", status_code=204)
def add_collaborator(
    project_id: UUID, task_id: UUID, member_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.change_participation(
        session, project_id, task_id, user.id, member_id, "collaborator", True
    )
    return Response(status_code=204)


@router.delete(TASK + "/collaborators/{member_id}", status_code=204)
def remove_collaborator(
    project_id: UUID, task_id: UUID, member_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.change_participation(
        session, project_id, task_id, user.id, member_id, "collaborator", False
    )
    return Response(status_code=204)


@router.post(TASK + "/watch", status_code=204)
def watch_task(project_id: UUID, task_id: UUID, user: CurrentUser, session: SessionDep) -> Response:
    service.change_participation(session, project_id, task_id, user.id, user.id, "watcher", True)
    return Response(status_code=204)


@router.delete(TASK + "/watch", status_code=204)
def unwatch_task(
    project_id: UUID, task_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.change_participation(session, project_id, task_id, user.id, user.id, "watcher", False)
    return Response(status_code=204)


@router.get(TASK + "/comments", response_model=list[CommentRead])
def list_comments(
    project_id: UUID,
    task_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
):
    return service.list_comments(session, project_id, task_id, user.id, limit, offset)


@router.post(TASK + "/comments", response_model=CommentRead, status_code=201)
def create_comment(
    project_id: UUID, task_id: UUID, data: CommentCreate, user: CurrentUser, session: SessionDep
):
    return service.create_comment(session, project_id, task_id, user.id, data)


@router.patch(TASK + "/comments/{comment_id}", response_model=CommentRead)
def edit_comment(
    project_id: UUID,
    task_id: UUID,
    comment_id: UUID,
    data: CommentEdit,
    user: CurrentUser,
    session: SessionDep,
):
    return service.change_comment(session, project_id, task_id, user.id, comment_id, data.body)


@router.delete(TASK + "/comments/{comment_id}", status_code=204)
def remove_comment(
    project_id: UUID, task_id: UUID, comment_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.change_comment(session, project_id, task_id, user.id, comment_id, None)
    return Response(status_code=204)


@router.get(TEMPLATES, response_model=list[TemplateRead])
def list_templates(
    project_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
):
    return service.list_templates(session, project_id, user.id, limit, offset)


@router.post(TEMPLATES, response_model=TemplateRead, status_code=201)
def create_template(project_id: UUID, data: TemplateCreate, user: CurrentUser, session: SessionDep):
    return service.create_template(session, project_id, user.id, data)


@router.delete(TEMPLATES + "/{template_id}", status_code=204)
def archive_template(
    project_id: UUID, template_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    service.archive_template(session, project_id, user.id, template_id)
    return Response(status_code=204)


@router.post(TEMPLATES + "/{template_id}/apply", response_model=TaskRead, status_code=201)
def apply_template(
    project_id: UUID, template_id: UUID, data: TemplateApply, user: CurrentUser, session: SessionDep
):
    return service.apply_template(session, project_id, user.id, template_id, data)
