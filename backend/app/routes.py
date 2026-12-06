from datetime import date
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import select

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.models import Membership, TaskPriority, TaskStatus, User
from backend.app.schemas import (
    LeadershipTransferRead,
    LeadershipTransferRequest,
    MembershipCreate,
    MembershipHistoryRead,
    MembershipRead,
    MembershipRoleUpdate,
    MilestoneCreate,
    MilestoneRead,
    MilestoneUpdate,
    ProjectCreate,
    ProjectMemberRead,
    ProjectRead,
    ProjectUpdate,
    SortOrder,
    TaskActivityPage,
    TaskCreate,
    TaskPage,
    TaskRead,
    TaskSortField,
    TaskUpdate,
    TokenResponse,
    UserCreate,
    UserRead,
)
from backend.app.security import create_access_token, hash_password, verify_password
from backend.app.services import (
    DuplicateEmailError,
    add_project_member,
    archive_milestone,
    archive_project,
    change_member_role,
    create_milestone,
    create_project_with_leader,
    create_task,
    get_project_for_member,
    get_project_milestone,
    get_project_task,
    list_active_project_members,
    list_membership_history,
    list_project_milestones,
    list_project_tasks,
    list_projects_for_user,
    list_task_activity,
    register_user,
    remove_project_member,
    transfer_project_leadership,
    update_milestone,
    update_project,
    update_task,
)

router = APIRouter(prefix="/api/v1")


def _membership_read(membership: Membership) -> MembershipRead:
    return MembershipRead(
        id=membership.id,
        project_id=membership.project_id,
        user_id=membership.user_id,
        role=membership.role,
        joined_at=membership.joined_at,
    )


@router.post("/auth/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(data: UserCreate, session: SessionDep) -> User:
    try:
        return register_user(session, str(data.email), hash_password(data.password))
    except DuplicateEmailError:
        raise HTTPException(
            status_code=409, detail="An account with this email already exists"
        ) from None


@router.post("/auth/login", response_model=TokenResponse)
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()], session: SessionDep
) -> TokenResponse:
    user = session.exec(select(User).where(User.email == form.username.lower())).first()
    if user is None or not user.is_active or not verify_password(form.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    return TokenResponse(access_token=create_access_token(user.id))


@router.get("/auth/me", response_model=UserRead)
def me(user: CurrentUser) -> User:
    return user


@router.post("/projects", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(data: ProjectCreate, user: CurrentUser, session: SessionDep) -> ProjectRead:
    project, membership = create_project_with_leader(session, user, data)
    return ProjectRead(
        **project.model_dump(), current_membership_id=membership.id
    )


@router.get("/projects", response_model=list[ProjectRead])
def get_projects(user: CurrentUser, session: SessionDep) -> list[ProjectRead]:
    projects = list_projects_for_user(session, user.id)
    return [
        ProjectRead(
            **project.model_dump(),
            current_membership_id=session.exec(
                select(Membership.id).where(
                    Membership.project_id == project.id,
                    Membership.user_id == user.id,
                    Membership.left_at.is_(None),
                )
            ).first(),
        )
        for project in projects
    ]


@router.get("/projects/{project_id}", response_model=ProjectRead)
def get_project_detail(project_id: UUID, user: CurrentUser, session: SessionDep) -> ProjectRead:
    project, membership = get_project_for_member(session, project_id, user.id)
    return ProjectRead(**project.model_dump(), current_membership_id=membership.id)


@router.patch("/projects/{project_id}", response_model=ProjectRead)
def update_project_detail(
    project_id: UUID, data: ProjectUpdate, user: CurrentUser, session: SessionDep
) -> ProjectRead:
    project, leader_membership_id = update_project(session, user.id, project_id, data)
    return ProjectRead(**project.model_dump(), current_membership_id=leader_membership_id)


@router.post("/projects/{project_id}/archive", response_model=ProjectRead)
def archive_project_route(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> ProjectRead:
    project = archive_project(session, user.id, project_id)
    membership = session.exec(
        select(Membership).where(
            Membership.project_id == project_id,
            Membership.user_id == user.id,
            Membership.left_at.is_(None),
        )
    ).first()
    return ProjectRead(**project.model_dump(), current_membership_id=membership.id)


@router.get("/projects/{project_id}/members", response_model=list[ProjectMemberRead])
def get_project_members(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[ProjectMemberRead]:
    rows = list_active_project_members(session, project_id, user.id)
    return [
        ProjectMemberRead(
            membership_id=membership.id,
            project_id=membership.project_id,
            user_id=membership.user_id,
            email=member.email,
            role=membership.role,
            joined_at=membership.joined_at,
        )
        for membership, member in rows
    ]


@router.get(
    "/projects/{project_id}/memberships/history", response_model=list[MembershipHistoryRead]
)
def get_project_membership_history(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[MembershipHistoryRead]:
    return [
        MembershipHistoryRead(
            membership_id=membership.id,
            project_id=membership.project_id,
            user_id=membership.user_id,
            role=membership.role,
            joined_at=membership.joined_at,
            left_at=membership.left_at,
        )
        for membership in list_membership_history(session, project_id, user.id)
    ]


@router.post(
    "/projects/{project_id}/memberships",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
)
def add_project_member_route(
    project_id: UUID, data: MembershipCreate, user: CurrentUser, session: SessionDep
) -> MembershipRead:
    membership = add_project_member(
        session, user.id, project_id, data.user_id, data.role
    )
    return _membership_read(membership)


@router.patch(
    "/projects/{project_id}/members/{user_id}/role", response_model=MembershipRead
)
def change_project_member_role(
    project_id: UUID,
    user_id: UUID,
    data: MembershipRoleUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> MembershipRead:
    membership = change_member_role(session, user.id, project_id, user_id, data.role)
    return _membership_read(membership)


@router.delete(
    "/projects/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT
)
def remove_project_member_route(
    project_id: UUID, user_id: UUID, user: CurrentUser, session: SessionDep
) -> Response:
    remove_project_member(session, user.id, project_id, user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/projects/{project_id}/leadership-transfer", response_model=LeadershipTransferRead
)
def transfer_project_leadership_route(
    project_id: UUID,
    data: LeadershipTransferRequest,
    user: CurrentUser,
    session: SessionDep,
) -> LeadershipTransferRead:
    current_leader, outgoing_leader = transfer_project_leadership(
        session, user.id, project_id, data.successor_user_id
    )
    return LeadershipTransferRead(
        current_leader=_membership_read(current_leader),
        outgoing_leader=_membership_read(outgoing_leader),
    )


@router.post(
    "/projects/{project_id}/milestones",
    response_model=MilestoneRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_milestone(
    project_id: UUID, data: MilestoneCreate, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return create_milestone(session, user.id, project_id, data)


@router.get(
    "/projects/{project_id}/milestones", response_model=list[MilestoneRead]
)
def get_project_milestones(
    project_id: UUID, user: CurrentUser, session: SessionDep
) -> list[MilestoneRead]:
    return list_project_milestones(session, project_id, user.id)


@router.get(
    "/projects/{project_id}/milestones/{milestone_id}", response_model=MilestoneRead
)
def get_project_milestone_route(
    project_id: UUID, milestone_id: UUID, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return get_project_milestone(session, project_id, user.id, milestone_id)


@router.patch(
    "/projects/{project_id}/milestones/{milestone_id}", response_model=MilestoneRead
)
def update_project_milestone(
    project_id: UUID,
    milestone_id: UUID,
    data: MilestoneUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> MilestoneRead:
    return update_milestone(session, user.id, project_id, milestone_id, data)


@router.post(
    "/projects/{project_id}/milestones/{milestone_id}/archive",
    response_model=MilestoneRead,
)
def archive_project_milestone(
    project_id: UUID, milestone_id: UUID, user: CurrentUser, session: SessionDep
) -> MilestoneRead:
    return archive_milestone(session, user.id, project_id, milestone_id)


@router.post(
    "/projects/{project_id}/tasks",
    response_model=TaskRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_task(
    project_id: UUID, data: TaskCreate, user: CurrentUser, session: SessionDep
) -> TaskRead:
    return create_task(session, user.id, project_id, data)


@router.get("/projects/{project_id}/tasks", response_model=TaskPage)
def get_project_tasks(
    project_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    task_status: Annotated[TaskStatus | None, Query(alias="status")] = None,
    assignee_user_id: UUID | None = None,
    milestone_id: UUID | None = None,
    priority: TaskPriority | None = None,
    due_before: date | None = None,
    due_after: date | None = None,
    sort_by: TaskSortField = "created_at",
    sort_order: SortOrder = "desc",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TaskPage:
    if due_after is not None and due_before is not None and due_after > due_before:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="due_after must be on or before due_before",
        )
    tasks, total = list_project_tasks(
        session,
        project_id,
        user.id,
        task_status=task_status,
        assignee_user_id=assignee_user_id,
        milestone_id=milestone_id,
        priority=priority,
        due_before=due_before,
        due_after=due_after,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )
    return TaskPage(items=tasks, total=total, limit=limit, offset=offset)


@router.get(
    "/projects/{project_id}/tasks/{task_id}", response_model=TaskRead
)
def get_project_task_route(
    project_id: UUID, task_id: UUID, user: CurrentUser, session: SessionDep
) -> TaskRead:
    return get_project_task(session, project_id, user.id, task_id)


@router.patch(
    "/projects/{project_id}/tasks/{task_id}", response_model=TaskRead
)
def update_project_task(
    project_id: UUID,
    task_id: UUID,
    data: TaskUpdate,
    user: CurrentUser,
    session: SessionDep,
) -> TaskRead:
    return update_task(session, user.id, project_id, task_id, data)


@router.get(
    "/projects/{project_id}/tasks/{task_id}/activity",
    response_model=TaskActivityPage,
)
def get_project_task_activity(
    project_id: UUID,
    task_id: UUID,
    user: CurrentUser,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TaskActivityPage:
    activities, total = list_task_activity(
        session, project_id, user.id, task_id, limit=limit, offset=offset
    )
    return TaskActivityPage(
        items=activities, total=total, limit=limit, offset=offset
    )
