from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import select

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.models import Membership, User
from backend.app.schemas import (
    LeadershipTransferRead,
    LeadershipTransferRequest,
    MembershipCreate,
    MembershipHistoryRead,
    MembershipRead,
    MembershipRoleUpdate,
    ProjectCreate,
    ProjectMemberRead,
    ProjectRead,
    ProjectUpdate,
    TokenResponse,
    UserCreate,
    UserRead,
)
from backend.app.security import create_access_token, hash_password, verify_password
from backend.app.services import (
    DuplicateEmailError,
    add_project_member,
    archive_project,
    change_member_role,
    create_project_with_leader,
    get_project_for_member,
    list_active_project_members,
    list_membership_history,
    list_projects_for_user,
    register_user,
    remove_project_member,
    transfer_project_leadership,
    update_project,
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
