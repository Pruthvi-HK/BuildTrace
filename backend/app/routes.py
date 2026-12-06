from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import select

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.models import Membership, User
from backend.app.schemas import (
    ProjectCreate,
    ProjectRead,
    TokenResponse,
    UserCreate,
    UserRead,
)
from backend.app.security import create_access_token, hash_password, verify_password
from backend.app.services import (
    DuplicateEmailError,
    create_project_with_leader,
    list_projects_for_user,
    register_user,
)

router = APIRouter(prefix="/api/v1")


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
