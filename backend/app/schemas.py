from datetime import datetime
from uuid import UUID

from pydantic import EmailStr, field_validator
from sqlmodel import Field, SQLModel

from backend.app.models import ProjectRole


class UserCreate(SQLModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def password_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password cannot be blank")
        return value


class UserRead(SQLModel):
    id: UUID
    email: EmailStr
    created_at: datetime


class LoginRequest(SQLModel):
    email: EmailStr
    password: str


class TokenResponse(SQLModel):
    access_token: str
    token_type: str = "bearer"


class ProjectCreate(SQLModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=5000)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Project name cannot be blank")
        return value.strip()


class ProjectRead(SQLModel):
    id: UUID
    name: str
    description: str
    created_by_user_id: UUID
    created_at: datetime
    archived_at: datetime | None
    current_membership_id: UUID


class MembershipRead(SQLModel):
    id: UUID
    project_id: UUID
    user_id: UUID
    role: ProjectRole
    joined_at: datetime
