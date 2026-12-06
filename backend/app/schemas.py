from datetime import datetime
from uuid import UUID

from pydantic import EmailStr, field_validator, model_validator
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


class ProjectUpdate(SQLModel):
    name: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=5000)

    @model_validator(mode="after")
    def validate_patch(self) -> "ProjectUpdate":
        if not self.model_fields_set:
            raise ValueError("At least one project field must be provided")
        if "name" in self.model_fields_set:
            if self.name is None or not self.name.strip():
                raise ValueError("Project name cannot be blank")
            self.name = self.name.strip()
        if "description" in self.model_fields_set and self.description is None:
            raise ValueError("Project description cannot be null")
        return self


class MembershipRead(SQLModel):
    id: UUID
    project_id: UUID
    user_id: UUID
    role: ProjectRole
    joined_at: datetime


class ProjectMemberRead(SQLModel):
    membership_id: UUID
    project_id: UUID
    user_id: UUID
    email: EmailStr
    role: ProjectRole
    joined_at: datetime


class MembershipHistoryRead(SQLModel):
    membership_id: UUID
    project_id: UUID
    user_id: UUID
    role: ProjectRole
    joined_at: datetime
    left_at: datetime | None


class MembershipCreate(SQLModel):
    user_id: UUID
    role: ProjectRole

    @field_validator("role")
    @classmethod
    def cannot_add_leader(cls, value: ProjectRole) -> ProjectRole:
        if value == ProjectRole.LEADER:
            raise ValueError("Leadership can only be granted through leadership transfer")
        return value


class MembershipRoleUpdate(SQLModel):
    role: ProjectRole

    @field_validator("role")
    @classmethod
    def cannot_assign_leader(cls, value: ProjectRole) -> ProjectRole:
        if value == ProjectRole.LEADER:
            raise ValueError("Leadership can only be granted through leadership transfer")
        return value


class LeadershipTransferRequest(SQLModel):
    successor_user_id: UUID


class LeadershipTransferRead(SQLModel):
    current_leader: MembershipRead
    outgoing_leader: MembershipRead
