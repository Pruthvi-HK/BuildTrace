from datetime import date, datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import ConfigDict, EmailStr, StrictBool, field_validator, model_validator
from sqlmodel import Field, SQLModel

from backend.app.models import (
    EvidenceReviewDecision,
    EvidenceScanStatus,
    EvidenceSubmissionStatus,
    MilestoneStatus,
    OrganizationRole,
    OrganizationState,
    OrganizationType,
    ProjectRole,
    ProjectType,
    TaskActivityType,
    TaskPriority,
    TaskStatus,
)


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


class OrganizationCreate(SQLModel):
    organization_type: OrganizationType
    name: str = Field(min_length=1, max_length=160)

    @field_validator("name")
    @classmethod
    def organization_name_trimmed(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Organization name cannot be blank")
        return value


class OrganizationUpdate(SQLModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)

    @model_validator(mode="after")
    def require_change(self) -> "OrganizationUpdate":
        if not self.model_fields_set or self.name is None:
            raise ValueError("A name change is required")
        self.name = self.name.strip()
        if not self.name:
            raise ValueError("Organization name cannot be blank")
        return self


class OrganizationLifecycleRequest(SQLModel):
    state: OrganizationState


OrganizationLifecycleReason = Literal[
    "member_request", "policy", "security", "organization_closure"
]


class OrganizationLifecycleAction(SQLModel):
    reason_code: OrganizationLifecycleReason


class OrganizationLifecycleResult(SQLModel):
    state: OrganizationState
    event_id: UUID


class OrganizationRead(SQLModel):
    id: UUID
    organization_type: OrganizationType
    name: str
    state: OrganizationState
    created_at: datetime
    updated_at: datetime
    suspended_at: datetime | None
    archived_at: datetime | None
    current_role: OrganizationRole | None = None


class OrganizationMemberRead(SQLModel):
    id: UUID
    membership_id: UUID
    user_id: UUID
    generation: int
    role: OrganizationRole
    state: str
    created_at: datetime
    updated_at: datetime
    suspended_at: datetime | None
    offboarded_at: datetime | None


class OrganizationRoleChange(SQLModel):
    role: OrganizationRole


class DepartmentCreate(SQLModel):
    name: str = Field(min_length=1, max_length=120)


class DepartmentRead(SQLModel):
    id: UUID
    organization_id: UUID
    name: str
    state: str
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


class TeamCreate(SQLModel):
    name: str = Field(min_length=1, max_length=120)
    department_id: UUID | None = None


class DepartmentUpdate(SQLModel):
    name: str = Field(min_length=1, max_length=120)


class TeamUpdate(SQLModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    department_id: UUID | None = None

    @model_validator(mode="after")
    def require_change(self) -> "TeamUpdate":
        if not self.model_fields_set:
            raise ValueError("At least one team field must be provided")
        if "name" in self.model_fields_set:
            if self.name is None or not self.name.strip():
                raise ValueError("Team name cannot be blank")
            self.name = self.name.strip()
        return self


class TeamRead(SQLModel):
    id: UUID
    organization_id: UUID
    department_id: UUID | None
    name: str
    state: str
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


class OwnershipTransferRequest(SQLModel):
    target_user_id: UUID


class OrganizationInvitationCreate(SQLModel):
    email: EmailStr


class OrganizationInvitationAccept(SQLModel):
    token: str = Field(min_length=40, max_length=128)


class OrganizationInvitationClaim(SQLModel):
    token: str = Field(min_length=40, max_length=128)
    email: EmailStr
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def invitation_password_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password cannot be blank")
        return value


class OrganizationInvitationRead(SQLModel):
    id: UUID
    organization_id: UUID
    role: OrganizationRole
    state: str
    created_at: datetime
    expires_at: datetime


class EmailIdentifierRequest(SQLModel):
    email: EmailStr


class TokenPasswordRedemption(SQLModel):
    token: str = Field(min_length=40, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password cannot be blank")
        return value


class EmailChangeRequest(SQLModel):
    new_email: EmailStr
    current_password: str = Field(min_length=1, max_length=128)


class EmailChangeConfirmation(SQLModel):
    token: str = Field(min_length=40, max_length=128)
    new_email: EmailStr


class PasswordChangeRequest(SQLModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password cannot be blank")
        return value


class LifecycleConfirmationRequest(SQLModel):
    current_password: str = Field(min_length=1, max_length=128)
    confirmation: StrictBool


class ReactivationRequest(EmailIdentifierRequest):
    pass


class ReactivationRedemption(SQLModel):
    token: str = Field(min_length=40, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password cannot be blank")
        return value


class LifecycleReceipt(SQLModel):
    accepted: StrictBool = True
    operation_id: UUID


class ProjectCreate(SQLModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=5000)
    organization_id: UUID | None = None
    project_type: ProjectType = ProjectType.ACADEMIC
    department_id: UUID | None = None
    team_id: UUID | None = None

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
    organization_id: UUID | None = None
    project_type: ProjectType = ProjectType.ACADEMIC
    department_id: UUID | None = None
    team_id: UUID | None = None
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


class EmergencySuccessorDesignationRequest(SQLModel):
    successor_user_id: UUID


class EmergencySuccessorDesignationRead(SQLModel):
    id: UUID
    project_id: UUID
    designating_leader_user_id: UUID
    designating_leader_membership_id: UUID
    nominee_user_id: UUID
    nominee_membership_id: UUID
    nominee_membership_epoch: int
    state: str
    created_at: datetime
    expires_at: datetime
    accepted_at: datetime | None
    resolved_at: datetime | None


class MilestoneCreate(SQLModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=5000)
    target_date: date | None = None
    position: int = Field(default=0, ge=0)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Milestone name cannot be blank")
        return value.strip()


class MilestoneUpdate(SQLModel):
    name: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=5000)
    target_date: date | None = None
    position: int | None = Field(default=None, ge=0)
    status: MilestoneStatus | None = None

    @model_validator(mode="after")
    def validate_patch(self) -> "MilestoneUpdate":
        if not self.model_fields_set:
            raise ValueError("At least one milestone field must be provided")
        if "name" in self.model_fields_set:
            if self.name is None or not self.name.strip():
                raise ValueError("Milestone name cannot be blank")
            self.name = self.name.strip()
        for field in ("description", "position", "status"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"Milestone {field} cannot be null")
        return self


class MilestoneRead(SQLModel):
    id: UUID
    project_id: UUID
    name: str
    description: str
    target_date: date | None
    position: int
    status: MilestoneStatus
    created_by_user_id: UUID
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


class TaskCreate(SQLModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    assignee_user_id: UUID
    milestone_id: UUID | None = None
    priority: TaskPriority = TaskPriority.MEDIUM
    due_date: date | None = None

    @field_validator("title")
    @classmethod
    def title_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Task title cannot be blank")
        return value.strip()


class TaskUpdate(SQLModel):
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: TaskStatus | None = None
    priority: TaskPriority | None = None
    due_date: date | None = None
    assignee_user_id: UUID | None = None
    milestone_id: UUID | None = None

    @model_validator(mode="after")
    def validate_patch(self) -> "TaskUpdate":
        if not self.model_fields_set:
            raise ValueError("At least one task field must be provided")
        if "title" in self.model_fields_set:
            if self.title is None or not self.title.strip():
                raise ValueError("Task title cannot be blank")
            self.title = self.title.strip()
        if "assignee_user_id" in self.model_fields_set and self.assignee_user_id is None:
            raise ValueError("Task assignee cannot be null")
        for field in ("description", "status", "priority"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"Task {field} cannot be null")
        return self


class TaskRead(SQLModel):
    id: UUID
    project_id: UUID
    milestone_id: UUID | None
    title: str
    description: str
    status: TaskStatus
    priority: TaskPriority
    due_date: date | None
    assignee_user_id: UUID
    created_by_user_id: UUID
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None


class TaskActivityRead(SQLModel):
    id: UUID
    task_id: UUID
    actor_user_id: UUID
    event_type: TaskActivityType
    old_values: dict[str, object]
    new_values: dict[str, object]
    created_at: datetime


class TaskPage(SQLModel):
    items: list[TaskRead]
    total: int
    limit: int
    offset: int


class TaskActivityPage(SQLModel):
    items: list[TaskActivityRead]
    total: int
    limit: int
    offset: int


class EvidenceFileRead(SQLModel):
    id: UUID
    original_filename: str
    media_type: str
    byte_size: int
    sha256: str
    scan_status: EvidenceScanStatus
    created_at: datetime


class EvidenceReviewStatus(StrEnum):
    SUBMITTED = "submitted"
    APPROVED = "approved"
    CHANGES_REQUESTED = "changes_requested"
    REJECTED = "rejected"


class EvidenceReviewCreate(SQLModel):
    model_config = ConfigDict(extra="forbid")

    decision: EvidenceReviewDecision
    feedback: str | None = None

    @model_validator(mode="after")
    def validate_feedback(self) -> "EvidenceReviewCreate":
        if self.feedback is not None:
            self.feedback = self.feedback.strip()
            if not self.feedback:
                raise ValueError("Feedback cannot be blank when supplied")
            if len(self.feedback) > 5000:
                raise ValueError("Feedback cannot exceed 5000 characters")
        if self.decision != EvidenceReviewDecision.APPROVED and self.feedback is None:
            raise ValueError("Feedback is required for this review decision")
        return self


class EvidenceReviewRead(SQLModel):
    id: UUID
    project_id: UUID
    submission_id: UUID
    reviewer_user_id: UUID
    decision: EvidenceReviewDecision
    feedback: str | None
    created_at: datetime


class EvidenceReviewCreatedRead(EvidenceReviewRead):
    """Review creation response with its derived final evidence status."""

    review_status: EvidenceReviewDecision


class EvidenceReviewHistoryRead(SQLModel):
    submission_id: UUID
    items: list[EvidenceReviewRead]


class EvidenceReviewQueueItem(SQLModel):
    submission_id: UUID
    project_id: UUID
    task_id: UUID
    task_title: str
    submitted_by_user_id: UUID
    explanation: str
    submitted_at: datetime
    files: list[EvidenceFileRead]


class EvidenceReviewQueuePage(SQLModel):
    items: list[EvidenceReviewQueueItem]
    total: int
    limit: int
    offset: int


class EvidenceSubmissionRead(SQLModel):
    id: UUID
    project_id: UUID
    task_id: UUID
    submitted_by_user_id: UUID
    explanation: str
    status: EvidenceSubmissionStatus
    review_status: EvidenceReviewStatus
    created_at: datetime
    files: list[EvidenceFileRead]


class EvidenceSubmissionPage(SQLModel):
    items: list[EvidenceSubmissionRead]
    total: int
    limit: int
    offset: int


TaskSortField = Literal["status", "assignee", "milestone", "priority", "due_date", "created_at"]
SortOrder = Literal["asc", "desc"]
