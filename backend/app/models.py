from datetime import UTC, date, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import declared_attr, deferred
from sqlmodel import Field, SQLModel

_PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_ID_COLUMN = Column(PGUUID(as_uuid=True), nullable=True)
_PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_GENERATION_COLUMN = Column(BigInteger, nullable=True)
_PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_ID_COLUMN = Column(PGUUID(as_uuid=True), nullable=True)
_PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_GENERATION_COLUMN = Column(BigInteger, nullable=True)
_PLATFORM_SECURITY_OPERATOR_SUSPENDED_AT_COLUMN = Column(DateTime(timezone=True), nullable=True)
_PLATFORM_SECURITY_OPERATOR_SUSPENSION_CASE_ID_COLUMN = Column(PGUUID(as_uuid=True), nullable=True)
_PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_ID_COLUMN = Column(PGUUID(as_uuid=True), nullable=True)
_PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_GENERATION_COLUMN = Column(BigInteger, nullable=True)
_PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATED_AT_COLUMN = Column(
    DateTime(timezone=True), nullable=True
)
_PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATION_EXPIRY_COLUMN = Column(
    DateTime(timezone=True), nullable=True
)
_PLATFORM_SECURITY_APPROVAL_CUSTODIAN_ID_COLUMN = Column(PGUUID(as_uuid=True), nullable=True)
_PLATFORM_SECURITY_APPROVAL_CUSTODIAN_GENERATION_COLUMN = Column(BigInteger, nullable=True)
_PLATFORM_SECURITY_APPROVAL_AUTHENTICATION_EXPIRY_COLUMN = Column(
    DateTime(timezone=True), nullable=True
)


def utc_now() -> datetime:
    return datetime.now(UTC)


class ProjectRole(StrEnum):
    LEADER = "leader"
    FACULTY_MENTOR = "faculty_mentor"
    STUDENT = "student"


class ProjectType(StrEnum):
    ACADEMIC = "academic"
    CORPORATE = "corporate"


class OrganizationType(StrEnum):
    ACADEMIC = "academic"
    CORPORATE = "corporate"


class OrganizationState(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"


class OrganizationRole(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class OrganizationMembershipState(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    OFFBOARDED = "offboarded"


class OrganizationAuditType(StrEnum):
    CREATED = "organization.created"
    LIFECYCLE_CHANGED = "organization.lifecycle_changed"
    MEMBER_JOINED = "organization.member.joined"
    MEMBER_ROLE_CHANGED = "organization.member.role_changed"
    MEMBER_SUSPENDED = "organization.member.suspended"
    MEMBER_RESTORED = "organization.member.restored"
    MEMBER_OFFBOARDED = "organization.member.offboarded"
    OWNER_TRANSFERRED = "organization.owner.transferred"
    DEPARTMENT_CHANGED = "organization.department.changed"
    TEAM_CHANGED = "organization.team.changed"
    INVITATION_CREATED = "organization.invitation.created"
    INVITATION_CANCELLED = "organization.invitation.cancelled"
    INVITATION_ACCEPTED = "organization.invitation.accepted"
    PROJECT_CREATED = "organization.project.created"
    PROJECT_CHANGED = "organization.project.changed"
    PROJECT_MEMBER_CHANGED = "organization.project.member_changed"
    PROJECT_LEADERSHIP_TRANSFERRED = "organization.project.leadership_transferred"
    PROJECT_CLEANUP = "organization.project.cleanup"


class OrganizationInvitationState(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class OrganizationDivisionState(StrEnum):
    ACTIVE = "active"
    ARCHIVED = "archived"


class MilestoneStatus(StrEnum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


class TaskStatus(StrEnum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    COMPLETED = "completed"


class TaskPriority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class TaskActivityType(StrEnum):
    CREATED = "created"
    UPDATED = "updated"
    STATUS_CHANGED = "status_changed"
    ASSIGNEE_CHANGED = "assignee_changed"
    MILESTONE_CHANGED = "milestone_changed"


class EvidenceSubmissionStatus(StrEnum):
    SUBMITTED = "submitted"


class EvidenceReviewDecision(StrEnum):
    APPROVED = "approved"
    CHANGES_REQUESTED = "changes_requested"
    REJECTED = "rejected"


class EmailVerificationState(StrEnum):
    PENDING_CLAIM = "pending_claim"
    VERIFIED = "verified"
    LEGACY_UNVERIFIED = "legacy_unverified"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"


class AccountRecoveryTokenPurpose(StrEnum):
    PASSWORD_RECOVERY = "password_recovery"
    NEW_ACCOUNT_CLAIM = "new_account_claim"
    EMAIL_CHANGE_VERIFICATION = "email_change_verification"
    ACCOUNT_REACTIVATION = "account_reactivation"
    ACCOUNT_EMERGENCY_RESTORATION = "account_emergency_restoration"


# Python 3.12 str.strip()/str.isspace() whitespace code points (Unicode 15.0).
# Keep this explicit in SQL so database validation does not depend on lc_ctype.
PYTHON_STRIP_WHITESPACE_SQL = " || ".join(
    f"chr({codepoint})"
    for codepoint in (
        9,
        10,
        11,
        12,
        13,
        28,
        29,
        30,
        31,
        32,
        133,
        160,
        5760,
        *range(8192, 8203),
        8232,
        8233,
        8239,
        8287,
        12288,
    )
)


class EvidenceScanStatus(StrEnum):
    NOT_SCANNED = "not_scanned"
    CLEAN = "clean"


class User(SQLModel, table=True):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("auth_version > 0", name="ck_users_positive_auth_version"),
        CheckConstraint("membership_epoch > 0", name="ck_users_positive_membership_epoch"),
        CheckConstraint(
            "email_verification_state IS NOT NULL OR anonymized_at IS NOT NULL",
            name="ck_users_verification_state_required",
        ),
        CheckConstraint(
            "email_verification_state IS NULL OR email_verification_state IN "
            "('pending_claim', 'verified', 'legacy_unverified', 'manual_review_required')",
            name="ck_users_valid_email_verification_state",
        ),
        CheckConstraint(
            "(anonymized_at IS NOT NULL AND is_active = false "
            "AND email_verification_state IS NULL AND email_verified_at IS NULL) "
            "OR (anonymized_at IS NULL AND email_verification_state IS NOT NULL "
            "AND email_verification_state IN ('pending_claim', 'verified', "
            "'legacy_unverified', 'manual_review_required') AND "
            "((email_verification_state = 'verified' AND email_verified_at IS NOT NULL) "
            "OR (email_verification_state <> 'verified' AND email_verified_at IS NULL)))",
            name="ck_users_verification_lifecycle_consistent",
        ),
        CheckConstraint(
            "deactivated_at IS NULL OR is_active = false",
            name="ck_users_deactivation_timestamp_consistent",
        ),
        CheckConstraint(
            "NOT (anonymized_at IS NOT NULL AND security_held_at IS NOT NULL)",
            name="ck_users_anonymized_not_security_held",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    email: str = Field(max_length=320, unique=True, index=True)
    password_hash: str = Field(max_length=255)
    is_active: bool = Field(default=True, nullable=False)
    auth_version: int = Field(
        default=1,
        sa_column=Column(BigInteger, nullable=False, server_default=text("1")),
    )
    membership_epoch: int = Field(
        default=1,
        sa_column=Column(BigInteger, nullable=False, server_default=text("1")),
    )
    email_verification_state: EmailVerificationState | None = Field(
        # Preserve the ORM's accepted transitional fixture/service default. New
        # public registration explicitly supplies pending_claim under schema v2.
        default=EmailVerificationState.LEGACY_UNVERIFIED,
        sa_column=Column(String(32), nullable=True, server_default=text("'pending_claim'")),
    )
    email_verified_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    security_held_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    deactivated_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    anonymized_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class Project(SQLModel, table=True):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint(
            "project_type IN ('academic', 'corporate')", name="ck_projects_valid_project_type"
        ),
        UniqueConstraint("id", "organization_id", name="uq_projects_id_organization_id"),
        ForeignKeyConstraint(
            ["organization_id", "department_id"],
            ["departments.organization_id", "departments.id"],
            name="fk_projects_department_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "team_id"],
            ["teams.organization_id", "teams.id"],
            name="fk_projects_team_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(organization_id IS NULL AND department_id IS NULL AND team_id IS NULL) OR "
            "organization_id IS NOT NULL",
            name="ck_projects_divisions_require_organization",
        ),
        Index("ix_projects_organization_id", "organization_id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    name: str = Field(max_length=160, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    organization_id: UUID | None = Field(
        default=None,
        foreign_key="organizations.id",
        ondelete="RESTRICT",
    )
    project_type: ProjectType = Field(
        default=ProjectType.ACADEMIC,
        sa_column=Column(String(16), nullable=False, server_default=text("'academic'")),
    )
    department_id: UUID | None = Field(sa_column=Column(PGUUID(as_uuid=True), nullable=True))
    team_id: UUID | None = Field(sa_column=Column(PGUUID(as_uuid=True), nullable=True))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)

    @declared_attr.directive
    def __mapper_args__(cls):
        # These Phase 6 columns are deferred so supported pre-0019 prepared
        # schemas can still load independent Project rows without selecting
        # columns that do not exist yet.
        return {
            "properties": {
                "department_id": deferred(cls.__table__.c.department_id),
                "team_id": deferred(cls.__table__.c.team_id),
            }
        }


class Organization(SQLModel, table=True):
    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint(
            "organization_type IN ('academic', 'corporate')",
            name="ck_organizations_valid_type",
        ),
        CheckConstraint(
            "state IN ('active', 'suspended', 'archived')",
            name="ck_organizations_valid_state",
        ),
        CheckConstraint(
            "length(name) BETWEEN 1 AND 160 AND name = btrim(name)",
            name="ck_organizations_name_trimmed_nonempty",
        ),
        CheckConstraint(
            "created_at <= updated_at AND "
            "((state = 'active' AND suspended_at IS NULL AND archived_at IS NULL) OR "
            "(state = 'suspended' AND suspended_at IS NOT NULL AND archived_at IS NULL) OR "
            "(state = 'archived' AND archived_at IS NOT NULL))",
            name="ck_organizations_lifecycle_timestamps",
        ),
        Index("ix_organizations_state_created", "state", "created_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_type: OrganizationType = Field(sa_column=Column(String(16), nullable=False))
    name: str = Field(max_length=160, nullable=False)
    state: OrganizationState = Field(
        default=OrganizationState.ACTIVE,
        sa_column=Column(String(16), nullable=False, server_default=text("'active'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    suspended_at: datetime | None = Field(default=None)
    archived_at: datetime | None = Field(default=None)


class OrganizationMembership(SQLModel, table=True):
    """Persistent organization/user identity across membership episodes."""

    __tablename__ = "organization_memberships"
    __table_args__ = (
        CheckConstraint("created_at <= updated_at", name="ck_organization_memberships_timestamps"),
        CheckConstraint(
            "authorization_generation > 0",
            name="ck_organization_memberships_positive_generation",
        ),
        UniqueConstraint("organization_id", "user_id", name="uq_organization_memberships_org_user"),
        UniqueConstraint("organization_id", "id", name="uq_organization_memberships_org_id"),
        UniqueConstraint(
            "organization_id", "id", "user_id", name="uq_organization_memberships_identity_binding"
        ),
        Index("ix_organization_memberships_user", "user_id", "organization_id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(
        foreign_key="organizations.id", ondelete="RESTRICT", nullable=False
    )
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    authorization_generation: int = Field(
        default=1,
        sa_column=Column(BigInteger, nullable=False, server_default=text("1")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class OrganizationMembershipEpisode(SQLModel, table=True):
    __tablename__ = "organization_membership_episodes"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_org_notice_source_scope"),
        CheckConstraint(
            "role IN ('owner', 'admin', 'member')", name="ck_org_membership_episodes_valid_role"
        ),
        CheckConstraint(
            "state IN ('active', 'suspended', 'offboarded')",
            name="ck_org_membership_episodes_valid_state",
        ),
        CheckConstraint("generation > 0", name="ck_org_membership_episodes_positive_generation"),
        CheckConstraint(
            "created_at <= updated_at AND "
            "((state = 'active' AND suspended_at IS NULL AND offboarded_at IS NULL) OR "
            "(state = 'suspended' AND suspended_at IS NOT NULL AND offboarded_at IS NULL) OR "
            "(state = 'offboarded' AND offboarded_at IS NOT NULL))",
            name="ck_org_membership_episodes_lifecycle_timestamps",
        ),
        UniqueConstraint(
            "organization_id",
            "id",
            "user_id",
            "generation",
            name="uq_org_membership_episode_provenance_binding",
        ),
        UniqueConstraint(
            "organization_id",
            "id",
            "membership_id",
            "user_id",
            "generation",
            name="uq_org_membership_episode_division_binding",
        ),
        ForeignKeyConstraint(
            ["organization_id", "membership_id", "user_id"],
            [
                "organization_memberships.organization_id",
                "organization_memberships.id",
                "organization_memberships.user_id",
            ],
            name="fk_org_membership_episode_identity",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_org_membership_one_current_episode",
            "membership_id",
            unique=True,
            postgresql_where=text("state IN ('active', 'suspended')"),
        ),
        Index(
            "uq_org_one_current_owner",
            "organization_id",
            unique=True,
            postgresql_where=text("role = 'owner' AND state IN ('active', 'suspended')"),
        ),
        Index(
            "ix_org_membership_episode_user_generation",
            "organization_id",
            "user_id",
            "generation",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    membership_id: UUID = Field(nullable=False)
    user_id: UUID = Field(nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    role: OrganizationRole = Field(sa_column=Column(String(16), nullable=False))
    state: OrganizationMembershipState = Field(
        default=OrganizationMembershipState.ACTIVE,
        sa_column=Column(String(16), nullable=False, server_default=text("'active'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    suspended_at: datetime | None = Field(default=None)
    offboarded_at: datetime | None = Field(default=None)


class OrganizationAuditEvent(SQLModel, table=True):
    __tablename__ = "organization_audit_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('organization.created', 'organization.lifecycle_changed', "
            "'organization.member.joined', 'organization.member.role_changed', "
            "'organization.member.suspended', 'organization.member.restored', "
            "'organization.member.offboarded', 'organization.owner.transferred', "
            "'organization.department.changed', 'organization.team.changed', "
            "'organization.invitation.created', 'organization.invitation.cancelled', "
            "'organization.invitation.accepted', 'organization.project.created', "
            "'organization.project.changed', 'organization.project.member_changed', "
            "'organization.project.leadership_transferred', 'organization.project.cleanup')",
            name="ck_organization_audit_events_valid_type",
        ),
        CheckConstraint(
            "actor_kind IN ('member', 'system') AND "
            "((actor_kind = 'system' AND actor_user_id IS NULL "
            "AND actor_membership_episode_id IS NULL AND actor_generation IS NULL) OR "
            "(actor_kind = 'member' AND actor_user_id IS NOT NULL "
            "AND actor_membership_episode_id IS NOT NULL AND actor_generation > 0))",
            name="ck_organization_audit_events_actor_binding",
        ),
        CheckConstraint(
            "(target_user_id IS NULL AND target_membership_episode_id IS NULL "
            "AND target_generation IS NULL) OR "
            "(target_user_id IS NOT NULL AND target_membership_episode_id IS NOT NULL "
            "AND target_generation > 0)",
            name="ck_organization_audit_events_target_binding",
        ),
        CheckConstraint(
            "jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 4096 "
            "AND metadata - ARRAY['organization_type', 'from_state', 'to_state', 'from_role', "
            "'to_role', 'reason_code', 'old_generation', 'new_generation', 'resource_kind', "
            "'resource_state', 'role', 'project_type', 'project_role', 'project_id']::text[] "
            "= '{}'::jsonb",
            name="ck_organization_audit_events_metadata_shape",
        ),
        ForeignKeyConstraint(
            ["organization_id", "actor_membership_episode_id", "actor_user_id", "actor_generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_org_audit_actor_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organization_id",
                "target_membership_episode_id",
                "target_user_id",
                "target_generation",
            ],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_org_audit_target_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_org_audit_organization",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name="fk_org_audit_actor_user", ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["target_user_id"], ["users.id"], name="fk_org_audit_target_user", ondelete="RESTRICT"
        ),
        Index("ix_organization_audit_events_org_time", "organization_id", "occurred_at", "id"),
        Index("ix_organization_audit_events_actor_time", "actor_user_id", "occurred_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(
        foreign_key="organizations.id", ondelete="RESTRICT", nullable=False
    )
    actor_kind: str = Field(max_length=16, nullable=False)
    actor_user_id: UUID | None = Field(default=None)
    actor_membership_episode_id: UUID | None = Field(default=None)
    actor_generation: int | None = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    event_type: OrganizationAuditType = Field(sa_column=Column(String(64), nullable=False))
    target_user_id: UUID | None = Field(default=None)
    target_membership_episode_id: UUID | None = Field(default=None)
    target_generation: int | None = Field(default=None, sa_column=Column(BigInteger, nullable=True))
    correlation_id: UUID = Field(nullable=False)
    occurred_at: datetime = Field(default_factory=utc_now, nullable=False)
    event_metadata: dict[str, object] = Field(
        default_factory=dict,
        sa_column=Column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    )


class Department(SQLModel, table=True):
    __tablename__ = "departments"
    __table_args__ = (
        CheckConstraint("state IN ('active', 'archived')", name="ck_departments_state"),
        CheckConstraint(
            "length(name) BETWEEN 1 AND 120 AND name = btrim(name)", name="ck_departments_name"
        ),
        UniqueConstraint("organization_id", "id", name="uq_departments_org_id"),
        UniqueConstraint("organization_id", "name_key", name="uq_departments_org_name"),
        ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        Index("ix_departments_org_state", "organization_id", "state", "name_key"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    name: str = Field(max_length=120, nullable=False)
    name_key: str = Field(max_length=120, nullable=False)
    state: OrganizationDivisionState = Field(
        default=OrganizationDivisionState.ACTIVE,
        sa_column=Column(String(16), nullable=False, server_default=text("'active'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


class Team(SQLModel, table=True):
    __tablename__ = "teams"
    __table_args__ = (
        CheckConstraint("state IN ('active', 'archived')", name="ck_teams_state"),
        CheckConstraint(
            "length(name) BETWEEN 1 AND 120 AND name = btrim(name)", name="ck_teams_name"
        ),
        UniqueConstraint("organization_id", "id", name="uq_teams_org_id"),
        UniqueConstraint("organization_id", "name_key", name="uq_teams_org_name"),
        ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["organization_id", "department_id"],
            ["departments.organization_id", "departments.id"],
            name="fk_teams_department_tenant",
            ondelete="RESTRICT",
        ),
        Index("ix_teams_org_state", "organization_id", "state", "name_key"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    department_id: UUID | None = Field(default=None)
    name: str = Field(max_length=120, nullable=False)
    name_key: str = Field(max_length=120, nullable=False)
    state: OrganizationDivisionState = Field(
        default=OrganizationDivisionState.ACTIVE,
        sa_column=Column(String(16), nullable=False, server_default=text("'active'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


class DepartmentMembershipEpisode(SQLModel, table=True):
    __tablename__ = "department_membership_episodes"
    __table_args__ = (
        CheckConstraint(
            "generation > 0 AND state IN ('active','ended')",
            name="ck_department_membership_state_generation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "department_id"],
            ["departments.organization_id", "departments.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "membership_episode_id", "membership_id", "user_id", "generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.membership_id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_department_episode_membership_tenant",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_department_member_current",
            "department_id",
            "membership_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        Index(
            "ix_department_membership_episodes_org_episode",
            "organization_id",
            "membership_episode_id",
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    department_id: UUID = Field(nullable=False)
    membership_id: UUID = Field(nullable=False)
    membership_episode_id: UUID = Field(nullable=False)
    user_id: UUID = Field(nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    state: str = Field(default="active", max_length=16, nullable=False)
    joined_at: datetime = Field(default_factory=utc_now, nullable=False)
    ended_at: datetime | None = Field(default=None)


class TeamMembershipEpisode(SQLModel, table=True):
    __tablename__ = "team_membership_episodes"
    __table_args__ = (
        CheckConstraint(
            "generation > 0 AND state IN ('active','ended')",
            name="ck_team_membership_state_generation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "team_id"],
            ["teams.organization_id", "teams.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "membership_episode_id", "membership_id", "user_id", "generation"],
            [
                "organization_membership_episodes.organization_id",
                "organization_membership_episodes.id",
                "organization_membership_episodes.membership_id",
                "organization_membership_episodes.user_id",
                "organization_membership_episodes.generation",
            ],
            name="fk_team_episode_membership_tenant",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_team_member_current",
            "team_id",
            "membership_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        Index(
            "ix_team_membership_episodes_org_episode", "organization_id", "membership_episode_id"
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    team_id: UUID = Field(nullable=False)
    membership_id: UUID = Field(nullable=False)
    membership_episode_id: UUID = Field(nullable=False)
    user_id: UUID = Field(nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    state: str = Field(default="active", max_length=16, nullable=False)
    joined_at: datetime = Field(default_factory=utc_now, nullable=False)
    ended_at: datetime | None = Field(default=None)


class OrganizationInvitation(SQLModel, table=True):
    __tablename__ = "organization_invitations"
    __table_args__ = (
        CheckConstraint("role = 'member'", name="ck_organization_invitations_member_role"),
        CheckConstraint(
            "state IN ('pending','accepted','cancelled','expired')",
            name="ck_organization_invitations_state",
        ),
        CheckConstraint(
            "octet_length(token_digest) = 32 AND octet_length(recipient_digest) = 32",
            name="ck_organization_invitations_digest_lengths",
        ),
        CheckConstraint(
            "key_version > 0 AND identity_generation > 0 AND expires_at > created_at",
            name="ck_organization_invitations_bounds",
        ),
        CheckConstraint(
            "(state='pending' AND accepted_at IS NULL AND cancelled_at IS NULL) OR "
            "(state='accepted' AND accepted_at IS NOT NULL AND cancelled_at IS NULL) OR "
            "(state='cancelled' AND accepted_at IS NULL AND cancelled_at IS NOT NULL) OR "
            "(state='expired' AND accepted_at IS NULL AND cancelled_at IS NULL)",
            name="ck_organization_invitations_terminal_time",
        ),
        UniqueConstraint(
            "key_version", "token_digest", name="uq_organization_invitation_token_digest"
        ),
        ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["email_identity_id"], ["email_identity_generations.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["recipient_user_id"], ["users.id"], ondelete="RESTRICT"),
        Index(
            "uq_organization_invitation_pending_recipient",
            "organization_id",
            "key_version",
            "recipient_digest",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_organization_invitation_expiry", "state", "expires_at"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    email_identity_id: UUID = Field(nullable=False)
    identity_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    recipient_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    recipient_user_id: UUID | None = Field(default=None)
    role: OrganizationRole = Field(
        default=OrganizationRole.MEMBER,
        sa_column=Column(String(16), nullable=False, server_default=text("'member'")),
    )
    inviter_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    token_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    state: OrganizationInvitationState = Field(
        default=OrganizationInvitationState.PENDING,
        sa_column=Column(String(16), nullable=False, server_default=text("'pending'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    expires_at: datetime = Field(nullable=False)
    accepted_at: datetime | None = Field(default=None)
    cancelled_at: datetime | None = Field(default=None)


class Membership(SQLModel, table=True):
    __tablename__ = "memberships"
    __table_args__ = (
        CheckConstraint(
            "role IN ('leader', 'faculty_mentor', 'student')", name="ck_memberships_valid_role"
        ),
        CheckConstraint(
            "user_membership_epoch > 0",
            name="ck_memberships_positive_user_membership_epoch",
        ),
        Index(
            "uq_memberships_active_project_user",
            "project_id",
            "user_id",
            unique=True,
            postgresql_where=text("left_at IS NULL"),
        ),
        Index(
            "uq_memberships_active_project_leader",
            "project_id",
            unique=True,
            postgresql_where=text("left_at IS NULL AND role = 'leader'"),
        ),
        Index(
            "ix_memberships_org_generation",
            "organization_id",
            "organization_membership_id",
            "organization_authorization_generation",
            postgresql_where=text("organization_id IS NOT NULL AND left_at IS NULL"),
        ),
        UniqueConstraint("project_id", "id", name="uq_memberships_project_id_id"),
        UniqueConstraint("project_id", "id", "user_id", name="uq_memberships_project_id_id_user"),
        UniqueConstraint(
            "project_id",
            "id",
            "user_id",
            "user_membership_epoch",
            name="uq_memberships_project_id_id_user_epoch",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            name="fk_memberships_project_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "organization_membership_id", "user_id"],
            [
                "organization_memberships.organization_id",
                "organization_memberships.id",
                "organization_memberships.user_id",
            ],
            name="fk_memberships_org_identity",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(organization_id IS NULL AND organization_membership_id IS NULL AND "
            "organization_authorization_generation IS NULL) OR "
            "(organization_id IS NOT NULL AND ((organization_membership_id IS NULL AND "
            "organization_authorization_generation IS NULL) OR "
            "(organization_membership_id IS NOT NULL AND "
            "organization_authorization_generation IS NOT NULL AND "
            "organization_authorization_generation > 0)))",
            name="ck_memberships_tenant_provenance_shape",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(
        foreign_key="projects.id", ondelete="RESTRICT", nullable=False, index=True
    )
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False, index=True)
    role: ProjectRole = Field(sa_column=Column(String(20), nullable=False))
    user_membership_epoch: int = Field(
        default=1,
        sa_column=Column(BigInteger, nullable=False, server_default=text("1")),
    )
    organization_id: UUID | None = Field(sa_column=Column(PGUUID(as_uuid=True), nullable=True))
    organization_membership_id: UUID | None = Field(
        sa_column=Column(PGUUID(as_uuid=True), nullable=True)
    )
    organization_authorization_generation: int | None = Field(
        sa_column=Column(BigInteger, nullable=True)
    )
    joined_at: datetime = Field(default_factory=utc_now, nullable=False)
    left_at: datetime | None = Field(default=None)

    @declared_attr.directive
    def __mapper_args__(cls):
        # Tenant provenance columns arrived in 0019. Keep them out of default
        # ORM SELECTs on older, still-supported prepared schemas.
        return {
            "properties": {
                "organization_id": deferred(cls.__table__.c.organization_id),
                "organization_membership_id": deferred(cls.__table__.c.organization_membership_id),
                "organization_authorization_generation": deferred(
                    cls.__table__.c.organization_authorization_generation
                ),
            }
        }


class OrganizationLifecycleOperation(SQLModel, table=True):
    """Durable generation-fenced cleanup of obsolete tenant project grants."""

    __tablename__ = "organization_lifecycle_operations"
    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'leased', 'retry', 'completed', 'terminal')",
            name="ck_org_lifecycle_state",
        ),
        CheckConstraint(
            "target_generation > 0 AND attempt_count BETWEEN 0 AND 32",
            name="ck_org_lifecycle_generation_attempts",
        ),
        CheckConstraint(
            "updated_at >= created_at AND available_at >= created_at AND "
            "(completed_at IS NULL OR completed_at >= created_at)",
            name="ck_org_lifecycle_timestamps",
        ),
        CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_org_lifecycle_lease_shape",
        ),
        CheckConstraint(
            "(state = 'completed' AND completed_at IS NOT NULL AND safe_failure_code IS NULL) OR "
            "(state = 'terminal' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state = 'retry' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state IN ('pending', 'leased') AND completed_at IS NULL "
            "AND safe_failure_code IS NULL)",
            name="ck_org_lifecycle_terminal_shape",
        ),
        CheckConstraint(
            "safe_failure_code IS NULL OR safe_failure_code IN "
            "('invariant_violation', 'attempts_exhausted', 'retryable_failure')",
            name="ck_org_lifecycle_failure_code",
        ),
        UniqueConstraint(
            "organization_id",
            "organization_membership_id",
            "target_generation",
            name="uq_org_lifecycle_generation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "organization_membership_id"],
            ["organization_memberships.organization_id", "organization_memberships.id"],
            name="fk_org_lifecycle_identity",
            ondelete="RESTRICT",
        ),
        Index(
            "ix_org_lifecycle_due",
            "state",
            "available_at",
            "created_at",
            "id",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    organization_id: UUID = Field(nullable=False)
    organization_membership_id: UUID = Field(nullable=False)
    target_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    state: str = Field(default="pending", max_length=16, nullable=False)
    cursor_project_id: UUID | None = Field(default=None)
    attempt_count: int = Field(
        default=0, sa_column=Column(SmallInteger, nullable=False, server_default=text("0"))
    )
    available_at: datetime = Field(default_factory=utc_now, nullable=False)
    lease_token: UUID | None = Field(default=None)
    lease_expires_at: datetime | None = Field(default=None)
    completed_at: datetime | None = Field(default=None)
    safe_failure_code: str | None = Field(default=None, max_length=32)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class EmailIdentityGeneration(SQLModel, table=True):
    __tablename__ = "email_identity_generations"
    __table_args__ = (
        CheckConstraint(
            "octet_length(identifier_digest) = 32",
            name="ck_email_identity_generations_digest_length",
        ),
        CheckConstraint(
            "key_version > 0", name="ck_email_identity_generations_positive_key_version"
        ),
        CheckConstraint("generation > 0", name="ck_email_identity_generations_positive_generation"),
        CheckConstraint(
            "updated_at >= created_at", name="ck_email_identity_generations_timestamp_order"
        ),
        UniqueConstraint(
            "key_version", "identifier_digest", name="uq_email_identity_generations_key_digest"
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    identifier_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    generation: int = Field(
        default=1, sa_column=Column(BigInteger, nullable=False, server_default=text("1"))
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)


class AccountRecoveryToken(SQLModel, table=True):
    __tablename__ = "account_recovery_tokens"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('password_recovery', 'new_account_claim', "
            "'email_change_verification', 'account_reactivation', "
            "'account_emergency_restoration')",
            name="ck_account_recovery_tokens_valid_purpose",
        ),
        CheckConstraint(
            "octet_length(token_digest) = 32",
            name="ck_account_recovery_tokens_digest_length",
        ),
        CheckConstraint(
            "recipient_generation > 0",
            name="ck_account_recovery_tokens_positive_recipient_generation",
        ),
        CheckConstraint(
            "issued_auth_version IS NULL OR issued_auth_version > 0",
            name="ck_account_recovery_tokens_positive_issued_auth_version",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_account_recovery_tokens_expiry_after_creation",
        ),
        CheckConstraint(
            "(consumed_at IS NULL OR consumed_at >= created_at) AND "
            "(revoked_at IS NULL OR revoked_at >= created_at) AND "
            "NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)",
            name="ck_account_recovery_tokens_terminal_state_consistent",
        ),
        UniqueConstraint("token_digest", name="uq_account_recovery_tokens_digest"),
        UniqueConstraint(
            "id",
            "user_id",
            "purpose",
            "email_identity_id",
            "issued_auth_version",
            name="uq_account_recovery_tokens_emergency_binding",
        ),
        Index("ix_account_recovery_tokens_email_identity", "email_identity_id"),
        Index(
            "ix_account_recovery_tokens_user_purpose_expiry",
            "user_id",
            "purpose",
            "expires_at",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    email_identity_id: UUID = Field(
        foreign_key="email_identity_generations.id", ondelete="RESTRICT", nullable=False
    )
    recipient_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    issued_auth_version: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    purpose: AccountRecoveryTokenPurpose = Field(sa_column=Column(String(32), nullable=False))
    token_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    expires_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    consumed_at: datetime | None = Field(default=None)
    revoked_at: datetime | None = Field(default=None)


class SecurityRateLimitBucket(SQLModel, table=True):
    __tablename__ = "security_rate_limit_buckets"
    __table_args__ = (
        CheckConstraint("key_version > 0", name="ck_security_rate_buckets_positive_key_version"),
        CheckConstraint(
            "scope IN ('recipient_hour', 'source_minute', 'source_hour', "
            "'redeem_15m', 'redeem_hour', 'org_invitation_actor_hour', "
            "'org_invitation_source_hour')",
            name="ck_security_rate_buckets_scope",
        ),
        CheckConstraint(
            "octet_length(key_digest) = 32", name="ck_security_rate_buckets_digest_length"
        ),
        CheckConstraint(
            "counter >= 0 AND counter <= counter_limit",
            name="ck_security_rate_buckets_counter_bounds",
        ),
        CheckConstraint("counter_limit > 0", name="ck_security_rate_buckets_positive_limit"),
        CheckConstraint("window_end > window_start", name="ck_security_rate_buckets_window_order"),
        CheckConstraint("expires_at >= window_end", name="ck_security_rate_buckets_expiry"),
        UniqueConstraint(
            "scope",
            "key_version",
            "key_digest",
            "window_start",
            name="uq_security_rate_buckets_identity_window",
        ),
        Index("ix_security_rate_buckets_expiry", "expires_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    scope: str = Field(max_length=32, nullable=False)
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    key_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    window_start: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    window_end: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    counter: int = Field(
        default=0, sa_column=Column(BigInteger, nullable=False, server_default=text("0"))
    )
    counter_limit: int = Field(sa_column=Column(BigInteger, nullable=False))
    expires_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class SecurityRedemptionReservation(SQLModel, table=True):
    __tablename__ = "security_redemption_reservations"
    __table_args__ = (
        CheckConstraint(
            "expires_at > created_at", name="ck_security_redemption_reservations_expiry"
        ),
        ForeignKeyConstraint(
            ["quarter_bucket_id"], ["security_rate_limit_buckets.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["hour_bucket_id"], ["security_rate_limit_buckets.id"], ondelete="CASCADE"
        ),
        Index("ix_security_redemption_reservations_expiry", "expires_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    quarter_bucket_id: UUID = Field(nullable=False)
    hour_bucket_id: UUID = Field(nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    expires_at: datetime = Field(nullable=False)


class SecurityKeyRegistry(SQLModel, table=True):
    __tablename__ = "security_key_registry"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('email_identity_hmac', 'rate_limit_hmac', 'outbox_aead')",
            name="ck_security_key_registry_purpose",
        ),
        CheckConstraint("key_version > 0", name="ck_security_key_registry_positive_version"),
        CheckConstraint(
            "octet_length(key_fingerprint) = 32", name="ck_security_key_registry_fingerprint_length"
        ),
    )

    purpose: str = Field(max_length=24, primary_key=True)
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    key_fingerprint: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    registered_at: datetime = Field(default_factory=utc_now, nullable=False)


class SecurityEmailOutbox(SQLModel, table=True):
    __tablename__ = "security_email_outbox"
    __table_args__ = (
        CheckConstraint("key_version > 0", name="ck_security_email_outbox_positive_key_version"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_security_email_outbox_nonce_length"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 8192 OR ciphertext IS NULL",
            name="ck_security_email_outbox_ciphertext_length",
        ),
        CheckConstraint(
            "attempt_count BETWEEN 0 AND 8", name="ck_security_email_outbox_attempt_bounds"
        ),
        CheckConstraint(
            "state IN ('pending', 'leased', 'sent', 'terminal')",
            name="ck_security_email_outbox_state",
        ),
        CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL "
            "AND ciphertext IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_security_email_outbox_lease_state",
        ),
        CheckConstraint(
            "(state IN ('pending', 'leased') AND ciphertext IS NOT NULL AND sent_at IS NULL "
            "AND terminal_at IS NULL) OR "
            "(state = 'sent' AND ciphertext IS NULL AND sent_at IS NOT NULL "
            "AND terminal_at IS NULL) OR "
            "(state = 'terminal' AND ciphertext IS NULL AND terminal_at IS NOT NULL "
            "AND sent_at IS NULL)",
            name="ck_security_email_outbox_terminal_state",
        ),
        CheckConstraint(
            "attempt_count = 0 OR last_attempt_at IS NOT NULL",
            name="ck_security_email_outbox_attempt_timestamp",
        ),
        CheckConstraint(
            "(state = 'terminal' AND safe_failure_code IS NOT NULL) OR "
            "(state <> 'terminal' AND safe_failure_code IS NULL)",
            name="ck_security_email_outbox_failure_state",
        ),
        UniqueConstraint("key_version", "nonce", name="uq_security_email_outbox_key_nonce"),
        UniqueConstraint("token_id", name="uq_security_email_outbox_token"),
        ForeignKeyConstraint(["token_id"], ["account_recovery_tokens.id"], ondelete="RESTRICT"),
        Index("ix_security_email_outbox_due", "state", "available_at", "lease_expires_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    token_id: UUID = Field(nullable=False)
    key_version: int = Field(sa_column=Column(SmallInteger, nullable=False))
    nonce: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    ciphertext: bytes | None = Field(default=None, sa_column=Column(LargeBinary, nullable=True))
    state: str = Field(default="pending", max_length=16, nullable=False)
    attempt_count: int = Field(
        default=0, sa_column=Column(SmallInteger, nullable=False, server_default=text("0"))
    )
    available_at: datetime = Field(default_factory=utc_now, nullable=False)
    last_attempt_at: datetime | None = Field(default=None)
    lease_token: UUID | None = Field(default=None)
    lease_expires_at: datetime | None = Field(default=None)
    sent_at: datetime | None = Field(default=None)
    terminal_at: datetime | None = Field(default=None)
    safe_failure_code: str | None = Field(default=None, max_length=48)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class AccountLifecycleOperation(SQLModel, table=True):
    """Durable, generation-bound post-transition cleanup work."""

    __tablename__ = "account_lifecycle_operations"
    __table_args__ = (
        CheckConstraint(
            "operation_type IN ('deactivation', 'anonymization', 'emergency_hold', "
            "'emergency_restoration')",
            name="ck_account_lifecycle_operations_type",
        ),
        CheckConstraint(
            "state IN ('pending', 'leased', 'retry', 'completed', 'terminal')",
            name="ck_account_lifecycle_operations_state",
        ),
        CheckConstraint(
            "source_auth_version > 0 AND target_auth_version = source_auth_version + 1",
            name="ck_account_lifecycle_operations_auth_generation",
        ),
        CheckConstraint(
            "source_membership_epoch > 0 AND ((operation_type IN ('deactivation', "
            "'anonymization') AND target_membership_epoch = source_membership_epoch + 1) "
            "OR (operation_type IN ('emergency_hold', 'emergency_restoration') "
            "AND target_membership_epoch = source_membership_epoch))",
            name="ck_account_lifecycle_operations_membership_generation",
        ),
        CheckConstraint(
            "attempt_count BETWEEN 0 AND 32",
            name="ck_account_lifecycle_operations_attempts",
        ),
        CheckConstraint("updated_at >= created_at", name="ck_account_lifecycle_operations_updated"),
        CheckConstraint(
            "available_at >= created_at AND (completed_at IS NULL OR completed_at >= created_at)",
            name="ck_account_lifecycle_operations_timestamps",
        ),
        CheckConstraint(
            "(state = 'leased' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL) OR "
            "(state <> 'leased' AND lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_account_lifecycle_operations_lease_state",
        ),
        CheckConstraint(
            "(state = 'completed' AND completed_at IS NOT NULL AND safe_failure_code IS NULL) OR "
            "(state = 'terminal' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state = 'retry' AND completed_at IS NULL AND safe_failure_code IS NOT NULL) OR "
            "(state IN ('pending', 'leased') AND completed_at IS NULL "
            "AND safe_failure_code IS NULL)",
            name="ck_account_lifecycle_operations_terminal_state",
        ),
        CheckConstraint(
            "safe_failure_code IS NULL OR safe_failure_code IN "
            "('leader_responsibility', 'cleanup_invariant', 'attempts_exhausted')",
            name="ck_account_lifecycle_operations_failure_code",
        ),
        UniqueConstraint(
            "user_id",
            "operation_type",
            "target_auth_version",
            "target_membership_epoch",
            name="uq_account_lifecycle_operations_generation",
        ),
        Index(
            "ix_account_lifecycle_operations_due",
            "state",
            "available_at",
            "created_at",
            "id",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    operation_type: str = Field(max_length=24, nullable=False)
    state: str = Field(default="pending", max_length=16, nullable=False)
    source_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    target_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    source_membership_epoch: int = Field(sa_column=Column(BigInteger, nullable=False))
    target_membership_epoch: int = Field(sa_column=Column(BigInteger, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    available_at: datetime = Field(default_factory=utc_now, nullable=False)
    completed_at: datetime | None = Field(default=None)
    attempt_count: int = Field(default=0, sa_column=Column(SmallInteger, nullable=False))
    safe_failure_code: str | None = Field(default=None, max_length=48)
    lease_token: UUID | None = Field(default=None)
    lease_expires_at: datetime | None = Field(default=None)


class AccountSecurityEvent(SQLModel, table=True):
    __tablename__ = "account_security_events"
    __table_args__ = (
        CheckConstraint(
            "length(event_type) BETWEEN 1 AND 64",
            name="ck_account_security_events_event_type_length",
        ),
        CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name="ck_account_security_events_metadata_object"
        ),
        Index("ix_account_security_events_subject_time", "subject_user_id", "occurred_at", "id"),
        Index("ix_account_security_events_actor_time", "actor_user_id", "occurred_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    subject_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    actor_user_id: UUID | None = Field(default=None, foreign_key="users.id", ondelete="RESTRICT")
    event_type: str = Field(max_length=64, nullable=False)
    occurred_at: datetime = Field(default_factory=utc_now, nullable=False)
    correlation_id: UUID = Field(nullable=False)
    event_metadata: dict[str, object] = Field(
        default_factory=dict,
        sa_column=Column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    )


class PlatformSecurityEvent(SQLModel, table=True):
    __tablename__ = "platform_security_events"
    __table_args__ = (
        CheckConstraint(
            "actor_attribution_version IN (0, 1)",
            name="ck_platform_security_events_actor_attribution_version",
        ),
        CheckConstraint(
            "actor_attribution_version = 0 OR case_id IS NOT NULL",
            name="ck_platform_security_events_versioned_case_required",
        ),
        CheckConstraint(
            "actor_kind IN ('operator', 'bootstrap_custodian', 'bootstrap_authority', "
            "'custodian', 'system')",
            name="ck_platform_security_events_valid_actor_kind",
        ),
        CheckConstraint(
            "(actor_attribution_version = 0 AND "
            "((actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
            "(actor_kind = 'system' AND actor_user_id IS NULL)) "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
            "AND actor_custodian_id IS NULL AND actor_custodian_generation IS NULL "
            "AND actor_human_subject_id IS NULL AND actor_provider_id IS NULL "
            "AND actor_verification_event_id IS NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'operator' "
            "AND actor_user_id IS NOT NULL "
            "AND actor_operator_episode_id IS NOT NULL AND actor_operator_generation IS NOT NULL "
            "AND actor_custodian_id IS NULL AND actor_custodian_generation IS NULL "
            "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
            "AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_custodian' "
            "AND actor_user_id IS NOT NULL "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
            "AND actor_custodian_id IS NULL AND actor_custodian_generation IS NULL "
            "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
            "AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_authority' "
            "AND actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL "
            "AND actor_operator_generation IS NULL AND actor_custodian_id IS NULL "
            "AND actor_custodian_generation IS NULL AND actor_human_subject_id IS NOT NULL "
            "AND actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'custodian' "
            "AND actor_user_id IS NOT NULL AND actor_operator_episode_id IS NULL "
            "AND actor_operator_generation IS NULL AND actor_custodian_id IS NOT NULL "
            "AND actor_custodian_generation IS NOT NULL AND actor_human_subject_id IS NOT NULL "
            "AND actor_provider_id IS NOT NULL AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'system' AND actor_user_id IS NULL "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
            "AND actor_custodian_id IS NULL AND actor_custodian_generation IS NULL "
            "AND actor_human_subject_id IS NULL AND actor_provider_id IS NULL "
            "AND actor_verification_event_id IS NULL)",
            name="ck_platform_security_events_actor_identity_consistent",
        ),
        CheckConstraint(
            "length(event_type) BETWEEN 1 AND 64",
            name="ck_platform_security_events_event_type_length",
        ),
        CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name="ck_platform_security_events_metadata_object"
        ),
        CheckConstraint(
            "event_type <> 'platform.protocol.activated' OR "
            "(metadata->>'operation_type' = 'activate_protocol' "
            "AND metadata->>'schema_revision' = '0014_protocol_activation' "
            "AND metadata->>'protocol_version' = '1' "
            "AND length(metadata->>'deployment_id') = 36 "
            "AND metadata->>'readiness_digest' ~ '^[0-9a-f]{64}$' "
            "AND length(metadata->>'attestation_id') = 36 "
            "AND length(metadata->>'attestor_id') = 36)",
            name="ck_platform_security_events_activation_provenance",
        ),
        CheckConstraint(
            "correlation_id IS NOT NULL OR case_id IS NOT NULL",
            name="ck_platform_security_events_correlation_or_case",
        ),
        CheckConstraint(
            "(approver_user_id IS NULL AND approver_operator_episode_id IS NULL "
            "AND approver_operator_generation IS NULL AND approver_human_subject_id IS NULL "
            "AND approver_provider_id IS NULL AND approver_verification_event_id IS NULL "
            "AND approver_custodian_id IS NULL AND approver_custodian_generation IS NULL) OR "
            "(approver_user_id IS NOT NULL AND approver_human_subject_id IS NOT NULL "
            "AND approver_provider_id IS NOT NULL AND approver_verification_event_id IS NOT NULL "
            "AND ((approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL "
            "AND approver_custodian_id IS NULL AND approver_custodian_generation IS NULL) OR "
            "(approver_operator_episode_id IS NOT NULL "
            "AND approver_operator_generation IS NOT NULL AND approver_custodian_id IS NULL "
            "AND approver_custodian_generation IS NULL) OR "
            "(approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL "
            "AND approver_custodian_id IS NOT NULL "
            "AND approver_custodian_generation IS NOT NULL)))",
            name="ck_platform_security_events_approver_identity_consistent",
        ),
        Index("ix_platform_security_events_subject_time", "subject_user_id", "occurred_at", "id"),
        Index("ix_platform_security_events_project_time", "project_id", "occurred_at", "id"),
        Index(
            "ix_platform_security_events_actor_operator_time",
            "actor_operator_episode_id",
            "occurred_at",
            "id",
        ),
        Index("ix_platform_security_events_case_time", "case_id", "occurred_at", "id"),
        ForeignKeyConstraint(
            ["actor_operator_episode_id", "actor_operator_generation", "actor_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_events_actor_operator_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["actor_custodian_id", "actor_custodian_generation", "actor_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_platform_security_events_actor_custodian",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approver_custodian_id", "approver_custodian_generation", "approver_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_platform_security_events_approver_custodian",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approver_operator_episode_id", "approver_operator_generation", "approver_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_events_approver_operator_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approver_user_id"],
            ["users.id"],
            name="fk_platform_security_events_approver_user",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["case_id", "actor_user_id", "actor_provider_id", "actor_verification_event_id"],
            [
                "platform_security_cases.id",
                "platform_security_cases.requester_user_id",
                "platform_security_cases.requester_provider_id",
                "platform_security_cases.requester_verification_event_id",
            ],
            name="fk_platform_security_events_actor_case_identity",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "case_id",
                "approver_user_id",
                "approver_provider_id",
                "approver_verification_event_id",
            ],
            [
                "platform_security_approvals.case_id",
                "platform_security_approvals.approver_user_id",
                "platform_security_approvals.provider_id",
                "platform_security_approvals.verification_event_id",
            ],
            name="fk_platform_security_events_approver_case_identity",
            ondelete="RESTRICT",
        ),
    )
    __mapper_args__ = {
        "properties": {
            "approver_custodian_id": deferred(
                _PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_ID_COLUMN
            ),
            "approver_custodian_generation": deferred(
                _PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_GENERATION_COLUMN
            ),
            "actor_custodian_id": deferred(_PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_ID_COLUMN),
            "actor_custodian_generation": deferred(
                _PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_GENERATION_COLUMN
            ),
        }
    }

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    actor_kind: str = Field(max_length=24, nullable=False)
    actor_attribution_version: int = Field(
        default=0,
        sa_column=Column(SmallInteger, nullable=False, server_default=text("0")),
    )
    actor_user_id: UUID | None = Field(default=None, foreign_key="users.id", ondelete="RESTRICT")
    subject_user_id: UUID | None = Field(default=None, foreign_key="users.id", ondelete="RESTRICT")
    project_id: UUID | None = Field(default=None, foreign_key="projects.id", ondelete="RESTRICT")
    actor_operator_episode_id: UUID | None = Field(default=None)
    actor_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    actor_custodian_id: UUID | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_ID_COLUMN
    )
    actor_custodian_generation: int | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_EVENT_ACTOR_CUSTODIAN_GENERATION_COLUMN
    )
    actor_human_subject_id: UUID | None = Field(default=None)
    actor_provider_id: UUID | None = Field(default=None)
    actor_verification_event_id: UUID | None = Field(default=None)
    approver_user_id: UUID | None = Field(default=None)
    approver_operator_episode_id: UUID | None = Field(default=None)
    approver_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    approver_custodian_id: UUID | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_ID_COLUMN
    )
    approver_custodian_generation: int | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_EVENT_APPROVER_CUSTODIAN_GENERATION_COLUMN
    )
    approver_human_subject_id: UUID | None = Field(default=None)
    approver_provider_id: UUID | None = Field(default=None)
    approver_verification_event_id: UUID | None = Field(default=None)
    event_type: str = Field(max_length=64, nullable=False)
    occurred_at: datetime = Field(default_factory=utc_now, nullable=False)
    correlation_id: UUID | None = Field(default=None)
    case_id: UUID | None = Field(default=None)
    event_metadata: dict[str, object] = Field(
        default_factory=dict,
        sa_column=Column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    )


class PlatformSecurityGovernance(SQLModel, table=True):
    __tablename__ = "platform_security_governance"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_platform_security_governance_singleton"),
        CheckConstraint(
            "bootstrap_completed_at IS NULL OR bootstrap_completed_at >= created_at",
            name="ck_platform_security_governance_bootstrap_timestamp",
        ),
    )

    singleton_id: int = Field(sa_column=Column(SmallInteger, primary_key=True, default=1))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    bootstrap_completed_at: datetime | None = Field(default=None)


class PlatformSecurityOperator(SQLModel, table=True):
    __tablename__ = "platform_security_operators"
    __table_args__ = (
        UniqueConstraint(
            "user_id", "generation", name="uq_platform_security_operators_user_generation"
        ),
        UniqueConstraint("id", "generation", name="uq_platform_security_operators_id_generation"),
        UniqueConstraint(
            "id", "generation", "user_id", name="uq_platform_security_operators_episode_identity"
        ),
        UniqueConstraint(
            "id",
            "generation",
            "user_id",
            "provider_id",
            "human_subject_id",
            name="uq_platform_security_operators_verified_identity",
        ),
        ForeignKeyConstraint(
            ["grant_case_id"],
            ["platform_security_cases.id"],
            name="fk_platform_security_operators_grant_case",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        ForeignKeyConstraint(
            ["revoke_case_id"],
            ["platform_security_cases.id"],
            name="fk_platform_security_operators_revoke_case",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        CheckConstraint(
            "(grant_case_id IS NULL) <> (bootstrap_id IS NULL)",
            name="ck_emergency_custodians_grant_source",
        ),
        CheckConstraint(
            "(bootstrap_id IS NULL AND bootstrap_case_id IS NULL) OR "
            "(bootstrap_id IS NOT NULL AND bootstrap_case_id IS NOT NULL)",
            name="ck_emergency_custodians_bootstrap_binding",
        ),
        ForeignKeyConstraint(
            ["suspension_case_id"],
            ["platform_security_cases.id"],
            name="fk_platform_security_operators_suspension_case",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        CheckConstraint(
            "generation > 0", name="ck_platform_security_operators_positive_generation"
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= granted_at",
            name="ck_platform_security_operators_revocation_timestamp",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoke_case_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoke_case_id IS NOT NULL)",
            name="ck_platform_security_operators_revocation_consistent",
        ),
        CheckConstraint(
            "(suspended_at IS NULL AND suspension_case_id IS NULL) OR "
            "(suspended_at IS NOT NULL AND suspension_case_id IS NOT NULL "
            "AND suspended_at >= granted_at)",
            name="ck_platform_security_operators_suspension_consistent",
        ),
        Index(
            "uq_platform_security_operators_current_user",
            "user_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL AND suspended_at IS NULL"),
        ),
    )
    __mapper_args__ = {
        "properties": {
            "suspended_at": deferred(_PLATFORM_SECURITY_OPERATOR_SUSPENDED_AT_COLUMN),
            "suspension_case_id": deferred(_PLATFORM_SECURITY_OPERATOR_SUSPENSION_CASE_ID_COLUMN),
        }
    }

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    provider_id: UUID = Field(nullable=False)
    human_subject_id: UUID = Field(nullable=False)
    granted_at: datetime = Field(default_factory=utc_now, nullable=False)
    grant_case_id: UUID = Field(nullable=False)
    revoked_at: datetime | None = Field(default=None)
    revoke_case_id: UUID | None = Field(default=None)
    suspended_at: datetime | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_OPERATOR_SUSPENDED_AT_COLUMN
    )
    suspension_case_id: UUID | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_OPERATOR_SUSPENSION_CASE_ID_COLUMN
    )


class PlatformSecurityCase(SQLModel, table=True):
    __tablename__ = "platform_security_cases"
    __table_args__ = (
        CheckConstraint(
            "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator', "
            "'account_hold', 'account_restoration', 'emergency_transfer', 'custodian_change', "
            "'custodian_bootstrap', 'activate_protocol')",
            name="ck_platform_security_cases_operation_type",
        ),
        CheckConstraint(
            "(operation_type = 'activate_protocol' AND requester_authenticated_at IS NOT NULL "
            "AND requester_authentication_expires_at > requester_authenticated_at) OR "
            "(operation_type <> 'activate_protocol' AND requester_authenticated_at IS NULL "
            "AND requester_authentication_expires_at IS NULL)",
            name="ck_platform_security_cases_activation_authentication",
        ),
        CheckConstraint(
            "state IN ('pending', 'approved', 'completed', 'rejected', 'cancelled', 'expired')",
            name="ck_platform_security_cases_state",
        ),
        CheckConstraint(
            "state <> 'approved' OR operation_type = 'account_restoration'",
            name="ck_platform_security_cases_approved_restoration_only",
        ),
        CheckConstraint("expires_at > created_at", name="ck_platform_security_cases_expiry"),
        CheckConstraint(
            "(state = 'pending' AND resolved_at IS NULL) OR "
            "(state <> 'pending' AND resolved_at IS NOT NULL)",
            name="ck_platform_security_cases_resolution_state",
        ),
        CheckConstraint(
            "((requester_operator_episode_id IS NULL) = "
            "(requester_operator_generation IS NULL)) AND "
            "((requester_custodian_id IS NULL) = "
            "(requester_custodian_generation IS NULL)) AND "
            "NOT (requester_operator_episode_id IS NOT NULL AND "
            "requester_custodian_id IS NOT NULL) AND "
            "((operation_type = 'bootstrap' AND requester_operator_episode_id IS NULL "
            "AND requester_custodian_id IS NULL) OR "
            "(operation_type = 'custodian_bootstrap' AND requester_operator_episode_id IS NULL "
            "AND requester_custodian_id IS NULL) OR "
            "(operation_type <> 'bootstrap' AND "
            "operation_type <> 'custodian_bootstrap' AND "
            "((requester_operator_episode_id IS NOT NULL) <> "
            "(requester_custodian_id IS NOT NULL))))",
            name="ck_platform_security_cases_requester_episode_consistent",
        ),
        CheckConstraint(
            "requester_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_cases_requester_assurance",
        ),
        CheckConstraint(
            "octet_length(requester_payload_digest) = 32",
            name="ck_platform_security_cases_requester_payload_digest",
        ),
        CheckConstraint(
            "jsonb_typeof(metadata) = 'object' "
            "AND metadata = jsonb_build_object('target_count', metadata->'target_count') "
            "AND ((operation_type = 'custodian_change' "
            "AND metadata->>'target_count' IN ('0','1')) OR "
            "(operation_type <> 'custodian_change' AND metadata->>'target_count' = CASE "
            "WHEN operation_type = 'bootstrap' THEN '2' "
            "WHEN operation_type = 'custodian_bootstrap' THEN '3' "
            "WHEN operation_type = 'account_hold' THEN '0' ELSE '1' END))",
            name="ck_platform_security_cases_safe_metadata_shape",
        ),
        UniqueConstraint(
            "requester_provider_id",
            "requester_verification_event_id",
            name="uq_platform_security_cases_requester_verification_event",
        ),
        UniqueConstraint(
            "id",
            "requester_user_id",
            "requester_provider_id",
            "requester_verification_event_id",
            name="uq_platform_security_cases_requester_identity",
        ),
        UniqueConstraint(
            "id", "requester_payload_digest", name="uq_platform_security_cases_id_payload_digest"
        ),
        UniqueConstraint(
            "requester_user_id", "idempotency_key", name="uq_platform_security_cases_idempotency"
        ),
        UniqueConstraint("id", "operation_type", name="uq_platform_security_cases_id_operation"),
        ForeignKeyConstraint(
            ["requester_operator_episode_id", "requester_operator_generation", "requester_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_cases_requester_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["requester_custodian_id", "requester_custodian_generation", "requester_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_platform_security_cases_requester_custodian",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        Index("ix_platform_security_cases_state_expiry", "state", "expires_at"),
    )
    __mapper_args__ = {
        "properties": {
            "requester_custodian_id": deferred(
                _PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_ID_COLUMN
            ),
            "requester_custodian_generation": deferred(
                _PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_GENERATION_COLUMN
            ),
            "requester_authenticated_at": deferred(
                _PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATED_AT_COLUMN
            ),
            "requester_authentication_expires_at": deferred(
                _PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATION_EXPIRY_COLUMN
            ),
        }
    }

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    operation_type: str = Field(max_length=32, nullable=False)
    state: str = Field(default="pending", max_length=16, nullable=False)
    requester_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    requester_human_subject_id: UUID = Field(nullable=False)
    requester_provider_id: UUID = Field(nullable=False)
    requester_verification_event_id: UUID = Field(nullable=False)
    requester_assurance: str = Field(max_length=16, nullable=False)
    requester_payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    requester_authenticated_at: datetime | None = Field(
        default=None,
        sa_column=_PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATED_AT_COLUMN,
    )
    requester_authentication_expires_at: datetime | None = Field(
        default=None,
        sa_column=_PLATFORM_SECURITY_CASE_REQUESTER_AUTHENTICATION_EXPIRY_COLUMN,
    )
    requester_operator_episode_id: UUID | None = Field(default=None)
    requester_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    requester_custodian_id: UUID | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_ID_COLUMN
    )
    requester_custodian_generation: int | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_CASE_REQUESTER_CUSTODIAN_GENERATION_COLUMN
    )
    idempotency_key: UUID = Field(nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    expires_at: datetime = Field(nullable=False)
    resolved_at: datetime | None = Field(default=None)
    safe_metadata: dict[str, object] = Field(
        default_factory=dict,
        sa_column=Column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    )


class PlatformSecurityCaseTarget(SQLModel, table=True):
    __tablename__ = "platform_security_case_targets"
    __table_args__ = (
        PrimaryKeyConstraint("case_id", "target_user_id"),
        CheckConstraint(
            "expected_auth_version > 0",
            name="ck_platform_security_case_targets_positive_auth_version",
        ),
        CheckConstraint(
            "(expected_operator_episode_id IS NULL) = (expected_operator_generation IS NULL)",
            name="ck_platform_security_case_targets_expected_episode_consistent",
        ),
        CheckConstraint(
            "expected_operator_generation IS NULL OR expected_operator_generation > 0",
            name="ck_platform_security_case_targets_positive_generation",
        ),
        CheckConstraint(
            "((expected_operator_episode_id IS NULL AND target_human_subject_id IS NOT NULL "
            "AND target_provider_id IS NOT NULL AND target_verification_event_id IS NOT NULL "
            "AND target_assurance IN ('strong_mfa', 'hardware_mfa')) OR "
            "(expected_operator_episode_id IS NOT NULL AND target_human_subject_id IS NULL "
            "AND target_provider_id IS NULL AND target_verification_event_id IS NULL "
            "AND target_assurance IS NULL))",
            name="ck_platform_security_case_targets_identity_shape",
        ),
        CheckConstraint(
            "target_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_case_targets_assurance",
        ),
        UniqueConstraint(
            "target_provider_id",
            "target_verification_event_id",
            name="uq_platform_security_case_targets_verification_event",
        ),
        UniqueConstraint(
            "case_id",
            "target_user_id",
            "target_human_subject_id",
            "target_provider_id",
            "target_verification_event_id",
            "expected_auth_version",
            "target_identity_generation",
            name="uq_platform_security_case_target_verified_identity",
        ),
        UniqueConstraint(
            "case_id",
            "target_user_id",
            "target_provider_id",
            "target_human_subject_id",
            name="uq_platform_security_case_target_identity",
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["expected_operator_episode_id", "expected_operator_generation", "target_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_case_targets_expected_episode",
            ondelete="RESTRICT",
        ),
        Index("ix_platform_security_case_targets_target", "target_user_id"),
    )

    case_id: UUID = Field(nullable=False)
    target_user_id: UUID = Field(nullable=False)
    expected_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    target_human_subject_id: UUID | None = Field(default=None)
    target_provider_id: UUID | None = Field(default=None)
    target_verification_event_id: UUID | None = Field(default=None)
    target_assurance: str | None = Field(default=None, max_length=16)
    target_identity_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    expected_operator_episode_id: UUID | None = Field(default=None)
    expected_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )


class PlatformSecurityApproval(SQLModel, table=True):
    __tablename__ = "platform_security_approvals"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('approve', 'reject')", name="ck_platform_security_approvals_decision"
        ),
        CheckConstraint(
            "assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_platform_security_approvals_assurance",
        ),
        CheckConstraint(
            "octet_length(payload_digest) = 32",
            name="ck_platform_security_approvals_payload_digest",
        ),
        CheckConstraint(
            "authentication_expires_at IS NULL OR authentication_expires_at > authenticated_at",
            name="ck_platform_security_approvals_authentication_expiry",
        ),
        CheckConstraint(
            "(operator_episode_id IS NULL) = (operator_generation IS NULL)",
            name="ck_platform_security_approvals_operator_episode_consistent",
        ),
        CheckConstraint(
            "(custodian_id IS NULL) = (custodian_generation IS NULL) AND "
            "NOT (operator_episode_id IS NOT NULL AND custodian_id IS NOT NULL)",
            name="ck_platform_security_approvals_authority_consistent",
        ),
        CheckConstraint(
            "operator_generation IS NULL OR operator_generation > 0",
            name="ck_platform_security_approvals_positive_generation",
        ),
        CheckConstraint(
            "custodian_generation IS NULL OR custodian_generation > 0",
            name="ck_platform_security_approvals_positive_custodian_generation",
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["approver_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["operator_episode_id", "operator_generation", "approver_user_id"],
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_platform_security_approvals_operator_episode",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["custodian_id", "custodian_generation", "approver_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_platform_security_approvals_custodian",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "case_id", "approver_human_subject_id", name="uq_platform_security_approvals_case_human"
        ),
        UniqueConstraint(
            "provider_id",
            "verification_event_id",
            name="uq_platform_security_approvals_verification_event",
        ),
        UniqueConstraint(
            "case_id",
            "approver_user_id",
            "provider_id",
            "verification_event_id",
            name="uq_platform_security_approvals_case_identity",
        ),
        UniqueConstraint("id", "case_id", name="uq_platform_security_approvals_id_case"),
        Index("ix_platform_security_approvals_case_created", "case_id", "created_at"),
    )
    __mapper_args__ = {
        "properties": {
            "custodian_id": deferred(_PLATFORM_SECURITY_APPROVAL_CUSTODIAN_ID_COLUMN),
            "custodian_generation": deferred(
                _PLATFORM_SECURITY_APPROVAL_CUSTODIAN_GENERATION_COLUMN
            ),
            "authentication_expires_at": deferred(
                _PLATFORM_SECURITY_APPROVAL_AUTHENTICATION_EXPIRY_COLUMN
            ),
        }
    }

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    case_id: UUID = Field(nullable=False)
    approver_user_id: UUID = Field(nullable=False)
    approver_human_subject_id: UUID = Field(nullable=False)
    provider_id: UUID = Field(nullable=False)
    operator_episode_id: UUID | None = Field(default=None)
    operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    custodian_id: UUID | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_APPROVAL_CUSTODIAN_ID_COLUMN
    )
    custodian_generation: int | None = Field(
        default=None, sa_column=_PLATFORM_SECURITY_APPROVAL_CUSTODIAN_GENERATION_COLUMN
    )
    verification_event_id: UUID = Field(nullable=False)
    assurance: str = Field(max_length=16, nullable=False)
    decision: str = Field(max_length=8, nullable=False)
    payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    authenticated_at: datetime = Field(nullable=False)
    authentication_expires_at: datetime | None = Field(
        default=None,
        sa_column=_PLATFORM_SECURITY_APPROVAL_AUTHENTICATION_EXPIRY_COLUMN,
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EmergencyCustodian(SQLModel, table=True):
    __tablename__ = "emergency_custodians"
    __table_args__ = (
        CheckConstraint("generation > 0", name="ck_emergency_custodians_generation"),
        CheckConstraint(
            "state IN ('active', 'suspended', 'revoked')",
            name="ck_emergency_custodians_state",
        ),
        CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name="ck_emergency_custodians_revocation_state",
        ),
        CheckConstraint(
            "state <> 'suspended' OR suspension_case_id IS NOT NULL",
            name="ck_emergency_custodians_suspension_case",
        ),
        UniqueConstraint("user_id", "generation", name="uq_emergency_custodians_user_generation"),
        UniqueConstraint(
            "id", "generation", "user_id", name="uq_emergency_custodians_episode_identity"
        ),
        UniqueConstraint(
            "provider_id",
            "human_subject_id",
            "generation",
            name="uq_emergency_custodians_human_generation",
        ),
        Index(
            "uq_emergency_custodians_current_user",
            "user_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        Index(
            "uq_emergency_custodians_current_human",
            "human_subject_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        ForeignKeyConstraint(
            ["grant_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["revoke_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["bootstrap_id"],
            ["emergency_custodian_bootstrap.singleton_id"],
            ondelete="RESTRICT",
            use_alter=True,
        ),
        ForeignKeyConstraint(
            ["bootstrap_case_id", "user_id", "provider_id", "human_subject_id"],
            [
                "emergency_custodian_bootstrap_recipients.case_id",
                "emergency_custodian_bootstrap_recipients.target_user_id",
                "emergency_custodian_bootstrap_recipients.target_provider_id",
                "emergency_custodian_bootstrap_recipients.target_human_subject_id",
            ],
            name="fk_emergency_custodian_exact_bootstrap_recipient",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["grant_case_id", "user_id", "provider_id", "human_subject_id"],
            [
                "platform_security_case_targets.case_id",
                "platform_security_case_targets.target_user_id",
                "platform_security_case_targets.target_provider_id",
                "platform_security_case_targets.target_human_subject_id",
            ],
            name="fk_emergency_custodian_exact_grant_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["suspension_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    provider_id: UUID = Field(nullable=False)
    human_subject_id: UUID = Field(nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    state: str = Field(default="active", max_length=16, nullable=False)
    grant_case_id: UUID | None = Field(default=None)
    bootstrap_id: int | None = Field(default=None, sa_column=Column(SmallInteger, nullable=True))
    bootstrap_case_id: UUID | None = Field(default=None)
    suspension_case_id: UUID | None = Field(default=None)
    revoke_case_id: UUID | None = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    revoked_at: datetime | None = Field(default=None)


class EmergencyCustodianBootstrap(SQLModel, table=True):
    __tablename__ = "emergency_custodian_bootstrap"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_emergency_bootstrap_singleton"),
        CheckConstraint(
            "operation_type = 'custodian_bootstrap'", name="ck_emergency_bootstrap_operation"
        ),
        CheckConstraint(
            "octet_length(target_set_digest) = 32", name="ck_emergency_bootstrap_target_digest"
        ),
        CheckConstraint(
            "first_user_id <> second_user_id", name="ck_emergency_bootstrap_distinct_users"
        ),
        CheckConstraint(
            "first_human_subject_id <> second_human_subject_id",
            name="ck_emergency_bootstrap_distinct_humans",
        ),
        CheckConstraint(
            "(first_provider_id, first_verification_event_id) <> "
            "(second_provider_id, second_verification_event_id)",
            name="ck_emergency_bootstrap_distinct_events",
        ),
        CheckConstraint(
            "first_assurance IN ('strong_mfa', 'hardware_mfa') AND "
            "second_assurance IN ('strong_mfa', 'hardware_mfa')",
            name="ck_emergency_bootstrap_assurance",
        ),
        CheckConstraint(
            "octet_length(first_assertion_digest) = 32 AND "
            "octet_length(second_assertion_digest) = 32",
            name="ck_emergency_bootstrap_digest",
        ),
        UniqueConstraint(
            "first_provider_id",
            "first_verification_event_id",
            name="uq_emergency_bootstrap_first_event",
        ),
        UniqueConstraint(
            "second_provider_id",
            "second_verification_event_id",
            name="uq_emergency_bootstrap_second_event",
        ),
        UniqueConstraint("approval_id", name="uq_emergency_bootstrap_approval"),
        ForeignKeyConstraint(["first_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["second_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["case_id", "operation_type"],
            ["platform_security_cases.id", "platform_security_cases.operation_type"],
            name="fk_emergency_bootstrap_exact_case_type",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["case_id", "target_set_digest"],
            ["platform_security_cases.id", "platform_security_cases.requester_payload_digest"],
            name="fk_emergency_bootstrap_exact_case_digest",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approval_id", "case_id"],
            ["platform_security_approvals.id", "platform_security_approvals.case_id"],
            name="fk_emergency_bootstrap_exact_approval",
            ondelete="RESTRICT",
        ),
    )

    singleton_id: int = Field(default=1, sa_column=Column(SmallInteger, primary_key=True))
    case_id: UUID = Field(nullable=False)
    operation_type: str = Field(default="custodian_bootstrap", max_length=32, nullable=False)
    target_set_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    approval_id: UUID = Field(nullable=False)
    first_user_id: UUID = Field(nullable=False)
    first_provider_id: UUID = Field(nullable=False)
    first_human_subject_id: UUID = Field(nullable=False)
    first_verification_event_id: UUID = Field(nullable=False)
    first_assurance: str = Field(max_length=16, nullable=False)
    first_assertion_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    second_user_id: UUID = Field(nullable=False)
    second_provider_id: UUID = Field(nullable=False)
    second_human_subject_id: UUID = Field(nullable=False)
    second_verification_event_id: UUID = Field(nullable=False)
    second_assurance: str = Field(max_length=16, nullable=False)
    second_assertion_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    first_valid_until: datetime = Field(nullable=False)
    second_valid_until: datetime = Field(nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EmergencyCustodianBootstrapRecipient(SQLModel, table=True):
    __tablename__ = "emergency_custodian_bootstrap_recipients"
    __table_args__ = (
        CheckConstraint(
            "target_identity_generation > 0", name="ck_custodian_recipient_identity_generation"
        ),
        CheckConstraint("valid_until > verified_at", name="ck_custodian_recipient_validity"),
        UniqueConstraint(
            "case_id", "target_human_subject_id", name="uq_custodian_bootstrap_recipient_human"
        ),
        UniqueConstraint(
            "target_provider_id",
            "target_verification_event_id",
            name="uq_custodian_bootstrap_recipient_event",
        ),
        UniqueConstraint(
            "case_id",
            "target_user_id",
            "target_provider_id",
            "target_human_subject_id",
            name="uq_custodian_bootstrap_recipient_identity",
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            [
                "case_id",
                "target_user_id",
                "target_human_subject_id",
                "target_provider_id",
                "target_verification_event_id",
                "expected_auth_version",
                "target_identity_generation",
            ],
            [
                "platform_security_case_targets.case_id",
                "platform_security_case_targets.target_user_id",
                "platform_security_case_targets.target_human_subject_id",
                "platform_security_case_targets.target_provider_id",
                "platform_security_case_targets.target_verification_event_id",
                "platform_security_case_targets.expected_auth_version",
                "platform_security_case_targets.target_identity_generation",
            ],
            name="fk_custodian_recipient_exact_case_target",
            ondelete="RESTRICT",
        ),
    )

    case_id: UUID = Field(primary_key=True)
    target_user_id: UUID = Field(primary_key=True)
    target_human_subject_id: UUID = Field(nullable=False)
    target_provider_id: UUID = Field(nullable=False)
    target_verification_event_id: UUID = Field(nullable=False)
    expected_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    target_identity_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    assurance: str = Field(max_length=16, nullable=False)
    verified_at: datetime = Field(nullable=False)
    valid_until: datetime = Field(nullable=False)
    payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))


class AccountSecurityHold(SQLModel, table=True):
    __tablename__ = "account_security_holds"
    __table_args__ = (
        CheckConstraint(
            "source_auth_version > 0 AND held_auth_version = source_auth_version + 1",
            name="ck_account_security_holds_auth_generation",
        ),
        CheckConstraint(
            "operation_type = 'account_hold'",
            name="ck_account_security_holds_operation_type",
        ),
        CheckConstraint("prior_membership_epoch > 0", name="ck_account_security_holds_epoch"),
        CheckConstraint(
            "prior_state IN ('active_verified', 'active_legacy_unverified', 'pending_claim', "
            "'manual_review_required', 'deactivated_verified', 'deactivated_legacy_unverified')",
            name="ck_account_security_holds_prior_state",
        ),
        CheckConstraint(
            "review_status IN ('pending', 'confirmed', 'rejected')",
            name="ck_account_security_holds_review_status",
        ),
        CheckConstraint("review_due_at > held_at", name="ck_account_security_holds_review_due"),
        CheckConstraint("hold_generation > 0", name="ck_account_security_holds_generation"),
        CheckConstraint(
            "(review_status = 'pending' AND reviewed_at IS NULL) OR "
            "(review_status IN ('confirmed', 'rejected') AND reviewed_at IS NOT NULL)",
            name="ck_account_security_holds_review_timestamp",
        ),
        CheckConstraint(
            "(released_at IS NULL AND release_case_id IS NULL) OR "
            "(released_at IS NOT NULL AND release_case_id IS NOT NULL AND released_at >= held_at)",
            name="ck_account_security_holds_release_state",
        ),
        UniqueConstraint("hold_case_id", name="uq_account_security_holds_case"),
        UniqueConstraint(
            "id",
            "user_id",
            "hold_case_id",
            "held_auth_version",
            "hold_generation",
            name="uq_account_security_holds_emergency_binding",
        ),
        UniqueConstraint("user_id", "hold_generation", name="uq_account_security_holds_generation"),
        Index(
            "uq_account_security_holds_active_user",
            "user_id",
            unique=True,
            postgresql_where=text("released_at IS NULL"),
        ),
        Index("ix_account_security_holds_review_due", "review_status", "review_due_at"),
        ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["hold_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            [
                "hold_case_id",
                "operation_type",
                "user_id",
                "source_auth_version",
                "prior_membership_epoch",
            ],
            [
                "emergency_operation_snapshots.case_id",
                "emergency_operation_snapshots.operation_type",
                "emergency_operation_snapshots.target_user_id",
                "emergency_operation_snapshots.expected_auth_version",
                "emergency_operation_snapshots.expected_membership_epoch",
            ],
            name="fk_emergency_hold_exact_subject_snapshot",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["release_case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["reviewer_custodian_id"], ["emergency_custodians.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["reviewer_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["cleanup_operation_id"], ["account_lifecycle_operations.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["restoration_cleanup_operation_id"],
            ["account_lifecycle_operations.id"],
            ondelete="RESTRICT",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(nullable=False)
    hold_case_id: UUID = Field(nullable=False)
    operation_type: str = Field(default="account_hold", max_length=32, nullable=False)
    source_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    held_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    prior_membership_epoch: int = Field(sa_column=Column(BigInteger, nullable=False))
    prior_state: str = Field(max_length=32, nullable=False)
    hold_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    cleanup_operation_id: UUID = Field(nullable=False)
    held_at: datetime = Field(default_factory=utc_now, nullable=False)
    review_due_at: datetime = Field(nullable=False)
    review_status: str = Field(default="pending", max_length=16, nullable=False)
    reviewed_at: datetime | None = Field(default=None)
    reviewer_user_id: UUID | None = Field(default=None)
    reviewer_custodian_id: UUID | None = Field(default=None)
    review_decision_id: UUID | None = Field(default=None)
    released_at: datetime | None = Field(default=None)
    release_case_id: UUID | None = Field(default=None)
    restoration_cleanup_operation_id: UUID | None = Field(default=None)


class EmergencyOperationSnapshot(SQLModel, table=True):
    __tablename__ = "emergency_operation_snapshots"
    __table_args__ = (
        CheckConstraint(
            "operation_type IN ('account_hold', 'account_restoration', 'emergency_transfer', "
            "'custodian_change')",
            name="ck_emergency_operation_snapshots_type",
        ),
        CheckConstraint("expected_auth_version > 0", name="ck_emergency_snapshot_auth_version"),
        CheckConstraint(
            "octet_length(payload_digest) = 32", name="ck_emergency_snapshot_payload_digest"
        ),
        CheckConstraint(
            "expected_membership_epoch IS NULL OR expected_membership_epoch > 0",
            name="ck_emergency_snapshot_membership_epoch",
        ),
        CheckConstraint(
            "operation_type <> 'account_hold' OR expected_membership_epoch IS NOT NULL",
            name="ck_emergency_hold_snapshot_epoch_required",
        ),
        CheckConstraint(
            "(operation_type = 'custodian_change' AND "
            "((custodian_action = 'grant' AND custodian_id IS NULL "
            "AND custodian_generation IS NULL) OR "
            "(custodian_action = 'revoke' AND custodian_id IS NOT NULL "
            "AND custodian_generation > 0))) OR "
            "(operation_type <> 'custodian_change' AND custodian_action IS NULL "
            "AND custodian_id IS NULL AND custodian_generation IS NULL)",
            name="ck_emergency_snapshot_custodian_shape",
        ),
        CheckConstraint(
            "(operation_type = 'emergency_transfer' AND project_id IS NOT NULL "
            "AND outgoing_membership_id IS NOT NULL AND nominee_membership_id IS NOT NULL "
            "AND designation_id IS NOT NULL) OR (operation_type <> 'emergency_transfer' "
            "AND project_id IS NULL AND outgoing_membership_id IS NULL "
            "AND nominee_membership_id IS NULL AND designation_id IS NULL)",
            name="ck_emergency_snapshot_project_shape",
        ),
        ForeignKeyConstraint(
            ["case_id", "operation_type"],
            ["platform_security_cases.id", "platform_security_cases.operation_type"],
            name="fk_emergency_snapshot_exact_case_type",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["custodian_id", "custodian_generation", "target_user_id"],
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_emergency_snapshot_exact_custodian",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["hold_id"], ["account_security_holds.id"], ondelete="RESTRICT", use_alter=True
        ),
        ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["outgoing_membership_id"], ["memberships.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["nominee_membership_id"], ["memberships.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["designation_id"], ["project_emergency_successor_designations.id"], ondelete="RESTRICT"
        ),
        UniqueConstraint(
            "case_id",
            "operation_type",
            "target_user_id",
            "expected_auth_version",
            "expected_membership_epoch",
            name="uq_emergency_snapshot_exact_subject",
        ),
    )

    case_id: UUID = Field(primary_key=True)
    operation_type: str = Field(max_length=32, nullable=False)
    target_user_id: UUID = Field(nullable=False)
    expected_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    expected_membership_epoch: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    custodian_action: str | None = Field(default=None, max_length=8)
    custodian_id: UUID | None = Field(default=None)
    custodian_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    hold_id: UUID | None = Field(default=None)
    project_id: UUID | None = Field(default=None)
    outgoing_membership_id: UUID | None = Field(default=None)
    nominee_membership_id: UUID | None = Field(default=None)
    designation_id: UUID | None = Field(default=None)
    payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EmergencyRestorationChallenge(SQLModel, table=True):
    __tablename__ = "emergency_restoration_challenges"
    __table_args__ = (
        CheckConstraint(
            "token_purpose = 'account_emergency_restoration'",
            name="ck_emergency_challenge_token_purpose",
        ),
        CheckConstraint("expected_auth_version > 0", name="ck_emergency_challenge_auth_version"),
        CheckConstraint(
            "identity_generation > 0", name="ck_emergency_challenge_identity_generation"
        ),
        CheckConstraint(
            "(approver_operator_episode_id IS NULL) <> (approver_custodian_id IS NULL)",
            name="ck_emergency_challenge_exactly_one_approver_authority",
        ),
        UniqueConstraint("token_id", name="uq_emergency_restoration_challenges_token"),
        ForeignKeyConstraint(
            ["token_id", "target_user_id", "token_purpose", "identity_id", "expected_auth_version"],  # noqa: E501
            [
                "account_recovery_tokens.id",
                "account_recovery_tokens.user_id",
                "account_recovery_tokens.purpose",
                "account_recovery_tokens.email_identity_id",
                "account_recovery_tokens.issued_auth_version",
            ],
            name="fk_emergency_challenge_exact_token_binding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "hold_id",
                "target_user_id",
                "hold_case_id",
                "expected_auth_version",
                "hold_generation",
            ],
            [
                "account_security_holds.id",
                "account_security_holds.user_id",
                "account_security_holds.hold_case_id",
                "account_security_holds.held_auth_version",
                "account_security_holds.hold_generation",
            ],
            name="fk_emergency_challenge_exact_hold_binding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            [
                "clearance_id",
                "case_id",
                "hold_id",
                "target_user_id",
                "identity_id",
                "identity_generation",
                "expected_auth_version",
            ],
            [
                "emergency_identity_clearances.id",
                "emergency_identity_clearances.case_id",
                "emergency_identity_clearances.hold_id",
                "emergency_identity_clearances.target_user_id",  # noqa: E501
                "emergency_identity_clearances.identity_id",
                "emergency_identity_clearances.identity_generation",
                "emergency_identity_clearances.expected_auth_version",
            ],
            name="fk_emergency_challenge_exact_clearance_binding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approval_id", "case_id"],
            ["platform_security_approvals.id", "platform_security_approvals.case_id"],
            name="fk_emergency_challenge_exact_approval",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "approver_operator_episode_id",
                "approved_by_authority_generation",
                "approver_user_id",
            ],  # noqa: E501
            [
                "platform_security_operators.id",
                "platform_security_operators.generation",
                "platform_security_operators.user_id",
            ],
            name="fk_emergency_challenge_approver_operator",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approver_custodian_id", "approved_by_authority_generation", "approver_user_id"],  # noqa: E501
            [
                "emergency_custodians.id",
                "emergency_custodians.generation",
                "emergency_custodians.user_id",
            ],
            name="fk_emergency_challenge_approver_custodian",
            ondelete="RESTRICT",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    token_id: UUID = Field(nullable=False)
    target_user_id: UUID = Field(nullable=False)
    hold_id: UUID = Field(nullable=False)
    hold_case_id: UUID = Field(nullable=False)
    case_id: UUID = Field(nullable=False)
    token_purpose: str = Field(max_length=32, nullable=False)
    identity_id: UUID = Field(nullable=False)
    clearance_id: UUID = Field(nullable=False)
    approval_id: UUID = Field(nullable=False)
    hold_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    identity_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    expected_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    approved_by_authority_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    approver_user_id: UUID = Field(nullable=False)
    approver_operator_episode_id: UUID | None = Field(default=None)
    approver_custodian_id: UUID | None = Field(default=None)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EmergencyIdentityClearance(SQLModel, table=True):
    __tablename__ = "emergency_identity_clearances"
    __table_args__ = (
        CheckConstraint("expected_auth_version > 0", name="ck_emergency_clearance_auth_version"),
        CheckConstraint(
            "identity_generation > 0", name="ck_emergency_clearance_identity_generation"
        ),
        CheckConstraint(
            "assurance IN ('strong_mfa', 'hardware_mfa')", name="ck_emergency_clearance_assurance"
        ),
        CheckConstraint("expires_at > verified_at", name="ck_emergency_clearance_expiry"),
        CheckConstraint(
            "octet_length(assertion_digest) = 32", name="ck_emergency_clearance_assertion_digest"
        ),
        UniqueConstraint(
            "provider_id", "verification_event_id", name="uq_emergency_clearance_verification_event"
        ),
        UniqueConstraint(
            "clearance_provider_id",
            "clearance_event_id",
            name="uq_emergency_clearance_incident_event",
        ),
        UniqueConstraint(
            "id",
            "case_id",
            "hold_id",
            "target_user_id",
            "identity_id",
            "identity_generation",
            "expected_auth_version",
            name="uq_emergency_clearance_exact_binding",
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["hold_id"], ["account_security_holds.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["identity_id"], ["email_identity_generations.id"], ondelete="RESTRICT"
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    case_id: UUID = Field(nullable=False)
    hold_id: UUID = Field(nullable=False)
    target_user_id: UUID = Field(nullable=False)
    expected_auth_version: int = Field(sa_column=Column(BigInteger, nullable=False))
    human_subject_id: UUID = Field(nullable=False)
    provider_id: UUID = Field(nullable=False)
    verification_event_id: UUID = Field(nullable=False)
    assurance: str = Field(max_length=16, nullable=False)
    identity_id: UUID = Field(nullable=False)
    identity_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    clearance_provider_id: UUID = Field(nullable=False)
    clearance_event_id: UUID = Field(nullable=False)
    assertion_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    verified_at: datetime = Field(nullable=False)
    expires_at: datetime = Field(nullable=False)


class ProjectEmergencySuccessorDesignation(SQLModel, table=True):
    __tablename__ = "project_emergency_successor_designations"
    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'accepted', 'declined', 'withdrawn', 'replaced', "
            "'removed', 'invalidated', 'consumed', 'expired')",
            name="ck_project_successor_designations_state",
        ),
        CheckConstraint("nominee_membership_epoch > 0", name="ck_project_successor_epoch"),
        CheckConstraint(
            "designated_hold_generation >= 0",
            name="ck_project_successor_designated_hold_generation",
        ),
        CheckConstraint(
            "accepted_hold_generation IS NULL OR accepted_hold_generation >= 0",
            name="ck_project_successor_hold_generation",
        ),
        CheckConstraint(
            "(state <> 'accepted' OR accepted_at IS NOT NULL) AND "
            "(state <> 'pending' OR accepted_at IS NULL)",
            name="ck_project_successor_acceptance_timestamp",
        ),
        CheckConstraint(
            "(state IN ('pending', 'accepted')) = (resolved_at IS NULL)",
            name="ck_project_successor_resolution_timestamp",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_project_successor_expiry_order",
        ),
        Index(
            "uq_project_successor_open",
            "project_id",
            unique=True,
            postgresql_where=text("state IN ('pending', 'accepted')"),
        ),
        Index("ix_project_successor_nominee", "nominee_user_id", "state"),
        ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["designating_leader_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["nominee_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["project_id", "designating_leader_membership_id", "designating_leader_user_id"],
            ["memberships.project_id", "memberships.id", "memberships.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "nominee_membership_id", "nominee_user_id", "nominee_membership_epoch"],
            [
                "memberships.project_id",
                "memberships.id",
                "memberships.user_id",
                "memberships.user_membership_epoch",
            ],
            ondelete="RESTRICT",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(nullable=False)
    designating_leader_user_id: UUID = Field(nullable=False)
    designating_leader_membership_id: UUID = Field(nullable=False)
    nominee_user_id: UUID = Field(nullable=False)
    nominee_membership_id: UUID = Field(nullable=False)
    nominee_membership_epoch: int = Field(sa_column=Column(BigInteger, nullable=False))
    designated_hold_generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    state: str = Field(default="pending", max_length=16, nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    expires_at: datetime = Field(nullable=False)
    accepted_at: datetime | None = Field(default=None)
    resolved_at: datetime | None = Field(default=None)
    accepted_hold_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )


class ProjectSecurityEvent(SQLModel, table=True):
    __tablename__ = "project_security_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('successor_designated', 'successor_accepted', 'successor_declined', "
            "'successor_withdrawn', 'successor_replaced', 'successor_removed', "
            "'successor_invalidated', 'emergency_leadership_transferred')",
            name="ck_project_security_events_type",
        ),
        CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name="ck_project_security_events_object"
        ),
        Index("ix_project_security_events_project_time", "project_id", "occurred_at", "id"),
        ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["designation_id"], ["project_emergency_successor_designations.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["case_id"], ["platform_security_cases.id"], ondelete="RESTRICT"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(nullable=False)
    actor_user_id: UUID = Field(nullable=False)
    event_type: str = Field(max_length=48, nullable=False)
    designation_id: UUID | None = Field(default=None)
    case_id: UUID | None = Field(default=None)
    occurred_at: datetime = Field(default_factory=utc_now, nullable=False)
    correlation_id: UUID = Field(nullable=False)
    event_metadata: dict[str, object] = Field(
        default_factory=dict,
        sa_column=Column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    )


class SecurityProtocolState(SQLModel, table=True):
    __tablename__ = "security_protocol_state"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_security_protocol_state_singleton"),
        CheckConstraint("protocol_version = 1", name="ck_security_protocol_state_protocol_version"),
        CheckConstraint(
            "identity_key_version > 0",
            name="ck_security_protocol_state_positive_identity_key_version",
        ),
        CheckConstraint(
            "schema_capability IN ('account_security_v1', 'account_security_v2', "
            "'account_security_v3', 'account_security_v4')",
            name="ck_security_protocol_state_schema_capability",
        ),
        CheckConstraint(
            "state IN ('prepared', 'active')", name="ck_security_protocol_state_valid_state"
        ),
        CheckConstraint(
            "(state = 'prepared' AND activation_case_id IS NULL "
            "AND activation_attestation_id IS NULL) OR "
            "(state = 'active' AND activation_case_id IS NOT NULL "
            "AND activation_attestation_id IS NOT NULL)",
            name="ck_security_protocol_state_activation_provenance",
        ),
        ForeignKeyConstraint(
            ["activation_case_id"],
            ["platform_security_cases.id"],
            name="fk_security_protocol_state_activation_case",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["activation_attestation_id"],
            ["protocol_activation_attestations.attestation_id"],
            name="fk_security_protocol_state_activation_attestation",
            ondelete="RESTRICT",
        ),
    )

    singleton_id: int = Field(sa_column=Column(SmallInteger, primary_key=True, default=1))
    protocol_version: int = Field(default=1, nullable=False)
    schema_capability: str = Field(default="account_security_v2", max_length=32, nullable=False)
    identity_key_version: int = Field(
        default=1,
        sa_column=Column(SmallInteger, nullable=False, server_default=text("1")),
    )
    state: str = Field(default="prepared", max_length=16, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    activation_case_id: UUID | None = Field(default=None)
    activation_attestation_id: UUID | None = Field(default=None)


class ProtocolActivationDeployment(SQLModel, table=True):
    __tablename__ = "protocol_activation_deployment"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_protocol_activation_deployment_singleton"),
    )

    singleton_id: int = Field(sa_column=Column(SmallInteger, primary_key=True))
    deployment_id: UUID = Field(nullable=False, unique=True)
    configured_at: datetime = Field(
        sa_column=Column(
            DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
        )
    )


class ProtocolActivationAttestation(SQLModel, table=True):
    __tablename__ = "protocol_activation_attestations"
    __table_args__ = (
        Index("ix_protocol_activation_attestations_case_id", "case_id"),
        ForeignKeyConstraint(
            ["case_id"],
            ["platform_security_cases.id"],
            name="fk_protocol_activation_attestation_case",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["deployment_id"],
            ["protocol_activation_deployment.deployment_id"],
            name="fk_protocol_activation_attestation_deployment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "schema_revision = '0014_protocol_activation'",
            name="ck_protocol_activation_attestation_revision",
        ),
        CheckConstraint(
            "schema_capability = 'account_security_v4'",
            name="ck_protocol_activation_attestation_capability",
        ),
        CheckConstraint("protocol_version = 1", name="ck_protocol_activation_attestation_version"),
        CheckConstraint("valid_until > issued_at", name="ck_protocol_activation_attestation_order"),
        CheckConstraint(
            "valid_until - issued_at <= interval '300 seconds'",
            name="ck_protocol_activation_attestation_window",
        ),
        CheckConstraint(
            "octet_length(assertion_digest) = 32",
            name="ck_protocol_activation_attestation_digest",
        ),
        CheckConstraint(
            "consumed_at IS NULL OR consumed_at >= issued_at",
            name="ck_protocol_activation_attestation_consumed",
        ),
    )

    attestation_id: UUID = Field(primary_key=True)
    case_id: UUID = Field(nullable=False)
    deployment_id: UUID = Field(nullable=False)
    attestor_id: UUID = Field(nullable=False)
    schema_revision: str = Field(max_length=64, nullable=False)
    schema_capability: str = Field(max_length=32, nullable=False)
    protocol_version: int = Field(nullable=False)
    issued_at: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    valid_until: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False))
    prerequisites: list[str] = Field(sa_column=Column(ARRAY(Text), nullable=False))
    assertion_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    consumed_at: datetime | None = Field(
        default=None, sa_column=Column(DateTime(timezone=True), nullable=True)
    )


class Milestone(SQLModel, table=True):
    __tablename__ = "milestones"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_milestones_id_project"),
        CheckConstraint(
            "status IN ('planned', 'in_progress', 'completed')",
            name="ck_milestones_valid_status",
        ),
        Index(
            "ix_milestones_reminder_candidates",
            "target_date",
            "id",
            postgresql_where=text(
                "target_date IS NOT NULL AND status <> 'completed' AND archived_at IS NULL"
            ),
        ),
        CheckConstraint("position >= 0", name="ck_milestones_nonnegative_position"),
        CheckConstraint(
            "length(name) > 0 AND name = btrim(name)",
            name="ck_milestones_trimmed_nonempty_name",
        ),
        Index(
            "ix_milestones_project_archive_position",
            "project_id",
            "archived_at",
            "position",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(foreign_key="projects.id", ondelete="RESTRICT", nullable=False)
    name: str = Field(max_length=160, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    target_date: date | None = Field(default=None)
    position: int = Field(default=0, nullable=False)
    status: MilestoneStatus = Field(
        default=MilestoneStatus.PLANNED,
        sa_column=Column(String(20), nullable=False, server_default=text("'planned'")),
    )
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


class Task(SQLModel, table=True):
    __tablename__ = "tasks"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_tasks_id_project"),
        ForeignKeyConstraint(
            ["milestone_id", "project_id"],
            ["milestones.id", "milestones.project_id"],
            name="fk_tasks_milestone_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('todo', 'in_progress', 'blocked', 'completed')",
            name="ck_tasks_valid_status",
        ),
        CheckConstraint("priority IN ('low', 'medium', 'high')", name="ck_tasks_valid_priority"),
        CheckConstraint(
            "length(title) > 0 AND title = btrim(title)",
            name="ck_tasks_trimmed_nonempty_title",
        ),
        Index("ix_tasks_project_status", "project_id", "status"),
        Index("ix_tasks_project_assignee", "project_id", "assignee_user_id"),
        Index("ix_tasks_project_milestone", "project_id", "milestone_id"),
        Index("ix_tasks_project_priority", "project_id", "priority"),
        Index(
            "ix_tasks_reminder_candidates",
            "due_date",
            "id",
            postgresql_where=text("due_date IS NOT NULL AND status <> 'completed'"),
        ),
        Index("ix_tasks_project_due_date", "project_id", "due_date"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(foreign_key="projects.id", ondelete="RESTRICT", nullable=False)
    milestone_id: UUID | None = Field(default=None)
    title: str = Field(max_length=200, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    status: TaskStatus = Field(
        default=TaskStatus.TODO,
        sa_column=Column(String(20), nullable=False, server_default=text("'todo'")),
    )
    priority: TaskPriority = Field(
        default=TaskPriority.MEDIUM,
        sa_column=Column(String(20), nullable=False, server_default=text("'medium'")),
    )
    due_date: date | None = Field(default=None)
    assignee_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    updated_at: datetime = Field(default_factory=utc_now, nullable=False)
    completed_at: datetime | None = Field(default=None)


class EvidenceSubmission(SQLModel, table=True):
    __tablename__ = "evidence_submissions"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_evidence_submissions_id_project"),
        ForeignKeyConstraint(
            ["task_id", "project_id"],
            ["tasks.id", "tasks.project_id"],
            name="fk_evidence_submissions_task_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint("status IN ('submitted')", name="ck_evidence_submissions_valid_status"),
        CheckConstraint(
            "char_length(explanation) BETWEEN 1 AND 5000 "
            "AND explanation = btrim(explanation) "
            "AND char_length(btrim(explanation)) > 0",
            name="ck_evidence_submissions_valid_explanation",
        ),
        Index(
            "ix_evidence_submissions_project_task_created",
            "project_id",
            "task_id",
            "created_at",
        ),
        Index(
            "ix_evidence_submissions_project_submitter_created",
            "project_id",
            "submitted_by_user_id",
            "created_at",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(nullable=False)
    task_id: UUID = Field(nullable=False)
    submitted_by_user_id: UUID = Field(
        foreign_key="users.id", ondelete="RESTRICT", nullable=False, index=True
    )
    explanation: str = Field(max_length=5000, nullable=False)
    status: EvidenceSubmissionStatus = Field(
        default=EvidenceSubmissionStatus.SUBMITTED,
        sa_column=Column(String(24), nullable=False, server_default=text("'submitted'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EvidenceFile(SQLModel, table=True):
    __tablename__ = "evidence_files"
    __table_args__ = (
        CheckConstraint(
            "media_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')",
            name="ck_evidence_files_valid_media_type",
        ),
        CheckConstraint("byte_size > 0", name="ck_evidence_files_positive_size"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_files_valid_sha256"),
        CheckConstraint(
            "length(original_filename) BETWEEN 1 AND 255",
            name="ck_evidence_files_valid_filename_length",
        ),
        CheckConstraint(
            "scan_status IN ('not_scanned', 'clean')",
            name="ck_evidence_files_valid_scan_status",
        ),
        UniqueConstraint("storage_key", name="uq_evidence_files_storage_key"),
        Index("ix_evidence_files_submission_created", "submission_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    submission_id: UUID = Field(
        foreign_key="evidence_submissions.id", ondelete="RESTRICT", nullable=False
    )
    storage_key: UUID = Field(default_factory=uuid4, nullable=False)
    original_filename: str = Field(max_length=255, nullable=False)
    media_type: str = Field(max_length=64, nullable=False)
    byte_size: int = Field(sa_column=Column(BigInteger, nullable=False))
    sha256: str = Field(max_length=64, nullable=False)
    scan_status: EvidenceScanStatus = Field(
        default=EvidenceScanStatus.NOT_SCANNED,
        sa_column=Column(String(24), nullable=False, server_default=text("'not_scanned'")),
    )
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class EvidenceStorageIdentity(SQLModel, table=True):
    """Stable identity shared by one database and its private evidence directory."""

    __tablename__ = "evidence_storage_identities"
    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_evidence_storage_identity_singleton"),
        UniqueConstraint("identity", name="uq_evidence_storage_identity"),
    )

    singleton_id: int = Field(sa_column=Column(SmallInteger, primary_key=True, default=1))
    identity: UUID = Field(default_factory=uuid4, nullable=False)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class EvidenceReview(SQLModel, table=True):
    """One immutable final review decision for an evidence submission."""

    __tablename__ = "evidence_reviews"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_evidence_notice_review_scope"),
        UniqueConstraint("submission_id", name="uq_evidence_reviews_submission"),
        ForeignKeyConstraint(
            ["submission_id", "project_id"],
            ["evidence_submissions.id", "evidence_submissions.project_id"],
            name="fk_evidence_reviews_submission_project",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "decision IN ('approved', 'changes_requested', 'rejected')",
            name="ck_evidence_reviews_valid_decision",
        ),
        CheckConstraint(
            "feedback IS NULL OR (char_length(feedback) BETWEEN 1 AND 5000 "
            f"AND feedback = btrim(feedback, {PYTHON_STRIP_WHITESPACE_SQL}) "
            f"AND char_length(btrim(feedback, {PYTHON_STRIP_WHITESPACE_SQL})) > 0)",
            name="ck_evidence_reviews_valid_feedback",
        ),
        CheckConstraint(
            "decision = 'approved' OR feedback IS NOT NULL",
            name="ck_evidence_reviews_feedback_required",
        ),
        Index("ix_evidence_reviews_project_created", "project_id", "created_at", "id"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    project_id: UUID = Field(foreign_key="projects.id", ondelete="RESTRICT", nullable=False)
    submission_id: UUID = Field(nullable=False)
    reviewer_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    decision: EvidenceReviewDecision = Field(sa_column=Column(String(32), nullable=False))
    feedback: str | None = Field(default=None, max_length=5000)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


class TaskActivity(SQLModel, table=True):
    __tablename__ = "task_activities"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('created', 'updated', 'status_changed', "
            "'assignee_changed', 'milestone_changed')",
            name="ck_task_activities_valid_event_type",
        ),
        UniqueConstraint("id", "task_id", name="uq_task_activity_id_task"),
        Index("ix_task_activities_task_created", "task_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    task_id: UUID = Field(foreign_key="tasks.id", ondelete="RESTRICT", nullable=False)
    actor_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    event_type: TaskActivityType = Field(sa_column=Column(String(32), nullable=False))
    old_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    new_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
