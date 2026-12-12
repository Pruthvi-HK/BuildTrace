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
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel


def utc_now() -> datetime:
    return datetime.now(UTC)


class ProjectRole(StrEnum):
    LEADER = "leader"
    FACULTY_MENTOR = "faculty_mentor"
    STUDENT = "student"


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

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    name: str = Field(max_length=160, nullable=False)
    description: str = Field(default="", max_length=5000, nullable=False)
    created_by_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
    archived_at: datetime | None = Field(default=None)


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
    joined_at: datetime = Field(default_factory=utc_now, nullable=False)
    left_at: datetime | None = Field(default=None)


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
            "'email_change_verification', 'account_reactivation')",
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
            "'redeem_15m', 'redeem_hour')",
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
            "operation_type IN ('deactivation', 'anonymization')",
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
            "source_membership_epoch > 0 "
            "AND target_membership_epoch = source_membership_epoch + 1",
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
            "user_id", "operation_type", "target_auth_version", "target_membership_epoch",
            name="uq_account_lifecycle_operations_generation",
        ),
        Index(
            "ix_account_lifecycle_operations_due",
            "state", "available_at", "created_at", "id",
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
            "actor_kind IN ('operator', 'bootstrap_custodian', 'system')",
            name="ck_platform_security_events_valid_actor_kind",
        ),
        CheckConstraint(
            "(actor_attribution_version = 0 AND "
            "((actor_kind = 'operator' AND actor_user_id IS NOT NULL) OR "
            "(actor_kind = 'system' AND actor_user_id IS NULL)) "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
            "AND actor_human_subject_id IS NULL AND actor_provider_id IS NULL "
            "AND actor_verification_event_id IS NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'operator' "
            "AND actor_user_id IS NOT NULL "
            "AND actor_operator_episode_id IS NOT NULL AND actor_operator_generation IS NOT NULL "
            "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
            "AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'bootstrap_custodian' "
            "AND actor_user_id IS NOT NULL "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
            "AND actor_human_subject_id IS NOT NULL AND actor_provider_id IS NOT NULL "
            "AND actor_verification_event_id IS NOT NULL) OR "
            "(actor_attribution_version = 1 AND actor_kind = 'system' AND actor_user_id IS NULL "
            "AND actor_operator_episode_id IS NULL AND actor_operator_generation IS NULL "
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
            "correlation_id IS NOT NULL OR case_id IS NOT NULL",
            name="ck_platform_security_events_correlation_or_case",
        ),
        CheckConstraint(
            "(approver_user_id IS NULL AND approver_operator_episode_id IS NULL "
            "AND approver_operator_generation IS NULL AND approver_human_subject_id IS NULL "
            "AND approver_provider_id IS NULL AND approver_verification_event_id IS NULL) OR "
            "(approver_user_id IS NOT NULL AND approver_human_subject_id IS NOT NULL "
            "AND approver_provider_id IS NOT NULL AND approver_verification_event_id IS NOT NULL "
            "AND ((approver_operator_episode_id IS NULL AND approver_operator_generation IS NULL) "
            "OR (approver_operator_episode_id IS NOT NULL "
            "AND approver_operator_generation IS NOT NULL)))",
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
    actor_human_subject_id: UUID | None = Field(default=None)
    actor_provider_id: UUID | None = Field(default=None)
    actor_verification_event_id: UUID | None = Field(default=None)
    approver_user_id: UUID | None = Field(default=None)
    approver_operator_episode_id: UUID | None = Field(default=None)
    approver_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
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
        Index(
            "uq_platform_security_operators_current_user",
            "user_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    generation: int = Field(sa_column=Column(BigInteger, nullable=False))
    provider_id: UUID = Field(nullable=False)
    human_subject_id: UUID = Field(nullable=False)
    granted_at: datetime = Field(default_factory=utc_now, nullable=False)
    grant_case_id: UUID = Field(nullable=False)
    revoked_at: datetime | None = Field(default=None)
    revoke_case_id: UUID | None = Field(default=None)


class PlatformSecurityCase(SQLModel, table=True):
    __tablename__ = "platform_security_cases"
    __table_args__ = (
        CheckConstraint(
            "operation_type IN ('bootstrap', 'provision_operator', 'revoke_operator')",
            name="ck_platform_security_cases_operation_type",
        ),
        CheckConstraint(
            "state IN ('pending', 'completed', 'rejected', 'cancelled', 'expired')",
            name="ck_platform_security_cases_state",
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
            "((operation_type = 'bootstrap' AND requester_operator_episode_id IS NULL) OR "
            "(operation_type <> 'bootstrap' AND requester_operator_episode_id IS NOT NULL))",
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
            "AND metadata->>'target_count' = CASE WHEN operation_type = 'bootstrap' "
            "THEN '2' ELSE '1' END",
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
            "requester_user_id", "idempotency_key", name="uq_platform_security_cases_idempotency"
        ),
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
        Index("ix_platform_security_cases_state_expiry", "state", "expires_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    operation_type: str = Field(max_length=32, nullable=False)
    state: str = Field(default="pending", max_length=16, nullable=False)
    requester_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    requester_human_subject_id: UUID = Field(nullable=False)
    requester_provider_id: UUID = Field(nullable=False)
    requester_verification_event_id: UUID = Field(nullable=False)
    requester_assurance: str = Field(max_length=16, nullable=False)
    requester_payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    requester_operator_episode_id: UUID | None = Field(default=None)
    requester_operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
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
            "(operator_episode_id IS NULL) = (operator_generation IS NULL)",
            name="ck_platform_security_approvals_operator_episode_consistent",
        ),
        CheckConstraint(
            "operator_generation IS NULL OR operator_generation > 0",
            name="ck_platform_security_approvals_positive_generation",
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
        Index("ix_platform_security_approvals_case_created", "case_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    case_id: UUID = Field(nullable=False)
    approver_user_id: UUID = Field(nullable=False)
    approver_human_subject_id: UUID = Field(nullable=False)
    provider_id: UUID = Field(nullable=False)
    operator_episode_id: UUID | None = Field(default=None)
    operator_generation: int | None = Field(
        default=None, sa_column=Column(BigInteger, nullable=True)
    )
    verification_event_id: UUID = Field(nullable=False)
    assurance: str = Field(max_length=16, nullable=False)
    decision: str = Field(max_length=8, nullable=False)
    payload_digest: bytes = Field(sa_column=Column(LargeBinary, nullable=False))
    authenticated_at: datetime = Field(nullable=False)
    created_at: datetime = Field(default_factory=utc_now, nullable=False)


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
            "'account_security_v3')",
            name="ck_security_protocol_state_schema_capability",
        ),
        CheckConstraint(
            "state IN ('prepared', 'active')", name="ck_security_protocol_state_valid_state"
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


class Milestone(SQLModel, table=True):
    __tablename__ = "milestones"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_milestones_id_project"),
        CheckConstraint(
            "status IN ('planned', 'in_progress', 'completed')",
            name="ck_milestones_valid_status",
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
        Index("ix_task_activities_task_created", "task_id", "created_at"),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    task_id: UUID = Field(foreign_key="tasks.id", ondelete="RESTRICT", nullable=False)
    actor_user_id: UUID = Field(foreign_key="users.id", ondelete="RESTRICT", nullable=False)
    event_type: TaskActivityType = Field(sa_column=Column(String(32), nullable=False))
    old_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    new_values: dict[str, object] = Field(sa_column=Column(JSONB, nullable=False))
    created_at: datetime = Field(default_factory=utc_now, nullable=False)
