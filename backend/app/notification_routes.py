"""Recipient-owned assignment inbox with statement-consistent authorization."""

from datetime import UTC, date, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Query
from pydantic import AwareDatetime, BaseModel, field_validator
from sqlalchemy import and_, func, or_, tuple_, update
from sqlalchemy.orm import aliased
from sqlmodel import select

from backend.app.dependencies import CurrentUser, SessionDep
from backend.app.models import (
    EmailVerificationState,
    EvidenceReview,
    Membership,
    Milestone,
    Organization,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationState,
    Project,
    ProjectType,
    Task,
    TaskActivity,
    User,
)
from backend.app.notification_models import (
    MilestoneStatusTransition,
    NotificationEvent,
    NotificationKind,
    RecipientNotification,
)
from backend.app.notification_policy import ORG_MEMBERSHIP, project_category
from backend.app.services import NotFoundError

router = APIRouter(prefix="/api/v1/notifications")


class Notice(BaseModel):
    id: UUID
    project_id: UUID | None
    organization_id: UUID | None
    task_id: UUID | None
    submission_id: UUID | None
    milestone_id: UUID | None
    deadline_on: date | None
    kind: NotificationKind
    title: str
    project_name: str
    project_type: ProjectType | None
    occurred_at: datetime
    created_at: AwareDatetime
    read_at: datetime | None

    @field_validator("occurred_at")
    @classmethod
    def activity_utc(cls, value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class NoticePage(BaseModel):
    items: list[Notice]
    more: bool


class UnreadCount(BaseModel):
    unread: int


class ReadBoundary(BaseModel):
    created_at: AwareDatetime
    id: UUID


def visible(user):
    # Current eligibility, exact project episode and tenant generation must all
    # be evaluated in the same statement as the aggregate or returned content.
    current_tenant = (
        select(1)
        .select_from(Organization)
        .join(OrganizationMembership, OrganizationMembership.organization_id == Organization.id)
        .join(
            OrganizationMembershipEpisode,
            OrganizationMembershipEpisode.membership_id == OrganizationMembership.id,
        )
        .where(
            Organization.id == Project.organization_id,
            Organization.state.in_([OrganizationState.ACTIVE, OrganizationState.ARCHIVED]),
            OrganizationMembership.id == Membership.organization_membership_id,
            OrganizationMembership.user_id == user.user_id,
            Membership.organization_id == Organization.id,
            OrganizationMembership.authorization_generation
            == Membership.organization_authorization_generation,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
        .exists()
    )
    org = aliased(Organization)
    episode = aliased(OrganizationMembershipEpisode)
    identity = aliased(OrganizationMembership)
    return (
        select(
            RecipientNotification.id,
            RecipientNotification.project_id,
            RecipientNotification.organization_id,
            NotificationEvent.task_id,
            func.coalesce(NotificationEvent.submission_id, EvidenceReview.submission_id).label(
                "submission_id"
            ),
            func.coalesce(
                NotificationEvent.deadline_milestone_id, MilestoneStatusTransition.milestone_id
            ).label("milestone_id"),
            NotificationEvent.deadline_on,
            NotificationEvent.kind,
            func.coalesce(Task.title, Milestone.name, Project.name, org.name).label("title"),
            func.coalesce(Project.name, org.name).label("project_name"),
            Project.project_type,
            func.coalesce(
                NotificationEvent.occurred_at, func.timezone("UTC", TaskActivity.created_at)
            ).label("occurred_at"),
            RecipientNotification.created_at,
            RecipientNotification.read_at,
        )
        .select_from(RecipientNotification)
        .join(NotificationEvent, NotificationEvent.id == RecipientNotification.event_id)
        .outerjoin(Task, Task.id == NotificationEvent.task_id)
        .outerjoin(TaskActivity, TaskActivity.id == NotificationEvent.activity_id)
        .outerjoin(Project, Project.id == RecipientNotification.project_id)
        .outerjoin(Membership, Membership.id == RecipientNotification.membership_id)
        .outerjoin(EvidenceReview, EvidenceReview.id == NotificationEvent.review_id)
        .outerjoin(
            MilestoneStatusTransition,
            MilestoneStatusTransition.id == NotificationEvent.milestone_transition_id,
        )
        .outerjoin(
            Milestone,
            Milestone.id
            == func.coalesce(
                NotificationEvent.deadline_milestone_id, MilestoneStatusTransition.milestone_id
            ),
        )
        .outerjoin(org, org.id == RecipientNotification.organization_id)
        .outerjoin(episode, episode.id == RecipientNotification.organization_episode_id)
        .outerjoin(identity, identity.id == episode.membership_id)
        .join(User, User.id == RecipientNotification.user_id)
        .where(
            RecipientNotification.user_id == user.user_id,
            User.auth_version == user.auth_version,
            User.is_active.is_(True),
            User.security_held_at.is_(None),
            User.anonymized_at.is_(None),
            User.email_verification_state.not_in(
                [
                    EmailVerificationState.PENDING_CLAIM,
                    EmailVerificationState.MANUAL_REVIEW_REQUIRED,
                ]
            ),
            or_(
                and_(
                    RecipientNotification.project_id.is_not(None),
                    Membership.left_at.is_(None),
                    Membership.user_membership_epoch == User.membership_epoch,
                    project_category(),
                    or_(
                        Project.organization_id.is_(None)
                        & Membership.organization_id.is_(None)
                        & Membership.organization_membership_id.is_(None)
                        & Membership.organization_authorization_generation.is_(None),
                        current_tenant,
                    ),
                ),
                and_(
                    NotificationEvent.kind.in_(ORG_MEMBERSHIP),
                    NotificationEvent.organization_source_id == episode.id,
                    RecipientNotification.organization_epoch == User.membership_epoch,
                    org.state.in_((OrganizationState.ACTIVE, OrganizationState.ARCHIVED)),
                    episode.state == OrganizationMembershipState.ACTIVE,
                    episode.generation == identity.authorization_generation,
                ),
            ),
        )
    )


@router.get("", response_model=NoticePage)
def list_notifications(
    session: SessionDep,
    user: CurrentUser,
    state: Literal["all", "unread"] = "all",
    category: NotificationKind | None = None,
    limit: int = Query(default=20, ge=1, le=50),
    before: AwareDatetime | None = None,
    before_id: UUID | None = None,
) -> NoticePage:
    if (before is None) != (before_id is None):
        from fastapi import HTTPException

        raise HTTPException(status_code=422, detail="Both notification cursor fields are required")
    query = visible(user)
    if state == "unread":
        query = query.where(RecipientNotification.read_at.is_(None))
    if category is not None:
        query = query.where(NotificationEvent.kind == category)
    if before is not None:
        query = query.where(
            tuple_(RecipientNotification.created_at, RecipientNotification.id)
            < tuple_(before, before_id)
        )
    rows = (
        session.execute(
            query.order_by(
                RecipientNotification.created_at.desc(), RecipientNotification.id.desc()
            ).limit(limit + 1)
        )
        .mappings()
        .all()
    )
    return NoticePage(
        items=[Notice.model_validate(row) for row in rows[:limit]], more=len(rows) > limit
    )


@router.get("/unread-count", response_model=UnreadCount)
def unread_count(session: SessionDep, user: CurrentUser) -> UnreadCount:
    eligible = visible(user).where(RecipientNotification.read_at.is_(None)).subquery()
    return UnreadCount(unread=session.exec(select(func.count()).select_from(eligible)).one())


@router.post("/read-all", status_code=204)
def read_all(boundary: ReadBoundary, session: SessionDep, user: CurrentUser) -> None:
    scope = (
        visible(user)
        .with_only_columns(
            RecipientNotification.id,
            RecipientNotification.created_at,
            RecipientNotification.read_at,
        )
        .cte("visible_notifications")
    )
    anchor = scope.alias("anchor")
    owns_boundary = (
        select(anchor.c.id)
        .where(anchor.c.id == boundary.id, anchor.c.created_at == boundary.created_at)
        .exists()
    )
    eligible = select(scope.c.id).where(
        owns_boundary,
        scope.c.read_at.is_(None),
        tuple_(scope.c.created_at, scope.c.id) <= tuple_(boundary.created_at, boundary.id),
    )
    session.execute(
        update(RecipientNotification)
        .where(
            RecipientNotification.id.in_(eligible),
            RecipientNotification.read_at.is_(None),
        )
        .values(read_at=func.greatest(func.clock_timestamp(), RecipientNotification.created_at))
    )
    session.commit()


@router.post("/{notification_id}/read", status_code=204)
def read_one(notification_id: UUID, session: SessionDep, user: CurrentUser) -> None:
    eligible = (
        visible(user)
        .where(RecipientNotification.id == notification_id)
        .with_only_columns(RecipientNotification.id)
    )
    result = session.execute(
        update(RecipientNotification)
        .where(RecipientNotification.id.in_(eligible))
        .values(
            read_at=func.coalesce(
                RecipientNotification.read_at,
                func.greatest(func.clock_timestamp(), RecipientNotification.created_at),
            )
        )
        .returning(RecipientNotification.id)
    ).scalar_one_or_none()
    if result is None:
        raise NotFoundError("Notification not found")
    session.commit()
