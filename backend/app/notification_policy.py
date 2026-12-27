"""Category predicates shared by fan-out, projection and inbox reads."""

from sqlalchemy import String, and_, cast, func, or_
from sqlmodel import select

from backend.app.collaboration_models import TaskComment, TaskMention, TaskParticipant
from backend.app.models import (
    EvidenceReview,
    EvidenceSubmission,
    Membership,
    ProjectRole,
    Task,
    TaskActivity,
)
from backend.app.notification_models import (
    MilestoneStatusTransition,
    NotificationEvent,
    NotificationKind,
)

K = NotificationKind
PROJECT_MEMBERSHIP = (K.PROJECT_MEMBER_ADDED, K.PROJECT_ROLE_CHANGED)
ORG_MEMBERSHIP = (K.ORGANIZATION_MEMBER_ADDED, K.ORGANIZATION_ROLE_CHANGED)
REVIEW_DECISIONS = (K.EVIDENCE_APPROVED, K.EVIDENCE_REJECTED, K.EVIDENCE_CHANGES_REQUESTED)


def project_category():
    event = NotificationEvent
    reviewer = Membership.role.in_((ProjectRole.LEADER, ProjectRole.FACULTY_MENTOR))
    tasks_visible = or_(
        reviewer,
        Task.assignee_user_id == Membership.user_id,
        select(1)
        .select_from(TaskParticipant)
        .where(
            TaskParticipant.task_id == Task.id,
            TaskParticipant.membership_id == Membership.id,
            TaskParticipant.kind == "collaborator",
            TaskParticipant.created_at <= event.occurred_at,
            TaskParticipant.ended_at.is_(None),
        )
        .exists(),
    )
    event_assignee = (
        select(TaskActivity.new_values["assignee_user_id"].astext)
        .select_from(TaskActivity)
        .correlate(NotificationEvent)
        .where(
            TaskActivity.task_id == event.task_id,
            TaskActivity.event_type.in_(("created", "assignee_changed")),
            func.timezone("UTC", TaskActivity.created_at) <= event.occurred_at,
        )
        .order_by(TaskActivity.created_at.desc(), TaskActivity.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    watched_at_source = or_(
        reviewer,
        event_assignee == cast(Membership.user_id, String),
        select(1)
        .select_from(TaskParticipant)
        .where(
            TaskParticipant.task_id == event.task_id,
            TaskParticipant.membership_id == Membership.id,
            TaskParticipant.kind == "collaborator",
            TaskParticipant.created_at <= event.occurred_at,
            or_(TaskParticipant.ended_at.is_(None), TaskParticipant.ended_at > event.occurred_at),
        )
        .exists(),
    )
    watched = (
        select(1)
        .select_from(TaskParticipant)
        .where(
            TaskParticipant.task_id == Task.id,
            TaskParticipant.membership_id == Membership.id,
            TaskParticipant.kind == "watcher",
            TaskParticipant.created_at <= event.occurred_at,
            TaskParticipant.ended_at.is_(None),
        )
        .exists()
    )
    mentioned = (
        select(1)
        .select_from(TaskMention)
        .join(TaskComment)
        .where(
            TaskMention.comment_id == event.comment_id,
            TaskMention.membership_id == Membership.id,
            TaskComment.removed_at.is_(None),
        )
        .exists()
    )
    pending = (
        select(1)
        .select_from(EvidenceSubmission)
        .where(
            EvidenceSubmission.id == event.submission_id,
            EvidenceSubmission.submitted_by_user_id != Membership.user_id,
            ~select(1)
            .select_from(EvidenceReview)
            .correlate(EvidenceSubmission)
            .where(
                EvidenceReview.submission_id == EvidenceSubmission.id,
            )
            .exists(),
        )
        .exists()
    )
    decision = (
        select(1)
        .select_from(EvidenceReview)
        .join(EvidenceSubmission)
        .correlate(NotificationEvent, Membership)
        .where(
            EvidenceReview.id == event.review_id,
            EvidenceSubmission.submitted_by_user_id == Membership.user_id,
            event.kind == func.concat("evidence_", EvidenceReview.decision),
        )
        .exists()
    )
    milestone = (
        select(1)
        .select_from(MilestoneStatusTransition)
        .correlate(NotificationEvent)
        .where(
            MilestoneStatusTransition.id == event.milestone_transition_id,
            MilestoneStatusTransition.new_status == "completed",
        )
        .exists()
    )
    return or_(
        and_(event.kind == K.TASK_ASSIGNED, Task.assignee_user_id == Membership.user_id),
        and_(event.kind.in_(PROJECT_MEMBERSHIP), event.membership_source_id == Membership.id),
        and_(event.kind == K.EVIDENCE_SUBMITTED, reviewer, pending),
        and_(event.kind.in_(REVIEW_DECISIONS), decision),
        and_(event.kind == K.COMMENT_MENTIONED, mentioned, tasks_visible),
        and_(event.kind == K.WATCHED_TASK_STATUS, watched, watched_at_source, tasks_visible),
        and_(event.kind == K.MILESTONE_COMPLETED, reviewer, milestone),
    )
