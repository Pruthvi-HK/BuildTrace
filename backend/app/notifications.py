"""Transaction-scoped assignment notification projection and access."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, update
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.demonstration import is_demonstration
from backend.app.models import Task, TaskActivity, TaskActivityType
from backend.app.notification_models import (
    NotificationEvent,
    NotificationJob,
    NotificationKind,
    RecipientNotification,
)
from backend.app.services import (
    NotFoundError,
    _lock_project,
    _project_for_active_member,
    _require_active_leader,
    _require_eligible_assignee,
    _require_writable,
)


@dataclass(frozen=True)
class AssignmentNotification:
    id: UUID
    task_id: UUID
    kind: NotificationKind
    created_at: datetime
    read_at: datetime | None


def project_assignment_event(
    session: Session, project_id: UUID, activity_id: UUID, actor_id: UUID, *, enqueue: bool = False
) -> UUID | None:
    """Project one assignment activity in the caller's transaction, without committing."""
    activity = session.exec(
        select(TaskActivity)
        .join(Task, Task.id == TaskActivity.task_id)
        .where(Task.project_id == project_id, TaskActivity.id == activity_id)
    ).one_or_none()
    if activity is None or activity.actor_user_id != actor_id:
        raise NotFoundError("Assignment activity not found")
    if activity.event_type not in {TaskActivityType.CREATED, TaskActivityType.ASSIGNEE_CHANGED}:
        return None
    target = activity.new_values.get("assignee_user_id")
    if not isinstance(target, str):
        return None
    recipient_id = UUID(target)
    if actor_id == recipient_id:
        return None

    project = _lock_project(session, project_id, {recipient_id}, actor_id=actor_id)
    _require_active_leader(session, project_id, actor_id)
    _require_writable(project)
    membership = _require_eligible_assignee(session, project_id, recipient_id)
    current = session.exec(
        select(Task.id).where(
            Task.id == activity.task_id,
            Task.project_id == project_id,
            Task.assignee_user_id == recipient_id,
        )
    ).one_or_none()
    if current is None or activity.created_at < membership.joined_at:
        return None

    event_id = session.execute(
        insert(NotificationEvent)
        .values(
            id=uuid4(),
            project_id=project_id,
            task_id=current,
            activity_id=activity_id,
            kind=NotificationKind.TASK_ASSIGNED,
        )
        .on_conflict_do_nothing()
        .returning(NotificationEvent.id)
    ).scalar_one_or_none()
    if event_id is None:
        event_id = session.exec(
            select(NotificationEvent.id).where(
                NotificationEvent.activity_id == activity_id,
                NotificationEvent.kind == NotificationKind.TASK_ASSIGNED,
            )
        ).one()
    if is_demonstration():
        return event_id
    if enqueue:
        session.execute(
            insert(NotificationJob)
            .values(
                event_id=event_id,
                project_id=project_id,
                membership_id=membership.id,
                user_id=recipient_id,
                state="pending",
                attempts=0,
                next_attempt_at=func.clock_timestamp(),
            )
            .on_conflict_do_nothing()
        )
        return event_id
    return insert_recipient(session, project_id, event_id, membership.id, recipient_id)


def insert_recipient(
    session: Session, project_id: UUID, event_id: UUID, membership_id: UUID, recipient_id: UUID
) -> UUID:
    row_id = session.execute(
        insert(RecipientNotification)
        .values(
            id=uuid4(),
            project_id=project_id,
            event_id=event_id,
            membership_id=membership_id,
            user_id=recipient_id,
            created_at=func.clock_timestamp(),
        )
        .on_conflict_do_nothing(constraint="uq_notification_recipient_episode")
        .returning(RecipientNotification.id)
    ).scalar_one_or_none()
    if row_id is not None:
        return row_id
    return session.exec(
        select(RecipientNotification.id).where(
            RecipientNotification.event_id == event_id,
            RecipientNotification.membership_id == membership_id,
        )
    ).one()


def get_assignment_notification(
    session: Session, project_id: UUID, notification_id: UUID, actor_id: UUID
) -> AssignmentNotification:
    """Return an owned, currently accessible notification without granting task access."""
    _, membership = _project_for_active_member(session, project_id, actor_id)
    result = session.exec(
        select(
            RecipientNotification.id,
            NotificationEvent.task_id,
            NotificationEvent.kind,
            RecipientNotification.created_at,
            RecipientNotification.read_at,
        )
        .join(NotificationEvent, NotificationEvent.id == RecipientNotification.event_id)
        .join(Task, Task.id == NotificationEvent.task_id)
        .where(
            RecipientNotification.id == notification_id,
            RecipientNotification.project_id == project_id,
            RecipientNotification.user_id == actor_id,
            RecipientNotification.membership_id == membership.id,
            Task.assignee_user_id == actor_id,
        )
    ).one_or_none()
    if result is None:
        raise NotFoundError("Notification not found")
    return AssignmentNotification(*result)


def mark_assignment_notification_read(
    session: Session, project_id: UUID, notification_id: UUID, actor_id: UUID
) -> None:
    """Set the owned read timestamp once while the project authorization locks remain held."""
    record = get_assignment_notification(session, project_id, notification_id, actor_id)
    session.execute(
        update(RecipientNotification)
        .where(
            RecipientNotification.id == record.id,
            RecipientNotification.user_id == actor_id,
            RecipientNotification.read_at.is_(None),
        )
        .values(read_at=func.clock_timestamp())
    )
