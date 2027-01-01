"""Persist typed sources and bind recipient jobs without network work."""

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.demonstration import is_demonstration
from backend.app.models import Membership, OrganizationMembershipEpisode, User
from backend.app.notification_models import NotificationEvent, NotificationJob, NotificationKind


def catalogue_supported(session: Session) -> bool:
    return session.execute(
        text("SELECT version_num FROM alembic_version")
    ).scalar_one_or_none() in {
        "0024_notification_catalogue",
        "0025_notification_fanout_retry",
        "0026_deadline_reminders",
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }


def record_event(session: Session, kind: NotificationKind, actor_id, **source):
    """Record an authoritative source in the caller transaction; gate older schemas."""
    if not catalogue_supported(session):
        return None
    if source.get("fanout_pending") and is_demonstration():
        source["fanout_pending"] = False
    session.flush()
    return session.execute(
        insert(NotificationEvent)
        .values(kind=kind, actor_user_id=actor_id, occurred_at=func.clock_timestamp(), **source)
        .on_conflict_do_nothing()
        .returning(NotificationEvent.id)
    ).scalar_one_or_none()


def enqueue_member_notice(session, kind, actor_id, member: Membership):
    if actor_id == member.user_id:
        return
    event_id = record_event(
        session,
        kind,
        actor_id,
        project_id=member.project_id,
        membership_source_id=member.id,
    )
    if event_id is None or is_demonstration():
        return
    session.execute(
        insert(NotificationJob)
        .values(
            event_id=event_id,
            project_id=member.project_id,
            membership_id=member.id,
            user_id=member.user_id,
            next_attempt_at=func.clock_timestamp(),
        )
        .on_conflict_do_nothing()
    )


def enqueue_organization_notice(session, kind, actor_id, member: OrganizationMembershipEpisode):
    if actor_id == member.user_id:
        return
    event_id = record_event(
        session,
        kind,
        actor_id,
        organization_id=member.organization_id,
        organization_source_id=member.id,
    )
    if event_id is None or is_demonstration():
        return
    epoch = session.exec(select(User.membership_epoch).where(User.id == member.user_id)).one()
    session.execute(
        insert(NotificationJob)
        .values(
            event_id=event_id,
            organization_id=member.organization_id,
            organization_episode_id=member.id,
            organization_generation=member.generation,
            organization_epoch=epoch,
            user_id=member.user_id,
            next_attempt_at=func.clock_timestamp(),
        )
        .on_conflict_do_nothing()
    )
