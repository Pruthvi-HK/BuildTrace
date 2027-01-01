"""Bounded database-only notification projection. Run explicitly as a module."""

import argparse
import logging
from collections import Counter
from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, or_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from backend.app.demonstration import require_full_deployment
from backend.app.models import Membership, OrganizationState, Task, User
from backend.app.notification_models import (
    NotificationEvent,
    NotificationJob,
    RecipientNotification,
)
from backend.app.notification_policy import ORG_MEMBERSHIP, project_category
from backend.app.notifications import insert_recipient
from backend.app.organization_services import _authorize, _lock_org
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import (
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    _project_for_active_member,
)

log = logging.getLogger(__name__)
MAX_ATTEMPTS = 5


def _due():
    return (NotificationJob.state == "pending", NotificationJob.next_attempt_at <= func.now())


def _claim(session: Session, key: tuple[UUID, UUID]) -> NotificationJob | None:
    event_id, user_id = key
    return session.exec(
        select(NotificationJob)
        .where(NotificationJob.event_id == event_id, NotificationJob.user_id == user_id, *_due())
        .with_for_update(skip_locked=True)
    ).one_or_none()


def _fanout_due():
    return (
        NotificationEvent.fanout_pending.is_(True),
        or_(
            NotificationEvent.fanout_next_at.is_(None),
            NotificationEvent.fanout_next_at <= func.now(),
        ),
    )


def _expand_one(session: Session, event_id: UUID) -> None:
    event = session.exec(
        select(NotificationEvent)
        .where(NotificationEvent.id == event_id, *_fanout_due())
        .with_for_update(skip_locked=True, key_share=True)
    ).one_or_none()
    if event is None:
        return
    members = (
        select(Membership.id, Membership.user_id)
        .select_from(Membership)
        .join(NotificationEvent, NotificationEvent.project_id == Membership.project_id)
        .outerjoin(Task, Task.id == NotificationEvent.task_id)
        .where(
            NotificationEvent.id == event.id,
            Membership.left_at.is_(None),
            NotificationEvent.actor_user_id.is_distinct_from(Membership.user_id),
            func.timezone("UTC", Membership.joined_at) <= event.occurred_at,
            project_category(),
        )
        .order_by(Membership.id)
        .limit(32)
    )
    if event.fanout_cursor is not None:
        members = members.where(Membership.id > event.fanout_cursor)
    rows = session.exec(members).all()
    if rows:
        session.execute(
            insert(NotificationJob)
            .values(
                [
                    dict(
                        event_id=event.id,
                        project_id=event.project_id,
                        membership_id=member_id,
                        user_id=user_id,
                        state="pending",
                        attempts=0,
                        next_attempt_at=func.clock_timestamp(),
                    )
                    for member_id, user_id in rows
                ]
            )
            .on_conflict_do_nothing()
        )
        event.fanout_cursor = rows[-1][0]
    event.fanout_pending = len(rows) == 32
    event.fanout_attempts = 0
    event.fanout_next_at = None


def _dispatch_fanout(engine: Engine) -> str | None:
    with Session(engine) as selection:
        chosen = selection.exec(
            select(
                NotificationEvent.id,
                NotificationEvent.fanout_cursor,
                NotificationEvent.fanout_attempts,
            )
            .where(*_fanout_due())
            .order_by(NotificationEvent.id)
            .limit(1)
        ).first()
    if chosen is None:
        return None
    event_id, cursor, attempts = chosen
    try:
        with Session(engine) as session, session.begin():
            _expand_one(session, event_id)
        return None
    except Exception as error:
        log.warning("Notification fan-out page failed (%s)", type(error).__name__)
        with Session(engine) as session, session.begin():
            event = session.exec(
                select(NotificationEvent)
                .where(
                    NotificationEvent.id == event_id,
                    *_fanout_due(),
                    NotificationEvent.fanout_cursor.is_not_distinct_from(cursor),
                    NotificationEvent.fanout_attempts == attempts,
                )
                .with_for_update(skip_locked=True, key_share=True)
            ).one_or_none()
            if event is None:
                return None
            now = session.exec(select(func.clock_timestamp())).one()
            event.fanout_attempts += 1
            if event.fanout_attempts >= MAX_ATTEMPTS:
                event.fanout_pending = False
                return "fanout_failed"
            event.fanout_next_at = now + timedelta(seconds=min(300, 5 * 2**attempts))
            return "fanout_retry"


def _organization_current(session: Session, job: NotificationJob) -> bool:
    org = _lock_org(session, job.organization_id)
    version = session.exec(select(User.auth_version).where(User.id == job.user_id)).one()
    account, _, episode = _authorize(session, org, AuthenticatedPrincipal(job.user_id, version))
    return (
        org.state in {OrganizationState.ACTIVE, OrganizationState.ARCHIVED}
        and episode.id == job.organization_episode_id
        and episode.generation == job.organization_generation
        and account.membership_epoch == job.organization_epoch
    )


def _process(session: Session, key: tuple[UUID, UUID]) -> str:
    event_id, user_id = key
    candidate = session.exec(
        select(NotificationJob).where(
            NotificationJob.event_id == event_id, NotificationJob.user_id == user_id, *_due()
        )
    ).one_or_none()
    if candidate is None:
        return "skipped"
    try:
        if candidate.organization_id is not None:
            allowed = _organization_current(session, candidate)
        else:
            _, member = _project_for_active_member(session, candidate.project_id, user_id)
            allowed = (
                member.id == candidate.membership_id
                and session.exec(
                    select(NotificationEvent.id)
                    .select_from(NotificationEvent)
                    .join(Membership, Membership.project_id == NotificationEvent.project_id)
                    .outerjoin(Task, Task.id == NotificationEvent.task_id)
                    .where(
                        NotificationEvent.id == event_id,
                        Membership.id == member.id,
                        project_category(),
                    )
                ).one_or_none()
                is not None
            )
    except (ForbiddenError, NotFoundError, UnauthorizedError):
        allowed = False

    job = _claim(session, key)
    if job is None:
        return "skipped"
    if not allowed:
        job.state = "suppressed"
    elif job.organization_id is None:
        insert_recipient(session, job.project_id, event_id, job.membership_id, user_id)
        job.state = "projected"
    else:
        matches_source = session.exec(
            select(NotificationEvent.id).where(
                NotificationEvent.id == event_id,
                NotificationEvent.kind.in_(ORG_MEMBERSHIP),
                NotificationEvent.organization_source_id == job.organization_episode_id,
            )
        ).one_or_none()
        if matches_source is None:
            job.state = "suppressed"
        else:
            session.execute(
                insert(RecipientNotification)
                .values(
                    event_id=event_id,
                    user_id=user_id,
                    organization_id=job.organization_id,
                    organization_episode_id=job.organization_episode_id,
                    organization_epoch=job.organization_epoch,
                    organization_generation=job.organization_generation,
                    created_at=func.clock_timestamp(),
                )
                .on_conflict_do_nothing()
            )
            job.state = "projected"
    return job.state


def process_notification_batch(engine: Engine, limit: int = 20) -> dict[str, int]:
    require_full_deployment()
    from backend.app.worker_metrics import stop_requested

    if not 1 <= limit <= 100:
        raise ValueError("Notification batch limit must be between 1 and 100")
    if stop_requested():
        return {}
    fanout_outcome = _dispatch_fanout(engine)
    with Session(engine) as selection:
        ids = list(
            selection.exec(
                select(NotificationJob.event_id, NotificationJob.user_id)
                .where(*_due())
                .order_by(
                    NotificationJob.next_attempt_at,
                    NotificationJob.event_id,
                    NotificationJob.user_id,
                )
                .limit(limit)
            )
        )
    outcomes: Counter[str] = Counter()
    if fanout_outcome:
        outcomes[fanout_outcome] += 1
    for job_id in ids:
        if stop_requested():
            break
        try:
            with Session(engine) as session, session.begin():
                result = _process(session, job_id)
        except Exception as error:
            # Projection and state updates rolled back together. The retry
            # transaction never holds business locks, and never rewrites a
            # job another worker has already completed.
            log.warning("Notification projection failed (%s)", type(error).__name__)
            with Session(engine) as session, session.begin():
                job = _claim(session, job_id)
                if job is None:
                    result = "skipped"
                else:
                    now = session.exec(select(func.clock_timestamp())).one()
                    job.attempts += 1
                    job.next_attempt_at = now + timedelta(
                        seconds=min(300, 5 * 2 ** (job.attempts - 1))
                    )
                    if job.attempts >= MAX_ATTEMPTS:
                        job.state = "failed"
                    result = "failed" if job.state == "failed" else "retry"
        outcomes[result] += 1
    return dict(outcomes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20, choices=range(1, 101), metavar="1..100")
    args = parser.parse_args()
    from backend.app.db import engine

    outcomes = process_notification_batch(engine, args.limit)
    print(outcomes)
    return int(
        any(outcomes.get(key) for key in ("failed", "retry", "fanout_failed", "fanout_retry"))
    )


if __name__ == "__main__":
    raise SystemExit(main())
