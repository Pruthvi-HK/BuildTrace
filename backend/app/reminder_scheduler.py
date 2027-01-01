"""Evaluate a bounded batch of UTC deadline occurrences for the notification worker."""

import argparse

from sqlalchemy import case, func, literal, text
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.demonstration import require_full_deployment
from backend.app.models import Milestone, Task
from backend.app.notification_models import NotificationEvent
from backend.app.notification_policy import (
    MILESTONE_DEADLINES,
    TASK_DEADLINES,
    active_deadline_project,
    deadline_windows,
    utc_today,
)


def _queue_candidates(session: Session, *, tasks: bool, limit: int) -> int:
    source = Task if tasks else Milestone
    deadline = Task.due_date if tasks else Milestone.target_date
    kinds = TASK_DEADLINES if tasks else MILESTONE_DEADLINES
    soon, overdue, _ = deadline_windows(deadline)
    kind = case((soon, kinds[0].value), (overdue, kinds[1].value), else_=kinds[2].value)
    resource = NotificationEvent.task_id if tasks else NotificationEvent.deadline_milestone_id
    already_queued = select(1).where(
        NotificationEvent.kind == kind,
        resource == source.id,
        NotificationEvent.deadline_on == deadline,
    )
    fields = ["project_id", resource.key, "deadline_on", "kind", "occurred_at", "fanout_pending"]
    values = [
        source.project_id,
        source.id,
        deadline,
        kind,
        func.statement_timestamp(),
        literal(True),
    ]
    filters = []
    if tasks:
        fields.append("deadline_assignee_id")
        values.append(Task.assignee_user_id)
        already_queued = already_queued.where(
            NotificationEvent.deadline_assignee_id == Task.assignee_user_id
        )
    else:
        filters.append(Milestone.archived_at.is_(None))
    candidates = (
        select(*values)
        .select_from(source)
        .where(
            deadline.is_not(None),
            deadline <= utc_today() + 3,
            source.status != "completed",
            active_deadline_project(source.project_id),
            ~already_queued.correlate(source).exists(),
            *filters,
        )
        .order_by(deadline, source.id)
        .limit(limit)
    )
    # SQLAlchemy's mapped UUID default runs once for INSERT FROM SELECT.
    # PostgreSQL generates one separate identity for each occurrence.
    candidates = candidates.add_columns(func.gen_random_uuid())
    return len(
        session.execute(
            insert(NotificationEvent)
            .from_select(
                [*fields, "id", "fanout_attempts"],
                candidates.add_columns(literal(0)),
                include_defaults=False,
            )
            .on_conflict_do_nothing()
            .returning(NotificationEvent.id)
        ).all()
    )


def evaluate_reminders(engine, limit: int = 20) -> dict[str, int]:
    """Queue no more than limit task and limit milestone occurrences per call."""
    require_full_deployment()
    if not 1 <= limit <= 100:
        raise ValueError("Reminder limit must be between 1 and 100 per resource")
    with Session(engine) as session, session.begin():
        session.execute(text("SET LOCAL statement_timeout = '5s'"))
        session.execute(text("SET LOCAL lock_timeout = '2s'"))
        if not session.exec(select(func.pg_try_advisory_xact_lock(70426))).one():
            return {"busy": 1}
        return {
            "tasks": _queue_candidates(session, tasks=True, limit=limit),
            "milestones": _queue_candidates(session, tasks=False, limit=limit),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20, choices=range(1, 101), metavar="1..100")
    args = parser.parse_args()
    from backend.app.db import engine

    print(evaluate_reminders(engine, args.limit))


if __name__ == "__main__":
    main()
