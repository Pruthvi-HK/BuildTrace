"""One connection per fenced webhook processing transaction."""

from datetime import timedelta
from uuid import uuid4

import httpx
from fastapi import HTTPException
from sqlalchemy import Engine, func
from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select, text

from backend.app.config import get_settings
from backend.app.github_contributors import ContributorProfile, save_contributors
from backend.app.github_models import GitHubImportedResource, RepositoryState
from backend.app.github_provider import GitHubApp, ProviderFailure, instant
from backend.app.github_sync import authorized_connection, current_repository
from backend.app.github_webhook_models import GitHubDelivery, GitHubDeliveryTarget
from backend.app.services import ServiceError

MAX_ATTEMPTS = 5


def _finish(target, state, now):
    target.state = state
    target.fence = None
    target.finished_at = now
    target.due_at = now


def claim(engine: Engine):
    with Session(engine, expire_on_commit=False) as session:
        target = session.exec(
            select(GitHubDeliveryTarget)
            .where(
                GitHubDeliveryTarget.state.in_(("pending", "running")),
                GitHubDeliveryTarget.due_at <= func.clock_timestamp(),
            )
            .order_by(
                GitHubDeliveryTarget.due_at,
                GitHubDeliveryTarget.delivery_id,
                GitHubDeliveryTarget.connection_id,
            )
            .limit(1)
            .with_for_update(skip_locked=True)
        ).one_or_none()
        if target is None:
            return None
        now = session.exec(select(func.clock_timestamp())).one()
        if target.attempts >= MAX_ATTEMPTS:
            _finish(target, "failed", now)
        else:
            target.attempts += 1
            target.state = "running"
            target.fence = uuid4()
            target.due_at = now + timedelta(seconds=75)
        session.commit()
        return target


def _connection(session, connection_id):
    try:
        return authorized_connection(session, connection_id)
    except (ServiceError, HTTPException):
        session.rollback()
        return None


def _resource_rows(observation, connection_id, now):
    shared = dict(
        connection_id=connection_id,
        imported_at=now,
        provenance="webhook",
        state=None,
        number=None,
        parent_number=None,
        actor_id=None,
    )
    if "commits" in observation:
        return [
            dict(
                **shared,
                kind="commit",
                external_id=sha,
                provider_at=instant(at) if at else None,
            )
            for sha, at in {row["sha"]: row["at"] for row in observation["commits"]}.items()
        ]
    if "kind" not in observation:
        return []
    at = observation.get("submitted_at") or observation.get("created_at")
    return [
        shared
        | dict(
            actor_id=observation.get("resource_actor_id"),
            kind=observation["kind"],
            external_id=observation["external_id"],
            provider_at=instant(at) if at else None,
            number=observation.get("number"),
            parent_number=observation.get("parent_number"),
        )
    ]


def settle(engine, claimed, *, verified: bool, error: ProviderFailure | None = None):
    with Session(engine) as session:
        connection = _connection(session, claimed.connection_id)
        target = session.exec(
            select(GitHubDeliveryTarget)
            .where(
                GitHubDeliveryTarget.delivery_id == claimed.delivery_id,
                GitHubDeliveryTarget.connection_id == claimed.connection_id,
                GitHubDeliveryTarget.state == "running",
                GitHubDeliveryTarget.fence == claimed.fence,
                GitHubDeliveryTarget.due_at > func.clock_timestamp(),
            )
            .with_for_update()
        ).one_or_none()
        if target is None:
            return
        now = session.exec(select(func.clock_timestamp())).one()
        if connection is None or not verified and error is None:
            _finish(target, "suppressed", now)
        elif error is not None:
            if error.access_lost:
                connection.state = RepositoryState.REVOKED
                connection.ended_at = now
                _finish(target, "suppressed", now)
            elif target.attempts >= MAX_ATTEMPTS:
                _finish(target, "failed", now)
            else:
                target.state = "pending"
                target.fence = None
                target.due_at = now + timedelta(
                    seconds=max(error.retry_after or 0, 60 * 2 ** (target.attempts - 1))
                )
        else:
            delivery = session.get(GitHubDelivery, target.delivery_id)
            revision = session.exec(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one_or_none()
            if revision in {"0030_github_development", "0031_invitation_outbox"}:
                save_contributors(
                    session,
                    [
                        ContributorProfile.model_validate(delivery.observation[key])
                        for key in ("sender", "resource_actor")
                        if key in delivery.observation
                    ],
                    delivery.received_at,
                    "webhook",
                )
            rows = _resource_rows(delivery.observation, target.connection_id, now)
            if rows:
                session.execute(
                    insert(GitHubImportedResource)
                    .values(rows)
                    .on_conflict_do_nothing(index_elements=["connection_id", "kind", "external_id"])
                )
            _finish(target, "completed", now)
        session.commit()


def run(engine: Engine, app: GitHubApp, *, limit: int = 10) -> int:
    from backend.app.worker_metrics import record, stop_requested

    if not 1 <= limit <= 25:
        raise ValueError("Webhook batch limit must be between 1 and 25")
    processed = 0
    for _ in range(limit):
        if stop_requested():
            break
        target = claim(engine)
        if target is None:
            break
        processed += 1
        record("claimed")
        if target.state == "failed":
            continue
        with Session(engine) as session:
            connection = _connection(session, target.connection_id)
            if connection is not None:
                session.expunge(connection)
        error = None
        verified = False
        if connection is not None:
            try:
                current_repository(app, connection)
                verified = True
            except ProviderFailure as failure:
                error = failure
                record(
                    "provider_rate_limited"
                    if failure.retry_after is not None
                    else "provider_failure"
                )
        settle(engine, target, verified=verified, error=error)
    return processed


def main():
    from backend.app.db import engine

    settings = get_settings()
    if not settings.github_integration_enabled or not settings.github_webhook_enabled:
        raise SystemExit("GitHub webhook processing is disabled")
    with httpx.Client(trust_env=False) as client:
        try:
            app = GitHubApp(settings, client)
        except ProviderFailure:
            raise SystemExit("GitHub integration is unavailable") from None
        print(f"Processed webhook claims: {run(engine, app)}")


if __name__ == "__main__":
    main()
