"""Atomic PostgreSQL rate-limit accounting for account security workflows."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy.dialects.postgresql import insert
from sqlmodel import Session, select

from backend.app.config import get_settings
from backend.app.models import SecurityRateLimitBucket, SecurityRedemptionReservation


class RateLimitUnavailable(RuntimeError):
    pass


def _key(session: Session) -> tuple[int, bytes]:
    settings = get_settings()
    from backend.app.config import validate_crypto_key_separation

    try:
        validate_crypto_key_separation(settings)
    except ValueError:
        raise RateLimitUnavailable("Account security rate limiting is unavailable") from None
    value = settings.account_rate_limit_hmac_key
    if not value:
        raise RateLimitUnavailable("Account security rate limiting is unavailable")
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise RateLimitUnavailable("Account security rate limiting is unavailable") from None
    if len(key) < 32:
        raise RateLimitUnavailable("Account security rate limiting is unavailable")
    version = settings.account_rate_limit_hmac_key_version
    from backend.app.email_delivery import _register_key

    _register_key(session, "rate_limit_hmac", version, key)
    return version, key


def keyed_digest(session: Session, scope: str, value: str) -> tuple[int, bytes]:
    version, key = _key(session)
    digest = hmac.new(
        key, b"buildtrace-rate-v1\0" + scope.encode() + b"\0" + value.encode(), hashlib.sha256
    ).digest()
    return version, digest


def _window(now: datetime, seconds: int) -> tuple[datetime, datetime]:
    epoch = int(now.timestamp())
    start_epoch = epoch - epoch % seconds
    start = datetime.fromtimestamp(start_epoch, UTC)
    return start, start + timedelta(seconds=seconds)


def _increment(
    session: Session, scope: str, value: str, seconds: int, limit: int, now: datetime
) -> bool:
    version, digest = keyed_digest(session, scope, value)
    start, end = _window(now, seconds)
    table = SecurityRateLimitBucket.__table__
    statement = insert(table).values(
        scope=scope,
        key_version=version,
        key_digest=digest,
        window_start=start,
        window_end=end,
        counter=1,
        counter_limit=limit,
        expires_at=end + timedelta(hours=24),
        created_at=now,
    )
    statement = statement.on_conflict_do_update(
        constraint="uq_security_rate_buckets_identity_window",
        set_={"counter": table.c.counter + 1},
        where=table.c.counter < limit,
    ).returning(table.c.id)
    return session.execute(statement).scalar_one_or_none() is not None


def admit_source_request(session: Session, source: str, now: datetime | None = None) -> bool:
    """Commit source counters in a separate short transaction, including unknown users."""
    instant = now or datetime.now(UTC)
    try:
        allowed = _increment(session, "source_minute", source, 60, 10, instant) and _increment(
            session, "source_hour", source, 3600, 30, instant
        )
        if allowed:
            session.commit()
        else:
            session.rollback()
        return allowed
    except Exception as exc:
        session.rollback()
        raise RateLimitUnavailable("Account security rate limiting is unavailable") from exc


def admit_recipient_issuance(
    session: Session, canonical_email: str, now: datetime | None = None
) -> bool:
    """Record one accepted issuance in the caller's token/outbox transaction."""
    return _increment(session, "recipient_hour", canonical_email, 3600, 3, now or datetime.now(UTC))


def admit_organization_invitation(
    session: Session,
    actor_id: UUID,
    organization_id: UUID,
    source: str,
    now: datetime | None = None,
) -> bool:
    """Apply the approved actor/org and source hourly invitation limits."""
    instant = now or datetime.now(UTC)
    return _increment(
        session, "org_invitation_actor_hour", f"{organization_id}:{actor_id}", 3600, 10, instant
    ) and _increment(session, "org_invitation_source_hour", source, 3600, 30, instant)


def reserve_redemption_attempt(
    session: Session, source: str, now: datetime | None = None
) -> UUID | None:
    """Reserve a failed-attempt slot so concurrent requests cannot pass stale checks."""
    instant = now or datetime.now(UTC)
    version, digest = keyed_digest(session, "redeem", source)
    start, end = _window(instant, 900)
    hour_start, hour_end = _window(instant, 3600)
    table = SecurityRateLimitBucket.__table__
    bucket_specs = (
        ("redeem_15m", start, end, 5),
        ("redeem_hour", hour_start, hour_end, 20),
    )
    for scope, window_start, window_end, limit in bucket_specs:
        session.execute(
            insert(table)
            .values(
                scope=scope,
                key_version=version,
                key_digest=digest,
                window_start=window_start,
                window_end=window_end,
                counter=0,
                counter_limit=limit,
                expires_at=window_end + timedelta(hours=24),
                created_at=instant,
            )
            .on_conflict_do_nothing(constraint="uq_security_rate_buckets_identity_window")
        )
    buckets = session.exec(
        select(SecurityRateLimitBucket)
        .where(
            SecurityRateLimitBucket.scope.in_(("redeem_15m", "redeem_hour")),
            SecurityRateLimitBucket.key_version == version,
            SecurityRateLimitBucket.key_digest == digest,
            SecurityRateLimitBucket.window_start.in_((start, hour_start)),
        )
        .order_by(SecurityRateLimitBucket.scope)
        .execution_options(populate_existing=True)
        .with_for_update()
    ).all()
    if len(buckets) != 2:
        session.rollback()
        raise RateLimitUnavailable("Account security rate limiting is unavailable")
    active = session.exec(
        select(
            SecurityRedemptionReservation.quarter_bucket_id,
            SecurityRedemptionReservation.hour_bucket_id,
        )
        .where(SecurityRedemptionReservation.expires_at > instant)
        .where(
            SecurityRedemptionReservation.quarter_bucket_id.in_([bucket.id for bucket in buckets])
            | SecurityRedemptionReservation.hour_bucket_id.in_([bucket.id for bucket in buckets])
        )
    ).all()
    counts = {bucket.id: 0 for bucket in buckets}
    for quarter_id, hour_id in active:
        if quarter_id in counts:
            counts[quarter_id] += 1
        if hour_id in counts:
            counts[hour_id] += 1
    if any(bucket.counter + counts[bucket.id] >= bucket.counter_limit for bucket in buckets):
        session.rollback()
        return None
    reservation_id = uuid4()
    session.add(
        SecurityRedemptionReservation(
            id=reservation_id,
            quarter_bucket_id=next(b.id for b in buckets if b.scope == "redeem_15m"),
            hour_bucket_id=next(b.id for b in buckets if b.scope == "redeem_hour"),
            created_at=instant,
            expires_at=instant + timedelta(minutes=5),
        )
    )
    session.commit()
    return reservation_id


def settle_redemption_attempt(
    session: Session,
    reservation: UUID,
    failed: bool,
) -> None:
    """Release reservation and persist failure independently of the credential transaction."""
    reference = session.exec(
        select(
            SecurityRedemptionReservation.quarter_bucket_id,
            SecurityRedemptionReservation.hour_bucket_id,
        ).where(SecurityRedemptionReservation.id == reservation)
    ).first()
    if reference is None:
        session.rollback()
        return
    bucket_ids = (reference[0], reference[1])
    buckets = session.exec(
        select(SecurityRateLimitBucket)
        .where(SecurityRateLimitBucket.id.in_(bucket_ids))
        .order_by(SecurityRateLimitBucket.scope)
        .with_for_update()
    ).all()
    reservation_row = session.exec(
        select(SecurityRedemptionReservation)
        .where(SecurityRedemptionReservation.id == reservation)
        .with_for_update()
    ).first()
    if reservation_row is None:
        session.rollback()
        return
    if failed and datetime.now(UTC) < reservation_row.expires_at:
        for bucket in buckets:
            if bucket.counter < bucket.counter_limit:
                bucket.counter += 1
    session.delete(reservation_row)
    session.commit()


def cleanup_expired_buckets(session: Session, batch_size: int = 500) -> int:
    if not 1 <= batch_size <= 5000:
        raise ValueError("Invalid cleanup batch size")
    table = SecurityRateLimitBucket.__table__
    expired_ids = (
        select(SecurityRateLimitBucket.id)
        .where(SecurityRateLimitBucket.expires_at < datetime.now(UTC))
        .order_by(SecurityRateLimitBucket.expires_at, SecurityRateLimitBucket.id)
        .limit(batch_size)
        .with_for_update(skip_locked=True)
        .cte("expired_rate_limit_buckets")
    )
    result = session.execute(table.delete().where(table.c.id.in_(select(expired_ids.c.id))))
    session.commit()
    reservation_table = SecurityRedemptionReservation.__table__
    expired_reservations = (
        select(SecurityRedemptionReservation.id)
        .where(SecurityRedemptionReservation.expires_at < datetime.now(UTC))
        .order_by(SecurityRedemptionReservation.expires_at, SecurityRedemptionReservation.id)
        .limit(batch_size)
        .with_for_update(skip_locked=True)
        .cte("expired_redemption_reservations")
    )
    reservation_result = session.execute(
        reservation_table.delete().where(
            reservation_table.c.id.in_(select(expired_reservations.c.id))
        )
    )
    session.commit()
    return (result.rowcount or 0) + (reservation_result.rowcount or 0)
