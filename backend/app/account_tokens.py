"""Digest-only account security token primitives."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from backend.app.models import AccountRecoveryTokenPurpose

TOKEN_LIFETIME = timedelta(minutes=15)


def generate_token() -> tuple[str, bytes]:
    raw = secrets.token_urlsafe(32)
    return raw, digest_token(raw)


def digest_token(raw: str) -> bytes:
    if not isinstance(raw, str) or not 40 <= len(raw) <= 128:
        raise ValueError("Invalid token")
    return hashlib.sha256(raw.encode("ascii", errors="strict")).digest()


def token_expiry(created_at: datetime | None = None) -> datetime:
    return (created_at or datetime.now(UTC)) + TOKEN_LIFETIME


def valid_purpose(value: str) -> bool:
    return value in {purpose.value for purpose in AccountRecoveryTokenPurpose}
