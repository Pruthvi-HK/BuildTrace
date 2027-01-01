from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
from pwdlib import PasswordHash

from backend.app.config import get_settings, validate_crypto_key_separation

password_hash = PasswordHash.recommended()
_MAX_AUTH_VERSION = 2**63 - 1


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Immutable identity and credential version captured from a validated JWT."""

    user_id: UUID
    auth_version: int

    @property
    def id(self) -> UUID:
        """Compatibility for existing route code while it is migrated to user_id."""
        return self.user_id


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    return password_hash.verify(password, encoded)


def create_access_token(user_id: UUID, auth_version: int = 1, *, portfolio: bool = False) -> str:
    if type(auth_version) is not int or not 1 <= auth_version <= _MAX_AUTH_VERSION:
        raise ValueError("Invalid authentication version")
    settings = get_settings()
    validate_crypto_key_separation(settings)
    if portfolio and (
        settings.app_environment != "demonstration" or settings.portfolio_guest_id != user_id
    ):
        raise ValueError("Portfolio token unavailable")
    expires = datetime.now(UTC) + timedelta(minutes=settings.access_token_minutes)
    return jwt.encode(
        {
            "sub": str(user_id),
            "auth_version": auth_version,
            "exp": expires,
            **({"portfolio": True} if portfolio else {}),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )


def decode_access_token(token: str) -> AuthenticatedPrincipal:
    settings = get_settings()
    validate_crypto_key_separation(settings)
    payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    raw_user_id = payload.get("sub")
    raw_version = payload.get("auth_version")
    if not isinstance(raw_user_id, str):
        raise jwt.InvalidTokenError("Invalid subject")
    if type(raw_version) is not int or not 1 <= raw_version <= _MAX_AUTH_VERSION:
        raise jwt.InvalidTokenError("Invalid authentication version")
    try:
        user_id = UUID(raw_user_id)
    except (ValueError, TypeError, AttributeError):
        raise jwt.InvalidTokenError("Invalid subject") from None
    portfolio_enabled = settings.app_environment == "demonstration" and (
        settings.portfolio_guest_id is not None
    )
    if "portfolio" in payload:
        if (
            payload["portfolio"] is not True
            or not portfolio_enabled
            or user_id != settings.portfolio_guest_id
        ):
            raise jwt.InvalidTokenError("Invalid portfolio session")
    elif portfolio_enabled:
        raise jwt.InvalidTokenError("Portfolio session required")
    return AuthenticatedPrincipal(user_id=user_id, auth_version=raw_version)
