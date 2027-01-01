from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session

from backend.app.authorization import bind_principal, require_account_eligible
from backend.app.config import get_settings
from backend.app.db import get_session
from backend.app.demonstration import (
    PORTFOLIO_GUEST_EMAIL,
    demonstration_account_allowed,
    is_demonstration,
)
from backend.app.security import AuthenticatedPrincipal, decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
SessionDep = Annotated[Session, Depends(get_session)]


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)], session: SessionDep
) -> AuthenticatedPrincipal:
    try:
        principal = decode_access_token(token)
        user = require_account_eligible(session, principal.user_id, principal=principal)
        if is_demonstration() and not demonstration_account_allowed(user.email):
            raise jwt.InvalidTokenError("Account is unavailable")
        guest = get_settings().portfolio_guest_id
        if guest is not None and (user.id != guest or user.email != PORTFOLIO_GUEST_EMAIL):
            raise jwt.InvalidTokenError("Account is unavailable")
        bind_principal(session, principal)
        # Preliminary authentication must not leave a transaction or lock held
        # while the protected service starts its authoritative transaction.
        session.rollback()
    except (jwt.InvalidTokenError, ValueError, KeyError):
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except Exception as exc:
        from backend.app.authorization import AccountAuthorizationFailure

        if isinstance(exc, AccountAuthorizationFailure):
            session.rollback()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired access token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None
        raise
    return principal


CurrentUser = Annotated[AuthenticatedPrincipal, Depends(get_current_user)]
