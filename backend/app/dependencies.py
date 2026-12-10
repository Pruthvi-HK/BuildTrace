from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session

from backend.app.authorization import bind_principal, require_account_eligible
from backend.app.db import get_session
from backend.app.security import AuthenticatedPrincipal, decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
SessionDep = Annotated[Session, Depends(get_session)]


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)], session: SessionDep
) -> AuthenticatedPrincipal:
    try:
        principal = decode_access_token(token)
        require_account_eligible(session, principal.user_id, principal=principal)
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
