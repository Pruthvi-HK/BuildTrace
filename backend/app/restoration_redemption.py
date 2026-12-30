"""Single-purpose redemption entry point for the restricted execution host."""

from typing import Protocol

from sqlalchemy import Engine
from sqlmodel import Session

from backend.app.emergency_security import redeem_emergency_restoration
from backend.app.production_database import validate_restoration_redemption_role


class RestorationRedemption(Protocol):
    def redeem(self, *, raw_token: str, new_password_hash: str) -> None: ...


class RestrictedRestorationRedemption:
    """Construct only on a trusted executor with a dedicated database identity."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def redeem(self, *, raw_token: str, new_password_hash: str) -> None:
        with Session(self._engine) as session:
            validate_restoration_redemption_role(session)
            redeem_emergency_restoration(
                session, raw_token=raw_token, new_password_hash=new_password_hash
            )


def get_restoration_redemption() -> RestorationRedemption | None:
    """Deployment must install a trusted transport for this one operation."""
    return None
