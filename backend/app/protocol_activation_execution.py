"""Restricted execution boundary for final governed protocol activation.

Production activation stays unavailable until a separately trusted execution
service supplies this interface. Ordinary application workers do not receive
executor database credentials.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from backend.app.admin_auth import VerifiedAdministrativeIdentity
from backend.app.protocol_activation import TrustedActivationAttestation


@dataclass(frozen=True, slots=True)
class ActivationExecutionInput:
    case_id: UUID
    decision: str
    approver: VerifiedAdministrativeIdentity
    readiness: TrustedActivationAttestation


class ActivationExecutionBoundary(Protocol):
    def execute(self, request: ActivationExecutionInput) -> None:
        """Execute all final approval and activation writes in one owned transaction."""


class _UnavailableActivationExecutionBoundary:
    def execute(self, _request: ActivationExecutionInput) -> None:
        from backend.app.admin_auth import AdministrativeAuthenticationUnavailable

        raise AdministrativeAuthenticationUnavailable(
            "Trusted activation execution infrastructure is unavailable"
        )


_activation_execution: ActivationExecutionBoundary = _UnavailableActivationExecutionBoundary()
