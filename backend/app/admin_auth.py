"""Trusted host-authentication boundary for restricted security commands.

No production authenticator is configured in this application. The production
boundary therefore fails closed. Test adapters live only in test modules.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID


class AdministrativeAuthenticationUnavailable(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class VerifiedAdministrativeIdentity:
    user_id: UUID
    human_subject_id: UUID
    verification_event_id: UUID
    provider_id: UUID
    authenticated_at: datetime
    assurance: str
    challenge_case_id: UUID
    payload_digest: bytes
    operator_episode_id: UUID | None
    operator_generation: int | None
    _proof: object


class TrustedHostAuthenticator(Protocol):
    def authenticate(
        self, *, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        """Verify strong host identity and return case-bound human evidence."""

    def authenticate_target(
        self, *, user_id: UUID, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        """Verify a target account is bound to its actual human identity."""

    def authenticate_bootstrap_custodian(
        self, *, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        """Verify an initial custodian before any operator episode exists."""


_PRODUCTION_PROOF = object()


def _verified_identity_from_trusted_provider(
    *,
    user_id: UUID,
    human_subject_id: UUID,
    verification_event_id: UUID,
    provider_id: UUID,
    authenticated_at: datetime,
    assurance: str,
    challenge_case_id: UUID,
    payload_digest: bytes,
    proof: object,
    operator_episode_id: UUID | None = None,
    operator_generation: int | None = None,
) -> VerifiedAdministrativeIdentity:
    """Internal constructor; production callers must be a trusted provider."""
    if proof is not _PRODUCTION_PROOF or assurance not in {"strong_mfa", "hardware_mfa"}:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative identity is unavailable"
        )
    if len(payload_digest) != 32:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative identity is unavailable"
        )
    if (operator_episode_id is None) != (operator_generation is None):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative identity is unavailable"
        )
    return VerifiedAdministrativeIdentity(
        user_id=user_id,
        human_subject_id=human_subject_id,
        verification_event_id=verification_event_id,
        provider_id=provider_id,
        authenticated_at=authenticated_at,
        assurance=assurance,
        challenge_case_id=challenge_case_id,
        payload_digest=payload_digest,
        operator_episode_id=operator_episode_id,
        operator_generation=operator_generation,
        _proof=proof,
    )


class _UnconfiguredHostAuthenticator:
    def authenticate(
        self, *, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        del challenge_case_id, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is not configured"
        )

    def authenticate_target(
        self, *, user_id: UUID, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        del user_id, challenge_case_id, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is not configured"
        )

    def authenticate_bootstrap_custodian(
        self, *, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        del challenge_case_id, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is not configured"
        )


_host_authenticator: TrustedHostAuthenticator = _UnconfiguredHostAuthenticator()


def authenticate_host_operator(
    *, challenge_case_id: UUID, payload_digest: bytes, bootstrap_custodian: bool = False
) -> VerifiedAdministrativeIdentity:
    if len(payload_digest) != 32:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is unavailable"
        )
    identity = (
        _host_authenticator.authenticate_bootstrap_custodian(
            challenge_case_id=challenge_case_id, payload_digest=payload_digest
        )
        if bootstrap_custodian
        else _host_authenticator.authenticate(
            challenge_case_id=challenge_case_id, payload_digest=payload_digest
        )
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is unavailable"
        )
    if (
        identity.challenge_case_id != challenge_case_id
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or (
            bootstrap_custodian
            and (
                identity.operator_episode_id is not None or identity.operator_generation is not None
            )
        )
        or (
            not bootstrap_custodian
            and (identity.operator_episode_id is None or identity.operator_generation is None)
        )
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative authentication is unavailable"
        )
    return identity


def authenticate_target_account(
    *, user_id: UUID, challenge_case_id: UUID, payload_digest: bytes
) -> VerifiedAdministrativeIdentity:
    identity = _host_authenticator.authenticate_target(
        user_id=user_id,
        challenge_case_id=challenge_case_id,
        payload_digest=payload_digest,
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.user_id != user_id
        or identity.challenge_case_id != challenge_case_id
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or identity.operator_episode_id is not None
        or identity.operator_generation is not None
    ):
        raise AdministrativeAuthenticationUnavailable("Trusted target identity is unavailable")
    return identity


def require_verified_identity(
    identity: VerifiedAdministrativeIdentity,
    *,
    challenge_case_id: UUID,
    payload_digest: bytes,
    expected_user_id: UUID | None = None,
) -> None:
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.challenge_case_id != challenge_case_id
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or (expected_user_id is not None and identity.user_id != expected_user_id)
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted administrative identity is unavailable"
        )
