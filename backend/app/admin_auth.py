"""Trusted host-authentication boundary for restricted security commands.

No production authenticator is configured in this application. The production
boundary therefore fails closed. Test adapters live only in test modules.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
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
    custodian_id: UUID | None = None
    custodian_generation: int | None = None
    bootstrap_authority_slot: int | None = None
    target_set_digest: bytes | None = None
    identity_generation: int | None = None
    valid_until: datetime | None = None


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

    def authenticate_emergency_custodian(
        self, *, custodian_id: UUID, generation: int, challenge_case_id: UUID, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        """Verify an active emergency custodian through the trusted host boundary."""

    def authenticate_emergency_bootstrap_authority(
        self, *, slot: int, challenge_case_id: UUID, target_set_digest: bytes, payload_digest: bytes
    ) -> VerifiedAdministrativeIdentity:
        """Authenticate one of two independent one-time bootstrap authorities."""

    def authenticate_emergency_bootstrap_recipient(
        self,
        *,
        user_id: UUID,
        challenge_case_id: UUID,
        target_set_digest: bytes,
        payload_digest: bytes,
    ) -> VerifiedAdministrativeIdentity:
        """Independently verify a recipient's identity for the exact bootstrap set."""

    def authenticate_emergency_custodian_recipient(
        self,
        *,
        user_id: UUID,
        challenge_case_id: UUID,
        payload_digest: bytes,
    ) -> VerifiedAdministrativeIdentity:
        """Independently verify a new custodian recipient for one exact case."""


@dataclass(frozen=True, slots=True)
class EmergencyRestorationIdentityEvidence:
    """Provider assertion binding a person's verified identity to a hold case.

    ``delivery_identity`` is transient and must never be persisted or audited.
    The opaque proof is issued only by the configured trusted verifier.
    """

    case_id: UUID
    hold_id: UUID
    target_user_id: UUID
    expected_auth_version: int
    identity_id: UUID
    identity_generation: int
    human_subject_id: UUID
    provider_id: UUID
    verification_event_id: UUID
    assurance: str
    delivery_identity: str
    verified_at: datetime
    valid_until: datetime
    assertion_digest: bytes
    _proof: object


@dataclass(frozen=True, slots=True)
class EmergencyIncidentClearanceEvidence:
    """Provider assertion that the incident is cleared for this exact hold."""

    case_id: UUID
    hold_id: UUID
    target_user_id: UUID
    expected_auth_version: int
    identity_id: UUID
    identity_generation: int
    clearance_provider_id: UUID
    clearance_event_id: UUID
    authorized_at: datetime
    valid_until: datetime
    assertion_digest: bytes
    _proof: object


class EmergencyRestorationVerifier(Protocol):
    def verify_identity(
        self,
        *,
        case_id: UUID,
        hold_id: UUID,
        target_user_id: UUID,
        expected_auth_version: int,
        identity_id: UUID,
        identity_generation: int,
        delivery_identity: str,
    ) -> EmergencyRestorationIdentityEvidence:
        """Verify the human and delivery identity for the exact restoration case."""

    def clear_incident(
        self,
        *,
        case_id: UUID,
        hold_id: UUID,
        target_user_id: UUID,
        expected_auth_version: int,
        identity_id: UUID,
        identity_generation: int,
    ) -> EmergencyIncidentClearanceEvidence:
        """Authorize clearance of the exact incident after independent review."""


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
    custodian_id: UUID | None = None,
    custodian_generation: int | None = None,
    bootstrap_authority_slot: int | None = None,
    target_set_digest: bytes | None = None,
    identity_generation: int | None = None,
    valid_until: datetime | None = None,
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
    if (
        (operator_episode_id is None) != (operator_generation is None)
        or (custodian_id is None) != (custodian_generation is None)
        or (operator_episode_id is not None and custodian_id is not None)
        or (bootstrap_authority_slot is not None and bootstrap_authority_slot not in {1, 2})
        or (target_set_digest is not None and len(target_set_digest) != 32)
        or (identity_generation is not None and identity_generation <= 0)
        or (
            bootstrap_authority_slot is not None
            and (operator_episode_id is not None or custodian_id is not None)
        )
    ):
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
        custodian_id=custodian_id,
        custodian_generation=custodian_generation,
        bootstrap_authority_slot=bootstrap_authority_slot,
        target_set_digest=target_set_digest,
        identity_generation=identity_generation,
        valid_until=valid_until,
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

    def authenticate_emergency_bootstrap_authority(
        self, *, slot, challenge_case_id, target_set_digest, payload_digest
    ):
        del slot, challenge_case_id, target_set_digest, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency bootstrap authentication is not configured"
        )

    def authenticate_emergency_bootstrap_recipient(
        self, *, user_id, challenge_case_id, target_set_digest, payload_digest
    ):
        del user_id, challenge_case_id, target_set_digest, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is not configured"
        )


class _UnconfiguredEmergencyRestorationVerifier:
    def verify_identity(self, **_claims):
        raise AdministrativeAuthenticationUnavailable(
            "Emergency identity verification is not configured"
        )

    def clear_incident(self, **_claims):
        raise AdministrativeAuthenticationUnavailable(
            "Emergency incident clearance is not configured"
        )

    def authenticate_emergency_custodian_recipient(
        self, *, user_id, challenge_case_id, payload_digest
    ):
        del user_id, challenge_case_id, payload_digest
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is not configured"
        )


_host_authenticator: TrustedHostAuthenticator = _UnconfiguredHostAuthenticator()
_EMERGENCY_RESTORATION_PROOF = object()
_emergency_restoration_verifier: EmergencyRestorationVerifier = (
    _UnconfiguredEmergencyRestorationVerifier()
)


def verify_emergency_restoration_evidence(
    *,
    case_id: UUID,
    hold_id: UUID,
    target_user_id: UUID,
    expected_auth_version: int,
    identity_id: UUID,
    identity_generation: int,
    delivery_identity: str,
) -> tuple[EmergencyRestorationIdentityEvidence, EmergencyIncidentClearanceEvidence]:
    """Obtain both independent provider assertions; caller claims are never proof."""
    identity = _emergency_restoration_verifier.verify_identity(
        case_id=case_id,
        hold_id=hold_id,
        target_user_id=target_user_id,
        expected_auth_version=expected_auth_version,
        identity_id=identity_id,
        identity_generation=identity_generation,
        delivery_identity=delivery_identity,
    )
    clearance = _emergency_restoration_verifier.clear_incident(
        case_id=case_id,
        hold_id=hold_id,
        target_user_id=target_user_id,
        expected_auth_version=expected_auth_version,
        identity_id=identity_id,
        identity_generation=identity_generation,
    )
    expected = (case_id, hold_id, target_user_id, expected_auth_version, identity_id)
    if (
        not isinstance(identity, EmergencyRestorationIdentityEvidence)
        or not isinstance(clearance, EmergencyIncidentClearanceEvidence)
        or identity._proof is not _EMERGENCY_RESTORATION_PROOF
        or clearance._proof is not _EMERGENCY_RESTORATION_PROOF
        or (
            identity.case_id,
            identity.hold_id,
            identity.target_user_id,
            identity.expected_auth_version,
            identity.identity_id,
        )
        != expected
        or (
            clearance.case_id,
            clearance.hold_id,
            clearance.target_user_id,
            clearance.expected_auth_version,
            clearance.identity_id,
        )
        != expected
        or identity.identity_generation != identity_generation
        or clearance.identity_generation != identity_generation
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or identity.provider_id == clearance.clearance_provider_id
        or identity.identity_generation <= 0
        or not identity.delivery_identity
        or len(identity.assertion_digest) != 32
        or len(clearance.assertion_digest) != 32
        or identity.verification_event_id == clearance.clearance_event_id
        or identity.valid_until <= identity.verified_at
        or clearance.valid_until <= clearance.authorized_at
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Emergency restoration verification is unavailable"
        )
    return identity, clearance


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
        or identity.custodian_id is not None
        or identity.custodian_generation is not None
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
        or identity.custodian_id is not None
        or identity.custodian_generation is not None
    ):
        raise AdministrativeAuthenticationUnavailable("Trusted target identity is unavailable")
    return identity


def authenticate_emergency_custodian(
    *, custodian_id: UUID, generation: int, challenge_case_id: UUID, payload_digest: bytes
) -> VerifiedAdministrativeIdentity:
    provider = getattr(_host_authenticator, "authenticate_emergency_custodian", None)
    if provider is None or generation <= 0 or len(payload_digest) != 32:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency custodian authentication is unavailable"
        )
    identity = provider(
        custodian_id=custodian_id,
        generation=generation,
        challenge_case_id=challenge_case_id,
        payload_digest=payload_digest,
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.custodian_id != custodian_id
        or identity.custodian_generation != generation
        or identity.operator_episode_id is not None
        or identity.operator_generation is not None
        or identity.user_id.int == 0
        or identity.challenge_case_id != challenge_case_id
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency custodian authentication is unavailable"
        )
    return identity


def authenticate_emergency_bootstrap_authority(
    *, slot: int, challenge_case_id: UUID, target_set_digest: bytes, payload_digest: bytes
) -> VerifiedAdministrativeIdentity:
    provider = getattr(_host_authenticator, "authenticate_emergency_bootstrap_authority", None)
    if (
        slot not in {1, 2}
        or provider is None
        or len(target_set_digest) != 32
        or len(payload_digest) != 32
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency bootstrap authentication is unavailable"
        )
    identity = provider(
        slot=slot,
        challenge_case_id=challenge_case_id,
        target_set_digest=target_set_digest,
        payload_digest=payload_digest,
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.user_id.int == 0
        or identity.operator_episode_id is not None
        or identity.operator_generation is not None
        or identity.custodian_id is not None
        or identity.custodian_generation is not None
        or identity.bootstrap_authority_slot != slot
        or identity.challenge_case_id != challenge_case_id
        or identity.target_set_digest != target_set_digest
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or identity.valid_until is None
        or identity.valid_until <= datetime.now(UTC)
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency bootstrap authentication is unavailable"
        )
    return identity


def authenticate_emergency_bootstrap_recipient(
    *, user_id: UUID, challenge_case_id: UUID, target_set_digest: bytes, payload_digest: bytes
) -> VerifiedAdministrativeIdentity:
    provider = getattr(_host_authenticator, "authenticate_emergency_bootstrap_recipient", None)
    if provider is None or len(target_set_digest) != 32 or len(payload_digest) != 32:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is unavailable"
        )
    identity = provider(
        user_id=user_id,
        challenge_case_id=challenge_case_id,
        target_set_digest=target_set_digest,
        payload_digest=payload_digest,
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.user_id != user_id
        or identity.operator_episode_id is not None
        or identity.operator_generation is not None
        or identity.custodian_id is not None
        or identity.custodian_generation is not None
        or identity.bootstrap_authority_slot is not None
        or identity.challenge_case_id != challenge_case_id
        or identity.target_set_digest != target_set_digest
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or identity.identity_generation is None
        or identity.identity_generation <= 0
        or identity.valid_until is None
        or identity.valid_until <= datetime.now(UTC)
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is unavailable"
        )
    return identity


def authenticate_emergency_custodian_recipient(
    *, user_id: UUID, challenge_case_id: UUID, payload_digest: bytes
) -> VerifiedAdministrativeIdentity:
    provider = getattr(_host_authenticator, "authenticate_emergency_custodian_recipient", None)
    if provider is None or len(payload_digest) != 32:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is unavailable"
        )
    identity = provider(
        user_id=user_id,
        challenge_case_id=challenge_case_id,
        payload_digest=payload_digest,
    )
    if (
        not isinstance(identity, VerifiedAdministrativeIdentity)
        or identity._proof is not _PRODUCTION_PROOF
        or identity.user_id != user_id
        or identity.operator_episode_id is not None
        or identity.operator_generation is not None
        or identity.custodian_id is not None
        or identity.custodian_generation is not None
        or identity.bootstrap_authority_slot is not None
        or identity.challenge_case_id != challenge_case_id
        or identity.payload_digest != payload_digest
        or identity.assurance not in {"strong_mfa", "hardware_mfa"}
        or identity.identity_generation is None
        or identity.identity_generation <= 0
        or identity.valid_until is None
        or identity.valid_until <= datetime.now(UTC)
    ):
        raise AdministrativeAuthenticationUnavailable(
            "Trusted emergency recipient verification is unavailable"
        )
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
