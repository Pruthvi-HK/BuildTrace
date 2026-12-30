"""Fail-closed trusted readiness boundary for security protocol activation.

No production deployment adapter is installed by this repository. Tests may
replace the private provider only inside the guarded isolated test process.
Caller data, environment flags, and configuration presence are never readiness
evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from sqlalchemy import text

from backend.app.admin_auth import AdministrativeAuthenticationUnavailable

REQUIRED_SCHEMA_REVISION = "0014_protocol_activation"
SUPPORTED_SCHEMA_REVISIONS = frozenset(
    {
        "0015_organization_foundation",
        "0016_organization_operations",
        "0017_invitation_rate_limits",
        "0018_invitation_integrity",
        "0019_project_tenant_integrity",
        "0020_task_collaboration",
        "0021_reporting_notifications",
        "0022_notification_jobs",
        "0023_milestone_status_history",
        "0024_notification_catalogue",
        "0025_notification_fanout_retry",
        "0026_deadline_reminders",
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }
)
REQUIRED_CAPABILITY = "account_security_v4"
REQUIRED_PROTOCOL_VERSION = 1
MAX_ATTESTATION_AGE = timedelta(seconds=300)
MAX_ATTESTATION_VALIDITY = timedelta(seconds=300)

EXTERNAL_PREREQUISITES = frozenset(
    {
        "trusted_administrative_authentication",
        "old_workers_drained_and_fenced",
        "bounded_cleanup_scheduler",
        "offline_authority_recovery",
        "independent_identity_verification",
        "incident_clearance",
        "secure_email_delivery_and_keys",
        "account_recovery_and_restoration",
    }
)


@dataclass(frozen=True, slots=True)
class ActivationReadinessContext:
    case_id: UUID
    deployment_id: UUID
    schema_revision: str
    schema_capability: str
    protocol_version: int


@dataclass(frozen=True, slots=True)
class TrustedActivationAttestation:
    context: ActivationReadinessContext
    attestation_id: UUID
    attestor_id: UUID
    prerequisites: frozenset[str]
    assertion_digest: bytes
    issued_at: datetime
    valid_until: datetime
    _proof: object


class TrustedActivationReadiness(Protocol):
    def deployment_identity(self) -> UUID:
        """Return the deployment identity supplied by the trusted boundary."""

    def attest(self, context: ActivationReadinessContext) -> TrustedActivationAttestation:
        """Return a scoped, short-lived attestation from trusted deployment contracts."""

    def persist(self, attestation: TrustedActivationAttestation) -> None:
        """Persist evidence through the separate readiness-attestor database role."""


_TRUSTED_ATTESTATION = object()


class _UnavailableActivationReadiness:
    def deployment_identity(self) -> UUID:
        raise AdministrativeAuthenticationUnavailable("Trusted activation readiness is unavailable")

    def attest(self, _context: ActivationReadinessContext) -> TrustedActivationAttestation:
        raise AdministrativeAuthenticationUnavailable("Trusted activation readiness is unavailable")

    def persist(self, _attestation: TrustedActivationAttestation) -> None:
        raise AdministrativeAuthenticationUnavailable("Trusted activation readiness is unavailable")


_activation_readiness: TrustedActivationReadiness = _UnavailableActivationReadiness()


def capture_activation_attestation(case_id: UUID) -> TrustedActivationAttestation:
    context = ActivationReadinessContext(
        case_id=case_id,
        deployment_id=_activation_readiness.deployment_identity(),
        schema_revision=REQUIRED_SCHEMA_REVISION,
        schema_capability=REQUIRED_CAPABILITY,
        protocol_version=REQUIRED_PROTOCOL_VERSION,
    )
    try:
        attestation = _activation_readiness.attest(context)
    except AdministrativeAuthenticationUnavailable:
        raise
    except Exception as exc:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted activation readiness is unavailable"
        ) from exc
    if (
        not isinstance(attestation, TrustedActivationAttestation)
        or attestation._proof is not _TRUSTED_ATTESTATION
        or attestation.context != context
        or attestation.attestation_id.int == 0
        or attestation.attestor_id.int == 0
        or attestation.context.deployment_id.int == 0
        or len(attestation.assertion_digest) != 32
        or not EXTERNAL_PREREQUISITES.issubset(attestation.prerequisites)
        or attestation.valid_until <= attestation.issued_at
    ):
        raise AdministrativeAuthenticationUnavailable("Trusted activation readiness is unavailable")
    try:
        _activation_readiness.persist(attestation)
    except AdministrativeAuthenticationUnavailable:
        raise
    except Exception as exc:
        raise AdministrativeAuthenticationUnavailable(
            "Trusted activation readiness is unavailable"
        ) from exc
    return attestation


def validate_activation_attestation(
    attestation: TrustedActivationAttestation,
    *,
    case_id: UUID,
    deployment_id: UUID,
    decision_time: datetime,
) -> None:
    if (
        attestation._proof is not _TRUSTED_ATTESTATION
        or attestation.context.case_id != case_id
        or attestation.context.deployment_id != deployment_id
        or attestation.context.schema_revision != REQUIRED_SCHEMA_REVISION
        or attestation.context.schema_capability != REQUIRED_CAPABILITY
        or attestation.context.protocol_version != REQUIRED_PROTOCOL_VERSION
        or attestation.attestation_id.int == 0
        or attestation.attestor_id.int == 0
        or len(attestation.assertion_digest) != 32
        or not EXTERNAL_PREREQUISITES.issubset(attestation.prerequisites)
        or attestation.issued_at > decision_time
        or decision_time - attestation.issued_at >= MAX_ATTESTATION_AGE
        or attestation.valid_until <= attestation.issued_at
        or attestation.valid_until - attestation.issued_at > MAX_ATTESTATION_VALIDITY
        or attestation.valid_until <= decision_time
    ):
        raise AdministrativeAuthenticationUnavailable("Trusted activation readiness is unavailable")


def assess_post_activation_readiness(session) -> str:
    """Report degraded prerequisites without reverting protocol or security state."""
    row = session.execute(
        text(
            "SELECT state, activation_case_id, activation_attestation_id, clock_timestamp() "
            "FROM security_protocol_state WHERE singleton_id = 1"
        )
    ).one_or_none()
    if row is None or row[0] != "active" or row[1] is None or row[2] is None:
        return "not_active"
    try:
        context = ActivationReadinessContext(
            case_id=row[1],
            deployment_id=_activation_readiness.deployment_identity(),
            schema_revision=REQUIRED_SCHEMA_REVISION,
            schema_capability=REQUIRED_CAPABILITY,
            protocol_version=REQUIRED_PROTOCOL_VERSION,
        )
        attestation = _activation_readiness.attest(context)
        validate_activation_attestation(
            attestation,
            case_id=row[1],
            deployment_id=context.deployment_id,
            decision_time=row[3],
        )
    except Exception:
        return "degraded"
    return "ready"


def utc_now() -> datetime:
    return datetime.now(UTC)
