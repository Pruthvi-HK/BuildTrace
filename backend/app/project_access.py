"""Capability-aware project access boundary for the pre-Phase-6 tenant gap."""

from sqlmodel import Session

from backend.app.account_security import schema_capability
from backend.app.models import Project


def organization_projects_supported(session: Session) -> bool:
    """Return whether the active schema has the Phase 3 organization columns."""
    return schema_capability(session) == "account_security_v4"


def is_organization_project(session: Session, project: Project) -> bool:
    """Avoid organization-column access on older supported security schemas."""
    return organization_projects_supported(session) and project.organization_id is not None
