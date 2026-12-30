"""Migration and activation-gate verification for the invitation outbox."""

from sqlalchemy import text
from sqlmodel import Session
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _tasks, _user
from test_stage93_production_boundary import production_settings

from alembic import command
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import OrganizationType
from backend.app.organization_services import create_invitation
from backend.app.security import AuthenticatedPrincipal
from backend.app.smtp_delivery import configured_delivery, issuance_available


def test_invitation_outbox_migration_preserves_populated_invitation(test_engine):
    old, head = "0030_github_development", "0031_invitation_outbox"
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, old)
        with Session(connection) as session:
            owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
            recipient = _user(session)
            invitation = create_invitation(
                session,
                project.organization_id,
                AuthenticatedPrincipal(owner.id, owner.auth_version),
                recipient.email,
                "stage93",
                TestCaptureAdapter(),
            )
            original = (
                invitation.id,
                bytes(invitation.token_digest),
                invitation.identity_generation,
            )
        connection.commit()
        _upgrade(connection, head)
        assert (
            connection.execute(
                text("SELECT id, token_digest, identity_generation FROM organization_invitations")
            ).one()
            == original
        )
        connection.commit()
        command.downgrade(_config(connection), old)
        connection.commit()
        assert (
            connection.execute(
                text("SELECT id, token_digest, identity_generation FROM organization_invitations")
            ).one()
            == original
        )


def test_complete_smtp_configuration_does_not_enable_prepared_issuance(session, tmp_path):
    settings = production_settings(
        tmp_path,
        smtp_host="smtp.example.test",
        smtp_username="fixture-user",
        smtp_password="fixture-only",
        smtp_sender="sender@example.test",
    )
    assert configured_delivery(session, settings) is None
    assert not issuance_available(session, settings)
    assert session.execute(text("SELECT state FROM security_protocol_state")).scalar_one() == (
        "prepared"
    )
