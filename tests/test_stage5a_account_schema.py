from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from backend.app.models import (
    AccountSecurityEvent,
    EmailIdentityGeneration,
    EmailVerificationState,
    Membership,
    PlatformSecurityEvent,
    Project,
    ProjectRole,
    User,
)


def _expect_integrity_error(session, statement, params):
    with pytest.raises(IntegrityError):
        session.execute(text(statement), params)
        session.commit()
    session.rollback()


def _expect_database_error(session, statement, params):
    with pytest.raises(DBAPIError):
        session.execute(text(statement), params)
        session.commit()
    session.rollback()


def test_legacy_registration_and_project_membership_keep_dormant_defaults(session):
    user = User(
        email=f"stage5a-{uuid4()}@example.edu",
        password_hash="existing-hash",
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add(user)
    session.flush()
    project = Project(name="Schema compatibility", created_by_user_id=user.id)
    session.add(project)
    session.flush()
    membership = Membership(
        project_id=project.id,
        user_id=user.id,
        role=ProjectRole.LEADER,
    )
    session.add(membership)
    session.commit()

    assert session.execute(
        text(
            "SELECT auth_version, membership_epoch, email_verification_state, "
            "email_verified_at, security_held_at, deactivated_at, anonymized_at "
            "FROM users WHERE id = :id"
        ),
        {"id": user.id},
    ).one() == (1, 1, "legacy_unverified", None, None, None, None)
    assert (
        session.execute(
            text("SELECT user_membership_epoch FROM memberships WHERE id = :id"),
            {"id": membership.id},
        ).scalar_one()
        == 1
    )


def test_user_and_membership_epoch_and_verification_constraints_reject_null_cases(session):
    user = User(email=f"constraints-{uuid4()}@example.edu", password_hash="hash")
    session.add(user)
    session.commit()
    project = Project(name="Constraint project", created_by_user_id=user.id)
    session.add(project)
    session.flush()
    membership = Membership(project_id=project.id, user_id=user.id, role=ProjectRole.LEADER)
    session.add(membership)
    session.commit()

    user_invalid_updates = (
        "UPDATE users SET auth_version = 0 WHERE id = :id",
        "UPDATE users SET auth_version = NULL WHERE id = :id",
        "UPDATE users SET membership_epoch = 0 WHERE id = :id",
        "UPDATE users SET membership_epoch = NULL WHERE id = :id",
        "UPDATE users SET email_verification_state = NULL WHERE id = :id",
        "UPDATE users SET email_verification_state = 'unknown' WHERE id = :id",
        "UPDATE users SET email_verification_state = 'verified' WHERE id = :id",
        "UPDATE users SET email_verified_at = now() WHERE id = :id",
        "UPDATE users SET anonymized_at = now(), is_active = true, "
        "email_verification_state = NULL, email_verified_at = NULL WHERE id = :id",
        "UPDATE users SET anonymized_at = now(), is_active = false WHERE id = :id",
        "UPDATE users SET deactivated_at = now() WHERE id = :id",
    )
    for statement in user_invalid_updates:
        _expect_integrity_error(session, statement, {"id": user.id})

    _expect_integrity_error(
        session,
        "UPDATE memberships SET user_membership_epoch = 0 WHERE id = :id",
        {"id": membership.id},
    )
    _expect_integrity_error(
        session,
        "UPDATE memberships SET user_membership_epoch = NULL WHERE id = :id",
        {"id": membership.id},
    )

    session.execute(
        text(
            "UPDATE users SET email_verification_state = 'verified', "
            "email_verified_at = now() WHERE id = :id"
        ),
        {"id": user.id},
    )
    session.commit()
    session.execute(
        text(
            "UPDATE users SET email_verification_state = 'legacy_unverified', "
            "email_verified_at = NULL WHERE id = :id"
        ),
        {"id": user.id},
    )
    session.commit()
    session.execute(text("UPDATE users SET is_active = false WHERE id = :id"), {"id": user.id})
    session.commit()
    session.execute(text("UPDATE users SET is_active = true WHERE id = :id"), {"id": user.id})
    session.commit()
    session.execute(
        text(
            "UPDATE users SET is_active = false, anonymized_at = now(), "
            "email_verification_state = NULL, email_verified_at = NULL WHERE id = :id"
        ),
        {"id": user.id},
    )
    session.commit()
    session.execute(
        text(
            "UPDATE users SET is_active = true, anonymized_at = NULL, "
            "email_verification_state = 'legacy_unverified' WHERE id = :id"
        ),
        {"id": user.id},
    )
    session.commit()


def test_token_and_email_identity_constraints_preserve_captured_generation(session):
    user = User(email=f"token-{uuid4()}@example.edu", password_hash="hash")
    identity = EmailIdentityGeneration(
        identifier_digest=b"i" * 32,
        key_version=1,
        generation=1,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add_all([user, identity])
    session.commit()

    created_at = datetime.now(UTC)
    token_digest = b"t" * 32
    token_id = uuid4()
    session.execute(
        text(
            "INSERT INTO account_recovery_tokens "
            "(id, user_id, email_identity_id, recipient_generation, issued_auth_version, "
            "purpose, token_digest, "
            "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 1, "
            "1, 'password_recovery', :digest, :created, :expires)"
        ),
        {
            "id": token_id,
            "user_id": user.id,
            "identity_id": identity.id,
            "digest": token_digest,
            "created": created_at,
            "expires": created_at + timedelta(minutes=15),
        },
    )
    session.commit()
    _expect_integrity_error(
        session,
        "UPDATE account_recovery_tokens SET purpose = 'new_account_claim' WHERE id = :id",
        {"id": token_id},
    )

    _expect_integrity_error(
        session,
        "INSERT INTO email_identity_generations "
        "(id, identifier_digest, key_version, generation, created_at, updated_at) "
        "VALUES (:id, :digest, 1, 1, now(), now())",
        {"id": uuid4(), "digest": b"i" * 32},
    )

    _expect_integrity_error(
        session,
        "INSERT INTO email_identity_generations "
        "(id, identifier_digest, key_version, generation, created_at, updated_at) "
        "VALUES (:id, :digest, 1, 1, now(), now())",
        {"id": uuid4(), "digest": b"s"},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO email_identity_generations "
        "(id, identifier_digest, key_version, generation, created_at, updated_at) "
        "VALUES (:id, :digest, 0, 1, now(), now())",
        {"id": uuid4(), "digest": b"k" * 32},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO email_identity_generations "
        "(id, identifier_digest, key_version, generation, created_at, updated_at) "
        "VALUES (:id, :digest, 1, 0, now(), now())",
        {"id": uuid4(), "digest": b"g" * 32},
    )

    _expect_integrity_error(
        session,
        "INSERT INTO account_recovery_tokens "
        "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
        "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 0, "
        "'password_recovery', :digest, now(), now() + interval '1 minute')",
        {"id": uuid4(), "user_id": user.id, "identity_id": identity.id, "digest": b"0" * 32},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO account_recovery_tokens "
        "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
        "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 1, 'email_verification', "
        ":digest, now(), now() + interval '1 minute')",
        {"id": uuid4(), "user_id": user.id, "identity_id": identity.id, "digest": b"p" * 32},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO account_recovery_tokens "
        "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
        "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 1, "
        "'password_recovery', :digest, now(), now() + interval '1 minute')",
        {"id": uuid4(), "user_id": user.id, "identity_id": identity.id, "digest": b"short"},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO account_recovery_tokens "
        "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
        "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 1, "
        "'password_recovery', :digest, now(), now() + interval '1 minute')",
        {
            "id": uuid4(),
            "user_id": user.id,
            "identity_id": identity.id,
            "digest": token_digest,
        },
    )
    _expect_integrity_error(
        session,
        "INSERT INTO account_recovery_tokens "
        "(id, user_id, email_identity_id, recipient_generation, purpose, token_digest, "
        "created_at, expires_at) VALUES (:id, :user_id, :identity_id, 1, "
        "'password_recovery', :digest, now(), now())",
        {"id": uuid4(), "user_id": user.id, "identity_id": identity.id, "digest": b"e" * 32},
    )
    _expect_integrity_error(
        session,
        "UPDATE account_recovery_tokens SET consumed_at = now(), revoked_at = now() WHERE id = :id",
        {"id": token_id},
    )

    session.execute(
        text(
            "UPDATE email_identity_generations SET generation = 2, updated_at = now() "
            "WHERE id = :id"
        ),
        {"id": identity.id},
    )
    session.commit()
    assert session.execute(
        text(
            "SELECT token.recipient_generation, identity.generation "
            "FROM account_recovery_tokens AS token "
            "JOIN email_identity_generations AS identity ON identity.id = token.email_identity_id "
            "WHERE token.id = :id"
        ),
        {"id": token_id},
    ).one() == (1, 2)
    _expect_integrity_error(
        session,
        "DELETE FROM email_identity_generations WHERE id = :id",
        {"id": identity.id},
    )
    _expect_integrity_error(
        session,
        "DELETE FROM users WHERE id = :id",
        {"id": user.id},
    )


def test_audit_rows_are_immutable_and_protocol_state_is_fixed(session):
    user = User(email=f"audit-{uuid4()}@example.edu", password_hash="hash")
    session.add(user)
    session.commit()
    session.add(
        AccountSecurityEvent(
            subject_user_id=user.id,
            actor_user_id=user.id,
            event_type="schema_test",
            correlation_id=uuid4(),
        )
    )
    session.add(
        PlatformSecurityEvent(
            actor_kind="operator",
            actor_user_id=user.id,
            subject_user_id=user.id,
            event_type="schema_test",
            case_id=uuid4(),
        )
    )
    session.commit()
    account_event_id = session.execute(
        text("SELECT id FROM account_security_events WHERE subject_user_id = :id"),
        {"id": user.id},
    ).scalar_one()
    platform_event_id = session.execute(
        text("SELECT id FROM platform_security_events WHERE subject_user_id = :id"),
        {"id": user.id},
    ).scalar_one()

    for statement, params in (
        (
            "UPDATE account_security_events SET event_type = 'changed' WHERE id = :id",
            {"id": account_event_id},
        ),
        ("DELETE FROM account_security_events WHERE id = :id", {"id": account_event_id}),
        ("TRUNCATE account_security_events", {}),
        (
            "UPDATE platform_security_events SET event_type = 'changed' WHERE id = :id",
            {"id": platform_event_id},
        ),
        ("DELETE FROM platform_security_events WHERE id = :id", {"id": platform_event_id}),
        ("TRUNCATE platform_security_events", {}),
    ):
        _expect_database_error(session, statement, params)

    assert session.execute(text("SELECT count(*) FROM security_protocol_state")).scalar_one() == 1
    _expect_integrity_error(
        session,
        "INSERT INTO security_protocol_state "
        "(singleton_id, protocol_version, schema_capability, state, updated_at) "
        "VALUES (1, 1, 'account_security_v1', 'prepared', now())",
        {},
    )
    _expect_integrity_error(
        session,
        "INSERT INTO security_protocol_state "
        "(singleton_id, protocol_version, schema_capability, state, updated_at) "
        "VALUES (2, 1, 'account_security_v1', 'prepared', now())",
        {},
    )
    _expect_integrity_error(
        session,
        "UPDATE security_protocol_state SET state = 'invalid' WHERE singleton_id = 1",
        {},
    )
    _expect_integrity_error(
        session,
        "UPDATE security_protocol_state SET protocol_version = 2 WHERE singleton_id = 1",
        {},
    )
    _expect_integrity_error(
        session,
        "UPDATE security_protocol_state SET schema_capability = 'unknown' WHERE singleton_id = 1",
        {},
    )
