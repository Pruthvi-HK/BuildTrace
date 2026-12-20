from uuid import UUID, uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session, select

from backend.app.models import (
    AccountSecurityEvent,
    EmailVerificationState,
    PlatformSecurityEvent,
    User,
)
from backend.app.security_audit import (
    _ACCOUNT_FIELDS,
    _ACCOUNT_OPTIONAL_FIELDS,
    _ACCOUNT_REQUIRED_FIELDS,
    _PLATFORM_FIELDS,
    _PLATFORM_OPTIONAL_FIELDS,
    _PLATFORM_REQUIRED_FIELDS,
    AccountAuditType,
    PlatformAuditType,
    _validate_metadata,
    append_account_security_event,
    append_platform_security_event,
    read_account_security_events,
)


def test_event_specific_metadata_rejects_unknown_types_nested_values_and_secrets():
    fields = _ACCOUNT_FIELDS[AccountAuditType.PASSWORD_CHANGED]
    assert _validate_metadata(
        "account.password_changed",
        {"auth_version": 2},
        fields,
        _ACCOUNT_REQUIRED_FIELDS[AccountAuditType.PASSWORD_CHANGED],
        _ACCOUNT_OPTIONAL_FIELDS[AccountAuditType.PASSWORD_CHANGED],
    ) == {"auth_version": 2}
    for value in (True, 0, -1, "2", {"token": "raw"}, [2]):
        with pytest.raises(ValueError):
            _validate_metadata(
                "account.password_changed",
                {"auth_version": value},
                fields,
                _ACCOUNT_REQUIRED_FIELDS[AccountAuditType.PASSWORD_CHANGED],
                _ACCOUNT_OPTIONAL_FIELDS[AccountAuditType.PASSWORD_CHANGED],
            )
    with pytest.raises(ValueError, match="Invalid audit metadata"):
        _validate_metadata(
            "account.password_changed",
            {"password": "secret"},
            fields,
            _ACCOUNT_REQUIRED_FIELDS[AccountAuditType.PASSWORD_CHANGED],
            _ACCOUNT_OPTIONAL_FIELDS[AccountAuditType.PASSWORD_CHANGED],
        )


def _valid_value(kind):
    return {
        "uuid": uuid4(),
        "positive_int": 1,
        "reason": "security_incident",
        "operation": "provision_operator",
        "decision": "approve",
        "case_state": "completed",
        "token_purpose": "password_recovery",
        "delivery_failure": "payload_invalid",
        "schema_revision": "0014_protocol_activation",
        "sha256": "a" * 64,
    }[kind]


@pytest.mark.parametrize(
    ("event_type", "fields", "required", "optional"),
    [
        (
            event,
            _ACCOUNT_FIELDS[event],
            _ACCOUNT_REQUIRED_FIELDS[event],
            _ACCOUNT_OPTIONAL_FIELDS[event],
        )
        for event in AccountAuditType
    ]
    + [
        (
            event,
            _PLATFORM_FIELDS[event],
            _PLATFORM_REQUIRED_FIELDS[event],
            _PLATFORM_OPTIONAL_FIELDS[event],
        )
        for event in PlatformAuditType
    ],
)
def test_every_audit_event_requires_its_complete_catalog_metadata(
    event_type, fields, required, optional
):
    complete = {key: _valid_value(kind) for key, kind in fields.items()}
    assert required
    assert required.isdisjoint(optional)
    assert set(fields) == required | optional
    assert optional == frozenset()
    assert _validate_metadata(event_type.value, complete, fields, required, optional) == {
        key: str(value) if isinstance(value, UUID) else value for key, value in complete.items()
    }
    # No current event has optional fields, so empty metadata and every
    # omission are invalid for every catalog entry.
    with pytest.raises(ValueError, match="Invalid audit metadata"):
        _validate_metadata(event_type.value, {}, fields, required, optional)
    for key in required:
        incomplete = {name: value for name, value in complete.items() if name != key}
        with pytest.raises(ValueError, match="Invalid audit metadata"):
            _validate_metadata(event_type.value, incomplete, fields, required, optional)


@pytest.mark.parametrize(
    "omitted",
    ["operation_type", "decision", "case_state", "all"],
)
def test_case_approval_metadata_rejects_each_missing_required_field(omitted):
    event = PlatformAuditType.CASE_APPROVAL_RECORDED
    fields = _PLATFORM_FIELDS[event]
    metadata = {
        "operation_type": "provision_operator",
        "decision": "approve",
        "case_state": "completed",
    }
    if omitted == "all":
        metadata = {}
    else:
        metadata.pop(omitted)
    with pytest.raises(ValueError, match="Invalid audit metadata"):
        _validate_metadata(
            event.value,
            metadata,
            fields,
            _PLATFORM_REQUIRED_FIELDS[event],
            _PLATFORM_OPTIONAL_FIELDS[event],
        )


def test_audit_writer_rejects_incomplete_metadata_before_persistence(session):
    user_id = uuid4()
    session.add(
        User(
            id=user_id,
            email=f"audit-incomplete-{user_id}@example.test",
            password_hash="hash",
        )
    )
    session.flush()
    with pytest.raises(ValueError, match="Invalid audit metadata"):
        append_account_security_event(
            session,
            event_type=AccountAuditType.DEACTIVATED,
            subject_user_id=user_id,
            actor_user_id=user_id,
            correlation_id=uuid4(),
            metadata={"auth_version": 2},
        )
    assert (
        session.exec(
            select(AccountSecurityEvent).where(AccountSecurityEvent.subject_user_id == user_id)
        ).all()
        == []
    )


@pytest.mark.parametrize("missing", ["operation_type", "decision", "case_state", "all"])
def test_platform_audit_writer_rejects_incomplete_metadata_before_persistence(session, missing):
    metadata = {
        "operation_type": "provision_operator",
        "decision": "approve",
        "case_state": "completed",
    }
    if missing == "all":
        metadata = {}
    else:
        metadata.pop(missing)
    with pytest.raises(ValueError, match="Invalid audit metadata"):
        append_platform_security_event(
            session,
            event_type=PlatformAuditType.CASE_APPROVAL_RECORDED,
            actor_kind="operator",
            actor_user_id=uuid4(),
            actor_operator_episode_id=uuid4(),
            actor_operator_generation=1,
            actor_human_subject_id=uuid4(),
            actor_provider_id=uuid4(),
            actor_verification_event_id=uuid4(),
            subject_user_id=uuid4(),
            project_id=None,
            correlation_id=uuid4(),
            case_id=uuid4(),
            approver_user_id=uuid4(),
            approver_operator_episode_id=uuid4(),
            approver_operator_generation=1,
            approver_human_subject_id=uuid4(),
            approver_provider_id=uuid4(),
            approver_verification_event_id=uuid4(),
            metadata=metadata,
        )
    assert session.exec(select(PlatformSecurityEvent)).all() == []


def test_account_audit_writer_uses_caller_transaction_and_reader_is_subject_scoped(session):
    user_id = uuid4()
    session.add(
        User(
            id=user_id,
            email=f"audit-{user_id}@example.test",
            password_hash="not-a-real-credential",
            email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
        )
    )
    session.flush()
    event = append_account_security_event(
        session,
        event_type=AccountAuditType.PASSWORD_CHANGED,
        subject_user_id=user_id,
        actor_user_id=user_id,
        correlation_id=uuid4(),
        metadata={"auth_version": 2},
    )
    assert session.exec(
        select(AccountSecurityEvent).where(AccountSecurityEvent.id == event.id)
    ).first()
    result = read_account_security_events(
        session,
        authenticated_user_id=user_id,
        subject_user_id=user_id,
        permitted_event_types={AccountAuditType.PASSWORD_CHANGED},
    )
    assert [row.id for row in result] == [event.id]
    with pytest.raises(PermissionError):
        read_account_security_events(
            session,
            authenticated_user_id=uuid4(),
            subject_user_id=user_id,
            permitted_event_types={AccountAuditType.PASSWORD_CHANGED},
        )
    # The writer did not commit; fixture/session rollback removes both rows.
    session.rollback()
    with Session(session.get_bind()) as check:
        assert check.get(User, user_id) is None


def test_account_audit_database_rejects_update_delete_and_truncate(test_engine, session):
    user_id = uuid4()
    session.add(
        User(
            id=user_id,
            email=f"audit-immutable-{user_id}@example.test",
            password_hash="hash",
        )
    )
    session.flush()
    event = append_account_security_event(
        session,
        event_type=AccountAuditType.PASSWORD_CHANGED,
        subject_user_id=user_id,
        actor_user_id=user_id,
        correlation_id=uuid4(),
        metadata={"auth_version": 3},
    )
    session.commit()
    with test_engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                text("UPDATE account_security_events SET event_type = 'changed' WHERE id = :id"),
                {"id": event.id},
            )
        connection.rollback()
    with test_engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                text("DELETE FROM account_security_events WHERE id = :id"), {"id": event.id}
            )
        connection.rollback()


def test_audit_insert_constraint_failure_rolls_back_caller_mutation(session):
    user_id = uuid4()
    session.add(User(id=user_id, email=f"audit-fail-{user_id}@example.test", password_hash="hash"))
    session.flush()
    bind = session.connection()
    bind.exec_driver_sql(
        "CREATE FUNCTION reject_account_audit_test_insert() RETURNS trigger LANGUAGE plpgsql "
        "AS $$ BEGIN RAISE EXCEPTION 'test audit insert failure'; END $$"
    )
    bind.exec_driver_sql(
        "CREATE TRIGGER reject_account_audit_test_insert BEFORE INSERT "
        "ON account_security_events FOR EACH ROW "
        "EXECUTE FUNCTION reject_account_audit_test_insert()"
    )
    with pytest.raises(DBAPIError, match="test audit insert failure"):
        append_account_security_event(
            session,
            event_type=AccountAuditType.PASSWORD_CHANGED,
            subject_user_id=user_id,
            actor_user_id=user_id,
            correlation_id=uuid4(),
            metadata={"auth_version": 2},
        )
    session.rollback()
    with Session(session.get_bind()) as verify:
        assert verify.get(User, user_id) is None
