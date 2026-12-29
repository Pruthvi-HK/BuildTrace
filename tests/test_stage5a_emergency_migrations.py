import json
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlmodel import Session as DbSession
from sqlmodel import select

from alembic import command
from backend.app import admin_auth
from backend.app.account_security import get_or_create_email_identity
from backend.app.admin_auth import VerifiedAdministrativeIdentity
from backend.app.emergency_security import (
    EmergencySecurityError,
    approve_emergency_custodian_change,
    bootstrap_emergency_custodians,
    request_emergency_account_hold,
    request_emergency_custodian_change,
    review_emergency_account_hold,
)
from backend.app.models import (
    EmailVerificationState,
    EmergencyCustodian,
    PlatformSecurityOperator,
    ProjectRole,
    User,
)
from backend.app.project_emergency import (
    accept_project_successor,
    designate_project_successor,
    execute_emergency_leadership_transfer,
    request_emergency_leadership_transfer,
)
from backend.app.schemas import ProjectCreate, TaskCreate
from backend.app.security_admin import (
    approve_and_execute_case,
    create_bootstrap_case,
    request_operator_provision,
)
from backend.app.services import add_project_member, create_project_with_leader, create_task


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_emergency_{uuid4().hex}"
    connection = engine.connect()
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.commit()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        yield connection
    finally:
        try:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql("RESET lock_timeout")
            connection.exec_driver_sql("RESET statement_timeout")
            connection.exec_driver_sql("SET lock_timeout = '5s'")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.commit()
        finally:
            connection.close()


def _config(connection):
    config = Config("alembic.ini")
    config.attributes["connection"] = connection
    return config


def _upgrade(connection, revision="0019_project_tenant_integrity"):
    command.upgrade(_config(connection), revision)
    connection.commit()


def _downgrade(connection, revision="0012_account_lifecycle"):
    command.downgrade(_config(connection), revision)
    connection.commit()


def _revision(connection):
    return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


class _MigrationRaceAuthenticator:
    """Test-only trusted provider used to exercise the real emergency hold service."""

    def __init__(self, user_ids):
        self.current_user_id = None
        self.principals = {user_id: (uuid4(), uuid4()) for user_id in user_ids}
        self.operator_bindings = {}
        self.events = {}
        self.bootstrap_authority_users = {}
        self.recipient_identity_generations = {}
        self.custodian_bindings = {}

    def _identity(self, user_id, challenge_case_id, payload_digest, *, bootstrap=False):
        provider_id, human_id = self.principals[user_id]
        operator = self.operator_bindings.get(user_id)
        return VerifiedAdministrativeIdentity(
            user_id=user_id,
            human_subject_id=human_id,
            verification_event_id=self.events.setdefault((challenge_case_id, user_id), uuid4()),
            provider_id=provider_id,
            authenticated_at=datetime.now(UTC),
            assurance="hardware_mfa",
            challenge_case_id=challenge_case_id,
            payload_digest=payload_digest,
            operator_episode_id=None if bootstrap or operator is None else operator[0],
            operator_generation=None if bootstrap or operator is None else operator[1],
            _proof=admin_auth._PRODUCTION_PROOF,
        )

    def authenticate(self, *, challenge_case_id, payload_digest):
        return self._identity(self.current_user_id, challenge_case_id, payload_digest)

    def authenticate_bootstrap_custodian(self, *, challenge_case_id, payload_digest):
        return self._identity(
            self.current_user_id, challenge_case_id, payload_digest, bootstrap=True
        )

    def authenticate_target(self, *, user_id, challenge_case_id, payload_digest):
        return self._identity(user_id, challenge_case_id, payload_digest)

    def authenticate_emergency_bootstrap_authority(
        self, *, slot, challenge_case_id, target_set_digest, payload_digest
    ):
        return replace(
            self._identity(
                self.bootstrap_authority_users[slot],
                challenge_case_id,
                payload_digest,
                bootstrap=True,
            ),
            bootstrap_authority_slot=slot,
            target_set_digest=target_set_digest,
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )

    def authenticate_emergency_bootstrap_recipient(
        self, *, user_id, challenge_case_id, target_set_digest, payload_digest
    ):
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest, bootstrap=True),
            target_set_digest=target_set_digest,
            identity_generation=self.recipient_identity_generations[user_id],
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )

    def authenticate_emergency_custodian(
        self, *, custodian_id, generation, challenge_case_id, payload_digest
    ):
        user_id = next(
            (
                uid
                for uid, binding in self.custodian_bindings.items()
                if binding == (custodian_id, generation)
            ),
            None,
        )
        if user_id is None:
            raise RuntimeError("test custodian binding unavailable")
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest),
            custodian_id=custodian_id,
            custodian_generation=generation,
        )

    def authenticate_emergency_custodian_recipient(
        self, *, user_id, challenge_case_id, payload_digest
    ):
        return replace(
            self._identity(user_id, challenge_case_id, payload_digest, bootstrap=True),
            identity_generation=self.recipient_identity_generations[user_id],
            valid_until=datetime.now(UTC) + timedelta(minutes=10),
        )


def _wait_for_blocker(engine, pid: int, relation: str, schema: str, blocker_pid: int) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            row = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks waiting "
                    "JOIN pg_class relation ON relation.oid=waiting.relation "
                    "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                    "WHERE NOT waiting.granted AND waiting.pid=:pid "
                    "AND namespace.nspname=:schema AND relation.relname=:relation), "
                    "pg_blocking_pids(:pid)"
                ),
                {"pid": pid, "schema": schema, "relation": relation},
            ).one()
        if row[0] and blocker_pid in row[1]:
            return
        time.sleep(0.02)
    raise AssertionError(
        f"PostgreSQL did not show backend {blocker_pid} blocking {pid} on {schema}.{relation}"
    )


def _wait_for_blocked_relations(engine, pid: int, schema: str, blocker_pid: int) -> list[str]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            relations = (
                observer.execute(
                    text(
                        "SELECT DISTINCT relation.relname FROM pg_locks waiting "
                        "JOIN pg_class relation ON relation.oid=waiting.relation "
                        "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                        "WHERE NOT waiting.granted AND waiting.pid=:pid "
                        "AND namespace.nspname=:schema "
                        "AND :blocker = ANY(pg_blocking_pids(:pid))"
                    ),
                    {"pid": pid, "schema": schema, "blocker": blocker_pid},
                )
                .scalars()
                .all()
            )
        if relations:
            return relations
        time.sleep(0.01)
    raise AssertionError(
        f"PostgreSQL showed no blocked relation for worker {pid} and blocker {blocker_pid}"
    )


def _prepare_hold_service_actor(schema_engine, provider):
    actor_id, second_id, target_id = provider.principals
    with DbSession(schema_engine) as session:
        now = datetime.now(UTC)
        session.add_all(
            [
                User(
                    id=user_id,
                    email=f"migration-race-{user_id}@example.test",
                    password_hash="test-only-hash",
                    is_active=True,
                    email_verification_state=EmailVerificationState.VERIFIED,
                    email_verified_at=now,
                )
                for user_id in (actor_id, second_id, target_id)
            ]
        )
        session.flush()
        provider.current_user_id = actor_id
        bootstrap = create_bootstrap_case(
            session,
            first_target_user_id=actor_id,
            second_target_user_id=second_id,
            idempotency_key=uuid4(),
        )
        provider.current_user_id = second_id
        approve_and_execute_case(session, case_id=bootstrap.id, decision="approve")
        session.commit()
        operators = session.exec(
            select(PlatformSecurityOperator).where(
                PlatformSecurityOperator.revoked_at.is_(None),
                PlatformSecurityOperator.suspended_at.is_(None),
            )
        ).all()
        provider.operator_bindings = {row.user_id: (row.id, row.generation) for row in operators}
        provider.current_user_id = actor_id
    return actor_id, target_id


def _seed_custodian_bootstrap(connection, recipient_ids, now, authority_user_ids=None):
    """Insert one schema-valid five-human bootstrap history for migration tests."""
    case_id, approval_id = uuid4(), uuid4()
    authority_user_ids = authority_user_ids or [uuid4(), uuid4()]
    authorities = [
        {"user": user_id, "provider": uuid4(), "human": uuid4(), "event": uuid4()}
        for user_id in authority_user_ids
    ]
    recipients = [
        {"user": user_id, "provider": uuid4(), "human": uuid4(), "event": uuid4()}
        for user_id in recipient_ids
    ]
    humans = {row["human"] for row in authorities + recipients}
    assert len(humans) == 5
    all_accounts = [row["user"] for row in authorities] + list(recipient_ids)
    for index, user_id in enumerate(all_accounts):
        if connection.execute(
            text("SELECT EXISTS (SELECT 1 FROM users WHERE id=:id)"), {"id": user_id}
        ).scalar_one():
            continue
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,"
                "membership_epoch,email_verification_state,email_verified_at,created_at) "
                "VALUES (:id,:email,'test-only-hash',true,1,1,'verified',:now,:now)"
            ),
            {"id": user_id, "email": f"bootstrap-{case_id}-{index}@example.edu", "now": now},
        )
    target_digest = bytes.fromhex("a5" * 32)
    for recipient in recipients:
        recipient.update({"assurance": "hardware_mfa", "generation": 1})
    requester, approver = authorities
    connection.execute(
        text(
            "INSERT INTO platform_security_cases (id,operation_type,state,requester_user_id,"
            "requester_human_subject_id,requester_provider_id,requester_verification_event_id,"
            "requester_assurance,requester_payload_digest,idempotency_key,created_at,expires_at,"
            "resolved_at,metadata) VALUES (:id,'custodian_bootstrap','completed',:user,:human,"
            ":provider,:event,'hardware_mfa',:digest,:nonce,:now,:expires,:now,"
            "jsonb_build_object('target_count',3))"
        ),
        {
            "id": case_id,
            "user": requester["user"],
            "human": requester["human"],
            "provider": requester["provider"],
            "event": requester["event"],
            "digest": target_digest,
            "nonce": uuid4(),
            "now": now,
            "expires": now + timedelta(days=1),
        },
    )
    connection.execute(
        text(
            "INSERT INTO platform_security_approvals (id,case_id,approver_user_id,"
            "approver_human_subject_id,provider_id,verification_event_id,decision,assurance,"
            "payload_digest,authenticated_at,created_at) VALUES (:id,:case,:user,:human,:provider,"
            ":event,'approve','hardware_mfa',:digest,:now,:now)"
        ),
        {
            "id": approval_id,
            "case": case_id,
            "user": approver["user"],
            "human": approver["human"],
            "provider": approver["provider"],
            "event": approver["event"],
            "digest": target_digest,
            "now": now,
        },
    )
    for recipient in recipients:
        connection.execute(
            text(
                "INSERT INTO platform_security_case_targets (case_id,target_user_id,"
                "expected_auth_version,target_human_subject_id,target_provider_id,"
                "target_verification_event_id,target_assurance,target_identity_generation) "
                "VALUES (:case,:user,1,:human,:provider,:event,'hardware_mfa',1)"
            ),
            {"case": case_id, **recipient},
        )
        connection.execute(
            text(
                "INSERT INTO emergency_custodian_bootstrap_recipients (case_id,target_user_id,"
                "target_human_subject_id,target_provider_id,target_verification_event_id,"
                "expected_auth_version,target_identity_generation,assurance,verified_at,"
                "valid_until,payload_digest) VALUES (:case,:user,:human,:provider,:event,1,1,"
                "'hardware_mfa',:now,:expires,:digest)"
            ),
            {
                "case": case_id,
                **recipient,
                "now": now,
                "expires": now + timedelta(hours=1),
                "digest": target_digest,
            },
        )
    connection.execute(
        text(
            "INSERT INTO emergency_custodian_bootstrap (singleton_id,case_id,operation_type,"
            "target_set_digest,approval_id,first_user_id,first_provider_id,first_human_subject_id,"
            "first_verification_event_id,first_assurance,first_assertion_digest,second_user_id,"
            "second_provider_id,second_human_subject_id,second_verification_event_id,"
            "second_assurance,second_assertion_digest,first_valid_until,"
            "second_valid_until,created_at) "
            "VALUES (1,:case,'custodian_bootstrap',:digest,:approval,:u1,:p1,:h1,:e1,"
            "'hardware_mfa',:proof1,:u2,:p2,:h2,:e2,'hardware_mfa',:proof2,:expires,:expires,:now)"
        ),
        {
            "case": case_id,
            "digest": target_digest,
            "approval": approval_id,
            "u1": requester["user"],
            "p1": requester["provider"],
            "h1": requester["human"],
            "e1": requester["event"],
            "proof1": bytes.fromhex("11" * 32),
            "u2": approver["user"],
            "p2": approver["provider"],
            "h2": approver["human"],
            "e2": approver["event"],
            "proof2": bytes.fromhex("22" * 32),
            "expires": now + timedelta(hours=1),
            "now": now,
        },
    )
    custodian_ids = []
    for recipient in recipients:
        custodian_id = uuid4()
        custodian_ids.append(custodian_id)
        connection.execute(
            text(
                "INSERT INTO emergency_custodians (id,user_id,provider_id,human_subject_id,"
                "generation,state,bootstrap_id,bootstrap_case_id,created_at) VALUES "
                "(:id,:user,:provider,:human,1,'active',1,:case,:now)"
            ),
            {"id": custodian_id, "case": case_id, **recipient, "now": now},
        )
    return case_id, custodian_ids, all_accounts


def _wait_blocked(engine, pid: int, relation: str, schema: str):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            blocked = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks waiting "
                    "JOIN pg_class relation ON relation.oid=waiting.relation "
                    "JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace "
                    "WHERE NOT waiting.granted AND waiting.pid=:pid "
                    "AND namespace.nspname=:schema AND relation.relname=:relation)"
                ),
                {"pid": pid, "schema": schema, "relation": relation},
            ).scalar_one()
        if blocked:
            return
        time.sleep(0.02)
    raise AssertionError(f"No PostgreSQL blocking observed on {schema}.{relation}")


def test_emergency_security_upgrade_is_additive_and_keeps_protocol_prepared(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection, "0012_account_lifecycle")
        _upgrade(connection, "head")
        command.check(_config(connection))
        assert _revision(connection) == "0028_github_authorization"
        assert connection.execute(
            text(
                "SELECT schema_capability, state FROM security_protocol_state WHERE singleton_id=1"
            )
        ).one() == ("account_security_v4", "prepared")
        for table in (
            "emergency_custodian_bootstrap",
            "emergency_custodians",
            "account_security_holds",
            "emergency_operation_snapshots",
            "emergency_identity_clearances",
            "emergency_restoration_challenges",
            "project_emergency_successor_designations",
            "project_security_events",
        ):
            assert connection.execute(
                text("SELECT to_regclass(:name)"), {"name": table}
            ).scalar_one()


def test_emergency_constraints_bind_designation_to_exact_membership_episode(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        definitions = [
            row[0]
            for row in connection.execute(
                text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid='project_emergency_successor_designations'::regclass"
                )
            )
        ]
        member_constraints = set(
            connection.execute(
                text("SELECT conname FROM pg_constraint WHERE conrelid='memberships'::regclass")
            ).scalars()
        )
        assert "uq_memberships_project_id_id_user_epoch" in member_constraints
        assert any(
            "nominee_user_id" in definition and "nominee_membership_epoch" in definition
            for definition in definitions
        )
        assert any("designated_hold_generation" in definition for definition in definitions)
        assert any("designating_leader_user_id" in definition for definition in definitions)


def test_emergency_schema_enforces_authority_and_restoration_bindings(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        constraints = {
            row[0]: row[1]
            for row in connection.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid IN ('emergency_restoration_challenges'::regclass, "
                    "'emergency_identity_clearances'::regclass, "
                    "'account_security_holds'::regclass)"
                )
            )
        }
        required = {
            "fk_emergency_challenge_exact_token_binding",
            "fk_emergency_challenge_exact_hold_binding",
            "fk_emergency_challenge_exact_clearance_binding",
            "fk_emergency_challenge_exact_approval",
            "fk_emergency_challenge_approver_operator",
            "fk_emergency_challenge_approver_custodian",
            "ck_emergency_challenge_token_purpose",
            "ck_emergency_challenge_exactly_one_approver_authority",
            "uq_account_security_holds_emergency_binding",
            "uq_emergency_clearance_exact_binding",
        }
        assert required <= constraints.keys()
        assert all(constraints[name] for name in required)
        case_constraints = {
            row[0]: row[1]
            for row in connection.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid='platform_security_cases'::regclass"
                )
            )
        }
        assert "fk_platform_security_cases_requester_custodian" in case_constraints
        authority_shape = case_constraints[
            "ck_platform_security_cases_requester_episode_consistent"
        ]
        assert "requester_custodian_id" in authority_shape
        assert "requester_operator_episode_id" in authority_shape
        assert "bootstrap" in authority_shape
        hold_constraints = {
            row[0]
            for row in connection.execute(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE conrelid='account_security_holds'::regclass"
                )
            )
        }
        assert "fk_emergency_hold_exact_subject_snapshot" in hold_constraints
        assert "fk_emergency_hold_exact_case_target" not in hold_constraints


def test_emergency_subject_snapshot_binds_hold_without_target_identity_proof(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        now = datetime.now(UTC)
        target_id, first_id, second_id = uuid4(), uuid4(), uuid4()
        for user_id, email in (
            (target_id, "held-target@example.edu"),
            (first_id, "custodian-one@example.edu"),
            (second_id, "custodian-two@example.edu"),
        ):
            connection.execute(
                text(
                    "INSERT INTO users (id,email,password_hash,is_active,auth_version,"
                    "membership_epoch,email_verification_state,email_verified_at,created_at) "
                    "VALUES (:id,:email,'test-only-hash',true,1,1,'verified',:now,:now)"
                ),
                {"id": user_id, "email": email, "now": now},
            )
        _, custodian_ids, _ = _seed_custodian_bootstrap(
            connection,
            [uuid4(), uuid4(), uuid4()],
            now,
            authority_user_ids=[first_id, second_id],
        )
        custodian_id = custodian_ids[0]
        actor = connection.execute(
            text(
                "SELECT user_id,provider_id,human_subject_id FROM emergency_custodians WHERE id=:id"
            ),
            {"id": custodian_id},
        ).one()
        case_id, cleanup_id = uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO platform_security_cases (id,operation_type,state,requester_user_id,"
                "requester_human_subject_id,requester_provider_id,requester_verification_event_id,"
                "requester_assurance,requester_payload_digest,requester_custodian_id,"
                "requester_custodian_generation,idempotency_key,created_at,expires_at,metadata) "
                "VALUES (:id,'account_hold','pending',:user,:human,:provider,:event,'hardware_mfa',"
                ":digest,:custodian,1,:nonce,:now,:expires,CAST(:metadata AS jsonb))"
            ),
            {
                "id": case_id,
                "user": actor.user_id,
                "human": actor.human_subject_id,
                "provider": actor.provider_id,
                "event": uuid4(),
                "digest": bytes.fromhex("33" * 32),
                "custodian": custodian_id,
                "nonce": uuid4(),
                "now": now,
                "expires": now + timedelta(minutes=15),
                "metadata": json.dumps({"target_count": 0}),
            },
        )
        connection.execute(
            text(
                "INSERT INTO emergency_operation_snapshots (case_id,operation_type,target_user_id,"
                "expected_auth_version,expected_membership_epoch,payload_digest,created_at) "
                "VALUES (:case,'account_hold',:target,1,1,:digest,:now)"
            ),
            {"case": case_id, "target": target_id, "digest": bytes.fromhex("44" * 32), "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO account_lifecycle_operations (id,user_id,operation_type,state,"
                "source_auth_version,target_auth_version,source_membership_epoch,"
                "target_membership_epoch,created_at,updated_at,available_at,attempt_count) "
                "VALUES (:id,:user,'emergency_hold','pending',1,2,1,1,:now,:now,:now,0)"
            ),
            {"id": cleanup_id, "user": target_id, "now": now},
        )
        connection.execute(
            text("UPDATE users SET auth_version=2,security_held_at=:now WHERE id=:id"),
            {"id": target_id, "now": now},
        )
        hold_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO account_security_holds (id,user_id,hold_case_id,operation_type,"
                "source_auth_version,held_auth_version,prior_membership_epoch,prior_state,"
                "hold_generation,cleanup_operation_id,held_at,review_due_at) VALUES "
                "(:id,:user,:case,'account_hold',1,2,1,'active_verified',1,:cleanup,:now,:due)"
            ),
            {
                "id": hold_id,
                "user": target_id,
                "case": case_id,
                "cleanup": cleanup_id,
                "now": now,
                "due": now + timedelta(hours=24),
            },
        )
        connection.commit()
        assert (
            connection.execute(
                text(
                    "SELECT target_user_id FROM emergency_operation_snapshots WHERE case_id=:case"
                ),
                {"case": case_id},
            ).scalar_one()
            == target_id
        )
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "UPDATE emergency_operation_snapshots SET target_user_id=:other "
                    "WHERE case_id=:case"
                ),
                {"other": second_id, "case": case_id},
            )
        connection.rollback()
        with pytest.raises(IntegrityError):
            connection.execute(
                text("DELETE FROM emergency_operation_snapshots WHERE case_id=:case"),
                {"case": case_id},
            )
        connection.rollback()
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM pg_trigger AS trigger "
                    "JOIN pg_class AS relation ON relation.oid = trigger.tgrelid "
                    "JOIN pg_namespace AS schema ON schema.oid = relation.relnamespace "
                    "WHERE schema.nspname = current_schema() AND NOT trigger.tgisinternal AND "
                    "tgname IN ('trg_users_active_hold_consistency', "
                    "'trg_holds_active_hold_consistency')"
                )
            ).scalar_one()
            == 2
        )


def test_custodian_bootstrap_rejects_cross_provider_same_human(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        first_user, second_user = uuid4(), uuid4()
        for user_id in (first_user, second_user):
            connection.execute(
                text(
                    "INSERT INTO users (id,email,password_hash,is_active,auth_version,"
                    "membership_epoch,email_verification_state,created_at) "
                    "VALUES (:id,:email,'hash',true,1,1,'pending_claim',now())"
                ),
                {"id": user_id, "email": f"custodian-{user_id}@example.edu"},
            )
        values = {
            "first_user": first_user,
            "second_user": second_user,
            "first_provider": uuid4(),
            "second_provider": uuid4(),
            "same_human": uuid4(),
            "first_event": uuid4(),
            "second_event": uuid4(),
            "first_digest": bytes.fromhex("11" * 32),
            "second_digest": bytes.fromhex("22" * 32),
        }
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO emergency_custodian_bootstrap (singleton_id,first_user_id,"
                    "first_provider_id,first_human_subject_id,first_verification_event_id,"
                    "first_assurance,first_assertion_digest,second_user_id,second_provider_id,"
                    "second_human_subject_id,second_verification_event_id,second_assurance,"
                    "second_assertion_digest,created_at) VALUES (1,:first_user,:first_provider,"
                    ":same_human,:first_event,'strong_mfa',:first_digest,:second_user,"
                    ":second_provider,:same_human,:second_event,'hardware_mfa',:second_digest,now())"
                ),
                values,
            )


def test_hold_flag_cannot_commit_without_active_hold_history(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        user_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,security_held_at,created_at) "
                "VALUES (:id,:email,'hash',true,1,1,'pending_claim',now(),now())"
            ),
            {"id": user_id, "email": f"orphan-hold-{user_id}@example.edu"},
        )
        with pytest.raises(IntegrityError, match="account security hold history mismatch"):
            connection.commit()
        connection.rollback()


@pytest.mark.parametrize("direction", ["upgrade", "downgrade"])
@pytest.mark.parametrize("order", ["writer_first", "migration_first"])
def test_emergency_migration_serializes_with_table_writer(test_engine, direction, order):
    with _isolated_schema(test_engine) as setup:
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        if direction == "upgrade":
            _upgrade(setup, "0012_account_lifecycle")
        else:
            _upgrade(setup)
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        writer = schema_engine.connect()
        migration = schema_engine.connect()
        writer_pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        assert writer_pid != migration_pid
        writer.commit()
        migration.commit()
        lock_requested, lock_acquired, release = Event(), Event(), Event()

        def observe_migration_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance, projects,"):
                lock_requested.set()

        def migration_pause(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance, projects,"):
                lock_acquired.set()
                if not release.wait(8):
                    raise TimeoutError("migration lock boundary was not released")

        def run_migration():
            if direction == "upgrade":
                _upgrade(migration)
            else:
                _downgrade(migration)

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            event.listen(migration, "before_cursor_execute", observe_migration_request)
            if order == "writer_first":
                writer.execute(text("LOCK TABLE users IN ROW EXCLUSIVE MODE"))
                migration_future = executor.submit(run_migration)
                assert lock_requested.wait(5), "migration did not request users table lock"
                _wait_blocked(schema_engine, migration_pid, "users", schema)
                writer.commit()
                migration_future.result(timeout=15)
            else:
                event.listen(migration, "after_cursor_execute", migration_pause)
                migration_future = executor.submit(run_migration)
                assert lock_acquired.wait(8), "migration did not acquire users table lock"
                writer_future = executor.submit(
                    lambda: writer.execute(text("LOCK TABLE users IN ROW EXCLUSIVE MODE"))
                )
                _wait_blocked(schema_engine, writer_pid, "users", schema)
                release.set()
                migration_future.result(timeout=15)
                writer_future.result(timeout=10)
                writer.commit()

            expected = (
                "0019_project_tenant_integrity"
                if direction == "upgrade"
                else "0012_account_lifecycle"
            )
            assert _revision(migration) == expected
            assert migration.execute(
                text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1")
            ).scalar_one() == (
                "account_security_v4" if direction == "upgrade" else "account_security_v3"
            )
        finally:
            release.set()
            executor.shutdown(wait=True, cancel_futures=True)
            writer.rollback()
            migration.rollback()
            event.remove(migration, "before_cursor_execute", observe_migration_request)
            if order == "migration_first":
                event.remove(migration, "after_cursor_execute", migration_pause)
            writer.close()
            migration.close()
            schema_engine.dispose()


def test_downgrade_waits_for_and_refuses_committed_emergency_bootstrap_history(test_engine):
    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        writer = schema_engine.connect()
        migration = schema_engine.connect()
        writer_pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        assert writer_pid != migration_pid
        writer.commit()
        migration.commit()

        now = datetime.now(UTC)
        recipient_ids = [uuid4(), uuid4(), uuid4()]
        _, custodian_ids, account_ids = _seed_custodian_bootstrap(writer, recipient_ids, now)

        lock_requested = Event()

        def observe_migration_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance, projects,"):
                lock_requested.set()

        event.listen(migration, "before_cursor_execute", observe_migration_request)

        def run_downgrade():
            try:
                _downgrade(migration)
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)

        executor = ThreadPoolExecutor(max_workers=1)
        try:
            migration_future = executor.submit(run_downgrade)
            assert lock_requested.wait(5), "downgrade did not request migration locks"
            _wait_blocked(schema_engine, migration_pid, "users", schema)
            try:
                writer.commit()
            except Exception:
                writer.rollback()
                migration_future.result(timeout=15)
                raise
            outcome = migration_future.result(timeout=15)
            assert "Refusing downgrade: meaningful emergency security history exists" in outcome
        finally:
            writer.rollback()
            executor.shutdown(wait=True, cancel_futures=True)
            migration.rollback()
            event.remove(migration, "before_cursor_execute", observe_migration_request)
            writer.close()
            migration.close()

        with schema_engine.connect() as verify:
            assert _revision(verify) == "0019_project_tenant_integrity"
            assert verify.execute(
                text(
                    "SELECT schema_capability,state FROM security_protocol_state "
                    "WHERE singleton_id=1"
                )
            ).one() == ("account_security_v4", "prepared")
            assert (
                verify.execute(
                    text("SELECT count(*) FROM emergency_custodian_bootstrap WHERE singleton_id=1")
                ).scalar_one()
                == 1
            )
            assert (
                verify.execute(
                    text("SELECT count(*) FROM emergency_custodians WHERE bootstrap_id=1")
                ).scalar_one()
                == 3
            )
            assert (
                verify.execute(
                    text(
                        "SELECT count(*) FROM users WHERE id = ANY(:ids) "
                        "AND auth_version=1 AND membership_epoch=1 AND security_held_at IS NULL"
                    ),
                    {"ids": account_ids},
                ).scalar_one()
                == 5
            )
            assert (
                verify.execute(
                    text(
                        "SELECT count(*) FROM pg_constraint WHERE conrelid="
                        "'platform_security_events'::regclass AND conname="
                        "'ck_platform_security_events_approver_identity_consistent'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                verify.execute(
                    text(
                        "SELECT count(*) FROM pg_trigger AS trigger "
                        "JOIN pg_class AS relation ON relation.oid=trigger.tgrelid "
                        "JOIN pg_namespace AS schema ON schema.oid=relation.relnamespace "
                        "WHERE schema.nspname=current_schema() AND NOT trigger.tgisinternal "
                        "AND tgname IN "
                        "('trg_emergency_bootstrap_immutable','trg_emergency_custodian_history',"
                        "'trg_users_active_hold_consistency')"
                    )
                ).scalar_one()
                == 3
            )
            assert (
                verify.execute(text("SELECT to_regclass('account_security_holds')")).scalar_one()
                is not None
            )
            verify.commit()
        schema_engine.dispose()


@pytest.mark.parametrize("operation", ["request", "approval"])
@pytest.mark.parametrize("order", ["service_first", "downgrade_first"])
def test_operator_governance_service_serializes_with_actual_downgrade(
    test_engine, monkeypatch, operation, order
):
    """Operator request and approval paths serialize safely across v4 to v3."""
    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        actor_id, target_id = uuid4(), uuid4()
        provider = _MigrationRaceAuthenticator((actor_id, uuid4(), target_id))
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        actor_id, target_id = _prepare_hold_service_actor(schema_engine, provider)
        approver_id = next(
            user_id for user_id in provider.principals if user_id not in {actor_id, target_id}
        )
        case_id = None
        if operation == "approval":
            with DbSession(schema_engine) as setup_session:
                provider.current_user_id = actor_id
                pending = request_operator_provision(
                    setup_session, target_user_id=target_id, idempotency_key=uuid4()
                )
                case_id = pending.id
                setup_session.commit()
        migration = schema_engine.connect()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration.commit()

        governance_locked = Event()
        migration_lock_requested = Event()
        migration_locks_acquired = Event()
        release_service = Event()
        release_migration = Event()
        service_pid_ready = Event()
        service_pid_holder: list[int] = []
        migration_wait_observations: list[tuple] = []

        def pause_after_service_governance(conn, _cursor, statement, _params, _context, _many):
            if (
                conn.info.get("phase26_governed_service")
                and "FROM platform_security_governance" in statement
                and "FOR UPDATE" in statement
            ):
                governance_locked.set()
                if not release_service.wait(8):
                    raise TimeoutError("operator service lock boundary was not released")

        def observe_migration_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_lock_requested.set()

        def pause_after_migration_locks(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_locks_acquired.set()
                if not release_migration.wait(8):
                    raise TimeoutError("migration lock boundary was not released")

        def run_service():
            with DbSession(schema_engine) as worker:
                connection = worker.connection()
                connection_info = connection.info
                connection_info["phase26_governed_service"] = True
                service_pid_holder.append(
                    worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                service_pid_ready.set()
                try:
                    if operation == "request":
                        result = request_operator_provision(
                            worker, target_user_id=target_id, idempotency_key=uuid4()
                        )
                    else:
                        provider.current_user_id = approver_id
                        result = approve_and_execute_case(
                            worker, case_id=case_id, decision="approve"
                        )
                    result_id = result.id
                    worker.commit()
                    connection_info.pop("phase26_governed_service", None)
                    return ("ok", result_id)
                except BaseException:
                    worker.rollback()
                    connection_info.pop("phase26_governed_service", None)
                    raise

        def run_downgrade():
            try:
                _downgrade(migration)
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)
            except DBAPIError as exc:
                with schema_engine.connect() as observer:
                    processes = observer.execute(
                        text(
                            "SELECT pid,state,wait_event_type,wait_event,xact_start, "
                            "pg_blocking_pids(pid) FROM pg_stat_activity "
                            "WHERE pid IN (:service_pid,:migration_pid) ORDER BY pid"
                        ),
                        {
                            "service_pid": service_pid_holder[0],
                            "migration_pid": migration_pid,
                        },
                    ).all()
                    locks = observer.execute(
                        text(
                            "SELECT pid,relation.relname,mode,granted "
                            "FROM pg_locks lock JOIN pg_class relation "
                            "ON relation.oid=lock.relation JOIN pg_namespace namespace "
                            "ON namespace.oid=relation.relnamespace "
                            "WHERE namespace.nspname=:schema "
                            "AND pid IN (:service_pid,:migration_pid) "
                            "ORDER BY pid,relation.relname"
                        ),
                        {
                            "schema": schema,
                            "service_pid": service_pid_holder[0],
                            "migration_pid": migration_pid,
                        },
                    ).all()
                migration.rollback()
                return (
                    "database_error",
                    getattr(exc.orig, "sqlstate", None),
                    str(exc.orig),
                    processes,
                    locks,
                )

        executor = ThreadPoolExecutor(max_workers=2)
        result = None
        try:
            event.listen(migration, "before_cursor_execute", observe_migration_request)
            if order == "service_first":
                event.listen(schema_engine, "after_cursor_execute", pause_after_service_governance)
                service_future = executor.submit(run_service)
                assert governance_locked.wait(5), "operator service did not lock governance first"
                assert service_pid_ready.is_set()
                assert service_pid_holder[0] != migration_pid
                migration_future = executor.submit(run_downgrade)
                assert migration_lock_requested.wait(5), "downgrade did not request migration locks"
                _wait_for_blocker(
                    schema_engine,
                    migration_pid,
                    "platform_security_governance",
                    schema,
                    service_pid_holder[0],
                )
                release_service.set()
                result = service_future.result(timeout=10)
                observation_deadline = time.monotonic() + 4
                while not migration_future.done() and time.monotonic() < observation_deadline:
                    with schema_engine.connect() as observer:
                        migration_wait_observations.append(
                            observer.execute(
                                text(
                                    "SELECT activity.state, activity.wait_event_type, "
                                    "activity.wait_event, pg_blocking_pids(activity.pid), "
                                    "waiting.relname FROM pg_stat_activity activity "
                                    "LEFT JOIN pg_locks lock ON lock.pid=activity.pid "
                                    "AND NOT lock.granted LEFT JOIN pg_class waiting "
                                    "ON waiting.oid=lock.relation "
                                    "WHERE activity.pid=:pid ORDER BY waiting.relname"
                                ),
                                {"pid": migration_pid},
                            ).all()
                        )
                    if migration_future.done():
                        break
                    time.sleep(0.01)
                migration_result = migration_future.result(timeout=15)
                assert migration_result == "downgraded", (
                    migration_result,
                    migration_wait_observations[-5:],
                )
            else:
                event.listen(migration, "after_cursor_execute", pause_after_migration_locks)
                migration_future = executor.submit(run_downgrade)
                assert migration_locks_acquired.wait(8), "downgrade did not acquire migration locks"
                service_future = executor.submit(run_service)
                assert service_pid_ready.wait(5), "service worker did not capture its backend PID"
                assert service_pid_holder[0] != migration_pid
                deadline = time.monotonic() + 3
                blockers = []
                while time.monotonic() < deadline:
                    with schema_engine.connect() as observer:
                        blockers = observer.execute(
                            text("SELECT pg_blocking_pids(:pid)"),
                            {"pid": service_pid_holder[0]},
                        ).scalar_one()
                    if migration_pid in blockers:
                        break
                    time.sleep(0.005)
                assert service_pid_holder and migration_pid in blockers, (
                    "operator service did not show migration as its PostgreSQL blocker"
                )
                release_migration.set()
                migration_result = migration_future.result(timeout=15)
                assert migration_result == "downgraded", migration_result
                result = service_future.result(timeout=10)
        finally:
            release_service.set()
            release_migration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            migration.rollback()
            event.remove(migration, "before_cursor_execute", observe_migration_request)
            if order == "service_first":
                event.remove(schema_engine, "after_cursor_execute", pause_after_service_governance)
            else:
                event.remove(migration, "after_cursor_execute", pause_after_migration_locks)
            migration.close()

        assert result is not None and result[0] == "ok"
        with schema_engine.connect() as verify:
            assert _revision(verify) == "0012_account_lifecycle"
            assert (
                verify.execute(
                    text(
                        "SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1"
                    )
                ).scalar_one()
                == "account_security_v3"
            )
            assert verify.execute(
                text("SELECT state FROM platform_security_cases WHERE id=:id"),
                {"id": result[1]},
            ).scalar_one() == ("pending" if operation == "request" else "completed")
            assert (
                verify.execute(
                    text(
                        "SELECT count(*) FROM platform_security_case_targets "
                        "WHERE case_id=:id AND target_user_id=:target AND expected_auth_version=1"
                    ),
                    {"id": result[1], "target": target_id},
                ).scalar_one()
                == 1
            )
            if operation == "approval":
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_approvals "
                            "WHERE case_id=:id AND decision='approve'"
                        ),
                        {"id": result[1]},
                    ).scalar_one()
                    == 1
                )
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_operators "
                            "WHERE user_id=:id AND revoked_at IS NULL"
                        ),
                        {"id": target_id},
                    ).scalar_one()
                    == 1
                )
            verify.commit()
        schema_engine.dispose()


@pytest.mark.parametrize("order", ["service_first", "downgrade_first"])
def test_custodian_bootstrap_service_serializes_with_actual_downgrade(
    test_engine, monkeypatch, order
):
    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        authority_ids = (uuid4(), uuid4())
        recipient_ids = (uuid4(), uuid4(), uuid4())
        all_ids = (*authority_ids, *recipient_ids)
        provider = _MigrationRaceAuthenticator(all_ids)
        provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        with DbSession(schema_engine) as setup_session:
            now = datetime.now(UTC)
            setup_session.add_all(
                [
                    User(
                        id=user_id,
                        email=f"bootstrap-race-{user_id}@example.test",
                        password_hash="test-only-hash",
                        is_active=True,
                        email_verification_state=EmailVerificationState.VERIFIED,
                        email_verified_at=now,
                    )
                    for user_id in all_ids
                ]
            )
            setup_session.flush()
            provider.recipient_identity_generations = {
                user_id: get_or_create_email_identity(
                    setup_session, setup_session.get(User, user_id).email
                ).generation
                for user_id in recipient_ids
            }
            setup_session.commit()

        service = schema_engine.connect()
        migration = schema_engine.connect()
        service_pid = service.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        service.commit()
        migration.commit()
        assert service_pid != migration_pid
        service_governance_locked = Event()
        migration_lock_requested = Event()
        migration_locks_acquired = Event()
        release_service = Event()
        release_migration = Event()
        service_pid_holder: list[int] = []

        def pause_after_service_governance(_conn, _cursor, statement, _params, _context, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                service_governance_locked.set()
                if not release_service.wait(8):
                    raise TimeoutError("bootstrap governance boundary was not released")

        def observe_migration_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_lock_requested.set()

        def pause_after_migration_locks(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_locks_acquired.set()
                if not release_migration.wait(8):
                    raise TimeoutError("bootstrap migration boundary was not released")

        def run_service():
            with DbSession(service) as worker:
                service_pid_holder.append(
                    worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                try:
                    result = bootstrap_emergency_custodians(
                        worker, recipient_user_ids=recipient_ids, idempotency_key=uuid4()
                    )
                    worker.commit()
                    return ("ok", result.id)
                except EmergencySecurityError as exc:
                    worker.rollback()
                    return ("denied", exc.code)

        def run_downgrade():
            try:
                _downgrade(migration)
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)

        executor = ThreadPoolExecutor(max_workers=2)
        service_result = None
        try:
            event.listen(migration, "before_cursor_execute", observe_migration_request)
            if order == "service_first":
                event.listen(service, "after_cursor_execute", pause_after_service_governance)
                service_future = executor.submit(run_service)
                assert service_governance_locked.wait(5), "bootstrap did not acquire governance"
                migration_future = executor.submit(run_downgrade)
                assert migration_lock_requested.wait(5), "downgrade did not request migration locks"
                _wait_blocked(schema_engine, migration_pid, "platform_security_governance", schema)
                release_service.set()
                service_result = service_future.result(timeout=10)
                downgrade_result = migration_future.result(timeout=15)
                assert service_result[0] == "ok"
                assert "Refusing downgrade: meaningful emergency security history exists" in (
                    downgrade_result
                )
            else:
                event.listen(migration, "after_cursor_execute", pause_after_migration_locks)
                migration_future = executor.submit(run_downgrade)
                assert migration_locks_acquired.wait(8), "downgrade did not acquire migration locks"
                service_future = executor.submit(run_service)
                deadline = time.monotonic() + 3
                blockers: list[int] = []
                while time.monotonic() < deadline:
                    if service_pid_holder:
                        with schema_engine.connect() as observer:
                            blockers = observer.execute(
                                text("SELECT pg_blocking_pids(:pid)"),
                                {"pid": service_pid_holder[0]},
                            ).scalar_one()
                        if migration_pid in blockers:
                            break
                    time.sleep(0.005)
                assert service_pid_holder and migration_pid in blockers, (
                    "bootstrap service did not show downgrade as its PostgreSQL blocker"
                )
                release_migration.set()
                assert migration_future.result(timeout=15) == "downgraded"
                service_result = service_future.result(timeout=10)
                assert service_result == ("denied", "emergency_security_unavailable")
        finally:
            release_service.set()
            release_migration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            service.rollback()
            migration.rollback()
            event.remove(migration, "before_cursor_execute", observe_migration_request)
            if order == "service_first":
                event.remove(service, "after_cursor_execute", pause_after_service_governance)
            else:
                event.remove(migration, "after_cursor_execute", pause_after_migration_locks)
            service.close()
            migration.close()

        with schema_engine.connect() as verify:
            if order == "service_first":
                assert _revision(verify) == "0019_project_tenant_integrity"
                assert (
                    verify.execute(
                        text(
                            "SELECT schema_capability FROM security_protocol_state "
                            "WHERE singleton_id=1"
                        )
                    ).scalar_one()
                    == "account_security_v4"
                )
                assert (
                    verify.execute(
                        text("SELECT count(*) FROM emergency_custodians WHERE state='active'")
                    ).scalar_one()
                    == 3
                )
                assert (
                    verify.execute(
                        text("SELECT count(*) FROM platform_security_approvals WHERE case_id=:id"),
                        {"id": service_result[1]},
                    ).scalar_one()
                    == 1
                )
            else:
                assert _revision(verify) == "0012_account_lifecycle"
                assert (
                    verify.execute(
                        text(
                            "SELECT schema_capability FROM security_protocol_state "
                            "WHERE singleton_id=1"
                        )
                    ).scalar_one()
                    == "account_security_v3"
                )
                assert (
                    verify.execute(text("SELECT to_regclass('emergency_custodians')")).scalar_one()
                    is None
                )
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_cases "
                            "WHERE operation_type='custodian_bootstrap'"
                        )
                    ).scalar_one()
                    == 0
                )
            verify.commit()
        schema_engine.dispose()


@pytest.mark.parametrize("action", ["request", "approval"])
@pytest.mark.parametrize("order", ["service_first", "downgrade_first"])
def test_custodian_change_service_serializes_with_actual_downgrade(
    test_engine, monkeypatch, action, order
):
    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        engine = create_engine(test_engine.url, connect_args={"options": f"-csearch_path={schema}"})
        authority_ids, recipients, extra = (uuid4(), uuid4()), (uuid4(), uuid4(), uuid4()), uuid4()
        all_ids = (*authority_ids, *recipients, extra)
        provider = _MigrationRaceAuthenticator(all_ids)
        provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        with DbSession(engine) as setup_session:
            now = datetime.now(UTC)
            setup_session.add_all(
                [
                    User(
                        id=uid,
                        email=f"custodian-race-{uid}@example.test",
                        password_hash="test-only-hash",
                        is_active=True,
                        email_verification_state=EmailVerificationState.VERIFIED,
                        email_verified_at=now,
                    )
                    for uid in all_ids
                ]
            )
            setup_session.flush()
            provider.recipient_identity_generations = {
                uid: get_or_create_email_identity(
                    setup_session, setup_session.get(User, uid).email
                ).generation
                for uid in (*recipients, extra)
            }
            bootstrap = bootstrap_emergency_custodians(
                setup_session, recipient_user_ids=recipients, idempotency_key=uuid4()
            )
            setup_session.commit()
            custodians = setup_session.exec(
                select(EmergencyCustodian)
                .where(EmergencyCustodian.bootstrap_case_id == bootstrap.id)
                .order_by(EmergencyCustodian.user_id)
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            requester, approver = custodians[0], custodians[1]
            requester_binding = (requester.id, requester.generation)
            approver_binding = (approver.id, approver.generation)
            case_id = None
            if action == "approval":
                pending = request_emergency_custodian_change(
                    setup_session,
                    action="grant",
                    target_user_id=extra,
                    expected_auth_version=1,
                    requester_custodian_id=requester.id,
                    requester_custodian_generation=requester.generation,
                    idempotency_key=uuid4(),
                )
                case_id = pending.id
                setup_session.commit()

        service, migration = engine.connect(), engine.connect()
        service_pid = service.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        service.commit()
        migration.commit()
        assert service_pid != migration_pid
        service_locked, migration_requested, migration_locked = Event(), Event(), Event()
        release_service, release_migration, worker_pid_ready = Event(), Event(), Event()
        worker_pid = []

        def pause_service(_conn, _cursor, statement, _params, _context, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                service_locked.set()
                if not release_service.wait(8):
                    raise TimeoutError("service governance lock was not released")

        def migration_event(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_requested.set()

        def pause_migration(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_locked.set()
                if not release_migration.wait(8):
                    raise TimeoutError("migration table locks were not released")

        def run_service():
            with DbSession(service) as worker:
                worker_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
                worker_pid_ready.set()
                try:
                    if action == "request":
                        result = request_emergency_custodian_change(
                            worker,
                            action="grant",
                            target_user_id=extra,
                            expected_auth_version=1,
                            requester_custodian_id=requester_binding[0],
                            requester_custodian_generation=requester_binding[1],
                            idempotency_key=uuid4(),
                        )
                    else:
                        result = approve_emergency_custodian_change(
                            worker,
                            case_id=case_id,
                            decision="approve",
                            approver_custodian_id=approver_binding[0],
                            approver_custodian_generation=approver_binding[1],
                        )
                    worker.commit()
                    return ("ok", result.id)
                except Exception as exc:
                    worker.rollback()
                    original = getattr(exc, "orig", exc)
                    diagnostics = getattr(original, "diag", None)
                    return (
                        "error",
                        type(exc).__name__,
                        getattr(original, "sqlstate", None),
                        getattr(diagnostics, "message_primary", str(original)),
                        getattr(diagnostics, "message_detail", None),
                        tuple(worker_pid),
                        migration_pid,
                    )

        def run_downgrade():
            try:
                _downgrade(migration)
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            event.listen(migration, "before_cursor_execute", migration_event)
            if order == "service_first":
                event.listen(service, "after_cursor_execute", pause_service)
                sf = executor.submit(run_service)
                assert service_locked.wait(5), (
                    "service did not lock governance: "
                    f"{sf.result(timeout=1) if sf.done() else 'running'}"
                )
                mf = executor.submit(run_downgrade)
                assert migration_requested.wait(5)
                _wait_for_blocker(
                    engine, migration_pid, "platform_security_governance", schema, service_pid
                )
                release_service.set()
                service_result = sf.result(timeout=10)
                downgrade_result = mf.result(timeout=15)
                assert service_result[0] == "ok"
                assert (
                    "Refusing downgrade: meaningful emergency security history exists"
                    in downgrade_result
                )
            else:
                event.listen(migration, "after_cursor_execute", pause_migration)
                mf = executor.submit(run_downgrade)
                assert migration_locked.wait(8)
                sf = executor.submit(run_service)
                assert worker_pid_ready.wait(5), (
                    "service worker did not capture its bound backend PID"
                )
                deadline = time.monotonic() + 5
                blockers = []
                while time.monotonic() < deadline:
                    with engine.connect() as observer:
                        blockers = observer.execute(
                            text("SELECT pg_blocking_pids(:pid)"), {"pid": worker_pid[0]}
                        ).scalar_one()
                    if migration_pid in blockers:
                        break
                    time.sleep(0.01)
                assert migration_pid in blockers, (
                    f"migration did not block worker {worker_pid[0]}; blockers={blockers}"
                )
                blocked_relations = _wait_for_blocked_relations(
                    engine, worker_pid[0], schema, migration_pid
                )
                assert blocked_relations
                release_migration.set()
                downgrade_result = mf.result(timeout=15)
                assert (
                    "Refusing downgrade: meaningful emergency security history exists"
                    in downgrade_result
                )
                service_result = sf.result(timeout=10)
                assert service_result[0] == "ok", service_result
        finally:
            release_service.set()
            release_migration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            service.rollback()
            migration.rollback()
            event.remove(migration, "before_cursor_execute", migration_event)
            if order == "service_first":
                event.remove(service, "after_cursor_execute", pause_service)
            else:
                event.remove(migration, "after_cursor_execute", pause_migration)
            service.close()
            migration.close()

        with engine.connect() as verify:
            assert _revision(verify) == "0019_project_tenant_integrity"
            assert (
                verify.execute(
                    text(
                        "SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1"
                    )
                ).scalar_one()
                == "account_security_v4"
            )
            if action == "request":
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_cases "
                            "WHERE id=:id AND state='pending'"
                        ),
                        {"id": service_result[1]},
                    ).scalar_one()
                    == 1
                )
            else:
                assert (
                    verify.execute(
                        text("SELECT state FROM platform_security_cases WHERE id=:id"),
                        {"id": case_id},
                    ).scalar_one()
                    == "completed"
                )
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM emergency_custodians "
                            "WHERE grant_case_id=:id AND state='active'"
                        ),
                        {"id": case_id},
                    ).scalar_one()
                    == 1
                )
            verify.commit()
        engine.dispose()


@pytest.mark.parametrize("operation", ["request", "execution"])
@pytest.mark.parametrize("order", ["service_first", "downgrade_first"])
def test_emergency_transfer_service_serializes_with_actual_downgrade(
    test_engine, monkeypatch, operation, order
):
    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        engine = create_engine(test_engine.url, connect_args={"options": f"-csearch_path={schema}"})
        authority_ids, custodians_ids = (uuid4(), uuid4()), (uuid4(), uuid4(), uuid4())
        leader_id, nominee_id = uuid4(), uuid4()
        all_ids = (*authority_ids, *custodians_ids, leader_id, nominee_id)
        provider = _MigrationRaceAuthenticator(all_ids)
        provider.bootstrap_authority_users = {1: authority_ids[0], 2: authority_ids[1]}
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        with DbSession(engine) as db:
            now = datetime.now(UTC)
            db.add_all(
                [
                    User(
                        id=uid,
                        email=f"transfer-migration-{uid}@example.test",
                        password_hash="test-only-hash",
                        is_active=True,
                        email_verification_state=EmailVerificationState.VERIFIED,
                        email_verified_at=now,
                    )
                    for uid in all_ids
                ]
            )
            db.flush()
            provider.recipient_identity_generations = {
                uid: get_or_create_email_identity(db, db.get(User, uid).email).generation
                for uid in custodians_ids
            }
            get_or_create_email_identity(db, db.get(User, nominee_id).email)
            bootstrap = bootstrap_emergency_custodians(
                db, recipient_user_ids=custodians_ids, idempotency_key=uuid4()
            )
            db.commit()
            custodians = db.exec(
                select(EmergencyCustodian).where(
                    EmergencyCustodian.bootstrap_case_id == bootstrap.id
                )
            ).all()
            provider.custodian_bindings = {
                row.user_id: (row.id, row.generation) for row in custodians
            }
            requester, approver = custodians[:2]
            project, leader_membership = create_project_with_leader(
                db, db.get(User, leader_id), ProjectCreate(name=f"migration transfer {operation}")
            )
            nominee_membership = add_project_member(
                db, leader_id, project.id, nominee_id, ProjectRole.STUDENT
            )
            task = create_task(
                db,
                leader_id,
                project.id,
                TaskCreate(title="preserve migration-race assignment", assignee_user_id=nominee_id),
            )
            designation = designate_project_successor(
                db, project_id=project.id, actor_user_id=leader_id, nominee_user_id=nominee_id
            )
            db.commit()
            accept_project_successor(
                db, project_id=project.id, actor_user_id=nominee_id, designation_id=designation.id
            )
            db.commit()
            hold = request_emergency_account_hold(
                db,
                target_user_id=leader_id,
                expected_auth_version=1,
                idempotency_key=uuid4(),
                initiator_custodian_id=requester.id,
                initiator_custodian_generation=requester.generation,
            )
            db.commit()
            review_emergency_account_hold(
                db,
                hold_id=hold.id,
                decision="approve",
                reviewer_custodian_id=approver.id,
                reviewer_custodian_generation=approver.generation,
            )
            db.commit()
            transfer_case = None
            if operation == "execution":
                transfer_case = request_emergency_leadership_transfer(
                    db,
                    project_id=project.id,
                    designation_id=designation.id,
                    requester_custodian_id=requester.id,
                    requester_custodian_generation=requester.generation,
                    idempotency_key=uuid4(),
                )
                db.commit()
            project_id, designation_id = project.id, designation.id
            leader_membership_id, nominee_membership_id, task_id = (
                leader_membership.id,
                nominee_membership.id,
                task.id,
            )
            case_id = transfer_case.id if transfer_case is not None else None
            requester_binding = (requester.id, requester.generation)
            approver_binding = (approver.id, approver.generation)

        service, migration = engine.connect(), engine.connect()
        service_pid = service.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        service.commit()
        migration.commit()
        assert service_pid != migration_pid
        service_locked, migration_requested, migration_locked = Event(), Event(), Event()
        release_service, release_migration, worker_pid_ready = Event(), Event(), Event()
        worker_pid = []

        def service_lock_boundary(_c, _cur, statement, _params, _ctx, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                service_locked.set()
                if not release_service.wait(8):
                    raise TimeoutError("transfer governance boundary was not released")

        def migration_boundary(_c, _cur, statement, _params, _ctx, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_requested.set()

        def migration_lock_boundary(_c, _cur, statement, _params, _ctx, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_locked.set()
                if not release_migration.wait(8):
                    raise TimeoutError("transfer migration boundary was not released")

        def run_service():
            with DbSession(service) as worker:
                # The raw Connection PID was captured and committed before this
                # Session. Querying it here would start an externally owned root
                # transaction before Session ownership and retain preflight
                # relation locks past savepoint rollback.
                worker_pid.append(service_pid)
                worker_pid_ready.set()
                try:
                    if operation == "request":
                        result = request_emergency_leadership_transfer(
                            worker,
                            project_id=project_id,
                            designation_id=designation_id,
                            requester_custodian_id=requester_binding[0],
                            requester_custodian_generation=requester_binding[1],
                            idempotency_key=uuid4(),
                        )
                    else:
                        result = execute_emergency_leadership_transfer(
                            worker,
                            case_id=case_id,
                            approver_custodian_id=approver_binding[0],
                            approver_custodian_generation=approver_binding[1],
                        )
                    worker.commit()
                    return ("ok", result.id, result.state)
                except Exception as exc:
                    worker.rollback()
                    original = getattr(exc, "orig", exc)
                    diagnostics = getattr(original, "diag", None)
                    return (
                        "error",
                        type(exc).__name__,
                        getattr(original, "sqlstate", None),
                        getattr(diagnostics, "message_primary", str(original)),
                        getattr(diagnostics, "message_detail", None),
                        tuple(worker_pid),
                        migration_pid,
                    )

        def run_downgrade():
            try:
                # This race covers the Phase 3 organization migration only.
                # Emergency-history refusal below 0014 is covered separately;
                # cascading through 0013 here would add a second lock protocol
                # unrelated to removal of the organization foundation.
                _downgrade(migration, "0014_protocol_activation")
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            event.listen(migration, "before_cursor_execute", migration_boundary)
            if order == "service_first":
                event.listen(service, "after_cursor_execute", service_lock_boundary)
                sf = executor.submit(run_service)
                assert service_locked.wait(5), "transfer service did not lock governance"
                mf = executor.submit(run_downgrade)
                assert migration_requested.wait(5)
                _wait_for_blocker(
                    engine, migration_pid, "platform_security_governance", schema, service_pid
                )
                release_service.set()
                service_result = sf.result(timeout=12)
                downgrade_result = mf.result(timeout=15)
                assert downgrade_result == "downgraded"
                assert service_result[0] == "ok", service_result
            else:
                event.listen(migration, "after_cursor_execute", migration_lock_boundary)
                mf = executor.submit(run_downgrade)
                assert migration_locked.wait(8)
                sf = executor.submit(run_service)
                assert worker_pid_ready.wait(5)
                deadline = time.monotonic() + 5
                blockers = []
                while time.monotonic() < deadline:
                    with engine.connect() as observer:
                        blockers = observer.execute(
                            text("SELECT pg_blocking_pids(:pid)"), {"pid": worker_pid[0]}
                        ).scalar_one()
                    if migration_pid in blockers:
                        break
                    time.sleep(0.01)
                assert migration_pid in blockers, (
                    f"migration did not block transfer worker; blockers={blockers}"
                )
                blocked_relations = _wait_for_blocked_relations(
                    engine, worker_pid[0], schema, migration_pid
                )
                assert blocked_relations
                release_migration.set()
                downgrade_result = mf.result(timeout=15)
                assert downgrade_result == "downgraded"
                service_result = sf.result(timeout=12)
                assert service_result[0] == "error", service_result
                assert service_result[2] == "42703", service_result
        finally:
            release_service.set()
            release_migration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            service.rollback()
            migration.rollback()
            event.remove(migration, "before_cursor_execute", migration_boundary)
            if order == "service_first":
                event.remove(service, "after_cursor_execute", service_lock_boundary)
            else:
                event.remove(migration, "after_cursor_execute", migration_lock_boundary)
            service.close()
            migration.close()

        with engine.connect() as verify:
            assert _revision(verify) == "0014_protocol_activation"
            assert (
                verify.execute(
                    text(
                        "SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1"
                    )
                ).scalar_one()
                == "account_security_v4"
            )
            assert (
                verify.execute(
                    text(
                        "SELECT count(*) FROM memberships WHERE project_id=:pid "
                        "AND role='leader' AND left_at IS NULL"
                    ),
                    {"pid": project_id},
                ).scalar_one()
                == 1
            )
            assert (
                verify.execute(
                    text("SELECT auth_version FROM users WHERE id=:id"), {"id": leader_id}
                ).scalar_one()
                == 2
            )
            assert (
                verify.execute(
                    text("SELECT auth_version FROM users WHERE id=:id"), {"id": nominee_id}
                ).scalar_one()
                == 1
            )
            designation_state = verify.execute(
                text("SELECT state FROM project_emergency_successor_designations WHERE id=:id"),
                {"id": designation_id},
            ).scalar_one()
            if order == "service_first" and operation == "request":
                assert service_result[2] == "pending"
                assert designation_state == "accepted"
                assert verify.execute(
                    text("SELECT left_at IS NULL FROM memberships WHERE id=:id"),
                    {"id": leader_membership_id},
                ).scalar_one()
                assert verify.execute(
                    text("SELECT left_at IS NULL FROM memberships WHERE id=:id"),
                    {"id": nominee_membership_id},
                ).scalar_one()
            elif order == "service_first":
                assert service_result[2] == "completed"
                assert designation_state == "consumed"
                assert verify.execute(
                    text("SELECT left_at IS NOT NULL FROM memberships WHERE id=:id"),
                    {"id": leader_membership_id},
                ).scalar_one()
                assert verify.execute(
                    text("SELECT left_at IS NOT NULL FROM memberships WHERE id=:id"),
                    {"id": nominee_membership_id},
                ).scalar_one()
                assert (
                    verify.execute(
                        text(
                            "SELECT user_id FROM memberships WHERE project_id=:pid "
                            "AND role='leader' AND left_at IS NULL"
                        ),
                        {"pid": project_id},
                    ).scalar_one()
                    == nominee_id
                )
            else:
                assert designation_state == "accepted"
                assert verify.execute(
                    text("SELECT left_at IS NULL FROM memberships WHERE id=:id"),
                    {"id": leader_membership_id},
                ).scalar_one()
                assert verify.execute(
                    text("SELECT left_at IS NULL FROM memberships WHERE id=:id"),
                    {"id": nominee_membership_id},
                ).scalar_one()
                assert (
                    verify.execute(
                        text("SELECT assignee_user_id FROM tasks WHERE id=:id"),
                        {"id": task_id},
                    ).scalar_one()
                    == nominee_id
                )
                if operation == "execution":
                    assert (
                        verify.execute(
                            text("SELECT state FROM platform_security_cases WHERE id=:id"),
                            {"id": case_id},
                        ).scalar_one()
                        == "pending"
                    )
                    assert (
                        verify.execute(
                            text(
                                "SELECT count(*) FROM platform_security_approvals WHERE case_id=:id"
                            ),
                            {"id": case_id},
                        ).scalar_one()
                        == 0
                    )
                else:
                    assert (
                        verify.execute(
                            text(
                                "SELECT count(*) FROM emergency_operation_snapshots "
                                "WHERE operation_type='emergency_transfer' AND project_id=:id"
                            ),
                            {"id": project_id},
                        ).scalar_one()
                        == 0
                    )
            verify.commit()
        engine.dispose()


@pytest.mark.parametrize("order", ["emergency_hold_first", "downgrade_first"])
def test_downgrade_serializes_with_emergency_hold_service(test_engine, monkeypatch, order):
    """Exercise the real hold service against Alembic's downgrade table locks."""
    from concurrent.futures import ThreadPoolExecutor

    with _isolated_schema(test_engine) as setup:
        _upgrade(setup)
        schema = setup.execute(text("SELECT current_schema()")).scalar_one()
        schema_engine = create_engine(
            test_engine.url, connect_args={"options": f"-csearch_path={schema}"}
        )
        actor_id, second_id, target_id = uuid4(), uuid4(), uuid4()
        provider = _MigrationRaceAuthenticator((actor_id, second_id, target_id))
        monkeypatch.setattr(admin_auth, "_host_authenticator", provider)
        actor_id, target_id = _prepare_hold_service_actor(schema_engine, provider)

        service_connection = schema_engine.connect()
        migration = schema_engine.connect()
        with DbSession(service_connection) as pid_session:
            service_pid = pid_session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            pid_session.commit()
        migration_pid = migration.execute(text("SELECT pg_backend_pid()")).scalar_one()
        migration.commit()
        assert service_pid != migration_pid

        service_ready = Event()
        service_governance_requested = Event()
        migration_lock_requested = Event()
        migration_locks_acquired = Event()
        release_service = Event()
        release_migration = Event()

        def pause_service_after_governance(_conn, _cursor, statement, _params, _context, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                service_ready.set()
                if not release_service.wait(8):
                    raise TimeoutError("service governance boundary was not released")

        def observe_service_governance_request(_conn, _cursor, statement, _params, _context, _many):
            if "FROM platform_security_governance" in statement and "FOR UPDATE" in statement:
                service_governance_requested.set()

        def observe_migration_request(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_lock_requested.set()

        def pause_after_migration_locks(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("LOCK TABLE platform_security_governance,"):
                migration_locks_acquired.set()
                if not release_migration.wait(8):
                    raise TimeoutError("migration lock boundary was not released")

        def run_service():
            with DbSession(service_connection) as worker:
                pid = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                assert pid == service_pid
                try:
                    hold = request_emergency_account_hold(
                        worker,
                        target_user_id=target_id,
                        expected_auth_version=1,
                        idempotency_key=uuid4(),
                    )
                    worker.commit()
                    return ("held", hold.id)
                except EmergencySecurityError as exc:
                    worker.rollback()
                    return ("denied", exc.code)

        def run_downgrade():
            try:
                _downgrade(migration)
                return "downgraded"
            except RuntimeError as exc:
                migration.rollback()
                return str(exc)

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            if order == "emergency_hold_first":
                event.listen(
                    service_connection,
                    "after_cursor_execute",
                    pause_service_after_governance,
                )
                service_future = executor.submit(run_service)
                assert service_ready.wait(5), "hold service did not acquire governance first"
                event.listen(migration, "before_cursor_execute", observe_migration_request)
                migration_future = executor.submit(run_downgrade)
                assert migration_lock_requested.wait(5), "downgrade did not request migration locks"
                _wait_for_blocker(
                    schema_engine,
                    migration_pid,
                    "platform_security_governance",
                    schema,
                    service_pid,
                )
                release_service.set()
                service_result = service_future.result(timeout=12)
                assert service_result[0] == "held"
                migration_result = migration_future.result(timeout=15)
                assert "Refusing downgrade: meaningful emergency security history exists" in (
                    migration_result
                )
                expected_revision, expected_capability = (
                    "0019_project_tenant_integrity",
                    "account_security_v4",
                )
                expected_holds = 1
            else:
                event.listen(migration, "before_cursor_execute", observe_migration_request)
                event.listen(migration, "after_cursor_execute", pause_after_migration_locks)
                migration_future = executor.submit(run_downgrade)
                assert migration_locks_acquired.wait(8), "downgrade did not acquire migration locks"
                event.listen(
                    service_connection,
                    "before_cursor_execute",
                    observe_service_governance_request,
                )
                service_future = executor.submit(run_service)
                assert service_governance_requested.wait(5), (
                    "hold service did not request governance"
                )
                _wait_for_blocker(
                    schema_engine,
                    service_pid,
                    "platform_security_governance",
                    schema,
                    migration_pid,
                )
                release_migration.set()
                migration_result = migration_future.result(timeout=15)
                assert migration_result == "downgraded"
                service_result = service_future.result(timeout=12)
                assert service_result == ("denied", "emergency_security_unavailable")
                expected_revision, expected_capability = (
                    "0012_account_lifecycle",
                    "account_security_v3",
                )
                expected_holds = 0
        finally:
            release_service.set()
            release_migration.set()
            executor.shutdown(wait=True, cancel_futures=True)
            service_connection.rollback()
            migration.rollback()
            event.remove(migration, "before_cursor_execute", observe_migration_request)
            if order == "emergency_hold_first":
                event.remove(
                    service_connection,
                    "after_cursor_execute",
                    pause_service_after_governance,
                )
            else:
                event.remove(
                    service_connection,
                    "before_cursor_execute",
                    observe_service_governance_request,
                )
                event.remove(migration, "after_cursor_execute", pause_after_migration_locks)
            service_connection.close()
            migration.close()

        with schema_engine.connect() as verify:
            assert _revision(verify) == expected_revision
            assert (
                verify.execute(
                    text(
                        "SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1"
                    )
                ).scalar_one()
                == expected_capability
            )
            if expected_holds:
                assert (
                    verify.execute(
                        text("SELECT count(*) FROM account_security_holds WHERE user_id=:id"),
                        {"id": target_id},
                    ).scalar_one()
                    == 1
                )
                assert (
                    verify.execute(
                        text("SELECT auth_version FROM users WHERE id=:id"), {"id": target_id}
                    ).scalar_one()
                    == 2
                )
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_cases "
                            "WHERE operation_type='account_hold'"
                        )
                    ).scalar_one()
                    == 1
                )
            else:
                assert (
                    verify.execute(
                        text("SELECT auth_version FROM users WHERE id=:id"), {"id": target_id}
                    ).scalar_one()
                    == 1
                )
                assert (
                    verify.execute(
                        text(
                            "SELECT count(*) FROM platform_security_cases "
                            "WHERE operation_type='account_hold'"
                        )
                    ).scalar_one()
                    == 0
                )
            verify.commit()
        schema_engine.dispose()


def test_emergency_downgrade_refuses_meaningful_history_and_preserves_v4(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        user_id, project_id = uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,created_at) VALUES (:id,:email,'hash',true,1,1,'pending_claim',now())"  # noqa: E501
            ),
            {"id": user_id, "email": f"emergency-downgrade-{user_id}@example.edu"},
        )
        connection.execute(
            text(
                "INSERT INTO projects (id,name,description,created_by_user_id,created_at,archived_at) "  # noqa: E501
                "VALUES (:id,'test','',:user,now(),now())"
            ),
            {"id": project_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO project_security_events "
                "(id,project_id,actor_user_id,event_type,occurred_at,correlation_id,metadata) "
                "VALUES (:id,:project,:user,'successor_designated',now(),:correlation,'{}'::jsonb)"
            ),
            {"id": uuid4(), "project": project_id, "user": user_id, "correlation": uuid4()},
        )
        connection.commit()
        with pytest.raises(RuntimeError, match="meaningful emergency security history"):
            _downgrade(connection)
        connection.rollback()
        assert _revision(connection) == "0019_project_tenant_integrity"
        assert (
            connection.execute(
                text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1")
            ).scalar_one()
            == "account_security_v4"
        )
        assert (
            connection.execute(
                text("SELECT count(*) FROM projects WHERE id=:id"), {"id": project_id}
            ).scalar_one()
            == 1
        )


def test_restoration_schema_separates_hold_case_from_restoration_case(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        columns = {
            row["name"]
            for row in inspect(connection).get_columns("emergency_restoration_challenges")
        }
        assert {"hold_case_id", "case_id"} <= columns
        foreign_keys = {
            row["name"]: row
            for row in inspect(connection).get_foreign_keys("emergency_restoration_challenges")
        }
        hold_fk = foreign_keys["fk_emergency_challenge_exact_hold_binding"]
        assert hold_fk["constrained_columns"] == [
            "hold_id",
            "target_user_id",
            "hold_case_id",
            "expected_auth_version",
            "hold_generation",
        ]
        assert hold_fk["referred_columns"] == [
            "id",
            "user_id",
            "hold_case_id",
            "held_auth_version",
            "hold_generation",
        ]
        state_constraint = connection.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid='platform_security_cases'::regclass "
                "AND conname='ck_platform_security_cases_state'"
            )
        ).scalar_one()
        assert "approved" in state_constraint
        approved_only = connection.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid='platform_security_cases'::regclass "
                "AND conname='ck_platform_security_cases_approved_restoration_only'"
            )
        ).scalar_one()
        assert "account_restoration" in approved_only
        guard = connection.execute(
            text("SELECT pg_get_functiondef('guard_platform_security_case_update()'::regprocedure)")
        ).scalar_one()
        assert "OLD.state='approved' AND NEW.state='completed'" in guard


def test_empty_emergency_downgrade_preserves_v3_and_existing_rows(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection)
        user_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,created_at) VALUES (:id,:email,'hash',true,1,1,'pending_claim',now())"  # noqa: E501
            ),
            {"id": user_id, "email": f"emergency-preserved-{user_id}@example.edu"},
        )
        connection.commit()
        _downgrade(connection)
        assert _revision(connection) == "0012_account_lifecycle"
        assert connection.execute(
            text("SELECT schema_capability,state FROM security_protocol_state WHERE singleton_id=1")
        ).one() == ("account_security_v3", "prepared")
        assert (
            connection.execute(
                text("SELECT count(*) FROM users WHERE id=:id"), {"id": user_id}
            ).scalar_one()
            == 1
        )
        assert (
            connection.execute(text("SELECT to_regclass('account_security_holds')")).scalar_one()
            is None
        )
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM pg_constraint WHERE conrelid="
                    "'platform_security_events'::regclass AND conname="
                    "'ck_platform_security_events_approver_identity_consistent'"
                )
            ).scalar_one()
            == 1
        )
