from contextlib import contextmanager
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text

from alembic import command


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_organization_{uuid4().hex}"
    connection = engine.connect()
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.commit()
    try:
        connection.exec_driver_sql(f'SET search_path TO "{schema}"')
        connection.commit()
        yield connection, schema
    finally:
        try:
            connection.rollback()
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql("RESET lock_timeout")
            connection.exec_driver_sql("RESET statement_timeout")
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


def _downgrade(connection, revision="0014_protocol_activation"):
    command.downgrade(_config(connection), revision)
    connection.commit()


def test_0016_0017_0018_upgrade_and_empty_downgrade_preserve_prepared_protocol(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection)
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0019_project_tenant_integrity"
        )
        assert (
            connection.execute(
                text("SELECT schema_capability FROM security_protocol_state WHERE singleton_id=1")
            ).scalar_one()
            == "account_security_v4"
        )
        assert (
            connection.execute(
                text("SELECT state FROM security_protocol_state WHERE singleton_id=1")
            ).scalar_one()
            == "prepared"
        )
        assert (
            connection.execute(
                text(
                    "SELECT activation_attestation_id "
                    "FROM security_protocol_state WHERE singleton_id=1"
                )
            ).scalar_one()
            is None
        )
        _downgrade(connection, "0015_organization_foundation")
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0015_organization_foundation"
        )
        assert connection.execute(text("SELECT to_regclass('departments')")).scalar_one() is None


def test_0019_project_tenant_schema_upgrade_and_empty_downgrade(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection)
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0019_project_tenant_integrity"
        )
        columns = set(
            connection.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema=current_schema() AND table_name='memberships'"
                )
            ).scalars()
        )
        assert {
            "organization_id",
            "organization_membership_id",
            "organization_authorization_generation",
        } <= columns
        assert connection.execute(
            text("SELECT to_regclass('organization_lifecycle_operations')")
        ).scalar_one() == "organization_lifecycle_operations"
        assert connection.execute(
            text(
                "SELECT count(*) FROM pg_trigger "
                "JOIN pg_class ON pg_class.oid = tgrelid "
                "JOIN pg_namespace ON pg_namespace.oid = pg_class.relnamespace "
                "WHERE nspname = current_schema() AND tgname IN "
                "('trg_project_division_association', 'trg_team_project_association', "
                "'trg_project_membership_tenant_generation') AND NOT tgisinternal"
            )
        ).scalar_one() == 3
        # Autogenerate compares with the current application metadata, at head.
        _upgrade(connection, "head")
        command.check(_config(connection))
        _downgrade(connection, "0018_invitation_integrity")
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0018_invitation_integrity"
        )
        assert connection.execute(
            text("SELECT to_regclass('organization_lifecycle_operations')")
        ).scalar_one() is None


def test_0019_downgrade_refuses_persistent_cleanup_history(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection)
        user_id, organization_id, membership_id, episode_id = (
            uuid4(),
            uuid4(),
            uuid4(),
            uuid4(),
        )
        connection.execute(
            text(
                "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
                "email_verification_state,email_verified_at,created_at) "
                "VALUES (:id,:email,'hash',true,1,1,'verified',clock_timestamp(),clock_timestamp())"
            ),
            {"id": user_id, "email": f"phase6-migration-{user_id}@example.test"},
        )
        connection.execute(
            text(
                "INSERT INTO organizations "
                "(id,organization_type,name,state,created_at,updated_at) "
                "VALUES (:id,'academic','Phase 6 test','active', "
                "clock_timestamp(),clock_timestamp())"
            ),
            {"id": organization_id},
        )
        connection.execute(
            text(
                "INSERT INTO organization_memberships "
                "(id,organization_id,user_id,authorization_generation,created_at,updated_at) "
                "VALUES (:id,:org,:user,1,clock_timestamp(),clock_timestamp())"
            ),
            {"id": membership_id, "org": organization_id, "user": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO organization_membership_episodes "
                "(id,organization_id,membership_id,user_id,generation,role,state,created_at,"
                "updated_at) "
                "VALUES (:id,:org,:membership,:user,1,'owner','active', "
                "clock_timestamp(),clock_timestamp())"
            ),
            {
                "id": episode_id,
                "org": organization_id,
                "membership": membership_id,
                "user": user_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO organization_lifecycle_operations "
                "(id,organization_id,organization_membership_id,target_generation,state,"
                "available_at,created_at,updated_at) VALUES "
                "(:id,:org,:membership,1,'pending',statement_timestamp(),"
                "statement_timestamp(),statement_timestamp())"
            ),
            {"id": uuid4(), "org": organization_id, "membership": membership_id},
        )
        connection.commit()
        with pytest.raises(RuntimeError, match="meaningful project tenant history"):
            _downgrade(connection, "0018_invitation_integrity")
        connection.rollback()
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0019_project_tenant_integrity"
        )
        assert connection.execute(
            text("SELECT count(*) FROM organization_lifecycle_operations")
        ).scalar_one() == 1


def _seed_legacy_project(connection):
    user_id, project_id, membership_id = uuid4(), uuid4(), uuid4()
    connection.execute(
        text(
            "INSERT INTO users (id,email,password_hash,is_active,auth_version,membership_epoch,"
            "email_verification_state,email_verified_at,created_at) VALUES (:id,:email,'hash',"
            "true,1,7,'verified',clock_timestamp(),clock_timestamp())"
        ),
        {"id": user_id, "email": f"legacy-project-{user_id}@example.test"},
    )
    connection.execute(
        text(
            "INSERT INTO projects (id,name,description,created_by_user_id,created_at,archived_at) "
            "VALUES (:id,'Legacy independent project','',:user,clock_timestamp(),NULL)"
        ),
        {"id": project_id, "user": user_id},
    )
    connection.execute(
        text(
            "INSERT INTO memberships (id,project_id,user_id,role,user_membership_epoch,joined_at,"
            "left_at) VALUES (:id,:project,:user,'leader',7,clock_timestamp(),NULL)"
        ),
        {"id": membership_id, "project": project_id, "user": user_id},
    )
    connection.commit()
    return user_id, project_id, membership_id


def test_0015_upgrade_preserves_existing_projects_memberships_and_security_state(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0014_protocol_activation")
        user_id, project_id, membership_id = _seed_legacy_project(connection)
        protocol_before = connection.execute(
            text(
                "SELECT protocol_version,schema_capability,state,activation_case_id,"
                "activation_attestation_id FROM security_protocol_state WHERE singleton_id=1"
            )
        ).one()

        _upgrade(connection, "0015_organization_foundation")
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0015_organization_foundation"
        )
        project = connection.execute(
            text(
                "SELECT organization_id,project_type,created_by_user_id FROM projects WHERE id=:id"
            ),
            {"id": project_id},
        ).one()
        assert project == (None, "academic", user_id)
        assert (
            connection.execute(
                text("SELECT user_membership_epoch FROM memberships WHERE id=:id"),
                {"id": membership_id},
            ).scalar_one()
            == 7
        )
        assert (
            connection.execute(
                text(
                    "SELECT protocol_version,schema_capability,state,activation_case_id,"
                    "activation_attestation_id FROM security_protocol_state WHERE singleton_id=1"
                )
            ).one()
            == protocol_before
        )
        definition = connection.execute(
            text(
                "SELECT pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n "
                "ON n.oid=p.pronamespace WHERE n.nspname=current_schema() "
                "AND p.proname='guard_security_protocol_activation'"
            )
        ).scalar_one()
        assert "0015_organization_foundation" in definition
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM pg_constraint WHERE conrelid='projects'::regclass "
                    "AND conname='fk_projects_organization'"
                )
            ).scalar_one()
            == 1
        )


def test_0015_empty_prepared_schema_can_downgrade_without_security_state_changes(test_engine):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0014_protocol_activation")
        protocol_before = connection.execute(
            text(
                "SELECT protocol_version,schema_capability,state,activation_case_id,"
                "activation_attestation_id FROM security_protocol_state WHERE singleton_id=1"
            )
        ).one()
        _upgrade(connection, "0015_organization_foundation")
        _downgrade(connection)
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0014_protocol_activation"
        )
        assert connection.execute(text("SELECT to_regclass('organizations')")).scalar_one() is None
        assert (
            connection.execute(
                text(
                    "SELECT protocol_version,schema_capability,state,activation_case_id,"
                    "activation_attestation_id FROM security_protocol_state WHERE singleton_id=1"
                )
            ).one()
            == protocol_before
        )
        definition = connection.execute(
            text(
                "SELECT pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n "
                "ON n.oid=p.pronamespace WHERE n.nspname=current_schema() "
                "AND p.proname='guard_security_protocol_activation'"
            )
        ).scalar_one()
        assert "version_num = '0014_protocol_activation'" in definition
        assert "0015_organization_foundation" not in definition


@pytest.mark.parametrize("history", ["organization", "membership", "audit", "project_type"])
def test_0015_downgrade_refuses_meaningful_organization_history(test_engine, history):
    with _isolated_schema(test_engine) as (connection, _schema):
        _upgrade(connection, "0014_protocol_activation")
        user_id, project_id, _membership_id = _seed_legacy_project(connection)
        _upgrade(connection, "0015_organization_foundation")
        organization_id = uuid4()
        if history == "project_type":
            connection.execute(
                text("UPDATE projects SET project_type='corporate' WHERE id=:id"),
                {"id": project_id},
            )
        else:
            connection.execute(
                text(
                    "INSERT INTO organizations (id,organization_type,name,state,created_at,"
                    "updated_at,archived_at) VALUES (:id,'academic','Archived organization',"
                    "'archived',clock_timestamp(),clock_timestamp(),clock_timestamp())"
                ),
                {"id": organization_id},
            )
            if history in {"membership", "audit"}:
                membership_id, episode_id = uuid4(), uuid4()
                connection.execute(
                    text(
                        "INSERT INTO organization_memberships (id,organization_id,user_id,"
                        "authorization_generation,created_at,updated_at) VALUES (:id,:org,:user,"
                        "1,clock_timestamp(),clock_timestamp())"
                    ),
                    {"id": membership_id, "org": organization_id, "user": user_id},
                )
                connection.execute(
                    text(
                        "INSERT INTO organization_membership_episodes (id,organization_id,"
                        "membership_id,user_id,generation,role,state,created_at,updated_at,"
                        "offboarded_at) VALUES (:id,:org,:membership,:user,1,'member','offboarded',"
                        "clock_timestamp(),clock_timestamp(),clock_timestamp())"
                    ),
                    {
                        "id": episode_id,
                        "org": organization_id,
                        "membership": membership_id,
                        "user": user_id,
                    },
                )
                if history == "audit":
                    connection.execute(
                        text(
                            "INSERT INTO organization_audit_events (id,organization_id,actor_kind,"
                            "event_type,correlation_id,metadata) VALUES (:id,:org,'system',"
                            "'organization.created',:id,jsonb_build_object('organization_type',"
                            "'academic'))"
                        ),
                        {"id": uuid4(), "org": organization_id},
                    )
        connection.commit()

        with pytest.raises(RuntimeError, match="meaningful tenant history"):
            _downgrade(connection)
        connection.rollback()
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0015_organization_foundation"
        )
        assert connection.execute(
            text("SELECT count(*) FROM organizations WHERE id=:id"), {"id": organization_id}
        ).scalar_one() == (0 if history == "project_type" else 1)
        assert (
            connection.execute(
                text("SELECT count(*) FROM projects WHERE id=:id"), {"id": project_id}
            ).scalar_one()
            == 1
        )
