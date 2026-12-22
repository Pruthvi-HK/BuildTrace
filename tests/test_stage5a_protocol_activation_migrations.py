from contextlib import contextmanager
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from alembic import command


@contextmanager
def _isolated_schema(engine):
    schema = f"stage5a_activation_{uuid4().hex}"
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
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            connection.exec_driver_sql("RESET lock_timeout")
            connection.exec_driver_sql("RESET statement_timeout")
            connection.commit()
        finally:
            connection.close()


def _config(connection):
    config = Config("alembic.ini")
    config.attributes["connection"] = connection
    return config


def _upgrade(connection, revision="head"):
    command.upgrade(_config(connection), revision)
    connection.commit()


def _downgrade(connection, revision="0013_emergency_security"):
    command.downgrade(_config(connection), revision)
    connection.commit()


def test_protocol_activation_migration_protection_and_empty_downgrade(test_engine):
    with _isolated_schema(test_engine) as connection:
        _upgrade(connection, "0013_emergency_security")
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0013_emergency_security"
        )
        _upgrade(connection, "0014_protocol_activation")
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0014_protocol_activation"
        )
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_schema=current_schema() AND table_name='security_protocol_state' "
                    "AND column_name='activation_attestation_id'"
                )
            ).scalar_one()
            == 1
        )
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM pg_trigger WHERE tgname IN "
                    "('trg_security_protocol_activation', "
                    "'trg_security_protocol_activation_no_truncate') "
                    "AND NOT tgisinternal "
                    "AND tgrelid = 'security_protocol_state'::regclass"
                )
            ).scalar_one()
            == 2
        )
        _downgrade(connection)
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0013_emergency_security"
        )
        assert (
            connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_schema=current_schema() AND table_name='security_protocol_state' "
                    "AND column_name='activation_attestation_id'"
                )
            ).scalar_one()
            == 0
        )
        _upgrade(connection)


def test_restricted_activation_roles_reject_ordinary_sql_and_bare_executor_transition(
    test_engine, protocol_activation_role_engines
):
    ordinary = protocol_activation_role_engines["ordinary"]
    executor = protocol_activation_role_engines["executor"]
    attestor = protocol_activation_role_engines["attestor"]
    with ordinary.connect() as connection:
        identity = connection.execute(
            text(
                "SELECT current_user, rolsuper, "
                "pg_has_role(session_user, 'buildtrace_protocol_activation_executor', 'member') "
                "FROM pg_roles WHERE rolname=current_user"
            )
        ).one()
        assert identity[1:] == (False, False)
        with pytest.raises(DBAPIError):
            connection.execute(
                text("UPDATE security_protocol_state SET state='active' WHERE singleton_id=1")
            )
        connection.rollback()
        with pytest.raises(DBAPIError):
            connection.execute(
                text(
                    "INSERT INTO protocol_activation_attestations "
                    "(attestation_id,case_id,deployment_id,attestor_id,schema_revision,"
                    "schema_capability,protocol_version,issued_at,valid_until,prerequisites,"
                    "assertion_digest) VALUES (:id,:id,:deployment,:id,"
                    "'0014_protocol_activation','account_security_v4',1,"
                    "clock_timestamp(),clock_timestamp()+interval '1 second',"
                    "ARRAY['trusted_administrative_authentication'],decode(repeat('00',32),'hex'))"
                ),
                {"id": uuid4(), "deployment": uuid4()},
            )
        connection.rollback()
        with pytest.raises(DBAPIError):
            connection.exec_driver_sql("SET ROLE buildtrace_protocol_activation_executor")
        connection.rollback()
        with pytest.raises(DBAPIError):
            connection.execute(
                text(
                    "INSERT INTO platform_security_events "
                    "(id,event_type,actor_kind,correlation_id,metadata,occurred_at) "
                    "VALUES (:id,'platform.protocol.activated','operator',:id,'{}',"
                    "clock_timestamp())"
                ),
                {"id": uuid4()},
            )
        connection.rollback()

    with executor.connect() as connection:
        identity = connection.execute(
            text(
                "SELECT current_user, rolsuper, "
                "pg_has_role(session_user, 'buildtrace_protocol_activation_executor', 'member') "
                "FROM pg_roles WHERE rolname=current_user"
            )
        ).one()
        assert identity[1:] == (False, True)
        with pytest.raises(DBAPIError, match="governed provenance"):
            connection.execute(
                text(
                    "UPDATE security_protocol_state SET state='active', "
                    "activation_case_id=:case_id, activation_attestation_id=:attestation_id "
                    "WHERE singleton_id=1"
                ),
                {"case_id": uuid4(), "attestation_id": uuid4()},
            )
        connection.rollback()
        with pytest.raises(DBAPIError):
            connection.execute(
                text(
                    "INSERT INTO protocol_activation_attestations "
                    "(attestation_id,case_id,deployment_id,attestor_id,schema_revision,"
                    "schema_capability,protocol_version,issued_at,valid_until,prerequisites,"
                    "assertion_digest) VALUES (:id,:id,:deployment,:id,"
                    "'0014_protocol_activation','account_security_v4',1,"
                    "clock_timestamp(),clock_timestamp()+interval '1 second',ARRAY[]::text[],"
                    "decode(repeat('00',32),'hex'))"
                ),
                {"id": uuid4(), "deployment": uuid4()},
            )
        connection.rollback()

    with attestor.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                text("UPDATE security_protocol_state SET state='active' WHERE singleton_id=1")
            )
        connection.rollback()
