"""Read-only startup gate for the PostgreSQL API identity."""

from sqlalchemy import text
from sqlmodel import Session

_RUNTIME_BOUNDARY = text("""
SELECT
    NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
    AND session_user = current_user
    AND current_schema() = 'public'
    AND NOT has_database_privilege(current_user, current_database(), 'CREATE')
    AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
    AND NOT EXISTS (
        SELECT 1 FROM pg_roles AS restricted
        WHERE restricted.rolname IN (
            'buildtrace_protocol_activation_owner',
            'buildtrace_protocol_activation_executor',
            'buildtrace_protocol_readiness_attestor'
        ) AND pg_has_role(current_user, restricted.oid, 'MEMBER')
    )
    AND NOT EXISTS (
        SELECT 1 FROM pg_class AS objects
        WHERE objects.relnamespace = 'public'::regnamespace
          AND pg_has_role(current_user, objects.relowner, 'MEMBER')
    )
    AND NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('security_protocol_state'),
            ('protocol_activation_deployment'),
            ('protocol_activation_attestations'),
            ('platform_security_events'),
            ('account_security_events'),
            ('organization_audit_events')
        ) AS protected(table_name)
        WHERE to_regclass('public.' || protected.table_name) IS NULL
           OR has_any_column_privilege(
               current_user, to_regclass('public.' || protected.table_name), 'UPDATE'
           )
           OR has_table_privilege(
               current_user, to_regclass('public.' || protected.table_name), 'DELETE,TRUNCATE'
           )
    )
    AND NOT has_any_column_privilege(
        current_user, 'public.protocol_activation_attestations', 'INSERT'
    )
    AND NOT has_any_column_privilege(
        current_user, 'public.protocol_activation_deployment', 'INSERT'
    )
    AND NOT has_any_column_privilege(current_user, 'public.security_protocol_state', 'INSERT')
    AND has_any_column_privilege(current_user, 'public.platform_security_events', 'INSERT')
        = :restoration_audit_writer
    AND NOT has_function_privilege(
        current_user, 'public.lock_activation_accounts(uuid[])', 'EXECUTE'
    )
FROM pg_roles AS r
WHERE r.rolname = current_user
""")


def validate_runtime_database_role(session: Session) -> None:
    if (
        session.execute(_RUNTIME_BOUNDARY, {"restoration_audit_writer": False}).scalar_one_or_none()
        is not True
    ):
        raise RuntimeError("Production database runtime privileges are unsafe")


def validate_restoration_redemption_role(session: Session) -> None:
    trusted = session.execute(
        _RUNTIME_BOUNDARY, {"restoration_audit_writer": True}
    ).scalar_one_or_none()
    scoped = session.execute(
        text("""
        SELECT row_security_active('public.security_email_outbox')
            AND has_column_privilege(current_user, 'public.account_recovery_tokens',
                                     'consumed_at', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'public.security_email_outbox',
                                         'ciphertext', 'SELECT')
    """)
    ).scalar_one()
    if trusted is not True or scoped is not True:
        raise RuntimeError("Restoration redemption database privileges are unsafe")
