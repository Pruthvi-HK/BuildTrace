"""Bounded, synthetic, TLS container staging exercise for Linux Docker."""

import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.stage95_lab import local_docker
from tests.stage96_recovery import recover

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "buildtrace.example"
DB_IMAGE = "postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
BACKEND = os.getenv("BUILDTRACE_STAGING_BACKEND_IMAGE", "buildtrace-stage96-backend:local")
FRONTEND = os.getenv("BUILDTRACE_STAGING_FRONTEND_IMAGE", "buildtrace-stage96-frontend:local")
SYNTHETIC_PASSWORD = "BuildTrace-stage96-only-acceptance-2026!"


def call(*args, data=None, timeout=90):
    result = subprocess.run(args, input=data, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Child diagnostics may include connection strings. Never dump them wholesale.
        category = re.search(
            r"BuildTrace (?:deployment command|fixture) failed \(([A-Za-z0-9_ ]+)\)",
            result.stderr,
        )
        detail = category.group(1) if category else "no sanitized service diagnostic"
        for diagnostic in (
            "Address already in use",
            "address already in use",
            "port is already allocated",
            "Pool overlaps",
            "Mounts denied",
            "endpoint with name",
            "invalid mount config",
        ):
            if diagnostic in result.stderr:
                detail = diagnostic
                break
        raise RuntimeError(f"{args[0]} operation failed (exit {result.returncode}, {detail})")
    return result.stdout.strip()


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def issue_certificates(root, *, frontend_host=None):
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def builder(host, key, issuer):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer or name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=2))
            .not_valid_after(now + timedelta(hours=2))
        )

    ca = (
        builder("BuildTrace synthetic staging", ca_key, None)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (root / "database-ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for label, host in (("ingress", DOMAIN), ("postgres", "database")):
        names = [x509.DNSName(host)]
        if label == "ingress" and frontend_host:
            names.append(x509.DNSName(frontend_host))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf = (
            builder(host, key, ca.subject)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        (root / f"{label}.crt").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        (root / f"{label}.key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


def request(https, number, ca, path, *, method="GET", body=None, headers=None):
    options = {"timeout": 6}
    if https:
        options["context"] = ssl.create_default_context(cafile=str(ca))
    cls = http.client.HTTPSConnection if https else http.client.HTTPConnection
    connection = cls(DOMAIN, number, **options)
    connection._create_connection = lambda _target, timeout, _source: socket.create_connection(
        ("127.0.0.1", number), timeout
    )
    try:
        connection.request(method, path, body=body, headers={"Host": DOMAIN, **(headers or {})})
        response = connection.getresponse()
        headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, headers, response.read()
    finally:
        connection.close()


def wait_for(check, seconds=60):
    stop = time.monotonic() + seconds
    failure = None
    while time.monotonic() < stop:
        try:
            if check():
                return
        except (RuntimeError, OSError, http.client.HTTPException) as error:
            failure = type(error).__name__
        time.sleep(1)
    raise RuntimeError(f"Isolated staging service did not converge (last error: {failure})")


def run_lab(root, project, *, probe=None, demonstration=False):
    if demonstration and (probe is None or not project.startswith("buildtrace-stage97c-")):
        raise ValueError("A dedicated demonstration lab project is required")
    database_name = "buildtrace_demonstration" if demonstration else "stage96"
    issue_certificates(root, frontend_host=probe.frontend_host if demonstration else None)
    https_port, http_port = port(), port()
    ca = root / "database-ca.pem"
    runtime = root / "runtime"
    runtime.mkdir()
    role_passwords = {role: secrets.token_hex(24) for role in ("migration", "api", "notification")}
    app_keys = {
        name: secrets.token_hex(32)
        for name in (
            "JWT_SECRET",
            "ACCOUNT_IDENTITY_HMAC_KEY",
            "ACCOUNT_RATE_LIMIT_HMAC_KEY",
            "ACCOUNT_OUTBOX_AEAD_KEY",
        )
    }
    (root / "postgres-password").write_text(secrets.token_hex(24), encoding="utf-8")
    for role, password in role_passwords.items():
        url = (
            f"postgresql+psycopg://stage_{role}:{password}@database/{database_name}"
            "?sslmode=verify-full&sslrootcert=/run/secrets/database-ca.pem"
        )
        values = {"DATABASE_URL": url}
        if role != "migration":
            values.update(app_keys)
        (root / f"{role}.json").write_text(json.dumps(values), encoding="utf-8")
    (runtime / "common.env").write_text(
        "APP_ENVIRONMENT=production\nFRONTEND_ORIGIN=https://buildtrace.example\n"
        "EVIDENCE_STORAGE_ROOT=/srv/evidence\nEVIDENCE_SCANNER_MODE=configured\n"
        "EVIDENCE_SCANNER_SOCKET=/run/scanner/clamd.sock\n"
        "GITHUB_INTEGRATION_ENABLED=false\nGITHUB_WEBHOOK_ENABLED=false\n",
        encoding="utf-8",
    )
    (runtime / "api.env").touch()
    (runtime / "notification.env").write_text(
        "BUILDTRACE_WORKER_LOGIN=stage_notification\n", encoding="utf-8"
    )
    (runtime / "migration.env").write_text(
        f"BUILDTRACE_MIGRATION_LOGIN=stage_migration\nBUILDTRACE_MIGRATION_DATABASE={database_name}\n",
        encoding="utf-8",
    )
    for name in (
        "account-delivery",
        "invitation-delivery",
        "account-cleanup",
        "organization-cleanup",
        "evidence-recovery",
        "reminders",
        "github-sync",
        "github-webhook",
    ):
        (runtime / f"{name}.env").touch()
    ingress = root / "nginx.conf"
    ingress.write_text(
        (ROOT / "deploy/nginx/ingress.conf")
        .read_text(encoding="utf-8")
        .replace(
            "https://buildtrace.example$request_uri", f"https://{DOMAIN}:{https_port}$request_uri"
        )
        .replace("(:443)?", f"(:{https_port})?"),
        encoding="utf-8",
    )
    volume = f"{project}-evidence"
    config = root / "compose.env"
    config.write_text(
        f"BACKEND_IMAGE={BACKEND}\nFRONTEND_IMAGE={FRONTEND}\n"
        f"RUNTIME_CONFIG_DIR={runtime.as_posix()}\nSECRET_DIR={root.as_posix()}\n"
        f"INGRESS_CONFIG={ingress.as_posix()}\nSCANNER_SOCKET_DIR={root.as_posix()}\n"
        f"EVIDENCE_VOLUME={volume}\nHTTP_PORT={http_port}\nHTTPS_PORT={https_port}\n",
        encoding="utf-8",
    )
    override = root / "staging.json"
    services = staging_services(root)
    if demonstration:
        services["services"]["database"]["environment"]["POSTGRES_DB"] = database_name
        probe.prepare(root, services)
    if probe is not None:
        probe.configure(services)
    override.write_text(json.dumps(services), encoding="utf-8")
    prefix = (
        "docker",
        "compose",
        "--project-name",
        project,
        "--env-file",
        str(config),
        "-f",
        str(ROOT / "deploy/compose.yaml"),
        "-f",
        str(override),
    )

    def compose(*arguments, **options):
        try:
            return call(*prefix, *arguments, **options)
        except RuntimeError as error:
            raise RuntimeError(f"Isolated Compose {arguments[0]}: {error}") from None

    compose("config", "--quiet")
    volume_id = call(
        "docker", "volume", "create", "--label", f"com.buildtrace.stage96={project}", volume
    )
    assert volume_id == volume
    restore_volume = f"{volume}-restore"
    try:
        dependencies = ["database"] if demonstration else ["database", "scanner"]
        compose("up", "-d", "--no-deps", *dependencies)
        wait_for(lambda: compose("exec", "-T", "database", "pg_isready", "-h", "127.0.0.1"))
        provision(compose, role_passwords, database_name=database_name)
        verify_roles(compose)
        print("Staging schema and restricted grants verified.", flush=True)
        if demonstration:
            probe.seed(compose)
            probe.run(compose, https_port, ca)
            return
        call(
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "--mount",
            f"type=volume,src={volume},dst=/srv/evidence",
            "--entrypoint",
            "sh",
            BACKEND,
            "-ec",
            "chown 10001:10001 /srv/evidence",
        )
        compose(
            "run",
            "-T",
            "--rm",
            "--no-deps",
            "--volume",
            f"{volume}:/srv/evidence",
            "--entrypoint",
            "python",
            "migrate",
            "-",
            data="""
import os
from deploy.container import load_secrets
load_secrets()
os.environ.update(APP_ENVIRONMENT="test", JWT_SECRET="synthetic-storage-admin")
from backend.app.evidence_storage_admin import initialize_evidence_storage
initialize_evidence_storage("/srv/evidence")
from datetime import UTC, datetime
from sqlmodel import Session
from backend.app.db import engine
from backend.app.models import EmailVerificationState, User
from backend.app.security import hash_password
with Session(engine) as session:
    for label in ("owner", "outsider", "student"):
        session.add(User(
            email=f"{label}@example.edu",
            password_hash=hash_password("BuildTrace-stage96-only-acceptance-2026!"),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        ))
    session.commit()
""",
        )
        print("Staging evidence volume and synthetic users initialized.", flush=True)
        if probe is not None:
            probe.run(compose, https_port, ca)
            return
        compose("up", "-d", "--no-deps", "api", "ingress", "frontend", "notification")
        if os.environ.get("BUILDTRACE_STAGING_RECOVERY_ONLY") == "1":

            def get(path, **options):
                return request(True, https_port, ca, path, **options)

            wait_for(lambda: get("/health")[0] == 200)
            proof = workflow(get, compose, recovery_only=True)
        else:
            proof = smoke(compose, https_port, http_port, ca)
        browser_smoke(root, https_port)
        if os.environ.get("BUILDTRACE_STAGING_SMOKE_ONLY") == "1":
            return
        assert (
            call(
                "docker",
                "volume",
                "create",
                "--label",
                f"com.buildtrace.stage96={project}",
                restore_volume,
            )
            == restore_volume
        )
        report = recover(compose, root, volume, BACKEND, ROOT / "tests/stage95_lab.py")
        secret = root / "api.json"
        restored_credentials = json.loads(secret.read_text(encoding="utf-8"))
        restored_credentials["DATABASE_URL"] = restored_credentials["DATABASE_URL"].replace(
            "/stage96?", "/stage96_recovered?"
        )
        secret.write_text(json.dumps(restored_credentials), encoding="utf-8")
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                f"EVIDENCE_VOLUME={volume}\n", f"EVIDENCE_VOLUME={restore_volume}\n"
            ),
            encoding="utf-8",
        )
        compose("up", "-d", "--no-deps", "--force-recreate", "api")
        path, authorized, outsider, content = proof
        wait_for(lambda: request(True, https_port, ca, "/health")[0] == 200)
        status, _, body = request(True, https_port, ca, path, headers=authorized)
        assert status == 200 and body == content
        assert request(True, https_port, ca, path, headers=outsider)[0] == 404
        # Only the recovered API was started. Old notification leases stay fenced.
        assert not compose("--profile", "*", "ps", "-q", "--status", "running", "notification")
        print(json.dumps({"paired_staging_recovery": report}), flush=True)
    except BaseException:
        for service in ("api", "ingress", "frontend", "notification", "scanner", "database"):
            try:
                states = compose("--profile", "*", "ps", "--all", "--format", "json", service)
                for line in states.splitlines():
                    state = json.loads(line)
                    print(f"{service}: {state['State']} ({state.get('ExitCode')})", flush=True)
                logs = compose("--profile", "*", "logs", "--no-log-prefix", "--tail", "25", service)
                for diagnostic in (
                    "permission denied",
                    "Permission denied",
                    "ScannerUnavailable",
                    "configuration file",
                    "unknown directive",
                    "syntax error",
                    "[emerg]",
                    "Application startup failed",
                    "WorkerUnavailable",
                    "database_unavailable",
                    "cannot load certificate",
                    "Address already in use",
                ):
                    if diagnostic in logs:
                        print(f"{service}: {diagnostic}", flush=True)
            except (RuntimeError, KeyError, ValueError):
                pass
        raise
    finally:
        compose("--profile", "*", "down", "--volumes", "--timeout", "25")
        for item in (volume, restore_volume):
            listed = call(
                "docker",
                "volume",
                "ls",
                "--filter",
                f"label=com.buildtrace.stage96={project}",
                "--format",
                "{{.Name}}",
            ).splitlines()
            if item in listed:
                call("docker", "volume", "rm", item)


def staging_services(root):
    # The backing bridge is internal in staging. Externally published ingress stays loopback.
    return {
        "networks": {"backend": {"internal": True}},
        "volumes": {"scanner": {}},
        "services": {
            "api": {"volumes": ["scanner:/run/scanner:ro"]},
            "scanner": {
                "image": BACKEND,
                "entrypoint": ["python", "/fixture/scanner.py"],
                "user": "0:0",
                "network_mode": "none",
                "read_only": True,
                "mem_limit": "64m",
                "pids_limit": 16,
                "volumes": [
                    "scanner:/scanner",
                    f"{(ROOT / 'tests/stage96_scanner.py').as_posix()}:/fixture/scanner.py:ro",
                ],
                "command": [],
            },
            "database": {
                "image": DB_IMAGE,
                "networks": ["backend"],
                "mem_limit": "768m",
                "cpus": 2,
                "pids_limit": 96,
                "entrypoint": [
                    "bash",
                    "-ec",
                    (
                        "install -m 0600 -o postgres /fixture/postgres.key /tmp/server.key; "
                        "install -m 0644 /fixture/postgres.crt /tmp/server.crt; "
                        "exec docker-entrypoint.sh postgres -c ssl=on -c "
                        "ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key "
                        "-c max_connections=24"
                    ),
                ],
                "environment": {
                    "POSTGRES_PASSWORD_FILE": "/fixture/password",
                    "POSTGRES_DB": "stage96",
                    "POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256",
                },
                "volumes": [
                    f"{(root / 'postgres-password').as_posix()}:/fixture/password:ro",
                    f"{(root / 'postgres.key').as_posix()}:/fixture/postgres.key:ro",
                    f"{(root / 'postgres.crt').as_posix()}:/fixture/postgres.crt:ro",
                ],
            },
        },
    }


def provision(compose, passwords, *, database_name="stage96"):
    if database_name not in {"stage96", "buildtrace_demonstration"}:
        raise ValueError("Unrecognized isolated lab database")

    def sql(script):
        return compose(
            "exec",
            "-T",
            "database",
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            database_name,
            data=script,
        )

    sql(
        "\n".join(
            f"CREATE ROLE stage_{role} LOGIN PASSWORD '{password}';"
            for role, password in passwords.items()
        )
        + f"""
        ALTER DATABASE {database_name} OWNER TO stage_migration;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        CREATE ROLE buildtrace_protocol_activation_owner NOLOGIN NOINHERIT;
        CREATE ROLE buildtrace_protocol_activation_executor NOLOGIN NOINHERIT;
        CREATE ROLE buildtrace_protocol_readiness_attestor NOLOGIN NOINHERIT;
        GRANT CREATE ON SCHEMA public TO buildtrace_protocol_activation_owner;
        GRANT buildtrace_protocol_activation_owner TO stage_migration WITH INHERIT TRUE;
    """
    )
    compose("run", "--rm", "--no-deps", "migrate", "migrate", "upgrade", timeout=150)
    sql("""
        REVOKE buildtrace_protocol_activation_owner FROM stage_migration;
        REVOKE CREATE ON SCHEMA public FROM buildtrace_protocol_activation_owner;
    """)
    script = """
from deploy.container import load_secrets
from backend.app.production_grants import grant_runtime_profile
from sqlalchemy import create_engine, text
import os
load_secrets()
with create_engine(os.environ['DATABASE_URL'], hide_parameters=True).begin() as connection:
    grant_runtime_profile(connection, 'stage_api', 'api')
    grant_runtime_profile(connection, 'stage_notification', 'notification')
    state = connection.execute(text("SELECT state FROM security_protocol_state")).scalar_one()
    assert state == 'prepared'
"""
    compose("run", "-T", "--rm", "--no-deps", "--entrypoint", "python", "migrate", "-", data=script)
    compose("run", "--rm", "--no-deps", "migrate", "migrate", "check")


def verify_roles(compose):
    check = """
import os
from sqlalchemy import create_engine, text
from deploy.container import load_secrets
load_secrets()
engine = create_engine(os.environ['DATABASE_URL'], hide_parameters=True)
with engine.connect() as connection:
    assert connection.execute(text('''
        SELECT NOT has_schema_privilege(current_user, 'public', 'CREATE')
           AND NOT pg_has_role(current_user, 'buildtrace_protocol_activation_executor', 'MEMBER')
           AND NOT pg_has_role(current_user, 'buildtrace_protocol_readiness_attestor', 'MEMBER')
           AND NOT has_table_privilege(current_user, 'platform_security_events', 'UPDATE')
           AND NOT has_table_privilege(current_user, 'security_protocol_state', 'UPDATE')
           AND (SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())
    ''')).scalar_one() is True
"""
    for service in ("api", "notification"):
        compose(
            "run", "-T", "--rm", "--no-deps", "--entrypoint", "python", service, "-", data=check
        )


def smoke(compose, https_port, http_port, ca):
    def get(path, **options):
        return request(True, https_port, ca, path, **options)

    def reachable():
        status = get("/health")[0]
        if status != 200:
            print(f"Initial staging ingress liveness status: {status}", flush=True)
        return status == 200

    wait_for(reachable)
    # The real readiness contract requires governed, active delivery.
    assert get("/ready")[0] == 503
    assert request(False, http_port, ca, "/")[0] == 308
    assert request(False, http_port, ca, "/", headers={"Host": "invalid.example"})[0] == 421
    status, headers, html = get("/projects")
    assert status == 200 and b'<div id="root">' in html
    assert headers["cache-control"] == "no-store"
    assert "same-origin-allow-popups" == headers["cross-origin-opener-policy"]
    script = re.search(rb'src="(/assets/[^"]+\.js)"', html)
    assert script, "Production HTML has no fingerprinted JavaScript"
    asset_status, asset_headers, _ = get(script[1].decode())
    assert asset_status == 200 and "immutable" in asset_headers["cache-control"]
    assert get("/assets/nonexistent.js")[0] == 404
    status, headers, _ = get("/api/v1/auth/me", headers={"X-Forwarded-Proto": "http"})
    assert status == 401 and headers["content-type"].startswith("application/json")
    assert "no-store" in headers["cache-control"]
    assert get("/api/v1/auth/login", method="POST", body=b"x" * (1024 * 1024 + 1))[0] == 413
    assert get("/api/v1/integrations/github/webhook", method="POST", body=b"{}")[0] in (404, 503)
    print("TLS, redirect, host admission, caching and API routing verified.", flush=True)
    proof = workflow(get, compose)
    compose("restart", "--timeout", "20", "api", "frontend", "ingress", "notification")
    wait_for(lambda: get("/health")[0] == 200)
    compose("stop", "--timeout", "5", "scanner")
    compose("restart", "--timeout", "20", "api")
    wait_for(lambda: not compose("ps", "-q", "api", "--status", "running"))
    compose("start", "scanner")
    compose("start", "api")
    wait_for(lambda: get("/health")[0] == 200)
    assert get("/ready")[0] == 503
    for service in ("api", "notification"):
        assert compose("ps", "-q", service)
    wait_for(
        lambda: (
            '"event": "batch"' in compose("logs", "--no-log-prefix", "--tail", "20", "notification")
        )
    )
    print("Staging HTTPS, private API routing, restart and scanner readiness checks passed.")
    return proof


def workflow(request_api, compose, *, recovery_only=False):
    def json_request(path, value, *, headers=None, status=201):
        response = request_api(
            f"/api/v1{path}",
            method="POST",
            body=json.dumps(value).encode(),
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        assert response[0] == status, (path, response[0])
        return response

    def session(label):
        payload = urlencode({"username": f"{label}@example.edu", "password": SYNTHETIC_PASSWORD})
        status, _, body = request_api(
            "/api/v1/auth/login",
            method="POST",
            body=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert status == 200
        return {"Authorization": f"Bearer {json.loads(body)['access_token']}"}

    assert (
        json_request(
            "/auth/register",
            {
                "email": "unavailable@example.edu",
                "password": SYNTHETIC_PASSWORD,
            },
            status=503,
        )[0]
        == 503
    )
    owner, outsider, student = (session(label) for label in ("owner", "outsider", "student"))
    student_id = json.loads(request_api("/api/v1/auth/me", headers=student)[2])["id"]
    academic = json.loads(
        json_request("/projects", {"name": "Synthetic campus inspection"}, headers=owner)[2]
    )
    company = json.loads(
        json_request(
            "/organizations",
            {
                "name": "Synthetic surveying team",
                "organization_type": "corporate",
            },
            headers=owner,
        )[2]
    )
    json_request(
        "/projects",
        {
            "name": "Synthetic commercial survey",
            "project_type": "corporate",
            "organization_id": company["id"],
        },
        headers=owner,
    )
    base = f"/projects/{academic['id']}"
    json_request(f"{base}/memberships", {"user_id": student_id, "role": "student"}, headers=owner)
    task = json.loads(
        json_request(
            f"{base}/tasks",
            {
                "title": "Inspect the survey notes",
                "assignee_user_id": student_id,
            },
            headers=owner,
        )[2]
    )
    content = b"Synthetic survey notes for deployment acceptance.\n"
    boundary = "buildtrace-stage96-test"
    multipart = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="explanation"\r\n\r\n'
            f"Container staging acceptance\r\n--{boundary}\r\n"
            'Content-Disposition: form-data; name="files"; filename="survey.txt"\r\n'
            "Content-Type: text/plain\r\n\r\n"
        ).encode()
        + content
        + f"\r\n--{boundary}--\r\n".encode()
    )
    status, _, body = request_api(
        f"/api/v1{base}/tasks/{task['id']}/submissions",
        method="POST",
        body=multipart,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}", **student},
    )
    assert status == 201, status
    evidence = json.loads(body)
    download = (
        f"/api/v1{base}/submissions/{evidence['id']}/files/{evidence['files'][0]['id']}/download"
    )
    json_request(
        f"{base}/submissions/{evidence['id']}/reviews", {"decision": "approved"}, headers=owner
    )
    if recovery_only:
        assert request_api(download, headers=owner)[2] == content
        assert request_api(download, headers=outsider)[0] == 404
        return download, owner, outsider, content
    compose(
        "run",
        "-T",
        "--rm",
        "--no-deps",
        "--entrypoint",
        "python",
        "api",
        "-",
        data="""
import os
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from deploy.container import load_secrets
load_secrets()
with create_engine(os.environ['DATABASE_URL'], hide_parameters=True).connect() as connection:
    try:
        connection.execute(text("UPDATE evidence_submissions SET id=id"))
    except DBAPIError as error:
        assert error.orig.sqlstate == "P0001"
    else:
        raise AssertionError("The database allowed an evidence mutation")
""",
    )
    for extension in ("csv", "xlsx", "pdf"):
        status, headers, body = request_api(
            f"/api/v1/reports/personal/export/{extension}",
            method="POST",
            headers=owner,
        )
        assert status == 200 and headers["content-disposition"] and body
    started = time.monotonic()

    def lane(headers):
        for _ in range(12):
            assert request_api("/api/v1/dashboard/personal", headers=headers)[0] == 200
            time.sleep(0.5)

    with ThreadPoolExecutor(max_workers=3) as clients:
        list(clients.map(lane, (owner, student, outsider)))
    print(
        json.dumps(
            {
                "authenticated_dashboard_requests": 36,
                "principals": 3,
                "elapsed_seconds": round(time.monotonic() - started, 2),
            }
        ),
        flush=True,
    )
    assert request_api(download, headers=outsider)[0] == 404
    compose("up", "-d", "--no-deps", "--force-recreate", "api")
    wait_for(lambda: request_api("/health")[0] == 200)
    status, _, body = request_api(download, headers=owner)
    assert status == 200 and body == content
    assert request_api(download, headers=outsider)[0] == 404
    compose("stop", "--timeout", "10", "database")
    try:
        assert request_api("/ready")[0] == 503
        assert request_api(download, headers=owner)[0] in (500, 503)
    finally:
        compose("start", "database")
    wait_for(lambda: request_api(download, headers=owner)[0] == 200)
    return download, owner, outsider, content


def browser_smoke(root, https_port):
    if os.environ.get("BUILDTRACE_STAGING_PLAYWRIGHT"):
        subprocess.run(
            ["node", str(ROOT / "tests/stage97_browser.cjs"), str(https_port)],
            check=True,
            timeout=150,
        )
    chromium = os.environ.get("BUILDTRACE_STAGING_CHROMIUM")
    if not chromium:
        return
    certificate = x509.load_pem_x509_certificate((root / "ingress.crt").read_bytes())
    public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pin = base64.b64encode(hashlib.sha256(public_key).digest()).decode()
    for width, height in ((1440, 900), (768, 1024), (390, 844)):
        page = call(
            chromium,
            "--headless",
            "--disable-background-networking",
            "--no-first-run",
            f"--user-data-dir={root / f'chromium-{width}'}",
            f"--host-resolver-rules=MAP {DOMAIN} 127.0.0.1",
            f"--ignore-certificate-errors-spki-list={pin}",
            f"--window-size={width},{height}",
            "--virtual-time-budget=5000",
            "--dump-dom",
            f"https://{DOMAIN}:{https_port}/login",
            timeout=30,
        )
        assert "Sign in to BuildTrace" in page and 'type="password"' in page, width
    print("Chromium rendered the production sign-in route at three requested viewport widths.")


if __name__ == "__main__":
    local_docker()
    for image in (BACKEND, FRONTEND, DB_IMAGE):
        call("docker", "image", "inspect", "--format", "{{.Id}}", image)
    with tempfile.TemporaryDirectory(prefix="buildtrace-stage96-") as directory:
        # Explicit Compose interpolation file and an isolated cwd exclude project .env.
        os.chdir(directory)
        try:
            run_lab(Path(directory), f"buildtrace-stage96-{secrets.token_hex(6)}")
        finally:
            os.chdir(ROOT)
