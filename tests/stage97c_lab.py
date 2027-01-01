"""Run demonstration acceptance against a disposable, TLS-only PostgreSQL 18 lab."""

import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path
from time import monotonic
from urllib.parse import urlencode
from uuid import uuid4

from tests import stage96_lab as lab

API = "/api/v1"


class Demonstration:
    frontend_host = "pages.buildtrace.example"

    def __init__(self):
        self.accounts = {
            f"{name}@demo.buildtrace.example": secrets.token_urlsafe(24)
            for name in ("lead", "student", "outsider")
        }

    def prepare(self, root, services):
        secret = root / "api.json"
        values = json.loads(secret.read_text(encoding="utf-8"))
        del values["ACCOUNT_OUTBOX_AEAD_KEY"]
        (root / "demonstration.json").write_text(json.dumps(values), encoding="utf-8")
        self.root = root
        configuration = root / "nginx.conf"
        current = configuration.read_text(encoding="utf-8").rstrip()
        configuration.write_text(
            current[:-1]
            + """
    server {
        listen 8443 ssl;
        server_name pages.buildtrace.example;
        ssl_certificate /run/secrets/ingress.crt;
        ssl_certificate_key /run/secrets/ingress.key;
        location / { proxy_pass http://assets; }
    }
}
""",
            encoding="utf-8",
        )
        headers = lab.ROOT / "frontend/dist/_headers"
        if not headers.is_file() or f"connect-src 'self' https://{lab.DOMAIN};" not in (
            headers.read_text(encoding="utf-8")
        ):
            raise ValueError(
                "Build the staging frontend with VITE_API_ORIGIN=https://buildtrace.example"
            )
        frontend_conf = root / "frontend.conf"
        frontend_conf.write_text(
            (lab.ROOT / "deploy/nginx/frontend.conf")
            .read_text(encoding="utf-8")
            .replace(
                "default-src 'self';", f"default-src 'self'; connect-src https://{lab.DOMAIN};"
            ),
            encoding="utf-8",
        )
        services["services"]["frontend"] = {
            "volumes": [
                f"{(lab.ROOT / 'frontend/dist').as_posix()}:/srv/buildtrace:ro",
                f"{frontend_conf.as_posix()}:/etc/nginx/nginx.conf:ro",
            ]
        }
        services["services"]["api"]["volumes"].append(
            f"{(root / 'demonstration.json').as_posix()}:/etc/secrets/buildtrace-runtime.json:ro"
        )

    def configure(self, override):
        override["services"]["api"].update(
            command=["demonstration-api"],
            cpus=0.1,
            mem_limit="512m",
            memswap_limit="512m",
            environment={
                "APP_ENVIRONMENT": "demonstration",
                "FRONTEND_ORIGIN": f"https://{self.frontend_host}",
                "DEMONSTRATION_API_ORIGIN": f"https://{lab.DOMAIN}",
                "EVIDENCE_SCANNER_MODE": "disabled",
                "PORT": "8000",
            },
        )
        common = self.root / "runtime/common.env"
        common.write_text(
            "\n".join(
                line
                for line in common.read_text(encoding="utf-8").splitlines()
                if not line.startswith("EVIDENCE_")
            )
            + "\n",
            encoding="utf-8",
        )

    def seed(self, compose):
        compose(
            "run",
            "-T",
            "--rm",
            "--no-deps",
            "--volume",
            f"{(self.root / 'api.json').as_posix()}:/fixture/api.json:ro",
            "--entrypoint",
            "python",
            "migrate",
            "-",
            data=f"""
import sys
import re
import traceback

def report_fixture_failure(kind, error, stack):
    original = getattr(error, 'orig', None)
    sqlstate = getattr(original, 'sqlstate', None)
    frames = traceback.extract_tb(stack)
    location = next((frame for frame in reversed(frames)
                     if frame.filename.startswith('/app/backend/')), frames[-1])
    code = ' ' + sqlstate if sqlstate and sqlstate.isalnum() else ''
    primary = getattr(getattr(original, 'diag', None), 'message_primary', '') or ''
    permission_error = r'permission denied for (?:table|schema|function|sequence) [a-z_]+'
    known = re.fullmatch(permission_error, primary)
    suffix = ' ' + known.group() if known else ''
    detail = f'{{kind.__name__}}{{code}} {{location.name}} {{location.lineno}}{{suffix}}'
    print(f'BuildTrace fixture failed ({{detail}})', file=sys.stderr)

sys.excepthook = report_fixture_failure
import os
import json
from pathlib import Path
from sqlalchemy import text
from sqlmodel import Session
from deploy.container import load_secrets
load_secrets()
keys = json.loads(Path('/fixture/api.json').read_text(encoding='utf-8'))
os.environ.update({{name: value for name, value in keys.items() if name != 'DATABASE_URL'}})
assert '@database/buildtrace_demonstration?' in os.environ['DATABASE_URL']
os.environ['APP_ENVIRONMENT'] = 'test'
from backend.app.account_security import redeem_recovery_or_claim
from backend.app.db import engine
from backend.app.email_delivery import TestCaptureAdapter, deliver_one
from backend.app.models import AccountRecoveryTokenPurpose
from backend.app.security import hash_password
from backend.app.services import register_user
with Session(engine) as session:
    database = session.execute(text('SELECT current_database()')).scalar_one()
    assert database == 'buildtrace_demonstration'
    assert session.execute(text('SELECT count(*) FROM users')).scalar_one() == 0
    for address, password in {self.accounts!r}.items():
        register_user(session, address, hash_password(password))
        capture = TestCaptureAdapter()
        assert deliver_one(session, capture) and capture.messages[0].recipient == address
        redeem_recovery_or_claim(session, raw_token=capture.messages[0].token,
            new_password=password, purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM)
""",
        )

    def run(self, compose, https_port, ca):
        started = monotonic()
        compose("up", "-d", "--no-deps", "api", "ingress", "frontend")
        lab.wait_for(lambda: lab.request(True, https_port, ca, "/ready")[0] == 200, seconds=100)
        startup_seconds = round(monotonic() - started, 3)

        def request(path, status=200, *, method="GET", body=None, token=None, headers=None):
            fields = dict(headers or {})
            if token:
                fields["Authorization"] = f"Bearer {token}"
            if isinstance(body, dict):
                body = json.dumps(body)
                fields["Content-Type"] = "application/json"
            result, response_headers, payload = lab.request(
                True, https_port, ca, path, method=method, body=body, headers=fields
            )
            assert result == status, (method, path, result, status)
            if response_headers.get("content-type", "").startswith("application/json") and payload:
                payload = json.loads(payload)
            return response_headers, payload

        headers, capabilities = request(f"{API}/capabilities")
        assert capabilities == dict(
            profile="demonstration",
            account_delivery=False,
            evidence=False,
            notifications=False,
            github=False,
        )
        assert "no-store" in headers["cache-control"]
        preflight = {
            "Origin": f"https://{self.frontend_host}",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization",
        }
        headers, _ = request(f"{API}/capabilities", method="OPTIONS", headers=preflight)
        assert headers["access-control-allow-origin"] == preflight["Origin"]
        request(
            f"{API}/capabilities",
            400,
            method="OPTIONS",
            headers={**preflight, "Origin": "https://other.example"},
        )

        def login(address):
            _, payload = request(
                f"{API}/auth/login",
                method="POST",
                body=urlencode({"username": address, "password": self.accounts[address]}),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            return payload["access_token"]

        lead, student, outsider = (login(address) for address in self.accounts)
        _, member = request(f"{API}/auth/me", token=student)
        request(f"{API}/projects", 401)
        projects = []
        for mode in ("academic", "corporate"):
            _, org = request(
                f"{API}/organizations",
                201,
                method="POST",
                body={"name": f"Synthetic {mode} workspace", "organization_type": mode},
                token=lead,
            )
            _, project = request(
                f"{API}/projects",
                201,
                method="POST",
                body={
                    "name": f"Synthetic {mode} project",
                    "project_type": mode,
                    "organization_id": org["id"],
                },
                token=lead,
            )
            request(f"{API}/organizations/{org['id']}", 404, token=outsider)
            request(f"{API}/projects/{project['id']}", 404, token=outsider)
            projects.append(project["id"])
        _, independent = request(
            f"{API}/projects",
            201,
            method="POST",
            body={"name": "Synthetic independent project"},
            token=lead,
        )
        project = f"{API}/projects/{independent['id']}"
        request(
            f"{project}/memberships",
            201,
            method="POST",
            body={"user_id": member["id"], "role": "student"},
            token=lead,
        )
        _, milestone = request(
            f"{project}/milestones",
            201,
            method="POST",
            body={"name": "Fixture planning"},
            token=lead,
        )
        _, task = request(
            f"{project}/tasks",
            201,
            method="POST",
            token=lead,
            body={
                "title": "Synthetic coordination",
                "assignee_user_id": member["id"],
                "milestone_id": milestone["id"],
            },
        )
        task_url = f"{project}/tasks/{task['id']}"
        _, prerequisite = request(
            f"{project}/tasks",
            201,
            method="POST",
            token=lead,
            body={"title": "Synthetic dependency", "assignee_user_id": member["id"]},
        )
        request(f"{task_url}/dependencies/{prerequisite['id']}", 201, method="POST", token=lead)
        request(
            f"{task_url}/subtasks",
            201,
            method="POST",
            token=lead,
            body={"title": "Synthetic subtask", "assignee_user_id": member["id"]},
        )
        request(
            f"{task_url}/checklist",
            201,
            method="POST",
            token=lead,
            body={"label": "Review synthetic plan"},
        )
        request(
            f"{task_url}/comments",
            201,
            method="POST",
            token=lead,
            body={"body": "Fixture discussion", "mention_user_ids": [member["id"]]},
        )
        request(task_url, token=student)
        request(task_url, 404, token=outsider)
        request(f"{API}/dashboard/personal", token=lead)
        for fmt in ("csv", "xlsx"):
            headers, data = request(
                f"{API}/reports/personal/export/{fmt}", method="POST", token=lead
            )
            assert data and "attachment" in headers["content-disposition"]

        disabled = [
            ("POST", f"{API}/auth/{name}")
            for name in (
                "register",
                "recovery-requests",
                "email-claim-requests",
                "email-claims",
                "email-change-requests",
                "reactivations",
                "emergency-restoration-redemptions",
            )
        ] + [
            ("GET", f"{API}/notifications"),
            ("POST", f"{API}/account/deactivation"),
            ("POST", f"{API}/organizations/invitations/claim"),
            ("POST", f"{API}/organizations/invitations/accept"),
            ("GET", f"{project}/review-queue"),
            ("POST", f"{task_url}/submissions"),
            ("GET", f"{task_url}/submissions"),
            ("GET", f"{project}/submissions/{uuid4()}/files/{uuid4()}/download"),
            ("GET", f"{task_url}/github-links"),
            ("GET", f"{project}/integrations/github"),
            ("POST", f"{API}/integrations/github/webhook"),
            ("POST", f"{project}/reports/evidence/preview"),
            ("POST", f"{API}/reports/personal/export/pdf"),
        ]
        for method, path in disabled:
            request(path, 403, method=method, token=lead, body={} if method == "POST" else None)
        self.postflight(compose)
        print(
            f"Demonstration API journey passed, including {len(disabled)} rejected feature routes."
        )
        if os.environ.get("BUILDTRACE_STAGING_PLAYWRIGHT"):
            subprocess.run(
                ["node", str(lab.ROOT / "tests/stage97c_browser.cjs"), str(https_port)],
                input=json.dumps(
                    {
                        "email": next(iter(self.accounts)),
                        "password": next(iter(self.accounts.values())),
                        "paths": [
                            f"/projects/{projects[0]}/overview",
                            f"/projects/{projects[1]}/overview",
                            task_url.removeprefix(API),
                        ],
                    }
                ),
                text=True,
                check=True,
                timeout=150,
            )
        peak_bytes = int(compose("exec", "-T", "api", "cat", "/sys/fs/cgroup/memory.peak"))
        api_id = compose("ps", "-q", "api")
        started = monotonic()
        compose("stop", "--timeout", "25", "api")
        stop_seconds = round(monotonic() - started, 3)
        exit_state = lab.call(
            "docker", "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", api_id
        )
        assert exit_state in {"0 false", "143 false"}, exit_state
        print(
            json.dumps(
                dict(
                    seconds_to_readiness=startup_seconds,
                    peak_cgroup_bytes=peak_bytes,
                    stop_seconds=stop_seconds,
                    exit_state=exit_state,
                )
            ),
            flush=True,
        )

    def postflight(self, compose):
        result = compose(
            "exec",
            "-T",
            "database",
            "psql",
            "-XAt",
            "-U",
            "postgres",
            "-d",
            "buildtrace_demonstration",
            data="""
SELECT (SELECT state FROM security_protocol_state) = 'prepared'
   AND (SELECT count(*) FROM users) = 3
   AND NOT EXISTS (SELECT FROM notification_jobs)
   AND NOT EXISTS (SELECT FROM notification_events WHERE fanout_pending)
   AND EXISTS (SELECT FROM notification_events WHERE kind = 'task_assigned')
   AND EXISTS (SELECT FROM notification_events WHERE kind = 'comment_mentioned')
   AND NOT EXISTS (SELECT FROM organization_invitation_outbox)
   AND NOT EXISTS (SELECT FROM organization_lifecycle_operations)
   AND NOT EXISTS (SELECT FROM account_lifecycle_operations)
   AND NOT EXISTS (SELECT FROM security_email_outbox WHERE ciphertext IS NOT NULL)
   AND NOT EXISTS (SELECT FROM github_sync_jobs)
   AND NOT EXISTS (SELECT FROM evidence_submissions)
   AND NOT EXISTS (SELECT FROM pg_prepared_xacts);
""",
        )
        assert result == "t", "Durable state postflight failed"


def main():
    lab.local_docker()
    lab.BACKEND = "buildtrace-stage97c-backend:local"
    lab.FRONTEND = "buildtrace-stage97a-frontend:locked"
    with tempfile.TemporaryDirectory(prefix="buildtrace-stage97c-") as directory:
        os.chdir(directory)
        try:
            lab.run_lab(
                Path(directory),
                f"buildtrace-stage97c-{secrets.token_hex(6)}",
                demonstration=True,
                probe=Demonstration(),
            )
        finally:
            os.chdir(lab.ROOT)


if __name__ == "__main__":
    main()
