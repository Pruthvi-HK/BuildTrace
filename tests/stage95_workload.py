"""Synthetic service fixtures and bounded authenticated ASGI workload."""

import hashlib
import math
import os
import statistics
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event, Lock, Thread
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlmodel import Session, select

from backend.app.config import get_settings
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EmailVerificationState,
    EvidenceFile,
    EvidenceScanStatus,
    EvidenceStorageIdentity,
    OrganizationType,
    ProjectRole,
    ProjectType,
    User,
)
from backend.app.notification_worker import process_notification_batch
from backend.app.organization_services import create_department, create_organization, create_team
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.schemas import MilestoneCreate, ProjectCreate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, create_access_token, hash_password
from backend.app.services import (
    add_project_member,
    create_milestone,
    create_project_with_leader,
    create_task,
)
from backend.app.storage import PrivateEvidenceStorage

PASSWORD = "synthetic-capacity-fixture-only"
PAYLOAD = b"BuildTrace synthetic private attachment.\n" * 32


class SyntheticScanner:
    def scan(self, path):
        if path.read_bytes() != PAYLOAD:
            raise RuntimeError("Unexpected test attachment")
        return EvidenceScanStatus.CLEAN


def session_override(engine):
    def allocate():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_session] = allocate


def headers(user_id: UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user_id)}"}


def seed(engine, root, args) -> dict:
    started = time.monotonic()
    session_override(engine)
    app.state.evidence_scanner = SyntheticScanner()
    identifier = uuid5(NAMESPACE_URL, f"buildtrace-capacity-{args.seed}-storage")
    password_hash = hash_password(PASSWORD)
    owner = uuid5(NAMESPACE_URL, f"buildtrace-capacity-{args.seed}-owner")
    outsider = uuid5(NAMESPACE_URL, f"buildtrace-capacity-{args.seed}-outsider")
    member = uuid5(NAMESPACE_URL, f"buildtrace-capacity-{args.seed}-member")
    project_ids = []
    organization_ids = []
    with Session(engine) as session:
        for account_id, label in ((owner, "owner"), (outsider, "outsider"), (member, "member")):
            session.add(
                User(
                    id=account_id,
                    email=f"{label}-{args.seed}@example.edu",
                    password_hash=password_hash,
                    email_verification_state=EmailVerificationState.VERIFIED,
                    email_verified_at=datetime.now(UTC),
                )
            )
        session.add(EvidenceStorageIdentity(identity=identifier))
        session.commit()
        principal = AuthenticatedPrincipal(owner, 1)
        organizations = [
            create_organization(session, principal, mode, f"Synthetic {mode.value}").id
            for mode in (OrganizationType.ACADEMIC, OrganizationType.CORPORATE)
        ]
        organization_ids.extend(organizations)
        for organization in organizations:
            department = create_department(
                session, organization, principal, "Synthetic Engineering"
            )
            create_team(session, organization, principal, "Synthetic team", department.id)
        due = datetime.now(UTC).date() + timedelta(days=1)
        for index in range(args.projects):
            mode = ProjectType.CORPORATE if index % 3 == 2 else ProjectType.ACADEMIC
            org = None if index % 3 == 0 else organizations[index % 3 - 1]
            project, _ = create_project_with_leader(
                session,
                principal,
                ProjectCreate(
                    name=f"Synthetic project {index:03}", project_type=mode, organization_id=org
                ),
            )
            project_ids.append(project.id)
            if index == 0:
                add_project_member(session, owner, project.id, member, ProjectRole.STUDENT)
            milestone = create_milestone(
                session,
                owner,
                project.id,
                MilestoneCreate(name="Synthetic milestone", target_date=due),
            )
            for number in range(500 if index == 0 and args.max_report else args.tasks):
                if time.monotonic() - started > 180:
                    raise RuntimeError("Synthetic fixture exceeded its deadline")
                task = create_task(
                    session,
                    owner,
                    project.id,
                    TaskCreate(
                        title=f"Task {index:03}-{number:03}",
                        description="Synthetic operational work description. " * 12,
                        assignee_user_id=member if index == 0 else owner,
                        milestone_id=milestone.id,
                        due_date=due if number % 4 == 0 else None,
                    ),
                )
                if index == number == 0:
                    first_task = task.id
    PrivateEvidenceStorage.initialize_root(root, identifier)
    prefix = f"/api/v1/projects/{project_ids[0]}"
    with TestClient(app) as client:
        result = client.post(
            f"{prefix}/tasks/{first_task}/submissions",
            headers=headers(member),
            files={
                "explanation": (None, "Synthetic capacity drill"),
                "files": ("synthetic.txt", PAYLOAD, "text/plain"),
            },
        )
        if result.status_code != 201:
            raise RuntimeError(f"Synthetic evidence submission refused ({result.status_code})")
        item = result.json()
        download = f"{prefix}/submissions/{item['id']}/files/{item['files'][0]['id']}/download"
        review = client.post(
            f"{prefix}/submissions/{item['id']}/reviews",
            headers=headers(owner),
            json={"decision": "approved"},
        )
        if review.status_code != 201:
            raise RuntimeError(f"Synthetic evidence review refused ({review.status_code})")
        registration = client.post(
            "/api/v1/auth/register",
            json={"email": f"pending-{args.seed}@example.edu", "password": PASSWORD},
        )
        if registration.status_code != 201:
            raise RuntimeError(f"Synthetic outbox seed refused ({registration.status_code})")
    from backend.app.production_grants import grant_runtime_profile

    passwords = {
        name: os.urandom(18).hex() for name in ("mail", "api", "notification", "reminders")
    }
    with engine.begin() as connection:
        for name, password in passwords.items():
            connection.exec_driver_sql(
                f"CREATE ROLE lab_{name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS "
                f"PASSWORD '{password}'"
            )
            grant_runtime_profile(
                connection, f"lab_{name}", "account_delivery" if name == "mail" else name
            )
    return {
        "owner": owner,
        "outsider": outsider,
        "projects": project_ids,
        "first_task": first_task,
        "orgs": organization_ids,
        "download": download,
        "passwords": passwords,
        "max_report": args.max_report,
        "counts": {
            "users": 4,
            "organizations": 2,
            "departments": 2,
            "teams": 2,
            "projects": len(project_ids),
            "milestones": len(project_ids),
            "initial_tasks": args.projects * args.tasks
            + (500 - args.tasks if args.max_report else 0),
            "evidence_files": 1,
        },
        "seconds": time.monotonic() - started,
    }


def request(client, dataset, scenario: str, number: int):
    owner = headers(dataset["owner"])
    base = f"/api/v1/projects/{dataset['projects'][number % len(dataset['projects'])]}"
    if scenario == "register":
        return client.get("/api/v1/projects", headers=owner), 200
    if scenario == "dashboard":
        return client.get("/api/v1/dashboard/personal", headers=owner), 200
    if scenario == "mixed" and number % 6 == 0:
        return client.post(
            f"{base}/tasks",
            headers=owner,
            json={
                "title": f"Synthetic load task {number}",
                "assignee_user_id": str(dataset["owner"]),
            },
        ), 201
    if scenario == "reports":
        fmt = ("csv", "xlsx", "pdf")[number % 3]
        if dataset["max_report"]:
            base = f"/api/v1/projects/{dataset['projects'][0]}"
        return client.post(f"{base}/reports/tasks/export/{fmt}", headers=owner, json={}), 200
    routes = (
        "/api/v1/dashboard/personal",
        "/api/v1/projects",
        f"{base}/dashboard",
        f"{base}/tasks",
        f"{base}/milestones",
        f"/api/v1/organizations/{dataset['orgs'][number % 2]}/dashboard",
        "/api/v1/notifications",
        dataset["download"],
    )
    return client.get(routes[number % len(routes)], headers=owner), 200


def scoped_engine(engine, dataset, name: str):
    return create_engine(
        engine.url.set(username=f"lab_{name}", password=dataset["passwords"][name]),
        hide_parameters=True,
        pool_size=4,
        max_overflow=0,
        pool_timeout=4,
        connect_args={
            "connect_timeout": 2,
            "options": "-c statement_timeout=10000 -c lock_timeout=4000",
        },
    )


def sample_locks(engine, stop: Event, samples: list[int]) -> None:
    monitor = create_engine(
        engine.url,
        hide_parameters=True,
        connect_args={"connect_timeout": 2, "options": "-c statement_timeout=2000"},
    )
    try:
        with monitor.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            while not stop.is_set():
                samples.append(
                    connection.execute(
                        text("""
                    SELECT count(*) FROM pg_stat_activity
                    WHERE datname = current_database() AND usename = current_user
                      AND pid <> pg_backend_pid() AND wait_event_type = 'Lock'
                """)
                    ).scalar_one()
                )
                stop.wait(0.1)
    finally:
        monitor.dispose()


def drive(engine, dataset, requests: int, *, reports_only=False, register_only=False) -> dict:
    session_override(engine)
    output = {}
    plans = (
        [
            ("read", 1, requests),
            ("read", 4, requests),
            ("dashboard", 8, requests),
            ("mixed", 8, requests),
        ]
        if not reports_only
        else []
    )
    plans.append(("reports", 2, min(requests, 24)))
    if register_only:
        plans = [("register", 1, requests)]
    for scenario, users, count in plans:
        started = time.monotonic()
        cpu_start = time.process_time()
        deadline = started + 60
        statements = Counter()
        occupancy = [0, 0]
        transaction_ms = []
        lock_samples = []
        stop_sampling = Event()
        lock = Lock()

        def statement(
            _conn, _cursor, sql, _params, _context, _many, lock=lock, statements=statements
        ):
            with lock:
                statements[sql.split(None, 1)[0].upper()] += 1

        def checkout(_connection, _record, _proxy, lock=lock, occupancy=occupancy):
            with lock:
                occupancy[0] += 1
                occupancy[1] = max(occupancy)

        def checkin(_connection, _record, lock=lock, occupancy=occupancy):
            with lock:
                occupancy[0] -= 1

        def begin(connection):
            connection.info["stage95_transaction_start"] = time.monotonic()

        def finish(connection, transaction_ms=transaction_ms, lock=lock):
            stamp = connection.info.pop("stage95_transaction_start", None)
            if stamp is not None:
                with lock:
                    transaction_ms.append((time.monotonic() - stamp) * 1000)

        def lane(index, count=count, users=users, deadline=deadline, scenario=scenario):
            samples = []
            with TestClient(app) as client:
                for number in range(index, count, users):
                    if time.monotonic() >= deadline:
                        break
                    before = time.monotonic()
                    response, expected = request(client, dataset, scenario, number)
                    samples.append(
                        (
                            response.status_code,
                            expected,
                            (time.monotonic() - before) * 1000,
                            len(response.content),
                            number,
                        )
                    )
            return samples

        event.listen(engine, "before_cursor_execute", statement)
        event.listen(engine.pool, "checkout", checkout)
        event.listen(engine.pool, "checkin", checkin)
        event.listen(engine, "begin", begin)
        event.listen(engine, "commit", finish)
        event.listen(engine, "rollback", finish)
        monitor = None
        if scenario == "register":
            monitor = Thread(target=sample_locks, args=(engine, stop_sampling, lock_samples))
            monitor.start()
        try:
            with ThreadPoolExecutor(max_workers=users) as pool:
                samples = [
                    sample for lane_output in pool.map(lane, range(users)) for sample in lane_output
                ]
        finally:
            stop_sampling.set()
            if monitor is not None:
                monitor.join(timeout=5)
                if monitor.is_alive() or not lock_samples:
                    raise RuntimeError("Project register lock sampling did not complete")
            event.remove(engine, "before_cursor_execute", statement)
            event.remove(engine.pool, "checkout", checkout)
            event.remove(engine.pool, "checkin", checkin)
            event.remove(engine, "begin", begin)
            event.remove(engine, "commit", finish)
            event.remove(engine, "rollback", finish)
        duration = time.monotonic() - started
        latencies = sorted(item[2] for item in samples)
        output[f"{scenario}_{users}"] = {
            "offered_requests": count,
            "completed_requests": len(samples),
            "successes": sum(status == expected for status, expected, _, _, _ in samples),
            "statuses": dict(Counter(status for status, _, _, _, _ in samples)),
            "seconds": duration,
            "requests_per_second": len(samples) / duration,
            "median_ms": statistics.median(latencies) if latencies else None,
            "p95_ms": latencies[math.ceil(len(latencies) * 0.95) - 1]
            if len(latencies) >= 60
            else None,
            "maximum_ms": max(latencies, default=None),
            "bytes_received": sum(item[3] for item in samples),
            "sql_statements": sum(statements.values()),
            "select_statements": statements["SELECT"],
            "peak_pool_checkouts": occupancy[1],
            "transaction_observations": len(transaction_ms),
            "median_transaction_ms": statistics.median(transaction_ms) if transaction_ms else None,
            "lock_samples": len(lock_samples),
            "maximum_sampled_lock_waiters": max(lock_samples, default=None),
            "api_cpu_seconds": time.process_time() - cpu_start,
        }
        if scenario == "reports":
            output[f"{scenario}_{users}"]["by_format"] = {
                fmt: {"median_ms": statistics.median(matches), "successful_responses": len(matches)}
                for index, fmt in enumerate(("csv", "xlsx", "pdf"))
                if (
                    matches := [
                        elapsed
                        for status, expected, elapsed, _, number in samples
                        if number % 3 == index and status == expected
                    ]
                )
            }
        print(f"Completed {scenario} with {users} clients and {len(samples)} requests.", flush=True)
    return output


def verify_report_boundary(engine, dataset) -> dict:
    session_override(engine)
    root = f"/api/v1/projects/{dataset['projects'][0]}"
    owner = headers(dataset["owner"])
    with TestClient(app) as client:
        assert (
            client.post(f"{root}/reports/tasks/export/csv", headers=owner, json={}).status_code
            == 200
        )
        task = {"title": "Synthetic 501st row", "assignee_user_id": str(dataset["owner"])}
        assert client.post(f"{root}/tasks", headers=owner, json=task).status_code == 201
        refused = client.post(f"{root}/reports/tasks/export/csv", headers=owner, json={})
        assert refused.status_code == 413
    return {"500_rows": 200, "501_rows": 413}


def drain_notifications(engine, reminders) -> dict:
    reminder = evaluate_reminders(reminders, limit=20)
    started = time.monotonic()
    outcomes = Counter()
    with engine.connect() as connection:
        before = connection.execute(
            text("SELECT count(*) FROM notification_jobs WHERE state = 'pending'")
        ).scalar_one()
    for _ in range(20):
        batch = process_notification_batch(engine, limit=20)
        if not batch:
            break
        outcomes.update(batch)
    with engine.connect() as connection:
        after = connection.execute(
            text("SELECT count(*) FROM notification_jobs WHERE state = 'pending'")
        ).scalar_one()
    elapsed = time.monotonic() - started
    return {
        "reminders": reminder,
        "pending_before": before,
        "pending_after": after,
        "outcomes": dict(outcomes),
        "seconds": elapsed,
        "projected_per_second": outcomes["projected"] / elapsed,
    }


def verify_restored(engine, root, dataset) -> dict:
    from backend.app import main

    started = time.monotonic()
    os.environ["EVIDENCE_STORAGE_ROOT"] = str(root)
    get_settings.cache_clear()
    with Session(engine) as session:
        identity = session.get(EvidenceStorageIdentity, 1)
        storage = PrivateEvidenceStorage(root, identity.identity)
        files = session.exec(select(EvidenceFile)).all()
        objects = set(storage.objects_root.iterdir())
        expected = {storage._object_path(file.storage_key) for file in files}
        assert objects == expected
        for file in files:
            with storage._object_path(file.storage_key).open("rb") as stream:
                assert hashlib.file_digest(stream, "sha256").hexdigest() == file.sha256
    api = scoped_engine(engine, dataset, "api")
    session_override(api)
    main.engine = api
    try:
        with TestClient(app) as client:
            response = client.get(dataset["download"], headers=headers(dataset["owner"]))
            assert response.status_code == 200 and response.content == PAYLOAD
            denied = client.get(dataset["download"], headers=headers(dataset["outsider"]))
            assert denied.status_code == 404
            dashboard = client.get("/api/v1/dashboard/personal", headers=headers(dataset["owner"]))
            assert dashboard.status_code == 200
            assert client.get("/ready").status_code == 200
    finally:
        api.dispose()
    from backend.app.email_delivery import DeliveryUnavailable, TestCaptureAdapter, deliver_one
    from backend.app.production_database import validate_runtime_database_role

    role = scoped_engine(engine, dataset, "mail")
    try:
        with Session(role) as session:
            validate_runtime_database_role(session)
            capture = TestCaptureAdapter()
            original_key = os.environ["ACCOUNT_OUTBOX_AEAD_KEY"]
            os.environ["ACCOUNT_OUTBOX_AEAD_KEY"] = os.urandom(32).hex()
            get_settings.cache_clear()
            try:
                deliver_one(session, capture)
            except DeliveryUnavailable:
                assert not capture.messages
            else:
                raise RuntimeError("Wrong recovery key did not fail closed")
            finally:
                os.environ["ACCOUNT_OUTBOX_AEAD_KEY"] = original_key
                get_settings.cache_clear()
                session.rollback()
            assert deliver_one(session, capture)
            assert len(capture.messages) == 1
    finally:
        role.dispose()
    return {
        "verification_s": time.monotonic() - started,
        "authorized_download": 200,
        "unauthorized_download": 404,
        "dashboard": 200,
        "readiness": 200,
        "wrong_key_rejected": True,
        "restored_synthetic_deliveries": 1,
    }
