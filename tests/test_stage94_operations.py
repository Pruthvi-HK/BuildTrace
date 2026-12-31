import json
import os
import subprocess
import sys
from threading import Event, Timer

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from test_stage5b_collaboration import _tasks, _user
from test_stage93_production_grants import _provision

from backend.app import main, worker_runtime, worker_supervisor
from backend.app.models import ProjectRole
from backend.app.schemas import TaskCreate
from backend.app.services import add_project_member, create_task


def test_worker_profile_and_queue_metrics(
    test_engine, session, protocol_activation_role_engines, monkeypatch
):
    worker = protocol_activation_role_engines["notification"]
    _provision(test_engine, worker, "notification")
    monkeypatch.setenv("BUILDTRACE_WORKER_LOGIN", worker.url.username)
    with Session(worker) as scoped:
        worker_runtime.validate_worker(scoped, "notification")
        assert worker_runtime.queue_metrics(scoped, "notification") == {
            "eligible": 0,
            "expired_leases": 0,
            "oldest_eligible_seconds": 0,
            "terminal": 0,
            "sample_capped": 0,
        }
        with pytest.raises(worker_runtime.WorkerUnavailable, match="profile"):
            worker_runtime.validate_worker(scoped, "reminders")
    owner, project, _, _ = _tasks(session)
    recipient = _user(session)
    add_project_member(session, owner.id, project.id, recipient.id, ProjectRole.STUDENT)
    create_task(
        session,
        owner.id,
        project.id,
        TaskCreate(title="Queued assignment", assignee_user_id=recipient.id),
    )
    env = dict(
        os.environ,
        DATABASE_URL=worker.url.render_as_string(hide_password=False),
        BUILDTRACE_WORKER_LOGIN=worker.url.username,
    )
    result = subprocess.run(
        [sys.executable, "-m", "backend.app.worker_supervisor", "notification", "--once"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
        text=True,
        check=True,
    )
    reports = [json.loads(line) for line in result.stdout.splitlines()]
    assert reports[-1]["event"] == "batch"
    assert reports[-1]["projected"] == 1
    assert reports[-1]["eligible"] == 0
    monkeypatch.setenv("BUILDTRACE_WORKER_LOGIN", "wrong-worker")
    with Session(worker) as session:
        with pytest.raises(worker_runtime.WorkerUnavailable, match="identity"):
            worker_runtime.validate_worker(session, "notification")


def test_readiness_is_distinct_from_liveness(monkeypatch):
    client = TestClient(main.app)
    monkeypatch.setattr(main, "validate_security_compatibility", lambda: "prepared")
    assert client.get("/ready").json() == {"status": "ready"}

    def broken():
        raise RuntimeError("private connection detail")

    monkeypatch.setattr(main, "validate_security_compatibility", broken)
    ready = client.get("/ready")
    assert ready.status_code == 503
    assert ready.json() == {"status": "unavailable"}
    assert ready.headers["cache-control"] == "no-store"
    assert client.get("/health").status_code == 200


def test_worker_error_output_is_redacted(monkeypatch, capsys):
    def broken(*_args, **_kwargs):
        raise RuntimeError("private provider response")

    monkeypatch.setattr(worker_supervisor, "run_batch", broken)
    assert worker_supervisor.batch_child("github_sync", 1) == 1
    assert json.loads(capsys.readouterr().out) == {
        "worker": "github_sync",
        "event": "failed",
        "reason": "processing_error",
    }


def test_batch_counters_do_not_escape_scope():
    from backend.app.worker_metrics import batch_counters, record

    record("completed")
    with batch_counters() as first:
        record("provider_rate_limited")
    with batch_counters() as second:
        record("lease_lost")
    assert first == {"provider_rate_limited": 1}
    assert second == {"lease_lost": 1}


def test_supervisor_recovers_after_database_unavailability(monkeypatch, capsys):
    stop = Event()
    launch = subprocess.Popen
    scripts = iter(
        (
            'print(\'{"event":"failed","reason":"database_unavailable"}\'); raise SystemExit(75)',
            'print(\'{"event":"batch","processed":1}\')',
        )
    )
    delays = []

    def wait(seconds):
        delays.append(seconds)
        if len(delays) == 2:
            stop.set()
        return stop.is_set()

    def start(_argv, **options):
        return launch([sys.executable, "-c", next(scripts)], **options)

    monkeypatch.setattr(stop, "wait", wait)
    monkeypatch.setattr(worker_supervisor.subprocess, "Popen", start)
    assert worker_supervisor.supervise("notification", 1, stop, once=False) == 0
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [record["event"] for record in records] == [
        "started",
        "failed",
        "retry",
        "batch",
        "stopped",
    ]
    assert records[1]["reason"] == "database_unavailable"
    assert delays == [2, 1]


@pytest.mark.parametrize("finishes", [True, False])
def test_supervisor_drain_or_interrupt(monkeypatch, capsys, finishes):
    stop = Event()
    launch = subprocess.Popen
    children = []
    work = (
        'import time; time.sleep(0.2); print(\'{"event":"batch","processed":1}\')'
        if finishes
        else "import time; time.sleep(30)"
    )

    def start(_argv, **options):
        child = launch([sys.executable, "-c", work], **options)
        children.append(child)
        timer = Timer(0.05, stop.set)
        timer.start()
        timers.append(timer)
        return child

    timers = []
    monkeypatch.setattr(worker_supervisor.subprocess, "Popen", start)
    monkeypatch.setattr(worker_supervisor, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(worker_supervisor, "SHUTDOWN_SECONDS", 0.6)
    try:
        assert worker_supervisor.supervise("notification", 1, stop, once=False) == 0
    finally:
        for timer in timers:
            timer.join()
    assert len(children) == 1 and children[0].poll() is not None
    events = [json.loads(line)["event"] for line in capsys.readouterr().out.splitlines()]
    assert "draining" in events
    assert ("batch" in events) is finishes
    assert ("interrupted" in events) is not finishes
    assert events[-1] == "stopped"
