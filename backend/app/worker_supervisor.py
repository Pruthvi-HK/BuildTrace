"""Explicit local supervisor for isolated BuildTrace worker batches."""

import argparse
import json
import signal
import subprocess
import sys
import time
from threading import Event, Thread, Timer

from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from backend.app.worker_runtime import BATCH_LIMIT, FAMILIES, WorkerUnavailable, run_batch

INTERVALS = {"evidence_recovery": 300, "reminders": 60}
MAX_FAILURES = 5
POLL_SECONDS = 0.2
SHUTDOWN_SECONDS = 5
MAX_BATCH_SECONDS = 60
COUNTERS = {
    "processed",
    "expired",
    "eligible",
    "expired_leases",
    "terminal",
    "oldest_eligible_seconds",
    "sample_capped",
    "busy",
    "staging_removed",
    "objects_removed",
    "projected",
    "suppressed",
    "skipped",
    "retry",
    "failed",
    "fanout_retry",
    "fanout_failed",
    "tasks",
    "milestones",
    "claimed",
    "completed",
    "retry_scheduled",
    "terminal_failure",
    "provider_failure",
    "provider_rate_limited",
    "lease_lost",
}
REASONS = {
    "identity",
    "profile",
    "schema",
    "configuration",
    "delivery",
    "optional_disabled",
    "restricted_transport",
    "database_unavailable",
    "processing_error",
    "unavailable",
}


def emit(family: str, event: str, **fields: int | str) -> None:
    print(json.dumps({"worker": family, "event": event, **fields}), flush=True)


def batch_child(family: str, limit: int, *, stop: Event | None = None) -> int:
    # Service warnings may contain contextual details. Only this allowlisted
    # output goes to the supervisor's operational stream.
    try:
        metrics = run_batch(family, limit, stop=stop)
    except WorkerUnavailable as error:
        reason = str(error)
        if reason not in REASONS:
            reason = "unavailable"
        emit(family, "unavailable", reason=reason)
        return 0 if reason == "optional_disabled" else 78
    except OperationalError:
        emit(family, "failed", reason="database_unavailable")
        return 75
    except ValidationError:
        emit(family, "unavailable", reason="configuration")
        return 78
    except Exception:
        emit(family, "failed", reason="processing_error")
        return 1
    emit(family, "batch", **{key: value for key, value in metrics.items() if key in COUNTERS})
    return 0


def supervise(family: str, limit: int, stop: Event, *, once: bool) -> int:
    failures = 0
    idle = 1
    interval = INTERVALS.get(family, 0)
    emit(family, "started")
    while not stop.is_set():
        started = time.monotonic()
        argv = [sys.executable, "-m", __spec__.name, family, "--batch-child", "--limit", str(limit)]
        with subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            start_new_session=sys.platform != "win32",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0,
        ) as child:
            assert child.stdin is not None and child.stdout is not None
            shutdown_deadline = None
            while True:
                try:
                    child.wait(timeout=POLL_SECONDS)
                    output = child.stdout.read()
                    break
                except subprocess.TimeoutExpired:
                    now = time.monotonic()
                    if stop.is_set() and shutdown_deadline is None:
                        shutdown_deadline = now + SHUTDOWN_SECONDS
                        child.stdin.close()
                        emit(family, "draining")
                    if now - started >= MAX_BATCH_SECONDS or (
                        shutdown_deadline is not None and now >= shutdown_deadline
                    ):
                        child.kill()
                        child.wait(timeout=SHUTDOWN_SECONDS)
                        emit(family, "interrupted")
                        output = ""
                        break
        duration_ms = int((time.monotonic() - started) * 1000)
        try:
            result = json.loads(output)
        except (json.JSONDecodeError, ValueError):
            result = {}
        if not isinstance(result, dict):
            result = {}
        outcome = result.get("event", "failed")
        if not isinstance(outcome, str) or outcome not in {"batch", "unavailable", "failed"}:
            outcome = "failed"
        exit_code = child.returncode
        if exit_code == 0 and outcome == "failed":
            exit_code = 75
        if outcome in {"batch", "unavailable", "failed"}:
            details = {k: v for k, v in result.items() if k in COUNTERS and type(v) is int}
            reason = result.get("reason")
            if isinstance(reason, str) and reason in REASONS:
                details["reason"] = reason
            emit(family, outcome, duration_ms=duration_ms, **details)
        if stop.is_set():
            break
        if once or exit_code == 78 or result.get("reason") == "optional_disabled":
            return exit_code if exit_code >= 0 else 75
        if exit_code != 0:
            failures += 1
            if failures >= MAX_FAILURES:
                emit(family, "restart_budget_exhausted", failures=failures)
                return 75
            delay = min(60, 2**failures)
            emit(family, "retry", delay_seconds=delay, failures=failures)
        else:
            failures = 0
            worked = any(
                v
                for k, v in result.items()
                if k in {"processed", "projected", "suppressed", "fanout", "tasks", "milestones"}
            )
            idle = 1 if worked else min(30, idle * 2)
            delay = interval or idle
        stop.wait(delay)
    emit(family, "stopped")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=FAMILIES)
    parser.add_argument("--limit", type=int, choices=range(1, BATCH_LIMIT + 1), default=5)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--batch-child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.batch_child:
        import os

        watchdog = Timer(MAX_BATCH_SECONDS + SHUTDOWN_SECONDS, os._exit, args=(75,))
        watchdog.daemon = True
        watchdog.start()
        stop = Event()

        def watch_parent() -> None:
            os.read(sys.stdin.fileno(), 1)
            stop.set()

        Thread(target=watch_parent, daemon=True).start()
        try:
            return batch_child(args.family, args.limit, stop=stop)
        finally:
            watchdog.cancel()
    stop = Event()

    def request_shutdown(*_args: object) -> None:
        stop.set()

    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, request_shutdown)
    return supervise(args.family, args.limit, stop, once=args.once)


if __name__ == "__main__":
    raise SystemExit(main())
