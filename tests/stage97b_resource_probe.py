"""Bounded local CPU and memory probe using the disposable HTTPS staging harness."""

import json
import os
import secrets
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic
from urllib.parse import urlencode

from tests import stage96_lab as lab


def configure(override):
    override["services"]["api"].update(cpus=0.1, mem_limit="512m", memswap_limit="512m")


def run(compose, port, ca):
    timings = {}

    def request(label, path, *, method="GET", body=None, headers=None, expected=200):
        started = monotonic()
        status, _, payload = lab.request(
            True, port, ca, path, method=method, body=body, headers=headers
        )
        assert status == expected, (label, status)
        timings[label] = round(monotonic() - started, 3)
        return payload

    started = monotonic()
    compose("up", "-d", "--no-deps", "api", "ingress", "frontend")
    lab.wait_for(lambda: lab.request(True, port, ca, "/health")[0] == 200, seconds=90)
    timings["compose_start_to_health"] = round(monotonic() - started, 3)
    api_id = compose("ps", "-q", "api")
    stats = lab.call(
        "docker",
        "inspect",
        "--format",
        "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}",
        api_id,
    )
    assert stats == "100000000 536870912 536870912", stats
    idle = int(compose("exec", "-T", "api", "cat", "/sys/fs/cgroup/memory.current"))
    request("prepared_readiness", "/ready", expected=503)
    payload = urlencode({"username": "owner@example.edu", "password": lab.SYNTHETIC_PASSWORD})
    credentials = json.loads(
        request(
            "authentication",
            "/api/v1/auth/login",
            method="POST",
            body=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    )
    auth = {"Authorization": "Bearer " + credentials["access_token"]}
    user = json.loads(request("account", "/api/v1/auth/me", headers=auth))
    writes = {**auth, "Content-Type": "application/json"}
    project = json.loads(
        request(
            "project_create",
            "/api/v1/projects",
            method="POST",
            expected=201,
            headers=writes,
            body=json.dumps({"name": "Synthetic resource probe"}),
        )
    )
    task_path = f"/api/v1/projects/{project['id']}/tasks"
    request(
        "task_create",
        task_path,
        method="POST",
        expected=201,
        headers=writes,
        body=json.dumps({"title": "Synthetic coordination", "assignee_user_id": user["id"]}),
    )
    request("task_list", task_path, headers=auth)
    dashboard = "/api/v1/dashboard/personal"
    request("dashboard", dashboard, headers=auth)
    for fmt in ("csv", "xlsx", "pdf"):
        assert request(fmt, f"/api/v1/reports/personal/export/{fmt}", method="POST", headers=auth)
    with ThreadPoolExecutor(max_workers=3) as executor:
        list(
            executor.map(
                lambda n: request(f"dashboard_parallel_{n}", dashboard, headers=auth), range(3)
            )
        )
    peak = int(compose("exec", "-T", "api", "cat", "/sys/fs/cgroup/memory.peak"))
    connections = int(
        compose(
            "exec",
            "-T",
            "database",
            "psql",
            "-XAt",
            "-U",
            "postgres",
            "-d",
            "stage96",
            "-c",
            "SELECT count(*) FROM pg_stat_activity WHERE usename = 'stage_api'",
        )
    )
    started = monotonic()
    compose("stop", "--timeout", "25", "api")
    exit_state = lab.call(
        "docker", "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", api_id
    )
    assert exit_state in {"0 false", "143 false"}, exit_state
    timings["compose_graceful_stop"] = round(monotonic() - started, 3)
    print(
        json.dumps(
            {
                "timings_seconds": timings,
                "idle_cgroup_bytes": idle,
                "peak_cgroup_bytes": peak,
                "runtime_connections_after_burst": connections,
                "exit_state": exit_state,
            },
            sort_keys=True,
        ),
        flush=True,
    )


def oom_probe(project):
    name = f"{project}-oom"
    label = f"com.buildtrace.probe={project}"
    cid = lab.call(
        "docker",
        "create",
        "--name",
        name,
        "--label",
        label,
        "--network",
        "none",
        "--read-only",
        "--memory",
        "512m",
        "--memory-swap",
        "512m",
        "--cpus",
        "0.1",
        "--entrypoint",
        "python",
        lab.BACKEND,
        "-c",
        "data = bytearray(640 * 1024 * 1024)",
    )
    try:
        lab.call("docker", "start", cid)
        assert lab.call("docker", "wait", cid, timeout=45) == "137"
        assert lab.call("docker", "inspect", "--format", "{{.State.OOMKilled}}", cid) == "true"
        print("Isolated 512 MiB OOM control exited 137 and OOMKilled=true.", flush=True)
    finally:
        lab.call("docker", "rm", "-f", cid)


def main():
    lab.local_docker()
    lab.BACKEND = "buildtrace-stage97a-backend:local"
    lab.FRONTEND = "buildtrace-stage97a-frontend:locked"
    project = f"buildtrace-stage96-free-{secrets.token_hex(6)}"
    with tempfile.TemporaryDirectory(prefix="BuildTrace-97B-") as directory:
        os.chdir(directory)
        try:
            # Reuse the established TLS database, evidence and role setup and cleanup.
            from tests import stage97b_resource_probe as probe

            lab.run_lab(Path(directory), project, probe=probe)
            oom_probe(project)
        finally:
            os.chdir(lab.ROOT)


if __name__ == "__main__":
    main()
