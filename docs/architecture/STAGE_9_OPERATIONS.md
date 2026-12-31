# BuildTrace worker operations

Phase 9.4 retains PostgreSQL as the source of queue state and eligibility. The API starts no workers. Each explicitly started supervisor admits one isolated batch process at a time. Run different families as separate processes with the Phase 9.3 grant profiles and a protected workload-specific database URL.

## Worker inventory

| Family | Database profile | Work, scheduling and recovery |
| --- | --- | --- |
| `account_delivery` | `account_delivery` | Resolve approved SMTP configuration, expire eligible old work, then process ordinary account mail. PostgreSQL selects due sends and reclaims expired leases. The eight-attempt ceiling, terminal erasure and protocol activation gate remain in the service. |
| `invitation_delivery` | `invitation_delivery` | Process due invitation mail with the same SMTP prerequisites. Recipient generation, invitation validity and fencing remain local to the invitation service. Eight attempts remain the ceiling. |
| `emergency_delivery` | `emergency_delivery` | The restored-account mail service remains on the restricted host boundary from 9.3. The general supervisor rejects this family until a trusted transport is accepted. Guarded synthetic calls use the dedicated entry point. |
| `account_cleanup` | `account_cleanup` | Claim due lifecycle operations and advance their existing bounded slices. Expired leases reclaim interrupted work. Terminal state remains inspectable. |
| `organization_cleanup` | `organization_cleanup` | Advance the fenced organization cleanup cursor. Existing due and expired-lease selection and the 32-claim ceiling remain authoritative. |
| `evidence_recovery` | `evidence_recovery` | Sweep every five minutes. An advisory transaction lock serializes supervised sweeps. The storage binding and per-object leases protect live writes. An interrupted sweep is safe to repeat. |
| `notification` | `notification` | Poll for pending fan-out and projection work. Source occurrence and recipient identities deduplicate writes. Transactional claims and domain-specific retries remain intact. |
| `reminders` | `reminders` | Evaluate every minute. The existing worker uses a transaction advisory lock, database UTC time and occurrence uniqueness. It evaluates current eligibility after downtime. |
| `github_sync` | `github_processing` | Claim due synchronization jobs only when GitHub is enabled. Each claim advances a provider page. A 90-second lease, fenced settlement and provider backoff remain in the worker. |
| `github_webhook` | `github_processing` | Requires GitHub and webhook processing to be enabled. Each claim processes one due connection target. The 75-second lease, retry deadlines, provider reauthorization and five-attempt ceiling remain in the worker. |

Account email history retention and rate-limit bucket retention remain explicit maintenance primitives. They delete rows and are excluded from the runtime worker profiles. See the established retention rules before any separately authorized maintenance. Private evidence recovery uses a wall-clock limit for its directory sweep. Large-directory progress under repeated deadlines needs capacity verification.

## Explicit execution and supervision

Set `BUILDTRACE_WORKER_LOGIN` to the expected restricted login. Supply `DATABASE_URL` and application settings through the trusted secret provisioning mechanism, separately for each family. Evidence recovery also needs the corresponding private volume. GitHub and mail require their respective provider configuration. The supervisor accepts a batch limit from 1 to 20 and defaults to 5.

```text
python -m backend.app.worker_supervisor notification --limit 5
python -m backend.app.worker_supervisor reminders --once
```

Due time, retry time and durable lease expiry stay in PostgreSQL. Queue workers poll at intervals between one and 30 seconds. Periodic workers wait between invocations. A delayed or stopped worker does not spawn a batch for every missed interval. Replica concurrency uses the original database claims. Start one replica per family until capacity tests establish a safe connection and provider budget.

The supervisor stops admitting batches on SIGINT or SIGTERM and closes its control pipe so the child stops claiming at the next job boundary. It gives the in-flight operation five seconds to finish and reaps a killed subprocess without synthesizing a completion. A running batch has a 60-second wall-clock limit. The control pipe and child watchdog also bound work after parent loss. Existing transactions and lease recovery remain the correctness boundary. Process isolation limits how long one provider call can block the supervisor. External SMTP acceptance and lease settlement are separate operations, so a kill after provider acceptance can still produce a duplicate delivery attempt.

Exit 0 indicates a normal stop or intentionally disabled optional work. Exit 78 means startup configuration or a required capability is unavailable. Temporary failures back off from two seconds to a maximum of 60 seconds. Five consecutive failed batches exhaust the restart budget and exit 75. The `--once` mode returns the batch result after one invocation.

For a future standard Linux service, use the following policy with a protected identity-specific environment and private log collection. Mixed termination sends the initial signal to the supervisor and keeps the remaining processes inside the service shutdown boundary. Validate the real service manager and dependency wiring during deployment preparation. Keep startup explicit. [systemd process termination](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html)

```ini
[Unit]
StartLimitIntervalSec=600
StartLimitBurst=3

[Service]
Type=simple
WorkingDirectory=/srv/buildtrace
ExecStart=/srv/buildtrace/.venv/bin/python -m backend.app.worker_supervisor notification
Restart=on-failure
RestartPreventExitStatus=78
RestartSec=30s
KillMode=mixed
TimeoutStopSec=15s
```

## Health, metrics and safe recovery

`GET /health` is process liveness. `GET /ready` checks database compatibility and, in production, scanner readiness and the mandatory mail configuration and activation gate. Provider delivery outcomes are assessed by the worker and staging acceptance. Both endpoints avoid reporting topology or private diagnostics. A disabled GitHub integration does not affect API readiness.

Collect worker stdout only through a restricted operational sink. JSON batch events identify the family, sampled queue counts, oldest sampled eligible age, expired leases, terminal backlog, elapsed time and available service outcomes. Batch and process events can serve as heartbeat and restart signals. Counts are sampled at 1,001 eligible, expired or terminal rows combined. Use `sample_capped` to identify a lower bound. Mail records claims, retry or terminal settlements and fence loss where available. GitHub records claims and provider retry and failure hints. These measurements cover explicit batches. Live provider calibration and independent delivery health probes still require operational acceptance. The supervisor emits fixed reason codes and does not forward child stderr or raw provider errors.

| Provisional alert | First response |
| --- | --- |
| Two missed periodic intervals or 90 seconds without a queue-worker event | Check supervised process state and recent exit codes. Keep a single authorized consumer until the cause is understood. |
| Oldest eligible work above five minutes, or saturated sample for five minutes | Compare worker throughput, lock waits and provider limits. Scale only after measuring database capacity. |
| Three failed batches, growing terminal counts or repeated expired leases | Correlate the family and reason code with dependency status. Preserve durable job state. Restart only after remediation and let existing leases expire naturally. |
| Database or mandatory scanner unavailable | Mark the affected service unready. Check the authorized endpoint and credential rotation state. Keep evidence cleanup and uploads fenced. |
| Mail transport repeatedly fails | Stop the affected consumer, check trusted transport and provider-side acceptance, then resume within the original retry path. Keep tokens and queue contents private. |
| Optional GitHub backlog or provider rate pressure | Check scoped provider status and preserve retry deadlines. Reduce concurrency rather than forcing a replay. |

Never clear a fence, reactivate a terminal job, change consent or inspect ciphertext to work around a failed run. Escalate governance failures through the approved case path. The Pillow advisory, trusted identity and incident-clearance issuers, restricted executor transport, independent attestation, governance assignments and real scanner, mail and ingress acceptance remain release blockers.

## Phase 9.5 capacity handoff

The [capacity lab](STAGE_9_CAPACITY.md) and [recovery drill](STAGE_9_RECOVERY.md) define isolated workload and restore procedures. Do not direct either at the guarded functional database.

Measure throughput and oldest eligible age per family under burst and steady load, including restart and expired-lease recovery. Measure report-render latency and memory with concurrent dashboards, worker pool utilization and lock waits. Exercise evidence sweep duration as the directory grows. Calibrate the provisional thresholds with real staging telemetry, including provider timeouts, rate limits and database outages. Local fixture results establish functional behavior.

## Verification

Six standalone cases passed for readiness, redaction, batch counter isolation, recovery after a simulated database outage, graceful completion and forced subprocess termination. Seven distinct guarded PostgreSQL cases passed across nine successful executions. The repeated worker case first verified the restricted login and empty counters, then processed a persisted notification through a real supervisor subprocess and rejected the wrong profile and identity. Other guarded cases exercised stale mail fencing, invitation retry exhaustion, serialized reminder batches, historical GitHub retry and webhook rollback, and the restricted cleanup workloads. Earlier accepted provider-independent security and frontend checks remain valid.

The final guarded run selected three cases, passed all three and matched 182 source fingerprints. Windows Job Object containment recorded 30 heartbeats and a 0.116-second maximum runner monitoring gap. Postflight confirmed `0031_invitation_outbox`, no schema drift and zero competing sessions, prepared transactions, temporary roles or unexpected queue residue. The security protocol remains prepared. Ruff, Python compilation and whitespace checks passed. No new migration, production process or frontend change was needed.

The [deployment reference](STAGE_9_DEPLOYMENT.md) packages each ordinary worker with its original restricted database identity and supervisor. Operational queue signals remain private. Emergency restoration uses the separate restricted authority.
