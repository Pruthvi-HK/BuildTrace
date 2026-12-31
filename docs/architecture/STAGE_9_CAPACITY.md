# Stage 9.5 capacity testing

## Isolation and execution

Run `python -m tests.stage95_lab --projects 12 --tasks 16 --requests 60` from the repository with the current backend environment and a local Docker daemon. The lab refuses remote Docker contexts and existing application database targets. It launches a fresh loopback-only PostgreSQL container with two CPUs, 768 MiB, 128 PID slots and 24 PostgreSQL connection slots. It uses the existing local PostgreSQL 18 image without pulling. The application pool has four connections and zero overflow. Benchmark traffic stays in-process ASGI and makes no GitHub calls or real deliveries. Its temporary working directory isolates settings from the owner's repository `.env`.

Each run records the seed and dataset shape. Fixture names and account identities derive from the seed. Database-generated business identifiers and timestamps vary, as they do through normal service paths. The harness uses normal project and task creation, organization services, authenticated requests, the real storage binding and a scanner adapter limited to the harmless synthetic attachment. The lab owner account spans independent, academic and corporate projects. The seed uses bounded dimensions and exits if setup reaches its deadline.

Read scenarios mix dashboard, register, task, milestone, organization, inbox and evidence requests. A mixed scenario inserts task writes. Dedicated dashboard and report scenarios separate expensive paths from the read mix. Report clients exercise CSV, XLSX and PDF behind the production render semaphore and authorization checks. Each scenario has a finite request budget. The deadline stops admission between requests. PostgreSQL connection, pool, lock and statement deadlines bound individual database waits. Use a small initial run before increasing project or task counts.

The dashboard preserves the 100-candidate boundary. Retain the previous 625-to-24 SELECT optimization and boundary regression. The concurrency harness uses one authenticated owner per ASGI client lane, so lock contention is intentionally biased toward a shared identity. Report aggregate mixed-route P95 only with at least 60 observed requests and no P99 from these fixtures.

## Capacity and optimization gates

Use the Phase 9.1 reference of a 4-vCPU, 8-GiB application tier and a separate 4-vCPU, 16-GiB PostgreSQL tier with SSD-class storage as an initial staging experiment. Keep API and worker pool budgets below PostgreSQL's connection limit with explicit administrative and recovery headroom. Start with one worker per family and a small pool. Enable an additional replica only after queue age, checked-out connections and authorization contention have been measured. Size private volume and off-host backup storage independently from the database using measured retained bytes per submission, retention duration and staging headroom.

A smaller staging smoke configuration can start with 2 vCPU and 4 GiB for the API and bounded workers, plus 2 vCPU and 8 GiB for PostgreSQL. This is an engineering starting point. Reserve database connections for migrations, monitoring and recovery before allocating runtime pools. A private persistent volume and independent off-host backup target need separate usage alerts. Measure ingress and egress bytes during export, evidence download and restore drills before specifying production link capacity.

Escalate staging capacity experiments when sustained pool occupancy reaches 70%, oldest eligible work exceeds five minutes, or API latency and failure rates exceed the provisional Phase 9.1 objectives. Instrument checkout waits, lock waits, database temporary bytes, evidence scanning duration and per-format renderer memory before tuning. These triggers are provisional. The local fixture does not establish production throughput or supported user count.

Maintain tenant authorization checks and the export ceiling during any targeted optimization. Use a comparable before/after scenario before changing runtime queries, indexes or deployed pool sizes.

In the 100-project, 800-initial-task fixture, an eight-client personal dashboard run completed 80 requests at 20.31 requests/s with a 352 ms median and 580 ms P95. The fixture used 26 SELECTs per dashboard with two organization contexts. The 80-request mixed run completed all requests at 6.95 requests/s with a 227.6 ms median and 1,179.2 ms P95. The mixed shape includes the unbounded project register and shared-principal writes. The follow-up register-only scenario isolates the project listing cost before adjusting query shape.

| Restricted API workload | Requests and clients | Requests/s | Median ms | P95 ms | Maximum ms |
| --- | --- | --- | --- | --- | --- |
| Read mix | 80 / 1 | 5.36 | 59.0 | 965.9 | 1,815.7 |
| Read mix | 80 / 4 | 7.80 | 93.5 | 922.9 | 1,702.7 |
| Personal dashboard | 80 / 8 | 20.31 | 352.3 | 579.9 | 695.0 |
| Mixed, including 14 task creates | 80 / 8 | 6.95 | 227.6 | 1,179.2 | 1,380.7 |
| Small CSV, XLSX and PDF | 24 / 2 | 18.58 | 104.4 | — | 153.5 |
| 500-row CSV, XLSX and PDF | 12 / 2 | 4.14 | 593.7 | — | 724.6 |

All 356 requests in the five 100-project scenarios and the independent 500-row scenario returned their expected success statuses. The 501-row export returned the expected 413 separately. Median 500-row format latency was 385 ms for CSV, 384 ms for XLSX and 659 ms for PDF, with four samples each. Combined downloads were 472,894 bytes. The eight-client runs used all four API pool connections. The report run used two, with 2.63 API CPU seconds across 2.90 elapsed seconds. PostgreSQL reported 70.38 MiB, 13 PIDs and 20.6 MB read / 94.2 MB written in the sample taken after the report workload and worker drain. That sample is neither peak usage nor a database CPU average.

### Measured project register correction

Two comparable runs used 100 projects, 200 initial tasks, the same seeded tenant distribution, restricted API grants and 12 single-client requests each. The register required 517 SELECTs per request before the correction and 20 afterward, a 96.1% reduction. Median latency fell from 742.5 ms to 69.4 ms and the maximum from 1,400.6 ms to 145.5 ms. Both returned 12 successes and the same total response byte count.

A second pair used the same seed and fixture plus transaction and lock instrumentation. It again measured 517 versus 20 SELECTs and total SQL statements per request. Median request latency was 3,735.8 versus 214.7 ms and median transaction duration was 1,138.9 versus 123.0 ms across 24 transactions per run. Transaction timing ends at the SQLAlchemy commit or rollback event, before the driver's completion round trip. Both used one checked-out API connection at peak. The independent database probe saw zero lock waiters in 399 baseline and 23 optimized samples. The single-client profile offers an idle contention baseline. The guarded competing operation tests provide separate lock behavior evidence. Both runs completed 12 requests and returned 464,136 bytes. The differing latencies between pairs illustrate the sensitivity of this Windows Docker fixture to local conditions. The SQL counts reproduced exactly.

The register had one project lock query per candidate and repeated schema capability and deferred division queries during serialization. Root cause was app query shape. The correction acquires bounded share-lock batches in the existing immutable UUID order, eagerly loads division fields only on supported schemas and evaluates serialization capability once per response. Authorization locking, membership epochs, organization generation validation, result ordering and the 100-candidate personal dashboard rejection remain intact. Guarded cases checked ordering, concurrent offboarding and the 101-project register result.

To reproduce the comparison, export accepted commit `41856ac976f2dfaafceb00b9b708d4284b653bcd` with `git archive` to a temporary directory. Copy only the three `tests/stage95_*.py` harness modules into that archive. From each source root, run the same environment's Python with `-m tests.stage95_lab --projects 100 --tasks 2 --requests 12 --register-only --load-only --seed 9501`. Add `--revision` with the full accepted SHA for the source archive. Run sequentially to avoid simultaneous fixture generation. The batch optimizer needs no new index or migration.

### Worker backlog

The 500-row report fixture produced 500 pending notification jobs. The reminder evaluation queued 20 task and three milestone occurrences. Bound by 20 batches of 20, the restricted notification worker projected exactly 400 jobs in 20.66 s, or 19.36 projections/s, with 119 pending jobs at the snapshot. Reminder occurrences and asynchronously expanded notification jobs have distinct identities and queue counts. The remaining durable work was restored as part of the paired drill. The temporary database failure exercise returned readiness 503 and then 200 in 2.62 s.

An independent restricted-role drill processed five synthetic historical sync pages in 2.41 s and four webhook targets in 1.07 s. Four exact replays produced no additional targets. The imported register and linked activity checks took 151 ms and 74 ms respectively. Invitation delivery and redemption, organization offboarding cleanup, account lifecycle cleanup and an evidence recovery pass completed against the same sandbox. The evidence pass had no objects eligible for removal. These single observations establish successful processing of the fixture.

### Verification accounting

Three distinct guarded PostgreSQL cases covered the 101-project register and dashboard boundary, UUID-order lock acquisition, and a personal dashboard read waiting for committed offboarding. The guarded runner matched 185 file fingerprints and recorded 20 heartbeats with Windows Job Object containment. Postflight confirmed schema head `0031_invitation_outbox`, no pending schema changes, no competing sessions, no prepared transactions, no temporary roles and the prepared state of `account_security_v4`. Five harness unit cases covered literal-sensitive catalogue comparison, rejected database targets and refusal to remove an unlabeled container. Scenario requests, restored rows and repeated executions are accounted for independently of pytest case counts.

Retained Phase 9.4 evidence includes six standalone operations cases and seven distinct guarded PostgreSQL cases covering worker interruption, stale lease fencing, profile enforcement and retry. These are historical results. The Phase 9.5 readiness interruption separately tests a paused synthetic database and a fresh API connection after service resumes. Longer mixed workloads, multiple writer identities, saturated-pool recovery and cross-engine browser measurements remain outside the demonstrated fixture envelope.

## Recovery and handoff

The harness restores a paired archive and evidence set only after workload clients and workers finish. See the measured smoke result and recovery prerequisites in the [recovery runbook](STAGE_9_RECOVERY.md).

Live providers, cross-host recovery, production ingress, wider workload coverage, independent principals, longer soaks and staged capacity validation remain explicit acceptance gates. Carry forward the Pillow advisory, trusted identity and incident-clearance issuers, restricted executor and transport, independent attestation, human governance assignments and real scanner, mail and ingress acceptance.

The [deployment reference](STAGE_9_DEPLOYMENT.md) starts with one API process, a four-connection production API pool and no overflow. The worker supervisors retain their independent three-connection pool caps. Account for every enabled profile and reserve administrative headroom before scaling.
