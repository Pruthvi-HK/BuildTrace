# Stage 9.1 production readiness audit

Baseline `7d1793e0bddd2b5de8a9df909dd01a70732ee0f4`. The guarded evidence retained from Stage 8 shows `0030_github_development`, `account_security_v4` prepared, no drift or fixture residue and no competing sessions or prepared transactions. The Stage 9.1 review used source, accepted query plans, lockfiles and prior guarded records. [Exact baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52721929058)

## Capability inventory

All development-verified rows retain their existing functional and isolation evidence. Production readiness remains open until the applicable operational gates pass.

| Capability | Development evidence | Production disposition |
| --- | --- | --- |
| Registration, login, verification, recovery and email changes | Stage 5A security regressions and Stage 6 account browser acceptance | Requires configured trusted delivery, independent versioned keys, rotation and production abuse controls. Missing keys or delivery block affected operations. |
| Account lifecycle, emergency holds, restoration and administrative governance | Canonical activation and emergency test cases in Stage 5A and specification sections 32–33 | Requires trusted host and identity/clearance providers, human roles, restricted database permissions and isolated recovery exercise. |
| Workspaces, projects and membership | Stage 5A tenant constraints and Stage 6 academic/corporate cases | Requires final lifecycle and tenant negative tests with production database principals. |
| Tasks, milestones, collaboration and history | Stage 5B and Stage 6 integrated coverage | Requires capacity and concurrency verification at representative volumes. |
| Private evidence, submission and review | Stage 5A scanner containment and Stage 6 guarded evidence journeys | Requires actual scanner, durable storage, isolation and paired restoration. |
| Notifications, reminders and escalation | Stage 7 worker, clock, deduplication and lifecycle tests | Requires scheduled production supervision, backlog targets and tested interruption recovery. |
| Reports and document exports | Stage 7 isolated CSV, XLSX and PDF checks, post-render authorization and 500-row cap | Requires staged CPU, memory, timeout and concurrency verification. PDF glyph coverage remains limited. |
| GitHub and contributor workflows | Stage 8 synthetic-provider and guarded Chromium evidence | Optional release feature. Requires live-provider acceptance and operational checks before enabling. Project-wide totals and exports deferred. |
| Frontend routing, memory-only session and failure recovery | Stage 6–8 delivered browser, cancellation and client regressions | Requires asset delivery policy and cross-engine and assistive-technology verification. |
| Schema history and durable processing | Stage 5A–8 preservation, downgrade refusal, worker leases, retries and postflight | Requires restricted-role migration, supervised execution and restore drill. |
| CI and deployment | Workflows use locked uv dependencies, npm ci, Python 3.12, PostgreSQL 18 and Node tests/build | Requires immutable image, SBOM, advisory gates, ingress and release runbook. Compose provisions local PostgreSQL and a test init script. It is a developer setup. |

Evidence indexes: [Stage 5A](STAGE_5A_ARCHITECTURE.md), [Stage 6](STAGE_6_ACCEPTANCE.md), [Stage 7](STAGE_7_ACCEPTANCE.md), [Stage 8](STAGE_8_ACCEPTANCE.md).

## Bottlenecks and Phase 9.2 scope

| Path and retained fixture result | Source-level diagnosis and action |
| --- | --- |
| Personal dashboard, 625 SELECTs at 100 candidates | `dashboard_routes.personal_dashboard` calls `services.list_projects_for_user`. Candidates are bounded before locking, then projects are locked one row at a time in order. Organization locks are already bulk, while current membership is loaded per organization and tenant validity revisited per project. First measure each query family and prototype ordered set locks plus batched exact tenant contexts. Preserve the fail-closed 101st-candidate behavior and revalidation after lock acquisition. |
| Project 28 and organization 14 dashboard SELECTs | The work aggregation already uses SQL. Distinguish query count from per-plan row visits. Measure representative tenant predicates and actual index choices before adding an index. |
| GitHub link creation 112, linked activity 101, register 69, identity verification 18 SQL statements | Count repeated account, project, consent and resource lookups separately from the bounded register query. Keep pre-provider checks, release locks for network I/O and reauthorize under locks afterward. Reuse verified data only within a valid boundary. Preserve keyset paging and current provider verification. |
| Webhook accept 7, redelivery 6, two-target processing 86 SQL statements | Keep cheap deduplication and bounded receipt fan-out. Measure transactions and revalidation per target. Separate lock time and provider time. Establish burst and lease contention limits before proposing worker concurrency changes. |
| Rate-limited history page attempt 38 SQL statements | Keep durable retries and per-page checkpoints. Baseline DB and provider wait independently. Avoid repeated role or metadata loading within a single unchanged validation boundary. |
| Inbox and unread 4 SELECTs each, reminder evaluation one advisory-lock SELECT and two bounded INSERT SELECTs | Retain bounded processing. Baseline fan-out and skewed unread backlogs with real cardinalities before any rewrite. |
| Report preview 18 SELECTs and 93 ms, exports 31 SELECTs each | Keep the post-render authorization check and bounded output. Retained 500-row export times are 163 ms CSV, 207 ms XLSX and 1,271 ms PDF. Isolate rendering CPU from DB occupancy and measure concurrent exports. |

The project register shares the project listing function with personal reporting and can omit its candidate cap. Bound its response through a compatible paged contract only after reviewing consumers and proving no visibility regression. Review task offset depth, membership-history pages and attachment metadata cardinality with realistic data. The engine uses `pool_pre_ping` without explicit process-specific sizing. Count checkout waits and transaction age before setting limits. Preserve report and attachment deadlines, and capture evidence of current behavior for paths without comparable retained plans.

Retained guarded plans establish applicability of project/task reporting and GitHub active-link, contributor and webhook target lookup indexes on fixtures. Some index checks disable sequential scans. This demonstrates index eligibility rather than a production planner choice. Phase 9.2 should capture default-planner EXPLAIN and bounded EXPLAIN ANALYZE with buffers on isolated synthetic data. Batch project locking only after proving deterministic lock ordering and concurrency parity for revocation, archival, stale account epochs, removed/rejoined episodes, organization generation changes and consent. Compare query growth at 1, 25 and 100 candidates and stop on correctness regressions. Keep baseline and optimized plan/cardinality/latency evidence side by side. Database schema changes need targeted plan evidence and migration verification.

## Performance objectives and load design

Phase 9.5 records bounded ASGI measurements using a disposable PostgreSQL 18 instance. Use those fixture measurements and their explicit limits when selecting staging capacity. [Capacity record](STAGE_9_CAPACITY.md)

Provisional reference setup is a 4-vCPU, 8-GiB Linux application tier and separate 4-vCPU, 16-GiB PostgreSQL 18 with SSD-class storage and same-region networking. Revisit after selecting infrastructure. Provider time and user transfer rate must be reported separately. These engineering objectives describe test gates, not measured capacity.

| Transaction | P50 / P95 objective |
| --- | --- |
| Login | 250 / 750 ms |
| Project register and task list/filter | 150 / 500 ms each |
| Personal dashboard at 100 candidates | 300 / 900 ms |
| Project dashboard and task mutation | 150 / 500 ms each |
| Evidence upload at 5 MiB including scan | 2 / 8 s |
| Authorized evidence download, first byte | 150 / 500 ms |
| Development list and GitHub link with controlled provider delay | 400 / 1,200 ms each |
| Notification inbox | 100 / 300 ms |
| Report preview, CSV or XLSX at supported bound | 250 / 1,500 ms |
| PDF at 500 rows | 1,500 / 4,000 ms |

Target 20 mixed business requests/s and notification processing of 30 jobs/minute, reminders 120 candidates/minute and optional GitHub workers 12 targets or pages/minute with controlled provider responses. Record queue age (P95 under five minutes) and drain time after bursts. Unexpected errors under 1%, zero authorization discrepancies, DB client connections and CPU under 70% sustained, worker RSS under 75% of assigned memory and checkout wait P95 under 100 ms. Subdivide results by operation and payload. Report P99 only with at least 1,000 samples per operation, alongside the count and duration.

| Profile | Active users | Org membership | Projects × tasks | Notifications, GitHub per day |
| --- | ---: | ---: | ---: | ---: |
| Small | 10 | 25 | 10 × 100 | 500, 100 |
| Medium | 40 | 250 | 80 × 400 | 10,000, 2,000 |
| Large test envelope | 100 | 1,000 | 250 × 1,000 | 100,000, 20,000 |

Use a seeded synthetic generator and ordinary authorization paths for representative users, membership skew, large directories, linked and independent projects, evidence fixtures and webhook bursts. Reserve a 100-candidate persona. Start with k6 for bounded HTTP workload and Python for deterministic worker/fixture coordination. Use five minutes warm-up, 20 steady-state, five burst and ten drain, with three comparable repeats and a separate one-hour soak if justified. Mix authentication, directory and project reads, dashboards, task writes and membership revocation, uploads/downloads, report rendering and durable jobs. Throttle a synthetic GitHub adapter, interrupt workers under supervision and validate durable recovery. Test against approved isolated targets only. Preserve lock/deadline telemetry, data seed, tool versions, exact SHA and cleanup evidence.

## Frontend and supply chain

Baseline gzip is 90.89 kB initial JS, 130.18 kB total JS, 7.73 kB GitHub lazy JS, 4.82 kB initial CSS and 9.13 kB total CSS. Review confirms lazy feature boundaries, in-memory bearer tokens, abortable workspace reads, current-session response fences and route recovery boundaries. Versioned immutable asset caching and short-lived HTML require deployment configuration. Private API and callback responses need explicit restrictive caching appropriate to ingress. Capture cold and warm mobile traces with constrained bandwidth, route errors and large registers. Verify Firefox and WebKit with account flow, download, task/detail navigation, focus restoration and OAuth popup handling. Use NVDA with a supported browser and VoiceOver/Safari for keyboard, live announcements, errors and zoom/reflow. Retain existing visual language and apply frontend-design before later interface changes. Sampled axe and Chromium evidence confer no compliance claim.

Runtime frontend dependencies are React and React DOM. Vite, TypeScript and ESLint sit in the build/test graph. npm audit found one moderate build-tool advisory for transitive minimatch, no high or critical results. Track a narrow build-tool upgrade and verify build, lint and lockfile behavior. Existing dependency locks provide reproducible dependency selection. CI action tags and mutable development PostgreSQL image tags leave artifact pinning work. Production authorization should require dated runtime and build advisories, patch/lifecycle policy, least-privilege CI, reviewed action SHAs, artifact SBOM and pinned base images. [npm advisory](https://github.com/advisories/GHSA-p9q2-3w37-w9wr) and [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

The locked Linux Python 3.12 runtime audit used `uv audit --frozen --no-dev`. OSV flagged five advisories across 46 packages and reported no adverse project statuses. Four affect cryptography 46.0.7 and one affects Pillow 13.0.0. The current cryptography upper bound excludes the scanner-reported fixed releases. Application imports use AESGCM for delivery and RSA key loading for GitHub App authentication. Reachability of the flagged paths has not been established, including whether deployed wheels use an affected bundled library. Verify the production image, update the constraint and repeat focused account and GitHub regression checks in 9.3. Evaluate ReportLab's Pillow dependency and the application export path, and record a verified workaround or wait for remediation if required. Review container and OS advisories against actual pinned artifacts in 9.6. Sources: [cryptography wheel advisory](https://github.com/pyca/cryptography/security/advisories/GHSA-537c-gmf6-5ccf), [CVE-2026-69248](https://nvd.nist.gov/vuln/detail/CVE-2026-69248), [cryptography package advisory](https://github.com/pyca/cryptography/security/advisories/GHSA-g6cj-pr64-35w5), [CVE-2026-69249](https://nvd.nist.gov/vuln/detail/CVE-2026-69249), and [Pillow advisory](https://nvd.nist.gov/vuln/detail/CVE-2026-137940).

## Production security blockers and release gate

The minimum release includes account security, organization/project access, work and evidence/reviews, in-app communication, and authorized bounded reporting. Every enabled feature requires operational verification. GitHub live operation, new development reports, AI and enterprise work are outside this minimum.

| Severity and affected capability | Evidence and required closure | Phase and owner action |
| --- | --- | --- |
| Critical governance and activation | Unconfigured trust adapters and prepared protocol. Implement trusted host, independent case approvals, custody, attestation, drain and restricted roles. Prove denial and postactivation recovery with synthetic isolated deployment. | 9.3 and 9.7. Owner provides human roles, independent approvals, approved trust services and activation ceremony authorization. |
| High account and invitation delivery | Existing adapter contract and encrypted outbox are development-verified. Production provider, rotation, expiry, retry and incident monitoring require configuration and actual delivery tests. | 9.3–9.4. Owner approves provider, sender domain and key custody. |
| High private evidence | Local storage plus fail-closed scanner boundary. Validate actual scanner, sandbox, ingress limits, quarantine, durable private mount and paired restore. | 9.3, 9.5–9.6. Owner approves storage/scanner and retention. |
| High pending dependency disposition | Locked audits found five Python runtime-graph advisories and one frontend build-graph advisory. Require a fixed lock or documented, independently reviewed risk disposition based on the shipped image and exercised paths. | 9.3 and 9.6. Owner accepts any residual release risk after independent review. |
| High ingress and runtime security | `main.py` includes explicit CORS and startup schema/protocol checks, while `/health` is liveness only. Validate proxy trust, HTTPS, host and request caps, CSP compatible with the callback, security headers, sanitized failures, rate-limit behavior and readiness. | 9.3 and 9.6. Owner authorizes domain and ingress. |
| High privileges and secrets | Development database wiring and single JWT key. Validate per-role grants, DB TLS, key rotation and rate limit behavior even during provider degradation. | 9.3. Owner approves secrets custodian and rotation policy. |
| High worker reliability and observability | A local supervisor, bounded queue samples, readiness checks and provisional recovery runbooks are available. Production service wiring, workload budgets and telemetry calibration require staging. | 9.4–9.6. Owner assigns service/on-call ownership. |
| High recovery and release integrity | No tested production paired restore or immutable deploy contract. Validate backup and independent restore, release signing/provenance, migration sequencing and forward recovery. | 9.5–9.7. Owner approves RPO/RTO, retention, staging and rollout. |
| High performance evidence | Query amplification and pool capacity measurements remain fixtures. Validate provisional targets and narrow supported workload to demonstrated capacity. | 9.2 and 9.5. Owner approves target hardware and release scale. |
| Medium compatibility | Accepted integrated browser sample is Chromium-based. Run real Firefox, WebKit and assistive technology on representative stage workflows. Fix material issues before release. | 9.5–9.7. Arrange test devices and independent review. |
| Conditional high GitHub | Real provider behavior and public delivery recovery remain unverified. Keep disabled or complete the approved real-provider gate with test App, private repository and scoped revocation. | 9.6–9.7 if enabled. Owner approves app, test repository and webhook exposure. |

Phase 9.1 makes no application or migration changes. Earlier guarded performance evidence is sufficient to choose optimization priorities. Fresh production latency, stress, browser and database measurements are zero in this audit. Stage 9.2 starts with the bounded authorization query baseline and parity tests, then optimizes the proven dominant paths.

Phase 9.2 compared the retained dashboard and GitHub fixtures against the optimized paths. Production capacity and operational blockers remain open. [Comparative measurements](STAGE_9_OPTIMIZATION.md)

Phase 9.3 verification established bounded startup and local adapter controls while retaining open production gates for deployment identity, grants, delivery, scanner and ingress. The latest locked runtime audit still flags Pillow. [Updated security disposition](STAGE_9_SECURITY.md)

The Phase 9.3 continuation records separate local, configuration, external, governance and advisory gates. Positive runtime and worker grants, durable invitation delivery and account email readiness remain local implementation items. [Continuation checkpoint](STAGE_9_SECURITY.md#continuation-checkpoint)

Phase 9.3 adds durable invitation delivery, guarded API and worker-family profiles, provisioned outbox row security, and a guarded single-operation restoration redemption executor. Production requires a restricted host and trusted transport for redemption. [Delivery and grant profiles](STAGE_9_SECURITY.md#durable-delivery-and-grant-profiles)

Phase 9.5 demonstrates bounded restricted-role workload processing and a consistent local logical restore. Staging must establish end-to-end backup encryption and off-host recovery, provision fresh workload identities independently of the restored cluster, and measure sustained mixed workload capacity with multiple tenants and principals. The production advisory, administrative trust, scanner, mail and ingress gates remain open. [Capacity](STAGE_9_CAPACITY.md) · [Recovery](STAGE_9_RECOVERY.md)

Phase 9.6 delivery and production gates are tracked separately in the [staging acceptance checklist](STAGE_9_STAGING_ACCEPTANCE.md#phase-97-release-checklist). The production adoption gates still include the dependency advisory, external governance and transport, scanner, mail, ingress, hosting, and encrypted off-host recovery.

Phase 9.7A records per-advisory dispositions and the production promotion gate in [final security](STAGE_9_FINAL_SECURITY.md). The [technical acceptance](STAGE_9_TECHNICAL_ACCEPTANCE.md) and [external requirements](STAGE_9_PRODUCTION_REQUIREMENTS.md) records track separate closure evidence and accountable roles.

The [final closure register](STAGE_9_TECHNICAL_ACCEPTANCE.md#final-closure-register) records verified technical work separately from release blockers and prerequisites. Provider-neutral planning may proceed while production promotion remains blocked.
