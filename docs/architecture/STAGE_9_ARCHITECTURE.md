# Stage 9 production architecture

## Roadmap and authority

| Phase | Deliverable and exit gate |
| --- | --- |
| 9.1 Audit | Reviewed source and retained evidence, release blocker register and measurable baseline. |
| 9.2 Optimization | Bounded authorization-preserving SQL improvements, representative plans and parity under concurrent lifecycle transitions. |
| 9.3 Security and trusted infrastructure | Implement production delivery, scanner and administrative boundaries. Prove role isolation, failure behavior and activation readiness in isolation. |
| 9.4 Worker reliability | Package bounded workers and recovery jobs with health, monitoring and shutdown. Coordinate adapter interfaces with 9.3. Exercise scheduler and drain behavior in 9.5. |
| 9.5 Load and recovery | Reproducible workload runs and an isolated database, evidence and key restore drill. Agree capacity and recovery objectives before staging. |
| 9.6 Staging and deployment | Provision approved infrastructure, validate immutable releases, TLS, secrets, migration controls and mixed-version compatibility in staging. |
| 9.7 Release | Independent security and operations acceptance, authorized activation ceremony, production smoke and monitored rollout. |

Routine in-scope code, synthetic tests and documentation can share a review cycle. Owner decisions cover spending and provisioning, domain and outbound provider setup, handling real data, release scope exceptions, irreversible operations, public exposure, production migration or traffic, operator appointments and protocol activation. The application activation quorum remains independently required. An owner project approval does not satisfy that quorum.

## Initial deployment

Use a small Linux container host or equivalent managed runtime with persistent private disk, an HTTPS ingress, separate API and worker processes from the same pinned image, and managed PostgreSQL 18 on a private network. Start with a single evidence-volume owner and co-locate API and evidence recovery where they require the same mount. Replicate stateless API traffic across hosts only after storage semantics and recovery are proven. Serve the Vite output and proxy API on the same origin. Separate public callback delivery from authenticated processing. GitHub stays off until the owner approves its real-provider gate. PostgreSQL remains the queue and consistency boundary.

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| E[Ingress and static assets]
    G[GitHub if enabled] -->|Signed HTTPS delivery| E
    E -->|Private HTTP| A[FastAPI]
    A -->|Restricted runtime role| P[(Private PostgreSQL 18)]
    A -->|Authorized evidence| V[(Private evidence volume)]
    A -->|Isolated scan| S[Scanner sandbox]
    T[Scheduler and supervisor] --> W[Bounded worker processes]
    W -->|Worker roles| P
    W -->|Authorized recovery| V
    W -->|TLS and bounded requests| D[Email and optional GitHub providers]
    H[Restricted operator host] -->|Authenticated restricted operations| P
    P --> R[Encrypted backup and WAL]
    V --> R
```

Public ingress accepts only required paths and methods, enforces HTTPS, validates host and forwarded headers from named proxies, and applies route-aware body limits. Database, storage and scanner are private. Keep evidence staging, finalization, scanning and recovery on storage with semantics proven by the existing storage tests. Never serve the volume as static content. Use a separate, restricted management entry point and network policy. Egress is restricted to configured service destinations. Credentials come from trusted provisioning and are scoped by process. Separate backup credentials and privileges from runtime and test restoration with networking disabled.

| Model | Fit and trade-offs | Recurring cost categories |
| --- | --- | --- |
| Container VM plus managed database | Recommended initial shape. Offers private mounted evidence storage and worker supervision. Maintainer owns host patching, ingress, volume snapshots and deployment rollback. Managed database must supply usable PITR, role separation and supported extensions. | VM, database, volume, backup retention, transfer, monitoring, email and domain. |
| Managed app and workers plus managed database | Viable if the product supports persistent shared or co-located evidence volumes, explicit scheduled commands, private database links and predictable shutdown. Platform can handle TLS and deployment routing. Validate disk semantics and service limits before selection. | App and worker units, scheduler, database, storage, transfer and observability. |
| Static frontend plus separate API | Useful for asset distribution. Prefer one origin through routing. A separate browser origin adds CORS and OAuth callback review. Workers, scanner and persistent storage still require an API runtime. | Static traffic, API and jobs, database, storage and cross-service transfer. |
| Single VM including PostgreSQL | Lower component count and larger correlated failure domain. Team owns database patching, WAL shipping, tested off-host restoration and runtime isolation. Fallback for an owner-approved small deployment with demonstrated recovery. | VM, disks, backup storage, bandwidth and operator time. |

Initial worker and API containers can share a host with separate identities, budgets and rollout/drain controls. Dedicated workers become appropriate when queue latency or CPU contention consumes API headroom. These are cost categories rather than price estimates. Provider selection requires capacity data, quoted costs and owner approval.

## Trust, roles and activation

Keep the existing prepared-mode checks, membership episodes, account epochs, organization generations and audit invariants. Route ordinary auth through the established Argon2 and JWT contracts. Require strong unique JWT signing material in the secret store and test coordinated rotation and session invalidation. The current HS256 implementation uses one key and the default access lifetime is 30 minutes. Phase 9.3 must decide between a coordinated forced reauthentication cutover and a bounded versioned key transition. Separate HMAC identity, HMAC rate limit and outbox encryption purposes and versions. Test missing secrets, clock skew, key rollover, provider errors and accidental debug logging.

| Database principal | Production boundary and verification |
| --- | --- |
| Schema owner and migrator | Dedicated owner and short-lived controlled migration identity. Own DDL and constrained function definitions. Unavailable to web and workers. Rehearse migrations against restored data. |
| API runtime | Exact DML, sequences and function privileges needed by ordinary routes. No schema ownership, superuser, bypass-RLS or restricted security roles. Verify negative grants and trigger enforcement with the actual role. |
| Workers | Separate scoped identities for delivery, notifications, GitHub and storage maintenance where their contracts differ. Prove lease, completion and business-table limits with permission tests. |
| Restricted security and attestation | Preserve canonical restricted role, trusted host proofs and separate independent attestation. Verify function owner, grants, search path and role memberships against the activation gate. |
| Backup, recovery and monitoring | Separate backup access, isolated break-glass restore identity and sanitized monitoring views. Audit use, rotate credentials and bound connections. |

The Docker Compose init user and test helpers are development contracts. Production needs explicit pool budgets, TLS identities, grants and rotation. Budget connections as process count times configured pool plus overflow, plus jobs, migrations, maintenance and operator reserve. Set statement, lock and checkout timeouts from staging traces. Avoid an external pooler until transaction semantics and need are demonstrated.

The current trusted administrative authenticator and activation readiness providers fail closed. Eligible verified operators, an independent attestor, required custodians and case-bound approvals must exist through the canonical bootstrap and governance procedure. Establish identity proof, incident clearance, restricted roles, delivery/scanner readiness, offline restoration, audit retention and tamper-evidence verification. Fence and drain old API and worker versions before activation. Validate the exact deployment attestation and prepared-to-active transaction independently. After activation, critical provider failures degrade affected capabilities and require audited recovery. Preserve immutable activation provenance and monotonic lifecycle state. UUIDs, environment variables and application bearer credentials cannot stand in for trusted proofs. Follow the canonical readiness matrix for optional disabled capabilities. [Stage 5A architecture](STAGE_5A_ARCHITECTURE.md)

## Operational services

The Phase 9.4 worker supervisor packages existing bounded operations into one process per workload, with explicit startup and private structured telemetry. The runbook records supervision, periodic evaluation and recovery. [Worker operations](STAGE_9_OPERATIONS.md)

- **Delivery.** Install a real adapter at the existing transport boundary for verification, recovery, change, invitations, reactivation and restoration. Protect encrypted outbox and key versions. Use a stable provider idempotency key where supported. The existing send occurs after the claim transaction commits, so reconcile ambiguous provider acceptance and expired leases. Keep token TTL and recipient revalidation intact. Alert on oldest deliverable age, terminal outcomes and drop reasons. Keep the in-app notification path independent from transactional email.
- **Evidence.** Provide a contained scanner with current definitions, bounded CPU, memory and time, fail-closed availability and alerting. Test quarantine, archive expansion limits and validation with adversarially shaped synthetic files under existing safe test protocols. Preserve authorization before download and storage DB identity checks. Defaults are 10 MiB per file, five attachments, 30 MiB aggregate and 1 MiB multipart allowance. Align ingress limits with the accepted request envelope. Track staged, committed and orphaned objects. A future object adapter must prove atomicity equivalents, private access, retention and database reconciliation.
- **Workers.** Supervise bounded invocations outside the API. Use `python -m backend.app.notification_worker`, `reminder_scheduler`, `github_sync` and `github_webhook_worker` under the `backend.app` module namespace, plus evidence recovery and a supervised entry point for delivery and lifecycle cleanup. Maintain transactional fan-out, existing leases and fencing, bounded batches and provider calls outside transaction locks. Record exit, due age, claim count, last success and terminal outcomes. Drain by stopping new claims and allowing a bounded finish, then fence or recover expired leases. Apply independent resource and connection caps, and preserve crash recovery tests.
- **GitHub.** Future acceptance uses an owner-authorized test App and repository, read-scoped permissions, trusted secret provisioning and exact HTTPS callback. Verify consent, callback cleanup, signature validation, safe redelivery, an intentional missed-delivery reconciliation, scoped leases and revocation suppression with the worker runbooks. Retain bounded push observations and separate history provenance. Handle rate-limit signals and alert on retry and revoked access. Idle revocation detection remains unbounded until external signals or authorized fresh checks. [Synchronization](STAGE_8_SYNCHRONIZATION.md) and [webhooks](STAGE_8_WEBHOOKS.md)

## Observability and incident handling

Emit request IDs, normalized route names, duration, outcome and deployment SHA. Keep security audit separate and restricted. Remove callback query strings, authorization headers, aliases or raw provider bodies, evidence contents and sensitive personal fields at both ingress and exported telemetry. Use aggregate labels without account, project or repository identifiers. Record API latency and errors, DB connection and lock wait, queue oldest eligible age and retry count, scanner readiness, storage bytes and inodes, backup age and provider failures. Initially alert on core 5xx over 1% for five minutes, sustained DB use over 70%, oldest ordinary queue item over five minutes, unavailable scanner and volumes over 75%. Tune after staging. Alert immediately on missing backup cadence, unexplained authorization failures or privileged audit anomalies. On incident, isolate the affected surface, preserve audit evidence, fence consumers, revoke via approved procedures and verify recovery with independent evidence before resuming.

## Backup, deployment and recovery

The Phase 9.5 lab pairs a quiescent PostgreSQL archive with the exact private evidence tree. The initial recovery design assumes a write drain. Staging must verify role provisioning, key custody, off-host encryption and a deployment-specific backup schedule. [Recovery runbook](STAGE_9_RECOVERY.md)

Use encrypted daily database base backups with continuous WAL and an initial 30-day retention proposal. Pair evidence versions or coordinated volume snapshots with a durable backup fence and a recorded database recovery point. If storage snapshots are asynchronous, retain versions long enough to recover a consistent referenced set, or use an explicit quiesced checkpoint. Include manifests, schema and release identifiers, identity metadata and security/integration history. Keep encryption keys separately recoverable under owner-approved custody. Proposed paired RPO is 15 minutes and RTO is four hours, contingent on a successful measured restore. Restore in isolation with delivery and GitHub egress disabled. Verify schema, protocol state, file integrity, privileges, audit chain and the disposition of restored claims before any egress. Rehearse monthly before launch and quarterly after a stable release. [PostgreSQL PITR reference](https://www.postgresql.org/docs/18/continuous-archiving.html)

Build once from pinned dependency locks and reviewed base digests. Produce an SBOM, provenance, verified image digest and Vite asset manifest. Use non-root containers, read-only root and writable private mounts only where required. Tie release to commit and image digest. Enforce trusted ingress and exact origins, route-specific limits, production configuration validation and separate liveness and dependency-aware readiness. Back up, quiesce incompatible consumers, migrate through one controlled executor and verify head plus schema drift. Rehearse binary rollback against compatible schema. If downgrade guards reject loss of history, use a reviewed forward correction or owner-authorized restored isolated replacement with an explicit data-loss assessment. Promote only after staging restore, auth, evidence, tenant, worker and callback smoke gates.

Phase 9.2 measured and reduced authorization query amplification while preserving lock ordering and consent boundaries. [Optimization evidence](STAGE_9_OPTIMIZATION.md)

Phase 9.3 adds production boundary checks and local transport adapters in the working tree. Provisioning and release gates remain open. [Security preparation](STAGE_9_SECURITY.md)

The ordinary request body boundary now complements the existing evidence and webhook streaming limits. Review ingress parity and browser callbacks during isolated staging. [Continuation checkpoint](STAGE_9_SECURITY.md#continuation-checkpoint)

Phase 9.3 shares the encrypted account outbox key and nonce allocator with a separately typed invitation envelope. [Delivery and grant profiles](STAGE_9_SECURITY.md#durable-delivery-and-grant-profiles)

Worker-family profiles use fresh logins and explicit PostgreSQL grants. Purpose-scoped outbox policies isolate encrypted restoration payloads. The dedicated restoration worker and redemption executor reuse case authorization and lease fencing. Production restoration requires a restricted host and trusted transport. [Worker-family status](STAGE_9_SECURITY.md#remaining-worker-families-and-emergency-delivery)

Phase 9.6 packages the API and frontend separately and defines provider-neutral HTTPS ingress, restricted worker services and a controlled migration job. The staging acceptance record separates local evidence from production gates. [Deployment](STAGE_9_DEPLOYMENT.md) · [Staging acceptance](STAGE_9_STAGING_ACCEPTANCE.md)
