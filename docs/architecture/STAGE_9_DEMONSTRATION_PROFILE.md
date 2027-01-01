# Stage 9.7C restricted full-stack demonstration

## Scope and status

The demonstration runs the existing React and FastAPI applications against the full PostgreSQL schema. It has its own database, secrets, allowed origin and runtime entry point. Local development and the complete production stack retain their existing workflows. This phase confers no public deployment approval.

| Capability | Demonstration |
| --- | --- |
| Sign-in and password change | Individually authorized accounts in the synthetic demonstration namespace. Existing hashing, bearer sessions, account eligibility and audit remain in effect. |
| Projects and collaboration | Independent and organization-owned projects, academic and corporate terms, authorized project membership, role checks, milestones, Kanban, checklists, subtasks, dependencies, watchers, collaborators, comments and activity. |
| Organizations | Existing organization authorization, verified-email requirement, departments, teams and synchronous administration. Email onboarding and offboarding with deferred cleanup are unavailable. |
| Dashboards and reports | Work, deadlines, organization and project reporting and supported CSV, XLSX and PDF exports. Evidence and review reports and dashboard drilldowns are unavailable. |
| Account delivery and governance workflows | Public registration, verification, recovery, invitations and redemption, email changes, reactivation, emergency restoration and API lifecycle operations that create cleanup jobs are unavailable. |
| Evidence | Submission, listing, review, history and download are unavailable. No runtime scanner or persistent evidence volume is required for the profile. |
| Notifications and GitHub | Inbox, asynchronous fan-out, reminders, GitHub identity, authorization, linked work, synchronization and webhooks are unavailable. |

## Enforcement

- The image requires both `APP_ENVIRONMENT=demonstration` and the `demonstration-api` command. Settings require distinct canonical HTTPS origins, the named `buildtrace_demonstration` database, verified PostgreSQL TLS, independent session, identity and rate-limit keys, and a pool of at most four connections. Conflicting scanner, outbox, mail and GitHub settings fail closed. Use dedicated runtime credentials and keys for each deployment.
- Startup applies the established PostgreSQL restricted-runtime gate and checks the actual database name, migration `0031_invitation_outbox` and prepared `account_security_v4` state. Liveness is `/health`. Readiness is `/ready` and requires the compatible demo database. This path does not change the production scanner or governed delivery readiness requirements. Keep the migration identity outside ordinary startup.
- API restrictions run against registered route templates. Account issuance, lifecycle transitions, invitation operations, evidence services, and evidence report materialization have service-level restrictions too. Workers refuse the demonstration environment. GitHub settings remain disabled. Task and milestone activities, mentions, authorization history, mandatory audit and typed notification source events still commit. The source events are persisted without pending fan-out or recipient jobs. Existing authorization, task transitions, membership epochs and organization generations remain authoritative.
- Login uses the existing verification and session implementation, demo-specific synthetic address eligibility, and PostgreSQL-backed admission with a shared 10/minute and 30/hour budget for the small demonstration host. This budget also limits load from unknown addresses. Limit access to approved demonstrators and monitor sign-in failures and quota pressure. Arrange explicit maintenance for expired rate-limit records or a bounded replacement lifecycle for the demo database. Do not attach the account cleanup worker to this profile.
- `GET /api/v1/capabilities` is a public, no-store deployment contract. The response has `profile` and four booleans for account delivery, evidence, notifications and GitHub. It contains no account or workspace information. The external-origin frontend blocks sign-in until the contract is valid and confirms the demonstration profile, gives the first request up to two minutes and offers an explicit retry. Capabilities are server-wide and stay in document memory. Session tokens and actor-scoped requests retain existing cancellation and sign-out handling.

The visual treatment uses the existing Bahnschrift headings and Segoe UI body type. The demonstration line uses Blueprint `#214B72`, Ink Navy `#192A3C`, Drawing Paper `#F1F5F8`, Sheet `#FFFFFF` and Pale Blueprint `#E6EFF7` through existing light and dark tokens. The design review reduced repeated warning banners to one left-aligned line in the main content area. Unavailable destinations are removed from navigation. A direct link explains the affected feature in context.

```text
Desktop and tablet                  Mobile
[existing navigator and header]    [existing mobile header]
[Restricted demonstration | data] [Restricted demonstration]
[existing workspace or sign-in]    [synthetic data explanation]
                                    [existing workspace or sign-in]
```

## Local synthetic fixture

The disposable lab is the repeatable fixture path. It requires a local Docker daemon, the accepted frontend serving image `buildtrace-stage97a-frontend:locked`, and the pinned PostgreSQL 18 image used by Stage 9.6. It provisions a randomly named internal Compose project, database and restricted role. The seed requires a fresh empty demonstration database accessible solely on that isolated Docker network. It generates different passwords in memory, uses the normal account registration and single-use claim service with the test capture adapter, and records verification through actual token redemption in the isolated database. It never stamps synthetic verification directly onto accounts. The test adapter is unavailable to the hosted profile. Fixture passwords and raw tokens do not enter source, environment templates or test output.

From the repository root on a suitable local Windows host:

```powershell
docker build -f deploy/backend.Dockerfile -t buildtrace-stage97c-backend:local .
Push-Location frontend
$env:VITE_API_ORIGIN = 'https://buildtrace.example'
npm.cmd run build
Remove-Item Env:VITE_API_ORIGIN
Pop-Location
python -m tests.stage97c_lab
```

For the local browser journeys, point `BUILDTRACE_STAGING_PLAYWRIGHT` at an installed Playwright module and `BUILDTRACE_STAGING_CHROMIUM` at an installed Chromium-based browser executable. The harness serves the production frontend build to three viewports and both themes and writes screenshots to `.test-tmp/stage97c-browser`. The browser's certificate exception applies to the local synthetic TLS fixture through a loopback proxy with an exact hostname allowlist. The backend HTTPS client validates the synthetic CA. Use focused tests for profile conflicts and promotion and retain ordinary full CI for historical regression coverage.

The hosted account provisioning path remains an explicit release blocker. Authorized operators need an independently approved and audited mechanism to provision individually assigned synthetic accounts satisfying the existing account verification, eligibility and lifecycle rules. The local fixture is for disposable test infrastructure only. Do not run it against Neon, use shared credentials, pre-create trusted accounts at startup or alter verification records. Org membership for hosted demo users likewise requires an authorized onboarding plan.

## Verification

- The focused backend run passed 48 cases for settings, service and worker restrictions, production HTTP behavior and the executable promotion gate. One database-role case from the existing production module was excluded from that standalone run. The PostgreSQL 18 lab separately checked the actual restricted roles, completed schema migration and Alembic drift checks, and verified prepared protocol state. The promotion verifier and migration files have no changes in this phase.
- The integrated lab completed academic and corporate organization/project creation, an independent project, authorized project member access, a milestone, task assignments, dependencies, a subtask, a checklist, a structured mention, dashboards and CSV, XLSX and PDF requests. An unrelated authenticated account received 404 for private organizations, projects and tasks. Anonymous project access received 401. All 19 sampled disabled operations returned 403. The postflight confirmed notification source records with no pending fan-out, no queued notification jobs, no unfinished invitation or account delivery, no cleanup or GitHub sync jobs, no evidence submissions and no prepared transactions.
- The frontend passed 71 automated tests, ESLint, TypeScript and the same-origin and hosted-origin production builds. Three Edge Chromium journeys used separate local HTTPS origins at 1440 × 900, 768 × 1024 and 390 × 844. They covered protected direct links, keyboard skip navigation, sign-in, academic and corporate terminology, an independent task, retry after a deliberately interrupted capability request, hidden unavailable controls, and light and dark themes. Six screenshots were inspected. The desktop screenshots include the asynchronous work briefing loading state. The mobile dark capture shows the loaded milestone. Screen-reader and managed-provider acceptance remain open.
- At 0.1 CPU and 512 MiB with swap capped, the synthetic Compose start through HTTPS readiness took 81.688 s after database setup. The API's peak cgroup memory was 183,619,584 bytes (175.1 MiB). Controlled stop took 0.729 s with exit 143 and no OOM. These observations complement the accepted Phase 9.7B sample and do not represent managed-provider performance. [Resource baseline](STAGE_9_FREE_HOSTING_FEASIBILITY.md#local-api-resource-probe)

## Provider setup proposal after separate authorization

1. **Release authorization.** Resolve or obtain independently documented dispositions for the 54 high backend findings and Pillow GHSA-rr9w-vmjp-9cg9. Run the existing executable image-promotion verifier for the exact image evidence and independent security and release signatures. An approved release executor must use only the approved digests and protect the environment, with a corresponding attested Pages asset build. The demonstration command selects a feature profile. Authority to expose it is a separate release decision.
2. **Neon.** Use an eligible Free PostgreSQL 18 project, a dedicated `buildtrace_demonstration` database and a direct TLS endpoint with `sslmode=verify-full`. Verify the managed provisioner's ability to create the required NOLOGIN capability roles and perform the ownership transitions. Follow the controlled Stage 9.6 migration and role-provisioning runbook with a separate migration login. Revoke temporary memberships and grant the existing API profile to a distinct restricted login. Test Alembic check, prohibited DDL and role assumption, audit and outbox boundaries, transactional/advisory locking and an isolated restore on authorized synthetic data. No extra PostgreSQL extension is required by the migration chain. Do not point the runtime at a transaction pooler for session-scoped operations. Plan for suspension on quota exhaustion and independently protected backups within the release recovery requirements. [Deployment runbook](STAGE_9_DEPLOYMENT.md) · [Provider compatibility](STAGE_9_FREE_HOSTING_FEASIBILITY.md#postgresql-compatibility)
3. **Render.** Use Free Docker service with digest-controlled release, the accepted Dockerfile, one API process and `demonstration-api` as its command. Set the public origins to exact HTTPS provider hostnames and `APP_ENVIRONMENT=demonstration`, `EVIDENCE_SCANNER_MODE=disabled`, and `DATABASE_POOL_SIZE=4`. Use the port assigned by Render. Verify the ingress peer address and forwarding behavior before setting `BUILDTRACE_TRUSTED_PROXY` to the exact validated IPv4 address. No wildcard or unverified forwarded headers. Confirm HTTPS Host checks, native health probe scheme and port behavior and `/ready` before approval. Inject `DATABASE_URL`, `JWT_SECRET`, `ACCOUNT_IDENTITY_HMAC_KEY` and `ACCOUNT_RATE_LIMIT_HMAC_KEY` through the protected `/etc/secrets/buildtrace-runtime.json` file. Omit SMTP and outbox keys. Attach no workers, scheduler or evidence mount. Do not run keep-alive traffic or migrate at API startup. If the provider cannot enforce verified forwarding or exact approved image deployment, stop at that release blocker.
4. **Cloudflare Pages.** Set the source root to `frontend`, use `npm ci && npm run build` and publish `dist`. Set the public `VITE_API_ORIGIN` to the exact Render HTTPS origin. The generated `_headers` restricts API connections to that origin and sets fresh entry documents and immutable fingerprinted assets. Pages uses SPA fallback for frontend navigations. The browser uses direct HTTPS API requests and omits cookies. The API allows only the configured Pages origin and approved methods and headers. Verify preflight, direct route refresh, report downloads and cold-start retry from the real hostname. A preview origin needs its own authorized environment or remains unable to call the API.
5. **Zero-cost stop condition.** Use provider hostnames and eligible cardless accounts. Accept sleep, startup latency and quotas. If a payment method, trial, paid private networking, additional storage or another paid feature is required, stop. The local exercise is not a provider SLA or production capacity result.

## Rollback and handoff

Take the demo offline on a failed release, readiness failure, unexpected queue activity or invalid boundary. Isolate and preserve its database and audit records under the existing recovery procedures. Roll back both images or Pages artifact and backend to the last independently approved compatible demo release. Or remove the demo profile from service entirely. Do not start the production command with the demo database or reuse its secrets for production. There is no database migration to downgrade.

Provider selection eligibility, managed PostgreSQL privileges, lawful hosting authorization, ingress and trust verification, individual hosted account provisioning, trusted governance, recovery evidence and vulnerability disposition remain open. No service or provider account was created. The development database, protected configuration and security protocol are reserved for their existing workflows.
