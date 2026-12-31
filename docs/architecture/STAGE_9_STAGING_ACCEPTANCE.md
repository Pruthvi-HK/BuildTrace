# Stage 9.6 staging acceptance

The staging harness uses a randomly named Compose project, a disposable PostgreSQL 18 database and a separate private volume. The browser and HTTP probe use a short-lived synthetic certificate, and PostgreSQL clients verify the database service certificate by name. API and notification processing use individual restricted logins. Staging deliberately leaves `account_security_v4` prepared. The governed mail readiness signal must remain unavailable in that state.

Build the two images as described in the [deployment runbook](STAGE_9_DEPLOYMENT.md), using the local tags expected by the lab, then run:

```sh
docker build -f deploy/backend.Dockerfile -t buildtrace-stage96-backend:local .
docker build -f deploy/frontend.Dockerfile -t buildtrace-stage96-frontend:local .
python -m tests.stage96_lab
```

Set `BUILDTRACE_STAGING_CHROMIUM` to a Chromium executable to include production-build sign-in checks at the three configured viewport sizes. The browser override trusts only the disposable certificate's public-key pin. Keep the original guarded Phase 6–8 browser and accessibility evidence. The local browser check covers rendering, with broader interaction, zoom, independent Firefox/WebKit and interactive assistive technology still requiring evidence.

The Phase 9.5 larger populated backup run and its separate expanded catalogue run are retained. The Phase 9.6 drill additionally fences the deployed API and worker, encrypts the database archive, evidence archive and checksum manifest in a separate temporary path, then restores to a new database and private volume. It compares table fingerprints, index and constraint definitions, policies, triggers, function ownership and restricted column grants. The authenticated download and outsider denial are checked through ingress against the restored deployment. True off-host storage, separate database cluster roles, protected recovery-key custody and real-provider acceptance remain operational gates. The staging environment uses no real GitHub, SMTP, public certificates, private evidence or administrative trust fixtures.

## Local verification record

Both Linux amd64 images built from their pinned base images and dependency locks. The backend image was 340,084,885 bytes in Docker's local image size metric, with 45 locked runtime packages. The frontend image was 101,857,081 bytes. Offline inspections confirmed UID 10001 for the API, UID 101 for static serving, and the expected exclusion of environment files and development trees. Both nginx configurations passed `nginx -t` in read-only containers using synthetic certificates. The frontend build produced the previously accepted 90.89 kB gzip entry JavaScript and 7.73 kB gzip GitHub lazy chunk.

The focused production-boundary selection passed 21 of 21 cases and one distinct scoped API-grants regression passed after the final review-lock correction. Independent guarded test database postflight confirmed `0031_invitation_outbox`, no Alembic drift, prepared `account_security_v4`, no competing sessions, no prepared transactions, no detected temporary worker roles and no residue in the queried queue and governance tables. Staging separately exercised a fresh TLS database migration with operator-provisioned protocol capability roles and verified scoped API and notification logins. CI's image vulnerability results are separate from these local image checks.

The HTTPS smoke exercised canonical host handling, redirects, frontend history fallback, missing assets, forwarded protocol replacement, the ordinary body limit, unavailable prepared-mode registration and disabled GitHub. Synthetic existing accounts authenticated and created academic and corporate project data. The API stored a scanned evidence submission, recorded a review and produced CSV, XLSX and PDF exports. The submission survived an API replacement and database interruption, and outsider downloads returned 404. A direct SQL update under the API login was rejected by the immutability trigger. Restarting without the scanner failed closed. A separate supervised notification process emitted a successful batch and was restarted. Chromium rendered the sign-in route at requested widths of 1,440, 768 and 390 pixels.

The staged dashboard sample completed 36 authorized requests across three separate principals in 7.00 seconds. The request lanes deliberately paused between requests. These counts establish bounded multi-principal operation, with production sustained throughput still to be measured. Five focused Phase 9.5 harness regressions also passed after extracting the shared catalogue verification.

The targeted paired recovery rerun completed in 14.23 seconds through catalogue and record verification. It encrypted a 485,833-byte PostgreSQL archive and a 10,240-byte evidence archive together with an encrypted checksum manifest. The independent restore matched 30 rows across 69 table fingerprints, 239 indexes, 1,112 constraints, 91 triggers, 50 functions, 69 table RLS states, one outbox policy and 4,294 column grants. The staging supervisor remained fenced during restored API validation. Ingress returned the exact evidence bytes to the authorized account and 404 to the outsider. This drill used a separate database and volume within the disposable deployment. The earlier larger Phase 9.5 sample and its wrong-key encrypted-outbox delivery evidence remain retained separately.

## Phase 9.7 release checklist

| Gate | Current evidence | Responsible role and closure | Release effect |
| --- | --- | --- | --- |
| Pillow advisory | ReportLab still resolves Pillow 13.0.0. The official PyPI lookup for 13.1.0 returned 404. | Dependency maintainer verifies a supported fix or independently reviewed mitigation and repeats PDF and dependency verification. | Blocking |
| Identity and incident-clearance issuers | Existing trusted-provider interfaces and activation gate remain in place. | Owner and independent governance operators authorize issuers and prove intended audience, boundary, key custody and revocation. | Blocking |
| Restricted executor and transport | Existing prepared-mode separation and deployment design. | Security operator provisions a restricted host and authenticates the protected executor transport. | Blocking |
| Independent attestation | Existing evidence binding and protected roles. | Independent attestor proves authenticated, scoped attestations under the actual deployment identity. | Blocking |
| Governance assignments | Existing eligibility and quorum enforcement. | Owner assigns eligible operators and custodians and verifies independence and recovery procedure. | Blocking |
| Scanner and mail | Synthetic protocol or retained boundary tests. | Operations verifies real scanner updates, scanner failure handling, SMTP TLS and delivery acceptance behind governed readiness. | Blocking |
| Ingress and certificates | Provider-neutral ingress and pinned image configuration. | Operations validates the actual origin, real certificate issuance and renewal, proxy trust and ingress boundaries. | Blocking |
| Off-host encrypted backups and recovery keys | Paired local restore and key-failure evidence from Phase 9.5. | Storage and security custodians complete a paired encrypted restore into independently provisioned infrastructure. | Blocking |
| Hosting and sustained capacity | Documented provisional 4 vCPU and 8 GiB application tier and 4 vCPU and 16 GiB PostgreSQL tier. | Owner authorizes deployment, operations measures sustained multi-principal workload, queue age and pool pressure. | Blocking |
| Browser and accessibility | Retained stage evidence and isolated Chromium scope. | Acceptance operator exercises Firefox, WebKit and interactive assistive technology on the supported matrix and resolves material defects. | Open acceptance gate |
| Live GitHub | Accepted synthetic integration evidence. | Owner authorizes a test App and repository and verifies callback, signed webhooks, rate limits and revocation. | Blocking if enabled |

The deployment CI workflow builds and scans exact-commit OCI artifacts with SBOM and provenance. An explicit workflow dispatch runs local-only synthetic staging on an ephemeral runner. Publishing or deploying an image and production activation require separate authorization.

Phase 9.7A retains this staging evidence and supplements it with [targeted candidate-image verification](STAGE_9_TECHNICAL_ACCEPTANCE.md). The [external acceptance handoff](STAGE_9_PRODUCTION_REQUIREMENTS.md) tracks owner and operator decisions.
