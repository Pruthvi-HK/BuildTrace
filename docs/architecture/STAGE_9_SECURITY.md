# Stage 9.3 security preparation

Baseline `d3db61be20b0b7d0b3259bfb6f3db6dfb50b0bc0`. The working changes prepare individual controls. Production release and protocol activation remain gated. [Phase 9.2 CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52770115733)

## Configuration and ingress

Use a separate protected production environment. This example identifies required controls and uses invalid placeholders. Resolve the deployment host, role, volume and certificate trust before use.

```dotenv
APP_ENVIRONMENT=production
FRONTEND_ORIGIN=https://app.example.invalid
DATABASE_URL=postgresql+psycopg://runtime:REPLACE@database.example.invalid/buildtrace?sslmode=verify-full
JWT_SECRET=REPLACE
ACCOUNT_IDENTITY_HMAC_KEY=REPLACE
ACCOUNT_RATE_LIMIT_HMAC_KEY=REPLACE
ACCOUNT_OUTBOX_AEAD_KEY=REPLACE
EVIDENCE_STORAGE_ROOT=/srv/buildtrace/private-evidence
EVIDENCE_SCANNER_MODE=configured
EVIDENCE_SCANNER_SOCKET=/run/clamav/clamd.sock
GITHUB_INTEGRATION_ENABLED=false
GITHUB_WEBHOOK_ENABLED=false
```

The production setting gate checks verified TLS PostgreSQL configuration, a canonical same-origin HTTPS DNS name, an explicit absolute evidence root, a configured absolute scanner socket and independent account key material. Disable unrelated services by default. Provision distinct secrets through the protected process environment. Never put keys or passwords in images, build steps, database DSN logs or frontend configuration. Maintain compatibility with the database key registry. Rotate the single JWT signing key through a coordinated drain and required reauthentication. Identity-key rotation requires a separately verified generation migration. Outbox key rollover requires draining or preserving decryptability for every pending payload under its original key version. Production key rotation has not been exercised.

The API rejects an insecure ASGI request scheme, validates the configured Host, and returns production no-store, HSTS on HTTPS, referrer, clickjacking, content type and permission policies. Production validation errors omit request inputs. Serve frontend HTML and the popup callback through the ingress on the same origin. Configure a separate application CSP that permits the required local scripts and resources. Preserve same-origin popup messaging and remove callback query values from ingress logs. The API CSP is for API responses. Disable raw access logs or apply path-only logging at the ingress and ASGI server. Bind the API privately and give Uvicorn an exact ingress peer allowlist. If the ASGI server terminates TLS itself, disable forwarded header interpretation. The middleware never interprets raw forwarded headers. Ingress must enforce body limits that preserve the application's narrower webhook and multipart limits. Production browser verification under the selected ingress remains open.

## Database identities and governance

Startup rejects a login with superuser, role creation, database creation, replication or bypass-RLS capability. It rejects effective role switching, public-schema create and ownership reachability, protected history modification, activation and attestation grants, and membership in the three restricted protocol roles. The check is read-only. It is a negative privilege gate and still requires a positive grant manifest for runtime and each worker.

Provision a distinct login per workload through the migration/operations identity. Use PostgreSQL's established NOLOGIN activation roles only for separately verified trusted execution and readiness attestation. Revoke public schema CREATE where inherited. Grant runtime narrowly scoped table and sequence privileges needed by ordinary operations, including permitted append-only audit writes. Keep DDL and schema ownership in migration roles, restricted execution off the public runtime and backups/monitoring on separate credentials. Verify the exact deployed grant manifest with normal and denied requests before claiming readiness. Existing activation migration guards and function ownership remain authoritative. Production grant provisioning and full runtime and worker permission coverage remain pending.

The administrative provider and restricted execution boundary remain unconfigured and fail closed. Select and provision a verified administrative host and identity/incident verifier through owner-authorized infrastructure. Require at least two distinct eligible operators, three distinct eligible custodians, independent readiness attestation, case approval, worker draining and fencing, and offline recovery. The existing protocol remains prepared. No environment flag, CLI argument or ordinary bearer can establish privileged authority.

## Delivery, evidence and scanner

The authenticated SMTP transport supports the account outbox's five existing purposes. It validates certificate and hostname through the default trust store, requires at least TLS 1.2, sends through implicit TLS and uses a five-second socket operation timeout. The encrypted outbox worker validates eligibility and commits its lease before sending. Test transport stays test-only. Expected failures surface generic delivery errors. A crash between external acceptance and finalization can cause duplicate delivery. SMTP does not supply an exactly-once guarantee.

Production account and invitation issuance remain gated by configured transport and governed activation. The invitation queue shares key and lease policy with account delivery. A real provider and scoped sender must be established before staged verification.

The Unix-socket clamd adapter streams staged bytes locally through the existing killable scanner child. A readiness PING runs at startup. An exact complete clean verdict is required. Scanner rejection, malformed or interrupted replies and unavailability deny the upload. Host deployment must isolate the socket and daemon, keep signatures current, configure scan and archive limits, and monitor definition age. PING alone verifies only that the service answers. Mount evidence privately, restrict filesystem permissions and keep the mount outside static serving. Preserve the existing storage identity, staging leases, containment, quarantine and authorized download path. A real clamd engine in a representative Linux environment and signed-off volume ownership checks remain release gates.

## Dependency disposition

The scoped upgrade moves cryptography from 46.0.7 to 50.0.2 and removes all four retained findings in the locked Linux runtime scan. The application uses cryptography for outbox AEAD and GitHub App key handling. The upgrade preserves those interfaces. PyPI wheel compatibility and final runtime behavior still require staging. The scoped minimatch resolution moves the affected nested build dependency from 11.0.10 to 11.0.31. The npm report has zero findings. Python's locked runtime scan still reports Pillow 13.0.0, pulled in through the PDF toolchain. Upstream lists no fixed version. BuildTrace renders bounded text and table exports and does not directly call Pillow ImageMath. The audit has not established transitive runtime unreachability. Release requires a verified mitigation or upstream fix and independent review. No advisories were filtered or suppressed.

Advisory references: [cryptography wheel issue](https://github.com/pyca/cryptography/security/advisories/GHSA-537c-gmf6-5ccf), [CVE-2026-69248](https://nvd.nist.gov/vuln/detail/CVE-2026-69248), [cryptography package issue](https://github.com/pyca/cryptography/security/advisories/GHSA-g6cj-pr64-35w5), [CVE-2026-69249](https://nvd.nist.gov/vuln/detail/CVE-2026-69249), [Pillow CVE-2026-137940](https://nvd.nist.gov/vuln/detail/CVE-2026-137940) and [minimatch advisory](https://github.com/advisories/GHSA-p9q2-3w37-w9wr).

## Remaining gates

Production onboarding remains blocked by trusted identity and host provisioning, full database grant reconciliation, emergency delivery readiness, scanner-engine acceptance, ingress/browser acceptance and dependency disposition. Require separate owner approval for provider and host selection, real credentials, public exposure or activation. Phase 9.4 should supervise bounded worker invocations, ensure total wall-clock containment around provider I/O, record backlog and retry classes, and verify readiness and graceful drain. Stage 9.5 owns production-volume load and paired restore verification.

## Verification checkpoint

- Guarded PostgreSQL: nine cases passed, no failures, errors or skips. The snapshot matched 170 fingerprints. Windows Job Object containment, 30 heartbeats, 0.110 s runner monitoring gap and runner/pytest exits 0/0. Cases covered distinct ordinary, executor and attestor logins, prohibited runtime grants, unconfigured trust, leased delivery and stale delivery fencing, retry exhaustion, and fail-closed scanner behavior. Evidence is under `BuildTrace-Stage71-04a9b48b6b8946f784011f6d2ffce358/evidence` in Windows TEMP.
- The guarded run used the original Python workspace environment. The updated cryptography wheel was verified separately from an isolated package target. Fourteen production boundary tests and thirteen GitHub provider tests passed with cryptography 50.0.2. A first isolated test attempt used an inaccessible default pytest scratch directory. The affected boundary tests passed with a fresh private scratch path.
- Frontend: clean install in a dedicated scratch path, 69 tests passed, ESLint, TypeScript and production build passed. Fixture exclusion passed and the emitted asset names matched the accepted frontend baseline. The existing Windows esbuild lock prevented an in-place clean install.
- Final guarded postflight reported revision 0030_github_development, no schema drift, no competing sessions or prepared transactions, prepared protocol and no unexpected data residue. The privilege fixture disposed of its synthetic logins. No migration, production activation or development database change was performed.
- Ruff, compilation and Git whitespace checks passed. Changes remain uncommitted pending the material release and verification gates.

## Continuation checkpoint

The upstream project advisory GHSA-rr9w-vmjp-9cg9 names 13.1.0 as patched and rates the issue Low. The GitHub reviewed package entry maps it to CVE-2026-137940 and rates it Moderate. PyPI returned 404 for version 13.1.0 during this review. The locked path is BuildTrace to ReportLab 4.5.1 to Pillow 13.0.0. The affected operation is integer image arithmetic in ImageMath. BuildTrace's PDF renderer supplies escaped text and a bundled font, and it does not accept an image or an ImageMath expression from a report snapshot. A new clean-interpreter test blocks both ImageMath imports and confirms image-like text appears literally in the generated PDF. The existing multi-page PDF, CSV and XLSX integrity test also passed. ReportLab declares Pillow as a mandatory package dependency, so removing it from the lock would leave an unsupported resolution. Keep the advisory visible, preserve the text-only report boundary, and reassess the first published compatible fix. The regression demonstrates the tested report path only. The advisory remains a production release blocker until independently reviewed. [Maintainer advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) and [reviewed package entry](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)

Production HTTP handling now reads ordinary request bodies within a 1 MiB byte limit and ten-second read deadline. The two existing streaming POST routes retain their route-level evidence and webhook limits. The generic policy responds before invoking the route when it receives an oversized body. Its test checks the exact limit, a streamed over-limit body and private response caching. Additional tests cover trusted Host rejection despite a forwarded host header, and exact framed scanner readiness responses. The accepted initial scope-scheme test was also rerun because the middleware changed. The continuation has eight successful selected executions, including two cases overlapping earlier evidence (the scope-scheme case and existing report integrity test). The new report isolation case, HTTP size and Host cases and three readiness parameters are six newly evidenced cases. Initial guarded evidence remains the evidence for the untouched database paths.

The trusted administrative API already separates host authentication, emergency restoration identity and incident clearance, independent readiness attestation, and final restricted execution. No additional authenticator is installed in the API. To implement a real provider, the owner must select independently verifiable identity and clearance issuers, a restricted executor host and a separate attestor. The selected protocol determines signature and mTLS trust roots, audience and replay controls, enrollment and proof binding. Building a permissive adapter before that selection would bypass the existing trust boundary.

At this earlier checkpoint, registration, recovery, address change and reactivation still contained explicit test-only issuance checks. The remaining local account work is a common readiness boundary which must permit issuance only after the configured sender, encryption registry and independent worker readiness are coordinated. Organization invitations currently use inline test capture and cannot use the account outbox directly because its mandatory foreign key and authenticated data bind each row to an account recovery token. The durable invitation adaptation remains local implementation work. Enqueue in the same transaction as invitation issuance, authenticate organization, invitation and identity-generation bindings in the envelope, and recheck pending state, replacement, expiry and recipient eligibility before send. Commit claims before I/O and fence finalization. Retain separate token types and never use a recovery token as a stand-in for an invitation.

| Classification | Status |
| --- | --- |
| A. Implemented and locally verified | Production settings, HTTPS, Host, private headers, ordinary body limits, scanner framing, SMTP transport contract, negative runtime database startup gate, and package updates for cryptography and minimatch. |
| B. Local implementation incomplete | The provider-independent restoration boundary is implemented and exercised in the guarded environment. The real trusted executor transport remains an external integration requirement. |
| C. Implemented awaiting production configuration | Verified PostgreSQL TLS login, independent account key provisioning, private scanner socket and trust-store validated SMTP transport. |
| D. External infrastructure or acceptance | Trusted issuers and executor host, real scanner and mail acceptance, browser verification through the chosen ingress, and database deployment. |
| E. Owner authorization or human assignments | Provider and host selection, authorized staging infrastructure, operator/custodian assignments, independent attestation and activation ceremony. |
| F. Advisory or residual risk | Locked Pillow advisory still open. Tested PDF path avoids affected image arithmetic. The package remains in the production dependency graph. |

Changes are still uncommitted. No database mutation or migration was required for this continuation, and the prior guarded postflight remains the last database verification.

## Durable delivery and grant profiles

Revision 0031_invitation_outbox adds one invitation-specific table because account outbox rows require an account-token foreign key. It reuses the account outbox's versioned AES-GCM key, shared monotonic nonce sequence, lease duration and eight-attempt ceiling. The encrypted envelope binds the invitation, organization and email identity generation. Ordinary API issuance commits the invitation and encrypted job together. The worker rechecks invitation state, expiry, organization lifecycle, owner eligibility, recipient generation, digest and key version. It commits its lease before transport I/O and checks the fence and deadline before finalizing. Cancelled and replaced invitations are swept on their next due pass. Cancellation cannot recall mail already handed to a provider, and a redeemed or cancelled token remains unusable. Terminal or sent delivery clears the ciphertext. Downgrade is supported with an empty invitation outbox and refused with delivery history.

Set SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD and SMTP_SENDER through trusted configuration. The shared account issuance gate requires syntactically valid SMTP configuration and the existing committed active protocol provenance. Complete SMTP settings alone cannot enable issuance while the protocol is prepared. Existing transactional token writing, independent key registration, purpose checks and eligibility checks still apply to verification, recovery, address change and reactivation. The ordinary production account worker excludes emergency restoration jobs. The dedicated emergency delivery path still needs its trusted executor and verified governance grants.

The grant manifest is `backend/app/production_grants.py`. In the isolated deployment workflow, create a fresh unprivileged login per profile with NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION and NOBYPASSRLS. Keep login credentials outside the grant process and confirm the migration owner controls the public schema. Open a transaction as the migration owner and call `grant_runtime_profile(connection, role, profile)`. The `api`, `invitation_delivery` and `account_delivery` profiles and the worker profiles below grant explicit named schema, table, sequence and column rights. Use separate database URLs and rotate by creating a replacement login with the same verified profile, shifting the workload, draining old sessions and retiring the old login under authorization. Existing restricted executor and attestor roles are separate. No production role was provisioned.

The account delivery profile grants narrow UPDATE on identity ID columns for PostgreSQL's locking reads. Review these grants against the operational role design before release. Backup, monitoring and migration principals must be verified with the selected database host.

### Remaining worker families and emergency delivery

The manifest now defines the following additional profiles. Use a distinct fresh login per deployed profile and apply only that profile in the provisioning transaction described above.

| Profile | Intended operations |
| --- | --- |
| `account_cleanup` | Lease account lifecycle operations, close eligible memberships, revoke superseded tokens, clear their delivery payloads and append audit history. |
| `organization_cleanup` | Lease organization lifecycle operations and close project grants tied to obsolete organization membership generations. |
| `notification` | Expand and process notification jobs, then create recipient records after eligibility checks. |
| `reminders` | Evaluate deadline windows and enqueue due task and milestone events. |
| `github_processing` | Claim and settle synchronization and webhook jobs, revalidate the connection and persist imported resources and contributor observations. |
| `evidence_recovery` | Read the immutable storage binding and check object references while the private storage service holds its cleanup leases. |
| `emergency_delivery` | Process only restoration delivery candidates through the governed case and hold checks. |

`deliver_emergency_restoration` requires a restricted database login with the governance row lock grant. It uses the existing case approval, incident clearance, account and hold binding, challenge, expiry and lease fencing checks. The dedicated entry point currently permits synthetic test transport only. Ordinary production delivery excludes restoration candidates.

The provisioning manifest applies PostgreSQL row-level security to the existing outbox in the same transaction as the grants. Ordinary API and mail logins receive policies for non-restoration rows. Emergency delivery and redemption logins receive policies for restoration rows. The scope comes from the referenced token. Ordinary logins cannot change a token's stored purpose or repoint an outbox row. Dedicated account cleanup retains access to both purposes so that database maintenance can revoke and clear obsolete ciphertext. Protect its database identity separately from mail delivery. The provisioner installs no public policy. Keep runtime logins outside each other's role membership and keep outbox ownership and `BYPASSRLS` out of their reach. [PostgreSQL row security](https://www.postgresql.org/docs/18/ddl-rowsecurity.html)

Keeping the outbox table avoids copying ciphertext and changing existing lease or retry state. The provisioner takes an exclusive table lock while installing the policies, so run it with workloads drained. There is no Alembic revision or data rewrite. Rotate to a freshly provisioned login before retiring an old one. Preserve row security and the applicable policies while any workload can connect. Repository code contains no automated policy removal for deployed databases.

The redemption route delegates only the restoration operation to a trusted executor interface. `RestrictedRestorationRedemption` runs the existing governance checks and mandatory audit writes on one dedicated database session. Its profile can lock the outbox ID and token reference without selecting ciphertext. The executor login and credentials belong on the restricted host. The API has no such credentials and no default production transport. Synthetic verification can wire the executor directly. Real trusted transport, host and provider acceptance remain release gates.

The latest focused batch passed four distinct cases with guarded postflight and 177 matching fingerprints. It exercised persisted reminder and notification work, GitHub synchronization and signed webhook work, restricted privilege checks, and synthetic restoration delivery and redemption with an ordinary mail login denied at the dedicated entry point. An earlier batch also passed the distinct account, organization and evidence cleanup case. That earlier batch stopped on the missing notification activity grant and its source fingerprint check failed after the grant was corrected. The later clean postflight provides the database integrity evidence. The privilege case was also run individually and counts once.

The isolation follow-up passed eight focused PostgreSQL executions covering seven distinct case IDs. The first batch exercised restricted restoration, the ordinary API profile, ordinary mail and the three cleanup workloads. The last batch re-exercised the same restoration case after adding stale-fence, invalid-token and role-assumption assertions. It also exercised dedicated retry exhaustion, expiry during a governance lock wait, and rejection of an identity proof replayed for another case. The dedicated restoration case verified direct ciphertext, claim and mutation denial for ordinary mail, API governance denial, ciphertext denial for the redemption login, and rollback specifically at the mandatory audit write before a successful redemption. Applying policies to the populated outbox preserved the pending encrypted payload for authorized delivery. The ordinary mail fixture and cleanup regression verified access to their permitted workloads. No data migration was needed beyond the previously accepted invitation outbox migration.

The final focused runner accepted four cases without failures or skips. The guarded snapshots enrolled 178 fingerprints. Evidence is under `BuildTrace-Stage71-eef1eb88f8444d66b20e27c5b15cc01f/evidence` and `BuildTrace-Stage71-635e75b0582d4818893a99b6b733a919/evidence` in Windows TEMP. Earlier Stage 9.3 verification remains retained where the affected path was unchanged. The retained frontend suite contains 69 passing cases.

Production release still requires a vetted Pillow fix or independently accepted mitigation, provider-specific admin and incident-clearance integration, the emergency delivery role, worker scheduling and real scanner, SMTP, ingress and GitHub acceptance where enabled. No production service was activated.

### Guarded verification after resumption

The guarded test database advanced to `0031_invitation_outbox`. The migration passed the schema check and the isolated migration case preserved an existing invitation's identity, digest and generation through upgrade and empty-outbox downgrade. Seeding and rollback stayed within the guarded environment.

The two complete rerun batches passed 9 and 6 cases with 177 fingerprints each. Two case IDs overlapped because the ordinary worker policy changed, giving 13 distinct cases across those batches. Retained individual passes from earlier fail-fast batches cover synthetic delivery and redemption, positive ordinary API operations and the separate invitation-worker login. Those three cases bring the focused workstream to 16 distinct passing case IDs. The prior Phase 9.3 guarded nine-case batch remains separate retained evidence, with overlapping regressions identified by the existing logs.

The corrected retry test drives all eight attempts, verifies the terminal state and verifies that ciphertext is erased. The guarded acceptance also covers cancellation, replacement, expiration, stale fence finalization, ordinary account verification delivery, denial of prepared-mode issuance with complete SMTP settings, privileged-role isolation and academic/corporate GitHub regression. The restricted API exercised login, project and organization creation, task creation, evidence submission and the notification inbox. The isolated invitation worker delivered under its own login and was denied invitation mutation. The account worker delivered under a different login and was denied account authorization-version mutation.

Maximum runner monitoring gap was 0.142 s. Independent postflight showed the expected head, no schema drift or unexpected job/session/prepared-transaction/temporary-role residue and a prepared security protocol. Evidence folders are `BuildTrace-Stage71-263afff5578f4aae80a596ca59d7dbcc` and `BuildTrace-Stage71-b91fa6b7910e408097840fdee70927c3` in Windows TEMP.

The changes remain uncommitted. The ordinary API, invitation worker and ordinary account worker profiles are verified for the exercised operations. The complete positive production privilege inventory remains incomplete for other worker families and the dedicated emergency path. Production operation remains unverified.

The [Phase 9.7A security record](STAGE_9_FINAL_SECURITY.md) contains the same-database vulnerability comparison and the independently verified Pillow disposition. The prepared-mode security boundary remains mandatory.
