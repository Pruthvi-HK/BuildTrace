# Stage 6 Phase 6.10 acceptance record

Baseline `22b930a6bfbea4dd1ea8c894a5cf7f66a887ad57` delivered 49 frontend tests and green backend and frontend CI. The release candidate adds recovery for a failed authenticated route chunk. Backend contracts, migration history, CI, dependencies and the BuildTrace register-and-trail design are unchanged.

## Capability matrix

Project features apply to academic and corporate projects, independent or organization-linked, unless the row specifies otherwise. Role names in the interface follow project mode. Organization roles and project roles are separate, and protected resource reads and writes are authorized by the server. An archived record is available only through its supported historical access rules.

The shared acceptance checks for every row are a visible loading or pending state, an appropriate empty state for collections, an actionable error or denial, visible focus and accessible labels. Narrow layouts must preserve identity, status and actions. Registers must retain headings and relationships. Dialogs must expose validation, retain recoverable drafts, and restore focus. The existing frontend test names below identify test files relative to `frontend/tests`. Live scenarios refer to `verify-phase62.ps1` and exercise representative journeys. They do not cover every individual state in the matrix.

| Capability and entry | Authorized operation and expected denial | State, reflow and accessibility checkpoint | Evidence and release verification |
| --- | --- | --- | --- |
| Registration, email verification and claim, `/register`, `/verify-email`, `/claim` | Public entry with server-controlled eligibility and delivery. Expired, invalid and consumed codes fail closed. | Compact labelled forms, keyboard access, pending and neutral delivery feedback. | Account tests and retained HTTP. Fresh Account scenario plus backend suite. |
| Sign in, logout and protected navigation, `/login` and shell | Authenticated current identity unlocks scoped routes. Invalid or stale session returns to sign-in and clears protected data. | Skip link, disclosure Escape, focus restoration, expired session status, narrow header. | Account and foundation tests, accepted 6.9 Overview smoke, fresh Account and Overview. |
| Recovery, reset and settings, `/account-help`, `/recover`, `/reset-password`, `/account`, `/change-password`, `/change-email`, `/confirm-email` | Purpose-bound account codes and authenticated account changes. The backend requires reauthentication or revokes sessions where applicable. | Generic recovery feedback, labelled inputs, safe password entry and error focus. | Account tests, guarded Account HTTP and live password change and logout. |
| Account lifecycle, `/deactivate`, `/reactivate`, `/restore-account`, `/anonymize` | Eligible account lifecycle changes. Outstanding responsibilities and unavailable trusted delivery fail closed. Reactivation does not revive old membership. | Confirm consequential changes, surface actionable conflicts and preserve account navigation. | Account tests and guarded lifecycle HTTP. Lifecycle UI breadth remains a release review item. |
| Independent and organization workspace selection, shell and `/organizations` | Explicitly eligible workspace access. Switching aborts obsolete reads and excludes previous scope. | Selector fits long names. Directory and errors are accessible at mobile widths. | Organizations and account tests, Organizations and Projects scenarios. |
| Organization creation and lifecycle, `/organizations/new`, organization settings | Eligible verified account creates; authorized owner or admin performs supported actions. Restricted accounts and archived organizations are constrained. | State is expressed in text; form and lifecycle dialogs remain usable at narrow widths. | Organizations tests and guarded Organizations scenario. |
| Organization members, history, offboarding and ownership | Authorized organization role changes and transfer; unresolved responsibility prevents offboarding. Membership does not confer private project access. | Separate membership episodes and accessible actions. | Organizations and Projects scenarios plus tenant and lifecycle HTTP. |
| Departments, teams and invitations | Authorized management of explicit associations and invitation workflows. Cross-tenant association is denied and delivery fails closed without adapter. | Readable division/member registers and form errors. | Organizations tests and guarded Organizations scenario. |
| Project register, creation and Overview, `/projects` and project overview | Active authorized ownership and explicit membership constrain creation and reads. Archival appears as text and restricts mutations. | Search and filters remain available, long names wrap, empty/error states are actionable. | Projects and briefing tests, Projects and Overview smoke, 6.10 failed-chunk rehearsal. |
| Project membership, history, transfer and settings | Eligible project members view supported records. Authorized project leadership changes membership, transfers or archives subject to responsibility checks. | Correct role labels, scoped dialogs and attributed records. | Projects tests and live scenario, project authorization and tenant HTTP. |
| Milestones and tasks, project section and exact record routes | Authorized mutations for each action, eligible accountable assignee, blocked invalid transitions and incompatible relationships. | Status and assignment stay visible in register and board. Rejected changes leave authoritative values intact. | Work and briefing tests, Overview and Work scenarios. |
| Task filters, sorting, pagination, dates and priority | Project scope and supported server filters constrain the register and Kanban. | Labelled controls with visible empty or filtered state. | Work tests, Overview and Work. |
| Subtasks, checklists, dependencies, collaborators and watching | Project-scoped privileges and eligible participants. Dependency cycles and unsupported relationships are rejected. | Scoped action labels, keyboard operable checklists, status and rejection feedback. | Collaboration tests and scenario. |
| Discussion, mentions and task templates | Structured eligible mentions. Authorized leaders use templates. Stale membership cannot restore collaboration rights. | Text wrapping, accessible participant selection and confirmation. | Collaboration tests and scenario. |
| Task activity and project record, project Overview and Activity | Authorized task-specific history ordered by server. Unavailable task leaves other project context accessible. | Attributed trail and associated task links work on desktop and mobile. | Briefing tests and Overview scenario. |
| Evidence submission and attachment download, task Evidence | Current eligible assignee submits required explanation and optional files. Authorized exact downloads preserve bytes. Collaboration alone confers no evidence permission. | Labelled file input, validation, cancellation and uncertain-outcome reconciliation. | Evidence tests and full Evidence scenario. |
| Review queue, submission inspection, review history and feedback | Authorized independent reviewer records one decision per submission. A resubmission is a new record. Cross-task and cross-project identifiers are rejected. Archived records are read-only. | Exact submission identity, feedback validation and attributed decisions remain readable at narrow widths. | Evidence tests and Evidence scenario plus review authorization HTTP. |

## Findings

- **P1 corrected.** A rejected authenticated ProjectArea chunk left the baseline without a main surface. An explicit synthetic 503 reproduced the blank route. A route error boundary now preserves shell navigation and presents an accessible, generic reload action. It clears failed route content and does not render internal error messages. Reload can require sign-in because the session is held in memory. The same boundary covers workspace chunk failures. The focused regression checks its generic alert, recovery control and removal of protected content. Chromium reproduced the baseline and verified the recovery state on the new build.
- **P0 review status.** Existing contract tests and the carried-forward backend results support scoped route, session and resource validation. Independent integrated release verification remains open. No new backend permission behavior was inferred from frontend actions.
- **P1 corrected in the smoke driver.** The evidence rehearsal could reach the download check before Chromium created the file. The general checkpoint helper propagates errors. The download checkpoint now treats only a missing file as pending, and still checks the exact bytes and propagates other filesystem errors. The desktop and mobile rehearsals passed after correction.
- **P2 verification.** The owner procedure sequences the existing guarded Gate D and Gate E and approved live browser scenarios. It adds a frontend input hash inventory. Narrow steps preserve successful runs and use the existing manifest-pinned HTTP resume when eligible.
- **P3.** The established hierarchy, typography, palette and historical trail were retained.

## Release verification and gaps

The current offline collection contains **851 backend cases**. Stage 5B accepted 846 passes and five platform-specific Windows skips for the unchanged backend. All 97 backend, test and migration hashes match the accepted backend manifest. The reviewed Gate D wrapper pins the inventory and accepted batch ledger. Acceptance requires an exact accounting of all cases with zero failures, errors or pending results and only the validated platform skips. The five retained Windows skips are:

- `tests/test_stage4_api.py::test_recovery_rechecks_reference_after_concurrent_submission_commits`
- `tests/test_stage4_storage.py::test_storage_rejects_a_symlinked_storage_directory`
- `tests/test_stage4_storage.py::test_storage_refuses_to_open_a_symlinked_object`
- `tests/test_stage4_storage.py::test_scanner_lease_survives_abrupt_api_worker_exit`
- `tests/test_stage4_storage.py::test_scanner_hard_kills_sigterm_ignoring_child_with_bounded_cleanup`

Local frontend verification passed 50 tests, ESLint, TypeScript, the production build and the standalone PowerShell validator tests. Production gzip sizes are 87.09 kB initial JavaScript, 112.21 kB total JavaScript, 4.82 kB initial CSS and 6.33 kB total CSS.

Phase 6.9 tested 320–1920 px reflow, selected dark/light states including archived records, large text and the attributed trail. Its completed keyboard checks include skip navigation and Escape focus recovery. On the release candidate, Edge repeated the seven-width sign-in and register sweep in both themes and used Tab, text input and Enter for sign-in, with Escape restoring disclosure focus. Axe found zero violations for the sampled stable sign-in and register at 390 and 1440 px in both themes. Immediate theme/viewport sampling reported mixed colors, so the verification waited for foreground and surface tokens to agree before scanning. The 390 px evidence rehearsal also passed using Tab and Enter for navigation and activation. The fixture supplied field values and selected files programmatically. Fully manual keyboard-only workflows remain open. The owner-evidence review added an actual Edge browser zoom check. The Windows installation exposes Narrator, but no interactive screen-reader session was verified. Firefox, WebKit and Safari results are unavailable. Chromium-family coverage cannot be used as independent-engine evidence. No WCAG conformance or production infrastructure readiness claim is made.

Performance baselines used Chromium Resource Timing on an uncompressed local server and Vite gzip output. Phase 6.9 observed one initial script plus one request each for login, account, organizations and projects in its synthetic flow. These are limited laboratory results. The current Edge cold run transferred 278,071 bytes for JavaScript and 18,881 bytes for CSS including response overhead, and reproduced the same four API requests. A captured first-navigation waterfall placed login before account identity, then loaded the project and shared UI chunks while requesting organizations. The project list followed chunk loading. No API requests were duplicated in the sample. Buffered performance observers reported one 50 ms long task and no layout-shift entries without recent input in that run. This is a single synthetic sample, not a production-scale trace or field metric. Broader switching and large-data traces remain open.

Academic work and evidence coverage comes from the synthetic Overview and Evidence scenarios and their retained real-backend predecessors. The release candidate passed the synthetic Overview at 390 and 1440 px with delayed API responses, delayed project assets and a rejected milestone mutation. Synthetic Evidence passed at 390 px dark and 1440 px light, including the exact attachment bytes, rejection, resubmission, approval and archived history. A corporate variant also passed at 1440 px light with Supervisor terminology. It used the synthetic service and does not establish employee authorization. The corporate, tenant and membership lifecycle cases in retained backend and frontend tests provide contract coverage. The guarded corporate acceptance below closes the employee-to-supervisor browser gap. Trusted delivery, scanner and administrative integrations remain outside scope.

## Guarded procedure

Run from the repository root in the approved test database environment. This sequences the reviewed batch verifier, fresh Gate E and existing real browser scenarios. It requires the existing pinned Stage 5B guard and diagnostic runner. It does not configure or reset a database.

```powershell
& .\frontend\tests\verify-phase610.ps1
```

If interrupted, retain all evidence and use `-Step` with the outstanding scenario. For an eligible retained browser scenario HTTP run, pass its directory with `-ResumeHttpEvidence` and the explicitly verified manifest SHA-256 with `-ResumeManifestSha256`. The legacy Account scope has no HTTP resume option. Preserve the failed run and prior passes. Verify final database cleanliness, migration head, prepared protocol state, heartbeat and containment, exact case counts, fingerprints and applicable test attachment storage cleanup. The corporate-only run below completes Stage 6 guarded acceptance.

## Phase 6.10 owner-run evidence review

Gate D collected 851 distinct identities. The exact collection equals the union of 409 fresh passes across 27 contained batches and 442 retained outcomes (437 passes and five approved Windows skips). The ledger has 846 passes, five skips, zero unexpected failures, errors, xfails, xpasses or pending cases. Both 97-file backend snapshots match their own manifests. The fresh snapshot matches the current backend tree. The two historical test-file differences affected migration cases that were run fresh. The retained tests in the emergency migration module have unchanged definitions and helpers.

The [Windows skip inventory above](#release-verification-and-gaps) was reconciled with the old JUnit records. The API recovery test depends on Linux process-crash handoff because the Windows locks are process-scoped. The two symlink tests lacked directory or file symlink capability under the Windows test account. Scanner lease crash handoff requires a Linux subreaper, and the scanner kill test uses POSIX SIGTERM behavior.

| Guarded scenario | Exact HTTP passes | Live browser passes | Snapshot entries | HTTP/browser heartbeats |
| --- | ---: | ---: | ---: | --- |
| Account | 9 | 1 | 106 | 24 / 16 |
| Organizations | 14 | 1 | 106 | 35 / 21 |
| Projects | 11 | 1 | 155 | 38 / 25 |
| Work | 10 | 1 | 155 | 56 / 30 |
| Collaboration | 8 | 1 | 155 | 48 / 34 |
| Evidence | 10 | 1 | 155 | 65 / 40 |
| Overview | 10 | 1 | 155 | 51 / 40 |

The retained verifier validated each exact selection, pytest outcome, runner metadata, Job Object containment and heartbeat sequence. The 72 selected HTTP outcomes are counted per run and may overlap the backend ledger. All seven browser passes were fresh. All 987 manifest entries matched their snapshots and current inputs, including production assets. Account and Organizations use the narrower 106-entry manifest, consisting of backend, browser test files and built assets. The other five manifests include frontend sources. The maximum observed monitoring gap across the browser and HTTP runners was 0.124 seconds.

The 23 recent guarded postflight records reported `0020_task_collaboration`, prepared security protocol, zero other database sessions, zero prepared transactions and zero unexpected rows in checked tables. Fresh Gate E logs reported no schema drift. The successful Evidence fixture checked its staging directory and removal of its isolated storage root. The scenario output directories contain no standalone storage root. Accepted verification was not rerun.

An additional synthetic Edge workspace switch loaded 150 organization project rows in 42 ms and returned to the one-row independent register in 24 ms in one local run. Each switch made one project-list request. The other workspace's rows were absent after each route settled. These are local fixture timings, without a production backend or general performance guarantee.

The original seven runs did not include the real-backend corporate employee-to-supervisor evidence journey. The accepted Evidence browser run uses the academic mode. Its corporate counterpart used the synthetic service and an assigned leader rather than a real employee principal. The additional corporate-only run below covers that gap. Interactive Narrator testing and independent Firefox or WebKit execution also remain unavailable. Keyboard-generated navigation and evidence actions passed with programmatic fixture values and files, separate from a fully manual keyboard-only journey.

An isolated Edge tab was set to 200% with the browser zoom API, which reported a factor of 2. A 1440-pixel browser viewport exposed a 720-CSS-pixel page width and 712-pixel scroll width. The inspected screenshot shows the compact navigation, visible focus, project ownership, dates and status without horizontal overflow. This covers the project register at one browser zoom setting and does not extend to all dialogs or feature routes.

## Corporate-only acceptance closure

The guarded browser verifier supports `CorporateEvidence` as a browser-only scenario. It uses three distinct verified test users and normal API authorization for explicit Project Manager, Employee and Supervisor memberships. The Manager creates the project, adds the Employee and Supervisor, and assigns the task to the Employee. The Employee submits evidence, confirms the submission ID and receives specific negative review outcomes. The Supervisor opens that exact queue entry, verifies downloaded bytes and records attributed feedback. The Employee reads the decision before and after archival. The Supervisor's archived write must return 409 with the archive-specific reason. The Employee's queue read and review write must both return 403. The archived task activity route remains navigable by keyboard.

The complete variant passed against a local synthetic service at 390 and 1440 px in 28.849 and 28.756 seconds, with delayed lazy assets and responses. The production application and backend were unchanged. The driver uses Tab, Enter, Escape and browser keyboard text input for sign-in, route controls, form text, review validation, dialog focus restoration and history links. Test selects use programmatic values and the isolated attachment is set through DevTools. Protected-route and account-switch tests use direct browser navigation. Native file-picker operation and interactive screen-reader verification remain outside this evidence. Firefox and WebKit remain unavailable. The existing register-only 200% zoom and synthetic 150-row workspace-switch tests are accepted. Broader task volumes, production performance and scalability measurements move to Stage 9.

The prior seven live runs and 987 manifest entries remain attached to their original snapshots. The only snapshot input changes for the new run are the scenario-gated browser driver and Python fixture. The pinned corporate manifest contains 155 entries. The browser subprocess keeps its 68-second watchdog and 75-second Python timeout. The guarded runner keeps its 300-second deadline, Job Object containment, exact node and exit accounting and heartbeat checks. Fresh and final Gate E and isolated attachment teardown remain mandatory.

Run only the following from the repository root in the existing approved guarded environment:

```powershell
$verifier = (Resolve-Path -LiteralPath '.\frontend\tests\verify-phase62.ps1').Path
if ((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash -cne '14ADF1E878AB8DF8122BD5428FC404710869892E0753A79667ACF2489E9374D7') {
    throw 'Corporate verifier checksum mismatch.'
}
& $verifier -Scenario CorporateEvidence -ExpectedCorporateSnapshotSha256 '52A7808AF7FD2D42BEE585DF52BC5A8168920EA761356E9493CE07DF292726DE'
```

### Accepted corporate outcome

The guarded run passed exactly one Chromium test with zero failures, errors, skips, xfails or xpasses. The browser verified distinct authenticated Manager, Employee and Supervisor accounts, explicit membership and accountable assignment, the exact Employee submission ID, authorized Supervisor inspection and exact download bytes, attributed feedback and historical access after archival. Employee queue and review writes returned 403. The archived Supervisor review write returned the archive-specific 409. The successfully completed test included isolated storage teardown and the staging-residue assertion.

The contained wrapper completed in 22.064 seconds with 40 heartbeats and a 0.116-second maximum monitoring gap. Both exit codes were zero. Fresh and final Gate E passed at `0020_task_collaboration` with no schema drift, prepared security protocol, zero competing sessions, zero prepared transactions and zero unexpected database residue. All 155 corporate snapshot entries matched the current evaluated inputs and pinned digest.

### Final accounting

Stages 6.1 through 6.10 are accepted. The 851-case backend ledger consists of 409 fresh passes, 437 retained passes and five approved Windows skips. The seven earlier guarded browser scenarios retain their 72 selected HTTP passes and 987 manifest entries. Corporate adds one browser pass and 155 manifest entries. The final totals are eight browser passes and 1,142 manifest entries across scenarios, with shared files counted in each applicable snapshot. The frontend inventory is 50 tests. The ten focused checks reran existing tests and do not add ten new cases.

The accepted bundle is 87.09 kB initial and 112.21 kB total JavaScript gzip, and 4.82 kB initial and 6.33 kB total CSS gzip. Browser zoom was measured at 200% for the sampled register. Keyboard evidence includes programmatically supplied select values and files. The native keyboard file picker, Firefox, WebKit and interactive screen readers remain unverified. Workspace timings are synthetic, and broader large-task and production performance evaluation is deferred to Stage 9. WCAG conformance and production readiness remain unestablished.
