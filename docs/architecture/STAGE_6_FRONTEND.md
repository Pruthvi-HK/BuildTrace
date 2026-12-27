# BuildTrace frontend

## Phase 6.1

Phase 6.1 delivered the signed-out shell and the development preview. The preview remains available at `/?preview=workspace` and shows representative workspaces, filtering, project detail, and the component library. Vite removes the preview import in production builds. Preview records are isolated from backend clients and do not represent operational projects.

### Information architecture

The shell separates workspace selection, navigation, and page context. Independent projects have their own scope. Organization selection never grants project access. Desktop uses a persistent sidebar and a project register. Narrow layouts retain the selected scope by the heading and use a native navigation disclosure. Project detail uses a native dialog with browser-managed focus trapping, Escape, and focus restoration.

### Interface foundations

CSS custom properties define blueprint surfaces and an oxide accent for recorded activity, with semantic colors for status and feedback. Use local system fonts, compact controls, deliberate contrast, and meaningful semantic labels. Theme defaults to the OS preference and stores only the chosen appearance. The UI layer contains the controls used in the shell and showcase. Add further primitives when a real workflow needs them.

### Integration

Live activity trails and project history must use authoritative, authorized backend records. Apply project and tenant access checks to each history request, preserve server-provided event identity, attribution, and timestamps, and clear protected history when project scope or authorization changes. Any future cross-resource activity view must have a supported backend contract before it is exposed.

React, TypeScript and Vite remain the only runtime stack. Native controls and dialogs cover this checkpoint without a component kit, router, form library, drag-and-drop package, or data cache. The browser preview uses local UI state. The data layer is separate from presentation and defines decoders for the current user, organizations, and projects. Later features can use a routing or cache library when actual route and invalidation needs justify it. The build requires no backend or OpenAPI network fetch.

The existing login endpoint accepts OAuth form fields and issues a bearer token; no cookie session or token refresh contract is assumed. The transport accepts a caller-supplied in-memory token, aborts in-flight requests when the session is cleared, and clears the token on 401. Only fixed relative API paths are exposed by feature gateways. Responses cannot redirect the bearer token, and API errors expose bounded client messages. Future session state must discard protected data when identity changes or authorization is denied. No protected data or credential is persisted by this foundation. Mutations are never retried automatically. Backend responses remain authoritative.

Organization role and project role are separate. The terminology map translates the three existing role identifiers by project type. Invitation delivery and trusted-host actions remain governed by backend capabilities. There is no global search, notification inbox, automatic scheduling, reporting, or implied project access from tenant membership.

### Verification

Run `npm test`, `npm run lint`, and `npm run build` in `frontend`. CI runs all three. The transport tests cover runtime decoding, safe errors, session expiration, and invalidation of in-flight requests. Chromium checks cover 1440, 1024, 768 and 390 pixel widths, light and dark appearance, loading, empty and error states, and keyboard navigation. Dialog dismissal restores focus to the live trigger, and mobile navigation returns focus to its disclosure after selection. The fixture preview is design evidence. Real authenticated integration, cross-browser and assistive-technology testing, and a broader WCAG 2.2 AA review remain acceptance work for later phases.

### Approved identity and design rationale

Follow the `frontend-design` skill before designing or implementing BuildTrace frontend work. Resolve it by name from the environment skill catalog and report if unavailable.

BuildTrace's distinguishing question is what changed, who recorded it, and what evidence or review followed. Leaders and managers need to see where action stalled. Mentors and supervisors need to find recorded reviews. Students and employees need to recognize the result of a submission. Administrators need to understand project scope without gaining project access.

    Split view   [Workspace | Project list | Selected project]
    Register     [Workspace | Project / Scope / Latest record]
                           [Detail opens over the register]

Choose the register. The earlier split view kept context but spent a permanent column on static details and resembled a generic inbox. A dashboard would leave the same problem of counts taking precedence over work. The revised register puts actual recorded events beside projects and expands the same events into a dated, attributed trace in detail. Empty records have an explicit explanation. The trace is the signature, so the rest of the shell stays quiet.

Core palette: ink navy #192A3C, blueprint #214B72, drawing paper #F1F5F8, sheet #FFFFFF, oxide #9B482F, and slate #526476. Blueprint marks navigation and focus. Oxide marks the trace, backed by explicit event labels. Dark mode uses slate-blue ink surfaces and lighter readable equivalents. Status text independently communicates lifecycle. Left-align content and use tabular numerals for dates. Use locally available Bahnschrift for headings with system sans fallback, and Segoe UI or system sans for controls and reading. Heading scale is 30–36 px for pages, 20–24 px for detail, and 14–16 px for rows and controls. Body line height is 1.5. No font files or network font services are required.

## Phase 6.2 account experience

Design pass before implementation. Use the approved ink navy, blueprint, drawing paper, sheet, oxide and slate palette and Bahnschrift/system typography. A single left-aligned form sits in a bounded sheet below the BuildTrace header. Account settings use labeled records with explicit action links.

    Public    [BuildTrace                      Theme]
              [Sign in | Email | Password | Account help]
    Account   [Account navigation | Account details]
                                  [Credentials | Account access]

The first pass borrowed the register's persistent sidebar for public workflows. The critique removed that structure where there is nothing to browse. Public routes keep one clear action per page. Consequential settings are kept apart from identity details, and their outcomes appear next to the action. Recovery acknowledges requests conditionally because delivery and account existence are private. The production shell displays only the confirmed identity and functional account navigation.

### Phase 6.2 backend mapping

Paths below are relative to `/api/v1`. Status and eligibility are decided by the backend.

| Workflow | Contract and availability |
| --- | --- |
| Register | `POST /auth/register`, email and password. At capability v4, test registration creates a pending claim. Production registration fails closed without approved delivery. |
| Sign in and resolve account | `POST /auth/login` with form fields `username` and `password`, then authenticated `GET /auth/me`. The read schema exposes email, ID, and creation date. It exposes no verification or hold details. |
| Sign out | Clear the in-memory bearer credential and cancel requests. The backend has no logout or refresh route. A full reload requires sign-in. |
| Verify email or claim | `POST /auth/email-claim-requests` and `POST /auth/email-claims`. Eligible pending or legacy accounts complete a claim with a code and new password. Protected history and identity policy may prevent self-service. |
| Forgotten password | `POST /auth/recovery-requests` and `POST /auth/recovery-redemptions`. A public acknowledgement is conditional and proves neither account existence nor successful delivery. |
| Change password | Authenticated `PATCH /auth/password`. Current password is required. A successful response ends the local session because the backend advances the authentication version. |
| Change email | Authenticated `POST /auth/email-change-requests` and `POST /auth/email-change-confirmations`. Initiation requires the current password. Confirmation requires the code and the same destination email. |
| Deactivate or anonymize | Authenticated `POST /account/deactivation` or `POST /account/anonymization`. Explicit confirmation and current password are required. Report acceptance and sign out after 202. Responsibility or governance conflicts stay authoritative. |
| Reactivate | `POST /auth/reactivation-requests` and `POST /auth/reactivations`. Requires a purpose-bound code and a fresh password. Ended memberships remain ended. |
| Emergency hold and session invalidation | Login and protected routes reject ineligible or stale identities. The public UI preserves generic rejection. Governance, custodian approval, emergency restoration, and protocol activation remain outside this shell. |

Version 2 and 3 route guards check schema capability, which is distinct from production protocol activation. Delivery still depends on trusted infrastructure. The phase leaves the protocol prepared. People paste codes into the matching form. The browser does not use URL parameters as credentials. Public requests omit bearer credentials. API errors use allowlisted codes and bounded messages. Cancellation and session revisions prevent late responses from restoring cleared identity. Forms do not retry mutations. Client search and fragment data are discarded at startup outside the development fixture preview. The page uses a no-referrer policy.

A small allowlist-based History API router handles public pages, account settings, back and forward, direct navigation and unknown pages. It uses explicit internal continuations. The app resolves identity through `/auth/me` before showing account information. A 401 from a protected endpoint clears the session except for the documented wrong-current-password response. No new dependencies were added. Vite proxies local API requests to loopback port 8000. A deployed host must serve the application entry point for frontend paths while routing `/api/v1/` to the same-origin backend.

### Guarded HTTP and browser verification

Run the following from the repository root in the normal PowerShell session with the approved guarded URL already set. It requires the previously validated Stage 5B Gate E and Windows Job Object runner in their original temporary locations, the repository virtual environment, Node 22 or newer, and Chrome installed under Program Files.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1
```

The procedure hash-checks the established guard and runner. Gate E verifies guarded identity, Docker mapping, 0020 head, prepared state with null provenance, database isolation, cleanliness and migration consistency. Tests run against a fresh source and production-asset snapshot with no repository environment file. The HTTP selection exercises nine existing account regressions, including fail-closed production registration. The browser smoke serves the production frontend through the real FastAPI process on an ephemeral loopback port and uses existing guarded fixture cleanup. It checks protected navigation, rejected sign-in, successful sign-in, password change, forced sign-in with the replacement password, and sign-out. Synthetic credentials flow through controlled browser input without being logged. The two executions are bounded independently. Gate E runs between stages and after the final execution. Expect nine HTTP passes, one live browser pass, successful runner exits, and clean Gate E checks. Evidence remains outside the repository. A failed safety gate stops verification.

The source review confirmed that identity is published only after successful account retrieval, stale results are fenced by session cancellation and revision, and protected routing uses only internal destinations. Document departure clears the in-memory session synchronously before a cached page can restore it. Form teardown cancels during the React commit, and submitting masks a revealed password.

The accepted guarded run recorded nine HTTP passes in 12.27 seconds and one live Chromium pass in 10.14 seconds. Both selections had zero failures, errors, or skips, with pytest and wrapper exits of 0 and Windows Job Object containment enabled. The owner confirmed all three Gate E checks passed at `0020_task_collaboration` with no schema drift or residue. The protocol remained prepared with null activation provenance. The production frontend was rebuilt and matched the tested assets byte for byte. Evidence remains external under `%TEMP%/BuildTrace-Phase62-Live-3578dae897fa4f7a9f6b0d3c004bd7d6`.

Cross-browser testing, screen-reader testing, and broader accessibility verification remain open. Production registration and delivery-dependent security workflows still require approved trusted delivery infrastructure and applicable protocol prerequisites. The guarded run used synthetic accounts and did not exercise production delivery or activate the protocol.

## Phase 6.3 workspace design plan

Use Ink Navy #192A3C, Blueprint #214B72, Drawing Paper #F1F5F8, Sheet #FFFFFF, Oxide #9B482F and Slate #526476. Preserve the shared theme tokens and Bahnschrift heading and system interface type. Left-align records and labels. Use the rail for ownership context and horizontal links for the current organization's sections. The directory is a short register. A member episode is a dated record, and a department association opens its own in-place management dialog. At narrow widths retain the workspace selector and let section links wrap.

    [Workspace switcher]  [Organization name / lifecycle / your role]
    [Directory / Account] [Overview | Members | History | Structure | Invitations | Settings]
                          [Current section / contextual actions]

The initial dashboard-style overview added counts without supporting a decision. Replace it with organization identity and links to the relevant records. Keep ownership transfer and archival away from routine editing, use explicit consequence text, and never infer project authority from the organization role. The backend member DTO exposes account IDs without names or emails. Show those IDs as supplied and use selectable authoritative member rows for management. Do not invent an invitation inbox: issue/rotation returns a receipt and cancellation accepts an ID, while a durable list endpoint is absent.

### Organization workflow contracts

All paths below are relative to `/api/v1/organizations`. The frontend uses existing membership authority. Available actions are presentation hints based on role and lifecycle. The service makes final account, containment, responsibility, and authorization decisions.

| Surface | HTTP contract and presentation |
| --- | --- |
| Workspaces and organization settings | GET and POST at the root, GET and PATCH at `/{id}`. Creation requires verified email. Owner or administrator can rename an active organization. The detail read supplies the current role. |
| Organization lifecycle | Owner suspension uses POST `/{id}/lifecycle`. Restore and archive use their dedicated POST routes with an enumerated reason. Archival requires resolved linked-project state. Archived workspaces expose authorized historical reads. |
| Members and history | GET `/{id}/members` and `/{id}/members/history`. History is restricted to owner or administrator. Each returned episode is listed separately. The API exposes account UUIDs but no display names or email addresses. |
| Member administration | PATCH `/{id}/members/{user}/role` is owner-only. POST suspend, restore and offboard use the corresponding suffix. Administrators can act on members, and explicit owner transfer uses POST `/{id}/ownership-transfer` with an eligible active target. Containment, responsibility and restoration constraints remain server-enforced. |
| Departments and teams | GET and POST under `/{id}/departments` or `/{id}/teams`, PATCH an existing division, POST its archive suffix. Team department association accepts a tenant-local department UUID or null. Department archival also archives its active teams. |
| Division associations | GET division members and PUT or DELETE the explicit account UUID beneath its members route. Current associations are exposed. Division association history has no public read route. |
| Invitation management | POST `/{id}/invitations` issues a member invitation or replaces the recipient's pending invitation. POST `/{id}/invitations/{id}/cancel` cancels by ID. There is no durable list or status-refresh endpoint. The page shows the latest response in memory. Rotation accepts the recipient email again. No secret or delivery guarantee is displayed. |
| Recipient access | POST `/invitations/accept` uses verified authentication. POST `/invitations/claim` is the public mailbox-bound claim with invited email, code and new password. Purpose and lifecycle rejections use generic copy. Neither operation creates project membership. |

The current active organization list is account-scoped and filtered locally because these endpoints return arrays without server pagination. Workspace and section changes remount the relevant state. Read cleanup aborts obsolete requests, typed decoders reject mismatched tenant IDs where the response exposes them, and successful mutations invalidate detail and directory reads. Protected routes resolve only documented sections and UUID-shaped identifiers. Signing out removes workspace state. Organization navigation never fetches or grants private projects.

The desktop register keeps column headings and contextual actions. The first mobile render put lifecycle and actions off-screen in a horizontal strip. The final small-screen layout keeps table roles and arranges the same values in labeled rows. Confirmation dialogs identify the affected account or division, retain form values after a rejection, and offer explicit discard for edited forms.

### Phase 6.3 verification

The focused Node tests cover allowed paths, role presentation, delayed cross-workspace responses, tenant mismatches, organization mutation methods and payloads, generic recipient errors, and sanitized responsibility feedback. Chromium used synthetic responses to verify the layout, navigation, and inline rejection states. Real backend verification requires the approved guarded environment. Run the existing contained procedure in organization mode from the repository root in the normal PowerShell session:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Organizations
```

Expect fourteen targeted backend passes from twelve selectors and one real browser pass, with zero skips or errors and final Gate E at `0020_task_collaboration`. The smoke uses the production build, loopback FastAPI, and a fixture account to verify workspace creation, division creation, fail-closed invitation delivery, archival, independent workspace switching and direct access denial. The procedure preserves external logs, bounded Job Object execution and read-only guard checks before, between, and after the selections. The owner run passed all fourteen HTTP nodes in 14.83 seconds and the resumed live Chromium smoke in 6.43 seconds, with zero failures, errors, or skips. Both pytest and wrapper exits were 0 with Windows Job Object containment. The browser wrapper elapsed time was 8.566 seconds. Fresh and final Gate E passed at 0020 with no drift and the protocol remained prepared. Production invitation delivery infrastructure, any durable invitation listing or division history API, and broader browser and assistive-technology coverage remain separate.

The original verification counted twelve selectors as twelve tests. The verified-email creation selector expands into three cases. The corrected validator checks fourteen concrete identities, the collection and summary, runner exits, and heartbeats. The original browser run selected an invitation button while the organization detail was still loading. The corrected driver waits for the member register and then for visible, enabled controls. The resumed snapshot matched 101 original file hashes and the approved replacement driver hash. Production assets and backend sources were identical. External evidence remains under `%TEMP%/BuildTrace-Organizations-Live-67ee0a63188b403ba286fe7fbd3d6299` and `%TEMP%/BuildTrace-Organizations-Live-f6311f70f4744c6bb6eeaf99d6e689ce`.

## Phase 6.4 project design

    Projects     [Ownership filter] [Project register / Created / Status]
    Project      [Identity / Ownership / Your role] [Overview | Members | History | Settings]
    History      [Recorded membership episodes with joined and ended dates]

The design uses Ink Navy #192A3C, Blueprint #214B72, Drawing Paper #F1F5F8, Sheet #FFFFFF, Oxide #9B482F and Slate #526476. Keep the accepted Bahnschrift/system type and left-aligned register. A dashboard would put generic metrics ahead of project selection. The preview's latest-activity column cannot be populated by the project list API, so creation date is the register's timestamp. Use the oxide trace only for recorded membership episodes. Leadership actions name both parties and explain the backend role changes before submission.

#### Project workflow contracts

| Workflow | API relative to /api/v1 | Presentation and enforcement |
| --- | --- | --- |
| Register | GET /projects | Only returned records appear. Search and status filters are local because the endpoint returns an array. Created date is recorded by the backend. |
| New project | POST /projects | Name and optional description. Academic and corporate terminology is independent of ownership. Linked creation lets eligible owners or administrators select active divisions. Account eligibility and permission are enforced by the API. |
| Overview | GET /projects/{id}, GET /projects/{id}/members | Detail is displayed only after matching the current membership and account against the eligible roster. Linked projects also check their authoritative organization state. |
| Settings | PATCH /projects/{id}, POST /projects/{id}/archive | An eligible leader can edit name and description or archive. Archived reads remain subject to authorization. Ownership and type stay fixed. |
| Project membership | GET /projects/{id}/members, POST /projects/{id}/memberships | Add an eligible registered account by ID with an explicit project role. Account settings shows the current user's ID. No global user search or project invitation is exposed. |
| Role and removal | PATCH /projects/{id}/members/{userId}/role, DELETE /projects/{id}/members/{userId} | Leader-only forms keep accountable-assignment conflicts visible using safe error copy. |
| Membership trail | GET /projects/{id}/memberships/history | Each recorded role episode retains its start and end. Current roster identities can label matching episodes. Otherwise, the trail uses the recorded account ID. An open episode alone does not establish access. |
| Leadership transfer | POST /projects/{id}/leadership-transfer | One atomic command promotes an eligible Student or Employee and returns the outgoing leader to that role. Confirmation names both accounts. Task assignments remain in place. |

Workspace and project routes are guarded by the in-memory session. Changing route unmounts the project view and cancels its reads and pending UI updates. Mutations re-read authoritative state from the backend. Organization roles may make linked creation discoverable and do not populate the private register. The backend remains responsible for holds, generation checks, responsibilities and race handling. There are no new runtime or development dependencies.

The browser critique improved the creation action's hierarchy while retaining the compact register and mobile row labels. Synthetic Chromium review used delayed detail and member responses and checked 1440, 1024, 768 and 390 px in both themes, token contrast, project navigation and Escape dismissal of the transfer dialog. Automated contrast checks are targeted. Cross-browser and assistive-technology verification remain outstanding.

Run the existing guarded wrapper from the repository root in the owner PowerShell session. The approved URL must already be present. Projects selects 11 exact pytest nodes and one live browser smoke. The wrapper verifies the existing guard and Windows Job Object runner hashes, requires exact passing results, captures an external snapshot and verifies source and asset hashes. It runs final Gate E at 0020_task_collaboration. To retain accepted HTTP evidence after a browser-only failure, use the existing ResumeHttpEvidence and ResumeManifestSha256 options with the reviewed manifest hash.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Projects
```

The owner accepted all 11 retained HTTP cases and one live Chromium smoke with zero failures, errors or skips. The resumed run validated 137 source and asset fingerprints. Only the approved browser-driver hash differed from the original snapshot. Chromium completed in 10.521 seconds under Windows Job Object containment with both exit codes 0, 19 heartbeats and a maximum monitoring gap of 0.111 seconds. Fresh and final Gate E passed at `0020_task_collaboration` with no schema drift and the security protocol prepared.

The original driver searched the desktop navigation rail at a narrow viewport where Chromium hides it. The corrected scenario uses the visible navigation, targets the newly added member's row, waits for the applicable forms and confirmation dialogs, and verifies the resulting leadership, separate membership episodes and read-only archival response. Future browser scenarios must support desktop and mobile navigation and be rehearsed in both layouts before owner-side verification. The project API provides creation time and no authoritative latest-change field. Cross-browser and assistive-technology verification remain outstanding.

## Phase 6.5 milestone and task design

    Project > Tasks > Task                 project sections
    [Filters and ordering] [Register | Board] [Create task]
    Register [Title | Status | Priority | Assignee | Milestone | Due]
    Board    [To do] [In progress] [Blocked] [Completed]
    Detail   [Task record and actions] [Attributed history]

Use Ink Navy #192A3C, Blueprint #214B72, Drawing Paper #F1F5F8, Sheet #FFFFFF, Oxide #9B482F and Slate #526476 with the accepted Bahnschrift/system typography. A wide overview with progress cards would imply total milestone progress from partial task pages. Keep milestone order explicit and use a single paginated task query for both views. The board groups the same page into labeled lanes and uses explicit status controls. On narrow screens the lanes stack. Dates and accountability are visible in both views. A direct task route gives the history room without overlaying the register.

### Phase 6.5 contract and interaction mapping

| Workflow | HTTP contract | Presentation |
| --- | --- | --- |
| Milestone register and detail | GET /projects/{id}/milestones and GET /projects/{id}/milestones/{milestoneId} | Authorized members read server ordering by position, creation and ID. Active, archived and status filters apply to the returned milestone register. |
| Milestone mutation | POST /projects/{id}/milestones, PATCH /projects/{id}/milestones/{milestoneId}, POST /projects/{id}/milestones/{milestoneId}/archive | Active leader only. Creation starts planned. Editing supports name, description, target date, position and status. Completion requires all linked tasks to be completed. Archive retains existing associations and blocks new ones. |
| Task register and board | GET /projects/{id}/tasks | Both use the same server page. Status, priority, assignee, milestone and inclusive due date range filters are supported. Ordering uses the server sort fields. Student and Employee views contain only their assigned tasks. The assignee filter is omitted there. Board counts represent the current page. |
| Task detail and creation | GET /projects/{id}/tasks/{taskId}, POST /projects/{id}/tasks | Reads use scoped identifiers. Only the leader creates tasks, with one eligible leader or student assignee. Task creation starts in To do. |
| Task edit and status | PATCH /projects/{id}/tasks/{taskId} | Leaders can edit supported core fields. Assigned students send a status-only patch. Mentors have read-only access. To do moves to In progress, Blocked or Completed. In progress moves to Blocked or Completed. Blocked moves to In progress or Completed. Completed reopens to In progress. |
| Task history | GET /projects/{id}/tasks/{taskId}/activity | Paginated recorded events show the actor, timestamp and recorded before/after fields. Unknown actor labels fall back to the recorded account ID. |

Backend authorization and lifecycle rules apply to every operation. The project shell confirms current explicit membership before mounting work views and the shared transport cancels reads on account or route changes. Work responses validate project and record identities. Dialog mutations use authoritative responses and invalidate work reads. The UI reads and submits date-only fields as civil dates and compares due dates to the local calendar date for deadline labels. No full-set progress is inferred from task pages.

The existing API does not expose core task removal or task title search. A required assignee cannot be cleared. Start dates and advanced collaboration remain assigned to Phase 6.6. No new dependencies were added.

Initial narrow renders let filters consume most of the board viewport. The final layout groups filters and ordering in a disclosure and preserves the view switch above the results. Explicit status actions work without drag-and-drop, and the board stacks lanes on phones.

Owner-side guarded verification uses ten exact backend tests, one live Chromium smoke and final Gate E. The smoke checks an authoritative rejected milestone completion as well as successful task editing, status movement and archival. It uses production assets with synthetic accounts and existing Windows Job Object containment. Resume can retain accepted HTTP evidence using the established manifest and browser-driver pins.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Work
```

The first guarded run passed all ten exact HTTP tests and one live Chromium smoke with zero failures, errors or skips. All 140 retained source and asset fingerprints matched. Windows Job Object containment was enabled for both executions. The HTTP wrapper completed in 19.199 seconds and the browser wrapper in 12.765 seconds, with both exit codes 0 in each run. Initial, intermediate and final Gate E passed at `0020_task_collaboration` with no schema drift and the protocol prepared. Browser scenario development retains the desktop and mobile rehearsal, delayed response, authoritative outcome and evidence-preserving resume requirements.

## Phase 6.6 design plan

    Task details and status
    Collaboration [Execution | Relationships | Discussion]
    Attributed task history

    Tasks | Task templates
    Template register > Blueprint contents > Create assigned task

Use Ink Navy #192A3C and Sheet #FFFFFF for readable records, Drawing Paper #F1F5F8 for separation, Blueprint #214B72 for controls, Slate #526476 for context and Oxide #9B482F for existing history. Retain Bahnschrift headings and the system body stack. A dashboard grid would separate the checklist from the work it tracks and bury discussion on phones. Keep one left-aligned collaboration surface with a selected section and the existing task record above it. Load collaboration when opened and load discussion only on selection. Position the template register beside Tasks because templates are project blueprints. Keep checklist progress local to the checklist.

### Phase 6.6 collaboration contracts

Paths below are relative to the project task unless noted. The existing account, explicit membership, epoch, tenant generation and lifecycle checks govern all requests. UI controls use the currently authorized project roster. Server checks remain authoritative for revocation, holds and comment authorship episodes.

| Workflow | Backend operations | UI and limits |
| --- | --- | --- |
| Collaboration read | GET /collaboration | Loaded on disclosure. A direct task URL can display the independently authorized collaboration data following a core task 404. Core task fields, activity and editing still require core authorization. |
| Checklist | POST /checklist, PATCH and DELETE /checklist/{item}, POST /checklist/reorder | Eligible leader, assignee or student collaborator can edit. Completion and attribution come from returned records. Ordering sends the full active ID set. Progress covers the complete checklist and never updates task status. |
| Schedule | PATCH /schedule | Leader edits start and due calendar dates together, with ordered dates and explicit clearing. Existing register and board due dates still come from the core task API, which does not return start dates. |
| Subtasks | POST /subtasks, DELETE /subtasks/{child} | Leader creates a fresh task or detaches its one-level association. Children open in the original task detail with original assignment and status permissions. The API has no reverse parent lookup, reparenting or separate subtask ordering operation. Browser Back returns to the originating parent view. |
| Prerequisites | POST and DELETE /dependencies/{prerequisite} | Leader chooses from one authorized task page at a time. Existing and self choices are excluded. The backend validates scope and cycles. Blocked information covers visible prerequisites only and never changes status or schedule. |
| Participation | POST and DELETE /collaborators/{user}, POST and DELETE /watch | Leader selects eligible explicit project members for collaboration. Watching is self-service and grants no access or notification delivery. No watcher roster or watcher administration is exposed. |
| Discussion | GET and POST /comments, PATCH and DELETE /comments/{comment} | Reads use bounded pages. Comment drafts stay in the dialog on recoverable failures. Structured mentions use eligible readable project members. Authors edit their own active-episode comments and leaders can additionally remove comments. Edit preserves existing mentions. Removed comments retain author and timestamp. The API does not expose the author's membership episode, so the server must confirm edit eligibility even when the current account matches. |
| Project templates | GET and POST /task-templates, DELETE /task-templates/{template}, POST /task-templates/{template}/apply | Leaders preview bounded project templates with descriptions, priorities, checklist items, optional one-level children and duration. Applying requires a current eligible assignee and creates fresh identities. The API has no template update, single-template read or archived-template listing. |
| History | Existing GET /activity plus collaboration read and comment records | Task history labels only recorded collaboration actions. Checklist attribution and comment timestamps come from their own records. Archived projects remain read-only. |

No backend logic, historical migrations, security protocol or dependencies changed. Task-level records are route-scoped and cancellable through the existing transport. Collaboration mutations refresh the current resource without optimistic updates. Comments render as plain text. There is no account directory, title search, core task removal or notification delivery.

The first render placed collaboration below a tall stack of task metadata. A compact task facts layout and a disclosure for recorded dates bring execution controls closer to the task header. Relationships and discussion load within the same surface, and preserve the narrow-screen reading order. Browser rehearsal covers both navigation layouts and a server-rejected reciprocal dependency.

The guarded scenario collects eight exact backend cases and runs one live Chromium smoke. It uses the existing Job Object runner, exact evidence validator, source and asset snapshot, resume pins and three Gate E checks. Run from the repository root with the approved test database URL already present.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Collaboration
```

The first guarded Collaboration run passed all eight exact backend cases and one live Chromium smoke with zero failures, errors or skips. This was the second consecutive first-attempt guarded success. All 143 source and asset fingerprints matched. The HTTP and browser wrappers completed in 18.329 and 14.054 seconds with successful pytest and wrapper exits under Windows Job Object containment. All three Gate E checks passed at `0020_task_collaboration` with no schema drift and the security protocol prepared. No dependencies were added. The production assets measured 101.37 kB JavaScript and 5.46 kB CSS gzip. Desktop and mobile browser rehearsal, delayed responses, authoritative outcome checks and evidence-preserving resume remain mandatory. Broader cross-browser, keyboard and assistive-technology verification remain outstanding.

## Phase 6.7 evidence design

    Task detail
      Evidence [Submit evidence] [Recent submissions]
      Collaboration                                  Task history

    Review queue [Oldest pending submissions]
      Submission detail [Task | Submitter | Time]
      Explanation and attachments
      Recorded review or explicit decision controls

Keep Ink Navy #192A3C and Sheet #FFFFFF for readable records, Drawing Paper #F1F5F8 for separation, Blueprint #214B72 for links and actions, Slate #526476 for context and Oxide #9B482F for recorded history. Retain Bahnschrift headings and the system body stack. A file manager would give uploads more prominence than the decision record. A side-by-side review dashboard would duplicate task context and compress attachment names on phones. Use a task-local chronological register and an independently addressable inspection page with the task link, immutable submission, file list, and attributed review in reading order.

### Phase 6.7 evidence contracts

| Workflow | Endpoint under /api/v1/projects/{project} | Authorization and record semantics |
| --- | --- | --- |
| Task submissions | GET /tasks/{task}/submissions | Newest first with server limit and offset. Leaders and mentors can read eligible project records. Students can read their own history, including after reassignment while their project membership remains eligible. |
| Submit or resubmit | POST /tasks/{task}/submissions | The current accountable assignee must be an eligible Leader or Student. A multipart request contains exactly one trimmed explanation of 1 to 5,000 characters and repeated optional files. Each success creates a separate immutable submission ID. |
| Evidence inspection | GET /submissions/{submission} | The backend authorizes each submission independently. The optional task title is resolved through the task's own permission boundary. |
| Download | GET /submissions/{submission}/files/{file}/download | Current session authorizes the exact submission and attachment. The client checks attachment disposition and stored byte length before creating a temporary download URL, then revokes it. |
| Review queue | GET /review-queue | Leaders and mentors read oldest pending submissions first. Task filtering uses the task_id parameter. The queue and task register use server paging. |
| Review and history | POST and GET /submissions/{submission}/reviews | An eligible Leader or Mentor other than the submitter may record one final decision. Changes requested and rejected require feedback. Approval may include feedback. Feedback is capped at 5,000 characters. History uses the recorded reviewer, time and feedback. |

Academic and corporate labels retain their existing roles. Explicit project membership, current lifecycle and tenant authorization are required. Collaboration and watch grants do not confer submission, download or review privileges. Archived projects retain authorized reads and have read-only controls. Reviewer conflicts refresh the recorded evidence while keeping the attempted draft available. Task status does not change when evidence is uploaded or reviewed.

The default picker supports PDF, PNG, JPEG and TXT with five files, 10 MiB per file and 30 MiB combined. Backend deployment settings and content validation are authoritative. The upload progress message is indeterminate. A cancelled or ambiguous request reconciles against the latest submissions before the user can continue the draft. Stored scan metadata is either clean or not scanned. A scanner rejection or unavailable service is surfaced as a request failure. A clean scanner result does not constitute a general safety guarantee. File downloads use a temporary octet-stream object URL and no inline preview. Explanation, filenames and feedback render as plain text.

The API has no external-link field, version counter, version relationship or all-project evidence inventory. Task history shows each submission by recorded ID and time. The inspection pane preserves the task link, explanation, attachments and decision in mobile reading order. The first mobile render showed a native file picker reporting an empty selection alongside a populated draft list. The final picker has one explicit add action and the selected-file list is the source of draft feedback.

The guarded scenario selects ten exact backend nodes and one Chromium smoke. It checks a synthetic attachment byte-for-byte after authenticated download, then verifies rejection, required feedback, a distinct resubmission ID, approval and preservation of both recorded decisions. The smoke uses isolated test storage and the existing test-only unscanned scanner. Production scanner fail-closed behavior has its own targeted backend case. The Windows Job Object runner, heartbeat checks, source and asset snapshot, resume pins and three Gate E checks remain in use.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Evidence
```

The first guarded Evidence run passed all ten exact targeted cases and one live Chromium test with zero failures, errors or skips. This was the third consecutive first-attempt guarded success. All 146 source and asset fingerprints matched. The fingerprinted browser scenario checked uploaded and downloaded bytes, required feedback, rejection, distinct resubmission identity, approval, both retained decisions and archived read-only access. Fixture teardown verified empty staging and removal of the private test directory, and a separate read-only directory inspection confirmed no attachment or storage residue. Initial, intermediate and final Gate E passed at `0020_task_collaboration` with no schema drift and the protocol prepared. The test-only unscanned adapter exercised the upload and download workflow. The dedicated production fail-closed case passed, while operational scanner readiness remains outstanding. No dependencies were added. Broader cross-browser, keyboard and assistive-technology coverage remain outstanding.

## Phase 6.8 project briefing design

    Project identity and current role
    Work briefing [Your work / Project work] [Milestones]
    Review context on request
    Project record [Ownership / leadership / dates]

    Activity [Choose a task] > [Recorded changes for that task]

Use Ink Navy #192A3C and Sheet #FFFFFF for readable records, Drawing Paper #F1F5F8 for separation, Blueprint #214B72 for navigation, Slate #526476 for context and Oxide #9B482F for attributed history. Keep Bahnschrift headings and system body text. A metrics dashboard would imply totals and trends the APIs do not establish. An aggregated timeline would mix independently authorized and paginated records. The briefing instead leads with a short work register and keeps activity explicitly scoped to the selected task. Stack the same reading order on mobile.

### Phase 6.8 project briefing and activity contracts

| Surface | Authorized source | Scope and ordering |
| --- | --- | --- |
| Project record | GET /projects/{project}, GET /projects/{project}/members, linked organization detail when applicable | Current explicit project membership establishes role and leadership presentation. The project response provides creation and archival dates. The roster is current and does not assign historical roles. |
| Work briefing | GET /projects/{project}/tasks | One page of five. Leaders see in-progress work ordered by due date. Students and employees see their own assignments by due date. Mentors and supervisors see the latest created tasks. All views preserve server scope and pagination in the register. Due dates remain calendar dates. |
| Milestone context | GET /projects/{project}/milestones | Loads on disclosure. Because the API returns one ordered collection, the briefing selects up to five unarchived milestones from the returned position order. It does not derive progress. |
| Review context | GET /projects/{project}/review-queue | Loads on disclosure for leaders and mentors only. Up to three oldest authorized pending submissions link to their exact evidence record. Existing review independence is enforced at the decision endpoint. |
| Activity | GET /projects/{project}/tasks and GET /projects/{project}/tasks/{task}/activity | Choose from authorized task pages. The selected history preserves server ordering by newest timestamp and descending ID, with offset paging. Render each response page independently. A fresh offset page can shift if an event is inserted. |
| Associated task | GET /projects/{project}/tasks/{task} | Resolve the label only after authorized history loads. Unavailable resources show a neutral message. |
| Membership history | Existing project membership history route | Separate attributed episodes retain the recorded roles and dates. The UI does not infer role-change actors. |
| Settings | Existing project edit and archive operations | Shows fixed project type, ownership and lifecycle. Member and leadership operations remain in the members register. |

There is no authorized project-wide activity or project audit endpoint. Task activity includes recorded collaboration events. Evidence reviews remain on their exact submission and membership episodes remain in their existing history. The frontend does not combine these sources into a timeline. Unknown historical authors retain their recorded ID. No audit administration, analytics or new backend capability is introduced.

The overview starts one five-row task request after authorization, with the existing project detail and roster checks and one additional organization detail check for linked projects. The workspace directory is independently scoped to the active account. Milestones and pending reviews issue no overview requests until opened. Activity selection issues one history page request and resolves a single authorized task label, with no per-event lookups. Route changes use the existing cancellation and session boundaries. There are no new dependencies.

The guarded Overview scenario selects ten exact backend cases and one live Chromium smoke with the existing Job Object runner, heartbeat validation, fingerprints, resume pins and three Gate E checks.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\frontend\tests\verify-phase62.ps1 -Scenario Overview
```

The first guarded Overview run passed all ten exact targeted cases and one live Chromium smoke with zero failures, errors or skips. All 149 source and asset fingerprints matched. This was the fourth consecutive first-attempt guarded success. The live scenario verified the independent academic leader briefing, task and milestone navigation, an empty review queue, recorded task history and its associated task link, archived read-only access and unavailable-task isolation. Linked-project and corporate authorization coverage came from the selected backend cases. All three Gate E checks passed at `0020_task_collaboration` with no schema drift and the protocol prepared. The Overview smoke did not use attachment storage, and inspection found no storage directory or synthetic attachment residue. The bundle measured 108.51 kB JavaScript and 5.78 kB CSS gzip with no new dependencies. Broader keyboard, cross-browser and assistive-technology verification remains Phase 6.9 scope. Stage 7 dashboards, reporting and notifications remain outside this phase.

## Phase 6.9 accessibility and performance refinement

The review prioritized shared navigation and dialogs because those components serve account, workspace, membership, project, work, collaboration and evidence routes. The project register and attributed trail remain the primary visual structures. At narrow widths, shared toolbars and dialog actions can wrap, and the root type scale respects the browser's font preference. Post-render review moved the route focus ring from the full register to its heading so focus remains visible without outlining the whole page.

The skip link moves DOM focus to the main landmark while preserving the current URL. The shell's native navigation and account disclosures close on Escape and return focus to their summary. The shared mutation dialog sends focus to Keep editing when it asks about an unsaved draft and returns it to Cancel when the user resumes. Existing server-side authorization, session invalidation, scope validation and cancellation remain authoritative. Task, collaboration and evidence permissions continue to use their existing separate contracts.

Production Vite output split the authenticated workspace and project areas out of the sign-in entry. The sign-in request trace loaded one JavaScript asset. The first authenticated project-register visit issued one request each for login, current account, organizations and projects. These counts are from a synthetic Chromium run and characterize that flow only. Initial JavaScript fell from 108.51 kB to 86.93 kB gzip, approximately 20%. Total JavaScript across emitted chunks is 112.05 kB gzip. Initial CSS is 4.82 kB gzip and total CSS is 6.33 kB gzip. Measurements use Vite's emitted gzip sizes and exclude HTML. Cold local Chromium navigation measured JavaScript transfer at 366,823 bytes before and 277,618 bytes after, and CSS at 24,300 and 18,881 bytes. These Resource Timing measurements include response overhead on an uncompressed local server. No package dependencies changed.

The existing guarded Overview selection still covers project access, former membership, linked organization restrictions, milestones, tasks, review queues, archival and the corporate collaboration case. Its browser driver also checks skip navigation and Escape focus recovery. Use the existing verifier with the approved test database environment. Phase 6.9 live evidence must reflect the new snapshot. The prior backend results remain historical evidence for the same unchanged cases.

### Verification coverage and limits

The Chromium layout sweep covered 320, 390, 480, 768, 1024, 1440 and 1920 px in both themes on sign-in and the project register, including a long unbroken project name and an archived record. Screenshot and delayed interaction coverage added the overview, task and milestone registers, work board, activity trail, empty queue, archived state and a rejected milestone change at 390, 768, 1024 and 1440 px. Keyboard automation exercised skip navigation and Escape dismissal with focus recovery. The broader visual rehearsal also used pointer or DOM-driven actions. Chromium's accessibility tree exposed the expected landmarks, heading and register table.

Axe-core 4.10.2 reported zero violations in the sampled Chromium states. Sign-in, project register, overview, milestone creation, activity, unavailable task and archived project were scanned at 390 and 1440 px in both themes. Evidence inspection, rejection and history were scanned at 390 px dark and 1440 px light. The evidence rehearsal also verified downloaded bytes and two distinct submissions with preserved decisions against the synthetic service. Axe ran from a cached copy outside the repository.

A 150-record project register and sign-in reflowed at 390 px with a doubled root text size. The remaining manual coverage includes complete keyboard-only and screen-reader workflows, browser zoom, Firefox and WebKit, and large collections in other feature areas. Synthetic data and automation provide limited contrast, focus and reflow evidence against the applicable WCAG 2.2 AA criteria. They do not establish conformance or production scanner readiness. Broad browser performance traces, layout-shift and main-thread measurements and the final integrated Phase 6.10 pass are outstanding.

The sequential 768 px retest passed in both themes after the parallel harness reached its outer deadline. It used the same assertions and condition waits. The retained Phase 6.8 manifest still matches all 97 backend and test inputs, and offline collection confirmed the ten exact selected tests, including the corporate parameter. The current frontend and build artifacts require a fresh guarded snapshot. Windows PowerShell 5.1 parsed the verifier and preserved both a spaced path and a bracketed pytest case in native arguments.

### Phase 6.9 guarded acceptance

The accepted guarded resume reused ten HTTP passes and completed one live Chromium smoke. Both accepted runs had zero failures, errors, skips, xfails or xpasses. The browser completed in 17.134 seconds with 31 heartbeats and a maximum monitoring gap of 0.114 seconds. Job Object containment was enabled. All 154 source and asset fingerprints matched the manifest with the approved browser-driver replacement. Fresh and final Gate E passed, including database residue checks, at `0020_task_collaboration` without schema drift. The security protocol remains prepared. Overview did not create an evidence attachment store.

The original HTTP parser rejected pytest's optional parenthesized clock duration. A later browser attempt reached the Python subprocess deadline. The driver now bounds DevTools waits, has an internal scenario deadline and explicitly exits after closing browser resources. The accepted live scenario exercises skip navigation and Escape focus restoration. The synthetic rehearsal also exercised delayed feature chunks and API responses. The local suite includes 49 frontend tests. On Windows, run the standalone evidence validator check with `powershell.exe -NoProfile -File frontend/tests/evidence-validator.test.ps1` from the repository root. It covers both summary formats and rejects missing, duplicated, incorrect and non-passing results, truncated logs and altered runner metadata.

Phase 6.10 carries forward representative keyboard-only workflows, browser zoom, Firefox and WebKit where available, actual screen-reader testing where available, broader performance traces and integrated cross-feature acceptance.

## Phase 6.10 integrated acceptance

The authenticated workspace and project views use a route-scoped error boundary around their lazy loading fallback. A failed chunk leaves the authenticated shell available with a generic recovery action. The protected view is cleared on failure. The browser evidence driver distinguishes a file that has yet to appear from other filesystem errors while checking exact download bytes.

The [acceptance matrix](STAGE_6_ACCEPTANCE.md) documents workflow scope, verification results and remaining release blocks. The owner procedure retains the approved database identity checks and existing guarded browser runner.

### Delivered Stage 6 architecture

The accepted frontend covers all ten Stage 6 phases, including account lifecycle, role-aware independent and organization-linked workspaces, collaboration, evidence reviews and archived activity. The register-and-trail design uses shared typography, responsive layout and light and dark theme tokens. Its authenticated feature chunks load by route, with an error boundary preserving the shell after a chunk failure. Backend authorization remains the authority for membership, role, evidence and archived access.

The academic Evidence and corporate Employee-to-Supervisor journeys passed in guarded Chromium, including isolated test storage teardown. The scoped browser verifier retains bounded waits, containment, heartbeat and snapshot checks. The [final acceptance record](STAGE_6_ACCEPTANCE.md) contains the scenario accounting, viewport and keyboard evidence, measured asset and transfer sizes, and deferred Stage 9 work.
