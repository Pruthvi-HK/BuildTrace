# Phase 7.2 dashboard design

The personal screen answers what to work on next. Project reporting shows delivery and review obligations, with assignment-only reporting for students and employees. The organization screen is an administrative register with links to members, divisions and the authorized project register.

First pass

```text
[Scope and date]                  [Operational links]
[Summary]   [Summary]    [Summary]
[Tasks]                      [Reviews]
[Milestones or membership]
```

The repeated summary containers would compete with time-sensitive work and obscure the difference between organization and project scope. A chart on every page would add visual weight even where a simple list is clearer.

Refined pass

```text
My work                         UTC date
Attention register              Task status
  task / reason / date          completion denominator
Reviews and feedback             operational links

Project reporting               Project register
Status distribution             Review queue or assigned work
Task attention                  Milestone register

Organization administration     Organization overview
Membership register             Departments and teams
Authorized project register link
```

Use the existing left-aligned register and trail. Ink Navy #192A3C carries primary text, Blueprint #214B72 identifies actions, Drawing Paper #F1F5F8 and Sheet #FFFFFF separate work from the canvas, Oxide #9B482F marks attention and Slate #526476 supports metadata. Preserve dark counterparts, Bahnschrift headings and Segoe UI body text. Desktop has an attention column and a smaller status column. Narrow screens put attention first. Status uses a simple proportional bar plus exact labels. Pending responses display loading, empty results explain the authorized scope, and failures expose retry without retaining old metrics.

## Implementation decisions

Separate authenticated dashboard routes under `/dashboard` leave project and organization overview routes intact. Personal reporting explicitly spans all authorized workspaces. Cross-project selection uses existing project locks and authorization with an explicit candidate budget. SQL filters tasks before counting and fetches only a fixed attention page. Organization reporting uses the canonical organization lock and membership check and reads organization records only. Project-derived information stays on the explicit-membership register and project dashboards. Reporting endpoints are read-only and do not grant actions.

## API and metric contract

| API | Response | Scope |
| --- | --- | --- |
| `GET /api/v1/dashboard/personal` | UTC as-of date, accessible project count, work metrics, attention, pending-review count and rows, feedback rows | Current account across independent and organization-linked projects. Task counts and attention use current accountable assignments. Review eligibility is checked separately for each project. |
| `GET /api/v1/projects/{project_id}/dashboard` | Project identity, canonical mode and role, archive state, work metrics, attention, review and milestone summaries where allowed | Explicit current project membership. Leader and mentor see project task counts and unarchived milestones. Student and Employee see assignment-scoped task counts. |
| `GET /api/v1/organizations/{organization_id}/dashboard` | Organization identity, lifecycle, viewer role, current active and suspended membership counts, active department and team counts | Current active organization membership, using the same roster and division read boundaries. No private project query or project-derived count. |

Task totals count persisted task rows once, including subtasks as distinct tasks. Unassigned tasks count in leader and mentor project totals. Personal and assignment scopes exclude them. Completion uses completed rows divided by all task rows; a zero denominator is displayed as no tasks. Open work excludes completed rows and archived projects. Overdue is a non-null due date strictly before the UTC database date. Upcoming includes that date through the sixth following day, inclusive. Completed rows, archived projects and missing due dates contribute zero deadline attention. Archived projects retain authorized status counts. Blocked is a persisted status; the attention list separately marks tasks with visible incomplete prerequisites using an existence predicate.

Attention returns at most eight rows, ordered by overdue first, then blocked status or a visible incomplete prerequisite, then approaching dates. Within each bucket due date sorts ascending with undated work last, then task ID. Active milestones are unarchived records ordered by position and ID. Each uses all linked authorized task rows as its task denominator. The list returns at most eight milestones. Pending reviews count unreviewed submissions in writable authorized reviewer scopes, excluding the viewer's own submissions. Feedback shows the viewer's reviewed submissions with recorded feedback, newest first. Review rows link to exact submission detail. Counts and lists convey current state; no history trend is inferred.

Personal scope has a 100-candidate admission budget. It runs through the established ordered project/organization and membership lock path and fails closed above the budget. The project endpoint reuses the canonical locked single-project read. Organization reporting reads under the canonical organization lock. Reads are transaction-scoped at PostgreSQL's configured isolation level; no cross-request snapshot or cache is used. List queries cap returned rows and hold the existing authorization locks until request session cleanup. No database migration or new dependency is introduced. Workload rankings, global activity, watched-work summaries and project aggregation across an organization are outside this implementation.

The frontend uses a separate lazy-loaded feature in the authenticated shell. Account transport and route-scoped cancellation reject obsolete results. The decoder verifies scope identity and project IDs in drill-down rows. Dashboard data stays in component memory. Destination pages reauthorize against their existing contracts.


## Verification

- Production build, TypeScript, ESLint, Ruff, Python compilation and whitespace checks passed. The frontend suite passed 55 tests, including five dashboard regressions. Production assets exclude browser fixtures.
- Four exact dashboard HTTP cases passed without failures, errors or skips on guarded PostgreSQL. The run verified 106 snapshot entries. Cases cover academic and corporate scopes, deadline boundaries, unassigned-scope exclusion, archived attention, organization administrator isolation, suspension, bounded order and stale membership.
- One separate real-backend Chromium journey passed without failures, errors or skips in 9.960 seconds under Windows Job Object containment. The runner recorded 18 heartbeats and a 0.120-second maximum monitoring gap. The accepted browser run matched its 171-entry source and asset manifest before the limit-recovery copy change. The live check exercised corporate Employee and academic Project Leader views, authorized old records, direct-route denial for an organization administrator, and an empty personal scope for that administrator.
- Final guarded checks confirmed Alembic head `0021_reporting_notifications`, no schema drift, prepared protocol state, zero competing sessions or prepared transactions, and no unexpected database residue. The browser scenario does not create attachment storage fixtures.
- The complete browser driver also passed with delayed synthetic responses. The mock added 180 ms per API request and 270 ms per dashboard chunk response. It ran desktop and mobile navigation, archived and denied routes and exact counts. Those mock results measure application behavior; PostgreSQL and FastAPI results above establish actual authorization.
- Chromium screenshots covered all three scopes in light and dark at 390, 768, 1024 and 1440 px, with page-width checks at 320, 390, 480, 768, 1024, 1440 and 1920 px. Review moved the wide focus outline onto the heading and put membership and division summaries side by side on tablets. Automated axe samples at 390 and 1440 px reported no violations after theme transitions settled. Synthetic sign-in used browser keyboard events. Screen-reader interaction, independent browser engines and browser zoom were not verified here.
- The latest local delayed Chromium sample took 320 ms from the start of keyboard sign-in to the personal dashboard heading. The trace recorded one request per dashboard scope and the initial login, identity and organization directory requests. This is a single local sample, not a latency distribution or database benchmark.
- Vite gzip output in kB, Stage 6 baseline to Phase 7.2: initial JS 87.09 to 88.04, total JS 112.21 to 115.36, initial CSS 4.82 to 4.82 and total CSS 6.33 to 7.14. The lazy dashboard chunk contributes 2.16 kB JS and 0.81 kB CSS. No new dependency was added.

The guarded verifier supports the opt-in dashboard browser case with `tests/verify-stage71.ps1 -Step Browser` after a production build. Use the already approved guarded environment and pinned tools. The backend `-Step Verify -Node` selector keeps HTTP evidence independent of the browser. No owner rerun is required for the passing evidence above.


## Final acceptance closure

Project reporting locks the project, its organization when present, the account and the current membership before aggregating. Personal reporting takes project locks in stable order, then locks applicable organizations, the account and current memberships before calculating totals. Organization reporting locks the organization and rechecks membership and account eligibility. Authorization is held through response construction and released with the request session. A response authorized before a change may complete. A request waiting behind a write must use the committed role and lifecycle state.

The personal candidate cap is 100. The candidate query orders IDs and fetches at most 101. An over-cap response returns a generic conflict without metrics, candidate identities or a partial total. The personal dashboard presents a link to the project register as a per-project recovery path. This specific conflict state passed a focused Chromium check with the rebuilt assets. The successful dashboard scenario and its original source and asset evidence remain on the accepted pre-closure snapshot.

The prior 320 ms measurement remains a single delayed local sample. One reporting request per scope was observed in that rehearsal. Scaling past the personal cap and production-scale performance evaluation remain Stage 9 work. Actual dashboard zoom carries into Phase 7.6. Firefox, WebKit and interactive screen-reader coverage remain outstanding. Keyboard coverage includes browser-generated sign-in input. WCAG conformance and production readiness remain unestablished.

The focused closure retained three passing outcomes from the first guarded batch (project membership removal, mentor demotion and organization offboarding). In each case PostgreSQL confirmed that the endpoint was blocked behind the uncommitted lifecycle write, and the response used the committed authorization state. The first boundary fixture violated the existing active-leader constraint. The corrected boundary case and the additional personal-dashboard removal race passed in the second guarded batch. Across the original and closure checks, nine distinct HTTP cases passed. The original live Chromium scenario was retained, with a separate synthetic Chromium check for the new limit-recovery copy.

Read-only PostgreSQL EXPLAIN used a synthetic fixture with 100 candidate projects, one linked organization and a small task population. An execution listener captured SELECT counts and explained the actual aggregate and limited queries with the request's parameters. The personal candidate plan used a Limit, a membership join and index scans with a sequential scan on a small input. The project and personal task aggregates used index scans and avoided multiplying task rows by counting tasks directly. Dependency attention used an existence predicate and an outer Limit. Organization plans used index scans and index-only scans for scoped membership and division counts without accessing project data. The observed SELECT counts were 625 personal, 28 project and 14 organization, including authorization and capability reads. The personal path has per-project authorization overhead near the cap; these estimates are not timing or production-load results. The final guarded postflight confirmed the existing migration head, prepared protocol, empty notification tables and no unexpected residue, competing sessions or prepared transactions.
