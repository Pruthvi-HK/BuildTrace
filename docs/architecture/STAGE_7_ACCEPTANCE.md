# Stage 7 integrated acceptance

The acceptance baseline is `8144b36b497072e74a896f0a60944217c1866907` at guarded head `0026_deadline_reminders`. [Phase 7.5 baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52345364869)

## Coverage and evidence

| Requirement | Implementation and acceptance basis |
| --- | --- |
| Role-aware personal, project and organization dashboards | The existing dashboard endpoints and scoped task metric service. Phase 7.2 evidence covers separate scopes, assignment-based counts, archive behavior and committed revocation. The integrated runs compare the current persisted task to the progress report after completion, reopening and a changed deadline. |
| Notification catalogue and exact destinations | Assignment, project and organization membership and role changes, evidence and decisions, mentions, watched task status and milestone completion. The retained catalogue and assignment scenarios cover producer, attribution, retry and destination contracts. The integrated runs use ordinary project operations, test exact affected records and verify owned read state. |
| Reminder and escalation processing | Explicit PostgreSQL evaluation and the bounded durable worker. Upcoming windows cover the due date and three preceding UTC days. Overdue notices apply on days 1–6 late, escalating from day 7 to authorized project leadership and review roles. Integrated runs verify deduplication, suppression and the effect of a changed deadline. |
| Report previews and exports | Personal assigned work, organizational directory metrics and ten project reports share existing authorization. The 500-row ceiling, safe CSV cells, typed Excel and paginated PDF, post-render authorization recheck and download cleanup retain independent Phase 7.5 verification. Integrated runs compare filtered CSV records with the preview and open the corresponding workbook and PDF. |
| Account, membership and tenant isolation | Existing locked authorization, exact episodes and tenant generations. The integrated corporate administrator can read their organization directory while project dashboards, reports, exports and project notifications remain unavailable. New checks cover role change, removal and rejoining, archive and cross-feature notification read denial. |

Organization membership in the corporate fixture is established through invitation issue and acceptance. Project access requires a separate explicit enrolment. Project Manager, Supervisor and Employee are presentation labels for the same canonical roles used by Project Leader, Faculty Mentor and Student. The fixtures assert the exported membership labels and account permissions separately.

Emergency holds, account deactivation, suspension, offboarding, retry and contention coverage remains in accepted prior regressions. The new scenarios focus on interactions among the accepted endpoints. They use temporary isolated evidence storage and ordinary submission and review operations. Evidence approval alone leaves the task incomplete.

## Retained verification

- Phase 7.1 retains its 17 exact focused outcomes across the original and recovery batches.
- Phase 7.2 retains four scoped HTTP cases, one guarded browser and the five-case dashboard closure selection for authorization races, admission limits and query plans.
- Phase 7.3 retains the 17 assignment cases, six milestone-source cases, 14 catalogue cases, two live browser scenarios and seven-case final corrective selection. These are recorded batch counts with overlap. [Notification acceptance](STAGE_7_NOTIFICATIONS.md)
- Phase 7.4 retains 13 distinct PostgreSQL cases over 14 successful executions and one guarded Chromium case. The HTTP batches matched 127, 128, 129 and 130 manifest entries. The browser matched 199 with 48 heartbeats and a 0.144-second runner monitoring gap. Guarded postflight documented clean residue checks and prepared state at `0026_deadline_reminders`. [Phase 7.4 exact commit CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52339531760)
- Phase 7.5 retains six format checks, four guarded cases, one live browser, and approved 136-entry HTTP and 210-entry browser manifests. [Reporting acceptance](STAGE_7_REPORTING.md)

## Operational bounds and performance

Use the existing explicit scheduler and worker commands from the [reminder procedure](STAGE_7_REMINDERS.md). The scheduler defaults to 20 candidates per resource class. Existing uniqueness and bounded claim/resumption behavior are covered in the [notification procedure](STAGE_7_NOTIFICATIONS.md). Production scheduling and external delivery remain separate deployments.

| Local fixture measurement | Recorded result |
| --- | --- |
| Personal, project and organization dashboard SELECTs | 625 at 100 personal candidates, 28 project and 14 organization |
| Inbox and unread counter | Four SELECTs each |
| Reminder evaluation and worker | One advisory-lock SELECT and two bounded INSERT SELECTs. Five-job worker sample used 82 SELECTs. |
| Report preview and export | 18 SELECTs and 93 ms for preview. 31 SELECTs per export, including final reauthorization. |
| 500-row export timing and size | CSV 163 ms and 33,933 bytes. XLSX 207 ms and 15,641 bytes. PDF 1,271 ms and 69,339 bytes. |

Personal authorization currently uses per-project locking near its 100-candidate admission limit. Set-based optimization, larger datasets and production throughput remain Stage 9 work. PDF uses the bundled font's glyph coverage. The report renderer accepts text and typed values. The retained dependency review records the Pillow ImageMath advisory and the fixed test-only PDF parser.

Stage 6 shipped 87.09 kB initial and 112.21 kB total JavaScript gzip, and 4.82 kB initial and 6.33 kB total CSS gzip. The final Stage 7 production build measures 90.35 and 121.47 kB JavaScript, plus 4.82 and 8.21 kB CSS. The lazy dashboard, notification and report chunks are 2.23, 1.53 and 2.19 kB JavaScript and 0.81, 0.59 and 0.48 kB CSS respectively. Figures use Vite's per-chunk gzip output.

## Interface review

The first review used the existing left-aligned dashboard, notification register and report sheet. The second traced the actual handoff from role and task totals to the report preview, an owned inbox notice and its detail route. The surfaces share Ink Navy `#192A3C`, Blueprint `#214B72`, Drawing Paper `#F1F5F8`, Sheet `#FFFFFF`, Oxide `#9B482F` and Slate `#526476`. Existing Segoe UI and Bahnschrift roles, keyboard focus and dark theme tokens remain the basis of the layout. The surface contents retain their own useful hierarchy, with the dashboard for awareness, the notification register for actionable records and the report sheet for auditable data.

The zoom and keyboard walkthrough identified a sheet-wide report focus ring and an oversized first column on numeric summaries. The correction keeps the focus ring on the report heading and gives summary tables intrinsic column widths. The wide title column remains available in detailed registers. At 320 px the table provides its own keyboard-focusable scroll region. At 200% zoom the seven-column project summary fits the sampled Edge viewport.

## Phase 7.6 executed evidence

- **Guarded PostgreSQL:** Both exact `test_stage7_integrated_authorization` parameterizations passed, with zero failures, errors or skips, 137 input fingerprints, 124 heartbeats and a 0.130-second maximum monitoring gap. The verified original snapshot remains retained. Its two harness files later gained the fixed combined-browser selection, and its application and HTTP test inputs remain equivalent for those checks.
- **Guarded Chromium:** Both exact `test_stage7_integrated_browser` parameterizations passed against real persisted fixtures on the final assets, with zero failures, errors or skips. The 212-entry manifest matched, the runner recorded 86 heartbeats and a 0.126-second maximum monitoring gap, and both process exit codes were zero. Both guarded batches used Windows Job Object containment. The two earlier live passes predate the report layout correction and are retained separately. Only the affected browser cases were repeated.
- **Rendered acceptance:** Delayed synthetic Chromium-family journeys passed in both project modes, at 320, 768 and 1920 px in both themes. Both guarded journeys exercised 390 and 1440 px in both themes. Sampled axe checks reported zero violations for the dashboard, report and inbox at stable 320 px dark states in each synthetic mode. The synthetic corporate journey used the Edge browser zoom API to set actual 200% zoom on all three surfaces, producing a 720 CSS-pixel viewport at 1440 physical pixels. Keyboard input covered sign-in, navigation, notice read and precise task activation. Reduced-motion preference was emulated and verified. Screenshots were inspected from the browser runs.
- **Session and scope:** The delayed transport regression proves that previous project and account responses cannot publish after abort or account replacement. A separate synthetic Chromium-family test held an obsolete report response through a workspace and project switch, then released it after the new project report loaded and verified no old records returned. Real browser sign-out and an outsider login showed no private dashboard, report or notification residue. Protected chunks remained idle before sign-in and each loaded at its authenticated destination.
- **Static and frontend:** All 64 frontend cases passed, along with ESLint, TypeScript, Vite production build, fixture exclusion, Ruff, Python compilation, PowerShell 5.1 parsing and Git whitespace checks. The production build transformed 78 modules. The lockfile and dependencies are unchanged from the accepted Phase 7.5 review.
- **Postflight:** Guarded PostgreSQL remains at `0026_deadline_reminders` with prepared security protocol and no schema drift, competing sessions, prepared transactions or unexpected schemas or records. Notification events, jobs, recipients and milestone history returned to zero. The integrated journeys removed their isolated evidence-storage directories. Phase 7.5's retained live run independently verifies browser download cleanup. The integrated export checks used memory-backed file data. No application migration was needed.

The fixed browser selection runs with `& .\tests\verify-stage71.ps1 -Step Stage7Browser` after a production build in the approved guarded environment. The HTTP and Chromium evidence records remain separate. Independent rendering engines, interactive screen readers and full WCAG conformance remain unverified. The final delivery report identifies the exact commit and its GitHub Actions run. This acceptance record is tracked in that delivery commit.
