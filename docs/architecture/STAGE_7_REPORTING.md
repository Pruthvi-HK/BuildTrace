# Stage 7 Phase 7.5 reporting and professional exports

Baseline `4c2d98cfc5236aba5c0cf218a11063067e4e58c4` passed both CI jobs. The guarded database started at `0026_deadline_reminders`. [Baseline GitHub Actions run](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52339531760)

## Scope and catalogue

| Workspace | Report contents | Permission boundary |
| --- | --- | --- |
| Project | Progress, milestones, task register, accountable workload, deadlines, blocked tasks, evidence, reviews, membership episodes and attributed task activity | Explicit current project membership and applicable organization eligibility. Contributors see assigned tasks and their own historical submissions. Membership history reports require project leadership or mentor access. |
| Personal | Counts for the current user's assigned tasks across authorized projects | Existing dashboard candidate budget of 100. The aggregate uses assignment scope on every project. |
| Organization | Organization state, active and suspended member counts, active departments and teams | Current organization membership. This summary uses administrative directory records only. Project details require a separate authorized project report. |

Reports reuse persisted status and the dashboard deadline predicates. Upcoming means today through six days from today in UTC. Overdue means a due date before today. These categories exclude completed tasks and archived project deadline attention. Missing due dates are excluded unless explicitly requested. Milestone totals count persisted associated tasks in the viewer's scope and distinguish archived milestones. Pending review means a submission without an immutable final review. Reports do not calculate completion from evidence or checklists. Activity includes task title, event type, actor identifier and recorded timestamp. Evidence metadata, review decisions and membership periods are exported without attachment bytes, storage locations, member emails or raw audit payloads.

Task filters include milestone, accountable assignee, status and priority where applicable. Date ranges include both UTC calendar endpoints and span at most 367 calendar days. Task and deadline ranges use the due date. Evidence and review ranges use submission time. Membership and activity ranges use episode start and event time respectively. Unsupported combinations fail validation. Nullable spreadsheet cells are blank and the preview shows an em dash. Stable ordering uses the applicable date or position plus a UUID tie-breaker. Preview page changes query live authorized data and concurrent ordinary edits can change subsequent pages.

## Document generation and access

The frontend uses one applied filter set for preview and export. Preview pages contain 25 rows; the API allows up to 50 and an offset up to 10,000. Export queries at most 501 rows, rejects overflow and never truncates a successful result. The API has a 5 MiB generated-file limit, two concurrent exports per process and an eight-second cooperative rendering budget. Database operations retain existing lock and statement deadlines. The personal aggregate uses the existing bounded project authorization path.

The route materializes an authorized snapshot using the existing account, project, membership and tenant locks. It releases database locks before rendering and revalidates the exact authorization binding before returning the bytes. Authorization leases do not extend the lifetime of previously downloaded documents. Exports run entirely in memory and return attachment responses with fixed filenames and private no-store headers. Browser downloads use the authenticated client, a buffered byte bound, session abort propagation and temporary object URL cleanup. No download URL or export file is published. A disconnect can abandon the response while the bounded synchronous renderer finishes.

Export outcomes go to the application event logger with UTC time, actor ID, scope ID, category, format and outcome. Log collection and retention remain deployment responsibilities. No security-specific audit records are repurposed and no database migration is required.

- CSV uses UTF-8 with BOM, RFC-style escaping and formula-prefix handling across whitespace, controls and compatibility characters.
- XLSX uses XlsxWriter. User-controlled text is written as strings, with formulas and hyperlink detection disabled. The details sheet shows reporting scope, generation date and filters. The records sheet has frozen headings, filters and native date and numeric cells.
- PDF uses ReportLab, with local embedded Bitstream Vera, landscape tables, repeated headings and page numbers. All content is escaped into plain text. Rendering never consumes uploaded images or fetches external resources. PDF glyph coverage follows the embedded font. CSV and Excel preserve full Unicode strings.

The dependency review covered the resolved package metadata and public advisories. The dev-only pypdf parser was moved past the published CMap memory advisory. Pillow remains a transitive ReportLab dependency. Its ImageMath advisory does not apply to this text-only path, which accepts no image expressions or files. Deployment maintenance should track the eventual fixed dependency release.

## Design

First pass placed report selection in a second navigation rail. The second pass moved it into one filter row above the preview so desktop and mobile follow the same reading order and the application retains a single navigation rail. Ink Navy `#192A3C`, Blueprint `#214B72`, Drawing Paper `#F1F5F8`, Sheet `#FFFFFF`, Oxide `#9B482F` and Slate `#526476` guide the register and documents. The browser uses the existing Segoe UI and Bahnschrift roles and shared dark tokens. The report heading owns the export controls and the table owns horizontal scrolling. PDFs use weighted columns for long identifiers and work titles.

```text
Project reports  |  authorized project
[Report] [Applicable filters] [Apply filters]
Task register                 [CSV] [XLSX] [PDF]
[Preview table]
[Previous] [Next]
```

## Verification and bounded performance

Six deterministic file-format cases passed with independent readers, including malicious CSV prefixes, native spreadsheet cells, a multipage PDF, repeated headings and extracted accented text. Visual review rendered the first and last pages of an eight-page PDF. The workbook inspection checked its two worksheets, column widths, heading styling, freeze pane and filter range. The delayed Chromium rehearsal verified actual keyboard sign-in and report selection, downloading all three formats, and denied-access rendering. Desktop, tablet and mobile captures covered 1440, 768 and 390 px in light and dark themes. The mobile check uses the content viewport, which excludes the browser scrollbar. The initial live run exposed overflow after authorized assignee options loaded. Filter controls now have a bounded width, and the rehearsal waits for the populated controls and exercises a long assignee label.

Four focused PostgreSQL cases passed. These covered assignment scope, organization administrator exclusion from private projects, scope summaries, exact episode revalidation after a committed demotion during rendering, stable pagination and the 500/501 row boundary. The initial final-batch collection was interrupted by a local parser installation failure. The fixed parser was installed and the exact selection was executed successfully. Earlier unrelated Phase 7 evidence was retained.

The 500-row local sample measured 93 ms and 18 SELECTs for the task preview, with a PostgreSQL Limit node. Downloads used 31 SELECTs each, including the post-render authorization check. End-to-end timings and payload sizes were CSV 163 ms and 33,933 bytes, XLSX 207 ms and 15,641 bytes, and PDF 1,271 ms and 69,339 bytes. The format layer ran no database queries. These are bounded local fixture measurements, and production throughput remains unverified.

The frontend suite passed 63 tests, with ESLint, TypeScript and production build checks passing. The build transformed 78 modules. Gzip measurements were 90.36 kB initial and 121.46 kB total JavaScript, and 4.82 kB initial and 8.12 kB total CSS, summing Vite-reported chunk sizes. The lazy report chunk was 2.17 kB JavaScript and 0.39 kB CSS. No frontend dependencies were added.

The locked parser is pypdf 7.4.2. The public dependency check reported no advisory for that release. [pypdf CMap advisory](https://github.com/advisories/GHSA-vxwm-8m4v-3m2w) · [Pillow ImageMath advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)

Runtime libraries are XlsxWriter 3.3.7 under BSD-2-Clause and ReportLab 4.5.1 under BSD. The embedded Vera font is shipped with ReportLab. Openpyxl 3.1.5 under MIT and pypdf 7.4.2 under BSD-3-Clause are development-only parsers. PDFium was installed outside the repository for visual inspection and is excluded from the application lockfile.

The final guarded Chromium case passed with 210 matching fingerprints, 44 heartbeats, Windows Job Object containment, a 0.137-second maximum runner monitoring gap and test and runner exit codes of zero. The browser downloaded each format from persisted task data. Independent readers verified the recorded task and date and the isolated download directory was removed. The outsider account received no report records or export actions. The four-case PostgreSQL snapshot matched 136 fingerprints. Guarded postflight found no schema drift, no competing sessions or prepared transactions and no unexpected residue. Alembic remains at `0026_deadline_reminders` and the security protocol remains prepared.
