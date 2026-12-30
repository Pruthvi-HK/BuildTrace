# Stage 8.5 GitHub workspace

Baseline 6e1a5f3b48b26d0a253034296a4b54d5f9070b87 and migration 0030_github_development. [Baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52710258453)

## Design

Pass one explored a set of repository cards followed by activity and summary metrics. Project Leaders and Project Managers would first have to read the card inventory before reaching imported work. It also suggested project-wide totals even though the backend exposes connection-scoped, authorized pages.

Pass two puts the project heading and Development route first. A compact connection register sits beside the selected repository and its activity. The Oxide rule separates project context from development work. Activity rows align resource identity with provenance and time. At tablet and mobile widths the selector stacks above the register, while rows reflow to one column where needed.

    Desktop                          Narrow
    Project / Development            Project / Development
    [Connect repository]             [Connect repository]
    Connections | Repository         Connections
                | Filters            Repository / Filters
                | Activity           Activity

Ink Navy, Blueprint, Drawing Paper, Sheet, Oxide and Slate use the shared light and dark tokens. Bahnschrift remains the heading family, with Segoe UI or system type for body text. Task detail opens GitHub links as a disclosure. Personal verification lives in Account settings. Only entry points share the main bundle. Workspace views load on demand.

## Authorization continuity

The main window retains its existing in-memory session. It opens a blank window from the user's action, prepares a random PKCE verifier and then submits the challenge to the existing repository or account endpoint. The authorization destination must be GitHub's exact HTTPS authorize path and its redirect must match the current BuildTrace origin and /github/callback. The callback reads only expected query fields and removes the query and fragment with replaceState before posting its reply. The opener checks origin, window identity and attempt state, then removes the listener before performing the authenticated server POST. Timeout, cancellation, route changes and logout clear or abort pending work. Bearer credentials never pass through the popup. The application HTML declares no-referrer.

Configure the backend and GitHub App with the exact HTTPS frontend origin and /github/callback. Callback request URLs should be excluded from deployment access logs because GitHub initially supplies the code in the URL. Live GitHub popup behavior remains subject to deployment and App interoperability testing.

## Interface contracts

Development belongs to the existing project routes. Leaders can discover and select repositories, accept project sharing, request imports, check status and disconnect with confirmation. Metadata and activity require the backend's current consent-actor validation. Local connection history retains availability and timestamps. Other authorized task viewers receive only the local link history allowed by Phase 8.4.

The development register applies kind, provenance, contributor ID, requester mapping, snapshot state and UTC date filters on the server. Observed GitHub pushes use the branch filter in the observed-events view. Task detail filters the same register by exact task when viewing linked records. Only the current scoped page is shown. The number of distinct resources is labeled for that page. Project-wide aggregate reports and development exports require separate authorized report contracts. Connection history carries local consent timestamps. Job status is available for the requested job in the current view. The API has no latest-job discovery endpoint, so the UI does not infer freshness. Refresh is explicit and there is no background polling.

Account verification displays the authoritative provider ID and verification state. A narrowly scoped backend response adds the authenticated account owner's observed login where available. Earlier responses can still display the provider ID. The development register can show a login when the authoritative contributor projection provides it. GitHub links and mappings leave task status and review decisions unchanged.

Historical coverage is commits reachable from the observed default branch and current PR, issue and review snapshots, with 500 page steps of at most 25 rows. Push payload coverage retains up to 64 listed commits. The UI labels snapshot state and distinguishes webhook observations from historical imports.

## Rendered and guarded verification

The production build passed all 69 frontend tests, ESLint, TypeScript and fixture exclusion. No dependencies or migrations were added. Stage 6 and Stage 7 acceptance records remain retained.

The guarded Chrome workflow used PostgreSQL, the synthetic provider, 40 ms browser network latency and an intercepted GitHub redirect in an actual popup. It verified consent, synchronization, filtering, task linking, identity verification, disconnection, restricted Student history and corporate Project Manager terminology. It checked persisted links, identity and disconnection, along with unchanged task status and assignment. Reflow passed at 320, 390, 768, 1024, 1440 and 1920 px in both themes. Sampled axe checks found zero violations at 390 and 1440 px. Keyboard input exercised authorization initiation and Escape dismissal. Separate guarded Edge verification used the browser zoom API at 200 percent and confirmed 720 CSS pixels at a 1440-pixel viewport. Both browser cases matched 244 fingerprints. Screenshots at 390, 768 and 1440 px in light and dark, plus the zoom screenshot, are retained in the external evidence. Visual review moved the connection controls out of the full-width register area and confirmed clear stacking, readable filters and visible provenance.

The browser recorded one cold sign-in script and no GitHub API requests before authentication. Selecting a repository requested its metadata once. Applying filters issued one request. Opening link history, linking a resource and refreshing local history issued three task-link requests. Synchronization status uses an explicit refresh. Vite measured 90.89 kB initial and 130.18 kB total JavaScript gzip, with 7.73 kB in the lazy GitHub chunk. Initial and total CSS were 4.82 and 9.13 kB gzip. The initial JavaScript increase from the Stage 7 baseline is 0.54 kB and includes route integration and the callback bootstrap.

Live GitHub interoperability, independent browser engines, interactive assistive technology, production latency and project-wide GitHub reporting remain outside this evidence. The reports screen continues using the existing authorized Stage 7 contracts. Phase 8.6 must verify cross-feature workflows, including project and account switching with delayed provider responses. Sampled accessibility results do not establish WCAG conformance.

Guarded postflight retained 0030_github_development with prepared security state and no drift, competing sessions, prepared transactions or unexpected data.

Two focused PostgreSQL identity regressions passed on the observed-login response change. Their 163-entry snapshot matched. The Chrome, Edge and identity runs used Job Object containment and ended with zero pytest and wrapper exits. Earlier rehearsal failures exposed form buttons that did not submit, a popup interception race and fixture assertions reading detached ORM objects. The final evidence covers those corrections.
