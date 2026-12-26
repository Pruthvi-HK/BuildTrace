# BuildTrace frontend

## Phase 6.1

The production entry point has a signed-out shell. Authentication and account workflows enter in Phase 6.2. The development preview is available at `/?preview=workspace` and shows representative workspaces, filtering, project detail, and the component library. Vite removes the preview import in production builds. Preview records are isolated from backend clients and do not represent operational projects.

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
