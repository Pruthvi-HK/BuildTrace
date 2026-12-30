# Stage 8 integrated acceptance

Baseline `835c78e3171f2599e87ca21000c0a471e143017c`. [Phase 8.5 CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52716037358)

## Coverage

| Requirement | Implementation and evidence |
| --- | --- |
| Optional project-scoped GitHub App and verified repository consent | Disabled by default. Phase 8.1 establishes project-bound connection history and Phase 8.2 verifies user and installation access before recording consent. |
| Historical synchronization and provenance | Phase 8.2 covers reachable default-branch commits and bounded pull request, issue and review snapshots. Phase 8.3 covers overlap and rejects older versioned snapshot updates. |
| Signed, durable webhook processing | Phase 8.3 covers exact-byte verification, deduplication, bounded receipt-time targets, fenced claims, rollback, retry and lifecycle revocation. |
| Task linkage and independent workflow | Phase 8.4 covers stable resource keys, attributed link history, duplicate prevention, concurrent changes and private metadata suppression. |
| Contributor ownership | A separate account-owner flow verifies stable provider identity. Existing callback tests cover requester binding, expiry, conflict and revocation. Mapping cannot grant BuildTrace authority. |
| Frontend and reporting | Phase 8.5 covers lazy routes, callback cleanup, task links and authorized page-scoped counts. Specification section 14 requires activity timeline integration. Project-wide totals and development document exports are deferred enhancements. |

Phase 8.6 checks the interaction of these capabilities through persisted academic and corporate cases. Earlier security, worker failure and populated migration tests remain applicable to unchanged production code.

## Privacy and lifecycle

Restricted private repository details require the current authorized consent actor and a current provider check. Task viewers can see permitted local link history with repository metadata withheld. Organization administration grants access to the authorized directory under its existing rules. Repository disconnection preserves history and suppresses provider metadata. Exact membership and organization bindings prevent a new episode from reviving stale consent.

## Operations and Stage 9

Use the [GitHub App setup and historical synchronization procedure](STAGE_8_SYNCHRONIZATION.md) for read permissions, the exact HTTPS callback and backend credential provisioning. Use the [webhook runbook](STAGE_8_WEBHOOKS.md) for the supported subscriptions, secret requirements, body-preserving ingress, bounded worker command and safe redelivery. Monitor terminal failures, pending leases, rate-limit backoff, webhook delivery gaps and provider access failures before deployment. Idle connections have no guaranteed wall-clock revocation detection. Live GitHub interoperability and production operation remain unverified.

Fixture SQL counts retained from earlier phases were 38 for a rate-limited history page, 7 for webhook acceptance, 6 for redelivery, 86 for two-target webhook processing, 112 for link creation, 101 for linked activity, 69 for the development register and 18 for identity verification. Authorization-related SQL, fan-out, provider throughput, rate limits, worker coordination, revocation latency, capacity and personal dashboard scaling near 100 projects remain Stage 9 work.

Production build gzip sizes are 90.89 kB initial JavaScript, 130.18 kB total JavaScript, 7.73 kB GitHub lazy JavaScript, 4.82 kB initial CSS and 9.13 kB total CSS. The current build and all 69 frontend tests passed. The retained Phase 8.5 rendered evidence covers six widths in both themes, two axe samples and actual 200% Edge zoom. Independent engines and interactive assistive technology remain unverified.


## Integrated verification and findings

The guarded API cases use distinct Project Leader, Faculty Mentor and Student accounts and distinct Project Manager, Supervisor and Employee accounts. The corporate case includes an organization administrator outside the private project. The directory remains available to that administrator while private GitHub endpoints return 404. Task viewers see attributed local link history and receive 403 for restricted provider endpoints. The mentor or supervisor loses task history access on removal and receives only redacted local history after rejoining.

The same persisted connections are used for historical synchronization and duplicate signed deliveries of pull request, issue and review events. Four distinct imported identities and three observations remain. Account-owner verification uses the GitHub user endpoint. The fixtures check persisted task status, assignment and milestone status and check that no BuildTrace evidence or review records are created by GitHub processing. Existing Stage 6 and Stage 7 journeys cover real submission, review and export operations.

Both guarded Chromium journeys use the real BuildTrace sign-in flow and callback client with intercepted synthetic provider navigation. They cover discovery, consent, synchronization, an actual signed push and durable processing, separate import and observation views, task link creation and removal, personal identity verification, disconnection and safe local link history. The view shows distinct resources on the current page. Browser review inspected narrow dark and wide light renders. On mobile the controls wrap and the rows stack in reading order. On desktop visible connection context stays beside the register. No material layout defect was observed in those samples. Sampled axe checks in each journey returned zero violations at 390 and 1440 px. Keyboard interaction covered opening the authorization flow and Escape dismissal of the disconnect confirmation. The original role, lifecycle, callback, migration and worker regression evidence remains complementary to these selected journeys.

Retained evidence comprises the five Phase 8.1 guarded cases, eleven Phase 8.2 guarded and twelve provider cases, seven Phase 8.3 guarded and five receiver or projection cases, nine Phase 8.4 guarded cases and two Phase 8.5 guarded identity executions and two Chromium journeys. These are per-phase counts with overlapping backend IDs. Earlier setup and CI are linked from each phase record.

No production source, schema or dependency changes are part of this acceptance work. Stage 9 also owns operational monitoring, a real-provider validation environment, callback query logging controls and production security readiness. Interactive screen readers, independent browser engines and real-provider interoperability remain unverified.

## Findings and delivery gates

- Security and correctness review covered the current consent boundary, provider traffic outside database locks, signed raw-byte validation, minimized webhook persistence and exact task link scoping. The new API cases reproduced the expected private-data exclusions.
- The delayed-switch rehearsal exposed a test harness assumption about resuming requests. React had already canceled the obsolete request. The corporate browser check now asserts the cancellation event explicitly.
- No missing project-wide totals or download requirement was identified in specification section 14. Those are future enhancements.
- Live provider validation, monitoring, deployment configuration and capacity testing are operational gates for future work.
- The delivery workflow verifies both configured CI jobs against the exact pushed acceptance revision. The repository records the commit by the acceptance commit message and GitHub records the run against that SHA.

| New guarded evidence | Passed | Fingerprints | Heartbeats | Maximum runner monitoring gap |
| --- | ---: | ---: | ---: | ---: |
| Academic Chromium | 1 | 244 | 52 | 0.112 s |
| Corporate Chromium with delayed workspace switch | 1 | 245 | 64 | 0.123 s |
| Academic and corporate API | 2 | 164 | 45 | 0.112 s |

All three accepted executions used Windows Job Object containment and recorded pytest and runner exits 0/0. There were zero failures, errors or skips in those batches. The corporate rehearsal and focused rerun count as one distinct browser case. Chromium canceled a deliberately held private repository response on switching to an independent project. The destination showed its own empty connection state. The authorization flow and protected API session tests provide additional retained callback and logout coverage. Popup cancellation during every possible lifecycle change was outside the fresh browser sample.

Guarded postflight confirmed revision 0030_github_development, no schema drift, prepared security protocol, zero competing sessions and prepared transactions, and no residue in the guarded GitHub tables, including jobs and delivery targets. The guarded commands were scoped to the dedicated test database. The development database was outside the verification scope.

Retained evidence directories under Windows TEMP are:

- Academic browser: BuildTrace-Stage71-0c4d1cd412024fd4af1a9bc50b0cffb7
- Corporate browser: BuildTrace-Stage71-603284cdea234e0a8024ce5a79b83bea
- API: BuildTrace-Stage71-a0fc642706f941d29c80cffdbc123843

Browser screenshot paths are listed in the focused logs. ESLint, TypeScript, Vite production build, fixture exclusion, Ruff, Python compilation, PowerShell parsing, Node syntax and whitespace checks passed.
