# Stage 9.7A technical acceptance

Phase 9.6 remains the accepted deployment boundary. This record tracks verification for the final remediation candidate and does not authorize infrastructure provisioning or security activation.

| Area | Accepted evidence | Remaining gate |
| --- | --- | --- |
| Linux deployment | Candidate isolated HTTPS passed host and routing boundaries, restricted identities, evidence upload and review, authorized downloads across API replacement and DB interruption, CSV/XLSX/PDF, supervised worker, scanner failure and recovery, and 36 dashboard requests over three principals in 7.38 seconds. The post-audit frontend rebuild preserved the tested runtime manifest. | Real ingress, scanner, mail, sustained capacity, off-host encrypted backups and independent recovery acceptance |
| Chromium | Candidate production ingress sign-in render at 390, 768 and 1,440 px. Stage 6–8 interaction journeys retained | Broader interaction coverage where required by the production browser matrix |
| Firefox 146.0.1 | Real engine through candidate staging HTTPS at 390 × 844, dark preference | Broader native platform and interaction matrix |
| WebKit 26.0 | Real engine through candidate staging HTTPS at 1,440 × 900, light preference | Native Safari and broader interaction matrix |
| Accessibility | Independent engine samples covered skip navigation, labelled fields, keyboard focus order, reduced-motion preference and basic horizontal reflow. Previous sampled axe checks and real 200% Edge zoom are retained with unchanged frontend assets. | Interactive assistive technology, candidate-specific automated audit, and broader route, theme and zoom matrix |
| Production activation | Security protocol remains prepared at the accepted migration head | Human governance, independent trust, real-provider acceptance and release authorization |
| Security review | Final same-snapshot image comparison, scoped npm audit fix, non-root and credential/fixture checks against the candidate application layers | 54 backend high findings and the independent Pillow blocker require supported remediation or authorized dispositions |

External operators own public ingress and renewal, verified scanner and mail throughput, managed PostgreSQL and role provisioning, backup and key custody, capacity, and monitoring acceptance. Independent governance authorities own trusted identity, clearance, restricted executor and attestation acceptance. The release approver must retain evidence from each role. The production requirements document identifies the verification responsibilities and constraints.

## Verification accounting

- 69 frontend tests passed in a disposable installation. ESLint, TypeScript and the production build passed.
- One focused PDF test passed with ImageMath imports disabled. Candidate Linux staging separately generated CSV, XLSX and PDF through the deployed API.
- Both final runtime manifests were scanned successfully. The comparison preserved separate CI report evidence and a same-snapshot rescan of both accepted images.
- Two independent browser journeys passed against the candidate. Both covered sign-in, the Workspaces navigation, sign-out, direct protected navigation and refresh. Tested viewport settings are separate from actual browser zoom. Stage 6–8 evidence remains the retained basis for additional task, evidence, reporting, notification and request cancellation interactions.
- The read-only guarded test database postflight confirmed `0031_invitation_outbox`, no Alembic drift, prepared `account_security_v4`, no competing sessions, no prepared transactions, no detected synthetic roles and no checked queue or governance residue.

## Human accessibility checklist

On the accepted image pair, use a supported live browser and a real screen reader. Start with sign-in, then test the project register, task detail, evidence review, reporting and notifications. Check skip navigation, landmark and heading navigation, useful labels, error and status announcements, keyboard focus order, dialog containment and restoration. Repeat the representative narrow-layout journey at actual 200% browser zoom. Review light, dark and reduced-motion settings. Record browser, platform, screen reader, version, route and outcome. Automated checks and DOM inspection supplement this evidence.

## Promotion boundary

Deployment verification builds and scans candidate artifacts. Production promotion requires independent acceptance of the exact digests, all unresolved vulnerability dispositions, browser and accessibility gates and the external prerequisites. See [final security](STAGE_9_FINAL_SECURITY.md) and [production requirements](STAGE_9_PRODUCTION_REQUIREMENTS.md).

## Final closure register

| Classification | Requirements and evidence |
| --- | --- |
| Technically verified and closed | Exact-commit CI reports and OCI identities for `516b4f710a6f488bd2bdceebfd6c6403bac5ea91`, unchanged staged runtime, 69 frontend tests and the PDF regression, guarded postflight, and executable promotion gate rejection cases. |
| Unresolved technical release blocker | 54 backend high findings remain open in Debian Trixie and the Pillow advisory has no published compatible patched package. |
| External infrastructure prerequisite | Approved hosting, verified database TLS and restricted identities, private evidence storage, ingress and certificates, real scanner and mail, monitoring, sustained capacity, paired off-host restore and key custody. |
| Human governance prerequisite | Two eligible operators, three distinct emergency custodians, independent issuers, attestor and authorized release approval. The promotion verifier requires separate security and release keys outside the candidate repository. |
| Independent acceptance prerequisite | Interactive assistive technology and broader supported-browser evidence. Earlier real zoom and axe samples remain scoped to their recorded journeys. |

The protected production executor must integrate the executable gate before production deployment. No production trust keys or executor are configured. Provider-neutral planning can proceed while the release gates remain open.

The closure browser samples passed in Firefox at 390 px dark and WebKit at 1,440 px light through the same accepted HTTPS runtime images. The new paths exercised project and task navigation, authenticated CSV download, sign-out and protected-route refresh, returning to a protected task after assignee sign-in, evidence upload and attachment download. File selection used the browser automation driver. Retain the earlier actual zoom and sampled axe results. Interactive assistive technology and native keyboard file-picker use still require human verification.

Eleven focused synthetic promotion cases passed, including one positive authorization and ten rejection cases. Exact-commit CI archive, OCI configuration and report identity checks passed for both images. No runtime image input was changed during closure.
