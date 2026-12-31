# Stage 9.7A final security record

The accepted source baseline is `6cdbf6e2cbe7ad593bd45c59b55960ba49ef3a9f`. Verify the reports against the [successful exact-commit deployment workflow](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/53016551551). Earlier Phase 9.6 findings are useful for prioritization. Keep original report entries even when an advisory appears against several packages.

## Comparable image evidence

Both accepted CI archives passed GitHub artifact SHA-256, exact image revision, OCI manifest digest and SPDX SBOM/SLSA provenance checks. Both original reports and the rerun counts agreed. The local comparisons use digest-pinned Trivy 0.77.0 and one version-2 database snapshot updated 2026-12-31 07:08:14 UTC. The original CI artifacts did not separately capture the database timestamp. Full original, same-snapshot and candidate scan JSON files are retained in the local `BuildTrace-97A-6cdbf6e` evidence directory.

| Component | Critical before → after | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| Backend OS | 2 → 0 | 88 → 54 | 202 → 107 | 120 → 71 | 23 → 23 |
| Backend runtime | 0 → 0 | 0 → 0 | 6 → 1 | 1 → 0 | 0 → 0 |
| Frontend and ingress OS | 0 → 0 | 9 → 0 | 7 → 0 | 3 → 0 | 0 → 0 |

| Image | Accepted CI OCI digest | Local candidate digest |
| --- | --- | --- |
| Backend | `sha256:01c9c4246386ff0d079157896cb3a9e4dddff2ac8620230de7095b55102b9464` | `sha256:c6aa22a21e5665a8ceedc0d1bb8122a15df855e5628c4b0f6a2247f8c0ee2219` |
| Frontend and ingress | `sha256:eb0b45b55c6888f4b3d52be0b38ae75c02eaaba1d55bf8ae4f0c8b76b899c0ea` | `sha256:a244f24562656f3da6dec0e1668ac0c64089cc361373470abdc8dea8e086bf7c` |

The candidate images were built for verification before delivery. CI on a delivery commit assigns its own exact revision label and attestations. The backend changed from official Debian 12.15 to Debian 13.8 and removed pip from the final runtime. It retains Python 3.12 and the same locked application dependencies. The frontend and ingress share the scanned official nginx Alpine image with BusyBox, BusyBox shell and TLS client at 1.37.0-r35, musl at 1.2.6-r5 and zlib at 1.4-r0. The candidate Docker size display reports 338,648,178 backend bytes and 104,773,064 frontend bytes, compared with the Phase 9.6 local 340,084,885 and 101,857,081 byte images. OCI layouts and local Docker sizes describe different representations.

The npm audit found GHSA-2xrw-5p2q-h55j in the transitive development-only js-yaml package. The lock moves just that package from 4.3.2 to 4.3.3. npm reported zero findings after resolution. The rebuilt frontend kept the exact scanned Linux runtime manifest `sha256:2aeb9cc58c3bb47e7304cf1d895363c835f6c151c3b298dba4c7e26bb16ee989`. The containing index changed with its build attestation. [Reviewed advisory](https://github.com/advisories/GHSA-2xrw-5p2q-h55j)

The same-snapshot comparison removed both backend critical findings (CVE-2025-7458 and CVE-2023-45853), removed 73 high-or-critical backend advisory/package pairs and introduced 37 high pairs. It removed all 19 frontend advisory/package pairs. There were 254 removed and 68 introduced backend pairs across all severities. All 54 remaining backend high findings lack a fixed version in this snapshot. Many are reported against several runtime packages derived from the same upstream source, particularly util-linux. The Python runtime scan contains the one remaining Pillow finding. See the [individual high and critical inventory](STAGE_9_VULNERABILITY_INVENTORY.md). Absence from a package scan does not independently demonstrate that all feature paths are safe.

## Exact-commit closure evidence

Both successful workflows match `516b4f710a6f488bd2bdceebfd6c6403bac5ea91`. The uploaded ZIP digests, OCI revision labels, Trivy configuration digests, SBOM and provenance descriptors were verified. The published reports reproduce 54 backend high findings, zero critical findings, one medium runtime finding, and zero frontend findings. The published OCI digest is `sha256:fdc7c8274fe0a779ea8d4b1aee66fc489edca63e31ecd1bb8819068e776bd765` for the backend and `sha256:63e77b302acbf8e1cf24387883d2d3a629e41eaa1e3641c3aacda730aea02b8c` for the frontend. [Application CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/53023637161) · [Deployment verification](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/53023637169)

The one bounded distro review resolved each installed binary to its Debian source version with `dpkg-query`. Debian lists all 54 retained pairs open on Trixie, including the 37 introduced pairs. The 37 consist of 36 util-linux source findings across nine binaries and one SQLite advisory. Current official repository candidates checked for util-linux, SQLite and affected core packages equal the installed versions. Removing SQLite breaks a util-linux pre-dependency via liblastlog2. Removing login or util-linux triggers protected or essential package warnings. An isolated solver simulation permits removing only the mount package, but the affected libmount and other util-linux binaries remain. This is a possible application-image reduction requiring its own operational validation. The reviewed vulnerabilities remain release blockers. Keep non-root execution, dropped capabilities, and isolated mount configuration as controls without claiming they resolve the package findings. [Debian tracker data](https://security-tracker.debian.org/tracker/data/json)

## Production promotion policy

Development CI verifies scan execution and publishes findings. Production promotion requires the exact OCI image digests and source revision, verified SBOM and provenance, successful OS and runtime dependency scans, and an independent security review of the findings. Fail closed if any evidence is missing or if a critical or high finding remains unresolved. Evaluate independently known advisories, including Pillow, even when scanner coverage differs.

Only the authorized human release authority can accept a material exception. Record the advisory and affected package and version, exact image digest, authoritative source, exposure analysis, compensating controls, residual risk, independent approver, review deadline, expiry and remediation condition. An expired or digest-mismatched exception cannot authorize promotion. Keep all findings visible in scan reports. Neither a successful workflow nor an aggregate reduction constitutes release acceptance.

The repository's executable promotion authorization check is `python -m deploy.promotion_gate --bundle <release-bundle> --trust <operator-managed-public-keys.json>`. A denied authorization exits nonzero and emits no approved digests. Approval requires distinct independently provisioned Ed25519 public keys for security and release. Each signs the exact bytes of `promotion.json`. The bundle binds both images, scan execution status, scanner digest, original reports, OCI platform and config identities, build metadata, SBOM and provenance descriptors, reviewer dispositions, and passed CI, deployment, staging, accessibility and operational evidence. The security reviewer must inspect the underlying evidence and confirm scan execution before signing. Never use keys supplied by the bundle or a candidate branch. No trusted production keys or production deployment workflow are configured. A future production executor must consume only the approved digests and enforce protected trust and approvals. Docker host administration remains a separate privileged boundary.

## Pillow

The runtime dependency path remains ReportLab 4.5.1 → Pillow 13.0.0. The maintainer identifies 13.1.0 as patched. The official PyPI version endpoint returned 404 on this review. Existing text-only PDF test evidence is useful for exposure analysis. The package remains a release blocker pending a supported patch or authorized disposition. ReportLab declares Pillow as a required dependency. [Maintainer advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) · [PyPI](https://pypi.org/project/Pillow/)

The closure review again received HTTP 404 for the patched version. The supported fpdf2 and WeasyPrint alternatives both depend on Pillow. WeasyPrint also introduces a native text layout stack and a different rendering model. Removing Pillow from ReportLab would violate its dependency contract. A replacement that avoids Pillow would require new Unicode, pagination and untrusted-text verification across the existing bounded export path. Retain the blocker. [fpdf2 dependencies](https://pypi.org/project/fpdf2/) · [WeasyPrint dependencies](https://doc.courtbouillon.org/weasyprint/latest/first_steps.html)
