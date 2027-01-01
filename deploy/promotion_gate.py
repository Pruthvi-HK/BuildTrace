"""Authorize exact production image digests using independently signed evidence."""

import argparse
import hashlib
import json
import re
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

IMAGES = ("backend", "frontend")
ROLES = ("security", "release")
EVIDENCE = (
    "application-ci",
    "deployment",
    "staging",
    "browser-accessibility",
    "operations",
    "independent-advisory-review",
)
PILLOW_ADVISORY = "CVE-2026-137940"
PILLOW_ADVISORY_IDS = {PILLOW_ADVISORY, "GHSA-rr9w-vmjp-9cg9"}
BLOCKED_PILLOW_VERSION = "13.0.0"
PINNED_SCANNER = "sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
REQUIRED_DISPOSITION_FIELDS = ("exposure", "controls", "residual_risk", "remediation")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON key")
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def digest(raw):
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def verified_bytes(directory, name, expected):
    raw = (directory / name).read_bytes()
    require(bool(raw) and digest(raw) == expected, f"Missing or mismatched evidence: {name}")
    return raw


def unexpired(value, now):
    expiry = datetime.fromisoformat(value)
    return expiry.tzinfo is not None and now < expiry


def image_config(archive, expected_digest, revision):
    with tarfile.open(archive, "r:") as contents:

        def read(name):
            member = contents.getmember(name)
            require(member.isfile() and member.size <= 4 * 1024 * 1024, "Invalid OCI metadata")
            with contents.extractfile(member) as stream:
                return stream.read()

        def blob(value):
            require(bool(DIGEST.fullmatch(value)), "Invalid OCI descriptor")
            raw = read(f"blobs/sha256/{value[7:]}")
            require(digest(raw) == value, "Invalid OCI metadata digest")
            return decode(raw)

        roots = decode(read("index.json"))["manifests"]
        require(len(roots) == 1 and roots[0]["digest"] == expected_digest, "OCI root mismatch")
        entries = blob(expected_digest)["manifests"]
        platform = [
            entry
            for entry in entries
            if entry.get("platform") == {"architecture": "amd64", "os": "linux"}
        ]
        require(len(platform) == 1, "Expected one linux/amd64 runtime manifest")
        runtime = platform[0]["digest"]
        config = blob(runtime)["config"]["digest"]
        labels = blob(config)["config"]["Labels"]
        require(
            labels.get("org.buildtrace.profile", "production") == "production",
            "Production promotion requires a production image",
        )
        require(labels["org.opencontainers.image.revision"] == revision, "OCI revision mismatch")
        predicates = {
            layer.get("annotations", {}).get("in-toto.io/predicate-type")
            for entry in entries
            if entry.get("annotations", {}).get("vnd.docker.reference.digest") == runtime
            for layer in blob(entry["digest"])["layers"]
        }
        require(
            {"https://spdx.dev/Document", "https://slsa.dev/provenance/v1"} <= predicates,
            "SBOM and provenance descriptors required",
        )
        return config


def finding_key(image, image_digest, advisory, package, version):
    if advisory in PILLOW_ADVISORY_IDS and package.lower() == "pillow":
        advisory, package = PILLOW_ADVISORY, "pillow"
    return image, image_digest, advisory, package, version


def authorize(directory, trust, now):
    manifest_bytes = (directory / "promotion.json").read_bytes()
    # Verify both distinct externally provisioned public keys before trusting claims.
    keys = [bytes.fromhex(trust[role]) for role in ROLES]
    require(len(set(keys)) == len(ROLES), "Independent approval keys required")
    for role, key in zip(ROLES, keys, strict=True):
        signature = bytes.fromhex((directory / f"{role}.sig").read_text(encoding="ascii").strip())
        Ed25519PublicKey.from_public_bytes(key).verify(signature, manifest_bytes)
    manifest = decode(manifest_bytes)
    require(manifest["version"] == 1 and unexpired(manifest["expires"], now), "Invalid approval")
    require(bool(re.fullmatch(r"[a-f0-9]{40}", manifest["revision"])), "Invalid source revision")

    required = set()
    approved_images = {}
    for image in IMAGES:
        record = manifest["images"][image]
        require(
            record["status"] == "success" and record["scanner"] == PINNED_SCANNER,
            f"Successful pinned scan required: {image}",
        )
        image_digest = record["digest"]
        require(bool(DIGEST.fullmatch(image_digest)), f"Invalid image digest: {image}")
        require(record["scan_image_digest"] == image_digest, f"Scan image mismatch: {image}")
        build = decode(verified_bytes(directory, f"{image}.build.json", record["build_sha256"]))
        require(build["containerimage.digest"] == image_digest, f"Build image mismatch: {image}")
        report = decode(
            verified_bytes(directory, f"{image}.vulnerabilities.json", record["report_sha256"])
        )
        config = image_config(directory / f"{image}.oci.tar", image_digest, manifest["revision"])
        require(report["Metadata"]["ImageID"] == config, f"Trivy config mismatch: {image}")
        results = report["Results"]
        require(
            isinstance(results, list) and any(row["Class"] == "os-pkgs" for row in results),
            f"OS scan evidence required: {image}",
        )
        if image == "backend":
            require(any(row["Class"] == "lang-pkgs" for row in results), "Runtime scan required")
        for row in results:
            for finding in row.get("Vulnerabilities") or []:
                identifier = finding["VulnerabilityID"]
                if finding["Severity"] in ("HIGH", "CRITICAL") or identifier in PILLOW_ADVISORY_IDS:
                    required.add(
                        finding_key(
                            image,
                            image_digest,
                            identifier,
                            finding["PkgName"],
                            finding["InstalledVersion"],
                        )
                    )
        approved_images[image] = image_digest

    for item in EVIDENCE:
        item_bytes = verified_bytes(directory, f"{item}.json", manifest["evidence"][item])
        attestation = decode(item_bytes)
        require(
            attestation["status"] == "passed"
            and attestation["revision"] == manifest["revision"]
            and attestation["images"] == approved_images
            and isinstance(attestation["reference"], str)
            and attestation["reference"].strip(),
            f"Incomplete release evidence: {item}",
        )
        if item == "independent-advisory-review":
            pillow = attestation["pillow"]
            require(
                pillow["advisory"] == PILLOW_ADVISORY
                and pillow["status"] in {"affected", "not_affected"}
                and isinstance(pillow["installed_version"], str)
                and pillow["installed_version"].strip(),
                "Independent Pillow disposition is incomplete",
            )
            if (
                pillow["status"] == "affected"
                or pillow["installed_version"] == BLOCKED_PILLOW_VERSION
            ):
                required.add(
                    (
                        "backend",
                        approved_images["backend"],
                        PILLOW_ADVISORY,
                        "pillow",
                        pillow["installed_version"],
                    )
                )

    decisions = {}
    for decision in manifest["dispositions"]:
        key = finding_key(
            *(decision[field] for field in ("image", "digest", "advisory", "package", "version"))
        )
        require(key not in decisions, "Duplicate release disposition")
        decisions[key] = decision
    for finding in required:
        require(finding in decisions, "A required finding disposition is absent")
        decision = decisions[finding]
        require(
            decision["status"] == "approved_exception"
            and unexpired(decision["expires"], now)
            and unexpired(decision["review_deadline"], now)
            and all(
                isinstance(decision[f], str) and decision[f].strip()
                for f in REQUIRED_DISPOSITION_FIELDS
            ),
            "A required exception is incomplete or expired",
        )
    return {"revision": manifest["revision"], "images": approved_images}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument(
        "--trust", type=Path, required=True, help="Operator-managed public key file"
    )
    args = parser.parse_args()
    try:
        result = authorize(args.bundle, decode(args.trust.read_bytes()), datetime.now(UTC))
    except Exception as error:
        parser.exit(1, f"Promotion denied ({type(error).__name__}).\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
