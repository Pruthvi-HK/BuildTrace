import io
import json
import tarfile
from datetime import UTC, datetime

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deploy import promotion_gate as gate

NOW = datetime(2030, 1, 1, tzinfo=UTC)
FUTURE = "2030-01-02T00:00:00+00:00"
PAST = "2029-12-31T00:00:00+00:00"
REVISION = "1" * 40


def encode(value):
    return json.dumps(value).encode()


def image_fixture(path, image, *, profile=None):
    with tarfile.open(path, "w") as archive:

        def add(name, raw):
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            archive.addfile(member, io.BytesIO(raw))

        def blob(value):
            raw = encode(value)
            identifier = gate.digest(raw)
            add(f"blobs/sha256/{identifier[7:]}", raw)
            return {"digest": identifier}

        config = blob(
            {
                "config": {
                    "Labels": {
                        "org.opencontainers.image.revision": REVISION,
                        "component": image,
                        **({"org.buildtrace.profile": profile} if profile else {}),
                    }
                }
            }
        )
        runtime = blob({"config": config})
        entry = {**runtime, "platform": {"architecture": "amd64", "os": "linux"}}
        attestation = blob(
            {
                "layers": [
                    {"annotations": {"in-toto.io/predicate-type": kind}}
                    for kind in ("https://spdx.dev/Document", "https://slsa.dev/provenance/v1")
                ]
            }
        )
        attestation["annotations"] = {"vnd.docker.reference.digest": runtime["digest"]}
        index = blob({"manifests": [entry, attestation]})
        add("index.json", encode({"manifests": [index]}))
    return index["digest"], config["digest"]


@pytest.fixture
def bundle(tmp_path):
    keys = {r: Ed25519PrivateKey.generate() for r in gate.ROLES}
    trust = {r: k.public_key().public_bytes_raw().hex() for r, k in keys.items()}
    manifest = {
        "version": 1,
        "expires": FUTURE,
        "revision": REVISION,
        "evidence": {},
        "images": {},
        "dispositions": [],
    }
    for image in gate.IMAGES:
        identifier, config = image_fixture(tmp_path / f"{image}.oci.tar", image)
        build = encode({"containerimage.digest": identifier})
        report = encode(
            {
                "Metadata": {"ImageID": config},
                "Results": [
                    {
                        "Class": "os-pkgs",
                        "Vulnerabilities": [
                            {
                                "Severity": "HIGH",
                                "VulnerabilityID": "CVE-FIXTURE",
                                "PkgName": "example",
                                "InstalledVersion": "1",
                            }
                        ],
                    },
                    {"Class": "lang-pkgs"},
                ],
            }
        )
        (tmp_path / f"{image}.build.json").write_bytes(build)
        (tmp_path / f"{image}.vulnerabilities.json").write_bytes(report)
        manifest["images"][image] = {
            "status": "success",
            "scanner": gate.PINNED_SCANNER,
            "digest": identifier,
            "scan_image_digest": identifier,
            "build_sha256": gate.digest(build),
            "report_sha256": gate.digest(report),
        }
        manifest["dispositions"].append(
            {
                "image": image,
                "digest": identifier,
                "advisory": "CVE-FIXTURE",
                "package": "example",
                "version": "1",
                "status": "approved_exception",
                "expires": FUTURE,
                "review_deadline": FUTURE,
                **{field: "synthetic" for field in gate.REQUIRED_DISPOSITION_FIELDS},
            }
        )
    for kind in gate.EVIDENCE:
        raw = encode(
            {
                "status": "passed",
                **(
                    {
                        "pillow": {
                            "advisory": gate.PILLOW_ADVISORY,
                            "status": "not_affected",
                            "installed_version": "13.1.0",
                        }
                    }
                    if kind == "independent-advisory-review"
                    else {}
                ),
                "revision": REVISION,
                "reference": "synthetic",
                "images": {name: data["digest"] for name, data in manifest["images"].items()},
            }
        )
        (tmp_path / f"{kind}.json").write_bytes(raw)
        manifest["evidence"][kind] = gate.digest(raw)

    def sign():
        data = encode(manifest)
        (tmp_path / "promotion.json").write_bytes(data)
        for role, key in keys.items():
            (tmp_path / f"{role}.sig").write_text(key.sign(data).hex(), encoding="ascii")

    return tmp_path, trust, manifest, sign


@pytest.mark.parametrize(
    "fault",
    [
        None,
        "report",
        "digest",
        "execution",
        "disposition",
        "expired",
        "approval",
        "evidence",
        "same-key",
        "tampering",
        "runtime",
    ],
)
def test_promotion_evidence(bundle, fault):
    path, trust, manifest, sign = bundle
    if fault == "report":
        (path / "backend.vulnerabilities.json").unlink()
    elif fault == "digest":
        manifest["images"]["backend"]["scan_image_digest"] = "sha256:" + "0" * 64
    elif fault == "execution":
        manifest["images"]["backend"]["status"] = "failed"
    elif fault == "disposition":
        manifest["dispositions"].pop()
    elif fault == "expired":
        manifest["dispositions"][0]["expires"] = PAST
    elif fault == "evidence":
        (path / "operations.json").unlink()
    elif fault == "same-key":
        trust["release"] = trust["security"]
    elif fault == "runtime":
        report = path / "backend.vulnerabilities.json"
        data = json.loads(report.read_bytes())
        data["Metadata"]["ImageID"] = "sha256:" + "0" * 64
        report.write_bytes(encode(data))
        manifest["images"]["backend"]["report_sha256"] = gate.digest(report.read_bytes())
    sign()
    if fault == "approval":
        (path / "release.sig").unlink()
    if fault == "tampering":
        (path / "promotion.json").write_bytes((path / "promotion.json").read_bytes() + b" ")
    if fault is None:
        assert gate.authorize(path, trust, NOW)["revision"] == REVISION
    else:
        with pytest.raises((ValueError, FileNotFoundError, InvalidSignature)):
            gate.authorize(path, trust, NOW)


def test_independently_known_pillow_finding_requires_exception_even_if_scan_omits_it(bundle):
    path, trust, manifest, sign = bundle
    name = "independent-advisory-review"
    evidence = json.loads((path / f"{name}.json").read_bytes())
    evidence["pillow"]["installed_version"] = "13.0.0"
    raw = encode(evidence)
    (path / f"{name}.json").write_bytes(raw)
    manifest["evidence"][name] = gate.digest(raw)
    sign()
    with pytest.raises(ValueError, match="required finding disposition is absent"):
        gate.authorize(path, trust, NOW)


def test_demonstration_image_cannot_enter_production_promotion(tmp_path):
    archive = tmp_path / "demo.oci.tar"
    digest, _ = image_fixture(archive, "backend", profile="demonstration")
    with pytest.raises(ValueError, match="requires a production image"):
        gate.image_config(archive, digest, REVISION)
