"""Paired backup and recovery exercise for the strictly disposable staging stack."""

import hashlib
import json
import subprocess
import time

from cryptography.fernet import Fernet


def archive_call(args, *, payload=None):
    result = subprocess.run(args, input=payload, capture_output=True, timeout=50)
    if result.returncode:
        raise RuntimeError(f"Isolated backup tool failed (exit {result.returncode})")
    return result.stdout


def recover(compose, root, volume, image, catalogue_source):
    # The caller is the sole HTTP client, and Compose stops both writers before
    # copying the database or the evidence volume.
    compose("stop", "--timeout", "20", "api", "notification")
    started = time.monotonic()
    catalogue = """
import json, sys
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.engine import URL
sys.path.insert(0, '/fixture')
from stage95_lab import catalog, inventory
url = URL.create(
    "postgresql+psycopg",
    username="postgres",
    password=Path("/run/backup-inspection").read_text(),
    host="database",
    database=sys.argv[1],
    query={"sslmode": "verify-full", "sslrootcert": "/run/secrets/database-ca.pem"},
)
engine = create_engine(url, hide_parameters=True)
try:
    print(json.dumps([inventory(engine), catalog(engine, role_prefix='stage_')], sort_keys=True))
finally:
    engine.dispose()
"""

    def snapshot(database):
        return json.loads(
            compose(
                "run",
                "-T",
                "--rm",
                "--no-deps",
                "--entrypoint",
                "python",
                "--volume",
                f"{catalogue_source.as_posix()}:/fixture/stage95_lab.py:ro",
                "--volume",
                f"{(root / 'postgres-password').as_posix()}:/run/backup-inspection:ro",
                "migrate",
                "-",
                database,
                data=catalogue,
            )
        )

    original = snapshot("stage96")
    database = compose("ps", "-q", "database")
    assert database
    dump = archive_call(["docker", "exec", database, "pg_dump", "-U", "postgres", "-Fc", "stage96"])
    tar = archive_call(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--user",
            "0:0",
            "--mount",
            f"type=volume,src={volume},dst=/evidence,readonly",
            "--entrypoint",
            "tar",
            image,
            "-C",
            "/evidence",
            "-cf",
            "-",
            ".",
        ]
    )
    # Synthetic single-file keys are discarded with the drill. Production key
    # custody and off-host storage are separate approval and acceptance gates.
    cipher = Fernet(Fernet.generate_key())
    manifest = {
        "database": hashlib.sha256(dump).hexdigest(),
        "evidence": hashlib.sha256(tar).hexdigest(),
    }
    backup = root / "encrypted-backup"
    backup.mkdir(mode=0o700)
    for name, data in (
        ("database", dump),
        ("evidence", tar),
        ("manifest", json.dumps(manifest).encode()),
    ):
        (backup / f"{name}.sealed").write_bytes(cipher.encrypt(data))
    recovered_manifest = json.loads(cipher.decrypt((backup / "manifest.sealed").read_bytes()))
    dump = cipher.decrypt((backup / "database.sealed").read_bytes())
    tar = cipher.decrypt((backup / "evidence.sealed").read_bytes())
    assert recovered_manifest == {
        "database": hashlib.sha256(dump).hexdigest(),
        "evidence": hashlib.sha256(tar).hexdigest(),
    }
    compose(
        "exec",
        "-T",
        "database",
        "createdb",
        "-U",
        "postgres",
        "-O",
        "stage_migration",
        "stage96_recovered",
    )
    archive_call(
        [
            "docker",
            "exec",
            "-i",
            database,
            "pg_restore",
            "-U",
            "postgres",
            "--single-transaction",
            "--exit-on-error",
            "-d",
            "stage96_recovered",
        ],
        payload=dump,
    )
    restore_volume = f"{volume}-restore"
    archive_call(
        [
            "docker",
            "run",
            "-i",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--user",
            "0:0",
            "--mount",
            f"type=volume,src={restore_volume},dst=/evidence",
            "--entrypoint",
            "tar",
            image,
            "-C",
            "/evidence",
            "-xpf",
            "-",
        ],
        payload=tar,
    )
    restored = snapshot("stage96_recovered")
    assert original == restored, "Recovered rows or integrity catalogue differ from the source"
    return {
        "tables": len(original[0]),
        "rows": sum(item["count"] for item in original[0].values()),
        "catalogue": {name: len(entries) for name, entries in original[1].items()},
        "database_bytes": len(dump),
        "evidence_bytes": len(tar),
        "seconds": round(time.monotonic() - started, 2),
    }
