from functools import lru_cache
from math import isfinite
from pathlib import Path
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://buildtrace@localhost:5433/buildtrace"
    jwt_secret: str
    access_token_minutes: int = 30
    frontend_origin: str = "http://localhost:5173"
    app_environment: Literal["development", "test", "production"] = "development"
    evidence_storage_root: Path = Path.home() / ".local" / "share" / "buildtrace" / "evidence"
    evidence_max_file_size_bytes: int = 10_485_760
    evidence_max_attachments: int = 5
    evidence_max_aggregate_size_bytes: int = 31_457_280
    evidence_multipart_overhead_bytes: int = 1_048_576
    evidence_orphan_grace_seconds: int = 3_600
    evidence_db_lock_timeout_ms: int = 3_000
    evidence_db_statement_timeout_ms: int = 15_000
    evidence_scanner_mode: Literal[
        "disabled", "development_unscanned", "configured"
    ] = "disabled"
    evidence_scanner_timeout_seconds: float = 30.0

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def production_secret_is_safe(self) -> "Settings":
        if self.app_environment == "production" and (
            len(self.jwt_secret) < 32
            or self.jwt_secret
            in {
                "replace-with-a-long-random-secret",
            }
        ):
            raise ValueError("Production JWT_SECRET must be at least 32 characters and unique")
        return self

    @model_validator(mode="after")
    def evidence_limits_are_valid(self) -> "Settings":
        positive_values = {
            "EVIDENCE_MAX_FILE_SIZE_BYTES": self.evidence_max_file_size_bytes,
            "EVIDENCE_MAX_ATTACHMENTS": self.evidence_max_attachments,
            "EVIDENCE_MAX_AGGREGATE_SIZE_BYTES": self.evidence_max_aggregate_size_bytes,
            "EVIDENCE_MULTIPART_OVERHEAD_BYTES": self.evidence_multipart_overhead_bytes,
            "EVIDENCE_ORPHAN_GRACE_SECONDS": self.evidence_orphan_grace_seconds,
            "EVIDENCE_DB_LOCK_TIMEOUT_MS": self.evidence_db_lock_timeout_ms,
            "EVIDENCE_DB_STATEMENT_TIMEOUT_MS": self.evidence_db_statement_timeout_ms,
        }
        if any(value <= 0 for value in positive_values.values()):
            raise ValueError(
                "Evidence limits, database deadlines, and recovery grace period must be positive"
            )
        if self.evidence_max_file_size_bytes > self.evidence_max_aggregate_size_bytes:
            raise ValueError("Per-file evidence limit cannot exceed aggregate evidence limit")
        if self.evidence_db_statement_timeout_ms < self.evidence_db_lock_timeout_ms:
            raise ValueError("Evidence statement timeout must be at least the lock timeout")
        if not isfinite(self.evidence_scanner_timeout_seconds) or (
            self.evidence_scanner_timeout_seconds <= 0
        ):
            raise ValueError("EVIDENCE_SCANNER_TIMEOUT_SECONDS must be finite and positive")
        if (
            self.evidence_scanner_mode == "development_unscanned"
            and self.app_environment != "development"
        ):
            raise ValueError("Unscanned evidence mode is only allowed in development")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
