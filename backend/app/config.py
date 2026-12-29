from functools import lru_cache
from math import isfinite
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def validate_crypto_key_separation(settings: "Settings") -> None:
    """Reject reuse of effective key bytes across cryptographic purposes.

    HMAC settings are hexadecimal encoded, while PyJWT receives the UTF-8
    bytes of JWT_SECRET and AESGCM receives decoded hexadecimal bytes.
    Compare those effective byte strings, not their source representations.
    Missing optional Phase 2.4 keys are allowed so login and 0010-compatible
    startup remain available; the relevant account-security operation fails
    closed when its key is needed.
    """
    keys: dict[str, bytes] = {"jwt_signing": settings.jwt_secret.encode("utf-8")}
    for purpose, setting_name, exact_length in (
        ("email_identity_hmac", "account_identity_hmac_key", None),
        ("rate_limit_hmac", "account_rate_limit_hmac_key", None),
        ("outbox_aead", "account_outbox_aead_key", 32),
    ):
        # Keep existing 2.2/2.3-compatible settings providers that expose only
        # JWT configuration usable; account-security operations still fail
        # closed when their optional purpose-specific key is required.
        configured = getattr(settings, setting_name, None)
        if configured is None:
            continue
        try:
            material = bytes.fromhex(configured)
        except ValueError:
            raise ValueError(f"Invalid {purpose} key configuration") from None
        if len(material) < 32 or (exact_length is not None and len(material) != exact_length):
            raise ValueError(f"Invalid {purpose} key configuration")
        keys[purpose] = material

    purposes = list(keys)
    for index, purpose in enumerate(purposes):
        if any(keys[purpose] == keys[other] for other in purposes[index + 1 :]):
            raise ValueError("Account security keys must be independent")


class Settings(BaseSettings):
    github_integration_enabled: bool = False
    github_webhook_enabled: bool = False
    github_webhook_secret: SecretStr | None = Field(default=None, repr=False)
    github_app_id: int | None = None
    github_app_client_id: str | None = None
    github_app_client_secret: SecretStr | None = Field(default=None, repr=False)
    github_app_private_key: SecretStr | None = Field(default=None, repr=False)
    github_app_callback_url: str | None = None

    database_url: str = "postgresql+psycopg://buildtrace@localhost:5433/buildtrace"
    jwt_secret: str = Field(repr=False)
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
    evidence_scanner_mode: Literal["disabled", "development_unscanned", "configured"] = "disabled"
    evidence_scanner_timeout_seconds: float = 30.0
    account_identity_hmac_key: str | None = Field(default=None, repr=False)
    account_identity_hmac_key_version: int = 1
    account_outbox_aead_key: str | None = Field(default=None, repr=False)
    account_outbox_aead_key_version: int = 1
    account_rate_limit_hmac_key: str | None = Field(default=None, repr=False)
    account_rate_limit_hmac_key_version: int = 1

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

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

    @model_validator(mode="after")
    def account_security_key_settings_are_valid(self) -> "Settings":
        if (
            min(
                self.account_identity_hmac_key_version,
                self.account_outbox_aead_key_version,
                self.account_rate_limit_hmac_key_version,
            )
            <= 0
        ):
            raise ValueError("Account security key versions must be positive")
        validate_crypto_key_separation(self)
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
