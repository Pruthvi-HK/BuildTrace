from functools import lru_cache
from math import isfinite
from pathlib import Path
from re import fullmatch
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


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
    local_account_claim_delivery: bool = False
    smtp_host: str | None = None
    smtp_username: SecretStr | None = Field(default=None, repr=False)
    smtp_password: SecretStr | None = Field(default=None, repr=False)
    smtp_sender: str | None = None
    github_integration_enabled: bool = False
    github_webhook_enabled: bool = False
    github_webhook_secret: SecretStr | None = Field(default=None, repr=False)
    github_app_id: int | None = None
    github_app_client_id: str | None = None
    github_app_client_secret: SecretStr | None = Field(default=None, repr=False)
    github_app_private_key: SecretStr | None = Field(default=None, repr=False)
    github_app_callback_url: str | None = None

    database_url: str = Field(
        default="postgresql+psycopg://buildtrace@localhost:5433/buildtrace", repr=False
    )
    jwt_secret: str = Field(repr=False)
    access_token_minutes: int = 30
    database_pool_size: int = Field(default=4, ge=1, le=16)
    frontend_origin: str = "http://localhost:5173"
    app_environment: Literal["development", "test", "production", "demonstration"] = "development"
    demonstration_api_origin: str | None = None
    portfolio_guest_id: UUID | None = None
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
    evidence_scanner_socket: Path | None = None
    account_identity_hmac_key: str | None = Field(default=None, repr=False)
    account_identity_hmac_key_version: int = 1
    account_outbox_aead_key: str | None = Field(default=None, repr=False)
    account_outbox_aead_key_version: int = 1
    account_rate_limit_hmac_key: str | None = Field(default=None, repr=False)
    account_rate_limit_hmac_key_version: int = 1

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    @model_validator(mode="after")
    def production_secret_is_safe(self) -> "Settings":
        if self.app_environment in {"production", "demonstration"} and (
            len(self.jwt_secret) < 32
            or self.jwt_secret
            in {
                "replace-with-a-long-random-secret",
            }
        ):
            raise ValueError("Production JWT_SECRET must be at least 32 characters and unique")
        return self

    @model_validator(mode="after")
    def validate_production_boundary(self) -> "Settings":
        demonstration = self.app_environment == "demonstration"
        if not demonstration and self.portfolio_guest_id is not None:
            raise ValueError("PORTFOLIO_GUEST_ID requires the demonstration profile")
        if not demonstration and self.demonstration_api_origin is not None:
            raise ValueError("DEMONSTRATION_API_ORIGIN requires the demonstration profile")
        try:
            database = make_url(self.database_url)
        except Exception:
            raise ValueError("DATABASE_URL is invalid") from None
        if self.local_account_claim_delivery and (
            self.app_environment != "development"
            or database.drivername != "postgresql+psycopg"
            or database.host not in {"localhost", "127.0.0.1", "::1"}
            or database.database != "buildtrace"
            or database.query
            or self.frontend_origin not in {"http://127.0.0.1:5173", "http://localhost:5173"}
            or not all(
                (
                    self.account_identity_hmac_key,
                    self.account_rate_limit_hmac_key,
                    self.account_outbox_aead_key,
                )
            )
        ):
            raise ValueError(
                "Local claim delivery requires the loopback development profile and keys"
            )
        if (
            not demonstration
            and self.app_environment != "test"
            and database.database == "buildtrace_demonstration"
        ):
            raise ValueError("The demonstration database requires its dedicated profile")
        if self.app_environment not in {"production", "demonstration"}:
            return self
        if (
            database.drivername != "postgresql+psycopg"
            or not database.host
            or database.host in {"localhost", "127.0.0.1", "::1"}
            or not database.username
            or not database.password
            or database.query.get("sslmode") != "verify-full"
        ):
            raise ValueError("DATABASE_URL requires a remote PostgreSQL identity and verified TLS")
        if not is_canonical_https_origin(self.frontend_origin):
            raise ValueError("FRONTEND_ORIGIN must be a canonical HTTPS DNS origin")
        if not 1 <= self.access_token_minutes <= 30:
            raise ValueError("ACCESS_TOKEN_MINUTES must be between 1 and 30 in production")
        if demonstration:
            self.validate_demonstration_boundary(database.database)
            return self
        if "evidence_storage_root" not in self.model_fields_set or not (
            self.evidence_storage_root.is_absolute()
        ):
            raise ValueError("EVIDENCE_STORAGE_ROOT must be an explicitly configured absolute path")
        if (
            self.evidence_scanner_mode != "configured"
            or self.evidence_scanner_socket is None
            or not self.evidence_scanner_socket.is_absolute()
        ):
            raise ValueError(
                "Evidence scanning requires a configured absolute local scanner socket"
            )
        if not all(
            (
                self.account_identity_hmac_key,
                self.account_rate_limit_hmac_key,
                self.account_outbox_aead_key,
            )
        ):
            raise ValueError("Production account identity, rate-limit and outbox keys are required")
        if self.github_webhook_enabled and not self.github_integration_enabled:
            raise ValueError("GITHUB_WEBHOOK_ENABLED requires GITHUB_INTEGRATION_ENABLED")
        return self

    def validate_demonstration_boundary(self, database_name: str | None) -> None:
        if not (
            is_canonical_https_origin(self.demonstration_api_origin)
            and self.demonstration_api_origin != self.frontend_origin
        ):
            raise ValueError("Demonstration requires a separate canonical HTTPS API origin")
        if database_name != "buildtrace_demonstration" or self.database_pool_size > 4:
            raise ValueError("Demonstration requires its dedicated database and bounded pool")
        if not self.account_identity_hmac_key or not self.account_rate_limit_hmac_key:
            raise ValueError("Demonstration requires independent identity and rate-limit keys")
        if (
            self.evidence_scanner_mode != "disabled"
            or self.evidence_scanner_socket is not None
            or self.github_integration_enabled
            or self.github_webhook_enabled
            or any(
                getattr(self, field) is not None
                for field in self.model_fields_set
                if field.startswith(("smtp_", "github_app_"))
                or field in {"account_outbox_aead_key", "github_webhook_secret"}
            )
        ):
            raise ValueError("Delivery, scanning and GitHub must be unavailable in demonstration")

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


def is_canonical_https_origin(value: str | None) -> bool:
    if value is None:
        return False
    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        return False
    labels = host.split(".")
    return (
        value == f"https://{host}"
        and len(host) <= 253
        and len(labels) > 1
        and not labels[-1].isdigit()
        and all(fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
