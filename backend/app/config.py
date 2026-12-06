from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://buildtrace@localhost:5433/buildtrace"
    jwt_secret: str
    access_token_minutes: int = 30
    frontend_origin: str = "http://localhost:5173"
    app_environment: str = "development"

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
