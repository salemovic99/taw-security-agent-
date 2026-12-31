"""Application settings, read from environment variables and /run/secrets files."""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self
from urllib.parse import quote
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

_SECRETS = Path("/run/secrets")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        secrets_dir=_SECRETS if _SECRETS.is_dir() else None,
        env_ignore_empty=True,
        extra="ignore",
    )

    # Production is the default so that a forgotten variable never weakens security.
    app_env: Literal["development", "test", "production"] = "production"
    auth_mode: Literal["entra", "dev"] = "entra"
    public_url: str
    organization_code: str = "TAWABEL"

    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "taw_guardian"
    db_user: str = "taw_app"
    db_password: SecretStr

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_password: SecretStr

    entra_tenant_id: UUID | None = None
    entra_client_id: UUID | None = None
    entra_client_secret: SecretStr | None = None

    session_idle_minutes: int = 30
    session_absolute_hours: int = 8

    # A device or compliance state not confirmed for this long is shown as stale.
    stale_after_hours: int = 72

    # Local AI service. Only the AI worker connects to it.
    ollama_url: str = "http://ollama:11434"
    ai_model: str = "qwen2.5:7b"
    ai_embedding_model: str = "bge-m3"
    ai_context_tokens: int = Field(default=8192, ge=8192)
    ai_request_seconds: int = Field(default=300, ge=10)

    @field_validator("public_url")
    @classmethod
    def _strip_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @model_validator(mode="after")
    def _production_is_strict(self) -> Self:
        if self.app_env == "production":
            if self.auth_mode != "entra":
                raise ValueError("AUTH_MODE must be 'entra' in production")
            if not self.public_url.startswith("https://"):
                raise ValueError("PUBLIC_URL must use https in production")
        return self

    def require_web_ready(self) -> None:
        """Entra settings are needed by the web process only, not by workers or migrations."""
        if self.auth_mode == "entra" and not (
            self.entra_tenant_id and self.entra_client_id and self.entra_client_secret
        ):
            raise RuntimeError(
                "ENTRA_TENANT_ID, ENTRA_CLIENT_ID and the entra_client_secret secret are required"
            )

    @property
    def secure_cookies(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )

    def redis_url(self, database: int) -> str:
        password = quote(self.redis_password.get_secret_value(), safe="")
        return f"redis://:{password}@{self.redis_host}:{self.redis_port}/{database}"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
