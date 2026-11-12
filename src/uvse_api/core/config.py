"""Central environment-backed configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["local", "test", "staging", "production"] = "local"
    database_url: str | None = None
    redis_url: str = "redis://127.0.0.1:6379/0"
    proof_encryption_key: SecretStr | None = None
    proof_integrity_key: SecretStr | None = None
    private_asset_encryption_key: SecretStr | None = None
    resend_webhook_signing_secret: SecretStr | None = None
    wallet_pin_peppers: dict[str, SecretStr] = Field(default_factory=dict)
    wallet_pin_active_pepper_version: str = "v1"


@lru_cache
def get_settings() -> Settings:
    return Settings()
