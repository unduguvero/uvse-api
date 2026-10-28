"""Central environment-backed configuration."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["local", "test", "staging", "production"] = "local"
    database_url: str | None = None
    redis_url: str = "redis://127.0.0.1:6379/0"

    support_pilot_enabled: bool = False
    support_pilot_key: str | None = None
    legacy_read_only_database_url: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
