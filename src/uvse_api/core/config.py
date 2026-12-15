"""Central environment-backed configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import AliasChoices, Field, PositiveInt, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["local", "test", "staging", "production"] = "local"
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("DATABASE_URL", "UVSE_RUNTIME_DATABASE_URL", "database_url"),
    )
    redis_url: str = "redis://127.0.0.1:6379/0"
    finance_calendar_timezone: str | None = None
    finance_max_open_personal_goals: PositiveInt | None = None
    finance_sandbox_fixed_deposit_interest_enabled: bool = True
    proof_encryption_key: SecretStr | None = None
    proof_integrity_key: SecretStr | None = None
    private_asset_encryption_key: SecretStr | None = None
    kyc_clamd_socket_path: str | None = None
    kyc_pdf_manual_review_without_scanner: bool = False
    profile_avatar_encryption_key: SecretStr | None = None
    resend_webhook_signing_secret: SecretStr | None = None
    daraja_sandbox_enabled: bool = False
    daraja_stk_enabled: bool = False
    daraja_consumer_key: SecretStr | None = None
    daraja_consumer_secret: SecretStr | None = None
    daraja_initiator_name: str | None = None
    daraja_security_credential: SecretStr | None = None
    daraja_business_shortcode: str | None = None
    daraja_command_id: Literal["BusinessPayment", "SalaryPayment", "PromotionPayment"] = (
        "BusinessPayment"
    )
    daraja_callback_base_url: str | None = None
    daraja_maximum_amount_minor: int | None = None
    daraja_stk_shortcode: str | None = None
    daraja_stk_passkey: SecretStr | None = None
    wallet_pin_peppers: dict[str, SecretStr] = Field(default_factory=dict)
    wallet_pin_active_pepper_version: str = "v1"


@lru_cache
def get_settings() -> Settings:
    return Settings()
