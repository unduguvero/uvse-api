"""Run one bounded mail batch; schedule this command in a dedicated worker."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.exc import SQLAlchemyError

from uvse_api.core.config import get_settings
from uvse_api.domains.notifications.delivery.worker import dispatch_once
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.email.providers import (
    EmailProvider,
    LocalEmailSink,
    ResendEmailProvider,
    SMTPEmailProvider,
)


class EmailWorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="UVSE_EMAIL_", env_file=".env", extra="ignore")

    smtp_host: str | None = None
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_sender: str | None = None
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_tls: Literal["ssl", "starttls"] = "ssl"
    smtp_timeout_seconds: int = Field(default=10, ge=1, le=30)
    resend_enabled: bool = False
    resend_api_key: SecretStr | None = None
    resend_sender: str | None = None
    resend_timeout_seconds: int = Field(default=10, ge=1, le=30)

    @model_validator(mode="after")
    def require_resend_configuration_when_enabled(self) -> EmailWorkerSettings:
        if self.resend_enabled and (self.resend_api_key is None or self.resend_sender is None):
            raise ValueError("resend_configuration_required")
        return self


def build_resend_provider(settings: EmailWorkerSettings) -> ResendEmailProvider:
    if not settings.resend_enabled:
        raise ValueError("resend_provider_disabled")
    if settings.resend_api_key is None or settings.resend_sender is None:
        raise ValueError("resend_configuration_required")
    return ResendEmailProvider(
        api_key=settings.resend_api_key,
        sender=settings.resend_sender,
        timeout_seconds=settings.resend_timeout_seconds,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("local", "smtp", "resend"), required=True)
    parser.add_argument("--local-directory", type=Path)
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--lease-seconds", type=int, default=60)
    parser.add_argument("--max-attempts", type=int, default=5)
    parser.add_argument("--client-link-base", default="undugu-client://invitation-code")
    parser.add_argument("--admin-link-base", default="undugu-admin://invitation-code")
    args = parser.parse_args()
    try:
        settings = get_settings()
        if (
            settings.database_url is None
            or settings.proof_encryption_key is None
            or settings.proof_integrity_key is None
        ):
            parser.error("email_worker_database_and_proof_keys_required")
        protector = ProofProtector(
            settings.proof_encryption_key.get_secret_value(),
            settings.proof_integrity_key.get_secret_value(),
        )
        provider: EmailProvider
        if args.provider == "local":
            if settings.environment not in {"local", "test"} or args.local_directory is None:
                parser.error("local_mail_requires_local_environment_and_explicit_directory")
            provider = LocalEmailSink(args.local_directory)
        elif args.provider == "smtp":
            worker = EmailWorkerSettings()
            if worker.smtp_host is None or worker.smtp_sender is None:
                parser.error("smtp_worker_configuration_required")
            if args.local_directory is not None:
                parser.error("local_directory_is_not_valid_for_smtp")
            provider = SMTPEmailProvider(
                worker.smtp_host,
                worker.smtp_port,
                worker.smtp_sender,
                username=worker.smtp_username,
                password=worker.smtp_password,
                use_ssl=worker.smtp_tls == "ssl",
                starttls=worker.smtp_tls == "starttls",
                timeout_seconds=worker.smtp_timeout_seconds,
            )
        else:
            provider = build_resend_provider(EmailWorkerSettings())
        result = dispatch_once(
            get_engine(),
            protector,
            provider,
            limit=args.limit,
            lease_seconds=args.lease_seconds,
            max_attempts=args.max_attempts,
            client_link_base=args.client_link_base,
            admin_link_base=args.admin_link_base,
        )
    except (ValidationError, ValueError):
        parser.error("invalid_email_worker_configuration")
    except SQLAlchemyError:
        parser.error("email_worker_database_unavailable")
    print(f"claimed={result.claimed} accepted={result.accepted} failed={result.failed}")


if __name__ == "__main__":
    main()
