"""Bounded real transports; SMTP acceptance is not proof of final delivery."""

import json
import os
import re
import smtplib
import ssl
import stat
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID

from email_validator import EmailNotValidError, validate_email
from pydantic import SecretStr


@dataclass(frozen=True, slots=True)
class OutgoingEmail:
    delivery_id: UUID
    recipient: str
    subject: str
    text: str


@dataclass(frozen=True, slots=True)
class ProviderReceipt:
    state: Literal["provider_accepted", "local_delivered"]
    message_id: str


class EmailProvider(Protocol):
    def send(self, message: OutgoingEmail) -> ProviderReceipt: ...


class EmailProviderError(RuntimeError):
    """Safe machine error only; transport exception text may contain secrets."""

    def __init__(self, code: Literal["provider_unavailable", "provider_rejected"]) -> None:
        super().__init__(code)
        self.code: Literal["provider_unavailable", "provider_rejected"] = code


class LocalEmailSink:
    """Explicit development transport. Files contain secrets and have mode 0600."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def send(self, message: OutgoingEmail) -> ProviderReceipt:
        # Publish complete, fsynced content atomically. A crash before publishing
        # leaves only a private temp file, never a partial accepted delivery UUID.
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory_stat = self.directory.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(directory_stat.st_mode)
            or directory_stat.st_mode & 0o077
            or directory_stat.st_uid != os.getuid()
        ):
            raise EmailProviderError("provider_unavailable")
        destination = self.directory / f"{message.delivery_id}.json"
        payload = json.dumps(
            {
                "delivery_id": str(message.delivery_id),
                "recipient": message.recipient,
                "subject": message.subject,
                "text": message.text,
            },
            ensure_ascii=True,
        ).encode()
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=self.directory)
            with os.fdopen(descriptor, "wb") as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
            try:
                os.link(temporary, destination, follow_symlinks=False)
            except FileExistsError:
                descriptor = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(descriptor, "rb") as existing:
                    info = os.fstat(existing.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_mode & 0o077
                        or info.st_uid != os.getuid()
                        or existing.read() != payload
                    ):
                        raise EmailProviderError("provider_unavailable")
            directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            raise EmailProviderError("provider_unavailable") from None
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass  # An orphaned private temp file has no delivery identity.
        return ProviderReceipt("local_delivered", str(message.delivery_id))


class SMTPEmailProvider:
    def __init__(
        self,
        host: str,
        port: int,
        sender: str,
        *,
        username: str | None = None,
        password: SecretStr | None = None,
        use_ssl: bool = True,
        starttls: bool = False,
        timeout_seconds: int = 10,
    ) -> None:
        if (
            not host
            or not 1 <= port <= 65535
            or not 1 <= timeout_seconds <= 30
            or use_ssl == starttls
            or bool(username) != bool(password)
        ):
            raise ValueError("Invalid secure SMTP configuration")
        if any(c in sender for c in "\r\n") or "@" not in sender:
            raise ValueError("Invalid SMTP sender")
        self.host, self.port, self.sender = host, port, sender
        self.username, self.password = username, password
        self.use_ssl, self.starttls, self.timeout_seconds = use_ssl, starttls, timeout_seconds

    def send(self, message: OutgoingEmail) -> ProviderReceipt:
        wire = EmailMessage()
        wire["From"] = self.sender
        wire["To"] = message.recipient
        wire["Subject"] = message.subject
        # Stable Message-ID helps provider deduplication. SMTP is still at-least-once.
        message_id = f"<{message.delivery_id}@{self.sender.rsplit('@', 1)[1]}>"
        wire["Message-ID"] = message_id
        wire.set_content(message.text)
        context = ssl.create_default_context()
        try:
            connection = (
                smtplib.SMTP_SSL(
                    self.host, self.port, timeout=self.timeout_seconds, context=context
                )
                if self.use_ssl
                else smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds)
            )
            with connection:
                if self.starttls:
                    connection.ehlo()
                    connection.starttls(context=context)
                    connection.ehlo()
                if self.username is not None and self.password is not None:
                    connection.login(self.username, self.password.get_secret_value())
                rejected = connection.send_message(wire)
                if rejected:
                    raise EmailProviderError("provider_rejected")
        except (
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPSenderRefused,
            smtplib.SMTPDataError,
            smtplib.SMTPAuthenticationError,
        ):
            raise EmailProviderError("provider_rejected") from None
        except (OSError, smtplib.SMTPException):
            raise EmailProviderError("provider_unavailable") from None
        return ProviderReceipt("provider_accepted", message_id)


class ResendEmailProvider:
    """Bounded Resend API transport with a stable per-delivery idempotency key."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        sender: str,
        timeout_seconds: int = 10,
        open_request: Callable[[Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        key = api_key.get_secret_value()
        if (
            not key.startswith("re_")
            or len(key) > 512
            or not sender
            or len(sender) > 320
            or any(character in sender for character in "\r\n")
            or "@" not in sender
            or not 1 <= timeout_seconds <= 30
        ):
            raise ValueError("Invalid Resend configuration")
        self._api_key = api_key
        self.sender = sender
        self.timeout_seconds = timeout_seconds
        self._open_request = open_request or _open_resend_request

    def send(self, message: OutgoingEmail) -> ProviderReceipt:
        try:
            recipient = validate_email(
                message.recipient, check_deliverability=False, allow_smtputf8=False
            ).ascii_email
        except EmailNotValidError:
            raise EmailProviderError("provider_rejected") from None
        if (
            recipient is None
            or not message.subject
            or len(message.subject) > 200
            or any(character in message.subject for character in "\r\n")
            or len(message.text) > 20_000
        ):
            raise EmailProviderError("provider_rejected")

        body = json.dumps(
            {
                "from": self.sender,
                "to": [recipient],
                "subject": message.subject,
                "text": message.text,
            },
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
        request = Request(
            "https://api.resend.com/emails",
            data=body,
            headers={
                "Authorization": f"Bearer {self._api_key.get_secret_value()}",
                "Content-Type": "application/json",
                "Idempotency-Key": str(message.delivery_id),
                "User-Agent": "UnduguVero-Mail/1.0",
            },
            method="POST",
        )
        try:
            status, response_body = self._open_request(request, self.timeout_seconds)
        except HTTPError as error:
            raise _resend_http_error(error.code) from None
        except (URLError, TimeoutError, OSError):
            raise EmailProviderError("provider_unavailable") from None
        if status < 200 or status >= 300:
            raise _resend_http_error(status)
        try:
            payload = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise EmailProviderError("provider_unavailable") from None
        message_id = payload.get("id") if isinstance(payload, dict) else None
        if not isinstance(message_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", message_id):
            raise EmailProviderError("provider_unavailable")
        return ProviderReceipt("provider_accepted", message_id)


def _open_resend_request(request: Request, timeout_seconds: float) -> tuple[int, bytes]:
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            return response.status, response.read(65_537)
    except HTTPError:
        raise
    except (URLError, TimeoutError, OSError):
        raise EmailProviderError("provider_unavailable") from None


def _resend_http_error(status: int) -> EmailProviderError:
    if status == 408 or status == 429 or status >= 500:
        return EmailProviderError("provider_unavailable")
    return EmailProviderError("provider_rejected")
