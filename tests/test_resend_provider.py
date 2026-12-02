"""Resend transport tests use a fake HTTP opener and never send email."""

import json
from email.message import Message
from io import BytesIO
from urllib.error import HTTPError
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from uvse_api.domains.notifications.delivery.dispatch import (
    EmailWorkerSettings,
    build_resend_provider,
)
from uvse_api.integrations.email.providers import (
    EmailProviderError,
    OutgoingEmail,
    ResendEmailProvider,
)


def test_resend_provider_requires_explicit_enable_and_complete_configuration() -> None:
    with pytest.raises(ValueError, match="resend_provider_disabled"):
        build_resend_provider(EmailWorkerSettings())

    with pytest.raises(ValidationError):
        EmailWorkerSettings(resend_enabled=True)

    settings = EmailWorkerSettings(
        resend_enabled=True,
        resend_api_key=SecretStr("re_test_local_only"),
        resend_sender="notifications@example.com",
    )
    assert isinstance(build_resend_provider(settings), ResendEmailProvider)


def test_resend_uses_delivery_id_for_provider_idempotency() -> None:
    delivery_id = uuid4()
    captured: dict[str, object] = {}
    attempt_keys: list[str | None] = []

    def open_request(request, timeout):
        captured["url"] = request.full_url
        captured["auth"] = request.get_header("Authorization")
        captured["agent"] = request.get_header("User-agent")
        attempt_keys.append(request.get_header("Idempotency-key"))
        captured["timeout"] = timeout
        captured["payload"] = json.loads(request.data)
        return 200, b'{"id":"resend-message-123"}'

    provider = ResendEmailProvider(
        api_key=SecretStr("re_test_local_only"),
        sender="UVSE <notifications@example.com>",
        timeout_seconds=3,
        open_request=open_request,
    )
    message = OutgoingEmail(
        delivery_id,
        "member@example.com",
        "Transfer update",
        "Sign in to review the transfer status.",
    )
    result = provider.send(message)
    assert provider.send(message) == result

    assert captured == {
        "url": "https://api.resend.com/emails",
        "auth": "Bearer re_test_local_only",
        "agent": "UnduguVero-Mail/1.0",
        "timeout": 3,
        "payload": {
            "from": "UVSE <notifications@example.com>",
            "to": ["member@example.com"],
            "subject": "Transfer update",
            "text": "Sign in to review the transfer status.",
        },
    }
    assert attempt_keys == [str(delivery_id), str(delivery_id)]
    assert result.state == "provider_accepted"
    assert result.message_id == "resend-message-123"


@pytest.mark.parametrize(
    ("status", "expected_code"),
    [(403, "provider_rejected"), (429, "provider_unavailable"), (503, "provider_unavailable")],
)
def test_resend_transport_errors_are_opaque(status: int, expected_code: str) -> None:
    def rejected(request, timeout):
        raise HTTPError(
            request.full_url,
            status,
            "secret response content",
            Message(),
            BytesIO(b"secret response content"),
        )

    provider = ResendEmailProvider(
        api_key=SecretStr("re_test_local_only"),
        sender="notifications@example.com",
        open_request=rejected,
    )

    with pytest.raises(EmailProviderError) as raised:
        provider.send(OutgoingEmail(uuid4(), "member@example.com", "Subject", "Safe body"))

    assert raised.value.code == str(raised.value) == expected_code
    assert raised.value.__suppress_context__


def test_resend_rejects_malformed_provider_receipts() -> None:
    provider = ResendEmailProvider(
        api_key=SecretStr("re_test_local_only"),
        sender="notifications@example.com",
        open_request=lambda request, timeout: (200, b'{"id":"invalid/provider-id"}'),
    )

    with pytest.raises(EmailProviderError) as raised:
        provider.send(OutgoingEmail(uuid4(), "member@example.com", "Subject", "Safe body"))

    assert raised.value.code == "provider_unavailable"
