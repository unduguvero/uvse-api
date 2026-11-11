"""Enforce stream limits before parsing, including absent or misleading lengths."""

import asyncio

import pytest
from starlette.responses import Response

from uvse_api.api.body_limits import RequestBodyLimitMiddleware


@pytest.mark.parametrize(
    ("path", "limit"),
    [
        ("/api/v1/auth/onboarding/resume", 65536),
        ("/api/v1/onboarding/client/kyc/documents/passport", 4194304),
        ("/api/v1/kyc/admin/documents/national_id_front", 4194304),
    ],
)
@pytest.mark.parametrize("claimed_length", [None, b"1"])
def test_chunked_oversized_request_never_reaches_parser(
    path: str, limit: int, claimed_length: bytes | None
) -> None:
    seen = []
    sent = []

    async def app(scope, receive, send):
        seen.append(True)
        await Response()(scope, receive, send)

    messages = iter(
        [
            {"type": "http.request", "body": b"x" * limit, "more_body": True},
            {"type": "http.request", "body": b"x", "more_body": False},
        ]
    )

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": "PUT",
        "path": path,
        "headers": [] if claimed_length is None else [(b"content-length", claimed_length)],
    }
    asyncio.run(RequestBodyLimitMiddleware(app)(scope, receive, send))
    assert seen == [] and sent[0]["status"] == 413
    assert b"request_too_large" in sent[1]["body"]


def test_allowed_chunks_are_replayed_as_one_bounded_request() -> None:
    seen = []
    sent = []

    async def app(scope, receive, send):
        message = await receive()
        seen.append(message)
        await Response(status_code=204)(scope, receive, send)

    messages = iter(
        [
            {"type": "http.request", "body": b"first", "more_body": True},
            {"type": "http.request", "body": b"second", "more_body": False},
        ]
    )

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    asyncio.run(
        RequestBodyLimitMiddleware(app)(
            {"type": "http", "method": "POST", "path": "/api/v1/auth/register", "headers": []},
            receive,
            send,
        )
    )
    assert seen == [{"type": "http.request", "body": b"firstsecond", "more_body": False}]
    assert sent[0]["status"] == 204
