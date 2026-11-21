"""Enforce stream limits before parsing, including absent or misleading lengths."""

import asyncio

import pytest
from starlette.responses import Response

from uvse_api.api.body_limits import RequestBodyLimitMiddleware


@pytest.mark.parametrize(
    ("path", "limit"),
    [
        ("/api/v1/auth/onboarding/resume", 65536),
        ("/api/v1/onboarding/client/kyc/documents/passport", 10485760),
        ("/api/v1/kyc/admin/documents/national_id_front", 10485760),
        ("/api/v1/kyc/client/documents/national_id_combined", 10485760),
        ("/api/v1/kyc/admin/documents/kra_pin_certificate", 10485760),
        ("/api/v1/onboarding/client/profile/avatar", 4 * 1024 * 1024 + 64 * 1024),
        ("/api/v1/client/profile/avatar", 4 * 1024 * 1024 + 64 * 1024),
        ("/api/v1/admin/profile/avatar", 4 * 1024 * 1024 + 64 * 1024),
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


def test_private_upload_buffering_has_a_per_process_concurrency_limit() -> None:
    async def scenario() -> None:
        active_reads = 0
        four_reads_started = asyncio.Event()
        release_reads = asyncio.Event()

        async def app(scope, receive, send):
            await Response(status_code=204)(scope, receive, send)

        middleware = RequestBodyLimitMiddleware(app)

        async def blocked_request() -> list[dict]:
            nonlocal active_reads
            sent: list[dict] = []

            async def receive():
                nonlocal active_reads
                active_reads += 1
                if active_reads == 4:
                    four_reads_started.set()
                await release_reads.wait()
                return {"type": "http.request", "body": b"private", "more_body": False}

            async def send(message):
                sent.append(message)

            await middleware(
                {
                    "type": "http",
                    "method": "PUT",
                    "path": "/api/v1/kyc/client/documents/passport",
                    "headers": [],
                },
                receive,
                send,
            )
            return sent

        blocked = [asyncio.create_task(blocked_request()) for _ in range(4)]
        await asyncio.wait_for(four_reads_started.wait(), timeout=1)

        fifth_read = False
        fifth_sent: list[dict] = []

        async def fifth_receive():
            nonlocal fifth_read
            fifth_read = True
            return {"type": "http.request", "body": b"private", "more_body": False}

        async def fifth_send(message):
            fifth_sent.append(message)

        await middleware(
            {
                "type": "http",
                "method": "PUT",
                "path": "/api/v1/kyc/client/documents/passport",
                "headers": [],
            },
            fifth_receive,
            fifth_send,
        )
        assert fifth_sent[0]["status"] == 429
        assert fifth_read is False

        release_reads.set()
        responses = await asyncio.gather(*blocked)
        assert all(response[0]["status"] == 204 for response in responses)

    asyncio.run(scenario())


def test_private_upload_capacity_remains_held_while_the_endpoint_processes_body() -> None:
    async def scenario() -> None:
        endpoint_calls = 0
        four_endpoints_started = asyncio.Event()
        release_endpoints = asyncio.Event()

        async def endpoint(scope, receive, send):
            nonlocal endpoint_calls
            endpoint_calls += 1
            if endpoint_calls == 4:
                four_endpoints_started.set()
            if endpoint_calls <= 4:
                await release_endpoints.wait()
            await Response(status_code=204)(scope, receive, send)

        middleware = RequestBodyLimitMiddleware(endpoint)

        async def request() -> list[dict]:
            sent: list[dict] = []

            async def receive():
                return {"type": "http.request", "body": b"private", "more_body": False}

            async def send(message):
                sent.append(message)

            await middleware(
                {
                    "type": "http",
                    "method": "PUT",
                    "path": "/api/v1/kyc/client/documents/passport",
                    "headers": [],
                },
                receive,
                send,
            )
            return sent

        first_four = [asyncio.create_task(request()) for _ in range(4)]
        await asyncio.wait_for(four_endpoints_started.wait(), timeout=1)
        fifth = await request()
        assert fifth[0]["status"] == 429
        assert endpoint_calls == 4

        release_endpoints.set()
        responses = await asyncio.gather(*first_four)
        assert all(response[0]["status"] == 204 for response in responses)

    asyncio.run(scenario())
