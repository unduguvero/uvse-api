"""Bound request consumption before JSON validation or private image decoding."""

import asyncio
import re
from uuid import uuid4

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_KYC_UPLOAD = re.compile(
    r"/api/v1/(?:onboarding/(?:client|admin)/kyc|kyc/(?:client|admin))/documents/(?:national_id_front|national_id_back|national_id_combined|passport|kra_pin_certificate)"
)
_PROFILE_AVATAR_UPLOAD = re.compile(
    r"/api/v1/(?:onboarding/(?:client|admin)|client|admin)/profile/avatar"
)
_COLLECTIVE_EVIDENCE_UPLOAD = re.compile(
    r"/api/v1/client/grow/collective-goals/[^/]+/business-plans(?:/[^/]+/installments)?/evidence"
)
_MATCHING_CLAIM_EVIDENCE_UPLOAD = re.compile(
    r"/api/v1/client/grow/programs/[^/]+/matching-milestones/[^/]+/evidence"
)
_WELFARE_EVIDENCE_UPLOAD = re.compile(
    r"/api/v1/admin/finance/groups/[^/]+/welfare-fund-proposals/[^/]+/fund/use-cases/evidence"
)
_CAPITAL_EVIDENCE_UPLOAD = re.compile(
    r"/api/v1/admin/finance/share-capital/issuers/[^/]+/evidence/"
    r"(?:redemption_funding|dividend_accounts|dividend_resolution|dividend_withholding)/[^/]+"
)
_MAX_BUFFERED_PRIVATE_UPLOADS = 4


class RequestBodyLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._buffered_private_uploads = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        streams_evidence = scope["method"] == "POST" and bool(
            _COLLECTIVE_EVIDENCE_UPLOAD.fullmatch(scope["path"])
            or _MATCHING_CLAIM_EVIDENCE_UPLOAD.fullmatch(scope["path"])
            or _WELFARE_EVIDENCE_UPLOAD.fullmatch(scope["path"])
            or _CAPITAL_EVIDENCE_UPLOAD.fullmatch(scope["path"])
        )
        is_private_upload = streams_evidence or bool(
            _KYC_UPLOAD.fullmatch(scope["path"]) or _PROFILE_AVATAR_UPLOAD.fullmatch(scope["path"])
        )
        if is_private_upload and self._buffered_private_uploads >= _MAX_BUFFERED_PRIVATE_UPLOADS:
            await self.reject(scope, receive, send, 429, "upload_capacity_reached")
            return
        if is_private_upload:
            self._buffered_private_uploads += 1

        try:
            # This raw upload authorizes before consuming its own bounded body.
            if streams_evidence:
                await self.app(scope, receive, send)
                return
            if _KYC_UPLOAD.fullmatch(scope["path"]):
                limit = 10 * 1024 * 1024
            elif _PROFILE_AVATAR_UPLOAD.fullmatch(scope["path"]):
                limit = 4 * 1024 * 1024 + 64 * 1024
            else:
                limit = 65536
            chunks: list[bytes] = []
            size = 0
            try:
                async with asyncio.timeout(30):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        chunk = message.get("body", b"")
                        size += len(chunk)
                        if size > limit:
                            await self.reject(scope, receive, send, 413, "request_too_large")
                            return
                        chunks.append(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await self.reject(scope, receive, send, 408, "request_timeout")
                return
            body = b"".join(chunks)
            consumed = False

            async def replay() -> Message:
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self.app(scope, replay, send)
        finally:
            if is_private_upload:
                self._buffered_private_uploads -= 1

    @staticmethod
    async def reject(scope: Scope, receive: Receive, send: Send, status: int, code: str) -> None:
        response = JSONResponse(
            status_code=status,
            content={
                "error": {
                    "code": code,
                    "message": code.replace("_", " "),
                    "request_id": str(uuid4()),
                }
            },
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                **({"Retry-After": "1"} if status == 429 else {}),
            },
        )
        await response(scope, receive, send)
