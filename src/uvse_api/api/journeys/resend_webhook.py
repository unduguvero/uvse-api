"""Authenticated-by-signature Resend webhook endpoint."""

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from uvse_api.api.journeys.transport import execute, request_id
from uvse_api.core.config import get_settings
from uvse_api.domains.notifications.delivery.webhooks import (
    MAX_WEBHOOK_BYTES,
    ResendWebhookVerificationError,
    record_resend_event,
    verify_resend_signature,
)

router = APIRouter(tags=["Notification Integrations"])


@router.post("/integrations/notifications/resend/webhook", status_code=204)
async def resend_webhook(request: Request) -> Response:
    """Verify signatures before decoding or persisting provider events."""
    settings = get_settings()
    secret = settings.resend_webhook_signing_secret
    if secret is None:
        return Response(status_code=503, headers={"Cache-Control": "no-store"})
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BYTES:
        return Response(status_code=413, headers={"Cache-Control": "no-store"})
    try:
        verify_resend_signature(
            raw_body,
            webhook_id=request.headers.get("svix-id", ""),
            timestamp=request.headers.get("svix-timestamp", ""),
            signatures=request.headers.get("svix-signature", ""),
            secret=secret,
        )
    except ResendWebhookVerificationError:
        return Response(status_code=400, headers={"Cache-Control": "no-store"})

    def persist(session: Session) -> Response:
        try:
            record_resend_event(
                session,
                provider_event_id=request.headers["svix-id"],
                raw_body=raw_body,
                received_at=datetime.now(UTC),
                request_id=request_id(request),
            )
        except ValueError:
            return Response(status_code=400, headers={"Cache-Control": "no-store"})
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    return execute(request, persist)
