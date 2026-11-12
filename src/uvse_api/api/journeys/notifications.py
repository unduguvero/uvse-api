"""Owner-derived, audience-separated in-app security notification inbox."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.inbox.service import NotificationInboxService

router = APIRouter(
    tags=["Notifications"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)


class NotificationItemView(Contract):
    id: UUID
    notice_kind: str
    category: str
    title: str
    message: str
    severity: str
    created_at: datetime
    read_at: datetime | None


class NotificationInboxResponse(Contract):
    audience: Audience
    unread_count: int
    items: list[NotificationItemView]


class NotificationReadResponse(Contract):
    id: UUID
    read_at: datetime


class NotificationReadAllResponse(Contract):
    updated_count: int


class NotificationArchiveResponse(Contract):
    id: UUID
    archived_at: datetime


def _list(
    request: Request, audience: Audience, limit: int
) -> NotificationInboxResponse | JSONResponse:
    def run(session: Session) -> NotificationInboxResponse | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("notification_read", str(actor.user_id), limit=120)

        def read() -> NotificationInboxResponse:
            result = NotificationInboxService(session).list_for(actor, limit=limit)
            return NotificationInboxResponse(
                audience=audience,
                unread_count=result.unread_count,
                items=[
                    NotificationItemView(
                        id=item.id,
                        notice_kind=item.notice_kind,
                        category=item.category,
                        title=item.title,
                        message=item.message,
                        severity=item.severity,
                        created_at=item.created_at,
                        read_at=item.read_at,
                    )
                    for item in result.items
                ],
            )

        return command(request, session, read)

    return execute(request, run)


def _mark_read(
    request: Request, audience: Audience, notification_id: UUID
) -> NotificationReadResponse | JSONResponse:
    def run(session: Session) -> NotificationReadResponse | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("notification_read", str(actor.user_id), limit=120)

        def update_read() -> NotificationReadResponse:
            try:
                read_at = NotificationInboxService(session).mark_read(
                    actor, notification_id=notification_id
                )
            except LookupError:
                raise JourneyError("notification_not_found", 404) from None
            return NotificationReadResponse(id=notification_id, read_at=read_at)

        return command(request, session, update_read)

    return execute(request, run)


def _mark_all_read(
    request: Request, audience: Audience
) -> NotificationReadAllResponse | JSONResponse:
    def run(session: Session) -> NotificationReadAllResponse | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("notification_read", str(actor.user_id), limit=120)
        count = NotificationInboxService(session).mark_all_read(actor)
        return NotificationReadAllResponse(updated_count=count)

    return execute(request, run)


def _archive(
    request: Request, audience: Audience, notification_id: UUID
) -> NotificationArchiveResponse | JSONResponse:
    def run(session: Session) -> NotificationArchiveResponse | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("notification_read", str(actor.user_id), limit=120)

        def update_archive() -> NotificationArchiveResponse:
            try:
                archived_at = NotificationInboxService(session).archive(
                    actor, notification_id=notification_id
                )
            except LookupError:
                raise JourneyError("notification_not_found", 404) from None
            return NotificationArchiveResponse(id=notification_id, archived_at=archived_at)

        return command(request, session, update_archive)

    return execute(request, run)


@router.get("/client/notifications", response_model=NotificationInboxResponse)
def list_client_notifications(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> NotificationInboxResponse | JSONResponse:
    return _list(request, Audience.CLIENT, limit)


@router.get("/admin/notifications", response_model=NotificationInboxResponse)
def list_admin_notifications(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> NotificationInboxResponse | JSONResponse:
    return _list(request, Audience.ADMIN, limit)


@router.post("/client/notifications/read-all", response_model=NotificationReadAllResponse)
def mark_all_client_notifications_read(
    request: Request,
) -> NotificationReadAllResponse | JSONResponse:
    return _mark_all_read(request, Audience.CLIENT)


@router.post("/admin/notifications/read-all", response_model=NotificationReadAllResponse)
def mark_all_admin_notifications_read(
    request: Request,
) -> NotificationReadAllResponse | JSONResponse:
    return _mark_all_read(request, Audience.ADMIN)


@router.post(
    "/client/notifications/{notification_id}/read", response_model=NotificationReadResponse
)
def mark_client_notification_read(
    notification_id: UUID, request: Request
) -> NotificationReadResponse | JSONResponse:
    return _mark_read(request, Audience.CLIENT, notification_id)


@router.post("/admin/notifications/{notification_id}/read", response_model=NotificationReadResponse)
def mark_admin_notification_read(
    notification_id: UUID, request: Request
) -> NotificationReadResponse | JSONResponse:
    return _mark_read(request, Audience.ADMIN, notification_id)


@router.post(
    "/client/notifications/{notification_id}/archive", response_model=NotificationArchiveResponse
)
def archive_client_notification(
    notification_id: UUID, request: Request
) -> NotificationArchiveResponse | JSONResponse:
    return _archive(request, Audience.CLIENT, notification_id)


@router.post(
    "/admin/notifications/{notification_id}/archive", response_model=NotificationArchiveResponse
)
def archive_admin_notification(
    notification_id: UUID, request: Request
) -> NotificationArchiveResponse | JSONResponse:
    return _archive(request, Audience.ADMIN, notification_id)
