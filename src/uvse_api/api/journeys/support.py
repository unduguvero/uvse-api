"""Owner-only in-app support cases with encrypted, revisioned conversations."""

import json
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.support.models import SupportCase, SupportCaseMessage
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
Cursor = Annotated[str | None, Query(max_length=512)]
PageLimit = Annotated[int, Query(ge=1, le=100)]


def _normalize_support_text(value: str) -> str:
    normalized = value.strip()
    if not normalized or "\0" in normalized:
        raise ValueError("support_text_invalid")
    # ProofProtector JSON-escapes Unicode before Fernet encryption and accepts
    # ciphertext up to 16 KiB. Bound that exact envelope before writing so any
    # accepted text can be decrypted, including multibyte input.
    envelope = json.dumps({"context": "x" * 128, "value": normalized}, separators=(",", ":"))
    if len(envelope.encode("utf-8")) > 12_000:
        raise ValueError("support_text_invalid")
    return normalized


class SupportCaseCreate(Contract):
    subject: Annotated[str, Field(min_length=1, max_length=160)]
    body: Annotated[
        str,
        Field(
            min_length=1,
            max_length=4000,
            description="Up to 4,000 chars; bounded by the encrypted UTF-8 envelope.",
        ),
    ]

    @field_validator("subject", "body")
    @classmethod
    def clean_text(cls, value: str) -> str:
        return _normalize_support_text(value)


class SupportMessageCreate(Contract):
    body: Annotated[
        str,
        Field(
            min_length=1,
            max_length=4000,
            description="Up to 4,000 chars; bounded by the encrypted UTF-8 envelope.",
        ),
    ]
    expected_version: Annotated[int, Field(ge=1)]

    @field_validator("body")
    @classmethod
    def clean_body(cls, value: str) -> str:
        return _normalize_support_text(value)


class SupportCaseStatusChange(Contract):
    state: Literal["open", "closed"]
    expected_version: Annotated[int, Field(ge=1)]


class SupportCaseListItem(Contract):
    case_id: UUID
    subject: str
    state: Literal["open", "closed"]
    version: int
    created_at: datetime
    updated_at: datetime


class SupportCaseQueueItem(Contract):
    case_id: UUID
    state: Literal["open", "closed"]
    version: int
    created_at: datetime
    updated_at: datetime


class SupportCaseList(Contract):
    items: list[SupportCaseListItem]
    next_cursor: str | None


class SupportCaseQueue(Contract):
    items: list[SupportCaseQueueItem]
    next_cursor: str | None


class SupportMessageView(Contract):
    message_id: UUID
    sender: Literal["member", "support"]
    body: str
    created_at: datetime


class SupportCaseView(Contract):
    case_id: UUID
    subject: str
    state: Literal["open", "closed"]
    version: int
    created_at: datetime
    updated_at: datetime
    messages: list[SupportMessageView]
    messages_next_cursor: str | None


client_router = APIRouter(
    prefix="/client/support/cases",
    tags=["Client support"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
admin_router = APIRouter(
    prefix="/admin/support/cases",
    tags=["Admin support"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
router = APIRouter()
router.include_router(client_router)
router.include_router(admin_router)


def _client_actor(workflow: CompletionWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    workflow.budget("support_case_client", str(actor.user_id), limit=60)
    return actor


def _require_client_session(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    selected = workflow.session_view(actor)
    if selected.role != "member":
        raise JourneyError("support_access_denied", 403)


def _admin_actor(
    workflow: CompletionWorkflow,
) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    workflow.budget("support_case_admin", str(actor.user_id), limit=60)

    return actor


def _require_admin_authority(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    action: Literal["support.case.read", "support.case.reply", "support.case.status"],
    case_id: UUID | None = None,
) -> None:
    # MFA's identity/factor exclusive locks come before session_view's shared
    # identity/session locks. Reuse this order for every post-wait revalidation.
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    selected = workflow.session_view(actor)
    if selected.role != "platform_admin":
        raise JourneyError("support_access_denied", 403)
    resource = ResourceScope("support_case", resource_id=case_id)
    if not workflow.authorizer.authorize(actor, action, resource):
        raise JourneyError("support_access_denied", 403)


def _owner_case(
    session: Session, *, actor: AuthenticatedActor, case_id: UUID, lock: bool = False
) -> SupportCase:
    statement = select(SupportCase).where(
        SupportCase.id == case_id,
        SupportCase.owner_id == actor.user_id,
    )
    if lock:
        statement = statement.with_for_update()
    row = session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise JourneyError("support_case_not_found", 404)
    return row


def _admin_case(session: Session, *, case_id: UUID, lock: bool = False) -> SupportCase:
    statement = select(SupportCase).where(SupportCase.id == case_id)
    if lock:
        statement = statement.with_for_update()
    row = session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise JourneyError("support_case_not_found", 404)
    return row


def _cursor_context(audience: Audience, actor_id: UUID, *, state: str = "all") -> str:
    return f"support.case.list:{audience.value}:{actor_id}:{state}"


def _encode_case_cursor(
    workflow: CompletionWorkflow,
    *,
    context: str,
    updated_at: datetime,
    case_id: UUID,
) -> str:
    return workflow.protector.seal(f"{updated_at.isoformat()}|{case_id}", context)


def _decode_case_cursor(
    workflow: CompletionWorkflow, *, cursor: str, context: str
) -> tuple[datetime, UUID]:
    try:
        timestamp, case_id = workflow.protector.open(cursor, context).split("|", maxsplit=1)
        value = datetime.fromisoformat(timestamp)
        parsed_id = UUID(case_id)
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError
        return value, parsed_id
    except (ValueError, UnicodeError):
        raise JourneyError("support_cursor_invalid", 422) from None


def _message_cursor_context(actor: AuthenticatedActor, case_id: UUID) -> str:
    return f"support.case.messages:{actor.audience.value}:{actor.user_id}:{case_id}"


def _encode_message_cursor(
    workflow: CompletionWorkflow,
    *,
    actor: AuthenticatedActor,
    case_id: UUID,
    before_version: int,
) -> str:
    return workflow.protector.seal(str(before_version), _message_cursor_context(actor, case_id))


def _decode_message_cursor(
    workflow: CompletionWorkflow,
    *,
    actor: AuthenticatedActor,
    case_id: UUID,
    cursor: str | None,
    version: int,
) -> int | None:
    if cursor is None:
        return None
    try:
        value = int(workflow.protector.open(cursor, _message_cursor_context(actor, case_id)), 10)
        if value < 1 or value > version:
            raise ValueError
        return value
    except (ValueError, UnicodeError):
        raise JourneyError("support_cursor_invalid", 422) from None


def _case_view(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    row: SupportCase,
    *,
    page_limit: int = 50,
    before_version: int | None = None,
    snapshot_version: int | None = None,
    snapshot_state: str | None = None,
    snapshot_updated_at: datetime | None = None,
) -> SupportCaseView:
    protector = workflow.protector
    version = row.version if snapshot_version is None else snapshot_version
    try:
        subject = protector.open(row.subject_ciphertext, f"support.case:{row.id}:subject")
    except ValueError:
        raise JourneyError("support_case_unavailable", 503) from None

    statement = select(SupportCaseMessage).where(
        SupportCaseMessage.case_id == row.id,
        SupportCaseMessage.case_version <= version,
    )
    if before_version is not None:
        statement = statement.where(SupportCaseMessage.case_version < before_version)
    page = list(
        workflow.session.scalars(
            statement.order_by(SupportCaseMessage.case_version.desc()).limit(page_limit + 1)
        )
    )
    has_more = len(page) > page_limit
    page = page[:page_limit]
    page.reverse()
    messages: list[SupportMessageView] = []
    for message in page:
        try:
            body = protector.open(
                message.body_ciphertext,
                f"support.case:{row.id}:message:{message.id}:body",
            )
        except ValueError:
            raise JourneyError("support_case_unavailable", 503) from None
        messages.append(
            SupportMessageView(
                message_id=message.id,
                sender=cast(Literal["member", "support"], message.sender),
                body=body,
                created_at=message.created_at,
            )
        )
    next_cursor = None
    if has_more and page:
        next_cursor = _encode_message_cursor(
            workflow,
            actor=actor,
            case_id=row.id,
            before_version=page[0].case_version,
        )
    return SupportCaseView(
        case_id=row.id,
        subject=subject,
        state=cast(Literal["open", "closed"], snapshot_state or row.state),
        version=version,
        created_at=row.created_at,
        updated_at=snapshot_updated_at or row.updated_at,
        messages=messages,
        messages_next_cursor=next_cursor,
    )


def _case_stored_result(row: SupportCase, status_code: int) -> StoredResult:
    """Idempotency records keep only safe metadata, never decrypted support text."""
    return StoredResult(
        status_code,
        {
            "case_id": str(row.id),
            "version": row.version,
            "state": row.state,
            "updated_at": row.updated_at.isoformat(),
        },
    )


def _case_from_result(
    session: Session, result: StoredResult
) -> tuple[SupportCase, int, str, datetime]:
    try:
        case_id = UUID(str(result.body["case_id"]))
        version = int(str(result.body["version"]))
        state = str(result.body["state"])
        updated_at = datetime.fromisoformat(str(result.body["updated_at"]))
    except (KeyError, TypeError, ValueError):
        raise JourneyError("support_case_unavailable", 503) from None
    row = session.scalar(
        select(SupportCase)
        .where(SupportCase.id == case_id)
        .execution_options(populate_existing=True)
    )
    if row is None or state not in {"open", "closed"}:
        raise JourneyError("support_case_unavailable", 503)
    return row, version, state, updated_at


def _notify_owner(workflow: CompletionWorkflow, row: SupportCase, audit_id: UUID) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=row.owner_id,
        audience=Audience.CLIENT,
        notice_kind="support.case.updated",
        resource_type="support_case",
        resource_id=row.id,
    )
    NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)


def _page_case_query(
    workflow: CompletionWorkflow,
    *,
    actor: AuthenticatedActor,
    state: str | None,
    cursor: str | None,
    limit: int,
) -> tuple[list[SupportCase], str | None]:
    context = _cursor_context(actor.audience, actor.user_id, state=state or "all")
    statement = select(SupportCase)
    if actor.audience == Audience.CLIENT:
        statement = statement.where(SupportCase.owner_id == actor.user_id)
    if state is not None:
        statement = statement.where(SupportCase.state == state)
    if cursor is not None:
        updated_at, case_id = _decode_case_cursor(workflow, cursor=cursor, context=context)
        statement = statement.where(
            tuple_(SupportCase.updated_at, SupportCase.id) < tuple_(updated_at, case_id)
        )
    rows = list(
        workflow.session.scalars(
            statement.order_by(SupportCase.updated_at.desc(), SupportCase.id.desc()).limit(
                limit + 1
            )
        )
    )
    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = None
    if has_more and rows:
        next_cursor = _encode_case_cursor(
            workflow,
            context=context,
            updated_at=rows[-1].updated_at,
            case_id=rows[-1].id,
        )
    return rows, next_cursor


@client_router.post("", response_model=SupportCaseView, status_code=201)
def create_client_case(
    body: SupportCaseCreate,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _client_actor(workflow)

        def create() -> SupportCaseView:
            _require_client_session(workflow, actor)
            case_id, message_id = uuid4(), uuid4()

            def persist(current: Session) -> StoredResult:
                _require_client_session(workflow, actor)
                now = current.scalar(select(func.clock_timestamp()))
                if now is None:
                    raise JourneyError("support_case_unavailable", 503)
                row = SupportCase(
                    id=case_id,
                    owner_id=actor.user_id,
                    subject_ciphertext=workflow.protector.seal(
                        body.subject, f"support.case:{case_id}:subject"
                    ),
                    state="open",
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
                current.add(row)
                current.flush()
                current.add(
                    SupportCaseMessage(
                        id=message_id,
                        case_id=case_id,
                        sender_id=actor.user_id,
                        sender="member",
                        case_version=1,
                        body_ciphertext=workflow.protector.seal(
                            body.body, f"support.case:{case_id}:message:{message_id}:body"
                        ),
                        created_at=now,
                    )
                )
                append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="support.case.created",
                    resource_type="support_case",
                    resource_id=row.id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"state": "open", "version": 1},
                )
                current.flush()
                _require_client_session(workflow, actor)
                return _case_stored_result(row, 201)

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="support.case.create",
                    key=key,
                    payload={
                        "subject_digest": workflow.protector.digest(
                            body.subject, f"support.case.create:{actor.user_id}:subject"
                        ),
                        "body_digest": workflow.protector.digest(
                            body.body, f"support.case.create:{actor.user_id}:body"
                        ),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            row, version, state, updated_at = _case_from_result(session, result)
            if row.owner_id != actor.user_id:
                raise JourneyError("support_case_not_found", 404)
            view = _case_view(
                workflow,
                actor,
                row,
                snapshot_version=version,
                snapshot_state=state,
                snapshot_updated_at=updated_at,
            )
            _require_client_session(workflow, actor)
            return view

        return command(request, session, create)

    result = execute(request, run)
    if not isinstance(result, JSONResponse):
        response.status_code = 201
    return result


@client_router.get("", response_model=SupportCaseList)
def list_client_cases(
    request: Request,
    response: Response,
    limit: PageLimit = 25,
    cursor: Cursor = None,
) -> SupportCaseList | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseList | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _client_actor(workflow)

        def read() -> SupportCaseList:
            _require_client_session(workflow, actor)
            rows, next_cursor = _page_case_query(
                workflow, actor=actor, state=None, cursor=cursor, limit=limit
            )
            protector = workflow.protector
            items: list[SupportCaseListItem] = []
            for row in rows:
                try:
                    subject = protector.open(
                        row.subject_ciphertext, f"support.case:{row.id}:subject"
                    )
                except ValueError:
                    raise JourneyError("support_case_unavailable", 503) from None
                items.append(
                    SupportCaseListItem(
                        case_id=row.id,
                        subject=subject,
                        state=cast(Literal["open", "closed"], row.state),
                        version=row.version,
                        created_at=row.created_at,
                        updated_at=row.updated_at,
                    )
                )
            result = SupportCaseList(items=items, next_cursor=next_cursor)
            _require_client_session(workflow, actor)
            return result

        return command(request, session, read)

    return execute(request, run)


@client_router.get("/{case_id}", response_model=SupportCaseView)
def read_client_case(
    case_id: UUID,
    request: Request,
    response: Response,
    messages_limit: PageLimit = 50,
    messages_cursor: Cursor = None,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _client_actor(workflow)

        def read() -> SupportCaseView:
            _require_client_session(workflow, actor)
            row = _owner_case(session, actor=actor, case_id=case_id)
            before = _decode_message_cursor(
                workflow,
                actor=actor,
                case_id=row.id,
                cursor=messages_cursor,
                version=row.version,
            )
            view = _case_view(
                workflow, actor, row, page_limit=messages_limit, before_version=before
            )
            _require_client_session(workflow, actor)
            return view

        return command(request, session, read)

    return execute(request, run)


def _client_reply(
    session: Session,
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    case_id: UUID,
    body: SupportMessageCreate,
    key: str,
) -> SupportCaseView:
    def persist(current: Session) -> StoredResult:
        _require_client_session(workflow, actor)
        row = _owner_case(current, actor=actor, case_id=case_id, lock=True)
        _require_client_session(workflow, actor)
        if row.version != body.expected_version:
            raise JourneyError("support_case_version_conflict", 409)
        if row.state != "open":
            raise JourneyError("support_case_closed", 409)
        now = current.scalar(select(func.clock_timestamp()))
        if now is None:
            raise JourneyError("support_case_unavailable", 503)
        row.version += 1
        row.updated_at = now
        message_id = uuid4()
        current.add(
            SupportCaseMessage(
                id=message_id,
                case_id=row.id,
                sender_id=actor.user_id,
                sender="member",
                case_version=row.version,
                body_ciphertext=workflow.protector.seal(
                    body.body, f"support.case:{row.id}:message:{message_id}:body"
                ),
                created_at=now,
            )
        )
        append_audit(
            current,
            actor_type="user",
            actor_id=actor.user_id,
            action="support.case.message_added",
            resource_type="support_case",
            resource_id=row.id,
            request_id=workflow.request_id,
            outcome="success",
            details={"state": row.state, "version": row.version},
        )
        current.flush()
        _require_client_session(workflow, actor)
        return _case_stored_result(row, 200)

    _require_client_session(workflow, actor)
    try:
        result = execute_once(
            session,
            principal_id=actor.user_id,
            operation=f"support.case.reply:{case_id}",
            key=key,
            payload={
                "case_id": str(case_id),
                "expected_version": body.expected_version,
                "body_digest": workflow.protector.digest(
                    body.body, f"support.case.reply:{case_id}:member"
                ),
            },
            command=persist,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    row, version, state, updated_at = _case_from_result(session, result)
    if row.owner_id != actor.user_id:
        raise JourneyError("support_case_not_found", 404)
    view = _case_view(
        workflow,
        actor,
        row,
        snapshot_version=version,
        snapshot_state=state,
        snapshot_updated_at=updated_at,
    )
    _require_client_session(workflow, actor)
    return view


@client_router.post("/{case_id}/messages", response_model=SupportCaseView)
def add_client_message(
    case_id: UUID,
    body: SupportMessageCreate,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _client_actor(workflow)

        def write() -> SupportCaseView:
            return _client_reply(session, workflow, actor, case_id=case_id, body=body, key=key)

        return command(request, session, write)

    return execute(request, run)


@admin_router.get("", response_model=SupportCaseQueue)
def list_admin_cases(
    request: Request,
    response: Response,
    state: Literal["open", "closed"] | None = None,
    limit: PageLimit = 25,
    cursor: Cursor = None,
) -> SupportCaseQueue | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseQueue | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _admin_actor(workflow)

        def read() -> SupportCaseQueue:
            _require_admin_authority(workflow, actor, action="support.case.read")
            rows, next_cursor = _page_case_query(
                workflow, actor=actor, state=state, cursor=cursor, limit=limit
            )
            result = SupportCaseQueue(
                items=[
                    SupportCaseQueueItem(
                        case_id=row.id,
                        state=cast(Literal["open", "closed"], row.state),
                        version=row.version,
                        created_at=row.created_at,
                        updated_at=row.updated_at,
                    )
                    for row in rows
                ],
                next_cursor=next_cursor,
            )
            _require_admin_authority(workflow, actor, action="support.case.read")
            return result

        return command(request, session, read)

    return execute(request, run)


@admin_router.get("/{case_id}", response_model=SupportCaseView)
def read_admin_case(
    case_id: UUID,
    request: Request,
    response: Response,
    messages_limit: PageLimit = 50,
    messages_cursor: Cursor = None,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _admin_actor(workflow)

        def read() -> SupportCaseView:
            _require_admin_authority(workflow, actor, action="support.case.read", case_id=case_id)
            row = _admin_case(session, case_id=case_id)
            before = _decode_message_cursor(
                workflow,
                actor=actor,
                case_id=row.id,
                cursor=messages_cursor,
                version=row.version,
            )
            view = _case_view(
                workflow, actor, row, page_limit=messages_limit, before_version=before
            )
            _require_admin_authority(workflow, actor, action="support.case.read", case_id=case_id)
            return view

        return command(request, session, read)

    return execute(request, run)


@admin_router.post("/{case_id}/messages", response_model=SupportCaseView)
def add_admin_message(
    case_id: UUID,
    body: SupportMessageCreate,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _admin_actor(workflow)

        def write() -> SupportCaseView:
            _require_admin_authority(workflow, actor, action="support.case.reply", case_id=case_id)

            def persist(current: Session) -> StoredResult:
                _require_admin_authority(
                    workflow, actor, action="support.case.reply", case_id=case_id
                )
                row = _admin_case(current, case_id=case_id, lock=True)
                _require_admin_authority(
                    workflow, actor, action="support.case.reply", case_id=case_id
                )
                if row.version != body.expected_version:
                    raise JourneyError("support_case_version_conflict", 409)
                if row.state != "open":
                    raise JourneyError("support_case_closed", 409)
                now = current.scalar(select(func.clock_timestamp()))
                if now is None:
                    raise JourneyError("support_case_unavailable", 503)
                row.version += 1
                row.updated_at = now
                message_id = uuid4()
                current.add(
                    SupportCaseMessage(
                        id=message_id,
                        case_id=row.id,
                        sender_id=actor.user_id,
                        sender="support",
                        case_version=row.version,
                        body_ciphertext=workflow.protector.seal(
                            body.body, f"support.case:{row.id}:message:{message_id}:body"
                        ),
                        created_at=now,
                    )
                )
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="support.case.message_added",
                    resource_type="support_case",
                    resource_id=row.id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"state": row.state, "version": row.version},
                )
                _notify_owner(workflow, row, audit.id)
                current.flush()
                _require_admin_authority(
                    workflow, actor, action="support.case.reply", case_id=case_id
                )
                return _case_stored_result(row, 200)

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"support.case.reply:{case_id}",
                    key=key,
                    payload={
                        "case_id": str(case_id),
                        "sender": "support",
                        "expected_version": body.expected_version,
                        "body_digest": workflow.protector.digest(
                            body.body, f"support.case.reply:{case_id}:support"
                        ),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            row, version, state, updated_at = _case_from_result(session, result)
            view = _case_view(
                workflow,
                actor,
                row,
                snapshot_version=version,
                snapshot_state=state,
                snapshot_updated_at=updated_at,
            )
            _require_admin_authority(workflow, actor, action="support.case.reply", case_id=case_id)
            return view

        return command(request, session, write)

    return execute(request, run)


@admin_router.post("/{case_id}/status", response_model=SupportCaseView)
def change_admin_case_status(
    case_id: UUID,
    body: SupportCaseStatusChange,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SupportCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SupportCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _admin_actor(workflow)

        def write() -> SupportCaseView:
            _require_admin_authority(workflow, actor, action="support.case.status", case_id=case_id)

            def persist(current: Session) -> StoredResult:
                _require_admin_authority(
                    workflow, actor, action="support.case.status", case_id=case_id
                )
                row = _admin_case(current, case_id=case_id, lock=True)
                _require_admin_authority(
                    workflow, actor, action="support.case.status", case_id=case_id
                )
                if row.version != body.expected_version:
                    raise JourneyError("support_case_version_conflict", 409)
                if row.state == body.state:
                    _require_admin_authority(
                        workflow, actor, action="support.case.status", case_id=case_id
                    )
                    return _case_stored_result(row, 200)
                now = current.scalar(select(func.clock_timestamp()))
                if now is None:
                    raise JourneyError("support_case_unavailable", 503)
                previous = row.state
                row.state = body.state
                row.version += 1
                row.updated_at = now
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="support.case.status_changed",
                    resource_type="support_case",
                    resource_id=row.id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "state": row.state,
                        "previous_state": previous,
                        "version": row.version,
                    },
                )
                _notify_owner(workflow, row, audit.id)
                current.flush()
                _require_admin_authority(
                    workflow, actor, action="support.case.status", case_id=case_id
                )
                return _case_stored_result(row, 200)

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"support.case.status:{case_id}",
                    key=key,
                    payload={"case_id": str(case_id), **body.model_dump(mode="json")},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            row, version, state, updated_at = _case_from_result(session, result)
            view = _case_view(
                workflow,
                actor,
                row,
                snapshot_version=version,
                snapshot_state=state,
                snapshot_updated_at=updated_at,
            )
            _require_admin_authority(workflow, actor, action="support.case.status", case_id=case_id)
            return view

        return command(request, session, write)

    return execute(request, run)
