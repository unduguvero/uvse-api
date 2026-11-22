"""Mutually confirmed links between separately authenticated Client/Admin identities."""

from datetime import datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.compliance.kyc.models import KycCase
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService

router = APIRouter(
    tags=["Identity links"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class IdentityLinkCreate(Contract):
    target_email: Annotated[str, Field(min_length=3, max_length=320)]
    target_audience: Audience


class IdentityUnlinkCreate(Contract):
    target_identity_id: UUID
    target_audience: Audience


class IdentityLinkAcknowledgement(Contract):
    completed: bool = True


class IdentityLinkRequestAcknowledgement(Contract):
    requested: bool = True


class IdentityLinkPendingItem(Contract):
    request_id: UUID
    kind: str
    created_at: datetime
    expires_at: datetime


class IdentityLinkPendingResponse(Contract):
    items: list[IdentityLinkPendingItem]


class IdentityLinkedAccount(Contract):
    identity_id: UUID
    audience: Audience


class IdentityLinkedAccountsResponse(Contract):
    items: list[IdentityLinkedAccount]


def _active_verified_identity(session: Session, identity_id: UUID, now: datetime) -> bool:
    identity = session.scalar(
        select(Identity).where(Identity.id == identity_id).execution_options(populate_existing=True)
    )
    case = session.scalar(
        select(KycCase)
        .where(KycCase.user_id == identity_id)
        .execution_options(populate_existing=True)
    )
    return bool(
        identity is not None
        and identity.status == "active"
        and identity.email_verified_at is not None
        and identity.email_verified_at <= now
        and case is not None
        and case.state == "verified"
    )


def _require_fresh_totp(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _notify(
    session: Session,
    *,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    resource_type: str,
    resource_id: UUID,
    audit_id: UUID,
) -> None:
    NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=uuid4(),
            recipient_id=recipient_id,
            audience=audience,
            notice_kind=notice_kind,
            resource_type=resource_type,
            resource_id=resource_id,
        ),
        audit_record_id=audit_id,
    )


@router.post(
    "/{audience}/identity-links", response_model=IdentityLinkRequestAcknowledgement, status_code=202
)
def request_identity_link(
    audience: Audience,
    body: IdentityLinkCreate,
    request: Request,
) -> IdentityLinkRequestAcknowledgement | JSONResponse:
    def run(session: Session) -> IdentityLinkRequestAcknowledgement | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("identity_link_request", str(actor.user_id), limit=5)

        def create() -> IdentityLinkRequestAcknowledgement:
            _require_fresh_totp(workflow, actor)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("identity_link_unavailable", 503)
            if body.target_audience == actor.audience or not _active_verified_identity(
                session, actor.user_id, now
            ):
                raise JourneyError("identity_link_unavailable", 409)
            target = session.scalar(
                select(Identity)
                .where(func.lower(Identity.email) == body.target_email.strip().lower())
                .with_for_update(read=True)
            )
            # The response is identical when there is no eligible target identity.
            if (
                target is None
                or target.id == actor.user_id
                or not _active_verified_identity(session, target.id, now)
            ):
                return IdentityLinkRequestAcknowledgement()
            existing = session.scalar(
                select(IdentityLinkRequest).where(
                    IdentityLinkRequest.kind == "link",
                    IdentityLinkRequest.state == "pending",
                    IdentityLinkRequest.requester_id == actor.user_id,
                    IdentityLinkRequest.target_id == target.id,
                )
            )
            if existing is not None:
                return IdentityLinkRequestAcknowledgement()
            request_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="identity.link.requested",
                resource_type="identity_link_request",
                resource_id=request_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"audience": body.target_audience.value, "purpose": "person_link"},
            )
            link_request = IdentityLinkRequest(
                id=request_id,
                kind="link",
                requester_id=actor.user_id,
                target_id=target.id,
                requester_audience=actor.audience.value,
                target_audience=body.target_audience.value,
                audit_record_id=audit.id,
                expires_at=now + timedelta(days=7),
            )
            session.add(link_request)
            session.flush()
            _notify(
                session,
                recipient_id=target.id,
                audience=body.target_audience,
                notice_kind="identity.link.requested",
                resource_type="identity_link_request",
                resource_id=request_id,
                audit_id=audit.id,
            )
            return IdentityLinkRequestAcknowledgement()

        return command(request, session, create)

    return execute(request, run)


@router.get("/{audience}/identity-links/pending", response_model=IdentityLinkPendingResponse)
def list_pending_identity_links(
    audience: Audience,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> IdentityLinkPendingResponse | JSONResponse:
    def run(session: Session) -> IdentityLinkPendingResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("identity_link_pending", str(actor.user_id), limit=30)

        def read() -> IdentityLinkPendingResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("identity_link_unavailable", 503)
            rows = session.scalars(
                select(IdentityLinkRequest)
                .where(
                    IdentityLinkRequest.target_id == actor.user_id,
                    IdentityLinkRequest.target_audience == audience.value,
                    IdentityLinkRequest.state == "pending",
                    IdentityLinkRequest.expires_at > now,
                )
                .order_by(IdentityLinkRequest.created_at.desc(), IdentityLinkRequest.id.desc())
                .limit(limit)
            )
            return IdentityLinkPendingResponse(
                items=[
                    IdentityLinkPendingItem(
                        request_id=row.id,
                        kind=row.kind,
                        created_at=row.created_at,
                        expires_at=row.expires_at,
                    )
                    for row in rows
                ]
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/{audience}/identity-links/linked", response_model=IdentityLinkedAccountsResponse)
def list_linked_identity_accounts(
    audience: Audience,
    request: Request,
) -> IdentityLinkedAccountsResponse | JSONResponse:
    def run(session: Session) -> IdentityLinkedAccountsResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)

        def read() -> IdentityLinkedAccountsResponse:
            binding = session.scalar(
                select(IdentityPersonBinding).where(
                    IdentityPersonBinding.identity_id == actor.user_id
                )
            )
            if binding is None:
                return IdentityLinkedAccountsResponse(items=[])
            requests = session.scalars(
                select(IdentityLinkRequest)
                .where(
                    IdentityLinkRequest.person_id == binding.person_id,
                    IdentityLinkRequest.kind == "link",
                    IdentityLinkRequest.state == "accepted",
                )
                .order_by(IdentityLinkRequest.created_at)
            )
            active_ids = set(
                session.scalars(
                    select(IdentityPersonBinding.identity_id).where(
                        IdentityPersonBinding.person_id == binding.person_id
                    )
                )
            )
            linked: dict[UUID, Audience] = {}
            for link_request in requests:
                if link_request.requester_id == actor.user_id:
                    if link_request.target_id in active_ids:
                        linked[link_request.target_id] = Audience(link_request.target_audience)
                elif link_request.target_id == actor.user_id:
                    if link_request.requester_id in active_ids:
                        linked[link_request.requester_id] = Audience(
                            link_request.requester_audience
                        )
            return IdentityLinkedAccountsResponse(
                items=[
                    IdentityLinkedAccount(identity_id=identity_id, audience=linked[identity_id])
                    for identity_id in sorted(linked, key=str)
                ]
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/{audience}/identity-links/{request_id}/accept", response_model=IdentityLinkAcknowledgement
)
def accept_identity_link(
    audience: Audience,
    request_id: UUID,
    request: Request,
) -> IdentityLinkAcknowledgement | JSONResponse:
    def run(session: Session) -> IdentityLinkAcknowledgement | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)

        def accept() -> IdentityLinkAcknowledgement:
            _require_fresh_totp(workflow, actor)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("identity_link_unavailable", 503)
            row = session.scalar(
                select(IdentityLinkRequest)
                .where(
                    IdentityLinkRequest.id == request_id,
                    IdentityLinkRequest.target_id == actor.user_id,
                    IdentityLinkRequest.target_audience == audience.value,
                )
                .with_for_update()
            )
            if row is None:
                raise JourneyError("identity_link_unavailable", 404)
            if row.state != "pending" or row.expires_at <= now:
                raise JourneyError("identity_link_revision_conflict", 409)
            workflow.person_links.lock_identities((row.requester_id, actor.user_id))
            if not _active_verified_identity(
                session, actor.user_id, now
            ) or not _active_verified_identity(session, row.requester_id, now):
                raise JourneyError("identity_link_verification_required", 409)
            requester_binding = session.scalar(
                select(IdentityPersonBinding)
                .where(IdentityPersonBinding.identity_id == row.requester_id)
                .with_for_update()
            )
            target_binding = session.scalar(
                select(IdentityPersonBinding)
                .where(IdentityPersonBinding.identity_id == actor.user_id)
                .with_for_update()
            )
            if (
                requester_binding is not None
                and target_binding is not None
                and requester_binding.person_id != target_binding.person_id
            ):
                raise JourneyError("identity_link_manual_review_required", 409)
            person_id = (
                requester_binding.person_id
                if requester_binding is not None
                else target_binding.person_id
                if target_binding is not None
                else uuid4()
            )
            if requester_binding is None and target_binding is None:
                session.add(VerifiedPerson(id=person_id, verification_method="manual_photo_id"))
                session.flush()
            if requester_binding is None:
                session.add(
                    IdentityPersonBinding(person_id=person_id, identity_id=row.requester_id)
                )
            if target_binding is None:
                session.add(IdentityPersonBinding(person_id=person_id, identity_id=actor.user_id))
            row.person_id = person_id
            row.state = "accepted"
            row.accepted_at = now
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="identity.link.accepted",
                resource_type="verified_person",
                resource_id=person_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "person_link"},
            )
            for identity_id, notify_audience in (
                (actor.user_id, audience),
                (row.requester_id, Audience(row.requester_audience)),
            ):
                session.add(
                    IdentityPersonEvent(
                        person_id=person_id,
                        identity_id=identity_id,
                        request_id=row.id,
                        event_type="linked",
                        actor_id=actor.user_id,
                        audience=audience.value,
                        audit_record_id=audit.id,
                    )
                )
                _notify(
                    session,
                    recipient_id=identity_id,
                    audience=notify_audience,
                    notice_kind="identity.link.accepted",
                    resource_type="verified_person",
                    resource_id=person_id,
                    audit_id=audit.id,
                )
            return IdentityLinkAcknowledgement()

        return command(request, session, accept)

    return execute(request, run)


@router.post(
    "/{audience}/identity-links/{request_id}/decline",
    response_model=IdentityLinkAcknowledgement,
)
def decline_identity_link(
    audience: Audience,
    request_id: UUID,
    request: Request,
) -> IdentityLinkAcknowledgement | JSONResponse:
    def run(session: Session) -> IdentityLinkAcknowledgement | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)

        def decline() -> IdentityLinkAcknowledgement:
            _require_fresh_totp(workflow, actor)
            row = session.scalar(
                select(IdentityLinkRequest)
                .where(
                    IdentityLinkRequest.id == request_id,
                    IdentityLinkRequest.target_id == actor.user_id,
                    IdentityLinkRequest.target_audience == audience.value,
                    IdentityLinkRequest.state == "pending",
                )
                .with_for_update()
            )
            if row is None:
                raise JourneyError("identity_link_unavailable", 404)
            row.state = "declined"
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=(
                    "identity.link.unlink_declined"
                    if row.kind == "unlink"
                    else "identity.link.declined"
                ),
                resource_type="identity_link_request",
                resource_id=row.id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "person_unlink" if row.kind == "unlink" else "person_link"},
            )
            _notify(
                session,
                recipient_id=row.requester_id,
                audience=Audience(row.requester_audience),
                notice_kind="identity.link.declined",
                resource_type="identity_link_request",
                resource_id=row.id,
                audit_id=audit.id,
            )
            return IdentityLinkAcknowledgement()

        return command(request, session, decline)

    return execute(request, run)


@router.post(
    "/{audience}/identity-links/unlink-request",
    response_model=IdentityLinkRequestAcknowledgement,
    status_code=202,
)
def request_identity_unlink(
    audience: Audience,
    body: IdentityUnlinkCreate,
    request: Request,
) -> IdentityLinkRequestAcknowledgement | JSONResponse:
    def run(session: Session) -> IdentityLinkRequestAcknowledgement | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)

        def create() -> IdentityLinkRequestAcknowledgement:
            _require_fresh_totp(workflow, actor)
            if body.target_audience == actor.audience or body.target_identity_id == actor.user_id:
                raise JourneyError("identity_link_unavailable", 404)
            bindings = session.scalars(
                select(IdentityPersonBinding)
                .where(
                    IdentityPersonBinding.identity_id.in_([actor.user_id, body.target_identity_id])
                )
                .with_for_update()
            ).all()
            by_identity = {binding.identity_id: binding for binding in bindings}
            own = by_identity.get(actor.user_id)
            target = by_identity.get(body.target_identity_id)
            if own is None or target is None or own.person_id != target.person_id:
                raise JourneyError("identity_link_unavailable", 404)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("identity_link_unavailable", 503)
            request_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="identity.link.unlink_requested",
                resource_type="identity_link_request",
                resource_id=request_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"audience": body.target_audience.value, "purpose": "person_unlink"},
            )
            row = IdentityLinkRequest(
                id=request_id,
                kind="unlink",
                requester_id=actor.user_id,
                target_id=body.target_identity_id,
                requester_audience=audience.value,
                target_audience=body.target_audience.value,
                person_id=own.person_id,
                audit_record_id=audit.id,
                expires_at=now + timedelta(days=7),
            )
            session.add(row)
            session.flush()
            _notify(
                session,
                recipient_id=body.target_identity_id,
                audience=body.target_audience,
                notice_kind="identity.link.unlink_requested",
                resource_type="identity_link_request",
                resource_id=request_id,
                audit_id=audit.id,
            )
            return IdentityLinkRequestAcknowledgement()

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/{audience}/identity-links/{request_id}/unlink-accept",
    response_model=IdentityLinkAcknowledgement,
)
def accept_identity_unlink(
    audience: Audience,
    request_id: UUID,
    request: Request,
) -> IdentityLinkAcknowledgement | JSONResponse:
    def run(session: Session) -> IdentityLinkAcknowledgement | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)

        def accept() -> IdentityLinkAcknowledgement:
            _require_fresh_totp(workflow, actor)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("identity_link_unavailable", 503)
            row = session.scalar(
                select(IdentityLinkRequest)
                .where(
                    IdentityLinkRequest.id == request_id,
                    IdentityLinkRequest.kind == "unlink",
                    IdentityLinkRequest.target_id == actor.user_id,
                    IdentityLinkRequest.target_audience == audience.value,
                )
                .with_for_update()
            )
            if row is None:
                raise JourneyError("identity_link_unavailable", 404)
            if row.state != "pending" or row.expires_at <= now:
                raise JourneyError("identity_link_revision_conflict", 409)
            if row.person_id is None:
                raise JourneyError("identity_link_revision_conflict", 409)
            person_id = row.person_id
            bindings = session.scalars(
                select(IdentityPersonBinding)
                .where(IdentityPersonBinding.identity_id.in_([row.requester_id, actor.user_id]))
                .with_for_update()
            ).all()
            by_identity = {binding.identity_id: binding for binding in bindings}
            own = by_identity.get(row.requester_id)
            target = by_identity.get(actor.user_id)
            if (
                own is None
                or target is None
                or own.person_id != person_id
                or target.person_id != person_id
            ):
                raise JourneyError("identity_link_revision_conflict", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="identity.link.unlinked",
                resource_type="verified_person",
                resource_id=person_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "person_unlink"},
            )
            row.state = "accepted"
            row.accepted_at = now
            session.delete(own)
            session.add(
                IdentityPersonEvent(
                    person_id=person_id,
                    identity_id=row.requester_id,
                    request_id=row.id,
                    event_type="unlinked",
                    actor_id=actor.user_id,
                    audience=audience.value,
                    audit_record_id=audit.id,
                )
            )
            for identity_id, notify_audience in (
                (row.requester_id, Audience(row.requester_audience)),
                (actor.user_id, audience),
            ):
                _notify(
                    session,
                    recipient_id=identity_id,
                    audience=notify_audience,
                    notice_kind="identity.link.unlinked",
                    resource_type="verified_person",
                    resource_id=person_id,
                    audit_id=audit.id,
                )
            return IdentityLinkAcknowledgement()

        return command(request, session, accept)

    return execute(request, run)
