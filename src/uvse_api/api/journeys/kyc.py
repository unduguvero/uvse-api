"""Optional private KYC with actual persisted owner and scoped reviewer authority."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.compliance.contracts import get_kyc_snapshot
from uvse_api.domains.compliance.kyc.contracts import KycDocumentType, KycStatus
from uvse_api.domains.compliance.kyc.service import KycService
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor, resolve_token
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher

router = APIRouter(
    tags=["Private KYC"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 413, 422, 429, 503)},
)


class KycDocumentView(Contract):
    id: UUID
    document_type: KycDocumentType
    media_type: str
    byte_length: int
    created_at: datetime


class KycView(Contract):
    status: KycStatus
    revision: int
    documents: list[KycDocumentView]
    organization_id: UUID | None


class KycPendingCase(Contract):
    subject_id: UUID
    organization_id: UUID
    status: KycStatus
    revision: int
    document_count: Annotated[int, Field(strict=True, ge=1)]
    updated_at: datetime


class KycPendingResponse(Contract):
    cases: list[KycPendingCase]


class KycRevisionRequest(Contract):
    expected_revision: Annotated[int, Field(strict=True, ge=0)]


class KycReviewRequest(KycRevisionRequest):
    decision: Literal["verified", "needs_changes", "rejected"]
    reason_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.:-]{0,63}$")]


class PersistedKycAccess:
    def __init__(self, workflow: Workflow) -> None:
        self.workflow = workflow
        self.session = workflow.session

    def _business_scope(self, actor: AuthenticatedActor) -> UUID | None:
        self.workflow._hold_legal_publication()
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        record = self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if identity is None or record is None:
            raise PermissionError("kyc_access_denied")
        scope_id: UUID | None = None
        placement: Membership | AdminAssignment | PlatformGrant | None = None
        if (
            actor.audience == Audience.CLIENT
            and record.membership_id
            and not record.assignment_id
            and not record.platform_grant_id
        ):
            placement = self.session.scalar(
                select(Membership)
                .where(Membership.id == record.membership_id, Membership.user_id == actor.user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if placement is not None:
                scope_id = placement.group_id or placement.cbo_id
        elif (
            actor.audience == Audience.ADMIN
            and record.assignment_id
            and not record.membership_id
            and not record.platform_grant_id
        ):
            placement = self.session.scalar(
                select(AdminAssignment)
                .where(
                    AdminAssignment.id == record.assignment_id,
                    AdminAssignment.user_id == actor.user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if placement is not None:
                scope_id = placement.organization_id
        elif (
            actor.audience == Audience.ADMIN
            and record.platform_grant_id
            and not record.assignment_id
            and not record.membership_id
        ):
            placement = self.session.scalar(
                select(PlatformGrant)
                .where(
                    PlatformGrant.id == record.platform_grant_id,
                    PlatformGrant.user_id == actor.user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        scope = self.workflow.organizations.scope(scope_id, lock=True) if scope_id else None
        clock = _clock(self.session)
        status = (
            placement.status
            if isinstance(placement, PlatformGrant)
            else placement.state
            if placement
            else None
        )
        if (
            actor.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or record.purpose != SessionPurpose.BUSINESS
            or not matches_actor(record, actor)
            or live_session(self.session, actor.session_id, now=clock) is None
            or placement is None
            or status != "active"
            or placement.revoked_at is not None
            or placement.starts_at > clock
            or (placement.expires_at is not None and placement.expires_at <= clock)
            or (scope_id is not None and scope is None)
        ):
            raise PermissionError("kyc_access_denied")
        return scope_id

    def owner_scope(self, actor: AuthenticatedActor) -> UUID | None:
        if actor.purpose == SessionPurpose.ONBOARDING:
            source = self.workflow.source(actor)
            lock_onboarding_subject(self.session, actor, require_verified=True)
            if not self.workflow.legal.has_current_consent(actor.user_id):
                raise PermissionError("kyc_access_denied")
            return source.scope.organization_id if source.scope else None
        return self._business_scope(actor)

    def authorize_access(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        organization_id: UUID | None,
        review: bool,
    ) -> bool:
        if subject_id == actor.user_id:
            return not review and self.owner_scope(actor) == organization_id
        if (
            actor.audience != Audience.ADMIN
            or actor.purpose != SessionPurpose.BUSINESS
            or organization_id is None
        ):
            return False
        self._business_scope(actor)
        scope = self.workflow.organizations.scope(organization_id, lock=True)
        return scope is not None and self.workflow.authorizer.authorize(
            actor,
            "kyc.review",
            ResourceScope(
                "kyc_case",
                resource_id=subject_id,
                organization_id=organization_id,
                tenant_id=scope.foundation_id,
            ),
        )

    def authorize_review_scope(self, actor: AuthenticatedActor, *, organization_id: UUID) -> bool:
        if actor.audience != Audience.ADMIN or actor.purpose != SessionPurpose.BUSINESS:
            return False
        self._business_scope(actor)
        scope = self.workflow.organizations.scope(organization_id, lock=True)
        if scope is None:
            return False
        return self.workflow.authorizer.authorize(
            actor,
            "kyc.review",
            ResourceScope(
                "kyc_case",
                organization_id=scope.organization_id,
                tenant_id=scope.foundation_id,
            ),
        )


class KycWorkflow(Workflow):
    def kyc(self, *, private_bytes: bool = False) -> KycService:
        cipher = None
        if private_bytes:
            key = self.settings.private_asset_encryption_key
            if key is None:
                raise JourneyError("private_storage_configuration_required", 503)
            try:
                cipher = PrivateAssetCipher(key)
            except ValueError:
                raise JourneyError("private_storage_configuration_required", 503) from None
        return KycService(self.session, cipher, PersistedKycAccess(self))

    def kyc_actor(self, audience: Audience) -> AuthenticatedActor:
        self.hold_business_legal()
        value = self.request.headers.get("authorization", "")
        scheme, _, token = value.partition(" ")
        actor = (
            resolve_token(self.session, token, expected_audience=audience)
            if scheme.lower() == "bearer"
            else None
        )
        if actor is None:
            raise JourneyError("authentication_required", 401)
        if actor.purpose not in {SessionPurpose.ONBOARDING, SessionPurpose.BUSINESS}:
            raise JourneyError("session_purpose_denied", 403)
        if actor.purpose == SessionPurpose.BUSINESS:
            self.require_current_legal(actor.user_id)
        return actor


@router.get("/admin/kyc/pending", response_model=KycPendingResponse)
def pending_kyc(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> KycPendingResponse | JSONResponse:
    def run(session: Session) -> KycPendingResponse | JSONResponse:
        workflow = KycWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("kyc_queue", str(actor.user_id), limit=120)
        return command(
            request,
            session,
            lambda: KycPendingResponse(
                cases=[
                    KycPendingCase.model_validate(case, from_attributes=True)
                    for case in workflow.kyc().pending_for_review(
                        actor, organization_id=organization_id, limit=limit
                    )
                ]
            ),
        )

    return execute(request, run)


def _read(request: Request, audience: Audience, *, onboarding: bool) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        w = KycWorkflow(session, request)
        actor = w.actor(audience, business=not onboarding)

        def read() -> KycView:
            access = PersistedKycAccess(w)
            scope = access.owner_scope(actor)
            snapshot = get_kyc_snapshot(session, actor.user_id, lock=True)
            if snapshot.revision and snapshot.organization_id != scope:
                raise PermissionError("kyc_access_denied")
            access.owner_scope(actor)
            return KycView.model_validate(snapshot)

        return command(request, session, read)

    return execute(request, run)


@router.get("/onboarding/{audience}/kyc", response_model=KycView)
def read_onboarding_kyc(audience: Audience, request: Request) -> KycView | JSONResponse:
    return _read(request, audience, onboarding=True)


@router.get("/kyc/{audience}", response_model=KycView)
def read_business_kyc(audience: Audience, request: Request) -> KycView | JSONResponse:
    return _read(request, audience, onboarding=False)


def _skip(
    request: Request, audience: Audience, body: KycRevisionRequest, *, onboarding: bool
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        w = KycWorkflow(session, request)
        a = w.actor(audience, business=not onboarding)
        w.budget("kyc_skip", str(a.user_id), limit=30)

        def change() -> KycView:
            result = w.kyc().skip(
                a, expected_revision=body.expected_revision, request_id=w.request_id
            )
            if onboarding:
                w.state(audience)
            return KycView.model_validate(result)

        return command(request, session, change)

    return execute(request, run)


@router.post("/onboarding/{audience}/kyc/skip", response_model=KycView)
def skip_onboarding_kyc(
    audience: Audience, body: KycRevisionRequest, request: Request
) -> KycView | JSONResponse:
    return _skip(request, audience, body, onboarding=True)


@router.post("/kyc/{audience}/skip", response_model=KycView)
def skip_business_kyc(
    audience: Audience, body: KycRevisionRequest, request: Request
) -> KycView | JSONResponse:
    return _skip(request, audience, body, onboarding=False)


def _upload(
    request: Request,
    audience: Audience,
    document_type: KycDocumentType,
    expected_revision: int,
    body: bytes,
    *,
    onboarding: bool,
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        w = KycWorkflow(session, request)
        a = w.actor(audience, business=not onboarding)
        w.budget("kyc_upload", str(a.user_id), limit=20)

        def change() -> KycView:
            result = w.kyc(private_bytes=True).upload(
                a,
                document_type=document_type.value,
                content=body,
                content_type=request.headers.get("content-type", ""),
                expected_revision=expected_revision,
                request_id=w.request_id,
            )
            if onboarding:
                w.state(audience)
            return KycView.model_validate(result)

        return command(request, session, change)

    return execute(request, run)


@router.put("/onboarding/{audience}/kyc/documents/{document_type}", response_model=KycView)
def upload_onboarding_kyc(
    audience: Audience,
    document_type: KycDocumentType,
    request: Request,
    expected_revision: Annotated[int, Query(ge=0)],
    body: Annotated[bytes, Body(media_type="application/octet-stream")],
) -> KycView | JSONResponse:
    return _upload(request, audience, document_type, expected_revision, body, onboarding=True)


@router.put("/kyc/{audience}/documents/{document_type}", response_model=KycView)
def upload_business_kyc(
    audience: Audience,
    document_type: KycDocumentType,
    request: Request,
    expected_revision: Annotated[int, Query(ge=0)],
    body: Annotated[bytes, Body(media_type="application/octet-stream")],
) -> KycView | JSONResponse:
    return _upload(request, audience, document_type, expected_revision, body, onboarding=False)


@router.get("/kyc/{audience}/documents/{asset_id}", response_class=Response)
def download_kyc(audience: Audience, asset_id: UUID, request: Request) -> Response:
    def run(session: Session) -> Response:
        w = KycWorkflow(session, request)
        a = w.kyc_actor(audience)
        w.budget("kyc_download", str(a.user_id), limit=60)

        def download() -> Response:
            try:
                document = w.kyc(private_bytes=True).download(
                    a, asset_id=asset_id, request_id=w.request_id
                )
            except PermissionError:
                # Commit a metadata-only security record while preserving the
                # same denial response for missing and out-of-scope assets.
                append_audit(
                    session,
                    actor_type="user",
                    actor_id=a.user_id,
                    action="compliance.kyc.document_access_denied",
                    resource_type="kyc_asset",
                    resource_id=asset_id,
                    scope_id=None,
                    request_id=w.request_id,
                    outcome="denied",
                    details={"reason_code": "access_denied"},
                )
                return error_response(request, JourneyError("access_denied", 403))
            return Response(
                document.content,
                media_type=document.media_type,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'attachment; filename="{asset_id}.{"png" if document.media_type == "image/png" else "jpg"}"',
                },
            )

        return command(request, session, download)

    return execute(request, run)


@router.get("/admin/kyc/{subject_id}", response_model=KycView)
def admin_read_kyc(subject_id: UUID, request: Request) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        w = KycWorkflow(session, request)
        a = w.actor(Audience.ADMIN, business=True)

        def read() -> KycView:
            hint = get_kyc_snapshot(session, subject_id)
            access = PersistedKycAccess(w)
            if not access.authorize_access(
                a, subject_id=subject_id, organization_id=hint.organization_id, review=True
            ):
                raise PermissionError("kyc_access_denied")
            snapshot = get_kyc_snapshot(session, subject_id, lock=True)
            if not access.authorize_access(
                a, subject_id=subject_id, organization_id=snapshot.organization_id, review=True
            ):
                raise PermissionError("kyc_access_denied")
            return KycView.model_validate(snapshot)

        return command(request, session, read)

    return execute(request, run)


@router.post("/admin/kyc/{subject_id}/review", response_model=KycView)
def review_kyc(
    subject_id: UUID, body: KycReviewRequest, request: Request
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        w = KycWorkflow(session, request)
        a = w.actor(Audience.ADMIN, business=True)
        w.budget("kyc_review", str(a.user_id), limit=60)
        return command(
            request,
            session,
            lambda: KycView.model_validate(
                w.kyc().review(
                    a,
                    subject_id=subject_id,
                    decision=body.decision,
                    expected_revision=body.expected_revision,
                    reason_code=body.reason_code,
                    request_id=w.request_id,
                )
            ),
        )

    return execute(request, run)
