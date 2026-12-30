"""Optional private KYC with actual persisted owner and scoped reviewer authority."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.compliance.contracts import get_kyc_snapshot
from uvse_api.domains.compliance.kyc.contracts import (
    KraPinStatus,
    KycDocumentSetType,
    KycDocumentType,
    KycStatus,
)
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
from uvse_api.integrations.private_storage.virus_scan import ClamdInstreamScanner

router = APIRouter(
    tags=["Private KYC"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 413, 422, 429, 503)},
)
_KYC_UPLOAD_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            media_type: {"schema": {"type": "string", "format": "binary"}}
            for media_type in ("image/jpeg", "image/png", "application/pdf")
        },
    }
}


class KycDocumentView(Contract):
    id: UUID
    document_type: KycDocumentType
    media_type: str
    byte_length: int
    created_at: datetime
    page_count: int | None = None


class KycView(Contract):
    status: KycStatus
    revision: int
    documents: list[KycDocumentView]
    organization_id: UUID | None
    document_set_type: KycDocumentSetType | None = None
    can_submit: bool = False
    combined_sides_confirmed: bool = False
    has_national_id_number: bool = False
    has_passport_number: bool = False
    kra_pin_status: KraPinStatus = KraPinStatus.NOT_PROVIDED
    has_kra_pin_certificate: bool = False


class KycReviewView(KycView):
    national_id_number: str | None = None
    passport_number: str | None = None
    kra_pin: str | None = None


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


class KycSubmitRequest(KycRevisionRequest):
    document_set_type: KycDocumentSetType
    confirm_combined_sides: bool = False
    national_id_number: Annotated[
        str | None, Field(default=None, max_length=32, pattern=r"^[0-9]+$")
    ]
    passport_number: Annotated[
        str | None, Field(default=None, max_length=32, pattern=r"^[A-Za-z0-9][A-Za-z0-9 -]*$")
    ]
    kra_pin: Annotated[str | None, Field(default=None, pattern=r"^[Aa][0-9]{9}[A-Za-z]$")]


class KycReviewRequest(KycRevisionRequest):
    decision: Literal["verified", "needs_changes", "rejected"]
    reason_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.:-]{0,63}$")]


class KycTaxPinReviewRequest(KycRevisionRequest):
    decision: Literal["verified", "needs_changes"]
    reason_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.:-]{0,63}$")]
    manual_check_completed: Literal[True]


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
            if review:
                return False
            if self.owner_scope(actor) == organization_id:
                return True
            if (
                actor.audience != Audience.CLIENT
                or actor.purpose != SessionPurpose.BUSINESS
                or organization_id is None
            ):
                return False
            membership_id = self.session.scalar(
                select(IdentitySession.membership_id).where(
                    IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id
                )
            )
            return (
                membership_id is not None
                and self.session.scalar(
                    select(
                        func.uvse_member_original_scope_branch(
                            organization_id, None, membership_id, actor.user_id
                        )
                    )
                )
                is not None
            )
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
        scanner = None
        allow_pdf_without_scanner = False
        if private_bytes:
            key = self.settings.private_asset_encryption_key
            if key is None:
                raise JourneyError("private_storage_configuration_required", 503)
            try:
                cipher = PrivateAssetCipher(key)
            except ValueError:
                raise JourneyError("private_storage_configuration_required", 503) from None
            socket_path = self.settings.kyc_clamd_socket_path
            if socket_path is not None:
                try:
                    scanner = ClamdInstreamScanner(socket_path=socket_path)
                except ValueError:
                    raise JourneyError("private_storage_configuration_required", 503) from None
            else:
                allow_pdf_without_scanner = self.settings.kyc_pdf_manual_review_without_scanner
        return KycService(
            self.session,
            cipher,
            PersistedKycAccess(self),
            scanner,
            allow_pdf_without_scanner=allow_pdf_without_scanner,
        )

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
            access.owner_scope(actor)
            snapshot = get_kyc_snapshot(session, actor.user_id, lock=True)
            if snapshot.revision and not access.authorize_access(
                actor,
                subject_id=actor.user_id,
                organization_id=snapshot.organization_id,
                review=False,
            ):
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
    replace_submission: bool,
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
                replace_submission=replace_submission,
            )
            if onboarding:
                w.state(audience)
            return KycView.model_validate(result)

        return command(request, session, change)

    return execute(request, run)


@router.put(
    "/onboarding/{audience}/kyc/documents/{document_type}",
    response_model=KycView,
    openapi_extra=_KYC_UPLOAD_OPENAPI,
)
def upload_onboarding_kyc(
    audience: Audience,
    document_type: KycDocumentType,
    request: Request,
    expected_revision: Annotated[int, Query(ge=0)],
    body: Annotated[bytes, Body(media_type="application/pdf")],
    replace_submission: bool = False,
) -> KycView | JSONResponse:
    return _upload(
        request,
        audience,
        document_type,
        expected_revision,
        body,
        onboarding=True,
        replace_submission=replace_submission,
    )


@router.put(
    "/kyc/{audience}/documents/{document_type}",
    response_model=KycView,
    openapi_extra=_KYC_UPLOAD_OPENAPI,
)
def upload_business_kyc(
    audience: Audience,
    document_type: KycDocumentType,
    request: Request,
    expected_revision: Annotated[int, Query(ge=0)],
    body: Annotated[bytes, Body(media_type="application/pdf")],
    replace_submission: bool = False,
) -> KycView | JSONResponse:
    return _upload(
        request,
        audience,
        document_type,
        expected_revision,
        body,
        onboarding=False,
        replace_submission=replace_submission,
    )


def _submit(
    request: Request,
    audience: Audience,
    body: KycSubmitRequest,
    *,
    onboarding: bool,
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        workflow = KycWorkflow(session, request)
        actor = workflow.actor(audience, business=not onboarding)
        workflow.budget("kyc_submit", str(actor.user_id), limit=20)

        def change() -> KycView:
            result = workflow.kyc(private_bytes=True).submit(
                actor,
                document_set_type=body.document_set_type.value,
                national_id_number=body.national_id_number,
                passport_number=body.passport_number,
                kra_pin=body.kra_pin,
                confirm_combined_sides=body.confirm_combined_sides,
                expected_revision=body.expected_revision,
                request_id=workflow.request_id,
            )
            if onboarding:
                workflow.state(audience)
            return KycView.model_validate(result)

        return command(request, session, change)

    return execute(request, run)


@router.post("/onboarding/{audience}/kyc/submit", response_model=KycView)
def submit_onboarding_kyc(
    audience: Audience, body: KycSubmitRequest, request: Request
) -> KycView | JSONResponse:
    return _submit(request, audience, body, onboarding=True)


@router.post("/kyc/{audience}/submit", response_model=KycView)
def submit_business_kyc(
    audience: Audience, body: KycSubmitRequest, request: Request
) -> KycView | JSONResponse:
    return _submit(request, audience, body, onboarding=False)


def _remove_document(
    request: Request,
    audience: Audience,
    asset_id: UUID,
    body: KycRevisionRequest,
    *,
    onboarding: bool,
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        workflow = KycWorkflow(session, request)
        actor = workflow.actor(audience, business=not onboarding)
        workflow.budget("kyc_upload", str(actor.user_id), limit=20)

        def change() -> KycView:
            snapshot = workflow.kyc().remove(
                actor,
                asset_id=asset_id,
                expected_revision=body.expected_revision,
                request_id=workflow.request_id,
            )
            if onboarding:
                workflow.state(audience)
            return KycView.model_validate(snapshot)

        return command(request, session, change)

    return execute(request, run)


@router.delete("/onboarding/{audience}/kyc/documents/{asset_id}", response_model=KycView)
def remove_onboarding_kyc(
    audience: Audience,
    asset_id: UUID,
    body: KycRevisionRequest,
    request: Request,
) -> KycView | JSONResponse:
    return _remove_document(request, audience, asset_id, body, onboarding=True)


@router.delete("/kyc/{audience}/documents/{asset_id}", response_model=KycView)
def remove_business_kyc(
    audience: Audience,
    asset_id: UUID,
    body: KycRevisionRequest,
    request: Request,
) -> KycView | JSONResponse:
    return _remove_document(request, audience, asset_id, body, onboarding=False)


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
                    "Content-Disposition": f'attachment; filename="{asset_id}.{"png" if document.media_type == "image/png" else "pdf" if document.media_type == "application/pdf" else "jpg"}"',
                },
            )

        return command(request, session, download)

    return execute(request, run)


@router.get("/admin/kyc/{subject_id}", response_model=KycReviewView)
def admin_read_kyc(subject_id: UUID, request: Request) -> KycReviewView | JSONResponse:
    def run(session: Session) -> KycReviewView | JSONResponse:
        w = KycWorkflow(session, request)
        a = w.actor(Audience.ADMIN, business=True)

        def read() -> KycReviewView:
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
            sensitive = w.kyc(private_bytes=True).reviewer_sensitive_details(
                a, subject_id=subject_id, request_id=w.request_id
            )
            return KycReviewView(
                **KycView.model_validate(snapshot).model_dump(),
                national_id_number=sensitive.national_id_number,
                passport_number=sensitive.passport_number,
                kra_pin=sensitive.kra_pin,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("/admin/kyc/{subject_id}/kra-pin-review", response_model=KycView)
def review_kyc_kra_pin(
    subject_id: UUID, body: KycTaxPinReviewRequest, request: Request
) -> KycView | JSONResponse:
    def run(session: Session) -> KycView | JSONResponse:
        workflow = KycWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("kyc_review", str(actor.user_id), limit=60)
        return command(
            request,
            session,
            lambda: KycView.model_validate(
                workflow.kyc().review_tax_pin(
                    actor,
                    subject_id=subject_id,
                    decision=body.decision,
                    expected_revision=body.expected_revision,
                    reason_code=body.reason_code,
                    manual_check_completed=body.manual_check_completed,
                    request_id=workflow.request_id,
                )
            ),
        )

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
