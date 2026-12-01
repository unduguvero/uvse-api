"""Branch-scoped financial eligibility policy administration."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool, StrictInt
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.policies.models import (
    FinanceEligibilityMemberSnapshot,
    FinanceEligibilityPolicy,
)
from uvse_api.domains.finance.policies.service import (
    create_eligibility_policy_draft,
    publish_eligibility_policy,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope, ScopedRole
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance eligibility"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class EligibilityPolicyDraftRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=0)]
    kyc_required: StrictBool
    activation_fee_required: StrictBool
    grace_period_seconds: Annotated[StrictInt, Field(ge=0)]
    notice_effective_at: datetime | None


class EligibilityPolicyPublishRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class EligibilityPolicyView(Contract):
    policy_id: UUID
    branch_organization_id: UUID
    version: int
    state: Literal["draft", "published"]
    kyc_required: bool
    activation_fee_required: bool
    grace_period_seconds: int
    notice_effective_at: datetime | None
    created_at: datetime
    published_at: datetime | None
    effective_at: datetime | None


class EligibilityPolicyHistoryResponse(Contract):
    items: list[EligibilityPolicyView]


def _policy_view(row: FinanceEligibilityPolicy) -> EligibilityPolicyView:
    return EligibilityPolicyView(
        policy_id=row.id,
        branch_organization_id=row.branch_organization_id,
        version=row.version,
        state=row.state,  # type: ignore[arg-type]
        kyc_required=row.kyc_required,
        activation_fee_required=row.activation_fee_required,
        grace_period_seconds=row.grace_period_seconds,
        notice_effective_at=row.notice_effective_at,
        created_at=row.created_at,
        published_at=row.published_at,
        effective_at=row.effective_at,
    )


def _require_branch_policy_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    branch_organization_id: UUID,
    *,
    require_recent_mfa: bool = False,
) -> OrganizationScope:
    view = workflow.session_view(actor)
    scope = workflow.organizations.scope(branch_organization_id, lock=True)
    if (
        actor.audience != Audience.ADMIN
        or view.role != ScopedRole.BRANCH_ADMIN.value
        or view.organization_id != branch_organization_id
        or scope is None
        or scope.kind != OrganizationKind.BRANCH
        or not workflow.authorizer.authorize(
            actor,
            "finance.eligibility.manage",
            ResourceScope(
                "organization",
                resource_id=branch_organization_id,
                organization_id=branch_organization_id,
                tenant_id=scope.foundation_id,
            ),
        )
    ):
        raise JourneyError("finance_eligibility_access_denied", 403)
    if require_recent_mfa and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return scope


def _raise_policy_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_eligibility_policy_not_found": 404,
        "finance_eligibility_revision_conflict": 409,
        "finance_eligibility_scope_changed": 409,
        "finance_eligibility_notice_required": 422,
        "finance_eligibility_notice_not_future": 422,
        "finance_eligibility_schedule_invalid": 422,
        "finance_eligibility_policy_invalid": 422,
        "finance_clock_unavailable": 503,
    }
    code = str(error)
    raise JourneyError(
        code if code in status_by_code else "finance_eligibility_policy_unavailable",
        status_by_code.get(code, 503),
    ) from None


@router.get(
    "/admin/finance/branches/{branch_organization_id}/eligibility-policies",
    response_model=EligibilityPolicyHistoryResponse,
)
def read_eligibility_policy_history(
    branch_organization_id: UUID, request: Request
) -> EligibilityPolicyHistoryResponse | JSONResponse:
    def run(session: Session) -> EligibilityPolicyHistoryResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> EligibilityPolicyHistoryResponse:
            _require_branch_policy_scope(workflow, actor, branch_organization_id)
            rows = session.scalars(
                select(FinanceEligibilityPolicy)
                .where(FinanceEligibilityPolicy.branch_organization_id == branch_organization_id)
                .order_by(FinanceEligibilityPolicy.version.desc())
                .limit(50)
            )
            return EligibilityPolicyHistoryResponse(items=[_policy_view(row) for row in rows])

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/finance/branches/{branch_organization_id}/eligibility-policies/drafts",
    response_model=EligibilityPolicyView,
    status_code=201,
)
def create_eligibility_policy(
    branch_organization_id: UUID,
    body: EligibilityPolicyDraftRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> EligibilityPolicyView | JSONResponse:
    def run(session: Session) -> EligibilityPolicyView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create() -> EligibilityPolicyView:
            scope = _require_branch_policy_scope(
                workflow, actor, branch_organization_id, require_recent_mfa=True
            )

            def mutate(_current: Session) -> StoredResult:
                try:
                    row = create_eligibility_policy_draft(
                        session,
                        authority=workflow.organizations,
                        branch_scope=scope,
                        expected_version=body.expected_version,
                        kyc_required=body.kyc_required,
                        activation_fee_required=body.activation_fee_required,
                        grace_period_seconds=body.grace_period_seconds,
                        notice_effective_at=body.notice_effective_at,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                except ValueError as error:
                    _raise_policy_error(error)
                return StoredResult(201, _policy_view(row).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.eligibility.policy.draft.create:{branch_organization_id}",
                    key=idempotency_key,
                    payload={
                        "branch_organization_id": str(branch_organization_id),
                        **body.model_dump(mode="json"),
                    },
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return EligibilityPolicyView.model_validate(stored.body)

        _require_branch_policy_scope(
            workflow, actor, branch_organization_id, require_recent_mfa=True
        )
        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/finance/branches/{branch_organization_id}/eligibility-policies/{policy_id}/publish",
    response_model=EligibilityPolicyView,
)
def publish_eligibility_policy_route(
    branch_organization_id: UUID,
    policy_id: UUID,
    body: EligibilityPolicyPublishRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> EligibilityPolicyView | JSONResponse:
    def run(session: Session) -> EligibilityPolicyView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def publish() -> EligibilityPolicyView:
            _require_branch_policy_scope(
                workflow, actor, branch_organization_id, require_recent_mfa=True
            )

            def mutate(_current: Session) -> StoredResult:
                row = session.scalar(
                    select(FinanceEligibilityPolicy)
                    .where(
                        FinanceEligibilityPolicy.id == policy_id,
                        FinanceEligibilityPolicy.branch_organization_id == branch_organization_id,
                    )
                    .with_for_update()
                )
                if row is None:
                    raise JourneyError("finance_eligibility_policy_not_found", 404)
                if row.version != body.expected_version:
                    raise JourneyError("finance_eligibility_revision_conflict", 409)
                try:
                    published = publish_eligibility_policy(
                        session,
                        policy_id=policy_id,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                except ValueError as error:
                    _raise_policy_error(error)

                if published.published_at is None or published.effective_at is None:
                    raise JourneyError("finance_eligibility_policy_unavailable", 503)
                memberships = session.scalars(
                    select(Membership)
                    .join(Organization, Organization.id == Membership.cbo_id)
                    .join(Identity, Identity.id == Membership.user_id)
                    .where(
                        Organization.parent_id == branch_organization_id,
                        Organization.parent_kind == OrganizationKind.BRANCH.value,
                        Organization.kind == OrganizationKind.CBO.value,
                        Identity.status == "active",
                        Membership.state == "active",
                        Membership.starts_at <= published.published_at,
                        Membership.revoked_at.is_(None),
                        or_(
                            Membership.expires_at.is_(None),
                            Membership.expires_at > published.published_at,
                        ),
                    )
                    .order_by(Membership.user_id, Membership.id)
                )
                audit_id = published.published_audit_record_id
                if audit_id is None:
                    raise JourneyError("finance_eligibility_policy_unavailable", 503)
                inbox = NotificationInboxService(session)
                seen_members: set[UUID] = set()
                for membership in memberships:
                    if membership.user_id in seen_members:
                        continue
                    seen_members.add(membership.user_id)
                    notification_id = None
                    notified_at = None
                    if published.kyc_required or published.activation_fee_required:
                        notification_id = inbox.enqueue(
                            NotificationEvent(
                                event_id=published.id,
                                recipient_id=membership.user_id,
                                audience=Audience.CLIENT,
                                notice_kind="finance.policy.changed",
                                resource_type="finance_eligibility_policy",
                                resource_id=published.id,
                                organization_id=branch_organization_id,
                            ),
                            audit_record_id=audit_id,
                        )
                        notified_at = published.published_at
                    session.add(
                        FinanceEligibilityMemberSnapshot(
                            id=uuid4(),
                            policy_id=published.id,
                            branch_organization_id=branch_organization_id,
                            branch_organization_kind=OrganizationKind.BRANCH.value,
                            membership_id=membership.id,
                            member_user_id=membership.user_id,
                            cbo_organization_id=membership.cbo_id,
                            kyc_required=published.kyc_required,
                            activation_fee_required=published.activation_fee_required,
                            grace_period_seconds=published.grace_period_seconds,
                            notice_effective_at=published.notice_effective_at,
                            effective_at=published.effective_at,
                            notified_at=notified_at,
                            notification_inbox_item_id=notification_id,
                        )
                    )
                return StoredResult(200, _policy_view(published).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.eligibility.policy.publish:{branch_organization_id}",
                    key=idempotency_key,
                    payload={
                        "branch_organization_id": str(branch_organization_id),
                        "policy_id": str(policy_id),
                        **body.model_dump(mode="json"),
                    },
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return EligibilityPolicyView.model_validate(stored.body)

        _require_branch_policy_scope(
            workflow, actor, branch_organization_id, require_recent_mfa=True
        )
        return command(request, session, publish)

    return execute(request, run)
