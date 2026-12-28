"""Scoped Foundation/Branch authoring and member reads for the Grow catalogue."""

from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, NoReturn, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, JsonValue, StrictInt, StringConstraints, model_validator
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.programs.contracts import (
    GrowProgramContent,
    GrowProgramEligibilityRules,
    GrowProgramRecurringContribution,
    evaluate_grow_program_membership_eligibility,
    grow_program_eligibility_rules_from_storage,
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramProposal,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.finance.programs.service import (
    accept_grow_program_terms,
    create_grow_program_draft,
    create_grow_program_revision,
    decide_grow_program_enrollment,
    decide_grow_program_proposal,
    decline_grow_program_invitation,
    enroll_grow_program_member,
    invite_grow_program_member,
    publish_grow_program_version,
    submit_grow_program_proposal,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Grow program catalogue"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class GrowProgramEligibilityRulesRequest(Contract):
    eligible_organization_ids: Annotated[list[UUID], Field(max_length=500)] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_unique_organizations(self) -> "GrowProgramEligibilityRulesRequest":
        if len(set(self.eligible_organization_ids)) != len(self.eligible_organization_ids):
            raise ValueError("grow_program_eligibility_rules_duplicate_organization")
        return self


class GrowProgramRecurringContributionView(Contract):
    amount_minor: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$")]
    frequency: Literal["weekly", "monthly"]
    first_due_at: AwareDatetime
    installments: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
    purpose: Literal["program_savings"] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    collection_window_seconds: Annotated[StrictInt, Field(ge=1, le=28 * 86_400)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    savings_limit_minor: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$")] | None = (
        Field(default=None, exclude_if=lambda value: value is None)
    )

    def terms(self) -> GrowProgramRecurringContribution:
        return GrowProgramRecurringContribution(
            int(self.amount_minor),
            self.frequency,
            self.first_due_at,
            self.installments,
            self.purpose,
            self.collection_window_seconds,
            int(self.savings_limit_minor) if self.savings_limit_minor is not None else None,
        )


class GrowProgramCatalogueContentRequest(Contract):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
    objective: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)
    ]
    sponsor: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
    eligibility: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)
    ]
    eligibility_rules: GrowProgramEligibilityRulesRequest | None = None
    capacity: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)] | None = None
    enrollment_mode: Literal["open", "invitation", "approval"]
    enrollment_opens_at: datetime
    enrollment_closes_at: datetime
    schedule: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
    ]
    budget_minor: Annotated[
        str | None,
        StringConstraints(pattern=r"^(0|[1-9][0-9]*)$", max_length=19),
    ] = None
    benefits: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)
    ]
    terms: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
    recurring_contribution: GrowProgramRecurringContributionView | None = None

    @model_validator(mode="after")
    def validate_window_and_budget(self) -> "GrowProgramCatalogueContentRequest":
        if (
            self.enrollment_opens_at.tzinfo is None
            or self.enrollment_opens_at.utcoffset() is None
            or self.enrollment_closes_at.tzinfo is None
            or self.enrollment_closes_at.utcoffset() is None
            or self.enrollment_opens_at >= self.enrollment_closes_at
        ):
            raise ValueError("grow_program_catalogue_enrollment_window_invalid")
        if self.budget_minor is not None and int(self.budget_minor) > MAX_MINOR_UNITS:
            raise ValueError("grow_program_catalogue_budget_invalid")
        if self.recurring_contribution is not None:
            terms = self.recurring_contribution.terms()
            if terms.first_due_at < self.enrollment_opens_at:
                raise ValueError("grow_program_recurring_terms_before_enrollment")
            terms.require_supported_schedule()
        return self

    def content(self) -> GrowProgramContent:
        return GrowProgramContent(
            title=self.title,
            objective=self.objective,
            sponsor=self.sponsor,
            eligibility=self.eligibility,
            eligibility_rules=(
                GrowProgramEligibilityRules(tuple(self.eligibility_rules.eligible_organization_ids))
                if self.eligibility_rules is not None
                else None
            ),
            capacity=self.capacity,
            enrollment_mode=self.enrollment_mode,
            enrollment_opens_at=self.enrollment_opens_at,
            enrollment_closes_at=self.enrollment_closes_at,
            schedule=self.schedule,
            budget_minor=int(self.budget_minor) if self.budget_minor is not None else None,
            benefits=self.benefits,
            terms=self.terms,
            recurring_contribution=(
                self.recurring_contribution.terms()
                if self.recurring_contribution is not None
                else None
            ),
        )


def _grow_content_payload(body: GrowProgramCatalogueContentRequest) -> dict[str, JsonValue]:
    payload = body.model_dump(mode="json")
    if "eligibility_rules" not in body.model_fields_set:
        payload.pop("eligibility_rules", None)
    elif payload["eligibility_rules"] is not None:
        rules = cast(dict[str, JsonValue], payload["eligibility_rules"])
        organization_ids = cast(list[str], rules["eligible_organization_ids"])
        if len(organization_ids) > 64:
            payload.pop("eligibility_rules")
            canonical = ",".join(sorted(organization_ids)).encode("ascii")
            payload["eligibility_rules_sha256"] = sha256(canonical).hexdigest()
    if body.recurring_contribution is None:
        payload.pop("recurring_contribution", None)
    else:
        payload["recurring_contribution"] = body.recurring_contribution.terms().storage()
    return payload


class GrowProgramCatalogueCreateRequest(GrowProgramCatalogueContentRequest):
    scope_organization_id: UUID


class GrowProgramCatalogueRevisionRequest(GrowProgramCatalogueContentRequest):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class GrowProgramCataloguePublishRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class GrowProgramProposalCreateRequest(GrowProgramCatalogueContentRequest):
    publisher_organization_id: UUID


class GrowProgramProposalDecisionRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]
    decision: Literal["publish", "decline"]
    reason: Annotated[
        str | None, StringConstraints(strip_whitespace=True, min_length=10, max_length=500)
    ] = None

    @model_validator(mode="after")
    def validate_reason(self) -> "GrowProgramProposalDecisionRequest":
        if self.decision == "decline" and self.reason is None:
            raise ValueError("grow_program_proposal_decline_reason_required")
        if self.decision == "publish" and self.reason is not None:
            raise ValueError("grow_program_proposal_reason_not_allowed")
        return self


class GrowProgramTermsAcceptanceRequest(Contract):
    accepted: Literal[True]
    version_id: UUID
    terms_sha256: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class GrowProgramCatalogueView(Contract):
    program_id: UUID
    version_id: UUID
    version: int
    scope_organization_id: UUID
    scope_kind: Literal["foundation", "branch"]
    title: str
    objective: str
    sponsor: str
    eligibility: str
    capacity: int | None
    enrollment_mode: Literal["open", "invitation", "approval"]
    enrollment_opens_at: datetime
    enrollment_closes_at: datetime
    schedule: str
    budget_minor: str | None
    currency: Literal["KES"]
    benefits: str
    terms: str
    terms_sha256: str
    recurring_contribution: GrowProgramRecurringContributionView | None
    state: Literal["draft", "published"]
    created_at: datetime
    published_at: datetime | None
    member_eligible: bool | None = None
    member_eligibility_reason: str | None = None


class GrowProgramCatalogueAdminView(GrowProgramCatalogueView):
    eligibility_rules: GrowProgramEligibilityRulesRequest | None = None


class GrowProgramCataloguePage(Contract):
    items: list[GrowProgramCatalogueView]


class GrowProgramCatalogueAdminPage(Contract):
    items: list[GrowProgramCatalogueAdminView]


class GrowProgramProposalView(Contract):
    proposal_id: UUID
    proposer_organization_id: UUID
    proposer_organization_kind: Literal["cbo", "group"]
    publisher_organization_id: UUID
    publisher_organization_kind: Literal["foundation", "branch"]
    title: str
    objective: str
    sponsor: str
    eligibility: str
    capacity: int | None
    enrollment_mode: Literal["open", "invitation", "approval"]
    enrollment_opens_at: datetime
    enrollment_closes_at: datetime
    schedule: str
    budget_minor: str | None
    currency: Literal["KES"]
    benefits: str
    terms: str
    recurring_contribution: GrowProgramRecurringContributionView | None
    state: Literal["submitted", "published", "declined"]
    state_revision: int
    created_at: datetime
    reviewed_at: datetime | None
    published_program_id: UUID | None
    decline_reason: str | None


class GrowProgramProposalPage(Contract):
    items: list[GrowProgramProposalView]


class GrowProgramProposalAdminView(GrowProgramProposalView):
    eligibility_rules: GrowProgramEligibilityRulesRequest | None = None


class GrowProgramProposalAdminPage(Contract):
    items: list[GrowProgramProposalAdminView]


class GrowProgramTermsAcceptanceView(Contract):
    acceptance_id: UUID
    program_id: UUID
    enrollment_id: UUID
    version_id: UUID
    terms_sha256: str
    accepted_at: datetime


class GrowProgramEnrollmentDecisionRequest(Contract):
    decision: Literal["approve", "decline"]


class GrowProgramEnrollmentView(Contract):
    enrollment_id: UUID
    program_id: UUID
    version_id: UUID
    catalogue_version: int
    state_revision: int
    membership_id: UUID
    title: str
    terms: str
    terms_sha256: str
    recurring_contribution: GrowProgramRecurringContributionView | None = None
    state: Literal["requested", "invited", "enrolled", "declined"]
    created_at: datetime
    invited_at: datetime | None
    enrolled_at: datetime | None


class GrowProgramEnrollmentPage(Contract):
    items: list[GrowProgramEnrollmentView]


def _recurring_terms(
    stored: object,
) -> tuple[GrowProgramRecurringContribution | None, GrowProgramRecurringContributionView | None]:
    try:
        contribution = grow_program_recurring_from_storage(stored)
    except ValueError:
        raise JourneyError("grow_program_recurring_terms_invalid", 503) from None
    return contribution, (
        GrowProgramRecurringContributionView.model_validate(contribution.storage())
        if contribution is not None
        else None
    )


def _view(
    program: FinanceGrowProgram,
    version: FinanceGrowProgramVersion,
    membership: MembershipSnapshot | None = None,
) -> GrowProgramCatalogueView:
    contribution, contribution_view = _recurring_terms(version.recurring_contribution)
    member_eligible: bool | None = None
    member_eligibility_reason: str | None = None
    if membership is not None:
        try:
            member_eligible, member_eligibility_reason = (
                evaluate_grow_program_membership_eligibility(
                    publisher_organization_id=program.publisher_organization_id,
                    membership=membership,
                    stored_rules=version.eligibility_rules,
                )
            )
        except ValueError:
            raise JourneyError("grow_program_eligibility_rules_invalid", 503) from None
    return GrowProgramCatalogueView(
        program_id=program.id,
        version_id=version.id,
        version=version.version,
        scope_organization_id=program.publisher_organization_id,
        scope_kind=cast(Literal["foundation", "branch"], program.publisher_organization_kind),
        title=version.title,
        objective=version.objective,
        sponsor=version.sponsor,
        eligibility=version.eligibility,
        capacity=version.capacity,
        enrollment_mode=cast(Literal["open", "invitation", "approval"], version.enrollment_mode),
        enrollment_opens_at=version.enrollment_opens_at,
        enrollment_closes_at=version.enrollment_closes_at,
        schedule=version.schedule,
        budget_minor=str(version.budget_minor) if version.budget_minor is not None else None,
        currency=cast(Literal["KES"], version.currency),
        benefits=version.benefits,
        terms=version.terms,
        terms_sha256=grow_program_terms_digest(version.terms, contribution),
        recurring_contribution=contribution_view,
        state=cast(Literal["draft", "published"], version.state),
        created_at=version.created_at,
        published_at=version.published_at,
        member_eligible=member_eligible,
        member_eligibility_reason=member_eligibility_reason,
    )


def _admin_view(
    program: FinanceGrowProgram,
    version: FinanceGrowProgramVersion,
) -> GrowProgramCatalogueAdminView:
    try:
        rules = grow_program_eligibility_rules_from_storage(version.eligibility_rules)
    except ValueError:
        raise JourneyError("grow_program_eligibility_rules_invalid", 503) from None
    return GrowProgramCatalogueAdminView(
        **_view(program, version).model_dump(),
        eligibility_rules=(
            GrowProgramEligibilityRulesRequest(
                eligible_organization_ids=list(rules.eligible_organization_ids)
            )
            if rules is not None
            else None
        ),
    )


def _enrollment_view(
    enrollment: FinanceGrowProgramEnrollment, version: FinanceGrowProgramVersion
) -> GrowProgramEnrollmentView:
    contribution, contribution_view = _recurring_terms(version.recurring_contribution)
    return GrowProgramEnrollmentView(
        enrollment_id=enrollment.id,
        program_id=enrollment.program_id,
        version_id=enrollment.version_id,
        catalogue_version=version.version,
        state_revision=enrollment.state_revision,
        membership_id=enrollment.membership_id,
        title=version.title,
        terms=version.terms,
        terms_sha256=grow_program_terms_digest(version.terms, contribution),
        recurring_contribution=contribution_view,
        state=cast(Literal["requested", "invited", "enrolled", "declined"], enrollment.state),
        created_at=enrollment.created_at,
        invited_at=enrollment.invited_at,
        enrolled_at=enrollment.enrolled_at,
    )


def _proposal_view(proposal: FinanceGrowProgramProposal) -> GrowProgramProposalView:
    _, contribution_view = _recurring_terms(proposal.recurring_contribution)
    return GrowProgramProposalView(
        proposal_id=proposal.id,
        proposer_organization_id=proposal.proposer_organization_id,
        proposer_organization_kind=cast(
            Literal["cbo", "group"], proposal.proposer_organization_kind
        ),
        publisher_organization_id=proposal.publisher_organization_id,
        publisher_organization_kind=cast(
            Literal["foundation", "branch"], proposal.publisher_organization_kind
        ),
        title=proposal.title,
        objective=proposal.objective,
        sponsor=proposal.sponsor,
        eligibility=proposal.eligibility,
        capacity=proposal.capacity,
        enrollment_mode=cast(Literal["open", "invitation", "approval"], proposal.enrollment_mode),
        enrollment_opens_at=proposal.enrollment_opens_at,
        enrollment_closes_at=proposal.enrollment_closes_at,
        schedule=proposal.schedule,
        budget_minor=str(proposal.budget_minor) if proposal.budget_minor is not None else None,
        currency=cast(Literal["KES"], proposal.currency),
        benefits=proposal.benefits,
        terms=proposal.terms,
        recurring_contribution=contribution_view,
        state=cast(Literal["submitted", "published", "declined"], proposal.state),
        state_revision=proposal.state_revision,
        created_at=proposal.created_at,
        reviewed_at=proposal.reviewed_at,
        published_program_id=proposal.published_program_id,
        decline_reason=proposal.decline_reason,
    )


def _admin_proposal_view(
    proposal: FinanceGrowProgramProposal,
) -> GrowProgramProposalAdminView:
    try:
        rules = grow_program_eligibility_rules_from_storage(proposal.eligibility_rules)
    except ValueError:
        raise JourneyError("grow_program_eligibility_rules_invalid", 503) from None
    return GrowProgramProposalAdminView(
        **_proposal_view(proposal).model_dump(),
        eligibility_rules=(
            GrowProgramEligibilityRulesRequest(
                eligible_organization_ids=list(rules.eligible_organization_ids)
            )
            if rules is not None
            else None
        ),
    )


def _stored_uuid(body: dict[str, JsonValue], name: str) -> UUID:
    value = body.get(name)
    if not isinstance(value, str):
        raise JourneyError("grow_program_catalogue_unavailable", 503)
    try:
        return UUID(value)
    except ValueError:
        raise JourneyError("grow_program_catalogue_unavailable", 503) from None


def _admin_catalogue_result(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    stored: StoredResult,
    *,
    expected_publisher_id: UUID | None = None,
) -> GrowProgramCatalogueAdminView:
    program_id = _stored_uuid(stored.body, "program_id")
    version_id = _stored_uuid(stored.body, "version_id")
    program = workflow.session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise JourneyError("grow_program_catalogue_not_found", 404)
    _require_program_admin_scope(workflow, actor, program)
    if (
        expected_publisher_id is not None
        and program.publisher_organization_id != expected_publisher_id
    ):
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    version = workflow.session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.id == version_id,
            FinanceGrowProgramVersion.program_id == program.id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if version is None:
        raise JourneyError("grow_program_catalogue_version_not_found", 404)
    _require_program_admin_scope(workflow, actor, program)
    return _admin_view(program, version)


def _admin_proposal_result(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    stored: StoredResult,
) -> GrowProgramProposalAdminView:
    proposal_id = _stored_uuid(stored.body, "proposal_id")
    proposal = workflow.session.scalar(
        select(FinanceGrowProgramProposal)
        .where(FinanceGrowProgramProposal.id == proposal_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if proposal is None:
        raise JourneyError("grow_program_proposal_not_found", 404)
    _require_catalogue_admin_scope(workflow, actor, proposal.publisher_organization_id)
    return _admin_proposal_view(proposal)


def _terms_acceptance_view(
    acceptance: FinanceGrowProgramTermsAcceptance,
) -> GrowProgramTermsAcceptanceView:
    return GrowProgramTermsAcceptanceView(
        acceptance_id=acceptance.id,
        program_id=acceptance.program_id,
        enrollment_id=acceptance.enrollment_id,
        version_id=acceptance.version_id,
        terms_sha256=acceptance.terms_sha256,
        accepted_at=acceptance.accepted_at,
    )


def _require_catalogue_admin_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    organization_id: UUID,
) -> OrganizationScope:
    selected = workflow.session_view(actor)
    if selected.assignment_id is None:
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    workflow.session.scalar(
        select(AdminAssignment)
        .where(
            AdminAssignment.id == selected.assignment_id,
            AdminAssignment.user_id == actor.user_id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    assignment = workflow.organizations.assignment(
        selected.assignment_id, actor.user_id, now=_catalogue_now(workflow), lock=True
    )
    if assignment is None or assignment.role not in {
        ScopedRole.FOUNDATION_ADMIN,
        ScopedRole.BRANCH_ADMIN,
    }:
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    expected_kind = (
        OrganizationKind.FOUNDATION
        if assignment.role is ScopedRole.FOUNDATION_ADMIN
        else OrganizationKind.BRANCH
    )
    scope = workflow.organizations.scope(organization_id, lock=True)
    organization = workflow.session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .execution_options(populate_existing=True)
    )
    # The assignment may have expired while its hierarchy rows were being locked.
    assignment = workflow.organizations.assignment(
        selected.assignment_id, actor.user_id, now=_catalogue_now(workflow), lock=True
    )
    if assignment is None:
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    current = workflow.session_view(actor)
    resource = ResourceScope(
        "organization",
        resource_id=organization_id,
        organization_id=organization_id,
        tenant_id=assignment.scope.foundation_id,
    )
    if (
        actor.audience != Audience.ADMIN
        or current.role != assignment.role.value
        or current.assignment_id != selected.assignment_id
        or current.organization_id != organization_id
        or assignment.scope.organization_id != organization_id
        or assignment.scope.kind is not expected_kind
        or scope is None
        or scope.kind is not expected_kind
        or organization is None
        or organization.state != "active"
        or not workflow.authorizer.authorize(
            actor, "finance.grow.program_catalogue.manage", resource
        )
    ):
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    return scope


def _catalogue_now(workflow: CompletionWorkflow) -> datetime:
    now = cast(datetime | None, workflow.session.scalar(select(func.clock_timestamp())))
    if now is None:
        raise JourneyError("finance_clock_unavailable", 503)
    return now


def _require_program_admin_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    program: FinanceGrowProgram,
) -> OrganizationScope:
    scope = _require_catalogue_admin_scope(workflow, actor, program.publisher_organization_id)
    if scope.kind.value != program.publisher_organization_kind:
        raise JourneyError("grow_program_catalogue_access_denied", 403)
    return scope


def _current_grow_membership(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> MembershipSnapshot:
    selected = workflow.session_view(actor)
    membership_id = selected.membership_id
    if membership_id is None:
        raise JourneyError("grow_program_catalogue_membership_required", 403)
    workflow.session.scalar(
        select(Membership)
        .where(Membership.id == membership_id, Membership.user_id == actor.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    membership = workflow.organizations.membership(
        membership_id, actor.user_id, now=_catalogue_now(workflow), lock=True
    )
    if membership is None:
        raise JourneyError("grow_program_catalogue_membership_required", 403)
    membership = _lock_current_membership_scope(workflow, membership)
    membership = workflow.organizations.membership(
        membership_id, actor.user_id, now=_catalogue_now(workflow), lock=True
    )
    current = workflow.session_view(actor)
    if membership is None or current.membership_id != membership_id:
        raise JourneyError("grow_program_catalogue_membership_required", 403)
    return _lock_current_membership_scope(workflow, membership)


def _lock_current_membership_scope(
    workflow: CompletionWorkflow, membership: MembershipSnapshot
) -> MembershipSnapshot:
    scope = workflow.organizations.scope(membership.scope.organization_id, lock=True)
    if (
        scope is None
        or scope.organization_id != (membership.group_id or membership.cbo_id)
        or membership.cbo_id not in scope.ancestry
        or (membership.group_id is not None and scope.kind is not OrganizationKind.GROUP)
        or (membership.group_id is None and scope.kind is not OrganizationKind.CBO)
    ):
        raise JourneyError("grow_program_catalogue_membership_required", 403)
    return MembershipSnapshot(
        id=membership.id,
        user_id=membership.user_id,
        cbo_id=membership.cbo_id,
        group_id=membership.group_id,
        scope=scope,
    )


def _validate_grow_eligibility_scope(
    workflow: CompletionWorkflow,
    publisher_organization_id: UUID,
    rules: GrowProgramEligibilityRules | None,
) -> None:
    if rules is None:
        return
    for organization_id in rules.eligible_organization_ids:
        allowed_scope = workflow.organizations.scope(organization_id, lock=True)
        if (
            allowed_scope is None
            or allowed_scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
            or publisher_organization_id not in allowed_scope.ancestry
        ):
            raise JourneyError("grow_program_eligibility_scope_invalid", 422)


def _validate_stored_grow_eligibility_scope(
    workflow: CompletionWorkflow,
    publisher_organization_id: UUID,
    stored_rules: object,
) -> None:
    try:
        rules = grow_program_eligibility_rules_from_storage(stored_rules)
    except ValueError:
        raise JourneyError("grow_program_eligibility_rules_invalid", 503) from None
    _validate_grow_eligibility_scope(workflow, publisher_organization_id, rules)


def _require_grow_program_member(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, program: FinanceGrowProgram
) -> MembershipSnapshot:
    membership = _lock_current_membership_scope(workflow, _current_grow_membership(workflow, actor))
    visible_scope_ids = set(membership.scope.ancestry) | {membership.scope.organization_id}
    if program.publisher_organization_id not in visible_scope_ids:
        raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
    return membership


def _lock_member_program(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    program_id: UUID,
) -> tuple[FinanceGrowProgram, MembershipSnapshot]:
    program = workflow.session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise JourneyError("grow_program_catalogue_not_found", 404)
    return program, _require_grow_program_member(workflow, actor, program)


def _active_grow_membership_by_id(
    workflow: CompletionWorkflow,
    membership_id: UUID,
    publisher_organization_id: UUID,
) -> MembershipSnapshot:
    reference = workflow.session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if reference is None:
        raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
    membership = workflow.organizations.membership(
        membership_id,
        reference.user_id,
        now=_catalogue_now(workflow),
        lock=True,
    )
    if membership is None:
        raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
    membership = _lock_current_membership_scope(workflow, membership)
    membership = workflow.organizations.membership(
        membership_id,
        reference.user_id,
        now=_catalogue_now(workflow),
        lock=True,
    )
    if membership is None:
        raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
    membership = _lock_current_membership_scope(workflow, membership)
    if publisher_organization_id not in {
        *membership.scope.ancestry,
        membership.scope.organization_id,
    }:
        raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
    return membership


def _require_stored_membership(
    stored: StoredResult,
    membership_id: UUID,
    *,
    error_code: str = "grow_program_enrollment_membership_changed",
) -> None:
    if stored.body.get("membership_id") != str(membership_id):
        raise JourneyError(error_code, 409)


def _require_stored_terms_acceptance(
    session: Session,
    stored: StoredResult,
    *,
    program_id: UUID,
    identity_id: UUID,
    membership_id: UUID,
) -> None:
    acceptance_id = _stored_uuid(stored.body, "acceptance_id")
    acceptance = session.scalar(
        select(FinanceGrowProgramTermsAcceptance)
        .where(FinanceGrowProgramTermsAcceptance.id == acceptance_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if (
        acceptance is None
        or acceptance.program_id != program_id
        or acceptance.identity_id != identity_id
        or acceptance.membership_id != membership_id
    ):
        raise JourneyError("grow_program_terms_enrollment_required", 409)


def _grow_proposal_scopes(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, publisher_organization_id: UUID
) -> tuple[MembershipSnapshot, OrganizationScope, OrganizationScope]:
    membership = _lock_current_membership_scope(workflow, _current_grow_membership(workflow, actor))
    proposer_scope = membership.scope
    if proposer_scope is None or proposer_scope.kind not in {
        OrganizationKind.CBO,
        OrganizationKind.GROUP,
    }:
        raise JourneyError("grow_program_proposal_proposer_scope_invalid", 403)
    publisher_scope = workflow.organizations.scope(publisher_organization_id, lock=True)
    publisher = workflow.session.scalar(
        select(Organization)
        .where(Organization.id == publisher_organization_id)
        .execution_options(populate_existing=True)
    )
    if (
        publisher_scope is None
        or publisher_scope.kind not in {OrganizationKind.FOUNDATION, OrganizationKind.BRANCH}
        or publisher_organization_id not in membership.scope.ancestry
        or publisher is None
        or publisher.state != "active"
    ):
        raise JourneyError("grow_program_proposal_publisher_scope_invalid", 404)
    return membership, proposer_scope, publisher_scope


def _raise_program_error(error: ValueError) -> NoReturn:
    codes = {
        "grow_program_catalogue_not_found": 404,
        "grow_program_catalogue_version_not_found": 404,
        "grow_program_catalogue_scope_invalid": 422,
        "grow_program_catalogue_revision_conflict": 409,
        "grow_program_catalogue_publish_conflict": 409,
        "grow_program_capacity_below_existing_enrollments": 409,
        "grow_program_enrollment_closed": 409,
        "grow_program_invitation_required": 409,
        "grow_program_invitation_mode_required": 409,
        "grow_program_invitation_unavailable": 404,
        "grow_program_enrollment_conflict": 409,
        "grow_program_enrollment_membership_changed": 409,
        "grow_program_enrollment_not_decidable": 409,
        "grow_program_enrollment_decision_invalid": 422,
        "grow_program_catalogue_membership_required": 403,
        "grow_program_enrollment_scope_unavailable": 404,
        "grow_program_eligibility_scope_invalid": 422,
        "grow_program_member_not_eligible": 403,
        "grow_program_eligibility_rules_invalid": 503,
        "grow_program_capacity_full": 409,
        "finance_clock_unavailable": 503,
        "grow_program_proposal_not_found": 404,
        "grow_program_proposal_proposer_scope_invalid": 403,
        "grow_program_proposal_publisher_scope_invalid": 404,
        "grow_program_proposal_revision_conflict": 409,
        "grow_program_proposal_not_reviewable": 409,
        "grow_program_proposal_decision_invalid": 422,
        "grow_program_proposal_decline_reason_invalid": 422,
        "grow_program_terms_enrollment_required": 409,
        "grow_program_terms_version_conflict": 409,
        "grow_program_terms_version_unavailable": 404,
        "grow_program_terms_hash_conflict": 409,
    }
    code = str(error)
    raise JourneyError(
        code if code in codes else "grow_program_catalogue_unavailable", codes.get(code, 503)
    ) from None


@router.post(
    "/admin/grow/program-catalogue",
    response_model=GrowProgramCatalogueAdminView,
    status_code=201,
)
def create_grow_program_catalogue_draft(
    body: GrowProgramCatalogueCreateRequest, request: Request, idempotency_key: IdempotencyKey
) -> GrowProgramCatalogueAdminView | JSONResponse:
    def run(session: Session) -> GrowProgramCatalogueAdminView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create() -> GrowProgramCatalogueAdminView | JSONResponse:
            content = body.content()

            def persist() -> StoredResult:
                scope = _require_catalogue_admin_scope(workflow, actor, body.scope_organization_id)
                _validate_grow_eligibility_scope(
                    workflow, scope.organization_id, content.eligibility_rules
                )
                program, version = create_grow_program_draft(
                    session,
                    publisher_organization_id=scope.organization_id,
                    publisher_organization_kind=scope.kind.value,
                    actor_id=actor.user_id,
                    content=content,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _view(program, version).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_catalogue.create",
                    key=idempotency_key,
                    payload=_grow_content_payload(body),
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            return _admin_catalogue_result(
                workflow,
                actor,
                stored,
                expected_publisher_id=body.scope_organization_id,
            )

        return command(request, session, create)

    return execute(request, run)


@router.get(
    "/admin/grow/program-catalogue/proposals",
    response_model=GrowProgramProposalAdminPage,
)
def list_admin_grow_program_proposals(
    request: Request,
    organization_id: UUID,
    state: Annotated[Literal["submitted", "published", "declined"] | None, Query()] = "submitted",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> GrowProgramProposalAdminPage | JSONResponse:
    def run(session: Session) -> GrowProgramProposalAdminPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> GrowProgramProposalAdminPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            _require_catalogue_admin_scope(workflow, actor, organization_id)
            statement = select(FinanceGrowProgramProposal).where(
                FinanceGrowProgramProposal.publisher_organization_id == organization_id
            )
            if state is not None:
                statement = statement.where(FinanceGrowProgramProposal.state == state)
            rows = session.scalars(
                statement.order_by(
                    FinanceGrowProgramProposal.created_at,
                    FinanceGrowProgramProposal.id,
                ).limit(limit)
            )
            return GrowProgramProposalAdminPage(items=[_admin_proposal_view(row) for row in rows])

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/grow/program-catalogue/proposals/{proposal_id}/decision",
    response_model=GrowProgramProposalAdminView,
)
def decide_admin_grow_program_proposal(
    proposal_id: UUID,
    body: GrowProgramProposalDecisionRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramProposalAdminView | JSONResponse:
    def run(session: Session) -> GrowProgramProposalAdminView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def decide() -> GrowProgramProposalAdminView | JSONResponse:
            actor = workflow.actor(Audience.ADMIN, business=True)

            def persist() -> StoredResult:
                proposal = session.scalar(
                    select(FinanceGrowProgramProposal)
                    .where(FinanceGrowProgramProposal.id == proposal_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if proposal is None:
                    raise JourneyError("grow_program_proposal_not_found", 404)
                _require_catalogue_admin_scope(workflow, actor, proposal.publisher_organization_id)
                if body.decision == "publish":
                    _validate_stored_grow_eligibility_scope(
                        workflow, proposal.publisher_organization_id, proposal.eligibility_rules
                    )
                result = decide_grow_program_proposal(
                    session,
                    proposal_id=proposal_id,
                    expected_revision=body.expected_version,
                    decision=body.decision,
                    decline_reason=body.reason,
                    actor_id=actor.user_id,
                    now=_catalogue_now(workflow),
                    request_id=workflow.request_id,
                )
                return StoredResult(200, _proposal_view(result).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_proposal.decide",
                    key=idempotency_key,
                    payload={
                        "proposal_id": str(proposal_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            return _admin_proposal_result(workflow, actor, stored)

        return command(request, session, decide)

    return execute(request, run)


@router.post(
    "/admin/grow/program-catalogue/{program_id}/revisions",
    response_model=GrowProgramCatalogueAdminView,
    status_code=201,
)
def create_grow_program_catalogue_revision(
    program_id: UUID,
    body: GrowProgramCatalogueRevisionRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramCatalogueAdminView | JSONResponse:
    def run(session: Session) -> GrowProgramCatalogueAdminView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create() -> GrowProgramCatalogueAdminView | JSONResponse:
            content = body.content()

            def persist() -> StoredResult:
                program = session.scalar(
                    select(FinanceGrowProgram)
                    .where(FinanceGrowProgram.id == program_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if program is None:
                    raise JourneyError("grow_program_catalogue_not_found", 404)
                scope = _require_program_admin_scope(workflow, actor, program)
                _validate_grow_eligibility_scope(
                    workflow, scope.organization_id, content.eligibility_rules
                )
                version = create_grow_program_revision(
                    session,
                    program_id=program_id,
                    expected_version=body.expected_version,
                    actor_id=actor.user_id,
                    content=content,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _view(program, version).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_catalogue.revision.create",
                    key=idempotency_key,
                    payload={"program_id": str(program_id), **_grow_content_payload(body)},
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            return _admin_catalogue_result(workflow, actor, stored)

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/grow/program-catalogue/{program_id}/publish",
    response_model=GrowProgramCatalogueAdminView,
)
def publish_grow_program_catalogue_draft(
    program_id: UUID,
    body: GrowProgramCataloguePublishRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramCatalogueAdminView | JSONResponse:
    def run(session: Session) -> GrowProgramCatalogueAdminView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def publish() -> GrowProgramCatalogueAdminView | JSONResponse:
            def persist() -> StoredResult:
                program = session.scalar(
                    select(FinanceGrowProgram)
                    .where(FinanceGrowProgram.id == program_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if program is None:
                    raise JourneyError("grow_program_catalogue_not_found", 404)
                _require_program_admin_scope(workflow, actor, program)
                candidate = session.scalar(
                    select(FinanceGrowProgramVersion)
                    .where(
                        FinanceGrowProgramVersion.program_id == program_id,
                        FinanceGrowProgramVersion.version == body.expected_version,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if candidate is not None:
                    _validate_stored_grow_eligibility_scope(
                        workflow, program.publisher_organization_id, candidate.eligibility_rules
                    )
                published_program, version = publish_grow_program_version(
                    session,
                    program_id=program_id,
                    expected_version=body.expected_version,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                )
                return StoredResult(200, _view(published_program, version).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_catalogue.publish",
                    key=idempotency_key,
                    payload={"program_id": str(program_id), **body.model_dump(mode="json")},
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            return _admin_catalogue_result(workflow, actor, stored)

        return command(request, session, publish)

    return execute(request, run)


@router.get(
    "/admin/grow/program-catalogue/{program_id}",
    response_model=GrowProgramCatalogueAdminPage,
)
def read_grow_program_catalogue_history(
    program_id: UUID, request: Request
) -> GrowProgramCatalogueAdminPage | JSONResponse:
    def run(session: Session) -> GrowProgramCatalogueAdminPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> GrowProgramCatalogueAdminPage:
            program = session.get(FinanceGrowProgram, program_id, populate_existing=True)
            if program is None:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            _require_program_admin_scope(workflow, actor, program)
            rows = session.scalars(
                select(FinanceGrowProgramVersion)
                .where(FinanceGrowProgramVersion.program_id == program_id)
                .order_by(FinanceGrowProgramVersion.version.desc())
            )
            return GrowProgramCatalogueAdminPage(items=[_admin_view(program, row) for row in rows])

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/grow/program-catalogue", response_model=GrowProgramCataloguePage)
def list_client_grow_program_catalogue(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> GrowProgramCataloguePage | JSONResponse:
    def run(session: Session) -> GrowProgramCataloguePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> GrowProgramCataloguePage:
            actor = workflow.actor(Audience.CLIENT, business=True)
            membership = _current_grow_membership(workflow, actor)
            member_scope = membership.scope
            visible_scope_ids = set(member_scope.ancestry) | {member_scope.organization_id}
            latest_published = (
                select(
                    FinanceGrowProgramVersion.program_id.label("program_id"),
                    func.max(FinanceGrowProgramVersion.version).label("version"),
                )
                .where(FinanceGrowProgramVersion.state == "published")
                .group_by(FinanceGrowProgramVersion.program_id)
                .subquery()
            )
            rows = session.execute(
                select(FinanceGrowProgram, FinanceGrowProgramVersion)
                .join(
                    FinanceGrowProgramVersion,
                    FinanceGrowProgramVersion.program_id == FinanceGrowProgram.id,
                )
                .join(
                    latest_published,
                    and_(
                        latest_published.c.program_id == FinanceGrowProgramVersion.program_id,
                        latest_published.c.version == FinanceGrowProgramVersion.version,
                    ),
                )
                .where(
                    FinanceGrowProgram.publisher_organization_id.in_(visible_scope_ids),
                    FinanceGrowProgramVersion.state == "published",
                )
                .order_by(FinanceGrowProgram.created_at.desc(), FinanceGrowProgram.id)
                .limit(limit)
            ).all()
            return GrowProgramCataloguePage(
                items=[_view(program, version, membership) for program, version in rows]
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/grow/program-catalogue/proposals",
    response_model=GrowProgramProposalView,
    status_code=201,
)
def submit_client_grow_program_proposal(
    body: GrowProgramProposalCreateRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramProposalView | JSONResponse:
    def run(session: Session) -> GrowProgramProposalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def submit() -> GrowProgramProposalView | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)
            content = body.content()

            def persist() -> StoredResult:
                membership, proposer_scope, publisher_scope = _grow_proposal_scopes(
                    workflow, actor, body.publisher_organization_id
                )
                _validate_grow_eligibility_scope(
                    workflow, publisher_scope.organization_id, content.eligibility_rules
                )
                proposal = submit_grow_program_proposal(
                    session,
                    proposer_organization_id=proposer_scope.organization_id,
                    proposer_organization_kind=proposer_scope.kind.value,
                    publisher_organization_id=publisher_scope.organization_id,
                    publisher_organization_kind=publisher_scope.kind.value,
                    proposer_identity_id=actor.user_id,
                    membership_id=membership.id,
                    content=content,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _proposal_view(proposal).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_proposal.submit",
                    key=idempotency_key,
                    payload=_grow_content_payload(body),
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            proposal_id = _stored_uuid(stored.body, "proposal_id")
            proposal = session.scalar(
                select(FinanceGrowProgramProposal)
                .where(FinanceGrowProgramProposal.id == proposal_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if proposal is None:
                raise JourneyError("grow_program_proposal_not_found", 404)
            membership, proposer_scope, publisher_scope = _grow_proposal_scopes(
                workflow, actor, body.publisher_organization_id
            )
            if (
                proposal.proposer_identity_id != actor.user_id
                or proposal.membership_id != membership.id
                or proposal.proposer_organization_id != proposer_scope.organization_id
                or proposal.publisher_organization_id != publisher_scope.organization_id
            ):
                raise JourneyError("grow_program_proposal_not_found", 404)
            return _proposal_view(proposal)

        return command(request, session, submit)

    return execute(request, run)


@router.get(
    "/client/grow/program-catalogue/proposals",
    response_model=GrowProgramProposalPage,
)
def list_client_grow_program_proposals(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> GrowProgramProposalPage | JSONResponse:
    def run(session: Session) -> GrowProgramProposalPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> GrowProgramProposalPage:
            actor = workflow.actor(Audience.CLIENT, business=True)
            membership = _current_grow_membership(workflow, actor)
            proposer_scope = workflow.organizations.scope(membership.scope.organization_id)
            if proposer_scope is None or proposer_scope.kind not in {
                OrganizationKind.CBO,
                OrganizationKind.GROUP,
            }:
                raise JourneyError("grow_program_proposal_proposer_scope_invalid", 403)
            rows = session.scalars(
                select(FinanceGrowProgramProposal)
                .where(
                    FinanceGrowProgramProposal.membership_id == membership.id,
                    FinanceGrowProgramProposal.proposer_identity_id == actor.user_id,
                )
                .order_by(
                    FinanceGrowProgramProposal.created_at.desc(),
                    FinanceGrowProgramProposal.id,
                )
                .limit(limit)
            )
            return GrowProgramProposalPage(items=[_proposal_view(row) for row in rows])

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/grow/program-catalogue/{program_id}/enroll",
    response_model=GrowProgramEnrollmentView,
    status_code=201,
)
def enroll_client_in_grow_program(
    program_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> GrowProgramEnrollmentView | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def enroll() -> GrowProgramEnrollmentView | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)

            def persist() -> StoredResult:
                program, membership = _lock_member_program(workflow, actor, program_id)
                result = _store_enrollment_result(
                    enroll_grow_program_member(
                        session,
                        program_id=program.id,
                        identity_id=actor.user_id,
                        membership_id=membership.id,
                        membership=membership,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                )
                current = _require_grow_program_member(workflow, actor, program)
                if current.id != membership.id:
                    raise JourneyError("grow_program_enrollment_membership_changed", 409)
                _require_stored_membership(result, current.id)
                return result

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_enrollment.create",
                    key=idempotency_key,
                    payload={"program_id": str(program_id)},
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            _program, membership = _lock_member_program(workflow, actor, program_id)
            _require_stored_membership(stored, membership.id)
            return _enrollment_response(stored)

        return command(request, session, enroll)

    return execute(request, run)


@router.post(
    "/client/grow/program-catalogue/{program_id}/terms/accept",
    response_model=GrowProgramTermsAcceptanceView,
    status_code=201,
)
def accept_client_grow_program_terms(
    program_id: UUID,
    body: GrowProgramTermsAcceptanceRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramTermsAcceptanceView | JSONResponse:
    def run(session: Session) -> GrowProgramTermsAcceptanceView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def accept() -> GrowProgramTermsAcceptanceView | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)

            def persist() -> StoredResult:
                _program, membership = _lock_member_program(workflow, actor, program_id)
                result = _store_terms_acceptance_result(
                    accept_grow_program_terms(
                        session,
                        program_id=program_id,
                        version_id=body.version_id,
                        identity_id=actor.user_id,
                        membership_id=membership.id,
                        submitted_terms_sha256=body.terms_sha256,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                )
                _program, current = _lock_member_program(workflow, actor, program_id)
                if current.id != membership.id:
                    raise JourneyError("grow_program_terms_enrollment_required", 409)
                _require_stored_terms_acceptance(
                    session,
                    result,
                    program_id=program_id,
                    identity_id=actor.user_id,
                    membership_id=current.id,
                )
                return result

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_terms.accept",
                    key=idempotency_key,
                    payload={"program_id": str(program_id), **body.model_dump(mode="json")},
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            _program, membership = _lock_member_program(workflow, actor, program_id)
            _require_stored_terms_acceptance(
                session,
                stored,
                program_id=program_id,
                identity_id=actor.user_id,
                membership_id=membership.id,
            )
            _program, current_membership = _lock_member_program(workflow, actor, program_id)
            if current_membership.id != membership.id:
                raise JourneyError("grow_program_terms_enrollment_required", 409)
            if stored.status_code == 200:
                return JSONResponse(status_code=200, content=stored.body)
            return GrowProgramTermsAcceptanceView.model_validate(stored.body)

        return command(request, session, accept)

    return execute(request, run)


def _store_terms_acceptance_result(
    result: tuple[FinanceGrowProgramTermsAcceptance, bool],
) -> StoredResult:
    acceptance, created = result
    return StoredResult(
        201 if created else 200,
        _terms_acceptance_view(acceptance).model_dump(mode="json"),
    )


def _store_enrollment_result(
    result: tuple[
        FinanceGrowProgram,
        FinanceGrowProgramVersion,
        FinanceGrowProgramEnrollment,
        bool,
    ],
) -> StoredResult:
    _, version, enrollment, changed = result
    status_code = 200 if not changed or enrollment.invited_by is not None else 201
    return StoredResult(status_code, _enrollment_view(enrollment, version).model_dump(mode="json"))


def _store_invitation_result(
    result: tuple[
        FinanceGrowProgram,
        FinanceGrowProgramVersion,
        FinanceGrowProgramEnrollment,
        bool,
    ],
) -> StoredResult:
    _, version, enrollment, created = result
    status_code = 201 if created else 200
    return StoredResult(status_code, _enrollment_view(enrollment, version).model_dump(mode="json"))


def _enrollment_response(stored: StoredResult) -> GrowProgramEnrollmentView | JSONResponse:
    view = GrowProgramEnrollmentView.model_validate(stored.body)
    if stored.status_code == 200:
        return JSONResponse(status_code=200, content=view.model_dump(mode="json"))
    return view


@router.post(
    "/admin/grow/program-catalogue/{program_id}/participants/{membership_id}/invite",
    response_model=GrowProgramEnrollmentView,
    status_code=201,
)
def invite_member_to_grow_program(
    program_id: UUID,
    membership_id: UUID,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramEnrollmentView | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def persist() -> StoredResult:
            program = session.scalar(
                select(FinanceGrowProgram)
                .where(FinanceGrowProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            _require_program_admin_scope(workflow, actor, program)
            target = _active_grow_membership_by_id(
                workflow, membership_id, program.publisher_organization_id
            )
            stored_result = _store_invitation_result(
                invite_grow_program_member(
                    session,
                    program_id=program_id,
                    identity_id=target.user_id,
                    membership_id=membership_id,
                    membership=target,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                )
            )
            _require_program_admin_scope(workflow, actor, program)
            current_target = _active_grow_membership_by_id(
                workflow, membership_id, program.publisher_organization_id
            )
            _require_stored_membership(stored_result, current_target.id)
            if current_target.user_id != target.user_id:
                raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
            return stored_result

        def invite() -> GrowProgramEnrollmentView | JSONResponse:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_enrollment.invite",
                    key=idempotency_key,
                    payload={
                        "program_id": str(program_id),
                        "membership_id": str(membership_id),
                    },
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            program = session.scalar(
                select(FinanceGrowProgram)
                .where(FinanceGrowProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            _require_program_admin_scope(workflow, actor, program)
            target = _active_grow_membership_by_id(
                workflow, membership_id, program.publisher_organization_id
            )
            _require_program_admin_scope(workflow, actor, program)
            _require_stored_membership(stored, target.id)
            if stored.body.get("program_id") != str(program_id):
                raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
            return _enrollment_response(stored)

        return command(request, session, invite)

    return execute(request, run)


@router.get(
    "/admin/grow/program-catalogue/{program_id}/participants",
    response_model=GrowProgramEnrollmentPage,
)
def list_admin_grow_program_participants(
    program_id: UUID,
    request: Request,
    state: Annotated[
        Literal["requested", "invited", "enrolled", "declined"], Query()
    ] = "requested",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> GrowProgramEnrollmentPage | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> GrowProgramEnrollmentPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.get(FinanceGrowProgram, program_id, populate_existing=True)
            if program is None:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            _require_program_admin_scope(workflow, actor, program)
            rows = session.execute(
                select(FinanceGrowProgramEnrollment, FinanceGrowProgramVersion)
                .join(
                    FinanceGrowProgramVersion,
                    and_(
                        FinanceGrowProgramVersion.id == FinanceGrowProgramEnrollment.version_id,
                        FinanceGrowProgramVersion.program_id
                        == FinanceGrowProgramEnrollment.program_id,
                    ),
                )
                .where(
                    FinanceGrowProgramEnrollment.program_id == program_id,
                    FinanceGrowProgramEnrollment.state == state,
                )
                .order_by(
                    FinanceGrowProgramEnrollment.created_at,
                    FinanceGrowProgramEnrollment.id,
                )
                .limit(limit)
            ).all()
            return GrowProgramEnrollmentPage(
                items=[_enrollment_view(enrollment, version) for enrollment, version in rows]
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/grow/program-catalogue/{program_id}/participants/{membership_id}/decision",
    response_model=GrowProgramEnrollmentView,
)
def decide_admin_grow_program_participation(
    program_id: UUID,
    membership_id: UUID,
    body: GrowProgramEnrollmentDecisionRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GrowProgramEnrollmentView | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def decide() -> GrowProgramEnrollmentView | JSONResponse:
            actor = workflow.actor(Audience.ADMIN, business=True)

            def persist() -> StoredResult:
                program = session.scalar(
                    select(FinanceGrowProgram)
                    .where(FinanceGrowProgram.id == program_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if program is None:
                    raise JourneyError("grow_program_catalogue_not_found", 404)
                _require_program_admin_scope(workflow, actor, program)
                enrollment = session.scalar(
                    select(FinanceGrowProgramEnrollment)
                    .where(
                        FinanceGrowProgramEnrollment.program_id == program_id,
                        FinanceGrowProgramEnrollment.membership_id == membership_id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if enrollment is None:
                    raise JourneyError("grow_program_enrollment_not_decidable", 409)
                member = _active_grow_membership_by_id(
                    workflow, membership_id, program.publisher_organization_id
                )
                if member.user_id != enrollment.identity_id:
                    raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
                result = _store_decision_result(
                    decide_grow_program_enrollment(
                        session,
                        program_id=program_id,
                        membership_id=membership_id,
                        membership=member,
                        actor_id=actor.user_id,
                        decision=body.decision,
                        request_id=workflow.request_id,
                    )
                )
                _require_program_admin_scope(workflow, actor, program)
                current = _active_grow_membership_by_id(
                    workflow, membership_id, program.publisher_organization_id
                )
                if current.user_id != member.user_id:
                    raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
                _require_stored_membership(result, current.id)
                return result

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_enrollment.decide",
                    key=idempotency_key,
                    payload={
                        "program_id": str(program_id),
                        "membership_id": str(membership_id),
                        "decision": body.decision,
                    },
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            program = session.scalar(
                select(FinanceGrowProgram)
                .where(FinanceGrowProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            _require_program_admin_scope(workflow, actor, program)
            enrollment = session.scalar(
                select(FinanceGrowProgramEnrollment)
                .where(
                    FinanceGrowProgramEnrollment.program_id == program_id,
                    FinanceGrowProgramEnrollment.membership_id == membership_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if enrollment is None:
                raise JourneyError("grow_program_enrollment_not_decidable", 409)
            member = _active_grow_membership_by_id(
                workflow, membership_id, program.publisher_organization_id
            )
            if member.user_id != enrollment.identity_id:
                raise JourneyError("grow_program_enrollment_scope_unavailable", 404)
            _require_program_admin_scope(workflow, actor, program)
            _require_stored_membership(stored, member.id)
            return GrowProgramEnrollmentView.model_validate(stored.body)

        return command(request, session, decide)

    return execute(request, run)


def _store_decision_result(
    result: tuple[FinanceGrowProgram, FinanceGrowProgramVersion, FinanceGrowProgramEnrollment],
) -> StoredResult:
    _, version, enrollment = result
    return StoredResult(200, _enrollment_view(enrollment, version).model_dump(mode="json"))


@router.post(
    "/client/grow/program-catalogue/{program_id}/decline-invitation",
    response_model=GrowProgramEnrollmentView,
)
def decline_client_grow_program_invitation(
    program_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> GrowProgramEnrollmentView | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def decline() -> GrowProgramEnrollmentView | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)

            def persist() -> StoredResult:
                program, membership = _lock_member_program(workflow, actor, program_id)
                result = _store_decision_result(
                    decline_grow_program_invitation(
                        session,
                        program_id=program_id,
                        identity_id=actor.user_id,
                        membership_id=membership.id,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                )
                current = _require_grow_program_member(workflow, actor, program)
                if current.id != membership.id:
                    raise JourneyError("grow_program_enrollment_membership_changed", 409)
                _require_stored_membership(result, current.id)
                return result

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.grow.program_enrollment.invitation.decline",
                    key=idempotency_key,
                    payload={"program_id": str(program_id)},
                    command=lambda _current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_program_error(error)
            _program, membership = _lock_member_program(workflow, actor, program_id)
            _require_stored_membership(stored, membership.id)
            return _enrollment_response(stored)

        return command(request, session, decline)

    return execute(request, run)


@router.get("/client/grow/program-catalogue/enrollments", response_model=GrowProgramEnrollmentPage)
def list_client_grow_program_enrollments(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> GrowProgramEnrollmentPage | JSONResponse:
    def run(session: Session) -> GrowProgramEnrollmentPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> GrowProgramEnrollmentPage:
            actor = workflow.actor(Audience.CLIENT, business=True)
            membership = _current_grow_membership(workflow, actor)
            visible_scope_ids = set(membership.scope.ancestry) | {membership.scope.organization_id}
            rows = session.execute(
                select(FinanceGrowProgramEnrollment, FinanceGrowProgramVersion)
                .join(
                    FinanceGrowProgram,
                    FinanceGrowProgram.id == FinanceGrowProgramEnrollment.program_id,
                )
                .join(
                    FinanceGrowProgramVersion,
                    and_(
                        FinanceGrowProgramVersion.id == FinanceGrowProgramEnrollment.version_id,
                        FinanceGrowProgramVersion.program_id
                        == FinanceGrowProgramEnrollment.program_id,
                    ),
                )
                .where(
                    FinanceGrowProgramEnrollment.identity_id == actor.user_id,
                    FinanceGrowProgramEnrollment.membership_id == membership.id,
                    FinanceGrowProgram.publisher_organization_id.in_(visible_scope_ids),
                )
                .order_by(
                    FinanceGrowProgramEnrollment.created_at.desc(),
                    FinanceGrowProgramEnrollment.id,
                )
                .limit(limit)
            ).all()
            return GrowProgramEnrollmentPage(
                items=[_enrollment_view(enrollment, version) for enrollment, version in rows]
            )

        return command(request, session, read)

    return execute(request, run)
