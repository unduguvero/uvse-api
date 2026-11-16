"""Group-scoped MGR setup and immutable recipient approval."""

from datetime import datetime
from typing import Annotated, Self
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import (
    _admin_scope,
    _amount,
    _notify,
    _now,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import ExecutiveOffice, OrganizationKind
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Grow merry-go-round"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class MerryGoRoundApproval(Contract):
    expected_program_version: int = Field(ge=1)
    per_member_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    participant_membership_ids: Annotated[list[UUID], Field(min_length=2, max_length=100)]

    @model_validator(mode="after")
    def unique_members(self) -> Self:
        if len(set(self.participant_membership_ids)) != len(self.participant_membership_ids):
            raise ValueError("merry-go-round participants must be unique")
        return self


class MerryGoRoundView(Contract):
    program_id: UUID
    cycle_id: UUID
    round_id: UUID
    round_number: int
    scope_organization_id: UUID
    participant_membership_ids: list[UUID]
    recipient_membership_id: UUID
    per_member_minor: str
    cycle_target_minor: str
    state: str
    due_at: datetime


@router.post(
    "/admin/grow/merry-go-rounds/{program_id}/approve",
    response_model=MerryGoRoundView,
)
def approve_merry_go_round(
    program_id: UUID,
    body: MerryGoRoundApproval,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> MerryGoRoundView | JSONResponse:
    def operation(session: Session) -> MerryGoRoundView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> MerryGoRoundView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or program.program_type != "merry_go_round":
                raise JourneyError("merry_go_round_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if scope.kind is not OrganizationKind.GROUP:
                raise JourneyError("merry_go_round_group_scope_required", 409)

            def persist() -> MerryGoRoundView:
                if program.state != "proposed" or program.version != body.expected_program_version:
                    raise JourneyError("merry_go_round_version_conflict", 409)
                if program.proposed_due_at is None or program.recurrence not in {
                    "weekly",
                    "monthly",
                }:
                    raise JourneyError("merry_go_round_terms_invalid", 409)
                now = _now(workflow)
                if program.proposed_due_at <= now:
                    raise JourneyError("merry_go_round_deadline_invalid", 409)
                per_member_minor = _amount(body.per_member_minor)
                target_minor = per_member_minor * len(body.participant_membership_ids)
                if target_minor > 9_000_000_000_000_000:
                    raise JourneyError("merry_go_round_target_invalid", 422)

                memberships = list(
                    session.scalars(
                        select(Membership)
                        .where(
                            Membership.id.in_(body.participant_membership_ids),
                            Membership.group_id == scope.organization_id,
                            Membership.cbo_id == scope.ancestry[1],
                            Membership.state == "active",
                            Membership.starts_at <= now,
                            (Membership.expires_at.is_(None) | (Membership.expires_at > now)),
                            Membership.revoked_at.is_(None),
                        )
                        .with_for_update()
                    )
                )
                membership_by_id = {row.id: row for row in memberships}
                if set(membership_by_id) != set(body.participant_membership_ids):
                    raise JourneyError("merry_go_round_participant_unavailable", 404)
                identities = {
                    row.id: row
                    for row in session.scalars(
                        select(Identity).where(
                            Identity.id.in_(membership.user_id for membership in memberships),
                            Identity.status == "active",
                        )
                    )
                }
                if len(identities) != len(memberships):
                    raise JourneyError("merry_go_round_participant_unavailable", 409)
                initiator_membership = next(
                    (row for row in memberships if row.user_id == program.initiator_identity_id),
                    None,
                )
                if initiator_membership is None:
                    raise JourneyError("merry_go_round_initiator_required", 409)
                appointment = workflow.organizations.executive_appointment(
                    initiator_membership.id,
                    program.initiator_identity_id,
                    scope.organization_id,
                    now=now,
                    lock=True,
                )
                if appointment is None or appointment.office not in set(ExecutiveOffice):
                    raise JourneyError("merry_go_round_executive_unavailable", 409)
                participant_identity_ids = [
                    membership_by_id[membership_id].user_id
                    for membership_id in body.participant_membership_ids
                ]
                participations = {
                    row.identity_id: row
                    for row in session.scalars(
                        select(ContributionParticipation)
                        .where(
                            ContributionParticipation.program_id == program.id,
                            ContributionParticipation.target_type == "member",
                            ContributionParticipation.identity_id.in_(participant_identity_ids),
                        )
                        .with_for_update()
                    )
                }
                if any(
                    identity_id not in participations
                    or participations[identity_id].state not in {"requested", "accepted"}
                    for identity_id in participant_identity_ids
                ):
                    raise JourneyError("merry_go_round_participants_not_confirmed", 409)

                branch_id = next(
                    (
                        candidate_id
                        for candidate_id in scope.ancestry
                        if (candidate := workflow.organizations.scope(candidate_id, lock=True))
                        is not None
                        and candidate.kind is OrganizationKind.BRANCH
                    ),
                    None,
                )
                if branch_id is None:
                    raise JourneyError("contribution_branch_unavailable", 409)
                escrow = ensure_branch_escrow(
                    session,
                    authority=workflow.organizations,
                    branch_organization_id=branch_id,
                )
                program.state = "active"
                program.proposed_target_minor = per_member_minor
                program.approved_by = actor.user_id
                program.approved_at = now
                program.version += 1
                cycle = ContributionCycle(
                    program_id=program.id,
                    cycle_number=1,
                    program_version=program.version,
                    target_minor=target_minor,
                    collected_minor=0,
                    state="active",
                    escrow_account_id=escrow.id,
                    starts_at=now,
                    due_at=program.proposed_due_at,
                )
                session.add(cycle)
                session.flush()
                recipients: list[MerryGoRoundRecipient] = []
                for position, membership_id in enumerate(body.participant_membership_ids, 1):
                    membership = membership_by_id[membership_id]
                    participation = participations[membership.user_id]
                    participation.state = "approved"
                    participation.assigned_minor = per_member_minor
                    participation.approved_by = actor.user_id
                    participation.approved_at = now
                    participation.version += 1
                    session.add(
                        ContributionCycleParticipation(
                            cycle_id=cycle.id,
                            participation_id=participation.id,
                            assigned_minor=per_member_minor,
                            state="enrolled",
                        )
                    )
                    recipient = MerryGoRoundRecipient(
                        program_id=program.id,
                        position=position,
                        membership_id=membership.id,
                        identity_id=membership.user_id,
                        approved_by=actor.user_id,
                        approved_at=now,
                    )
                    recipients.append(recipient)
                    session.add(recipient)
                session.flush()
                round_row = MerryGoRoundRound(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    round_number=1,
                    recipient_id=recipients[0].id,
                    state="collecting",
                )
                session.add(round_row)
                session.flush()
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.merry_go_round_approved",
                    resource_type="finance_merry_go_round_round",
                    resource_id=round_row.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "merry_go_round",
                        "state": "collecting",
                        "version": program.version,
                        "count": len(recipients),
                    },
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_merry_go_round_round",
                    resource_id=round_row.id,
                )
                for recipient in recipients:
                    _notify(
                        workflow,
                        recipient_id=recipient.identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.cycle_started",
                        resource_type="finance_merry_go_round_round",
                        resource_id=round_row.id,
                        scope_id=scope.organization_id,
                        audit_id=audit.id,
                    )
                return MerryGoRoundView(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    round_id=round_row.id,
                    round_number=round_row.round_number,
                    scope_organization_id=scope.organization_id,
                    participant_membership_ids=[row.membership_id for row in recipients],
                    recipient_membership_id=recipients[0].membership_id,
                    per_member_minor=str(per_member_minor),
                    cycle_target_minor=str(target_minor),
                    state=round_row.state,
                    due_at=cycle.due_at,
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.merry_go_round.approve",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return MerryGoRoundView.model_validate(stored.body)

        return command(request, session, run)

    return execute(request, operation)
