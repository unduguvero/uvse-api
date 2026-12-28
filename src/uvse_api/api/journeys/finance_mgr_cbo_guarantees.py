"""Private CBO commitment terms and member assent for sandbox MGR recovery."""

import json
from collections.abc import Callable
from datetime import date, datetime
from hashlib import sha256
from typing import Annotated, Literal, Self, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, SecretStr, StrictInt, field_validator, model_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeAssent,
    MerryGoRoundCboGuaranteeCommitment,
    MerryGoRoundCboGuaranteeDelivery,
    MerryGoRoundCboGuaranteeVote,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import MerryGoRoundRecoveryNotice
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import ExecutiveOffice
from uvse_api.domains.organizations.models import Organization

router = APIRouter(
    tags=["MGR CBO guarantee commitments"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT = "/client/grow/merry-go-round"
_ADMIN = "/admin/grow/merry-go-round"
_OBLIGATION = "/obligations/{obligation_id}/cbo-guarantees"
_CASE = "/cbo-guarantees/{commitment_id}"

type Amount = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type GuaranteeState = Literal[
    "pending_votes",
    "declined",
    "awaiting_member",
    "member_declined",
    "ready_for_admin",
    "held_for_review",
    "superseded",
    "used",
]
type TermsValue = str | int | UUID | None | list[dict[str, str | int]]


class GuaranteeInstallment(Contract):
    due_date: date
    amount_minor: Amount

    @field_validator("due_date", mode="before")
    @classmethod
    def iso_date_only(cls, value: object) -> object:
        if not isinstance(value, str) or len(value) != 10:
            raise ValueError("mgr_cbo_guarantee_local_date_required")
        return value


class GuaranteeProposal(Contract):
    expected_revision: Annotated[StrictInt, Field(ge=0, lt=2_147_483_647)]
    principal_minor: Amount
    # Retain the original input pair so an exact historical proposal can be replayed.
    agreement_evidence_id: UUID | None = None
    agreement_sha256: Digest | None = None
    installments: Annotated[list[GuaranteeInstallment], Field(min_length=1, max_length=120)]

    @model_validator(mode="after")
    def require_exact_schedule(self) -> Self:
        due = [item.due_date for item in self.installments]
        principal = int(self.principal_minor)
        if (
            principal > MAX_MINOR_UNITS
            or sum(int(item.amount_minor) for item in self.installments) != principal
            or any(previous >= later for previous, later in zip(due, due[1:], strict=False))
        ):
            raise ValueError("mgr_cbo_guarantee_installment_terms_invalid")
        if (self.agreement_evidence_id is None) != (self.agreement_sha256 is None):
            raise ValueError("mgr_cbo_guarantee_legacy_reference_incomplete")
        return self


class GuaranteeVote(Contract):
    office: ExecutiveOffice
    decision: Literal["approved", "declined"]
    terms_sha256: Digest


class GuaranteeAssent(Contract):
    decision: Literal["accepted", "declined"]
    terms_sha256: Digest
    agreement_sha256: Digest | None = None
    wallet_pin: SecretStr

    @field_validator("wallet_pin")
    @classmethod
    def require_pin_format(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if len(pin) != 6 or not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_format_invalid")
        return value


class GuaranteeInstallmentView(Contract):
    due_date: date
    amount_minor: str


class GuaranteeView(Contract):
    commitment_id: UUID
    obligation_id: UUID
    revision: int
    group_id: UUID
    cbo_id: UUID
    principal_minor: str
    outstanding_minor: str
    installments: list[GuaranteeInstallmentView]
    agreement_evidence_id: UUID
    agreement_sha256: Digest
    agreement_text: str | None
    terms_sha256: Digest
    proposed_at: AwareDatetime
    currency: Literal["KES"] = "KES"
    schedule_timezone: Literal["Africa/Nairobi"] = "Africa/Nairobi"
    interest_minor: Literal[0] = 0
    fees_minor: Literal[0] = 0
    automatic_wallet_debit: Literal[False] = False
    state: GuaranteeState
    approved_offices: list[ExecutiveOffice]


class GuaranteeAgreementDelivery(Contract):
    commitment_id: UUID
    agreement_sha256: Digest
    terms_sha256: Digest
    agreement_text: str
    delivered_at: AwareDatetime


def _not_found() -> JourneyError:
    return JourneyError("mgr_cbo_guarantee_unavailable", 404)


def _changed() -> JourneyError:
    return JourneyError("mgr_cbo_guarantee_terms_changed", 409)


def _clock(session: Session) -> datetime:
    return cast(datetime, session.execute(select(func.clock_timestamp())).scalar_one())


def _written_agreement(session: Session, row: MerryGoRoundCboGuaranteeCommitment) -> str | None:
    if row.agreement_evidence_id != row.id:
        return None
    return cast(
        str | None,
        session.scalar(
            text("""
                SELECT uvse_mgr_cbo_guarantee_written_agreement(agreement)
                FROM uvse_finance_mgr_cbo_guarantee_commitment agreement WHERE agreement.id = :id
            """),
            {"id": row.id},
        ),
    )


def _actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("mgr_cbo_guarantee_sandbox_unavailable", 503)
    workflow.budget("mgr_cbo_guarantee", str(actor.user_id), limit=50)
    return actor


def _fresh(workflow: RequestWorkflow, actor: AuthenticatedActor, *, step_up: bool = False) -> None:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if step_up and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _selected(session: Session, actor: AuthenticatedActor) -> IdentitySession:
    selected = session.get(IdentitySession, actor.session_id, populate_existing=True)
    if selected is None or selected.user_id != actor.user_id:
        raise JourneyError("authentication_required", 401)
    return selected


def _is_admin(session: Session, actor: AuthenticatedActor, cbo_id: UUID) -> UUID:
    assignment = _selected(session, actor).assignment_id
    if assignment is None or not session.scalar(
        text("""
        SELECT uvse_mgr_cbo_guarantee_admin(:cbo, :actor, :assignment, clock_timestamp())
    """),
        {"cbo": cbo_id, "actor": actor.user_id, "assignment": assignment},
    ):
        raise _not_found()
    return assignment


def _is_member(
    session: Session, actor: AuthenticatedActor, member_id: UUID, membership_id: UUID
) -> bool:
    return actor.user_id == member_id and _selected(session, actor).membership_id == membership_id


def _lock_stage(session: Session, obligation_id: UUID, actor: AuthenticatedActor) -> None:
    session.execute(
        text("SELECT uvse_mgr_cbo_guarantee_lock_stage(:id, :actor)"),
        {"id": obligation_id, "actor": actor.user_id},
    )


def _case(session: Session, commitment_id: UUID) -> MerryGoRoundCboGuaranteeCommitment:
    row = session.get(MerryGoRoundCboGuaranteeCommitment, commitment_id, populate_existing=True)
    if row is None:
        raise _not_found()
    return row


def _latest(session: Session, obligation_id: UUID) -> MerryGoRoundCboGuaranteeCommitment:
    row = session.scalar(
        select(MerryGoRoundCboGuaranteeCommitment)
        .where(MerryGoRoundCboGuaranteeCommitment.obligation_id == obligation_id)
        .order_by(MerryGoRoundCboGuaranteeCommitment.revision.desc())
        .limit(1)
    )
    if row is None:
        raise _not_found()
    return row


def _case_flag(session: Session, row: MerryGoRoundCboGuaranteeCommitment, state: str) -> bool:
    functions = {
        "current": "uvse_mgr_cbo_guarantee_current(agreement)",
        "latest": "uvse_mgr_cbo_guarantee_latest(agreement)",
        "used": "uvse_mgr_cbo_guarantee_has_use(agreement.id)",
        "quorum": "uvse_mgr_cbo_guarantee_quorum(agreement, clock_timestamp())",
        "member": "uvse_mgr_cbo_guarantee_member(agreement, clock_timestamp())",
    }
    return bool(
        session.scalar(
            text(f"""
        SELECT {functions[state]} FROM uvse_finance_mgr_cbo_guarantee_commitment agreement
        WHERE agreement.id = :id
    """),
            {"id": row.id},
        )
    )


def _votes(session: Session, commitment_id: UUID) -> list[MerryGoRoundCboGuaranteeVote]:
    return list(
        session.scalars(
            select(MerryGoRoundCboGuaranteeVote)
            .where(MerryGoRoundCboGuaranteeVote.commitment_id == commitment_id)
            .order_by(MerryGoRoundCboGuaranteeVote.office)
        )
    )


def _state(
    session: Session,
    row: MerryGoRoundCboGuaranteeCommitment,
    votes: list[MerryGoRoundCboGuaranteeVote],
    *,
    has_written_agreement: bool,
) -> GuaranteeState:
    if _case_flag(session, row, "used"):
        return "used"
    if not _case_flag(session, row, "latest"):
        return "superseded"
    if any(vote.decision == "declined" for vote in votes):
        return "declined"
    assent = session.get(MerryGoRoundCboGuaranteeAssent, row.id)
    if assent is not None and assent.decision == "declined":
        return "member_declined"
    if not has_written_agreement or not _case_flag(session, row, "current"):
        return "held_for_review"
    if not _case_flag(session, row, "quorum"):
        return "held_for_review" if len(votes) == 3 else "pending_votes"
    return "ready_for_admin" if assent is not None else "awaiting_member"


def _view(session: Session, row: MerryGoRoundCboGuaranteeCommitment) -> GuaranteeView:
    votes = _votes(session, row.id)
    agreement = _written_agreement(session, row)
    return GuaranteeView(
        commitment_id=row.id,
        obligation_id=row.obligation_id,
        revision=row.revision,
        group_id=row.group_id,
        cbo_id=row.cbo_id,
        principal_minor=str(row.principal_minor),
        outstanding_minor=str(row.outstanding_minor),
        installments=[
            GuaranteeInstallmentView(
                due_date=date.fromisoformat(str(item["due_date"])),
                amount_minor=str(item["amount_minor"]),
            )
            for item in row.installments
        ],
        agreement_evidence_id=row.agreement_evidence_id,
        agreement_sha256=row.agreement_sha256,
        agreement_text=agreement,
        terms_sha256=row.terms_sha256,
        proposed_at=row.proposed_at,
        state=_state(session, row, votes, has_written_agreement=agreement is not None),
        approved_offices=[
            ExecutiveOffice(vote.office) for vote in votes if vote.decision == "approved"
        ],
    )


def _run[T](
    request: Request,
    response: Response,
    action: Callable[[RequestWorkflow], T],
) -> T | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> T | JSONResponse:
        def invoke() -> T:
            try:
                return action(RequestWorkflow(session, request))
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError("mgr_cbo_guarantee_busy", 409) from None
                raise

        return command(request, session, invoke)

    return execute(request, run)


def _flush(session: Session) -> None:
    try:
        session.flush()
    except IntegrityError as error:
        diagnostic = getattr(error.orig, "diag", None)
        message = getattr(diagnostic, "message_primary", "")
        if message and message.startswith(("Invalid exact MGR CBO guarantee", "MGR CBO guarantee")):
            raise _changed() from None
        raise


def _proposal_scope(
    session: Session, actor: AuthenticatedActor, obligation_id: UUID
) -> UUID | None:
    scope = session.execute(
        select(MerryGoRoundRecoveryNotice, Organization.parent_id)
        .join(Organization, Organization.id == MerryGoRoundRecoveryNotice.group_id)
        .where(MerryGoRoundRecoveryNotice.obligation_id == obligation_id)
    ).one_or_none()
    if scope is None or scope.parent_id is None:
        raise _not_found()
    notice = scope[0]
    if actor.audience is Audience.ADMIN:
        return _is_admin(session, actor, scope.parent_id)
    if not _is_member(session, actor, notice.member_id, notice.membership_id):
        raise _not_found()
    return None


def _propose(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    obligation_id: UUID,
    body: GuaranteeProposal,
) -> GuaranteeView:
    session = workflow.session
    _proposal_scope(session, actor, obligation_id)
    _lock_stage(session, obligation_id, actor)
    assignment = _proposal_scope(session, actor, obligation_id)
    _fresh(workflow, actor, step_up=True)
    installments: list[dict[str, str | int]] = [
        {"due_date": item.due_date.isoformat(), "amount_minor": int(item.amount_minor)}
        for item in body.installments
    ]
    revision = body.expected_revision + 1
    prior = session.scalar(
        select(MerryGoRoundCboGuaranteeCommitment).where(
            MerryGoRoundCboGuaranteeCommitment.obligation_id == obligation_id,
            MerryGoRoundCboGuaranteeCommitment.revision == revision,
        )
    )
    if prior is not None:
        legacy_refs = (
            (prior.agreement_evidence_id, prior.agreement_sha256)
            if prior.agreement_evidence_id != prior.id
            else (None, None)
        )
        if (
            prior.proposer_id != actor.user_id
            or prior.proposer_audience != actor.audience
            or prior.proposer_assignment_id != assignment
            or prior.principal_minor != int(body.principal_minor)
            or prior.installments != installments
            or (body.agreement_evidence_id, body.agreement_sha256) != legacy_refs
        ):
            raise _changed()
        view = _view(session, prior)
        _fresh(workflow, actor, step_up=True)
        _proposal_scope(session, actor, obligation_id)
        return view
    if body.agreement_evidence_id is not None:
        raise JourneyError("mgr_cbo_guarantee_server_agreement_required", 409)
    latest = session.scalar(
        select(func.max(MerryGoRoundCboGuaranteeCommitment.revision)).where(
            MerryGoRoundCboGuaranteeCommitment.obligation_id == obligation_id
        )
    )
    if (latest or 0) != body.expected_revision:
        raise _changed()
    facts = session.execute(
        text("SELECT * FROM uvse_mgr_cbo_guarantee_candidate(:id)"), {"id": obligation_id}
    ).one_or_none()
    principal = int(body.principal_minor)
    if facts is None or principal > min(facts.uncovered_minor, facts.available_minor):
        raise JourneyError("mgr_cbo_guarantee_source_not_ready", 409)
    commitment_id = uuid4()
    written = cast(
        str,
        session.execute(
            text("""
                SELECT uvse_mgr_cbo_guarantee_agreement_v1(
                    :id, :obligation, :cbo, :revision, :principal, CAST(:schedule AS jsonb)
                )
            """),
            {
                "id": commitment_id,
                "obligation": obligation_id,
                "cbo": facts.cbo_id,
                "revision": revision,
                "principal": principal,
                "schedule": json.dumps(installments),
            },
        ).scalar_one(),
    )
    agreement_sha256 = sha256(written.encode("utf-8")).hexdigest()
    fields: dict[str, TermsValue] = {
        "id": commitment_id,
        "obligation_id": obligation_id,
        "revision": revision,
        "member_id": facts.member_id,
        "membership_id": facts.membership_id,
        "membership_version": facts.membership_version,
        "group_id": facts.group_id,
        "cbo_id": facts.cbo_id,
        "source_wallet_id": facts.source_wallet_id,
        "source_ledger_id": facts.source_ledger_id,
        "savings_allocation_id": facts.savings_allocation_id,
        "outstanding_minor": facts.outstanding_minor,
        "principal_minor": principal,
        "installments": installments,
        "agreement_evidence_id": commitment_id,
        "agreement_sha256": agreement_sha256,
        "proposer_id": actor.user_id,
        "proposer_audience": actor.audience.value,
        "proposer_assignment_id": assignment,
    }
    digest = session.execute(
        text("SELECT uvse_mgr_cbo_guarantee_digest(CAST(:payload AS jsonb))"),
        {"payload": json.dumps(fields, default=str)},
    ).scalar_one()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.contribution.mgr.cbo_guarantee_proposed",
        resource_type="mgr_cbo_guarantee_commitment",
        resource_id=commitment_id,
        scope_id=facts.cbo_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "state": "proposed",
            "terms_sha256": f"sha256:{digest}",
            "agreement_sha256": f"sha256:{agreement_sha256}",
            "amount_minor": principal,
        },
    )
    row = MerryGoRoundCboGuaranteeCommitment(
        **fields,
        terms_sha256=digest,
        proposer_session_id=actor.session_id,
        proposed_at=_clock(session),
        audit_id=audit.id,
    )
    session.add(row)
    _flush(session)
    view = _view(session, row)
    _fresh(workflow, actor, step_up=True)
    _proposal_scope(session, actor, obligation_id)
    if not _case_flag(session, row, "current"):
        raise _changed()
    return view


@router.post(f"{_ADMIN}{_OBLIGATION}", response_model=GuaranteeView)
def propose_admin_cbo_guarantee(
    obligation_id: UUID, body: GuaranteeProposal, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _propose(
            workflow,
            _actor(workflow, Audience.ADMIN),
            obligation_id,
            body,
        ),
    )


@router.post(f"{_CLIENT}{_OBLIGATION}", response_model=GuaranteeView)
def propose_member_cbo_guarantee(
    obligation_id: UUID, body: GuaranteeProposal, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _propose(
            workflow,
            _actor(workflow, Audience.CLIENT),
            obligation_id,
            body,
        ),
    )


def _seat(
    session: Session, actor: AuthenticatedActor, row: MerryGoRoundCboGuaranteeCommitment
) -> tuple[ExecutiveOffice, UUID, int, UUID, int]:
    membership_id = _selected(session, actor).membership_id
    seat = session.execute(
        text("""
        SELECT * FROM uvse_mgr_cbo_guarantee_seats(:cbo, clock_timestamp())
        WHERE voter_id = :voter AND membership_id = :membership
    """),
        {"cbo": row.cbo_id, "voter": actor.user_id, "membership": membership_id},
    ).one_or_none()
    if seat is None:
        raise _not_found()
    return (
        ExecutiveOffice(seat.office),
        seat.appointment_id,
        seat.appointment_version,
        seat.membership_id,
        seat.membership_version,
    )


def _read_scope(
    workflow: RequestWorkflow, actor: AuthenticatedActor, row: MerryGoRoundCboGuaranteeCommitment
) -> None:
    if actor.audience is Audience.ADMIN:
        _is_admin(workflow.session, actor, row.cbo_id)
    elif actor.user_id != row.member_id:
        _seat(workflow.session, actor, row)


def _read(
    workflow: RequestWorkflow, actor: AuthenticatedActor, row: MerryGoRoundCboGuaranteeCommitment
) -> GuaranteeView:
    _read_scope(workflow, actor, row)
    view = _view(workflow.session, row)
    _fresh(workflow, actor)
    _read_scope(workflow, actor, row)
    return view


@router.get(f"{_ADMIN}{_OBLIGATION}", response_model=GuaranteeView)
def read_latest_admin_cbo_guarantee(
    obligation_id: UUID, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _read(
            workflow, _actor(workflow, Audience.ADMIN), _latest(workflow.session, obligation_id)
        ),
    )


@router.get(f"{_CLIENT}{_OBLIGATION}", response_model=GuaranteeView)
def read_latest_client_cbo_guarantee(
    obligation_id: UUID, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _read(
            workflow, _actor(workflow, Audience.CLIENT), _latest(workflow.session, obligation_id)
        ),
    )


@router.get(f"{_ADMIN}{_CASE}", response_model=GuaranteeView)
def read_admin_cbo_guarantee(
    commitment_id: UUID, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _read(
            workflow, _actor(workflow, Audience.ADMIN), _case(workflow.session, commitment_id)
        ),
    )


@router.get(f"{_CLIENT}{_CASE}", response_model=GuaranteeView)
def read_client_cbo_guarantee(
    commitment_id: UUID, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    return _run(
        request,
        response,
        lambda workflow: _read(
            workflow, _actor(workflow, Audience.CLIENT), _case(workflow.session, commitment_id)
        ),
    )


def _independent(
    session: Session, actor: AuthenticatedActor, row: MerryGoRoundCboGuaranteeCommitment
) -> None:
    if session.scalar(
        text("""
        SELECT uvse_finance_group_same_person(:actor, :member)
            OR uvse_finance_group_same_person(:actor, :proposer)
            OR EXISTS (
                SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_vote prior
                WHERE prior.commitment_id = :id AND prior.voter_id <> :actor
                  AND uvse_finance_group_same_person(:actor, prior.voter_id)
            )
    """),
        {
            "id": row.id,
            "actor": actor.user_id,
            "member": row.member_id,
            "proposer": row.proposer_id,
        },
    ):
        raise JourneyError("mgr_cbo_guarantee_independent_office_required", 403)


@router.post(f"{_CLIENT}{_CASE}/vote", response_model=GuaranteeView)
def vote_cbo_guarantee(
    commitment_id: UUID, body: GuaranteeVote, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    def vote(workflow: RequestWorkflow) -> GuaranteeView:
        actor = _actor(workflow, Audience.CLIENT)
        session = workflow.session
        row = _case(session, commitment_id)
        _seat(session, actor, row)
        _lock_stage(session, row.obligation_id, actor)
        seat = _seat(session, actor, row)
        office, appointment_id, appointment_version, membership_id, membership_version = seat
        if body.office is not office:
            raise _not_found()
        if row.terms_sha256 != body.terms_sha256:
            raise _changed()
        _fresh(workflow, actor, step_up=True)
        _independent(session, actor, row)
        previous = session.get(MerryGoRoundCboGuaranteeVote, (row.id, office.value))
        if previous is not None:
            if (
                previous.voter_id != actor.user_id
                or previous.membership_id != membership_id
                or previous.appointment_id != appointment_id
                or previous.appointment_version != appointment_version
                or previous.membership_version != membership_version
                or previous.decision != body.decision
            ):
                raise _changed()
            view = _view(session, row)
        else:
            if not _case_flag(session, row, "current") or any(
                prior.decision == "declined" for prior in _votes(session, row.id)
            ):
                raise _changed()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.mgr.cbo_guarantee_voted",
                resource_type="mgr_cbo_guarantee_commitment",
                resource_id=row.id,
                scope_id=row.cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "state": body.decision,
                    "terms_sha256": f"sha256:{row.terms_sha256}",
                    "amount_minor": row.principal_minor,
                },
            )
            session.add(
                MerryGoRoundCboGuaranteeVote(
                    commitment_id=row.id,
                    office=office.value,
                    voter_id=actor.user_id,
                    membership_id=membership_id,
                    membership_version=membership_version,
                    appointment_id=appointment_id,
                    appointment_version=appointment_version,
                    session_id=actor.session_id,
                    decision=body.decision,
                    terms_sha256=row.terms_sha256,
                    voted_at=_clock(session),
                    audit_id=audit.id,
                )
            )
            _flush(session)
            view = _view(session, row)
            if not _case_flag(session, row, "current"):
                raise _changed()
        _fresh(workflow, actor, step_up=True)
        if _seat(session, actor, row) != seat:
            raise _changed()
        _independent(session, actor, row)
        return view

    return _run(request, response, vote)


@router.post(f"{_CLIENT}{_CASE}/agreement", response_model=GuaranteeAgreementDelivery)
def open_member_cbo_guarantee_agreement(
    commitment_id: UUID, request: Request, response: Response
) -> GuaranteeAgreementDelivery | JSONResponse:
    def deliver(workflow: RequestWorkflow) -> GuaranteeAgreementDelivery:
        actor = _actor(workflow, Audience.CLIENT)
        session = workflow.session
        row = _case(session, commitment_id)
        if not _is_member(session, actor, row.member_id, row.membership_id):
            raise _not_found()
        _lock_stage(session, row.obligation_id, actor)
        _fresh(workflow, actor, step_up=True)
        if not _is_member(session, actor, row.member_id, row.membership_id) or not _case_flag(
            session, row, "member"
        ):
            raise _not_found()
        agreement = _written_agreement(session, row)
        if (
            agreement is None
            or not _case_flag(session, row, "current")
            or not _case_flag(session, row, "quorum")
        ):
            raise JourneyError("mgr_cbo_guarantee_agreement_unavailable", 409)
        delivery = session.get(MerryGoRoundCboGuaranteeDelivery, (row.id, actor.session_id))
        if delivery is None:
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.mgr.cbo_guarantee_agreement_delivered",
                resource_type="mgr_cbo_guarantee_commitment",
                resource_id=row.id,
                scope_id=row.cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "state": "delivered",
                    "terms_sha256": f"sha256:{row.terms_sha256}",
                    "agreement_sha256": f"sha256:{row.agreement_sha256}",
                    "amount_minor": row.principal_minor,
                },
            )
            delivery = MerryGoRoundCboGuaranteeDelivery(
                commitment_id=row.id,
                session_id=actor.session_id,
                member_id=actor.user_id,
                agreement_sha256=row.agreement_sha256,
                delivered_at=_clock(session),
                audit_id=audit.id,
            )
            session.add(delivery)
            _flush(session)
        _fresh(workflow, actor, step_up=True)
        if not _case_flag(session, row, "member"):
            raise _not_found()
        return GuaranteeAgreementDelivery(
            commitment_id=row.id,
            agreement_sha256=row.agreement_sha256,
            terms_sha256=row.terms_sha256,
            agreement_text=agreement,
            delivered_at=delivery.delivered_at,
        )

    return _run(request, response, deliver)


@router.post(f"{_CLIENT}{_CASE}/assent", response_model=GuaranteeView)
def assent_to_cbo_guarantee(
    commitment_id: UUID, body: GuaranteeAssent, request: Request, response: Response
) -> GuaranteeView | JSONResponse:
    def assent(workflow: RequestWorkflow) -> GuaranteeView | JSONResponse:
        actor = _actor(workflow, Audience.CLIENT)
        session = workflow.session
        row = _case(session, commitment_id)
        if not _is_member(session, actor, row.member_id, row.membership_id):
            raise _not_found()
        _lock_stage(session, row.obligation_id, actor)
        if row.terms_sha256 != body.terms_sha256 or (
            body.agreement_sha256 is not None and row.agreement_sha256 != body.agreement_sha256
        ):
            raise _changed()
        _fresh(workflow, actor, step_up=True)
        if not workflow.pin.verify(
            actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
        ):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        previous = session.get(MerryGoRoundCboGuaranteeAssent, row.id)
        if previous is not None:
            if previous.member_id != actor.user_id or previous.decision != body.decision:
                raise _changed()
            view = _view(session, row)
        else:
            if not _case_flag(session, row, "current") or not _case_flag(session, row, "quorum"):
                raise JourneyError("mgr_cbo_guarantee_approval_unavailable", 409)
            if body.decision == "accepted":
                delivery = session.get(MerryGoRoundCboGuaranteeDelivery, (row.id, actor.session_id))
                if (
                    body.agreement_sha256 is None
                    or delivery is None
                    or delivery.agreement_sha256 != body.agreement_sha256
                ):
                    raise JourneyError("mgr_cbo_guarantee_agreement_delivery_required", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.mgr.cbo_guarantee_assent",
                resource_type="mgr_cbo_guarantee_commitment",
                resource_id=row.id,
                scope_id=row.cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "state": body.decision,
                    "terms_sha256": f"sha256:{row.terms_sha256}",
                    "amount_minor": row.principal_minor,
                    **(
                        {"agreement_sha256": f"sha256:{body.agreement_sha256}"}
                        if body.decision == "accepted"
                        else {}
                    ),
                },
            )
            session.add(
                MerryGoRoundCboGuaranteeAssent(
                    commitment_id=row.id,
                    member_id=actor.user_id,
                    session_id=actor.session_id,
                    decision=body.decision,
                    terms_sha256=row.terms_sha256,
                    decided_at=_clock(session),
                    audit_id=audit.id,
                )
            )
            _flush(session)
            view = _view(session, row)
            if not _case_flag(session, row, "current") or not _case_flag(session, row, "quorum"):
                raise _changed()
        _fresh(workflow, actor, step_up=True)
        if not _is_member(session, actor, row.member_id, row.membership_id) or not _case_flag(
            session, row, "member"
        ):
            raise _not_found()
        return view

    return _run(request, response, assent)
