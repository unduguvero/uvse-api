"""Execute exactly one approved, recipient-authorized member compensation."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_transfer_disputes import EvidenceDigest
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeConsent,
)
from uvse_api.domains.finance.requests.dispute_settlement_models import (
    DISPUTE_SETTLEMENT_SOURCE,
    FinanceTransferDisputeSettlement,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Member transfer dispute settlement"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class DisputeCompensationRequest(Contract):
    terms_sha256: EvidenceDigest


class DisputeCompensationView(Contract):
    dispute_id: UUID
    terms_sha256: EvidenceDigest
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal["compensated"] = "compensated"
    journal_batch_id: UUID
    posted_at: AwareDatetime


class _Reviewer(Contract):
    reviewer_id: UUID
    reviewer_assignment_id: UUID
    scope_id: UUID
    scope_kind: Literal["branch", "foundation"]


class _Proof(_Reviewer):
    sender_id: UUID
    recipient_id: UUID
    recipient_membership_id: UUID
    source_wallet_id: UUID
    destination_wallet_id: UUID
    source_ledger_id: UUID
    destination_ledger_id: UUID
    terms_sha256: EvidenceDigest
    amount_minor: int
    authorized_at: AwareDatetime
    expires_at: AwareDatetime
    review_audit_id: UUID
    consent_audit_id: UUID


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _proof(session: Session, dispute_id: UUID) -> _Proof | None:
    record = (
        session.execute(
            text("""
            SELECT reviewer_id, reviewer_assignment_id, scope_id, scope_kind, sender_id, recipient_id,
                recipient_membership_id, source_wallet_id, destination_wallet_id, terms_sha256,
                amount_minor, authorized_at, expires_at, review_audit_id, consent_audit_id,
                source_ledger_id, destination_ledger_id
            FROM uvse_finance_transfer_dispute_authorized(:dispute)
        """),
            {"dispute": dispute_id},
        )
        .mappings()
        .one_or_none()
    )
    return _Proof.model_validate(record) if record is not None else None


def _require_reviewer(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, dispute_id: UUID, reviewer: _Reviewer
) -> None:
    if workflow.actor(Audience.ADMIN, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if actor.user_id != reviewer.reviewer_id:
        raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
    selected = workflow.session.scalar(
        select(IdentitySession.assignment_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
            IdentitySession.audience == Audience.ADMIN,
        )
    )
    grant = workflow.organizations.assignment(
        reviewer.reviewer_assignment_id, actor.user_id, now=_clock(workflow.session), lock=True
    )
    if (
        grant is None
        or selected != grant.id
        or grant.scope.organization_id != reviewer.scope_id
        or grant.scope.kind.value != reviewer.scope_kind
        or grant.role.value != f"{reviewer.scope_kind}_admin"
    ):
        raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if workflow.actor(Audience.ADMIN, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if not workflow.session.scalar(
        select(
            func.uvse_finance_transfer_dispute_reviewer(
                dispute_id, actor.user_id, reviewer.reviewer_assignment_id, _clock(workflow.session)
            )
        )
    ):
        raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)


def _require_current_recipient(workflow: CompletionWorkflow, proof: _Proof) -> None:
    now = _clock(workflow.session)
    member = workflow.organizations.membership(
        proof.recipient_membership_id, proof.recipient_id, now=now, lock=True
    )
    if (
        member is None
        or member_eligibility_for_membership(workflow, member, now=now, lock=True).status.restricted
    ):
        raise JourneyError("finance_transfer_dispute_recipient_debit_unavailable", 409)


def _lock_wallets(session: Session, proof: _Proof) -> tuple[FinanceWallet, FinanceWallet]:
    wallet_ids = (proof.source_wallet_id, proof.destination_wallet_id)
    if not lock_wallet_debit_admission(session, proof.destination_wallet_id, wait=False):
        raise JourneyError("finance_transfer_dispute_wallet_busy", 409)
    ids_and_ledgers = session.execute(
        select(FinanceWallet.id, FinanceWallet.ledger_account_id).where(
            FinanceWallet.id.in_(wallet_ids)
        )
    ).all()
    account_ids = [row.ledger_account_id for row in ids_and_ledgers]
    accounts = {
        row.id: row
        for row in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(account_ids))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    wallets = {
        row.id: row
        for row in session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_(wallet_ids))
            .order_by(FinanceWallet.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    sender = wallets.get(proof.source_wallet_id)
    recipient = wallets.get(proof.destination_wallet_id)
    if (
        len(accounts) != 2
        or sender is None
        or recipient is None
        or not sender.is_active_personal_for(proof.sender_id)
        or not recipient.is_active_personal_for(proof.recipient_id)
        or sender.ledger_account_id != proof.source_ledger_id
        or recipient.ledger_account_id != proof.destination_ledger_id
    ):
        raise JourneyError("finance_transfer_dispute_wallet_unavailable", 409)
    for wallet in (sender, recipient):
        account = accounts.get(wallet.ledger_account_id)
        if (
            account is None
            or account.code != f"wallet:identity:{wallet.identity_id}:personal"
            or account.state != "active"
            or account.account_type != "liability"
            or account.normal_side != "credit"
            or account.currency != "KES"
        ):
            raise JourneyError("finance_transfer_dispute_wallet_unavailable", 409)
    balances = {
        row.wallet_id: row
        for row in session.scalars(
            select(FinanceWalletBalance)
            .where(FinanceWalletBalance.wallet_id.in_(wallet_ids))
            .order_by(FinanceWalletBalance.wallet_id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    balance = balances.get(recipient.id)
    if (
        len(balances) != 2
        or balance is None
        or balance.posted_minor - balance.held_minor < proof.amount_minor
    ):
        raise JourneyError("finance_transfer_dispute_unencumbered_funds_required", 409)
    return sender, recipient


def _view(row: FinanceTransferDisputeSettlement) -> DisputeCompensationView:
    return DisputeCompensationView(
        dispute_id=row.dispute_id,
        terms_sha256=row.terms_sha256,
        amount_minor=str(row.amount_minor),
        journal_batch_id=row.journal_batch_id,
        posted_at=row.posted_at,
    )


@router.post(
    "/admin/finance/transfer-disputes/{dispute_id}/settlement",
    response_model=DisputeCompensationView,
)
def compensate_member_transfer_dispute(
    dispute_id: UUID, body: DisputeCompensationRequest, request: Request, response: Response
) -> DisputeCompensationView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DisputeCompensationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def settle() -> DisputeCompensationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_transfer_disputes_sandbox_unavailable", 503)
            workflow.budget("finance_transfer_dispute_compensation", str(actor.user_id), limit=25)
            prior = session.get(FinanceTransferDisputeSettlement, dispute_id)
            hint = _proof(session, dispute_id) if prior is None else None
            if actor.user_id != (
                prior.reviewer_id if prior else hint.reviewer_id if hint else None
            ):
                raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
            locked = session.scalar(
                select(FinanceTransferDispute.id)
                .where(FinanceTransferDispute.id == dispute_id)
                .with_for_update(key_share=True, nowait=True)
            )
            if locked is None:
                raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
            existing = session.get(FinanceTransferDisputeSettlement, dispute_id)
            if existing is not None:
                immutable_parties = session.execute(
                    text("""
                    SELECT sender_id, recipient_id
                    FROM uvse_finance_transfer_dispute_provenance(:dispute)
                """),
                    {"dispute": dispute_id},
                ).one_or_none()
                if immutable_parties is None:
                    raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
                session.scalars(
                    select(Identity.id)
                    .where(
                        Identity.id.in_(
                            {
                                immutable_parties.sender_id,
                                immutable_parties.recipient_id,
                                actor.user_id,
                            }
                        )
                    )
                    .order_by(Identity.id)
                    .with_for_update(nowait=True)
                ).all()
                session.execute(
                    text("SELECT uvse_finance_transfer_dispute_lock_provenance(:dispute)"),
                    {"dispute": dispute_id},
                )
                _require_reviewer(
                    workflow,
                    actor,
                    dispute_id,
                    _Reviewer.model_validate(existing, from_attributes=True),
                )
                if existing.terms_sha256 != body.terms_sha256:
                    raise JourneyError("finance_transfer_dispute_terms_conflict", 409)
                return _view(existing)
            proof = _proof(session, dispute_id)
            if proof is None:
                raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
            identities = sorted({proof.sender_id, proof.recipient_id, actor.user_id})
            session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(identities))
                .order_by(Identity.id)
                .with_for_update(nowait=True)
            ).all()
            session.execute(
                text("SELECT uvse_finance_transfer_dispute_lock_provenance(:dispute)"),
                {"dispute": dispute_id},
            )
            if _proof(session, dispute_id) != proof:
                raise JourneyError("finance_transfer_dispute_authority_changed", 409)
            _require_reviewer(workflow, actor, dispute_id, proof)
            if proof.terms_sha256 != body.terms_sha256:
                raise JourneyError("finance_transfer_dispute_terms_conflict", 409)
            if not lock_debit_limit_policy_admission(session, wait=False):
                raise JourneyError("finance_transfer_dispute_debit_policy_busy", 409)
            sender, recipient = _lock_wallets(session, proof)
            _require_current_recipient(workflow, proof)
            posted_at = _clock(session)
            try:
                policy_id = authorize_wallet_debit(
                    session,
                    source=recipient,
                    total_debit_minor=proof.amount_minor,
                    environment=workflow.settings.environment,
                    admitted_at=posted_at,
                )
            except ValueError as error:
                code = str(error)
                if code == "finance_debit_limit_policy_unavailable":
                    raise JourneyError(code, 503) from None
                if code.startswith("finance_debit_"):
                    raise JourneyError(code, 409) from None
                raise
            if _proof(session, dispute_id) != proof:
                raise JourneyError("finance_transfer_dispute_authority_changed", 409)
            _require_reviewer(workflow, actor, dispute_id, proof)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.dispute_compensated",
                resource_type="finance_transfer_dispute",
                resource_id=dispute_id,
                scope_id=proof.scope_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{proof.terms_sha256}",
                    "assignment_id": str(proof.reviewer_assignment_id),
                    "amount_minor": proof.amount_minor,
                    **({"debit_limit_policy_id": str(policy_id)} if policy_id is not None else {}),
                },
            )
            try:
                journal = post_journal(
                    session,
                    source_type=DISPUTE_SETTLEMENT_SOURCE,
                    source_id=dispute_id,
                    audit_record_id=audit.id,
                    posted_at=posted_at,
                    lines=(
                        JournalLine(recipient.ledger_account_id, "debit", proof.amount_minor),
                        JournalLine(sender.ledger_account_id, "credit", proof.amount_minor),
                    ),
                )
            except ValueError as error:
                if str(error) == "finance_insufficient_available_funds":
                    raise JourneyError(
                        "finance_transfer_dispute_unencumbered_funds_required", 409
                    ) from None
                raise
            receipt = FinanceTransferDisputeSettlement(
                dispute_id=dispute_id,
                review_audit_id=proof.review_audit_id,
                consent_audit_id=proof.consent_audit_id,
                scope_id=proof.scope_id,
                scope_kind=proof.scope_kind,
                reviewer_id=proof.reviewer_id,
                reviewer_assignment_id=proof.reviewer_assignment_id,
                terms_sha256=proof.terms_sha256,
                amount_minor=proof.amount_minor,
                journal_batch_id=journal,
                debit_limit_policy_id=policy_id,
                audit_id=audit.id,
                posted_at=posted_at,
            )
            session.add(receipt)
            enqueue(
                session,
                audit=audit,
                event_type=DISPUTE_SETTLEMENT_SOURCE,
                resource_type="finance_transfer_dispute",
                resource_id=dispute_id,
            )
            session.flush()
            session.execute(
                text("""
                SET CONSTRAINTS finance_transfer_dispute_settlement_proof, finance_transfer_dispute_batch_proof,
                                finance_transfer_dispute_entry_proof IMMEDIATE
            """)
            )
            _require_reviewer(workflow, actor, dispute_id, proof)
            if _proof(session, dispute_id) != proof:
                raise JourneyError("finance_transfer_dispute_authority_changed", 409)
            return _view(receipt)

        try:
            return command(request, session, settle)
        except OperationalError as error:
            if getattr(error.orig, "sqlstate", None) == "55P03":
                raise JourneyError("finance_transfer_dispute_wallet_busy", 409) from None
            raise

    return execute(request, run)


@router.get(
    "/client/finance/transfer-disputes/{dispute_id}/settlement",
    response_model=DisputeCompensationView,
)
def read_own_dispute_compensation(
    dispute_id: UUID, request: Request, response: Response
) -> DisputeCompensationView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DisputeCompensationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> DisputeCompensationView:
            actor = workflow.actor(Audience.CLIENT, business=True)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_transfer_disputes_sandbox_unavailable", 503)
            workflow.budget("finance_transfer_dispute_compensation", str(actor.user_id), limit=25)
            receipt = session.scalar(
                select(FinanceTransferDisputeSettlement)
                .join(
                    FinanceTransferDispute,
                    FinanceTransferDispute.id == FinanceTransferDisputeSettlement.dispute_id,
                )
                .join(
                    FinanceTransferDisputeConsent,
                    (
                        FinanceTransferDisputeConsent.dispute_id
                        == FinanceTransferDisputeSettlement.dispute_id
                    )
                    & (
                        FinanceTransferDisputeConsent.audit_id
                        == FinanceTransferDisputeSettlement.consent_audit_id
                    ),
                )
                .where(
                    FinanceTransferDisputeSettlement.dispute_id == dispute_id,
                    or_(
                        FinanceTransferDispute.opened_by == actor.user_id,
                        FinanceTransferDisputeConsent.recipient_id == actor.user_id,
                    ),
                )
            )
            if receipt is None:
                raise JourneyError("finance_transfer_dispute_compensation_not_available", 404)
            if workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            return _view(receipt)

        return command(request, session, read)

    return execute(request, run)
