"""Internal local-sandbox correction for an authenticated terminal failure."""

import re
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Uuid, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.finance_late_credit_dispatch import _require_local_sandbox
from uvse_api.api.journeys.finance_late_credit_settlement import _intent
from uvse_api.api.journeys.finance_payouts import _safe_provider_identifier
from uvse_api.api.journeys.finance_provider_corrections import _lock_authority_identities
from uvse_api.api.journeys.finance_provider_statements import (
    _require_operator,
    _retain_operator_authority,
)
from uvse_api.api.journeys.payment_callbacks import StatusCallbackResult
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.member_exit.late_payout_models import (
    FormerMemberLatePayout,
    FormerMemberLatePayoutReview,
)
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.member_exit.payout_failure_models import (
    LATE_PAYOUT_FAILURE_RESOURCE,
    FinanceExitPayoutFailure,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.outbox.service import enqueue


@dataclass(frozen=True, slots=True)
class LateCreditFailureTerms:
    case_id: UUID
    intent_id: UUID
    hold_id: UUID
    wallet_id: UUID
    wallet_account_id: UUID
    gross_minor: int
    terms_sha256: str


def record_verified_late_credit_failure(
    session: Session,
    *,
    settings: Settings,
    intent_id: UUID,
    status: StatusCallbackResult,
    body_digest: str,
    request_id: UUID,
) -> LateCreditFailureTerms:
    """Retain a separately authenticated sandbox status; keep the original hold active.

    The caller must verify the status against its trusted query and expected correlation.
    This function has no callback, provider, or job entry point.
    """
    _require_local_sandbox(session, settings)
    original_origin = status.original_originator_conversation_id
    original_conversation = status.original_conversation_id
    if (
        status.transaction_status != "failed"
        or status.result_type != 0
        or status.result_code != 0
        or not status.failure_fields_valid
        or status.receipt_id is not None
        or type(status.amount_minor) is not int
        or original_origin is None
        or original_conversation is None
        or not all(
            _safe_provider_identifier(ref)
            for ref in (
                original_origin,
                original_conversation,
                status.query_originator_conversation_id,
                status.query_conversation_id,
            )
        )
        or re.fullmatch(r"[0-9a-f]{64}", body_digest) is None
    ):
        raise ValueError("late_credit_terminal_failure_evidence_required")

    intent = _intent(session, intent_id)
    if intent is None or intent.exit_payout_case_id is None or intent.exit_payout_hold_id is None:
        raise ValueError("late_credit_payout_missing")
    case = session.get_one(FormerMemberLatePayout, intent.exit_payout_case_id)
    if (
        intent.originator_conversation_id != original_origin
        or intent.conversation_id != original_conversation
        or case.principal_minor != status.amount_minor
    ):
        raise ValueError("late_credit_terminal_failure_mismatch")
    wallet = session.get_one(FinanceWallet, case.source_wallet_id)
    digest = session.scalar(
        select(
            func.uvse_exit_payout_failure_terms(
                intent_id,
                body_digest,
                status.query_originator_conversation_id,
                status.query_conversation_id,
            )
        )
    )
    if not isinstance(digest, str):
        raise ValueError("late_credit_terminal_failure_evidence_required")
    terms = LateCreditFailureTerms(
        case.id,
        intent_id,
        intent.exit_payout_hold_id,
        wallet.id,
        wallet.ledger_account_id,
        case.gross_minor,
        digest,
    )
    existing = session.get(FinanceExitPayoutFailure, intent_id)
    if existing is not None:
        if existing.terms_sha256 != digest:
            raise ValueError("late_credit_terminal_failure_conflict")
        return terms
    if intent.state != "needs_reconciliation":
        raise ValueError("late_credit_terminal_failure_not_reviewable")
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.member_exit.failure_retained",
        resource_type=LATE_PAYOUT_FAILURE_RESOURCE,
        resource_id=intent_id,
        request_id=request_id,
        outcome="success",
        details={"terms_sha256": f"sha256:{digest}"},
    )
    session.add(
        FinanceExitPayoutFailure(
            intent_id=intent_id,
            evidence_audit_id=audit.id,
            originator_conversation_id=original_origin,
            conversation_id=original_conversation,
            query_originator_conversation_id=status.query_originator_conversation_id,
            query_conversation_id=status.query_conversation_id,
            principal_minor=status.amount_minor,
            body_digest=body_digest,
            terms_sha256=digest,
        )
    )
    session.flush()
    return terms


def _verified_person(session: Session, identity_id: UUID) -> UUID | None:
    return session.scalar(select(func.uvse_exit_failure_person(identity_id, type_=Uuid)))


def decide_late_credit_failure_release(
    workflow: CompletionWorkflow, *, intent_id: UUID, terms_sha256: str, approve: bool
) -> bool:
    """Propose or independently approve exact terms; False means an exact replay."""
    session = workflow.session
    _require_local_sandbox(session, workflow.settings)
    actor = workflow.actor(Audience.ADMIN, business=True)
    _require_operator(workflow, actor, write=True)
    intent = _intent(session, intent_id)
    failure = session.get(FinanceExitPayoutFailure, intent_id, populate_existing=True)
    if (
        intent is None
        or intent.exit_payout_case_id is None
        or intent.exit_payout_hold_id is None
        or failure is None
        or failure.terms_sha256 != terms_sha256
    ):
        raise JourneyError("late_credit_failure_release_terms_unavailable", 409)

    replay_id = failure.decision_audit_id if approve else failure.proposal_audit_id
    if replay_id is not None:
        audit = get_audit_reference(session, replay_id)
        if audit is None or audit.actor_id != actor.user_id:
            raise JourneyError("late_credit_failure_release_decision_already_retained", 409)
        return False
    if intent.state != "needs_reconciliation" or (approve and failure.proposal_audit_id is None):
        raise JourneyError("late_credit_failure_release_state_unavailable", 409)

    case = session.get_one(FormerMemberLatePayout, intent.exit_payout_case_id)
    completed = session.get_one(MemberExitCompletion, case.completion_id)
    review = session.get_one(FormerMemberLatePayoutReview, case.id)
    excluded = {completed.member_id, review.reviewer_id}
    proposer = None
    if failure.proposal_audit_id is not None:
        proposal = get_audit_reference(session, failure.proposal_audit_id)
        if proposal is None or proposal.actor_id is None:
            raise JourneyError("late_credit_failure_release_state_unavailable", 409)
        proposer = proposal.actor_id
        excluded.add(proposer)
    _lock_authority_identities(workflow, actor.user_id, *excluded)
    actor_person = _verified_person(session, actor.user_id)
    if (
        actor_person is None
        or _verified_person(session, completed.member_id) != review.member_person_id
        or _verified_person(session, review.reviewer_id) != review.reviewer_person_id
        or (
            proposer is not None
            and _verified_person(session, proposer) != failure.proposal_person_id
        )
    ):
        raise JourneyError("late_credit_failure_release_person_proof_required", 403)
    if any(
        session.scalar(select(func.uvse_finance_group_same_person(actor.user_id, peer)))
        is not False
        for peer in sorted(excluded)
    ):
        raise JourneyError("finance_provider_correction_independence_required", 403)
    _retain_operator_authority(workflow, actor, write=True)
    actor_grant = session.get_one(IdentitySession, actor.session_id).platform_grant_id
    if actor_grant is None:
        raise JourneyError("finance_provider_statement_access_denied", 403)

    action = (
        "finance.member_exit.failure_release_approved"
        if approve
        else "finance.member_exit.failure_release_proposed"
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=LATE_PAYOUT_FAILURE_RESOURCE,
        resource_id=intent_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"terms_sha256": f"sha256:{terms_sha256}"},
    )
    if approve:
        session.get_one(FinanceWallet, case.source_wallet_id, with_for_update=True)
        balance = session.get_one(
            FinanceWalletBalance,
            case.source_wallet_id,
            with_for_update=True,
            populate_existing=True,
        )
        failure.decision_audit_id = audit.id
        failure.decision_session_id = actor.session_id
        failure.decision_person_id = actor_person
        failure.decision_grant_id = actor_grant
        failure.posted_before_minor = balance.posted_minor
        session.flush()
        if not release_hold(session, hold_id=intent.exit_payout_hold_id):
            raise JourneyError("late_credit_failure_release_hold_unavailable", 409)
        intent.state = "failed"
        intent.failure_code = "exit_payout_terminal_failure"
        intent.revision += 1
    else:
        failure.proposal_audit_id = audit.id
        failure.proposal_session_id = actor.session_id
        failure.proposal_person_id = actor_person
        failure.proposal_grant_id = actor_grant
    enqueue(
        session,
        audit=audit,
        event_type=action,
        resource_type=LATE_PAYOUT_FAILURE_RESOURCE,
        resource_id=intent_id,
    )
    return True
