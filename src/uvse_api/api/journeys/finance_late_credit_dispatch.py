"""Dispatch one approved former-member late-credit payout in the finance sandbox."""

import os
import re
from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from uvse_api.api.journeys.finance_late_credit_settlement import (
    claim_late_credit_payout,
    mark_late_credit_payout_uncertain,
    record_late_credit_payout_acceptance,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings
from uvse_api.domains.finance.member_exit.late_payout_models import FormerMemberLatePayout
from uvse_api.domains.finance.requests.models import FinancePayoutIntent
from uvse_api.domains.finance.wallets.destinations import active_withdrawal_destination
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import (
    DarajaB2CPayoutProvider,
    PayoutAcceptance,
    PayoutProvider,
    WithdrawalInstruction,
)

_MINIMUM_STALE_AGE = timedelta(minutes=5)


def _require_local_sandbox(session: Session, settings: Settings) -> None:
    if (
        os.environ.get("UVSE_HCODE_PRESENTATION")
        or not is_local_sandbox(settings)
        or settings.database_url is None
    ):
        raise ValueError("finance_exit_payout_dispatch_requires_local_sandbox")
    if session.get_bind().engine.url != make_url(settings.database_url):
        raise ValueError("finance_exit_payout_dispatch_database_mismatch")


def _build_instruction(
    session: Session,
    protector: ProofProtector,
    intent: FinancePayoutIntent,
) -> WithdrawalInstruction:
    case = session.get(FormerMemberLatePayout, intent.exit_payout_case_id)
    if case is None:
        raise ValueError("finance_exit_payout_dispatch_case_missing")
    recipient_context = f"finance.exit.payout.destination:{case.id}"
    phone = protector.open(intent.recipient_ciphertext, recipient_context)
    token = protector.open(
        intent.callback_token_ciphertext, f"finance.exit.payout.callback:{case.id}"
    )
    if (
        intent.recipient_ciphertext != case.destination_ciphertext
        or re.fullmatch(r"\+254[17][0-9]{8}", phone) is None
        or phone[-4:] != case.destination_last_four
        or protector.digest(phone, recipient_context) != intent.recipient_digest
        or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None
        or protector.digest(token, "finance.payout.callback") != intent.callback_token_digest
        or case.principal_minor <= 0
        or case.principal_minor % 100
        or active_withdrawal_destination(
            session,
            protector,
            wallet_id=case.source_wallet_id,
            phone=phone,
            destination_id=case.destination_id,
        )
        is None
    ):
        raise ValueError("finance_exit_payout_dispatch_terms_unavailable")
    return WithdrawalInstruction(
        request_id=str(intent.id),
        amount_minor=case.principal_minor,
        phone_number=phone.removeprefix("+"),
        callback_token=token,
    )


def dispatch_late_credit_payout(
    sessions: sessionmaker[Session],
    *,
    settings: Settings,
    provider: PayoutProvider,
    protector: ProofProtector,
    intent_id: UUID,
) -> UUID | None:
    """Commit one dispatch attempt before handing the exact instruction to a test provider."""
    if isinstance(provider, DarajaB2CPayoutProvider) or provider.provider_key != "mpesa_daraja_b2c":
        raise ValueError("finance_exit_payout_dispatch_requires_test_provider")
    with sessions.begin() as session:
        _require_local_sandbox(session, settings)
        intent = claim_late_credit_payout(session, intent_id=intent_id)
        if intent is None:
            return None
        instruction = _build_instruction(session, protector, intent)

    try:
        acceptance = provider.initiate_payout(instruction)
    except Exception:
        # A transport error leaves the outcome uncertain. A retry could pay twice.
        acceptance = None
    if (
        isinstance(acceptance, PayoutAcceptance)
        and acceptance.state == "processing"
        and isinstance(acceptance.originator_conversation_id, str)
        and isinstance(acceptance.conversation_id, str)
    ):
        try:
            with sessions.begin() as session:
                record_late_credit_payout_acceptance(
                    session,
                    intent_id=intent_id,
                    originator_conversation_id=acceptance.originator_conversation_id,
                    conversation_id=acceptance.conversation_id,
                )
        except ValueError:
            pass
        except IntegrityError as error:
            constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
            if constraint != "uq_finance_payout_originator":
                raise
        else:
            return intent_id

    with sessions.begin() as session:
        mark_late_credit_payout_uncertain(session, intent_id=intent_id)
    return intent_id


def recover_stale_late_credit_payouts(
    sessions: sessionmaker[Session],
    *,
    settings: Settings,
    minimum_age: timedelta = _MINIMUM_STALE_AGE,
    limit: int = 25,
) -> int:
    """Move abandoned dispatch attempts to review while retaining their holds."""
    if minimum_age < _MINIMUM_STALE_AGE or not 1 <= limit <= 50:
        raise ValueError("finance_exit_payout_dispatch_recovery_bounds_invalid")
    with sessions.begin() as session:
        _require_local_sandbox(session, settings)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        intents = session.scalars(
            select(FinancePayoutIntent.id)
            .where(
                FinancePayoutIntent.request_id.is_(None),
                FinancePayoutIntent.state == "dispatching",
                FinancePayoutIntent.dispatch_attempts == 1,
                FinancePayoutIntent.dispatch_started_at <= now - minimum_age,
            )
            .order_by(FinancePayoutIntent.dispatch_started_at, FinancePayoutIntent.id)
            .with_for_update(skip_locked=True)
            .limit(limit)
        ).all()
        return sum(
            mark_late_credit_payout_uncertain(session, intent_id=intent_id) for intent_id in intents
        )
