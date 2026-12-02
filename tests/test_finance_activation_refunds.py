"""Sandbox exact return of partial activation fees after membership revocation."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.activation.models import (
    FinanceActivationFee,
    FinanceActivationFeePayment,
    FinanceActivationFeeRecovery,
)
from uvse_api.domains.finance.activation.service import fund_activation_fee_installment
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.service import (
    create_eligibility_policy_draft,
    publish_eligibility_policy,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _fund_fee(
    engine: Engine, *, installments: tuple[int, ...], state: str
) -> tuple[UUID, UUID, tuple[UUID, ...]]:
    with Session(engine) as session, session.begin():
        parent = None
        branch_id = None
        for kind in ("foundation", "branch", "cbo"):
            organization = Organization(
                kind=kind,
                name=f"Refund {kind}",
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(organization)
            session.flush()
            parent = organization
            if kind == "branch":
                branch_id = organization.id
        assert parent is not None and branch_id is not None
        member = create_identity(
            session, email=f"refund-{uuid4().hex}@example.com", request_id=uuid4()
        )
        now = datetime.now(UTC)
        membership = Membership(user_id=member.id, cbo_id=parent.id, state="active", starts_at=now)
        session.add(membership)
        session.flush()
        authority = SqlOrganizationAuthority(session)
        branch = authority.scope(branch_id)
        scoped_member = authority.membership(membership.id, member.id, now=now)
        assert branch is not None and scoped_member is not None
        draft = create_eligibility_policy_draft(
            session,
            authority=authority,
            branch_scope=branch,
            expected_version=0,
            kyc_required=False,
            activation_fee_required=True,
            grace_period_seconds=3_600,
            notice_effective_at=now + timedelta(hours=2),
            actor_id=member.id,
            request_id=uuid4(),
        )
        publish_eligibility_policy(
            session, policy_id=draft.id, actor_id=member.id, request_id=uuid4()
        )
        wallet = ensure_personal_wallet(session, identity_id=member.id)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.fund",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        cash = ensure_account(
            session,
            code="test.activation.cash",
            name="Fixture cash",
            account_type="asset",
            normal_side="debit",
        )
        post_journal(
            session,
            source_type="finance.test.fund",
            source_id=wallet.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 100_000),
                JournalLine(wallet.ledger_account_id, "credit", 100_000),
            ),
        )
        posted = [
            fund_activation_fee_installment(
                session,
                membership=scoped_member,
                branch_organization_id=branch_id,
                source_wallet=wallet,
                amount_minor=amount_minor,
                actor_id=member.id,
                request_id=uuid4(),
                now=now,
            )
            for amount_minor in installments
        ]
        membership.state = state
        if state == "revoked":
            membership.revoked_at = now
        return posted[0][0].id, wallet.id, tuple(payment.journal_batch_id for _, payment in posted)


@pytest.mark.postgres
def test_revoked_membership_refunds_original_installments_once(pg_engine: Engine) -> None:
    from uvse_api.api.journeys.finance_activation_refunds import run_activation_fee_refunds

    fee_id, wallet_id, sources = _fund_fee(
        pg_engine, installments=(17_500, 12_500), state="revoked"
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(lambda _: run_activation_fee_refunds(pg_engine, limit=10), range(2))
        )
    assert sorted(results) == [(0, 0), (1, 0)]
    assert run_activation_fee_refunds(pg_engine, limit=10) == (0, 0)
    with Session(pg_engine) as session, session.begin():
        fee = session.get(FinanceActivationFee, fee_id)
        result = session.get(FinanceActivationFeeRecovery, fee_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert fee is not None and fee.funded_minor == 30_000 and fee.completed_at is None
        assert result is not None and result.reason == "membership_ended"
        assert result.original_wallet_id == wallet_id and result.amount_minor == 30_000
        assert balance is not None and balance.posted_minor == 100_000
        assert balance.held_minor == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalEntry)
                .where(FinanceJournalEntry.journal_batch_id.in_(sources))
            )
            == 4
        )
        refund = session.get(FinanceJournalBatch, result.journal_batch_id)
        assert refund is not None
        assert refund.source_id == fee_id and refund.audit_record_id == result.audit_record_id
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(
                    OutboxEvent.event_type == "finance.activation_fee.refunded",
                    OutboxEvent.resource_id == fee_id,
                )
            )
            == 1
        )
        journal = session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == refund.id)
        ).all()
        assert {(line.direction, line.amount_minor) for line in journal} == {
            ("debit", 30_000),
            ("credit", 30_000),
        }
        with pytest.raises(DBAPIError, match="Activation fee recovery history is immutable"):
            with session.begin_nested():
                session.execute(text("DELETE FROM uvse_finance_activation_fee_recovery"))

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Activation fee recovery history must be retained"):
            command.downgrade(config, "0093_group_penalty_payment")


@pytest.mark.postgres
def test_activation_refund_excludes_current_suspended_and_allocated_fees(pg_engine: Engine) -> None:
    from uvse_api.api.journeys.finance_activation_refunds import run_activation_fee_refunds

    _fund_fee(pg_engine, installments=(10_000,), state="active")
    _fund_fee(pg_engine, installments=(10_000,), state="suspended")
    _fund_fee(pg_engine, installments=(60_000,), state="revoked")
    assert run_activation_fee_refunds(pg_engine, limit=10) == (0, 0)


@pytest.mark.postgres
def test_frozen_original_wallet_records_one_exception_without_refund(pg_engine: Engine) -> None:
    from uvse_api.api.journeys.finance_activation_refunds import run_activation_fee_refunds

    fee_id, wallet_id, _ = _fund_fee(pg_engine, installments=(15_000,), state="revoked")
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.state = "frozen"
    assert run_activation_fee_refunds(pg_engine, limit=10) == (0, 1)
    assert run_activation_fee_refunds(pg_engine, limit=10) == (0, 0)
    with Session(pg_engine) as session:
        result = session.get(FinanceActivationFeeRecovery, fee_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert result is not None and result.reason == "original_wallet_unavailable"
        assert result.original_wallet_id == wallet_id and result.journal_batch_id is None
        assert balance is not None and balance.posted_minor == 85_000


@pytest.mark.postgres
def test_inconsistent_installment_evidence_creates_an_exception_without_a_credit(
    pg_engine: Engine,
) -> None:
    from uvse_api.api.journeys.finance_activation_refunds import run_activation_fee_refunds

    fee_id, wallet_id, _ = _fund_fee(pg_engine, installments=(20_000,), state="revoked")
    with Session(pg_engine) as session, session.begin():
        fee = session.get(FinanceActivationFee, fee_id)
        funding = session.scalar(
            select(FinanceJournalBatch).where(
                FinanceJournalBatch.source_type == "finance.test.fund",
                FinanceJournalBatch.source_id == wallet_id,
            )
        )
        assert fee is not None and funding is not None
        session.add(
            FinanceActivationFeePayment(
                activation_fee_id=fee.id,
                payer_identity_id=fee.member_user_id,
                source_wallet_id=wallet_id,
                journal_batch_id=funding.id,
                audit_record_id=funding.audit_record_id,
                amount_minor=1,
            )
        )

    assert run_activation_fee_refunds(pg_engine, limit=10) == (0, 1)
    with Session(pg_engine) as session:
        recovery = session.get(FinanceActivationFeeRecovery, fee_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert recovery is not None and recovery.reason == "installment_evidence_invalid"
        assert recovery.original_wallet_id is None and recovery.journal_batch_id is None
        assert balance is not None and balance.posted_minor == 80_000


@pytest.mark.postgres
def test_recovery_history_is_identity_scoped_and_masks_exception_reasons(
    pg_engine: Engine,
) -> None:
    from uvse_api.api.journeys.finance_activation import list_member_activation_fee_recoveries
    from uvse_api.api.journeys.finance_activation_refunds import run_activation_fee_refunds
    from uvse_api.api.journeys.transport import JourneyError

    returned_fee, _, _ = _fund_fee(pg_engine, installments=(18_500,), state="revoked")
    case_fee, case_wallet, _ = _fund_fee(pg_engine, installments=(10_000,), state="revoked")
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, case_wallet)
        assert wallet is not None
        wallet.state = "frozen"
    assert run_activation_fee_refunds(pg_engine, limit=10) == (1, 1)

    with Session(pg_engine) as session:
        returned = session.get(FinanceActivationFee, returned_fee)
        unresolved = session.get(FinanceActivationFee, case_fee)
        assert returned is not None and unresolved is not None

        posted = list_member_activation_fee_recoveries(
            session, member_id=returned.member_user_id, limit=20, before=None
        )
        assert len(posted.items) == 1 and posted.next_before is None
        receipt = posted.items[0]
        assert receipt.recovery_id == returned_fee
        assert receipt.state == "refunded" and receipt.amount_minor == "18500"
        assert receipt.journal_batch_id is not None
        with pytest.raises(JourneyError, match="finance_activation_fee_recovery_cursor_invalid"):
            list_member_activation_fee_recoveries(
                session, member_id=returned.member_user_id, limit=20, before=case_fee
            )

        cases = list_member_activation_fee_recoveries(
            session, member_id=unresolved.member_user_id, limit=20, before=None
        )
        assert len(cases.items) == 1 and cases.items[0].recovery_id == case_fee
        assert cases.items[0].state == "under_review"
        assert cases.items[0].journal_batch_id is None
        assert "original_wallet_unavailable" not in cases.model_dump_json()
