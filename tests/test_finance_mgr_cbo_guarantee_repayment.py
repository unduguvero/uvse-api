"""An original MGR debtor pays an exact written installment through the private wallet route."""

from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_cbo_guarantee_terms import (
    _agreement_sha,
    _route,
    _run_wallet_recovery,
    _seed_cbo,
    _terms_body,
)
from test_finance_mgr_cbo_guarantee_use import _approver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_organization_savings_wallet_funding import _limits
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_repayment_models import (
    CBO_GUARANTEE_REPAYMENT_SOURCE,
    MerryGoRoundCboGuaranteeRepayment,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof

pytestmark = pytest.mark.postgres
_INSTALLMENT = 10_000


@dataclass(frozen=True)
class PostedDebt:
    commitment_id: UUID
    path: str
    body: dict[str, object]
    destination_id: UUID


@pytest.fixture
def posted_debt(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> PostedDebt:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case = recovery_case
    creditor_wallet, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    proposal = setup.client.post(
        _route(case), headers=case.actor[0], json=_terms_body(_INSTALLMENT * 2)
    )
    assert proposal.status_code == 200, proposal.text
    commitment_id = UUID(proposal.json()["commitment_id"])
    path = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    terms = {"terms_sha256": proposal.json()["terms_sha256"]}
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        vote = setup.client.post(
            f"{path}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", **terms},
        )
        assert vote.status_code == 200, vote.text
    agreement_sha = _agreement_sha(setup, case.actor, path)
    assent = setup.client.post(
        f"{path}/assent",
        headers=case.actor[0],
        json={
            "decision": "accepted",
            "wallet_pin": "123456",
            "agreement_sha256": agreement_sha,
            **terms,
        },
    )
    assert assent.status_code == 200, assent.text
    admin, _ = _approver(pg_engine, setup)
    used = setup.client.post(
        f"{path.replace('/client/', '/admin/')}/use", headers=admin, json=terms
    )
    assert used.status_code == 200, used.text
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=case.actor[1], amount_minor=20_000)
    return PostedDebt(
        commitment_id,
        f"{path}/repayments",
        {
            "amount_minor": str(_INSTALLMENT),
            "wallet_pin": "123456",
            "confirm_repayment": True,
            **terms,
        },
        creditor_wallet,
    )


def test_owner_repays_agreed_installments_once_with_private_exact_journal(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, posted_debt: PostedDebt
) -> None:
    case, debt = recovery_case, posted_debt
    _limits(pg_engine, organization_limit=32_345)
    plan = setup.client.get(debt.path, headers=case.actor[0])
    assert plan.status_code == 200, plan.text
    assert plan.json()["remaining_minor"] == "20000" and plan.json()["next_ordinal"] == 1
    assert setup.client.get(debt.path, headers=case.other[0]).status_code == 404
    declined = setup.client.post(
        f"{debt.path}/1",
        headers=_key(case.actor),
        json=debt.body | {"confirm_repayment": False},
    )
    assert declined.status_code == 422, declined.text
    for malformed in (_INSTALLMENT, "9223372036854775808"):
        denied = setup.client.post(
            f"{debt.path}/1", headers=_key(case.actor), json=debt.body | {"amount_minor": malformed}
        )
        assert denied.status_code == 422, denied.text
    for ordinal, payload in (
        (2, debt.body),
        (1, debt.body | {"amount_minor": str(_INSTALLMENT - 1)}),
        (1, debt.body | {"terms_sha256": "0" * 64}),
    ):
        denied = setup.client.post(f"{debt.path}/{ordinal}", headers=_key(case.actor), json=payload)
        assert denied.status_code == 409, denied.text
        assert denied.json()["error"]["code"] == "mgr_cbo_guarantee_installment_changed"
    outsider = setup.client.post(f"{debt.path}/1", headers=_key(case.other), json=debt.body)
    assert outsider.status_code == 404, outsider.text
    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == case.actor[1])
        ).one()
        original_verified_at = proof.verified_at
        proof.verified_at -= timedelta(seconds=301)
    old_proof = setup.client.post(f"{debt.path}/1", headers=_key(case.actor), json=debt.body)
    assert old_proof.status_code == 403, old_proof.text
    assert old_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == case.actor[1])
        ).one()
        proof.verified_at = original_verified_at
    wrong_pin = setup.client.post(
        f"{debt.path}/1", headers=_key(case.actor), json=debt.body | {"wallet_pin": "000000"}
    )
    assert wrong_pin.status_code == 422, wrong_pin.text
    assert wrong_pin.json()["error"]["code"] == "wallet_pin_invalid"

    with Session(pg_engine) as session, session.begin():
        before = session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
        credited_before = session.get_one(FinanceWalletBalance, debt.destination_id).posted_minor
        blocked = create_hold(
            session,
            wallet_id=case.wallet_id,
            source_type="test.mgr.guarantee.repayment",
            source_id=debt.commitment_id,
            amount_minor=before - _INSTALLMENT + 1,
        ).id
    unavailable = setup.client.post(f"{debt.path}/1", headers=_key(case.actor), json=debt.body)
    assert unavailable.status_code == 409, unavailable.text
    assert unavailable.json()["error"]["code"] == "finance_insufficient_available_funds"
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_has_repayment(debt.commitment_id)))
            is False
        )
        assert release_hold(session, hold_id=blocked)

    first_key = _key(case.actor)
    payment = setup.client.post(f"{debt.path}/1", headers=first_key, json=debt.body)
    assert payment.status_code == 201, payment.text
    first = payment.json()
    assert first["ordinal"] == 1 and first["amount_minor"] == "10000"
    replay = setup.client.post(f"{debt.path}/1", headers=first_key, json=debt.body)
    assert replay.status_code == 201 and replay.json() == first, replay.text
    duplicate = setup.client.post(f"{debt.path}/1", headers=_key(case.actor), json=debt.body)
    assert duplicate.status_code == 409, duplicate.text
    with Session(pg_engine) as session:
        receipt = session.get_one(MerryGoRoundCboGuaranteeRepayment, UUID(first["receipt_id"]))
        assert receipt.source_wallet_id == case.wallet_id
        assert receipt.destination_wallet_id == debt.destination_id
        legs = session.execute(
            select(
                FinanceJournalEntry.account_id,
                FinanceJournalEntry.direction,
                FinanceJournalEntry.amount_minor,
            ).where(FinanceJournalEntry.journal_batch_id == receipt.journal_batch_id)
        ).all()
        assert set(legs) == {
            (receipt.source_ledger_id, "debit", _INSTALLMENT),
            (receipt.destination_ledger_id, "credit", _INSTALLMENT),
        }
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_has_repayment(debt.commitment_id)))
            is True
        )

    # A direct write under a stale snapshot cannot bypass same-use serialization.
    with (
        pg_engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection,
        pytest.raises(DBAPIError, match="requires current financial evidence"),
    ):
        connection.execute(
            text("""
                INSERT INTO uvse_finance_mgr_cbo_guarantee_repayment
                SELECT * FROM uvse_finance_mgr_cbo_guarantee_repayment WHERE id = :receipt
            """),
            {"receipt": UUID(first["receipt_id"])},
        )
    with (
        Session(pg_engine) as session,
        session.begin(),
        pytest.raises(DBAPIError, match="repayment evidence is immutable"),
    ):
        session.execute(
            text("DELETE FROM uvse_finance_mgr_cbo_guarantee_repayment WHERE id = :receipt"),
            {"receipt": UUID(first["receipt_id"])},
        )

    plan = setup.client.get(debt.path, headers=case.actor[0]).json()
    assert plan["next_ordinal"] == 2 and plan["remaining_minor"] == "10000"
    assert plan["installments"][0]["receipt"] == first
    second = setup.client.post(f"{debt.path}/2", headers=_key(case.actor), json=debt.body)
    assert second.status_code == 201, second.text
    final = setup.client.get(debt.path, headers=case.actor[0]).json()
    assert final["state"] == "repaid" and final["remaining_minor"] == "0"
    assert final["next_ordinal"] is None
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor == before - 20_000
        assert (
            session.get_one(FinanceWalletBalance, debt.destination_id).posted_minor
            == credited_before + 20_000
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == CBO_GUARANTEE_REPAYMENT_SOURCE)
            )
            == 2
        )
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session,
                source=session.get_one(FinanceWallet, case.wallet_id),
                total_debit_minor=1,
                environment="test",
            )


def test_repayment_defers_guarded_cancellation_and_retains_the_original_plan(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, posted_debt: PostedDebt
) -> None:
    case, debt = recovery_case, posted_debt
    with Session(pg_engine) as session, session.begin():
        session.get_one(MerryGoRoundCboGuaranteeUse, debt.commitment_id, with_for_update=True)
        busy = setup.client.post(f"{debt.path}/1", headers=_key(case.actor), json=debt.body)
        assert busy.status_code == 409 and busy.headers["Retry-After"] == "1", busy.text
        assert busy.json()["error"]["code"] == "mgr_cbo_guarantee_repayment_busy"
        session.get_one(ContributionCycle, case.cycle_id).state = "refund_pending"
    held = setup.client.get(debt.path, headers=case.actor[0])
    assert held.status_code == 200 and held.json()["state"] == "refund_pending", held.text
    denied = setup.client.post(f"{debt.path}/1", headers=_key(case.actor), json=debt.body)
    assert denied.status_code == 409, denied.text
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_has_repayment(debt.commitment_id)))
            is False
        )
        session.get_one(ContributionCycle, case.cycle_id).state = "cancelled"
    retained = setup.client.get(debt.path, headers=case.actor[0])
    assert retained.status_code == 200 and retained.json()["state"] == "refund_pending", (
        retained.text
    )
    assert retained.json()["installments"] == held.json()["installments"]
    assert retained.json()["next_ordinal"] is None
