"""Verify durable requests for independently approved payouts of one original-wallet credit."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_duplicate_withdrawal_corrections import _PATH, _derive
from test_finance_duplicate_withdrawal_corrections import duplicate_history as duplicate_history
from test_finance_former_member_disputes import _former_login
from test_finance_former_member_receipts import _completion_fixture, _credentials, _reviewed_exit
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_provider_corrections import _key
from test_finance_provider_corrections import correction_sandbox as correction_sandbox
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_provider_statement_authority import _second_operator
from test_finance_welfare_uses import _admin
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_former_member_receipts
from uvse_api.api.journeys.finance_former_member_payouts import _fee_split
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.member_exit.late_payout_models import (
    FormerMemberLatePayout,
    FormerMemberLatePayoutReview,
)
from uvse_api.domains.finance.policies.models import FinanceFeePolicy
from uvse_api.domains.finance.requests.models import FinancePayoutIntent, FinanceRequest
from uvse_api.domains.finance.wallets.destinations import (
    record_sandbox_withdrawal_destination,
    revoke_withdrawal_destination,
)
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _identity_session(session: Session, headers: dict[str, str]) -> IdentitySession:
    token = headers["Authorization"].removeprefix("Bearer ")
    return session.scalars(
        select(IdentitySession).where(
            IdentitySession.token_digest == sha256(token.encode()).hexdigest()
        )
    ).one()


def test_payout_splits_exact_credit_using_only_the_existing_fee() -> None:
    policy = FinanceFeePolicy(threshold_minor=20_000, rate_basis_points=200)
    quote = _fee_split(102_000, policy)
    assert (quote.payout_minor, quote.platform_fee_minor, quote.total_debit_minor) == (
        100_000,
        2_000,
        102_000,
    )
    assert _fee_split(20_000, policy).platform_fee_minor == 0
    for gross in (50, 20_100, 102_001):
        with pytest.raises(JourneyError, match="finance_exit_payout_no_exact_fee_split"):
            _fee_split(gross, policy)


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize("duplicate_history", [4_000], indirect=True)
@pytest.mark.parametrize("decision", ["approved", "declined"])
def test_late_payout_request_and_independent_review_retain_exact_evidence(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
) -> None:
    wallet_id, withdrawal_id, old_member = duplicate_history
    with Session(pg_engine) as session:
        member_id = session.get_one(FinanceRequest, withdrawal_id).requester_id
        membership_id = session.scalars(
            select(Membership.id).where(Membership.user_id == member_id)
        ).one()
    member = replace(actors, member=old_member, member_id=member_id, membership_id=membership_id)
    exit_id = _reviewed_exit(setup, pg_engine, member, member_has_recent_proof=True)
    email = "late-exit-payout@example.com"
    secret = _credentials(setup, pg_engine, member_id, email=email)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, member, exit_id, wallet_id))
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    ready = _derive(setup, withdrawal_id, _key(setup.admin_headers))
    assert ready.status_code == 200, ready.text
    correction = ready.json()
    actions = f"{_PATH}/{correction['correction_id']}/actions"
    propose = {
        "action": "propose",
        "expected_version": 1,
        "terms_sha256": correction["terms_sha256"],
    }
    proposed = setup.client.post(actions, headers=_key(setup.admin_headers), json=propose)
    assert proposed.status_code == 200, proposed.text
    operator = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, operator)
    applied = setup.client.post(
        actions,
        headers=_key(operator),
        json={**propose, "action": "approve", "expected_version": 2},
    )
    assert applied.status_code == 200, applied.text
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    auth = _former_login(setup, pg_engine, email=email, secret=secret)
    receipts = setup.client.get("/api/v1/client/former-member/receipts", headers=auth)
    [credit] = [
        item
        for item in receipts.json()["items"]
        if item["operation"] == "finance.withdrawal.duplicate_correction"
    ]
    url = f"/api/v1/client/former-member/receipts/{credit['entry_id']}/late-payout"
    quote_url = f"{url}/quote"
    phone = {"previously_verified_phone": "+254712345678"}
    with Session(pg_engine) as session, session.begin():
        reviewer_id = _identity_session(session, actors.reviewer).user_id
        shared_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(shared_person)
        session.flush()
        session.add_all(
            IdentityPersonBinding(identity_id=identity_id, person_id=shared_person.id)
            for identity_id in (member_id, reviewer_id)
        )
        record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=wallet_id, phone="+254712345679"
        )
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        payout_intent_count = session.scalar(select(func.count()).select_from(FinancePayoutIntent))
    rejected = setup.client.post(
        quote_url, json={"previously_verified_phone": "+254712345679"}, headers=auth
    )
    assert rejected.status_code == 404
    assert setup.client.post(quote_url, json=phone, headers=old_member).status_code == 401
    assert (
        setup.client.post(
            f"/api/v1/client/former-member/receipts/{uuid4()}/late-payout/quote",
            json=phone,
            headers=auth,
        ).status_code
        == 404
    )
    with Session(pg_engine) as session, session.begin():
        unrelated_hold = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test.exit_payout",
            source_id=uuid4(),
            amount_minor=1,
        ).id
    held = setup.client.post(quote_url, json=phone, headers=auth)
    assert held.status_code == 409, held.text
    assert held.json()["error"]["code"] == "finance_exit_payout_credit_unavailable"
    with Session(pg_engine) as session, session.begin():
        assert release_hold(session, hold_id=unrelated_hold)
    quote_response = setup.client.post(quote_url, json=phone, headers=auth)
    assert quote_response.status_code == 200, quote_response.text
    quote = quote_response.json()
    assert (quote["gross_minor"], quote["principal_minor"], quote["fee_minor"]) == (
        "102000",
        "100000",
        "2000",
    )
    assert phone["previously_verified_phone"] not in quote_response.text
    request = {**phone, "terms_sha256": quote["terms_sha256"], "wallet_pin": "123456"}
    mismatch = setup.client.post(url, json={**request, "terms_sha256": "0" * 64}, headers=auth)
    assert mismatch.status_code == 409, mismatch.text
    with Session(pg_engine) as session, session.begin():
        proved = session.get_one(MfaSessionProof, _identity_session(session, auth).id)
        proof_time = proved.verified_at
        proved.verified_at -= timedelta(seconds=301)
    denied = setup.client.post(url, json=request, headers=auth)
    assert denied.status_code == 403, denied.text
    with Session(pg_engine) as session, session.begin():
        session.get_one(
            MfaSessionProof, _identity_session(session, auth).id
        ).verified_at = proof_time
    wrong_pin = setup.client.post(url, json={**request, "wallet_pin": "000000"}, headers=auth)
    assert wrong_pin.status_code == 422, wrong_pin.text
    with Session(pg_engine) as session:
        assert session.get_one(WalletPin, member_id).failed_attempts == 1
        assert session.scalar(select(func.count()).select_from(FormerMemberLatePayout)) == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(setup.client.post, url, json=request, headers=auth)
        second = pool.submit(setup.client.post, url, json=request, headers=auth)
        results = [first.result(), second.result()]
    assert sorted(result.status_code for result in results) == [200, 201]
    created = next(result for result in results if result.status_code == 201)
    assert results[0].json() == results[1].json()
    awaiting_review = created.json()
    assert awaiting_review["state"] == "pending_review"
    assert setup.client.post(url, json=request, headers=auth).json() == awaiting_review
    assert setup.client.get(url, headers=auth).json() == awaiting_review
    scope_url = f"/api/v1/admin/finance/branches/{setup.branch_id}/former-member-late-payouts"
    review_url = f"{scope_url}/{awaiting_review['case_id']}/review"
    assert setup.client.get(scope_url, headers=actors.reviewer).json()["items"] == [awaiting_review]
    assert setup.client.get(scope_url, headers=actors.outside).status_code == 404
    review = {"decision": decision, "terms_sha256": quote["terms_sha256"]}
    assert setup.client.post(review_url, headers=actors.reviewer, json=review).status_code == 403
    independent, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    with Session(pg_engine) as session, session.begin():
        independent_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(independent_person)
        session.flush()
        session.add(
            IdentityPersonBinding(
                identity_id=_identity_session(session, independent).user_id,
                person_id=independent_person.id,
            )
        )
        case = session.get_one(FormerMemberLatePayout, UUID(awaiting_review["case_id"]))
        assert phone["previously_verified_phone"] not in case.destination_ciphertext
        if decision == "declined":
            revoke_withdrawal_destination(session, case.destination_id)
    if decision == "declined":
        refused = setup.client.post(
            review_url, headers=independent, json={**review, "decision": "approved"}
        )
        assert refused.status_code == 404, refused.text
    completed = setup.client.post(review_url, headers=independent, json=review)
    assert completed.status_code == 200, completed.text
    final_state = "approved_awaiting_settlement" if decision == "approved" else "declined"
    assert completed.json()["state"] == final_state
    assert (
        setup.client.post(review_url, headers=independent, json=review).json() == completed.json()
    )
    assert setup.client.get(url, headers=auth).json() == completed.json()
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (102_000, 0)
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        assert (
            session.scalar(select(func.count()).select_from(FinancePayoutIntent))
            == payout_intent_count
        )
        assert session.scalar(select(func.count()).select_from(FormerMemberLatePayoutReview)) == 1
        audit = session.scalars(
            select(AuditRecord).where(AuditRecord.action.like("finance.member_exit.payout_%"))
        ).all()
        assert len(audit) == 2 and all(row.scope_id is None for row in audit)
        events = session.scalars(
            select(OutboxEvent).where(OutboxEvent.audit_record_id.in_([item.id for item in audit]))
        ).all()
        assert {event.event_type for event in events} == {
            "finance.member_exit.payout_requested",
            "finance.member_exit.payout_reviewed",
        }
    with pytest.raises(IntegrityError):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("UPDATE uvse_finance_exit_payout_case SET fee_minor = fee_minor"))
