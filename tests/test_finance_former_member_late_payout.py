"""Verify durable requests for independently approved payouts of one original-wallet credit."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import partial
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import Request
from test_finance_duplicate_withdrawal_corrections import _PATH, _derive
from test_finance_duplicate_withdrawal_corrections import duplicate_history as duplicate_history
from test_finance_former_member_disputes import _former_login, _retire_fixture_funds
from test_finance_former_member_receipts import _completion_fixture, _credentials, _reviewed_exit
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_provider_corrections import _key, _reversal_callback, _reversal_result
from test_finance_provider_corrections import correction_sandbox as correction_sandbox
from test_finance_provider_payout_costs import _AcceptedProvider, _settled_payout
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_provider_statement_authority import _second_operator
from test_finance_welfare_uses import _admin
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import (
    finance_former_member_payouts,
    finance_former_member_receipts,
    finance_late_credit_dispatch,
    finance_late_credit_failure,
    finance_late_credit_settlement,
    finance_provider_corrections,
)
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.finance_former_member_payouts import _fee_split
from uvse_api.api.journeys.finance_late_credit_dispatch import (
    dispatch_late_credit_payout,
    recover_stale_late_credit_payouts,
)
from uvse_api.api.journeys.finance_late_credit_failure import (
    LateCreditFailureTerms,
    decide_late_credit_failure_release,
    record_verified_late_credit_failure,
)
from uvse_api.api.journeys.finance_late_credit_settlement import (
    claim_late_credit_payout,
    mark_late_credit_payout_uncertain,
    record_late_credit_payout_acceptance,
    settle_verified_late_credit_payout,
)
from uvse_api.api.journeys.finance_payouts import (
    CallbackResult,
    dispatch_next_payout,
    provider_event_digest,
    settle_verified_payout,
)
from uvse_api.api.journeys.finance_reversals import dispatch_next_reversal
from uvse_api.api.journeys.payment_callbacks import StatusCallbackResult
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.core.config import Settings, get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.member_exit.late_payout_models import (
    LATE_PAYOUT_RESOURCE,
    FormerMemberLatePayout,
    FormerMemberLatePayoutReview,
)
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.member_exit.payout_failure_models import FinanceExitPayoutFailure
from uvse_api.domains.finance.member_exit.payout_settlement_models import (
    LATE_PAYOUT_SETTLEMENT_SOURCE,
    FinanceExitPayoutSettlement,
)
from uvse_api.domains.finance.policies.debit_limits import _remaining_wallet_debit_limits
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy, FinanceFeePolicy
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.destinations import (
    record_sandbox_withdrawal_destination,
    revoke_withdrawal_destination,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.payments.providers import (
    PayoutAcceptance,
    ProviderOperationError,
    ReversalAcceptance,
    ReversalInstruction,
    WithdrawalInstruction,
)
from uvse_api.main import create_app


def _identity_session(session: Session, headers: dict[str, str]) -> IdentitySession:
    token = headers["Authorization"].removeprefix("Bearer ")
    return session.scalars(
        select(IdentitySession).where(
            IdentitySession.token_digest == sha256(token.encode()).hexdigest()
        )
    ).one()


def _insert_review_evidence(
    engine: Engine,
    case_id: UUID,
    reviewer: dict[str, str],
    assignment_id: UUID,
    *,
    future_review: bool = False,
) -> None:
    with Session(engine) as session, session.begin():
        case = session.get_one(FormerMemberLatePayout, case_id)
        exit_record = session.get_one(MemberExitCompletion, case.completion_id)
        auth = _identity_session(session, reviewer)
        person_ids = {
            identity_id: person_id
            for identity_id, person_id in session.execute(
                select(IdentityPersonBinding.identity_id, IdentityPersonBinding.person_id).where(
                    IdentityPersonBinding.identity_id.in_((auth.user_id, exit_record.member_id))
                )
            )
        }
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=auth.user_id,
            action="finance.member_exit.payout_reviewed",
            resource_type=LATE_PAYOUT_RESOURCE,
            resource_id=case.id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "approved", "terms_sha256": f"sha256:{case.terms_sha256}"},
        )
        decided_at = session.scalar(select(func.clock_timestamp()))
        assert decided_at is not None
        if future_review:
            decided_at += timedelta(seconds=30)
        session.add(
            FormerMemberLatePayoutReview(
                case_id=case.id,
                reviewer_id=auth.user_id,
                reviewer_person_id=person_ids[auth.user_id],
                member_person_id=person_ids[exit_record.member_id],
                assignment_id=assignment_id,
                review_session_id=auth.id,
                review_audit_id=audit.id,
                decision="approved",
                decided_at=decided_at,
            )
        )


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


def test_late_credit_failure_contract_discloses_release_without_accepting_evidence() -> None:
    schema = create_app().openapi()
    assert "failed_hold_released" in schema["components"]["schemas"]["LateExitPayoutState"]["enum"]
    assert all("late-credit-failure" not in path for path in schema["paths"])


@pytest.mark.postgres
def test_late_payout_financial_review_guard_migration_round_trip(pg_engine: Engine) -> None:
    config = migration_config()
    triggers = text("""
        SELECT tgname FROM pg_trigger
        WHERE tgrelid = 'uvse_finance_exit_payout_review'::regclass AND NOT tgisinternal
        ORDER BY tgname
    """)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        before = connection.scalars(triggers).all()
        assert "exit_payout_review_terms_current" in before
        assert "exit_payout_reservation" in before
        command.downgrade(config, "0179_restrict_membership_expiry")
        assert connection.scalars(triggers).all() == [
            name
            for name in before
            if name not in {"exit_payout_review_terms_current", "exit_payout_reservation"}
        ]
        command.upgrade(config, "head")
        assert connection.scalars(triggers).all() == before


@pytest.mark.postgres
@pytest.mark.usefixtures("configured_sandbox_payout")
def test_reservation_upgrade_refuses_an_existing_hold_with_the_reserved_source(
    setup: Setup, pg_engine: Engine
) -> None:
    _, wallet_id, _, _ = _settled_payout(setup, pg_engine)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0182_exit_credit_origin")
    hold_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        session.add(
            FinanceHold(
                id=hold_id,
                wallet_id=wallet_id,
                source_type=LATE_PAYOUT_RESOURCE,
                source_id=uuid4(),
                amount_minor=1,
                state="released",
                finalized_at=session.scalar(select(func.clock_timestamp())),
            )
        )
    with (
        pytest.raises(DBAPIError, match="Existing late-credit hold source must be resolved"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with Session(pg_engine) as session, session.begin():
        session.delete(session.get_one(FinanceHold, hold_id))
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
def test_verified_provider_reversal_can_quote_the_exact_late_credit(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, wallet_id, withdrawal_id, old_member = _settled_payout(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        member_id = session.get_one(FinanceRequest, withdrawal_id).requester_id
        membership_id = session.scalars(
            select(Membership.id).where(Membership.user_id == member_id)
        ).one()
        _retire_fixture_funds(session, wallet_id)
    member = replace(actors, member=old_member, member_id=member_id, membership_id=membership_id)
    exit_id = _reviewed_exit(setup, pg_engine, member, member_has_recent_proof=True)
    callback, reversal_id = _reversal_callback(setup, pg_engine, withdrawal_id, old_member)
    email = "late-exit-reversal@example.com"
    secret = _credentials(setup, pg_engine, member_id, email=email)
    with Session(pg_engine) as session, session.begin():
        # Synthetic historical authority proves read/quote provenance only. The exit
        # checklist would keep the actual case open while this reversal was pending.
        session.add(_completion_fixture(session, member, exit_id, wallet_id))
    received = setup.client.post(callback, json=_reversal_result())
    assert received.status_code == 200, received.text
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    [correction] = [item for item in page.json()["items"] if item["kind"] == "payout_reversal"]
    actions = f"{_PATH}/{correction['correction_id']}/actions"
    propose = {
        "action": "propose",
        "expected_version": 1,
        "terms_sha256": correction["terms_sha256"],
    }
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    proposed = setup.client.post(actions, headers=_key(setup.admin_headers), json=propose)
    assert proposed.status_code == 200, proposed.text
    other_operator = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, other_operator)
    applied = setup.client.post(
        actions,
        headers=_key(other_operator),
        json={**propose, "action": "approve", "expected_version": 2},
    )
    assert applied.status_code == 200, applied.text
    with Session(pg_engine) as session:
        posted = session.get_one(FinanceJournalBatch, UUID(applied.json()["journal_batch_id"]))
        assert posted.source_id == reversal_id
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    former = _former_login(setup, pg_engine, email=email, secret=secret)
    receipts = setup.client.get("/api/v1/client/former-member/receipts", headers=former)
    [credit] = [
        item
        for item in receipts.json()["items"]
        if item["operation"] == "finance.withdrawal.reversal"
    ]
    quoted = setup.client.post(
        f"/api/v1/client/former-member/receipts/{credit['entry_id']}/late-payout/quote",
        headers=former,
        json={"previously_verified_phone": "+254712345678"},
    )
    assert quoted.status_code == 200, quoted.text
    assert (
        quoted.json()["gross_minor"],
        quoted.json()["principal_minor"],
        quoted.json()["fee_minor"],
    ) == ("102000", "100000", "2000")
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FormerMemberLatePayout)) == 0


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize("duplicate_history", [4_000], indirect=True)
@pytest.mark.parametrize(
    "scenario",
    [
        "approved",
        "multiple_credits",
        "settlement_began_before_exit",
        "settlement_began_before_credit",
        "declined",
        "terminal_failure",
        "fee_revised",
        "destination_revised",
        "legacy_approved",
        "reserved_approval",
        "reserved_revoked",
    ],
)
def test_late_payout_request_and_independent_review_retain_exact_evidence(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    request: pytest.FixtureRequest,
) -> None:
    multiple_credits = scenario in {
        "multiple_credits",
        "settlement_began_before_exit",
        "settlement_began_before_credit",
    }
    decision = "declined" if scenario == "declined" else "approved"
    wallet_id, withdrawal_id, old_member = duplicate_history
    alternative_phone = {"previously_verified_phone": "+254712345677"}
    with Session(pg_engine) as session, session.begin():
        record_sandbox_withdrawal_destination(
            session,
            setup.crypto,
            wallet_id=wallet_id,
            phone=alternative_phone["previously_verified_phone"],
        )
    with Session(pg_engine) as session:
        member_id = session.get_one(FinanceRequest, withdrawal_id).requester_id
        membership_id = session.scalars(
            select(Membership.id).where(Membership.user_id == member_id)
        ).one()
    second_request = (
        _create_second_original_withdrawal(setup, pg_engine, wallet_id, member_id, old_member)
        if multiple_credits
        else None
    )
    pending = (
        _start_delayed_settlement(pg_engine, request)
        if scenario == "settlement_began_before_exit"
        else None
    )
    member = replace(actors, member=old_member, member_id=member_id, membership_id=membership_id)
    exit_id = _reviewed_exit(setup, pg_engine, member, member_has_recent_proof=True)
    second_callback = (
        _open_second_reversal(setup, pg_engine, second_request, old_member)
        if second_request is not None
        else None
    )
    email = "late-exit-payout@example.com"
    secret = _credentials(setup, pg_engine, member_id, email=email)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, member, exit_id, wallet_id))
    if scenario == "settlement_began_before_credit":
        pending = _start_delayed_settlement(pg_engine, request)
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
    if scenario == "approved":
        with Session(pg_engine) as session:
            closed_at = session.get_one(MemberExitCompletion, exit_id).completed_at
        # Preserve a posting clock sampled before closure. Only wallet admission
        # establishes the later credit order, even for this genuine correction.
        monkeypatch.setattr(
            finance_provider_corrections,
            "post_journal",
            partial(
                finance_provider_corrections.post_journal,
                posted_at=closed_at - timedelta(seconds=1),
            ),
        )
    applied = setup.client.post(
        actions,
        headers=_key(operator),
        json={**propose, "action": "approve", "expected_version": 2},
    )
    assert applied.status_code == 200, applied.text
    if second_callback is not None:
        _apply_second_reversal(setup, second_callback, operator)
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    auth = _former_login(setup, pg_engine, email=email, secret=secret)
    receipts = setup.client.get("/api/v1/client/former-member/receipts", headers=auth)
    [credit] = [
        item
        for item in receipts.json()["items"]
        if item["operation"] == "finance.withdrawal.duplicate_correction"
    ]
    with Session(pg_engine) as session:
        entry = session.get_one(FinanceJournalEntry, UUID(credit["entry_id"]))
        assert entry.post_exit_case_id == exit_id
        if scenario == "approved":
            batch = session.get_one(FinanceJournalBatch, entry.journal_batch_id)
            assert batch.posted_at < session.get_one(MemberExitCompletion, exit_id).completed_at
    url = f"/api/v1/client/former-member/receipts/{credit['entry_id']}/late-payout"
    quote_url = f"{url}/quote"
    phone = {"previously_verified_phone": "+254712345678"}
    with Session(pg_engine) as session, session.begin():
        other_minor = 102_000 if multiple_credits else 0
        if scenario == "approved":
            other_minor = 3_100
            _fund_synthetic_personal_wallet(
                session, identity_id=member_id, amount_minor=other_minor
            )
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
        assert payout_intent_count is not None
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
        # A retained but inconsistent legacy projection is still fail-closed.
        session.get_one(FinanceWalletBalance, wallet_id).held_minor = 1
    held = setup.client.post(quote_url, json=phone, headers=auth)
    assert held.status_code == 409, held.text
    assert held.json()["error"]["code"] == "finance_exit_payout_credit_unavailable"
    with Session(pg_engine) as session, session.begin():
        session.get_one(FinanceWalletBalance, wallet_id).held_minor = 0
    quote_response = setup.client.post(quote_url, json=phone, headers=auth)
    assert quote_response.status_code == 200, quote_response.text
    quote = quote_response.json()
    assert (quote["gross_minor"], quote["principal_minor"], quote["fee_minor"]) == (
        "102000",
        "100000",
        "2000",
    )
    assert phone["previously_verified_phone"] not in quote_response.text
    payout_request = {**phone, "terms_sha256": quote["terms_sha256"], "wallet_pin": "123456"}
    mismatch = setup.client.post(
        url, json={**payout_request, "terms_sha256": "0" * 64}, headers=auth
    )
    assert mismatch.status_code == 409, mismatch.text
    with Session(pg_engine) as session, session.begin():
        proved = session.get_one(MfaSessionProof, _identity_session(session, auth).id)
        proof_time = proved.verified_at
        proved.verified_at -= timedelta(seconds=301)
    denied = setup.client.post(url, json=payout_request, headers=auth)
    assert denied.status_code == 403, denied.text
    with Session(pg_engine) as session, session.begin():
        session.get_one(
            MfaSessionProof, _identity_session(session, auth).id
        ).verified_at = proof_time
    wrong_pin = setup.client.post(
        url, json={**payout_request, "wallet_pin": "000000"}, headers=auth
    )
    assert wrong_pin.status_code == 422, wrong_pin.text
    with Session(pg_engine) as session:
        assert session.get_one(WalletPin, member_id).failed_attempts == 1
        assert session.scalar(select(func.count()).select_from(FormerMemberLatePayout)) == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(setup.client.post, url, json=payout_request, headers=auth)
        second = pool.submit(setup.client.post, url, json=payout_request, headers=auth)
        results = [first.result(), second.result()]
    assert sorted(result.status_code for result in results) == [200, 201]
    created = next(result for result in results if result.status_code == 201)
    assert results[0].json() == results[1].json()
    awaiting_review = created.json()
    assert awaiting_review["state"] == "pending_review"
    assert setup.client.post(url, json=payout_request, headers=auth).json() == awaiting_review
    assert setup.client.get(url, headers=auth).json() == awaiting_review
    scope_url = f"/api/v1/admin/finance/branches/{setup.branch_id}/former-member-late-payouts"
    review_url = f"{scope_url}/{awaiting_review['case_id']}/review"
    assert setup.client.get(scope_url, headers=actors.reviewer).json()["items"] == [awaiting_review]
    assert setup.client.get(scope_url, headers=actors.outside).status_code == 404
    if scenario == "approved":
        reader, reader_assignment_id = kyc_reviewer(
            pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
        )
        assert reader_assignment_id is not None
        unproved = setup.client.get(scope_url, headers=reader)
        assert unproved.status_code == 403
        assert unproved.json()["error"]["code"] == "mfa_recent_proof_required"
        _add_recent_totp_proof(pg_engine, reader)
        assert setup.client.get(scope_url, headers=reader).json()["items"] == [awaiting_review]
        with Session(pg_engine) as session, session.begin():
            reader_session_id = _identity_session(session, reader).id
            reader_proof = session.get_one(MfaSessionProof, reader_session_id)
            reader_verified_at = reader_proof.verified_at
            reader_proof.verified_at -= timedelta(seconds=301)
        stale = setup.client.get(
            scope_url, headers=reader, params={"after": awaiting_review["case_id"]}
        )
        assert stale.status_code == 403
        assert stale.json()["error"]["code"] == "mfa_recent_proof_required"
        with Session(pg_engine) as session, session.begin():
            reader_proof = session.get_one(MfaSessionProof, reader_session_id)
            reader_proof.verified_at = reader_verified_at
            session.get_one(MfaFactor, reader_proof.factor_id).revision += 1
        replaced = setup.client.get(scope_url, headers=reader)
        assert replaced.status_code == 403
        assert replaced.json()["error"]["code"] == "mfa_recent_proof_required"
        with Session(pg_engine) as session, session.begin():
            reader_proof = session.get_one(MfaSessionProof, reader_session_id)
            session.get_one(
                MfaFactor, reader_proof.factor_id
            ).revision = reader_proof.factor_revision
            now = session.scalar(select(func.clock_timestamp()))
            assert now is not None
            grant_expires_at = now + timedelta(minutes=15)
            session.get_one(AdminAssignment, reader_assignment_id).expires_at = grant_expires_at
        assert setup.client.get(scope_url, headers=reader).json()["items"] == [awaiting_review]
        with monkeypatch.context() as patch:
            patch.setattr(
                finance_former_member_payouts, "_clock", lambda _session: grant_expires_at
            )
            assert setup.client.get(scope_url, headers=reader).status_code == 404
    review = {"decision": decision, "terms_sha256": quote["terms_sha256"]}
    assert setup.client.post(review_url, headers=actors.reviewer, json=review).status_code == 403
    independent, assignment_id = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    case_id = UUID(awaiting_review["case_id"])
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
        case = session.get_one(FormerMemberLatePayout, case_id)
        assert phone["previously_verified_phone"] not in case.destination_ciphertext
        if scenario in {"declined", "destination_revised"}:
            revoke_withdrawal_destination(session, case.destination_id)
        if scenario == "fee_revised":
            now = session.scalar(select(func.clock_timestamp()))
            session.add(
                FinanceFeePolicy(
                    policy_key="kes.withdrawal.platform",
                    version=2,
                    state="published",
                    threshold_minor=20_000,
                    rate_basis_points=625,
                    published_at=now,
                    effective_at=now,
                )
            )
    revised = scenario in {"fee_revised", "destination_revised"}
    before_limits: tuple[UUID, tuple[int, int, int]] | None = None
    limits_at = None
    if scenario == "approved":
        with pytest.raises(IntegrityError, match="requires exact approved wallet evidence"):
            with Session(pg_engine) as session, session.begin():
                session.add(
                    FinanceHold(
                        source_type=LATE_PAYOUT_RESOURCE,
                        source_id=case_id,
                        wallet_id=wallet_id,
                        amount_minor=102_000,
                        state="active",
                    )
                )
        with pytest.raises(IntegrityError, match="requires current independent review authority"):
            _insert_review_evidence(
                pg_engine, case_id, independent, assignment_id, future_review=True
            )
        with Session(pg_engine) as funding, funding.begin():
            funding.get_one(FinanceWallet, wallet_id, with_for_update=True)
            funding.get_one(FinanceWalletBalance, wallet_id).held_minor = 1
            with pytest.raises(DBAPIError) as busy:
                _insert_review_evidence(pg_engine, case_id, independent, assignment_id)
            assert getattr(busy.value.orig, "sqlstate", None) == "55P03"
        with pytest.raises(IntegrityError) as encumbered:
            _insert_review_evidence(pg_engine, case_id, independent, assignment_id)
        assert "requires current exact financial terms" in str(encumbered.value.orig)
        with Session(pg_engine) as funding, funding.begin():
            wallet = funding.get_one(FinanceWallet, wallet_id)
            funding.get_one(FinanceWalletBalance, wallet_id).held_minor = 0
            limits_at = funding.execute(select(func.clock_timestamp())).scalar_one()
            policy_audit = append_audit(
                funding,
                actor_type="system",
                actor_id=None,
                action="finance.test.limit_policy",
                resource_type="finance_wallet",
                resource_id=wallet_id,
                request_id=uuid4(),
                outcome="success",
            )
            funding.add(
                FinanceDebitLimitPolicy(
                    version=1,
                    time_zone="Africa/Nairobi",
                    member_transaction_minor=150_000,
                    member_daily_minor=350_000,
                    member_monthly_minor=500_000,
                    organization_transaction_minor=150_000,
                    organization_daily_minor=350_000,
                    organization_monthly_minor=500_000,
                    created_audit_id=policy_audit.id,
                    published_audit_id=policy_audit.id,
                    created_at=limits_at,
                    published_at=limits_at,
                )
            )
            funding.flush()
            before_limits = _remaining_wallet_debit_limits(
                funding, source=wallet, environment="test", admitted_at=limits_at
            )
            assert before_limits is not None
    if decision == "declined" or revised:
        with pytest.raises(IntegrityError) as stale_terms:
            _insert_review_evidence(pg_engine, case_id, independent, assignment_id)
        assert "requires current exact financial terms" in str(stale_terms.value.orig)
        refused = setup.client.post(
            review_url, headers=independent, json={**review, "decision": "approved"}
        )
        assert refused.status_code == (409 if scenario == "fee_revised" else 404), refused.text
    if revised:
        later_phone = alternative_phone if scenario == "destination_revised" else phone
        later = setup.client.post(quote_url, json=later_phone, headers=auth)
        assert later.status_code == 200, later.text
        terms = later.json()
        assert terms["terms_sha256"] != quote["terms_sha256"]
        if scenario == "fee_revised":
            assert (terms["principal_minor"], terms["fee_minor"]) == ("96000", "6000")
        revised_request = {
            **later_phone,
            "terms_sha256": terms["terms_sha256"],
            "wallet_pin": "123456",
        }
        updated = setup.client.post(url, json=revised_request, headers=auth)
        assert updated.status_code == 201, updated.text
        updated_case = updated.json()
        assert updated_case["replaces_case_id"] == awaiting_review["case_id"]
        assert setup.client.post(url, json=revised_request, headers=auth).json() == updated_case
        old_approval = setup.client.post(review_url, headers=independent, json=review)
        assert (
            old_approval.status_code == 409
            and old_approval.json()["error"]["code"] == "finance_exit_payout_case_superseded"
        )
        case_states = {
            case["case_id"]: case["state"]
            for case in setup.client.get(scope_url, headers=independent).json()["items"]
        }
        assert case_states == {
            awaiting_review["case_id"]: "superseded",
            updated_case["case_id"]: "pending_review",
        }
        review_url = f"{scope_url}/{updated_case['case_id']}/review"
        review = {**review, "terms_sha256": terms["terms_sha256"]}
    if scenario == "approved":
        with Session(pg_engine) as session:
            ordinary = session.scalar(
                select(FinancePayoutIntent).where(FinancePayoutIntent.request_id == withdrawal_id)
            )
            assert ordinary is not None
            ordinary_token = setup.crypto.open(
                ordinary.callback_token_ciphertext, f"finance.payout.callback:{withdrawal_id}"
            )
        with monkeypatch.context() as collisions:
            collisions.setattr(
                finance_former_member_payouts, "token_urlsafe", lambda _: ordinary_token
            )
            failed = setup.client.post(review_url, headers=independent, json=review)
        assert failed.status_code == 503
        with Session(pg_engine) as session:
            assert session.get(FormerMemberLatePayoutReview, case_id) is None
            assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 0
            assert not session.scalars(
                select(FinanceHold).where(FinanceHold.source_type == LATE_PAYOUT_RESOURCE)
            ).all()
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = (
                pool.submit(setup.client.post, review_url, headers=independent, json=review)
                for _ in range(2)
            )
            outcomes = [first.result(), second.result()]
        completed = next(result for result in outcomes if result.status_code == 200)
        assert all(
            result.json() == completed.json()
            if result.status_code == 200
            else result.status_code == 409
            and result.json()["error"]["code"] == "finance_exit_payout_busy"
            for result in outcomes
        )
    elif scenario in {"legacy_approved", "reserved_approval", "reserved_revoked"}:
        config = migration_config()
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(
                config,
                "0182_exit_credit_origin"
                if scenario == "legacy_approved"
                else "0183_exit_credit_reservation",
            )
        _insert_review_evidence(pg_engine, case_id, independent, assignment_id)
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        with Session(pg_engine) as session, session.begin():
            assert (
                session.scalar(
                    select(FinancePayoutIntent.id).where(
                        FinancePayoutIntent.exit_payout_case_id == case_id
                    )
                )
                is None
            )
            if scenario == "reserved_revoked":
                revoke_withdrawal_destination(
                    session, session.get_one(FormerMemberLatePayout, case_id).destination_id
                )
        completed = setup.client.post(review_url, headers=independent, json=review)
        if scenario == "legacy_approved":
            with pytest.raises(IntegrityError, match="requires exact approved wallet evidence"):
                with Session(pg_engine) as session, session.begin():
                    session.add(
                        FinanceHold(
                            source_type=LATE_PAYOUT_RESOURCE,
                            source_id=case_id,
                            wallet_id=wallet_id,
                            amount_minor=102_000,
                            state="active",
                        )
                    )
    else:
        completed = setup.client.post(review_url, headers=independent, json=review)
    assert completed.status_code == 200, completed.text
    final_state = "approved_awaiting_settlement" if decision == "approved" else "declined"
    assert completed.json()["state"] == final_state
    assert (
        setup.client.post(review_url, headers=independent, json=review).json() == completed.json()
    )
    assert setup.client.get(url, headers=auth).json() == completed.json()
    assert dispatch_next_payout(sessionmaker(pg_engine), _AcceptedProvider(), setup.crypto) is None
    has_reservation = decision == "approved" and scenario != "legacy_approved"
    has_intent = has_reservation and scenario != "reserved_revoked"
    intent_id: UUID | None = None
    callback: str | None = None
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (
            102_000 + other_minor,
            102_000 if has_reservation else 0,
        )
        reservations = session.scalars(
            select(FinanceHold).where(FinanceHold.source_type == LATE_PAYOUT_RESOURCE)
        ).all()
        if has_reservation:
            [reservation] = reservations
            assert (reservation.source_id, reservation.wallet_id, reservation.amount_minor) == (
                UUID(completed.json()["case_id"]),
                wallet_id,
                102_000,
            )
            assert reservation.state == "active" and reservation.expires_at is None
        else:
            assert not reservations
        if before_limits is not None:
            policy_id, (transaction, daily, monthly) = before_limits
            assert _remaining_wallet_debit_limits(
                session,
                source=session.get_one(FinanceWallet, wallet_id),
                environment="test",
                admitted_at=limits_at,
            ) == (policy_id, (transaction, daily - 102_000, monthly - 102_000))
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        assert session.scalar(
            select(func.count()).select_from(FinancePayoutIntent)
        ) == payout_intent_count + int(has_intent)
        final_case_id = UUID(completed.json()["case_id"])
        intent = session.scalar(
            select(FinancePayoutIntent).where(
                FinancePayoutIntent.exit_payout_case_id == final_case_id
            )
        )
        if has_intent:
            case = session.get_one(FormerMemberLatePayout, final_case_id)
            approved_review = session.get_one(FormerMemberLatePayoutReview, final_case_id)
            assert intent is not None
            assert intent.request_id is None and intent.state == "prepared"
            assert intent.exit_payout_hold_id == reservations[0].id
            assert intent.created_audit_id == approved_review.review_audit_id
            assert intent.recipient_ciphertext == case.destination_ciphertext
            assert intent.dispatch_attempts == 0 and intent.dispatch_started_at is None
            intent_id = intent.id
            callback = setup.crypto.open(
                intent.callback_token_ciphertext, f"finance.exit.payout.callback:{case.id}"
            )
        else:
            assert intent is None
        assert session.scalar(select(func.count()).select_from(FormerMemberLatePayoutReview)) == 1
        audit = session.scalars(
            select(AuditRecord).where(AuditRecord.action.like("finance.member_exit.payout_%"))
        ).all()
        assert len(audit) == (3 if revised else 2) and all(row.scope_id is None for row in audit)
        events = session.scalars(
            select(OutboxEvent).where(OutboxEvent.audit_record_id.in_([item.id for item in audit]))
        ).all()
        expected_events = {"finance.member_exit.payout_requested"}
        if scenario not in {"legacy_approved", "reserved_approval", "reserved_revoked"}:
            expected_events.add("finance.member_exit.payout_reviewed")
        assert {event.event_type for event in events} == expected_events
    with pytest.raises(IntegrityError):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("UPDATE uvse_finance_exit_payout_case SET fee_minor = fee_minor"))
    if scenario == "approved":
        assert intent_id is not None and callback is not None
        for event_kind in ("result", "timeout", "status-result", "status-timeout"):
            received = setup.client.post(
                f"/api/v1/integrations/payments/mpesa/callback/{callback}/{event_kind}",
                json={},
            )
            assert received.status_code == 200
        with Session(pg_engine) as session:
            assert not session.scalar(
                select(FinanceProviderEvent.id).where(
                    FinanceProviderEvent.payout_intent_id == intent_id
                )
            )
        with pytest.raises(IntegrityError, match="Late-credit intent snapshots are immutable"):
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE uvse_finance_payout_intent SET state = 'ready' WHERE id = :intent"
                    ),
                    {"intent": intent_id},
                )
        for statement, match in (
            (
                "DELETE FROM uvse_finance_payout_intent WHERE id = :intent",
                "finance payout intent snapshot is immutable",
            ),
            (
                "TRUNCATE uvse_finance_payout_intent CASCADE",
                "finance payout intent snapshot is immutable",
            ),
            (
                "INSERT INTO uvse_finance_provider_statement_result (payout_intent_id) VALUES (:intent)",
                "Provider activity requires an ordinary payout intent",
            ),
            (
                "INSERT INTO uvse_finance_provider_correction (payout_intent_id) VALUES (:intent)",
                "Provider activity requires an ordinary payout intent",
            ),
        ):
            with pytest.raises(IntegrityError, match=match), pg_engine.connect() as connection:
                connection.execute(text(statement), {"intent": intent_id})
        with pytest.raises(
            IntegrityError, match="Provider activity requires an ordinary payout intent"
        ):
            with Session(pg_engine) as session, session.begin():
                prepared = session.get_one(FinancePayoutIntent, intent_id)
                review_row = session.get_one(FormerMemberLatePayoutReview, case_id)
                session.add(
                    FinanceStatusQuery(
                        payout_intent_id=intent_id,
                        initiated_by=review_row.reviewer_id,
                        original_conversation_id="synthetic-ref",
                        requested_audit_id=prepared.created_audit_id,
                    )
                )
        config = migration_config()
        with pytest.raises(DBAPIError, match="Retain prepared late-credit payout evidence"):
            with pg_engine.begin() as connection:
                config.attributes["connection"] = connection
                command.downgrade(config, "0183_exit_credit_reservation")
        for change, match in (
            (
                "UPDATE uvse_finance_hold SET state = 'released', finalized_at = clock_timestamp() "
                "WHERE source_type = 'finance_exit_payout_case'",
                "Retain the late-credit reservation",
            ),
            (
                "DELETE FROM uvse_finance_hold WHERE source_type = 'finance_exit_payout_case'",
                "Retain the late-credit reservation",
            ),
            (
                "UPDATE uvse_finance_wallet_balance SET held_minor = 0 WHERE wallet_id = :wallet",
                "Retain the late-credit balance projection",
            ),
        ):
            with pytest.raises(IntegrityError, match=match):
                with Session(pg_engine) as session, session.begin():
                    session.execute(text(change), {"wallet": wallet_id})
        result = _verified_result()
        with (
            pytest.raises(
                IntegrityError,
                match="Late-credit dispatch transitions require immutable system audit",
            ),
            pg_engine.begin() as connection,
        ):
            connection.execute(
                text(
                    "UPDATE uvse_finance_payout_intent SET state = 'dispatching', revision = revision + 1, "
                    "dispatch_attempts = 1, dispatch_started_at = clock_timestamp() WHERE id = :intent"
                ),
                {"intent": intent_id},
            )
        _dispatch_with_test_provider(setup, pg_engine, intent_id, result, monkeypatch)
        with Session(pg_engine) as session, session.begin():
            assert not _record_acceptance(session, intent_id, result)
            with pytest.raises(ValueError, match="late_credit_payout_correlation_conflict"):
                _record_acceptance(session, intent_id, replace(result, conversation_id="changed"))
        with Session(pg_engine) as session, session.begin():
            previously_approved = session.get_one(
                FormerMemberLatePayout, UUID(awaiting_review["case_id"])
            )
            revoke_withdrawal_destination(session, previously_approved.destination_id)
        assert (
            setup.client.post(review_url, headers=independent, json=review).json()
            == completed.json()
        )
        later = setup.client.post(quote_url, json=alternative_phone, headers=auth)
        assert (
            later.status_code == 409
            and later.json()["error"]["code"] == "finance_exit_payout_credit_unavailable"
        )
        assert setup.client.post(url, json=payout_request, headers=auth).json() == completed.json()
        _verify_exact_late_settlement(
            pg_engine, intent_id, case_id, wallet_id, other_minor, result, monkeypatch
        )
        settled = {**completed.json(), "state": "settled"}
        assert setup.client.get(url, headers=auth).json() == settled
        assert setup.client.post(review_url, headers=independent, json=review).json() == settled
        # Expected denials still consume the authenticated owner's budget.
        for _ in range(26):
            denied = setup.client.post(
                quote_url, json={"previously_verified_phone": "+254712345670"}, headers=auth
            )
            if denied.status_code == 429:
                break
            assert denied.status_code == 409, denied.text
        assert denied.status_code == 429, denied.text

        receipt_page = setup.client.get("/api/v1/client/former-member/receipts", headers=auth)
        assert receipt_page.status_code == 200, receipt_page.text
        assert receipt_page.headers["Cache-Control"] == "no-store"
        [receipt] = [
            item
            for item in receipt_page.json()["items"]
            if item["operation"] == LATE_PAYOUT_SETTLEMENT_SOURCE
        ]
        assert (receipt["direction"], receipt["amount_minor"]) == ("debit", "102000")
        assert result.receipt_id is not None and result.receipt_id not in receipt_page.text
        with pytest.raises(DBAPIError, match="Retain late-credit payout execution evidence"):
            with pg_engine.begin() as connection:
                config.attributes["connection"] = connection
                command.downgrade(config, "0184_exit_payout_preparation")
    if scenario == "terminal_failure":
        assert intent_id is not None
        _verify_terminal_failure(
            setup, pg_engine, intent_id, wallet_id, url, auth, operator, independent, monkeypatch
        )
    if scenario == "reserved_approval":
        assert intent_id is not None
        _dispatch_with_test_provider(setup, pg_engine, intent_id, None, monkeypatch)
        _verify_ambiguous_late_settlement(pg_engine, intent_id, wallet_id)
        held = {**completed.json(), "state": "needs_reconciliation"}
        assert setup.client.get(url, headers=auth).json() == held
        assert setup.client.post(review_url, headers=independent, json=review).json() == held
    if multiple_credits:
        assert intent_id is not None
        [second_credit] = [
            item
            for item in receipts.json()["items"]
            if item["operation"] == "finance.withdrawal.reversal"
        ]
        _verify_distinct_late_credit(
            setup,
            pg_engine,
            intent_id,
            auth,
            independent,
            url,
            UUID(second_credit["entry_id"]),
            pending=pending,
            began_before_exit=scenario == "settlement_began_before_exit",
        )


def _dispatch_with_test_provider(
    setup: Setup,
    engine: Engine,
    intent_id: UUID,
    result: CallbackResult | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = sessionmaker(engine)
    url = engine.url.render_as_string(hide_password=False)
    settings = Settings(environment="staging", database_url=url)
    calls: list[str] = []

    class SyntheticPayoutProvider:
        provider_key = "mpesa_daraja_b2c"

        def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
            assert instruction.amount_minor == 100_000
            assert instruction.phone_number == "254712345678"
            with sessions.begin() as session:
                # The provider uses a different database transaction from the committed claim.
                intent = session.get_one(FinancePayoutIntent, intent_id)
                assert intent.state == "dispatching" and intent.dispatch_attempts == 1
                assert intent.exit_payout_hold_id is not None
                assert session.get_one(FinanceHold, intent.exit_payout_hold_id).state == "active"
                assert (
                    setup.crypto.digest(instruction.callback_token, "finance.payout.callback")
                    == intent.callback_token_digest
                )
                if result is not None:
                    with pytest.raises(ValueError, match="late_credit_payout_result_mismatch"):
                        _settle_late_payout(session, intent_id, result)
            calls.append(instruction.request_id)
            if result is None:
                raise ProviderOperationError("provider_ambiguous")
            return PayoutAcceptance(
                "processing", result.originator_conversation_id, result.conversation_id
            )

    dispatch = partial(
        dispatch_late_credit_payout,
        sessions,
        settings=settings,
        provider=SyntheticPayoutProvider(),
        protector=setup.crypto,
        intent_id=intent_id,
    )
    with pytest.raises(ValueError, match="finance_exit_payout_dispatch_requires_local_sandbox"):
        dispatch()
    monkeypatch.setattr(finance_late_credit_dispatch, "is_local_sandbox", lambda _: True)
    with monkeypatch.context() as stage:
        stage.setenv("UVSE_HCODE_PRESENTATION", "SYNTHETIC_KES_STAGING_ONLY")
        with pytest.raises(ValueError, match="finance_exit_payout_dispatch_requires_local_sandbox"):
            dispatch()
    with pytest.raises(ValueError, match="finance_exit_payout_dispatch_database_mismatch"):
        dispatch(
            settings=Settings(environment="staging", database_url="postgresql+psycopg://unused")
        )
    assert not calls
    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.submit(dispatch), executor.submit(dispatch)
        assert {first.result(timeout=15), second.result(timeout=15)} == {None, intent_id}
    assert calls == [str(intent_id)]
    assert recover_stale_late_credit_payouts(sessions, settings=settings) == 0


def _verified_result() -> CallbackResult:
    return CallbackResult(
        result_type=0,
        result_code=0,
        originator_conversation_id="synthetic_originator",
        conversation_id="synthetic_conversation",
        transaction_id="synthetic_transaction",
        amount_minor=100_000,
        receipt_id="LATE_SYNTHETIC_RECEIPT",
    )


def _settle_late_payout(session: Session, intent_id: UUID, result: CallbackResult) -> UUID:
    return settle_verified_late_credit_payout(
        session, intent_id=intent_id, result=result, body_digest="a" * 64, request_id=uuid4()
    )


def _record_acceptance(session: Session, intent_id: UUID, result: CallbackResult) -> bool:
    return record_late_credit_payout_acceptance(
        session,
        intent_id=intent_id,
        originator_conversation_id=result.originator_conversation_id,
        conversation_id=result.conversation_id,
    )


def _verify_exact_late_settlement(
    engine: Engine,
    intent_id: UUID,
    case_id: UUID,
    wallet_id: UUID,
    other_minor: int,
    result: CallbackResult,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with Session(engine) as session, session.begin():
        with pytest.raises(ValueError, match="late_credit_payout_result_mismatch"):
            _settle_late_payout(session, intent_id, replace(result, amount_minor=100_001))
        with pytest.raises(ValueError, match="late_credit_payout_result_mismatch"):
            _settle_late_payout(session, intent_id, replace(result, conversation_id="unknown"))
        with pytest.raises(ValueError, match="late_credit_payout_verified_success_required"):
            _settle_late_payout(session, intent_id, replace(result, receipt_id=None))

    def fail_posting(*args: object, **kwargs: object) -> UUID:
        raise RuntimeError("synthetic journal failure")

    with monkeypatch.context() as patch, Session(engine) as session, session.begin():
        patch.setattr(finance_late_credit_settlement, "post_journal", fail_posting)
        with pytest.raises(RuntimeError, match="synthetic journal failure"):
            _settle_late_payout(session, intent_id, result)
        intent = session.get_one(FinancePayoutIntent, intent_id)
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (102_000 + other_minor, 102_000)
        assert intent.state == "processing" and intent.exit_payout_hold_id is not None
        assert session.get_one(FinanceHold, intent.exit_payout_hold_id).state == "active"
        assert session.get(FinanceExitPayoutSettlement, intent_id) is None
        assert not session.scalar(
            select(FinanceProviderEvent.id).where(
                FinanceProviderEvent.payout_intent_id == intent_id
            )
        )

    with (
        pytest.raises(IntegrityError, match="Retain an exact settled result"),
        Session(engine) as session,
        session.begin(),
    ):
        intent = session.get_one(FinancePayoutIntent, intent_id)
        session.add(
            FinanceProviderEvent(
                payout_intent_id=intent_id,
                provider_key=intent.provider_key,
                event_digest="b" * 64,
                body_digest="c" * 64,
                event_kind="result",
                outcome_code="success",
                provider_receipt_id="UNPROVEN_RECEIPT",
                audit_record_id=intent.created_audit_id,
            )
        )

    def settle_in_transaction() -> UUID:
        with Session(engine) as session, session.begin():
            return _settle_late_payout(session, intent_id, result)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(settle_in_transaction)
        second = executor.submit(settle_in_transaction)
        batch_id = first.result(timeout=15)
        assert second.result(timeout=15) == batch_id

    with Session(engine) as session, session.begin():
        with pytest.raises(ValueError, match="late_credit_payout_result_conflict"):
            _settle_late_payout(session, intent_id, replace(result, receipt_id="changed"))
        intent = session.get_one(FinancePayoutIntent, intent_id)
        assert intent.state == "settled" and intent.provider_receipt_id == result.receipt_id
        assert intent.dispatch_attempts == 1 and intent.exit_payout_hold_id is not None
        hold = session.get_one(FinanceHold, intent.exit_payout_hold_id)
        assert hold.state == "consumed" and hold.amount_minor == 102_000
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (other_minor, 0)
        wallet = session.get_one(FinanceWallet, wallet_id)
        batch = session.get_one(FinanceJournalBatch, batch_id)
        assert (batch.source_type, batch.source_id) == (LATE_PAYOUT_SETTLEMENT_SOURCE, case_id)
        assert {
            tuple(row)
            for row in session.execute(
                select(
                    FinanceAccount.code,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                )
                .join(FinanceAccount, FinanceAccount.id == FinanceJournalEntry.account_id)
                .where(FinanceJournalEntry.journal_batch_id == batch_id)
            )
        } == {
            (f"wallet:identity:{wallet.identity_id}:personal", "debit", 102_000),
            ("finance.mpesa.b2c_clearing", "credit", 100_000),
            ("finance.withdrawal.fee_income", "credit", 2_000),
        }
        evidence = session.get_one(FinanceExitPayoutSettlement, intent_id)
        assert evidence.audit_id == intent.settled_audit_id == batch.audit_record_id
        assert evidence.posted_before_minor == 102_000 + other_minor
        event = session.get_one(FinanceProviderEvent, evidence.provider_event_id)
        assert event.provider_receipt_id == result.receipt_id and event.body_digest == "a" * 64
        assert _dispatch_audit_timeline(session, case_id) == [
            {
                "previous_state": "prepared",
                "state": "dispatching",
                "version": 2,
                "reason_code": "dispatch_claimed",
            },
            {
                "previous_state": "dispatching",
                "state": "processing",
                "version": 3,
                "reason_code": "provider_acceptance_recorded",
            },
        ]
        notices = session.scalars(
            select(OutboxEvent).where(OutboxEvent.audit_record_id == evidence.audit_id)
        ).all()
        assert [notice.event_type for notice in notices] == ["finance.member_exit.payout_settled"]


def _verify_ambiguous_late_settlement(engine: Engine, intent_id: UUID, wallet_id: UUID) -> None:
    result = _verified_result()
    with Session(engine) as session, session.begin():
        assert not mark_late_credit_payout_uncertain(session, intent_id=intent_id)
    with Session(engine) as session, session.begin():
        assert _record_acceptance(session, intent_id, result)
        assert not _record_acceptance(session, intent_id, result)
        with pytest.raises(ValueError, match="late_credit_payout_not_accepted"):
            _settle_late_payout(session, intent_id, result)
        assert claim_late_credit_payout(session, intent_id=intent_id) is None
        intent = session.get_one(FinancePayoutIntent, intent_id)
        assert intent.state == "needs_reconciliation" and intent.dispatch_attempts == 1
        assert intent.exit_payout_hold_id is not None
        assert session.get_one(FinanceHold, intent.exit_payout_hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000
        assert session.get(FinanceExitPayoutSettlement, intent_id) is None
        assert intent.exit_payout_case_id is not None
        assert _dispatch_audit_timeline(session, intent.exit_payout_case_id) == [
            {
                "previous_state": "prepared",
                "state": "dispatching",
                "version": 2,
                "reason_code": "dispatch_claimed",
            },
            {
                "previous_state": "dispatching",
                "state": "needs_reconciliation",
                "version": 3,
                "reason_code": "dispatch_uncertain",
            },
            {
                "previous_state": "needs_reconciliation",
                "state": "needs_reconciliation",
                "version": 4,
                "reason_code": "provider_acceptance_recorded",
            },
        ]


def _dispatch_audit_timeline(
    session: Session, case_id: UUID
) -> list[dict[str, str | int | bool | None]]:
    timeline = session.scalars(
        select(AuditRecord)
        .where(
            AuditRecord.resource_id == case_id,
            AuditRecord.action == "finance.member_exit.payout_transitioned",
        )
        .order_by(AuditRecord.details["version"].as_integer())
    ).all()
    assert all(row.actor_type == "system" and row.scope_id is None for row in timeline)
    return [row.details for row in timeline]


_SECOND_ORIGINAL_RECEIPT = "SYNTHETICSECONDORIGINAL"


class _SecondAcceptedProvider:
    provider_key = "mpesa_daraja_b2c"

    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
        assert instruction.amount_minor == 100_000
        return PayoutAcceptance(
            "processing", "second-sandbox-originator", "second-sandbox-conversation"
        )

    def initiate_reversal(self, instruction: ReversalInstruction) -> ReversalAcceptance:
        assert instruction.original_transaction_id == _SECOND_ORIGINAL_RECEIPT
        return ReversalAcceptance("second-reversal-originator", "second-reversal-conversation")


def _create_second_original_withdrawal(
    setup: Setup, engine: Engine, wallet_id: UUID, member_id: UUID, member: dict[str, str]
) -> UUID:
    with Session(engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=102_000)
    quoted = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers=_key(member),
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(wallet_id),
            "amount_minor": "100000",
            "recipient_phone": "+254712345678",
        },
    )
    assert quoted.status_code == 201, quoted.text
    requested = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=_key(member),
        json={"quote_id": quoted.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert requested.status_code == 201, requested.text
    request_id = UUID(requested.json()["request_id"])
    intent_id = dispatch_next_payout(sessionmaker(engine), _SecondAcceptedProvider(), setup.crypto)
    assert intent_id is not None
    result = CallbackResult(
        0,
        0,
        "second-sandbox-originator",
        "second-sandbox-conversation",
        _SECOND_ORIGINAL_RECEIPT,
        100_000,
        _SECOND_ORIGINAL_RECEIPT,
    )
    with Session(engine) as session, session.begin():
        assert (
            settle_verified_payout(
                session,
                setup.crypto,
                intent=session.get_one(FinancePayoutIntent, intent_id),
                row=session.get_one(FinanceRequest, request_id),
                result=result,
                event_digest=provider_event_digest(intent_id, result),
                body_digest="d" * 64,
                now=datetime.now(UTC),
                request_id=uuid4(),
            )
            == "settled"
        )
    return request_id


def _open_second_reversal(
    setup: Setup, engine: Engine, request_id: UUID, member: dict[str, str]
) -> str:
    requested = setup.client.post(
        f"/api/v1/client/finance/withdrawals/{request_id}/reversal", headers=_key(member)
    )
    assert requested.status_code == 201, requested.text
    reversal_id = UUID(requested.json()["reversal_id"])
    assert (
        dispatch_next_reversal(sessionmaker(engine), _SecondAcceptedProvider(), setup.crypto)
        == reversal_id
    )
    with Session(engine) as session:
        intent = session.get_one(FinancePayoutReversalIntent, reversal_id)
        token = setup.crypto.open(
            intent.callback_token_ciphertext, f"finance.payout.reversal.callback:{reversal_id}"
        )
    path = f"/api/v1/integrations/payments/mpesa/reversal/callback/{token}"
    assert setup.client.post(f"{path}/timeout").status_code == 200
    return f"{path}/result"


def _apply_second_reversal(setup: Setup, callback: str, operator: dict[str, str]) -> None:
    received = setup.client.post(
        callback,
        json={
            "Result": {
                "ResultType": 0,
                "ResultCode": 0,
                "OriginatorConversationID": "second-reversal-originator",
                "ConversationID": "second-reversal-conversation",
                "TransactionID": "SYNTHETICSECONDREVERSAL",
                "ResultParameters": {
                    "ResultParameter": [
                        {"Key": "Amount", "Value": "1000.00"},
                        {"Key": "OriginalTransactionID", "Value": _SECOND_ORIGINAL_RECEIPT},
                    ]
                },
            }
        },
    )
    assert received.status_code == 200, received.text
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    [case] = [item for item in page.json()["items"] if item["kind"] == "payout_reversal"]
    actions = f"{_PATH}/{case['correction_id']}/actions"
    propose = {"action": "propose", "expected_version": 1, "terms_sha256": case["terms_sha256"]}
    proposed = setup.client.post(actions, headers=_key(setup.admin_headers), json=propose)
    assert proposed.status_code == 200, proposed.text
    applied = setup.client.post(
        actions,
        headers=_key(operator),
        json={**propose, "action": "approve", "expected_version": 2},
    )
    assert applied.status_code == 200, applied.text


def _start_delayed_settlement(engine: Engine, request: pytest.FixtureRequest) -> Session:
    session = Session(engine)
    request.addfinalizer(session.close)
    session.execute(select(func.current_timestamp()))
    return session


def _verify_distinct_late_credit(
    setup: Setup,
    engine: Engine,
    first_intent_id: UUID,
    owner: dict[str, str],
    reviewer: dict[str, str],
    first_url: str,
    second_entry_id: UUID,
    *,
    pending: Session | None,
    began_before_exit: bool,
) -> None:
    second_url = f"/api/v1/client/former-member/receipts/{second_entry_id}/late-payout"
    phone = {"previously_verified_phone": "+254712345678"}
    blocked = setup.client.post(f"{second_url}/quote", headers=owner, json=phone)
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == (
        "finance_exit_payout_credit_unavailable"
    )
    result = _verified_result()
    with pending or Session(engine) as session:
        if not session.in_transaction():
            session.begin()
        first = claim_late_credit_payout(session, intent_id=first_intent_id)
        assert first is not None and first.exit_payout_case_id is not None
        assert _record_acceptance(session, first_intent_id, result)
        batch_id = _settle_late_payout(session, first_intent_id, result)
        if pending is not None:
            _verify_delayed_admission_order(
                session, first.exit_payout_case_id, batch_id, began_before_exit
            )
        session.commit()
    # Enough other funds exist to cover the same amount, but the first credit is spent.
    spent = setup.client.post(f"{first_url}/quote", headers=owner, json=phone)
    assert spent.status_code == 409 and spent.json()["error"]["code"] == (
        "finance_exit_payout_credit_unavailable"
    )
    quoted = setup.client.post(f"{second_url}/quote", headers=owner, json=phone)
    assert quoted.status_code == 200, quoted.text
    assert quoted.json()["gross_minor"] == "102000"
    terms = {"terms_sha256": quoted.json()["terms_sha256"]}
    submitted = setup.client.post(
        second_url, headers=owner, json={**phone, **terms, "wallet_pin": "123456"}
    )
    assert submitted.status_code == 201, submitted.text
    case_id = UUID(submitted.json()["case_id"])
    approved = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/former-member-late-payouts/{case_id}/review",
        headers=reviewer,
        json={**terms, "decision": "approved"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "approved_awaiting_settlement"
    result = replace(
        result,
        originator_conversation_id="late_originator_two",
        conversation_id="late_conversation_two",
        transaction_id="late_transaction_two",
        receipt_id="LATE_SYNTHETIC_RECEIPT_TWO",
    )
    with Session(engine) as session, session.begin():
        case = session.get_one(FormerMemberLatePayout, case_id)
        intent_id = session.execute(
            select(FinancePayoutIntent.id).where(FinancePayoutIntent.exit_payout_case_id == case_id)
        ).scalar_one()
        assert claim_late_credit_payout(session, intent_id=intent_id) is not None
        assert _record_acceptance(session, intent_id, result)
        _settle_late_payout(session, intent_id, result)
        balance = session.get_one(FinanceWalletBalance, case.source_wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (0, 0)


def _verify_delayed_admission_order(
    session: Session, case_id: UUID, batch_id: UUID, began_before_exit: bool
) -> None:
    case = session.get_one(FormerMemberLatePayout, case_id)
    completion = session.get_one(MemberExitCompletion, case.completion_id)
    credit = session.get_one(FinanceJournalEntry, case.credit_entry_id)
    original_batch = session.get_one(FinanceJournalBatch, credit.journal_batch_id)
    batch = session.get_one(FinanceJournalBatch, batch_id)
    debit = session.execute(
        select(FinanceJournalEntry).where(
            FinanceJournalEntry.journal_batch_id == batch_id,
            FinanceJournalEntry.direction == "debit",
        )
    ).scalar_one()
    if began_before_exit:
        assert batch.created_at < completion.completed_at
    else:
        assert completion.completed_at < batch.created_at
    assert batch.created_at < original_batch.created_at
    assert credit.exit_credit_checked_at is not None and debit.exit_credit_checked_at is not None
    assert completion.completed_at < credit.exit_credit_checked_at < debit.exit_credit_checked_at


def _verify_terminal_failure(
    setup: Setup,
    engine: Engine,
    intent_id: UUID,
    wallet_id: UUID,
    receipt_url: str,
    former: dict[str, str],
    other_operator: dict[str, str],
    branch_admin: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = _verified_result()
    status = StatusCallbackResult(
        "verified_sandbox_query_originator",
        "verified_sandbox_query_conversation",
        0,
        0,
        "failed",
        result.originator_conversation_id,
        result.conversation_id,
        100_000,
        None,
        True,
    )
    settings = get_settings()
    with Session(engine) as session, session.begin():
        assert claim_late_credit_payout(session, intent_id=intent_id) is not None
        assert _record_acceptance(session, intent_id, result)
        assert mark_late_credit_payout_uncertain(session, intent_id=intent_id)
        with pytest.raises(ValueError, match="requires_local_sandbox"):
            record_verified_late_credit_failure(
                session,
                settings=settings,
                intent_id=intent_id,
                status=status,
                body_digest="1" * 64,
                request_id=uuid4(),
            )
    monkeypatch.setattr(finance_late_credit_failure, "_require_local_sandbox", lambda *_: None)

    def retain(
        session: Session, value: StatusCallbackResult, digest: str = "1" * 64
    ) -> LateCreditFailureTerms:
        return record_verified_late_credit_failure(
            session,
            settings=settings,
            intent_id=intent_id,
            status=value,
            body_digest=digest,
            request_id=uuid4(),
        )

    with Session(engine) as session, session.begin():
        with pytest.raises(ValueError, match="late_credit_terminal_failure_mismatch"):
            retain(session, replace(status, amount_minor=99_999))
        with pytest.raises(ValueError, match="late_credit_terminal_failure_evidence_required"):
            retain(session, replace(status, transaction_status="unknown"))
        terms = retain(session, status)
        assert retain(session, status) == terms
        with pytest.raises(ValueError, match="late_credit_terminal_failure_conflict"):
            retain(session, status, "2" * 64)
    with pytest.raises(IntegrityError, match="Retain the late-credit reservation"):
        with Session(engine) as session, session.begin():
            release_hold(session, hold_id=terms.hold_id)

    def operator_workflow(session: Session, headers: dict[str, str]) -> CompletionWorkflow:
        request = Request(
            {
                "type": "http",
                "headers": [
                    (name.lower().encode(), value.encode()) for name, value in headers.items()
                ],
            }
        )
        return CompletionWorkflow(session, request)

    def decide(headers: dict[str, str], *, approve: bool, digest: str = terms.terms_sha256) -> bool:
        with Session(engine) as session, session.begin():
            return decide_late_credit_failure_release(
                operator_workflow(session, headers),
                intent_id=intent_id,
                terms_sha256=digest,
                approve=approve,
            )

    maker = setup.admin_headers
    with pytest.raises(JourneyError, match="finance_provider_statement_access_denied"):
        decide(branch_admin, approve=False)
    with pytest.raises(JourneyError, match="late_credit_failure_release_state_unavailable"):
        decide(other_operator, approve=True)
    with pytest.raises(JourneyError, match="late_credit_failure_release_terms_unavailable"):
        decide(maker, approve=False, digest="f" * 64)
    with pytest.raises(JourneyError, match="late_credit_failure_release_person_proof_required"):
        decide(maker, approve=False)
    with pytest.raises(JourneyError, match="finance_provider_correction_independence_required"):
        with Session(engine) as session, session.begin():
            maker_identity = _identity_session(session, maker).user_id
            review = session.get_one(FormerMemberLatePayoutReview, terms.case_id)
            session.add(
                IdentityPersonBinding(identity_id=maker_identity, person_id=review.member_person_id)
            )
            session.flush()
            decide_late_credit_failure_release(
                operator_workflow(session, maker),
                intent_id=intent_id,
                terms_sha256=terms.terms_sha256,
                approve=False,
            )
    with Session(engine) as session, session.begin():
        maker_binding = _bind_failure_operator(session, maker)
        maker_person_id = maker_binding.person_id
    assert decide(maker, approve=False)
    assert not decide(maker, approve=False)
    with pytest.raises(JourneyError, match="late_credit_failure_release_person_proof_required"):
        decide(other_operator, approve=True)
    with pytest.raises(JourneyError, match="finance_provider_correction_independence_required"):
        with Session(engine) as session, session.begin():
            alias = _identity_session(session, other_operator).user_id
            session.add(IdentityPersonBinding(identity_id=alias, person_id=maker_person_id))
            session.flush()
            decide_late_credit_failure_release(
                operator_workflow(session, other_operator),
                intent_id=intent_id,
                terms_sha256=terms.terms_sha256,
                approve=True,
            )
    with Session(engine) as session, session.begin():
        decider_binding = _bind_failure_operator(session, other_operator)
        decider_person_id = decider_binding.person_id
    with pytest.raises(JourneyError, match="late_credit_failure_release_person_proof_required"):
        with Session(engine) as session, session.begin():
            maker_identity = _identity_session(session, maker).user_id
            current = session.execute(
                select(IdentityPersonBinding).where(
                    IdentityPersonBinding.identity_id == maker_identity
                )
            ).scalar_one()
            replacement = VerifiedPerson(verification_method="manual_photo_id")
            session.add(replacement)
            session.flush()
            current.person_id = replacement.id
            session.flush()
            decide_late_credit_failure_release(
                operator_workflow(session, other_operator),
                intent_id=intent_id,
                terms_sha256=terms.terms_sha256,
                approve=True,
            )
    with pytest.raises(JourneyError, match="finance_provider_correction_independence_required"):
        decide(maker, approve=True)
    with Session(engine) as session:
        assert session.get_one(FinanceHold, terms.hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == terms.gross_minor
    held = setup.client.get(receipt_url, headers=former)
    assert held.status_code == 200
    assert held.json()["state"] == "needs_reconciliation"
    with pytest.raises(
        IntegrityError, match="Late-credit failure evidence and independent decisions"
    ):
        with Session(engine) as session, session.begin():
            grant_id = _identity_session(session, maker).platform_grant_id
            assert grant_id is not None
            grant = session.get_one(PlatformGrant, grant_id)
            revoked_at = session.scalar(select(func.clock_timestamp()))
            grant.status = "revoked"
            grant.revoked_at = revoked_at
            decide_late_credit_failure_release(
                operator_workflow(session, other_operator),
                intent_id=intent_id,
                terms_sha256=terms.terms_sha256,
                approve=True,
            )

    def fail_notice(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic failure release outbox failure")

    with monkeypatch.context() as patch:
        patch.setattr(finance_late_credit_failure, "enqueue", fail_notice)
        with pytest.raises(RuntimeError, match="synthetic failure release outbox failure"):
            decide(other_operator, approve=True)
    with Session(engine) as session:
        assert session.get_one(FinanceHold, terms.hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == terms.gross_minor
        assert session.get_one(FinanceExitPayoutFailure, intent_id).decision_audit_id is None

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(decide, other_operator, approve=True)
        second = executor.submit(decide, other_operator, approve=True)
        assert sorted((first.result(timeout=15), second.result(timeout=15))) == [False, True]
    assert not decide(other_operator, approve=True)
    result_page = setup.client.get(receipt_url, headers=former)
    assert result_page.status_code == 200
    assert result_page.json()["state"] == "failed_hold_released"
    assert status.query_originator_conversation_id not in result_page.text
    blocked = setup.client.post(
        f"{receipt_url}/quote",
        headers=former,
        json={"previously_verified_phone": "+254712345678"},
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "finance_exit_payout_credit_unavailable"
    with Session(engine) as session, session.begin():
        intent = session.get_one(FinancePayoutIntent, intent_id)
        failure = session.get_one(FinanceExitPayoutFailure, intent_id)
        assert failure.decision_audit_id is not None and failure.proposal_audit_id is not None
        assert failure.proposal_person_id == maker_person_id
        assert failure.decision_person_id == decider_person_id
        assert failure.proposal_grant_id == _identity_session(session, maker).platform_grant_id
        assert (
            failure.decision_grant_id
            == _identity_session(session, other_operator).platform_grant_id
        )
        assert session.get_one(FinanceHold, terms.hold_id).state == "released"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (terms.gross_minor, 0)
        assert intent.state == "failed" and intent.provider_receipt_id is None
        assert not session.scalar(
            select(FinanceJournalBatch.id).where(
                FinanceJournalBatch.source_type == LATE_PAYOUT_SETTLEMENT_SOURCE,
                FinanceJournalBatch.source_id == terms.case_id,
            )
        )
        assert claim_late_credit_payout(session, intent_id=intent_id) is None
        with pytest.raises(ValueError, match="late_credit_payout_not_accepted"):
            _settle_late_payout(session, intent_id, result)
        assert retain(session, status) == terms


def _bind_failure_operator(session: Session, headers: dict[str, str]) -> IdentityPersonBinding:
    person = VerifiedPerson(verification_method="manual_photo_id")
    session.add(person)
    session.flush()
    binding = IdentityPersonBinding(
        identity_id=_identity_session(session, headers).user_id, person_id=person.id
    )
    session.add(binding)
    session.flush()
    return binding
