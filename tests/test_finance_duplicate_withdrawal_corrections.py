"""Verify duplicate withdrawal correction against disposable historical fixture data."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step
from httpx2 import Response
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_provider_corrections import _key
from test_finance_provider_corrections import correction_sandbox as correction_sandbox
from test_finance_provider_payout_costs import _RECEIPT, _dispatched_payout, _settled_payout
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_provider_statement_authority import _second_operator
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_payouts, finance_provider_correction_evidence
from uvse_api.api.journeys.finance_provider_correction_evidence import DUPLICATE_POSTING_SOURCE
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.reconciliation.service import wallet_balance_mismatches
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalIntent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.infrastructure.outbox.models import OutboxEvent

_PATH = "/api/v1/admin/finance/provider-corrections"


@pytest.fixture
def duplicate_history(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> tuple[UUID, UUID, dict[str, str]]:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        payment = session.get_one(FinanceRequest, request_id)
        additional_funding: int = getattr(request, "param", 100_000)
        _fund_synthetic_personal_wallet(
            session, identity_id=payment.requester_id, amount_minor=additional_funding
        )
        result = finance_payouts.CallbackResult(
            0, 0, "cost-test-originator", "cost-test-conversation", _RECEIPT, 100_000, _RECEIPT
        )
        post = finance_payouts.post_journal

        def historical_fixture(
            session: Session,
            *,
            source_type: str,
            source_id: UUID,
            lines: tuple[JournalLine, ...],
            audit_record_id: UUID,
        ) -> UUID:
            # The synthetic archive contains one balanced journal and two sets of lines.
            return post(
                session,
                source_type=source_type,
                source_id=source_id,
                lines=lines * 2,
                audit_record_id=audit_record_id,
            )

        with monkeypatch.context() as isolated:
            isolated.setattr(finance_payouts, "post_journal", historical_fixture)
            assert (
                finance_payouts.settle_verified_payout(
                    session,
                    setup.crypto,
                    intent=session.get_one(FinancePayoutIntent, payout_id),
                    row=payment,
                    result=result,
                    event_digest=finance_payouts.provider_event_digest(payout_id, result),
                    body_digest="1" * 64,
                    now=datetime.now(UTC),
                    request_id=uuid4(),
                )
                == "settled"
            )
    return wallet_id, request_id, member


def _derive(setup: Setup, request_id: UUID, headers: dict[str, str]) -> Response:
    return setup.client.post(
        f"{_PATH}/duplicate-withdrawals/{request_id}/evidence", headers=headers
    )


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize(
    ("duplicate_history", "decision", "remaining_blockers"),
    [
        pytest.param(4_000, "approve", ["personal_wallet_balance"], id="applied"),
        pytest.param(4_000, "reject", [], id="rejected"),
    ],
    indirect=["duplicate_history"],
)
def test_exit_review_waits_for_pending_payout_correction_in_original_wallet(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    decision: str,
    remaining_blockers: list[str],
) -> None:
    wallet_id, request_id, member = duplicate_history
    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="correction-exit-outsider@example.test"
    )
    _add_recent_totp_proof(pg_engine, outsider)
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    reviewer = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, reviewer)

    exit_path = "/api/v1/client/finance/exit-requests"
    exit_request = {"expected_membership_version": 1, "confirm_voluntary_exit": True}
    member_case = setup.client.post(exit_path, headers=_key(member), json=exit_request)
    outsider_case = setup.client.post(exit_path, headers=_key(outsider), json=exit_request)
    assert member_case.status_code == outsider_case.status_code == 201
    member_url = f"{exit_path}/{member_case.json()['case_id']}"
    outsider_url = f"{exit_path}/{outsider_case.json()['case_id']}"

    def blockers(url: str, headers: dict[str, str]) -> list[str]:
        response = setup.client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        result: list[str] = response.json()["current_blockers"]
        return result

    before = setup.client.get(member_url, headers=member)
    assert before.json()["current_blockers"] == []
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (0, 0)

    derived = _derive(setup, request_id, _key(setup.admin_headers))
    assert derived.status_code == 200, derived.text
    correction = derived.json()
    assert correction["state"] == "ready"
    ready = setup.client.get(member_url, headers=member)
    assert ready.json()["current_blockers"] == ["pending_provider_operations"]
    assert ready.json()["checklist_sha256"] != before.json()["checklist_sha256"]
    assert correction["correction_id"] not in ready.text and _RECEIPT not in ready.text
    assert blockers(outsider_url, outsider) == []
    assert setup.client.get(member_url, headers=outsider).status_code == 404

    actions = f"{_PATH}/{correction['correction_id']}/actions"
    proposal = {
        "action": "propose",
        "terms_sha256": correction["terms_sha256"],
        "expected_version": 1,
    }
    proposed = setup.client.post(actions, headers=_key(setup.admin_headers), json=proposal)
    assert proposed.status_code == 200, proposed.text
    assert proposed.json()["state"] == "proposed"
    assert blockers(member_url, member) == ["pending_provider_operations"]

    resolved = setup.client.post(
        actions,
        headers=_key(reviewer),
        json={**proposal, "action": decision, "expected_version": 2},
    )
    assert resolved.status_code == 200, resolved.text
    assert blockers(member_url, member) == remaining_blockers
    assert blockers(outsider_url, outsider) == []


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
def test_duplicate_withdrawal_requires_independent_approval_and_restores_one_copy(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wallet_id, request_id, member = duplicate_history
    assert _derive(setup, request_id, _key(member)).status_code == 401
    assert _derive(setup, request_id, _key(setup.admin_headers)).status_code == 403
    reversal_url = f"/api/v1/client/finance/withdrawals/{request_id}/reversal"
    assert setup.client.get(reversal_url, headers=member).json()["eligible"] is False
    reversal = setup.client.post(reversal_url, headers=_key(member))
    assert reversal.status_code == 409, reversal.text
    with Session(pg_engine) as session:
        assert session.scalar(select(FinancePayoutReversalIntent.id)) is None
        assert session.scalar(select(FinanceProviderCorrection.id)) is None
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    original_key = _key(setup.admin_headers)
    derived = _derive(setup, request_id, original_key)
    assert derived.status_code == 200, derived.text
    item = derived.json()
    assert item["kind"] == "duplicate_internal_posting" and item["state"] == "ready"
    assert _RECEIPT not in derived.text
    assert _derive(setup, request_id, original_key).json() == item
    assert _derive(setup, request_id, _key(setup.admin_headers)).json() == item
    assert sorted((line["direction"], line["amount_minor"]) for line in item["journal_lines"]) == [
        ("credit", "102000"),
        ("debit", "100000"),
        ("debit", "2000"),
    ]
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200 and page.json()["items"] == [item]
    assert [row["kind"] for row in page.json()["evidence_unavailable"]] == [
        "provider_charge_correction"
    ]
    with monkeypatch.context() as non_sandbox:
        non_sandbox.setattr(
            finance_provider_correction_evidence, "is_local_sandbox", lambda _: False
        )
        assert _derive(setup, request_id, _key(setup.admin_headers)).status_code == 503
        assert setup.client.get(reversal_url, headers=member).json()["eligible"] is False
        reversal = setup.client.post(reversal_url, headers=_key(member))
        assert reversal.status_code == 409
    url = f"{_PATH}/{item['correction_id']}/actions"
    proposal = {"action": "propose", "terms_sha256": item["terms_sha256"], "expected_version": 1}
    assert (
        setup.client.post(url, headers=_key(setup.admin_headers), json=proposal).status_code == 200
    )
    approval = {**proposal, "action": "approve", "expected_version": 2}
    assert (
        setup.client.post(url, headers=_key(setup.admin_headers), json=approval).status_code == 403
    )
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 96_000
        original = session.get_one(
            FinanceJournalBatch, session.get_one(FinanceRequest, request_id).journal_batch_id
        )
        original_id, fingerprint = original.id, original.fingerprint

    reviewer = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, reviewer)
    keys = [_key(reviewer), _key(reviewer)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        decisions = list(
            pool.map(lambda key: setup.client.post(url, headers=key, json=approval), keys)
        )
    assert sorted(decision.status_code for decision in decisions) == [200, 409], [
        r.text for r in decisions
    ]
    winner = next(i for i, decision in enumerate(decisions) if decision.status_code == 200)
    applied = decisions[winner].json()
    assert applied["state"] == "applied" and applied["version"] == 3
    assert setup.client.post(url, headers=keys[winner], json=approval).json() == applied
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (198_000, 0)
        assert wallet_balance_mismatches(session) == ()
        assert session.get_one(FinanceJournalBatch, original_id).fingerprint == fingerprint
        payment = session.get_one(FinanceRequest, request_id)
        assert payment.journal_batch_id == original_id and payment.state == "posted"
        journal = session.get_one(FinanceJournalBatch, UUID(applied["journal_batch_id"]))
        assert (journal.source_type, journal.source_id) == (DUPLICATE_POSTING_SOURCE, original_id)
        case = session.get_one(FinanceProviderCorrection, UUID(applied["correction_id"]))
        assert journal.audit_record_id == case.decision_audit_id
        entries = session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == original_id)
        ).all()
        assert len(entries) == 6
        assert (
            len(
                session.scalars(
                    select(OutboxEvent).where(
                        OutboxEvent.event_type == "finance.provider_correction.applied"
                    )
                ).all()
            )
            == 1
        )

    with (
        pytest.raises(
            RuntimeError, match="Duplicate withdrawal correction evidence must be retained"
        ),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0172_duplicate_withdrawal")


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
def test_duplicate_evidence_refuses_a_normal_withdrawal(setup: Setup, pg_engine: Engine) -> None:
    _, _, request_id, _ = _settled_payout(setup, pg_engine)
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    declined = _derive(setup, request_id, _key(setup.admin_headers))
    assert declined.status_code == 409
    assert setup.client.get(_PATH, headers=setup.admin_headers).json()["items"] == []


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize("proof_change", ["projection", "late_result", "correlation"])
def test_duplicate_approval_rederives_complete_evidence(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    proof_change: str,
) -> None:
    wallet_id, request_id, _ = duplicate_history
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    derived = _derive(setup, request_id, _key(setup.admin_headers))
    assert derived.status_code == 200, derived.text
    item = derived.json()
    url = f"{_PATH}/{item['correction_id']}/actions"
    proposal = {"action": "propose", "expected_version": 1, "terms_sha256": item["terms_sha256"]}
    assert (
        setup.client.post(url, headers=_key(setup.admin_headers), json=proposal).status_code == 200
    )
    with Session(pg_engine) as session, session.begin():
        if proof_change == "projection":
            session.get_one(FinanceWalletBalance, wallet_id).posted_minor += 1
        else:
            payment = session.get_one(FinanceRequest, request_id)
            payout = session.scalars(
                select(FinancePayoutIntent).where(FinancePayoutIntent.request_id == request_id)
            ).one()
            revisions = payment.revision, payout.revision
            if proof_change == "correlation":
                # The imported snapshot no longer correlates to the stored callback digest.
                payout.conversation_id = "unmatched-sandbox-conversation"
            else:
                failed = finance_payouts.CallbackResult(
                    0,
                    1,
                    "cost-test-originator",
                    "cost-test-conversation",
                    None,
                    None,
                    None,
                )
                assert (
                    finance_payouts.settle_verified_payout(
                        session,
                        setup.crypto,
                        intent=payout,
                        row=payment,
                        result=failed,
                        event_digest=finance_payouts.provider_event_digest(payout.id, failed),
                        body_digest="2" * 64,
                        now=datetime.now(UTC),
                        request_id=uuid4(),
                    )
                    == "needs_reconciliation"
                )
            assert (payment.state, payout.state) == ("posted", "settled")
            assert (payment.revision, payout.revision) == revisions
    reviewer = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, reviewer)
    denied = setup.client.post(
        url, headers=_key(reviewer), json={**proposal, "action": "approve", "expected_version": 2}
    )
    assert denied.status_code == 409
    with Session(pg_engine) as session:
        case = session.get_one(FinanceProviderCorrection, UUID(item["correction_id"]))
        assert case.state == "proposed" and case.journal_batch_id is None
        assert (
            session.scalar(
                select(FinanceJournalBatch.id).where(
                    FinanceJournalBatch.source_type == DUPLICATE_POSTING_SOURCE
                )
            )
            is None
        )
