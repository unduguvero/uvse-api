"""Platform correction acceptance using provider fakes and disposable PostgreSQL."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_provider_payout_costs import (
    _RECEIPT,
    _REVERSAL_RECEIPT,
    _AcceptedProvider,
    _dispatched_payout,
    _settled_payout,
)
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_provider_statement_authority import _second_operator
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_provider_correction_evidence
from uvse_api.api.journeys.finance_payouts import dispatch_next_status_query
from uvse_api.api.journeys.finance_reversals import dispatch_next_reversal
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.requests.models import (
    FinanceApprovalDecision,
    FinancePayoutIntent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.payments.providers import (
    ReversalAcceptance,
    ReversalInstruction,
    StatusQueryAcceptance,
    StatusQueryInstruction,
)

_PATH = "/api/v1/admin/finance/provider-corrections"


@pytest.fixture
def correction_sandbox(configured_sandbox_payout: None, monkeypatch: pytest.MonkeyPatch) -> None:
    # Exercise the local sandbox branch without accessing a deployed sandbox.
    monkeypatch.setattr(finance_provider_correction_evidence, "is_local_sandbox", lambda _: True)


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _reversal_callback(
    setup: Setup, engine: Engine, request_id: UUID, member: dict[str, str]
) -> tuple[str, UUID]:
    created = setup.client.post(
        f"/api/v1/client/finance/withdrawals/{request_id}/reversal", headers=_key(member)
    )
    assert created.status_code == 201, created.text
    reversal_id = UUID(created.json()["reversal_id"])
    assert (
        dispatch_next_reversal(sessionmaker(engine), _AcceptedProvider(), setup.crypto)
        == reversal_id
    )
    with Session(engine) as session:
        intent = session.get_one(FinancePayoutReversalIntent, reversal_id)
        token = setup.crypto.open(
            intent.callback_token_ciphertext, f"finance.payout.reversal.callback:{reversal_id}"
        )
    path = f"/api/v1/integrations/payments/mpesa/reversal/callback/{token}"
    assert setup.client.post(f"{path}/timeout").status_code == 200
    return f"{path}/result", reversal_id


def _reversal_result(
    receipt: str = _REVERSAL_RECEIPT, amount: str = "1000.00"
) -> dict[str, object]:
    return {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "OriginatorConversationID": "cost-test-reversal-originator",
            "ConversationID": "cost-test-reversal-conversation",
            "TransactionID": receipt,
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "Amount", "Value": amount},
                    {"Key": "OriginalTransactionID", "Value": _RECEIPT},
                ]
            },
        }
    }


class _AcceptedStatusQuery:
    provider_key = "mpesa_daraja_b2c"

    def __init__(self, suffix: str) -> None:
        self.suffix = suffix

    def query_status(self, instruction: StatusQueryInstruction) -> StatusQueryAcceptance:
        assert instruction.original_conversation_id == "cost-test-originator"
        return StatusQueryAcceptance(
            f"correction-status-originator{self.suffix}",
            f"correction-status-conversation{self.suffix}",
        )


def _status_callback(
    setup: Setup,
    engine: Engine,
    payout_id: UUID,
    request_id: UUID,
    member: dict[str, str],
    *,
    query_suffix: str = "",
) -> str:
    with Session(engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        token = setup.crypto.open(
            intent.callback_token_ciphertext, f"finance.payout.callback:{request_id}"
        )
    path = f"/api/v1/integrations/payments/mpesa/callback/{token}"
    assert setup.client.post(f"{path}/timeout").status_code == 200
    queued = setup.client.post(
        f"/api/v1/client/finance/withdrawals/{request_id}/status-query", headers=_key(member)
    )
    assert queued.status_code == 202, queued.text
    assert dispatch_next_status_query(
        sessionmaker(engine), _AcceptedStatusQuery(query_suffix), setup.crypto
    ) == UUID(queued.json()["query_id"])
    return f"{path}/status-result"


def _status_result(
    *,
    original: str | None = "cost-test-originator",
    status: str = "Expired",
    query_suffix: str = "",
    extra_parameters: tuple[tuple[str, object], ...] = (),
    extra_result: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "OriginatorConversationID": f"correction-status-originator{query_suffix}",
            "ConversationID": f"correction-status-conversation{query_suffix}",
            **(extra_result or {}),
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "TransactionStatus", "Value": status},
                    *(
                        [{"Key": "OriginatorConversationID", "Value": original}]
                        if original is not None
                        else []
                    ),
                    {"Key": "ConversationID", "Value": "cost-test-conversation"},
                    *({"Key": key, "Value": value} for key, value in extra_parameters),
                ]
            },
        }
    }


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
def test_verified_reversal_requires_exact_terms_and_independent_active_review(
    setup: Setup, pg_engine: Engine
) -> None:
    _, wallet_id, request_id, member = _settled_payout(setup, pg_engine)
    path, reversal_id = _reversal_callback(setup, pg_engine, request_id, member)
    assert setup.client.get(_PATH, headers=member).status_code == 401
    assert setup.client.post(path, json=_reversal_result(amount="1.00")).status_code == 200
    assert setup.client.get(_PATH, headers=setup.admin_headers).json()["items"] == []
    accepted = _reversal_result()
    assert setup.client.post(path, json=accepted).status_code == 200
    assert setup.client.post(path, json=accepted).status_code == 200
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    assert _RECEIPT not in page.text and _REVERSAL_RECEIPT not in page.text
    [item] = page.json()["items"]
    assert item["kind"] == "payout_reversal" and item["version"] == 1
    assert item["amount_minor"] == "100000" and item["platform_fee_minor"] == "2000"
    assert sorted((line["direction"], line["amount_minor"]) for line in item["journal_lines"]) == [
        ("credit", "102000"),
        ("debit", "100000"),
        ("debit", "2000"),
    ]
    assert len(page.json()["evidence_unavailable"]) == 2
    url = f"{_PATH}/{item['correction_id']}/actions"
    propose = {"action": "propose", "expected_version": 1, "terms_sha256": item["terms_sha256"]}
    assert (
        setup.client.post(url, headers=_key(setup.admin_headers), json=propose).status_code == 403
    )
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    assert (
        setup.client.post(
            url, headers=_key(setup.admin_headers), json={**propose, "terms_sha256": "0" * 64}
        ).status_code
        == 409
    )
    proposed = setup.client.post(url, headers=_key(setup.admin_headers), json=propose)
    assert proposed.status_code == 200, proposed.text
    assert proposed.json()["state"] == "proposed"
    approve = {**propose, "action": "approve", "expected_version": 2}
    assert (
        setup.client.post(url, headers=_key(setup.admin_headers), json=approve).status_code == 403
    )
    reviewer = _second_operator(pg_engine)
    assert setup.client.post(url, headers=_key(reviewer), json=approve).status_code == 403
    _add_recent_totp_proof(pg_engine, reviewer)

    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (98_000, 0)
        assert session.get_one(FinancePayoutReversalIntent, reversal_id).journal_batch_id is None

    keys = [_key(reviewer), _key(reviewer)]
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(
            workers.map(lambda headers: setup.client.post(url, headers=headers, json=approve), keys)
        )
    assert sorted(result.status_code for result in results) == [200, 409], [r.text for r in results]
    winner = next(i for i, result in enumerate(results) if result.status_code == 200)
    applied = results[winner].json()
    assert applied["state"] == "applied" and applied["version"] == 3
    assert setup.client.post(url, headers=keys[winner], json=approve).json() == applied
    assert setup.client.post(path, json=accepted).status_code == 200
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 0)
        payment = session.get_one(FinanceRequest, request_id)
        journal = session.get_one(FinanceJournalBatch, UUID(applied["journal_batch_id"]))
        assert (
            journal.source_type == "finance.withdrawal.reversal"
            and journal.source_id == reversal_id
        )
        assert (
            session.get_one(FinancePayoutReversalIntent, reversal_id).journal_batch_id == journal.id
        )
        original = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == payment.journal_batch_id
            )
        ).all()
        assert len(original) == 3
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(
                    AuditRecord.action == "finance.provider_correction.applied",
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(
                    OutboxEvent.event_type == "finance.provider_correction.applied",
                )
            )
            == 1
        )

    with Session(pg_engine) as session, session.begin():
        grant = session.get_one(
            PlatformGrant,
            session.scalar(
                select(IdentitySession.platform_grant_id).where(
                    IdentitySession.user_id == UUID(applied["decided_by_id"])
                )
            ),
        )
        grant.revoked_at = session.scalar(select(func.clock_timestamp()))
        grant.status = "revoked"
    assert setup.client.post(url, headers=keys[winner], json=approve).status_code in {401, 403}
    with pytest.raises(DBAPIError), pg_engine.begin() as connection:
        connection.execute(text("UPDATE uvse_finance_provider_correction SET terms = '{}'::jsonb"))


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize(
    "decision",
    ["approve", "reject", "stale", "linked_person", "proposer_revoked", "financial_row_busy"],
)
def test_terminal_failure_holds_until_review_and_never_posts_a_settlement(
    setup: Setup, pg_engine: Engine, decision: str
) -> None:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    path = _status_callback(setup, pg_engine, payout_id, request_id, member)
    callback = _status_result(
        extra_parameters=(("Amount", "1000.00"),) if decision == "approve" else ()
    )
    assert setup.client.post(path, json=callback).status_code == 200
    assert setup.client.post(path, json=callback).status_code == 200
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    [item] = page.json()["items"]
    assert item["kind"] == "terminal_failure_hold_release" and item["amount_minor"] == "102000"
    assert item["hold_id"] is not None and item["journal_lines"] == []
    with Session(pg_engine) as session:
        assert item["wallet_account_id"] == str(
            session.get_one(FinanceWallet, wallet_id).ledger_account_id
        )
        assert session.get_one(FinanceHold, UUID(item["hold_id"])).state == "active"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 102_000)
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    url = f"{_PATH}/{item['correction_id']}/actions"
    body = {"action": "propose", "expected_version": 1, "terms_sha256": item["terms_sha256"]}
    proposed = setup.client.post(url, headers=_key(setup.admin_headers), json=body)
    assert proposed.status_code == 200, proposed.text
    reviewer = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, reviewer)
    if decision == "stale":
        assert setup.client.post(path, json=_status_result(status="Pending")).status_code == 200
    review_headers = _key(reviewer)
    review_command = {
        **body,
        "action": "reject" if decision == "reject" else "approve",
        "expected_version": 2,
    }
    if decision == "linked_person":
        proposer_id = UUID(proposed.json()["proposed_by_id"])
        reviewer_token = reviewer["Authorization"].removeprefix("Bearer ")
        with Session(pg_engine) as session, session.begin():
            reviewer_id = session.execute(
                select(IdentitySession.user_id).where(
                    IdentitySession.token_digest
                    == hashlib.sha256(reviewer_token.encode()).hexdigest()
                )
            ).scalar_one()
            SqlPersonLinkAuthority(session).lock_identities((proposer_id, reviewer_id))
            linked_person = VerifiedPerson(verification_method="manual_photo_id")
            session.add(linked_person)
            session.flush()
            session.add_all(
                IdentityPersonBinding(person_id=linked_person.id, identity_id=identity_id)
                for identity_id in (proposer_id, reviewer_id)
            )
            session.flush()
            busy = setup.client.post(url, headers=review_headers, json=review_command)
            assert busy.status_code == 409, busy.text
            assert busy.json()["error"]["code"] == "finance_provider_correction_authority_busy"
    if decision == "proposer_revoked":
        with Session(pg_engine) as session, session.begin():
            proposer_id = UUID(proposed.json()["proposed_by_id"])
            selected_grant = session.scalars(
                select(PlatformGrant).where(PlatformGrant.user_id == proposer_id)
            ).one()
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            selected_grant.revoked_at = now
            selected_grant.status = "revoked"
            session.flush()
            session.add(PlatformGrant(user_id=proposer_id, status="active", starts_at=now))
    if decision == "financial_row_busy":
        with Session(pg_engine) as session, session.begin():
            session.get_one(FinanceRequest, request_id, with_for_update=True)
            busy = setup.client.post(url, headers=review_headers, json=review_command)
            assert busy.status_code == 409, busy.text
            assert busy.json()["error"]["code"] == "finance_provider_correction_busy"
        # A retry with the same key can safely make the decision after the competing request commits.
    reviewed = setup.client.post(url, headers=review_headers, json=review_command)
    approved = decision in {"approve", "financial_row_busy"}
    if decision == "stale":
        assert reviewed.status_code == 409, reviewed.text
    elif decision == "proposer_revoked":
        assert reviewed.status_code == 403, reviewed.text
        assert (
            reviewed.json()["error"]["code"]
            == "finance_provider_correction_proposer_authority_required"
        )
        rejected = setup.client.post(
            url, headers=review_headers, json={**review_command, "action": "reject"}
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["state"] == "rejected"
    elif decision == "linked_person":
        assert reviewed.status_code == 403, reviewed.text
        assert (
            reviewed.json()["error"]["code"] == "finance_provider_correction_independence_required"
        )
    else:
        assert reviewed.status_code == 200, reviewed.text
        assert reviewed.json()["state"] == ("applied" if approved else "rejected")
        assert reviewed.json()["journal_batch_id"] is None
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        payment = session.get_one(FinanceRequest, request_id)
        hold = session.get_one(FinanceHold, UUID(item["hold_id"]))
        assert payment.journal_batch_id is None
        assert balance.posted_minor == 200_000
        assert (payment.state, hold.state, balance.held_minor) == (
            ("failed", "released", 0) if approved else ("needs_reconciliation", "active", 102_000)
        )


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize(
    ("conflict", "decision"),
    [
        ("proposer", "applied"),
        ("requester", "applied"),
        ("original_approver", "applied"),
        ("unresolvable_reviewer", "applied"),
        ("unresolvable_reviewer", "rejected"),
    ],
)
def test_correction_history_requires_independent_decision_in_storage(
    setup: Setup, pg_engine: Engine, conflict: str, decision: str
) -> None:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    path = _status_callback(setup, pg_engine, payout_id, request_id, member)
    assert setup.client.post(path, json=_status_result()).status_code == 200
    [item] = setup.client.get(_PATH, headers=setup.admin_headers).json()["items"]
    correction_id = UUID(item["correction_id"])
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    proposed = setup.client.post(
        f"{_PATH}/{correction_id}/actions",
        headers=_key(setup.admin_headers),
        json={"action": "propose", "expected_version": 1, "terms_sha256": item["terms_sha256"]},
    )
    assert proposed.status_code == 200, proposed.text

    assignment_id = None
    if conflict == "original_approver":
        _, assignment_id = kyc_reviewer(
            pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
        )
        assert assignment_id is not None
    with Session(pg_engine) as session, session.begin():
        decision_actor = UUID(proposed.json()["proposed_by_id"])
        if conflict == "requester":
            decision_actor = session.get_one(FinanceRequest, request_id).requester_id
        elif conflict == "unresolvable_reviewer":
            decision_actor = uuid4()
        elif assignment_id is not None:
            decision_actor = session.get_one(AdminAssignment, assignment_id).user_id
            original_approval = append_audit(
                session,
                actor_type="user",
                actor_id=decision_actor,
                action="finance.withdrawal.approved",
                resource_type="finance_request",
                resource_id=request_id,
                request_id=uuid4(),
                outcome="success",
                details={"state": "approved"},
            )
            session.add(
                FinanceApprovalDecision(
                    request_id=request_id,
                    approver_id=decision_actor,
                    approver_person_key=str(decision_actor),
                    assignment_id=assignment_id,
                    decision="approved",
                    audit_record_id=original_approval.id,
                )
            )

    action = f"finance.provider_correction.{decision}"
    with (
        pytest.raises(DBAPIError, match="provider correction requires an independent decision"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        correction = session.get_one(FinanceProviderCorrection, correction_id)
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=decision_actor,
            action=action,
            resource_type="finance_provider_correction",
            resource_id=correction_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "purpose": correction.kind,
                "terms_sha256": f"sha256:{correction.terms_sha256}",
            },
        )
        correction.state = decision
        correction.version = 3
        correction.decision_audit_id = audit.id

    with Session(pg_engine) as session:
        correction = session.get_one(FinanceProviderCorrection, correction_id)
        assert (correction.state, correction.version, correction.decision_audit_id) == (
            "proposed",
            2,
            None,
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000
        assert session.get_one(FinanceRequest, request_id).journal_batch_id is None
        assert not session.scalar(
            select(
                select(AuditRecord.id)
                .where(
                    AuditRecord.resource_id == correction_id,
                    AuditRecord.action == action,
                )
                .exists()
            )
        )


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
def test_uncorrelated_terminal_result_keeps_hold_without_proposal(
    setup: Setup, pg_engine: Engine
) -> None:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    path = _status_callback(setup, pg_engine, payout_id, request_id, member)
    assert (
        setup.client.post(path, json=_status_result(original="unrelated-transaction")).status_code
        == 200
    )
    assert setup.client.get(_PATH, headers=setup.admin_headers).json()["items"] == []
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize(
    ("parameters", "result_fields"),
    [
        ((("Amount", None),), {}),
        ((("Amount", 1000),), {}),
        ((("Amount", "0"),), {}),
        ((("Amount", "1000.001"),), {}),
        ((("Amount", "999.00"),), {}),
        ((("ReceiptNo", 1000),), {}),
        ((("ReceiptNo", "invalid receipt"),), {}),
        ((("ReceiptNo", "SYNTHETIC-RECEIPT"),), {}),
        ((), {"TransactionID": "SYNTHETIC-TOP-LEVEL"}),
        ((), {"TransactionID": None}),
    ],
)
def test_terminal_failure_with_ambiguous_payment_fields_leaves_hold_without_proposal(
    setup: Setup,
    pg_engine: Engine,
    parameters: tuple[tuple[str, object], ...],
    result_fields: dict[str, object],
) -> None:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    path = _status_callback(setup, pg_engine, payout_id, request_id, member)
    result = _status_result(extra_parameters=parameters, extra_result=result_fields)
    assert setup.client.post(path, json=result).status_code == 200
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    assert page.json()["items"] == []
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000
        payment = session.get_one(FinanceRequest, request_id)
        assert payment.state == "needs_reconciliation" and payment.journal_batch_id is None
        conflict = session.scalar(
            select(FinanceProviderEvent).where(
                FinanceProviderEvent.payout_intent_id == payout_id,
                FinanceProviderEvent.outcome_code == "status_result_mismatch",
            )
        )
        assert conflict is not None and conflict.provider_receipt_id is None


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize(
    "prior_conflict",
    [
        "completion_without_receipt",
        "completion_without_original",
        "late_completion_after_query_timeout",
        "reused_receipt",
    ],
)
def test_possible_settlement_blocks_a_later_correlated_terminal_failure(
    setup: Setup, pg_engine: Engine, prior_conflict: str
) -> None:
    payout_id, wallet_id, request_id, member = _dispatched_payout(setup, pg_engine)
    if prior_conflict != "reused_receipt":
        first = _status_callback(setup, pg_engine, payout_id, request_id, member)
        if prior_conflict == "late_completion_after_query_timeout":
            timeout = first.removesuffix("status-result") + "status-timeout"
            assert setup.client.post(timeout).status_code == 200
        completed = (
            _status_result(status="Completed", extra_parameters=(("Amount", "1000.00"),))
            if prior_conflict == "completion_without_receipt"
            else _status_result(
                original=None,
                status="Completed",
                extra_parameters=(("Amount", "1000.00"), ("ReceiptNo", "SYNTHETIC-RECEIPT")),
            )
        )
        assert setup.client.post(first, json=completed).status_code == 200
        with Session(pg_engine) as session:
            completion = session.scalars(
                select(FinanceProviderEvent).where(
                    FinanceProviderEvent.payout_intent_id == payout_id,
                    FinanceProviderEvent.outcome_code == "status_completion_incomplete",
                )
            ).one()
            assert completion.provider_receipt_id is None
    else:
        # Earlier correlated payout events are immutable and can predate the correction feature.
        with Session(pg_engine) as session, session.begin():
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.provider_event",
                resource_type="finance_request",
                resource_id=request_id,
                request_id=request_id,
                outcome="failure",
                details={
                    "purpose": "mpesa_withdrawal_provider_event",
                    "state": "provider_receipt_reused",
                },
            )
            session.add(
                FinanceProviderEvent(
                    payout_intent_id=payout_id,
                    provider_key="mpesa_daraja_b2c",
                    event_digest="a" * 64,
                    body_digest="b" * 64,
                    event_kind="result",
                    outcome_code="provider_receipt_reused",
                    audit_record_id=audit.id,
                )
            )
    path = _status_callback(setup, pg_engine, payout_id, request_id, member, query_suffix="-later")
    assert setup.client.post(path, json=_status_result(query_suffix="-later")).status_code == 200
    page = setup.client.get(_PATH, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    assert page.json()["items"] == []
    with Session(pg_engine) as session:
        payment = session.get_one(FinanceRequest, request_id)
        assert payment.state == "needs_reconciliation" and payment.journal_batch_id is None
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize("correct_amount", [True, False])
def test_reversal_result_during_dispatch_only_sets_first_correlation_for_exact_settlement(
    setup: Setup, pg_engine: Engine, correct_amount: bool
) -> None:
    _, wallet_id, request_id, member = _settled_payout(setup, pg_engine)
    created = setup.client.post(
        f"/api/v1/client/finance/withdrawals/{request_id}/reversal", headers=_key(member)
    )
    assert created.status_code == 201, created.text
    reversal_id = UUID(created.json()["reversal_id"])
    callback_result = _reversal_result(amount="1000.00" if correct_amount else "1.00")

    class CallbackBeforeAcceptance(_AcceptedProvider):
        def initiate_reversal(self, instruction: ReversalInstruction) -> ReversalAcceptance:
            path = f"/api/v1/integrations/payments/mpesa/reversal/callback/{instruction.callback_token}/result"
            with Session(pg_engine) as session:
                intent = session.get_one(FinancePayoutReversalIntent, reversal_id)
                assert intent.state == "dispatching"
                assert intent.originator_conversation_id is None and intent.conversation_id is None
            assert setup.client.post(path, json=callback_result).status_code == 200
            assert setup.client.post(path, json=callback_result).status_code == 200
            return super().initiate_reversal(instruction)

    assert (
        dispatch_next_reversal(sessionmaker(pg_engine), CallbackBeforeAcceptance(), setup.crypto)
        == reversal_id
    )
    with Session(pg_engine) as session:
        reversal = session.get_one(FinancePayoutReversalIntent, reversal_id)
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert reversal.state == ("settled" if correct_amount else "needs_reconciliation")
        assert balance.posted_minor == (200_000 if correct_amount else 98_000)
        assert (reversal.journal_batch_id is not None) is correct_amount
        assert reversal.originator_conversation_id == (
            "cost-test-reversal-originator" if correct_amount else None
        )
        assert reversal.conversation_id == (
            "cost-test-reversal-conversation" if correct_amount else None
        )
        assert session.scalar(
            select(func.count())
            .select_from(FinanceJournalBatch)
            .where(
                FinanceJournalBatch.source_type == "finance.withdrawal.reversal",
                FinanceJournalBatch.source_id == reversal_id,
            )
        ) == int(correct_amount)
    assert setup.client.get(_PATH, headers=setup.admin_headers).json()["items"] == []
