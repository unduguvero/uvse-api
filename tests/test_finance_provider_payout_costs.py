"""Post a separately reviewed platform cost from exact synthetic payout evidence."""

import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from pydantic import SecretStr
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_provider_statement_authority import _second_operator
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_payouts import (
    CallbackResult,
    dispatch_next_payout,
    provider_event_digest,
    settle_verified_payout,
)
from uvse_api.api.journeys.finance_provider_statement_worker import (
    dispatch_provider_statement_reconciliation_jobs,
)
from uvse_api.api.journeys.finance_reversals import (
    ReversalCallbackResult,
    dispatch_next_reversal,
    record_reversal_callback,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.reconciliation.models import FinanceProviderPayoutCostPosting
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalIntent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.destinations import record_sandbox_withdrawal_destination
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.payments.providers import (
    PayoutAcceptance,
    ReversalAcceptance,
    ReversalInstruction,
    WithdrawalInstruction,
)

_STATEMENTS = "/api/v1/admin/finance/provider-statements"
_RECEIPT = "SYNTHETIC-PAYOUT-134"
_REVERSAL_RECEIPT = "SYNTHETIC-REVERSAL-134"
_COST = {"amount_minor": "333", "currency": "KES", "debited_from": "b2c_clearing"}


class _AcceptedProvider:
    provider_key = "mpesa_daraja_b2c"

    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
        assert instruction.amount_minor == 100_000
        return PayoutAcceptance("processing", "cost-test-originator", "cost-test-conversation")

    def initiate_reversal(self, instruction: ReversalInstruction) -> ReversalAcceptance:
        assert instruction.amount_minor == 100_000
        assert instruction.original_transaction_id == _RECEIPT
        return ReversalAcceptance(
            "cost-test-reversal-originator", "cost-test-reversal-conversation"
        )


def _requested_payout(setup: Setup, engine: Engine) -> tuple[UUID, UUID, UUID, dict[str, str]]:
    headers, member_id, _ = _seed_contribution_client_member(
        setup, engine, email="provider-payout-cost-member@example.com"
    )
    _add_recent_totp_proof(engine, headers)
    phone = "+254712345678"
    with Session(engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=200_000
        )
        record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=wallet_id, phone=phone
        )
        pin_digest = hmac.new(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456", hashlib.sha256
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )

    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(wallet_id),
            "amount_minor": "100000",
            "recipient_phone": phone,
        },
    )
    assert quote.status_code == 201, quote.text
    assert quote.json()["provider_charge_minor"] == "0"
    assert quote.json()["platform_fee_minor"] == "2000"
    assert quote.json()["total_debit_minor"] == "102000"
    requested = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert requested.status_code == 201, requested.text
    request_id = UUID(requested.json()["request_id"])
    with Session(engine) as session:
        payout_id = session.execute(
            select(FinancePayoutIntent.id).where(FinancePayoutIntent.request_id == request_id)
        ).scalar_one()
    return payout_id, wallet_id, request_id, headers


def _dispatched_payout(setup: Setup, engine: Engine) -> tuple[UUID, UUID, UUID, dict[str, str]]:
    payout = _requested_payout(setup, engine)
    assert (
        dispatch_next_payout(sessionmaker(engine), _AcceptedProvider(), setup.crypto) == payout[0]
    )
    return payout


def _settled_payout(setup: Setup, engine: Engine) -> tuple[UUID, UUID, UUID, dict[str, str]]:
    payout_id, wallet_id, request_id, headers = _dispatched_payout(setup, engine)
    with Session(engine) as session, session.begin():
        intent = session.get_one(FinancePayoutIntent, payout_id)
        payment = session.get_one(FinanceRequest, request_id)
        result = CallbackResult(
            0, 0, "cost-test-originator", "cost-test-conversation", _RECEIPT, 100_000, _RECEIPT
        )
        assert (
            settle_verified_payout(
                session,
                setup.crypto,
                intent=intent,
                row=payment,
                result=result,
                event_digest=provider_event_digest(payout_id, result),
                body_digest="1" * 64,
                now=datetime.now(UTC),
                request_id=uuid4(),
            )
            == "settled"
        )
    return payout_id, wallet_id, request_id, headers


def _statement(
    reference: str, receipt: str = _RECEIPT, *, reversal: bool = False
) -> dict[str, object]:
    end = datetime.now(UTC) - timedelta(seconds=1)
    start = end - timedelta(minutes=15)
    return {
        "provider_key": "mpesa_daraja_b2c",
        "statement_reference": reference,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "records": [
            {
                "line_number": 1,
                "record_kind": "payout_reversal" if reversal else "payout",
                "provider_reference": receipt,
                "direction": "credit" if reversal else "debit",
                "amount_minor": "100000",
                "currency": "KES",
                "occurred_at": (end - timedelta(seconds=1)).isoformat(),
                "provider_charge": _COST,
            }
        ],
    }


def _import(setup: Setup, body: dict[str, object]) -> str:
    imported = setup.client.post(
        _STATEMENTS,
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert imported.status_code == 201, imported.text
    return f"{_STATEMENTS}/{imported.json()['batch_id']}/payout-costs"


@pytest.fixture
def configured_sandbox_payout(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = application.get_settings().model_copy(
        update={
            "daraja_sandbox_enabled": True,
            "daraja_consumer_key": SecretStr("sandbox-consumer"),
            "daraja_consumer_secret": SecretStr("sandbox-secret"),
            "daraja_initiator_name": "sandbox-initiator",
            "daraja_security_credential": SecretStr("sandbox-credential"),
            "daraja_business_shortcode": "600000",
            "daraja_callback_base_url": "https://api.example.test",
            "daraja_maximum_amount_minor": 10_000_000,
        }
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    monkeypatch.setattr(finance_requests, "get_settings", lambda: settings)


@pytest.mark.postgres
@pytest.mark.usefixtures("configured_sandbox_payout")
def test_provider_payout_cost_posts_one_independent_expense_with_unchanged_customer_debit(
    setup: Setup, pg_engine: Engine
) -> None:
    payout_id, wallet_id, _, _ = _settled_payout(setup, pg_engine)
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    reviewer = _second_operator(pg_engine)
    cost_path = _import(setup, _statement("synthetic-payout-cost"))
    assert setup.client.get(cost_path, headers=reviewer).status_code == 403
    _add_recent_totp_proof(pg_engine, reviewer)
    initial = setup.client.get(cost_path, headers=reviewer)
    assert initial.status_code == 200, initial.text
    assert initial.headers["Cache-Control"] == "no-store"
    [pending] = initial.json()
    assert pending["state"] == "unreconciled" and not pending["can_post"]
    assert _RECEIPT not in initial.text
    path = f"{cost_path}/{pending['statement_line_id']}/post"
    body = {"evidence_sha256": pending["evidence_sha256"]}
    assert setup.client.post(path, headers=reviewer, json=body).status_code == 409
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
    [ready] = setup.client.get(cost_path, headers=reviewer).json()
    assert ready == {**pending, "state": "pending_review", "can_post": True}
    assert setup.client.post(path, headers=setup.admin_headers, json=body).status_code == 403
    scoped, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, scoped)
    scoped_result = setup.client.post(
        path, headers={**scoped, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert scoped_result.status_code == 403
    assert (
        setup.client.post(path, headers=reviewer, json={"evidence_sha256": "f" * 64}).status_code
        == 409
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(
                setup.client.post,
                path,
                json=body,
                headers={**reviewer, "Idempotency-Key": token_urlsafe(24)},
            )
            for _ in range(2)
        ]
        receipts = [future.result(timeout=10) for future in requests]
    assert all(response.status_code == 200 for response in receipts)
    first_receipt, second_receipt = (response.json() for response in receipts)
    assert first_receipt == second_receipt
    assert first_receipt["state"] == "posted" and not first_receipt["can_post"]

    duplicate_path = _import(setup, _statement("synthetic-payout-cost-overlapping-window"))
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
    [duplicate] = setup.client.get(duplicate_path, headers=reviewer).json()
    assert duplicate["state"] == "unreconciled" and not duplicate["can_post"]
    assert (
        setup.client.post(
            f"{duplicate_path}/{duplicate['statement_line_id']}/post",
            headers=reviewer,
            json={"evidence_sha256": duplicate["evidence_sha256"]},
        ).status_code
        == 409
    )
    unknown_path = _import(setup, _statement("synthetic-unmatched-cost", "UNKNOWN-PAYOUT-479"))
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
    [unmatched] = setup.client.get(unknown_path, headers=reviewer).json()
    assert unmatched["state"] == "unreconciled" and not unmatched["can_post"]
    assert (
        setup.client.post(
            f"{unknown_path}/{unmatched['statement_line_id']}/post",
            headers=reviewer,
            json={"evidence_sha256": unmatched["evidence_sha256"]},
        ).status_code
        == 409
    )

    with Session(pg_engine) as session:
        posting = session.scalars(select(FinanceProviderPayoutCostPosting)).one()
        cost_journal_id = posting.journal_batch_id
        assert posting.payout_intent_id == payout_id
        assert str(posting.journal_batch_id) == first_receipt["journal_batch_id"]
        assert session.execute(
            select(
                FinanceAccount.code, FinanceJournalEntry.direction, FinanceJournalEntry.amount_minor
            )
            .join(FinanceJournalEntry, FinanceJournalEntry.account_id == FinanceAccount.id)
            .where(FinanceJournalEntry.journal_batch_id == posting.journal_batch_id)
            .order_by(FinanceAccount.code)
        ).all() == [
            ("finance.mpesa.b2c_clearing", "credit", 333),
            ("finance.mpesa.b2c_provider_cost", "debit", 333),
        ]
        wallet = session.get_one(FinanceWalletBalance, wallet_id)
        assert (wallet.posted_minor, wallet.held_minor) == (98_000, 0)
        payout_batch = session.scalars(
            select(FinanceJournalBatch).where(
                FinanceJournalBatch.source_type == "finance.withdrawal"
            )
        ).one()
        assert (
            session.scalar(
                select(FinanceJournalEntry.amount_minor)
                .join(FinanceAccount)
                .where(
                    FinanceJournalEntry.journal_batch_id == payout_batch.id,
                    FinanceAccount.code == "finance.withdrawal.fee_income",
                )
            )
            == 2_000
        )
        audit = session.get_one(AuditRecord, posting.audit_record_id)
        assert audit.details == {
            "amount_minor": 333,
            "terms_sha256": f"sha256:{body['evidence_sha256']}",
        }
        audit_id = audit.id
        system_accounts = {
            code: account_id
            for code, account_id in session.execute(
                select(FinanceAccount.code, FinanceAccount.id).where(
                    FinanceAccount.code.in_(
                        ("finance.mpesa.b2c_provider_cost", "finance.mpesa.b2c_clearing")
                    )
                )
            ).all()
        }
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.event_type == "finance.provider_payout_cost.posted")
            )
            == 1
        )

    with pytest.raises(DBAPIError, match="append-only"):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("DELETE FROM uvse_finance_provider_payout_cost_posting"))

    with pytest.raises(DBAPIError, match="provider payout cost journal requires an exact posting"):
        with Session(pg_engine) as session, session.begin():
            post_journal(
                session,
                source_type="finance.provider_payout_cost",
                source_id=uuid4(),
                audit_record_id=audit_id,
                lines=(
                    JournalLine(system_accounts["finance.mpesa.b2c_provider_cost"], "debit", 333),
                    JournalLine(system_accounts["finance.mpesa.b2c_clearing"], "credit", 333),
                ),
            )

    with pytest.raises(DBAPIError, match="provider payout cost journal requires an exact posting"):
        with Session(pg_engine) as session, session.begin():
            session.add_all(
                [
                    FinanceJournalEntry(
                        journal_batch_id=cost_journal_id,
                        line_number=3,
                        account_id=system_accounts["finance.mpesa.b2c_provider_cost"],
                        direction="debit",
                        amount_minor=100,
                        currency="KES",
                    ),
                    FinanceJournalEntry(
                        journal_batch_id=cost_journal_id,
                        line_number=4,
                        account_id=system_accounts["finance.mpesa.b2c_clearing"],
                        direction="credit",
                        amount_minor=100,
                        currency="KES",
                    ),
                ]
            )

    with pytest.raises(
        DBAPIError, match="provider payout cost expense account requires its dedicated journal"
    ):
        with Session(pg_engine) as session, session.begin():
            post_journal(
                session,
                source_type="finance.test.other_expense",
                source_id=uuid4(),
                audit_record_id=audit_id,
                lines=(
                    JournalLine(system_accounts["finance.mpesa.b2c_provider_cost"], "debit", 333),
                    JournalLine(system_accounts["finance.mpesa.b2c_clearing"], "credit", 333),
                ),
            )

    with pytest.raises(RuntimeError, match="Provider payout cost evidence must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0166_collective_residual_refund")

    with Session(pg_engine) as session, session.begin():
        importer = (
            session.scalars(
                select(AuditRecord).where(
                    AuditRecord.action == "finance.provider_statement.imported",
                    AuditRecord.resource_id == UUID(cost_path.split("/")[-2]),
                )
            )
            .one()
            .actor_id
        )
        reviewer_session = session.scalars(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(
                    reviewer["Authorization"].removeprefix("Bearer ").encode()
                ).hexdigest()
            )
        ).one()
        grant_id = reviewer_session.platform_grant_id
        assert grant_id is not None and importer is not None
        linked_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(linked_person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(person_id=linked_person.id, identity_id=importer),
                IdentityPersonBinding(
                    person_id=linked_person.id, identity_id=reviewer_session.user_id
                ),
            ]
        )
    assert setup.client.post(path, headers=reviewer, json=body).status_code == 403

    with Session(pg_engine) as session, session.begin():
        grant = session.get_one(PlatformGrant, grant_id)
        now = session.scalar(select(func.clock_timestamp()))
        grant.status = "revoked"
        grant.revoked_at = now
    assert setup.client.get(cost_path, headers=reviewer).status_code == 403


def _reviewable_cost(setup: Setup, engine: Engine) -> tuple[dict[str, str], str, dict[str, str]]:
    _add_recent_totp_proof(engine, setup.admin_headers)
    reviewer = _second_operator(engine)
    _add_recent_totp_proof(engine, reviewer)
    path = _import(setup, _statement("synthetic-provider-payout-cost"))
    assert dispatch_provider_statement_reconciliation_jobs(engine) == 1
    listed = setup.client.get(path, headers=reviewer)
    assert listed.status_code == 200
    [cost] = listed.json()
    assert cost["state"] == "pending_review" and cost["can_post"]
    return (
        reviewer,
        f"{path}/{cost['statement_line_id']}/post",
        {"evidence_sha256": cost["evidence_sha256"]},
    )


@pytest.mark.postgres
@pytest.mark.usefixtures("configured_sandbox_payout")
def test_provider_payout_cost_requires_exact_original_journal_after_reconciliation(
    setup: Setup, pg_engine: Engine
) -> None:
    _, wallet_id, request_id, _ = _settled_payout(setup, pg_engine)
    reviewer, review_path, body = _reviewable_cost(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        journal_id = session.get_one(FinanceRequest, request_id).journal_batch_id
        assert journal_id is not None
        accounts = [
            ensure_account(
                session,
                code=f"finance.test.additional_{number}",
                name=f"Test cash {number}",
                normal_side="debit",
                account_type="asset",
            )
            for number in (1, 2)
        ]
        session.add_all(
            [
                FinanceJournalEntry(
                    journal_batch_id=journal_id,
                    line_number=4,
                    account_id=accounts[0],
                    direction="debit",
                    amount_minor=100,
                    currency="KES",
                ),
                FinanceJournalEntry(
                    journal_batch_id=journal_id,
                    line_number=5,
                    account_id=accounts[1],
                    direction="credit",
                    amount_minor=100,
                    currency="KES",
                ),
            ]
        )
    rejected = setup.client.post(review_path, headers=reviewer, json=body)
    assert rejected.status_code == 409
    assert (
        rejected.json()["error"]["code"] == "finance_provider_payout_cost_original_journal_mismatch"
    )
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceProviderPayoutCostPosting)) == 0
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 98_000


def _settle_reversal(
    setup: Setup, engine: Engine, request_id: UUID, member_headers: dict[str, str]
) -> UUID:
    requested = setup.client.post(
        f"/api/v1/client/finance/withdrawals/{request_id}/reversal",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert requested.status_code == 201
    reversal_id = UUID(requested.json()["reversal_id"])
    assert (
        dispatch_next_reversal(sessionmaker(engine), _AcceptedProvider(), setup.crypto)
        == reversal_id
    )
    with Session(engine) as session, session.begin():
        intent = session.get_one(FinancePayoutReversalIntent, reversal_id)
        record_reversal_callback(
            session,
            protector=setup.crypto,
            token_digest=intent.callback_token_digest,
            body_digest="2" * 64,
            result=ReversalCallbackResult(
                0,
                0,
                "cost-test-reversal-originator",
                "cost-test-reversal-conversation",
                _REVERSAL_RECEIPT,
                _RECEIPT,
                100_000,
            ),
            timed_out=False,
            request_id=uuid4(),
        )
        assert intent.state == "settled" and intent.journal_batch_id is not None
        return intent.journal_batch_id


@pytest.mark.postgres
@pytest.mark.usefixtures("configured_sandbox_payout")
@pytest.mark.parametrize("reversal_first", [True, False], ids=["reversal-first", "cost-first"])
def test_provider_actual_charge_survives_full_customer_reversal_in_either_order(
    setup: Setup, pg_engine: Engine, reversal_first: bool
) -> None:
    payout_id, wallet_id, request_id, member_headers = _settled_payout(setup, pg_engine)
    reviewer, review_path, body = _reviewable_cost(setup, pg_engine)
    reversal_journal = (
        _settle_reversal(setup, pg_engine, request_id, member_headers) if reversal_first else None
    )
    posted = setup.client.post(review_path, headers=reviewer, json=body)
    assert posted.status_code == 200
    if reversal_journal is None:
        reversal_journal = _settle_reversal(setup, pg_engine, request_id, member_headers)
    bad_statement = setup.client.post(
        _STATEMENTS,
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json=_statement(
            "synthetic-reversal-with-a-disallowed-cost", _REVERSAL_RECEIPT, reversal=True
        ),
    )
    assert bad_statement.status_code == 422
    with Session(pg_engine) as session:
        posting = session.get_one(FinanceProviderPayoutCostPosting, payout_id)
        assert str(posting.journal_batch_id) == posted.json()["journal_batch_id"]
        assert posting.journal_batch_id != reversal_journal
        wallet = session.get_one(FinanceWalletBalance, wallet_id)
        assert (wallet.posted_minor, wallet.held_minor) == (200_000, 0)
        assert session.execute(
            select(
                FinanceJournalBatch.source_type,
                FinanceJournalEntry.direction,
                FinanceJournalEntry.amount_minor,
            )
            .join(
                FinanceJournalEntry, FinanceJournalEntry.journal_batch_id == FinanceJournalBatch.id
            )
            .join(FinanceAccount, FinanceAccount.id == FinanceJournalEntry.account_id)
            .where(FinanceAccount.code == "finance.mpesa.b2c_provider_cost")
        ).all() == [("finance.provider_payout_cost", "debit", 333)]


@pytest.mark.postgres
def test_empty_provider_payout_cost_migration_can_downgrade_and_reupgrade(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0166_collective_residual_refund")
        table = text("SELECT to_regclass('uvse_finance_provider_payout_cost_posting')")
        assert connection.scalar(table) is None
        command.upgrade(config, "head")
        assert connection.scalar(table) is not None
