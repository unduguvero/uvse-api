"""Deposit callback races and safe recovery on owned disposable schemas."""

import base64
import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step, migration_config
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, func, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from alembic import command
from uvse_api.api.journeys import application, finance_deposits, transport
from uvse_api.core.config import Settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    LegalDocumentType,
    get_legal_policy,
)
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
from uvse_api.domains.finance.requests.models import (
    FinanceDepositCallbackReceipt,
    FinanceDepositIntent,
    FinanceProviderEvent,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import StkDepositAcceptance, StkDepositInstruction
from uvse_api.main import create_app


@dataclass
class DepositSetup:
    client: TestClient
    engine: Engine
    token: str
    crypto: ProofProtector
    member_id: UUID
    wallet_id: UUID


class RecordingDepositProvider:
    provider_key = "mpesa_daraja_stk"

    def __init__(self) -> None:
        self.attempts: list[StkDepositInstruction] = []

    def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance:
        self.attempts.append(instruction)
        return StkDepositAcceptance("merchant-recorded-stk", "checkout-recorded-stk")


@pytest.fixture
def deposit_setup(pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[DepositSetup]:
    encryption = base64.urlsafe_b64encode(os.urandom(32)).decode()
    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(encryption),
        proof_integrity_key=SecretStr("i" * 64),
        daraja_sandbox_enabled=True,
        daraja_stk_enabled=True,
        daraja_maximum_amount_minor=10_000,
        daraja_stk_shortcode="174379",
        daraja_stk_passkey=SecretStr("test-passkey"),
        daraja_consumer_key=SecretStr("test-consumer"),
        daraja_consumer_secret=SecretStr("test-secret"),
        daraja_callback_base_url="https://api.example.test",
    )
    monkeypatch.setattr(transport, "get_engine", lambda: pg_engine)
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    monkeypatch.setattr(finance_deposits, "get_settings", lambda: settings)
    monkeypatch.setattr(finance_deposits, "get_engine", lambda: pg_engine)
    crypto = ProofProtector(encryption, "i" * 64)
    token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        parent: Organization | None = None
        organizations: dict[str, Organization] = {}
        for kind in ("foundation", "branch", "cbo", "group"):
            organization = Organization(
                kind=kind,
                name=f"Test {kind}",
                parent_id=parent.id if parent is not None else None,
                parent_kind=parent.kind if parent is not None else None,
            )
            session.add(organization)
            session.flush()
            organizations[kind] = organization
            parent = organization

        member = Identity(
            email="deposit-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=organizations["cbo"].id,
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        wallet = ensure_personal_wallet(session, identity_id=member.id)
        wallet_id, member_id = wallet.id, member.id
        for document_type in LegalDocumentType:
            publish_document(
                session,
                document_type=document_type,
                version="deposit-test-1",
                title=f"TEST {document_type}",
                content=f"TEST ONLY — {document_type}.",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        legal = get_legal_policy(session)
        legal.record_consents(
            member.id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in legal.current_documents()
            ),
            uuid4(),
        )

    with TestClient(create_app()) as client:
        yield DepositSetup(client, pg_engine, token, crypto, member_id, wallet_id)


@pytest.mark.parametrize(
    (
        "callback_merchant_id",
        "callback_checkout_id",
        "result_code",
        "callback_metadata",
        "acceptance_merchant_id",
        "acceptance_checkout_id",
        "expected_state",
        "expected_posted_minor",
        "expected_receipt",
    ),
    [
        (
            "merchant-early-1",
            "checkout-early-1",
            0,
            [
                {"Name": "Amount", "Value": 10},
                {"Name": "MpesaReceiptNumber", "Value": "EARLY123XYZ"},
            ],
            "merchant-early-1",
            "checkout-early-1",
            "settled",
            1_000,
            "EARLY123XYZ",
        ),
        (
            "merchant-unmatched",
            "checkout-early-1",
            0,
            [
                {"Name": "Amount", "Value": 10},
                {"Name": "MpesaReceiptNumber", "Value": "EARLY123XYZ"},
            ],
            "merchant-early-1",
            "checkout-early-1",
            "needs_reconciliation",
            0,
            None,
        ),
        (
            "merchant-early-1",
            "checkout-early-1",
            1032,
            None,
            "merchant-early-1",
            "checkout-early-1",
            "failed",
            0,
            None,
        ),
    ],
)
def test_stk_callback_before_provider_acceptance_is_applied_once(
    deposit_setup: DepositSetup,
    monkeypatch: pytest.MonkeyPatch,
    callback_merchant_id: str,
    callback_checkout_id: str,
    result_code: int,
    callback_metadata: list[dict[str, object]] | None,
    acceptance_merchant_id: str,
    acceptance_checkout_id: str,
    expected_state: str,
    expected_posted_minor: int,
    expected_receipt: str | None,
) -> None:
    callback_path: str | None = None
    callback_body = {
        "Body": {
            "stkCallback": {
                "MerchantRequestID": callback_merchant_id,
                "CheckoutRequestID": callback_checkout_id,
                "ResultCode": result_code,
            }
        }
    }
    if callback_metadata is not None:
        callback_body["Body"]["stkCallback"]["CallbackMetadata"] = {"Item": callback_metadata}

    class EarlyCallbackProvider:
        provider_key = "mpesa_daraja_stk"

        def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance:
            nonlocal callback_path
            callback_path = (
                f"/api/v1/integrations/payments/mpesa/stk/callback/{instruction.callback_token}"
            )
            callback_response = deposit_setup.client.post(callback_path, json=callback_body)
            assert callback_response.status_code == 200
            return StkDepositAcceptance(acceptance_merchant_id, acceptance_checkout_id)

    monkeypatch.setattr(
        finance_deposits,
        "configured_daraja_stk_provider",
        lambda _settings: EarlyCallbackProvider(),
    )
    created = deposit_setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={
            "Authorization": f"Bearer {deposit_setup.token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )

    assert created.status_code == 202, created.text
    assert callback_path is not None
    deposit_id = UUID(created.json()["deposit_id"])
    with Session(deposit_setup.engine) as session:
        intent = session.get(FinanceDepositIntent, deposit_id)
        balance = session.get(FinanceWalletBalance, deposit_setup.wallet_id)
        assert intent is not None and intent.state == expected_state
        assert intent.provider_receipt_id == expected_receipt
        assert balance is not None and balance.posted_minor == expected_posted_minor
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceProviderEvent)
                .where(FinanceProviderEvent.deposit_intent_id == deposit_id)
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceDepositCallbackReceipt)
                .where(FinanceDepositCallbackReceipt.deposit_intent_id == deposit_id)
            )
            == 1
        )

    duplicate = deposit_setup.client.post(callback_path, json=callback_body)
    assert duplicate.status_code == 200
    with Session(deposit_setup.engine) as session:
        balance = session.get(FinanceWalletBalance, deposit_setup.wallet_id)
        assert balance is not None and balance.posted_minor == expected_posted_minor


def test_recovery_dispatches_ready_deposits_once_and_holds_stale_dispatches(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    class RecoveryProvider:
        provider_key = "mpesa_daraja_stk"

        def __init__(self) -> None:
            self.calls = 0

        def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance:
            self.calls += 1
            return StkDepositAcceptance(
                f"merchant-recovery-{self.calls}", f"checkout-recovery-{self.calls}"
            )

    provider = RecoveryProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    dispatch = finance_deposits.dispatch_stk_deposit
    monkeypatch.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: None)
    member_headers = {
        "Authorization": f"Bearer {deposit_setup.token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    first = deposit_setup.client.post(
        "/api/v1/client/finance/deposits",
        headers=member_headers,
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )
    assert first.status_code == 202, first.text
    stale = deposit_setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "2000", "payer_phone": "+254712345678"},
    )
    assert stale.status_code == 202, stale.text
    first_id, stale_id = UUID(first.json()["deposit_id"]), UUID(stale.json()["deposit_id"])
    with Session(deposit_setup.engine) as session, session.begin():
        session.execute(
            update(FinanceDepositIntent)
            .where(FinanceDepositIntent.id == stale_id)
            .values(
                state="dispatching",
                dispatch_attempts=1,
                dispatch_started_at=datetime.now(UTC) - timedelta(minutes=6),
            )
        )
    monkeypatch.setattr(finance_deposits, "dispatch_stk_deposit", dispatch)
    sessions = sessionmaker(deposit_setup.engine, expire_on_commit=False)

    dispatched = finance_deposits.dispatch_ready_stk_deposits(
        sessions, provider, deposit_setup.crypto, limit=10
    )
    dispatched_again = finance_deposits.dispatch_ready_stk_deposits(
        sessions, provider, deposit_setup.crypto, limit=10
    )
    held = finance_deposits.recover_stale_stk_deposits(
        sessions,
        deposit_setup.crypto,
        stale_after=timedelta(minutes=5),
        limit=10,
    )

    assert dispatched == 1
    assert dispatched_again == 0
    assert held == 1
    assert provider.calls == 1
    with Session(deposit_setup.engine) as session:
        first_row = session.get(FinanceDepositIntent, first_id)
        stale_row = session.get(FinanceDepositIntent, stale_id)
        assert first_row is not None and first_row.state == "processing"
        assert stale_row is not None and stale_row.state == "needs_reconciliation"
        assert stale_row.failure_code == "provider_dispatch_stale"
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(
                    AuditRecord.action == "finance.deposit.reconciliation_required",
                    AuditRecord.resource_id == stale_id,
                )
            )
            == 1
        )


def test_closed_wallet_denies_new_stk_without_rewriting_past_provider_attempts(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[StkDepositInstruction] = []

    class RecordingProvider:
        provider_key = "mpesa_daraja_stk"

        def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance:
            attempts.append(instruction)
            return StkDepositAcceptance("merchant-closed-wallet", "checkout-closed-wallet")

    provider = RecordingProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    endpoint = "/api/v1/client/finance/deposits"
    authorization = {"Authorization": f"Bearer {deposit_setup.token}"}
    submitted_headers = {**authorization, "Idempotency-Key": token_urlsafe(24)}
    ready_headers = {**authorization, "Idempotency-Key": token_urlsafe(24)}
    body = {"amount_minor": "1000", "payer_phone": "+254712345678"}

    with Session(deposit_setup.engine) as session, session.begin():
        session.get_one(FinanceWallet, deposit_setup.wallet_id).state = "frozen"

    submitted = deposit_setup.client.post(endpoint, headers=submitted_headers, json=body)
    assert submitted.status_code == 202, submitted.text
    assert submitted.json()["state"] == "processing"
    assert len(attempts) == 1
    with monkeypatch.context() as deferred:
        deferred.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: False)
        ready = deposit_setup.client.post(endpoint, headers=ready_headers, json=body)
    assert ready.status_code == 202, ready.text
    assert ready.json()["state"] == "ready"
    submitted_id = UUID(submitted.json()["deposit_id"])
    ready_id = UUID(ready.json()["deposit_id"])

    with Session(deposit_setup.engine) as session, session.begin():
        session.get_one(FinanceWallet, deposit_setup.wallet_id).state = "closed"
    fresh = deposit_setup.client.post(
        endpoint, headers={**authorization, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert fresh.status_code == 409, fresh.text
    assert fresh.json()["error"]["code"] == "finance_wallet_unavailable"
    submitted_replay = deposit_setup.client.post(endpoint, headers=submitted_headers, json=body)
    assert submitted_replay.status_code == 202, submitted_replay.text
    assert submitted_replay.json() == submitted.json()

    sessions = sessionmaker(deposit_setup.engine, expire_on_commit=False)
    for _ in range(2):
        assert (
            finance_deposits.dispatch_ready_stk_deposits(sessions, provider, deposit_setup.crypto)
            == 0
        )
    ready_replay = deposit_setup.client.post(endpoint, headers=ready_headers, json=body)
    assert ready_replay.status_code == 202, ready_replay.text
    assert ready_replay.json()["deposit_id"] == str(ready_id)
    assert ready_replay.json()["state"] == "failed"
    assert len(attempts) == 1

    callback = deposit_setup.client.post(
        f"/api/v1/integrations/payments/mpesa/stk/callback/{attempts[0].callback_token}",
        json={
            "Body": {
                "stkCallback": {
                    "MerchantRequestID": "merchant-closed-wallet",
                    "CheckoutRequestID": "checkout-closed-wallet",
                    "ResultCode": 1032,
                }
            }
        },
    )
    assert callback.status_code == 200, callback.text
    with Session(deposit_setup.engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceDepositIntent)) == 2
        queued = session.get_one(FinanceDepositIntent, ready_id)
        assert queued.state == "failed" and queued.failure_code == "wallet_closed_before_dispatch"
        assert queued.dispatch_attempts == 0 and queued.dispatch_started_at is None
        assert queued.journal_batch_id is None
        prior = session.get_one(FinanceDepositIntent, submitted_id)
        assert prior.state == "failed" and prior.failure_code == "provider_declined"
        assert prior.dispatch_attempts == 1 and prior.dispatch_started_at is not None
        assert prior.journal_batch_id is None
        terminal = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.deposit.failed", AuditRecord.resource_id == ready_id
            )
        ).all()
        assert len(terminal) == 1
        assert terminal[0].details == {
            "state": "failed",
            "reason_code": "wallet_closed_before_dispatch",
        }


@pytest.mark.parametrize("close_owner", [False, True])
def test_late_acceptance_after_stale_hold_applies_persisted_callback_once(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch, close_owner: bool
) -> None:
    class ProviderNotCalled:
        provider_key = "mpesa_daraja_stk"

        def initiate_deposit(self, _instruction: StkDepositInstruction) -> StkDepositAcceptance:
            raise AssertionError("a stale dispatch must not be submitted again")

    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: ProviderNotCalled()
    )
    monkeypatch.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: None)
    created = deposit_setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={
            "Authorization": f"Bearer {deposit_setup.token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )
    assert created.status_code == 202, created.text
    deposit_id = UUID(created.json()["deposit_id"])
    with Session(deposit_setup.engine) as session, session.begin():
        intent = session.get(FinanceDepositIntent, deposit_id)
        assert intent is not None
        callback_token = deposit_setup.crypto.open(
            intent.callback_token_ciphertext, f"finance.deposit.callback:{intent.id}"
        )
        intent.state = "dispatching"
        intent.dispatch_attempts = 1
        intent.dispatch_started_at = datetime.now(UTC) - timedelta(minutes=6)

    callback_path = f"/api/v1/integrations/payments/mpesa/stk/callback/{callback_token}"
    callback = deposit_setup.client.post(
        callback_path,
        json={
            "Body": {
                "stkCallback": {
                    "MerchantRequestID": "merchant-late-1",
                    "CheckoutRequestID": "checkout-late-1",
                    "ResultCode": 0,
                    "CallbackMetadata": {
                        "Item": [
                            {"Name": "Amount", "Value": 10},
                            {"Name": "MpesaReceiptNumber", "Value": "LATE123XYZ"},
                        ]
                    },
                }
            }
        },
    )
    assert callback.status_code == 200

    if close_owner:
        with Session(deposit_setup.engine) as session, session.begin():
            session.get_one(Identity, deposit_setup.member_id).status = "closed"

    sessions = sessionmaker(deposit_setup.engine, expire_on_commit=False)
    held = finance_deposits.recover_stale_stk_deposits(
        sessions,
        deposit_setup.crypto,
        stale_after=timedelta(minutes=5),
        limit=10,
    )
    finance_deposits._transition_after_dispatch(
        sessions,
        deposit_setup.crypto,
        deposit_id=deposit_id,
        acceptance=StkDepositAcceptance("merchant-late-1", "checkout-late-1"),
        error=None,
    )

    assert held == 1
    with Session(deposit_setup.engine) as session:
        intent = session.get(FinanceDepositIntent, deposit_id)
        balance = session.get(FinanceWalletBalance, deposit_setup.wallet_id)
        assert intent is not None and intent.state == "settled"
        assert intent.dispatch_attempts == 1
        assert balance is not None and balance.posted_minor == 1_000
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceProviderEvent)
                .where(FinanceProviderEvent.deposit_intent_id == deposit_id)
            )
            == 1
        )


@pytest.mark.parametrize("replay", [False, True])
def test_stk_creation_rechecks_owner_after_authentication(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch, replay: bool
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    endpoint = "/api/v1/client/finance/deposits"
    headers = {
        "Authorization": f"Bearer {deposit_setup.token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    body = {"amount_minor": "1000", "payer_phone": "+254712345678"}
    submitted = deposit_setup.client.post(endpoint, headers=headers, json=body)
    assert submitted.status_code == 202 and submitted.json()["state"] == "processing"

    resolve_actor = application.Workflow.actor

    def close_after_authentication(
        workflow: application.Workflow, audience: Audience, *, business: bool = False
    ) -> AuthenticatedActor:
        actor = resolve_actor(workflow, audience, business=business)
        assert actor.user_id == deposit_setup.member_id
        with Session(deposit_setup.engine) as session, session.begin():
            session.get_one(Identity, actor.user_id).status = "closed"
        return actor

    with monkeypatch.context() as closing:
        closing.setattr(application.Workflow, "actor", close_after_authentication)
        result = deposit_setup.client.post(
            endpoint,
            headers=headers if replay else {**headers, "Idempotency-Key": token_urlsafe(24)},
            json=body,
        )
    if replay:
        assert result.status_code == 202
        assert result.json() == submitted.json()
    else:
        assert result.status_code == 409
        assert result.json()["error"]["code"] == "finance_wallet_unavailable"
        assert "Retry-After" not in result.headers

    denied = deposit_setup.client.post(endpoint, headers=headers, json=body)
    assert denied.status_code == 401
    assert len(provider.attempts) == 1
    with Session(deposit_setup.engine) as session:
        assert session.get_one(FinanceWallet, deposit_setup.wallet_id).state == "active"
        assert session.scalar(select(func.count()).select_from(FinanceDepositIntent)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(IdempotencyRecord)
                .where(IdempotencyRecord.operation == "finance.deposit.create")
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.deposit.requested")
            )
            == 1
        )


def test_stk_creation_contention_is_retryable_with_the_same_key(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    endpoint = "/api/v1/client/finance/deposits"
    headers = {
        "Authorization": f"Bearer {deposit_setup.token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    body = {"amount_minor": "1000", "payer_phone": "+254712345678"}
    with Session(deposit_setup.engine) as closer, closer.begin():
        closer.get_one(Identity, deposit_setup.member_id, with_for_update=True)
        busy = deposit_setup.client.post(endpoint, headers=headers, json=body)
        assert busy.status_code == 409
        assert busy.json()["error"]["code"] == "finance_wallet_unavailable"
        assert busy.headers["Retry-After"] == "1"
        assert provider.attempts == []

    retried = deposit_setup.client.post(endpoint, headers=headers, json=body)
    assert retried.status_code == 202 and retried.json()["state"] == "processing"
    assert len(provider.attempts) == 1


@pytest.mark.parametrize("locked_resource", ["wallet", "identity"])
def test_stk_dispatch_defers_on_wallet_or_owner_contention(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch, locked_resource: str
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    with monkeypatch.context() as deferred:
        deferred.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: False)
        created = deposit_setup.client.post(
            "/api/v1/client/finance/deposits",
            headers={
                "Authorization": f"Bearer {deposit_setup.token}",
                "Idempotency-Key": token_urlsafe(24),
            },
            json={"amount_minor": "1000", "payer_phone": "+254712345678"},
        )
    assert created.status_code == 202 and created.json()["state"] == "ready"
    deposit_id = UUID(created.json()["deposit_id"])

    with (
        Session(deposit_setup.engine) as closer,
        closer.begin(),
        deposit_setup.engine.connect() as dispatcher,
    ):
        if locked_resource == "wallet":
            closer.get_one(FinanceWallet, deposit_setup.wallet_id, with_for_update=True)
        else:
            closer.get_one(Identity, deposit_setup.member_id, with_for_update=True)
        dispatcher.exec_driver_sql("SET statement_timeout TO '3s'")
        dispatcher.commit()
        sessions = sessionmaker(dispatcher)
        assert (
            finance_deposits.dispatch_ready_stk_deposits(sessions, provider, deposit_setup.crypto)
            == 0
        )
        assert provider.attempts == []
        with sessions() as session:
            row = session.get_one(FinanceDepositIntent, deposit_id)
            assert row.state == "ready"
            assert row.dispatch_attempts == 0 and row.dispatch_started_at is None
            assert row.failure_code is None and row.revision == 1

    sessions = sessionmaker(deposit_setup.engine)
    assert (
        finance_deposits.dispatch_ready_stk_deposits(sessions, provider, deposit_setup.crypto) == 1
    )
    assert len(provider.attempts) == 1


def test_closed_owner_terminalizes_only_unclaimed_stk_and_preserves_original_wallet_settlement(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    endpoint = "/api/v1/client/finance/deposits"
    headers = {"Authorization": f"Bearer {deposit_setup.token}"}
    body = {"amount_minor": "1000", "payer_phone": "+254712345678"}
    submitted = deposit_setup.client.post(
        endpoint, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert submitted.status_code == 202 and submitted.json()["state"] == "processing"
    with monkeypatch.context() as deferred:
        deferred.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: False)
        ready = deposit_setup.client.post(
            endpoint, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
        )
    assert ready.status_code == 202 and ready.json()["state"] == "ready"
    submitted_id = UUID(submitted.json()["deposit_id"])
    ready_id = UUID(ready.json()["deposit_id"])

    with Session(deposit_setup.engine) as session, session.begin():
        session.get_one(Identity, deposit_setup.member_id).status = "closed"

    callback_path = (
        f"/api/v1/integrations/payments/mpesa/stk/callback/{provider.attempts[0].callback_token}"
    )
    callback = {
        "Body": {
            "stkCallback": {
                "MerchantRequestID": "merchant-recorded-stk",
                "CheckoutRequestID": "checkout-recorded-stk",
                "ResultCode": 0,
                "CallbackMetadata": {
                    "Item": [
                        {"Name": "Amount", "Value": 10},
                        {"Name": "MpesaReceiptNumber", "Value": "CLOSED123STK"},
                    ]
                },
            }
        }
    }
    sessions = sessionmaker(deposit_setup.engine)
    for _ in range(2):
        assert (
            finance_deposits.dispatch_ready_stk_deposits(sessions, provider, deposit_setup.crypto)
            == 0
        )
    assert len(provider.attempts) == 1
    for _ in range(2):
        assert deposit_setup.client.post(callback_path, json=callback).status_code == 200

    with Session(deposit_setup.engine) as session:
        queued = session.get_one(FinanceDepositIntent, ready_id)
        assert queued.state == "failed" and queued.failure_code == "member_closed_before_dispatch"
        assert queued.dispatch_attempts == 0 and queued.dispatch_started_at is None
        assert queued.merchant_request_id is None and queued.checkout_request_id is None
        assert queued.provider_receipt_id is None and queued.settled_audit_id is None
        assert queued.journal_batch_id is None and queued.settled_at is None
        terminal = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.deposit.failed", AuditRecord.resource_id == ready_id
            )
        ).one()
        assert terminal.outcome == "failure"
        assert terminal.details == {
            "state": "failed",
            "reason_code": "member_closed_before_dispatch",
        }
        prior = session.get_one(FinanceDepositIntent, submitted_id)
        assert prior.state == "settled" and prior.dispatch_attempts == 1
        assert prior.provider_receipt_id == "CLOSED123STK" and prior.journal_batch_id is not None
        assert session.get_one(FinanceWallet, deposit_setup.wallet_id).state == "active"
        balance = session.get_one(FinanceWalletBalance, deposit_setup.wallet_id)
        assert balance.posted_minor == 1_000
        entries = session.execute(
            select(FinanceJournalEntry.direction, FinanceJournalEntry.amount_minor).where(
                FinanceJournalEntry.journal_batch_id == prior.journal_batch_id
            )
        ).all()
        assert sorted(entries) == [("credit", 1_000), ("debit", 1_000)]
        assert session.scalar(select(func.count()).select_from(FinanceProviderEvent)) == 1


def test_stk_preserves_contradictory_ready_evidence_without_blocking_later_work(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    with monkeypatch.context() as deferred:
        deferred.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: False)
        ready_ids: list[UUID] = []
        for _ in range(2):
            result = deposit_setup.client.post(
                "/api/v1/client/finance/deposits",
                headers={
                    "Authorization": f"Bearer {deposit_setup.token}",
                    "Idempotency-Key": token_urlsafe(24),
                },
                json={"amount_minor": "1000", "payer_phone": "+254712345678"},
            )
            assert result.status_code == 202 and result.json()["state"] == "ready"
            ready_ids.append(UUID(result.json()["deposit_id"]))
    evidenced_id, eligible_id = ready_ids
    with Session(deposit_setup.engine) as session:
        evidenced = session.get_one(FinanceDepositIntent, evidenced_id)
        assert evidenced.created_at < session.get_one(FinanceDepositIntent, eligible_id).created_at
        callback_token = deposit_setup.crypto.open(
            evidenced.callback_token_ciphertext, f"finance.deposit.callback:{evidenced_id}"
        )
    callback = deposit_setup.client.post(
        f"/api/v1/integrations/payments/mpesa/stk/callback/{callback_token}",
        json={
            "Body": {
                "stkCallback": {
                    "MerchantRequestID": "merchant-contradictory-stk",
                    "CheckoutRequestID": "checkout-contradictory-stk",
                    "ResultCode": 1032,
                }
            }
        },
    )
    assert callback.status_code == 200

    sessions = sessionmaker(deposit_setup.engine)
    assert (
        finance_deposits.dispatch_ready_stk_deposits(
            sessions, provider, deposit_setup.crypto, limit=1
        )
        == 1
    )
    assert len(provider.attempts) == 1 and provider.attempts[0].deposit_id == str(eligible_id)
    assert not finance_deposits.dispatch_stk_deposit(
        sessions, provider, deposit_setup.crypto, deposit_id=evidenced_id
    )

    with Session(deposit_setup.engine) as session, session.begin():
        session.get_one(Identity, deposit_setup.member_id).status = "closed"
        session.get_one(FinanceWallet, deposit_setup.wallet_id).state = "closed"
    assert not finance_deposits.dispatch_stk_deposit(
        sessions, provider, deposit_setup.crypto, deposit_id=evidenced_id
    )

    with Session(deposit_setup.engine) as session:
        row = session.get_one(FinanceDepositIntent, evidenced_id)
        assert row.state == "ready" and row.dispatch_attempts == 0 and row.revision == 1
        assert row.failure_code is None and row.dispatch_started_at is None
        assert row.journal_batch_id is None
        receipt = session.scalars(
            select(FinanceDepositCallbackReceipt).where(
                FinanceDepositCallbackReceipt.deposit_intent_id == evidenced_id
            )
        ).one()
        assert receipt.result_code == 1032
        assert len(provider.attempts) == 1


def test_stk_owner_closure_migration_preserves_zero_attempt_history(
    deposit_setup: DepositSetup, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = RecordingDepositProvider()
    monkeypatch.setattr(
        finance_deposits, "configured_daraja_stk_provider", lambda _settings: provider
    )
    monkeypatch.setattr(finance_deposits, "dispatch_stk_deposit", lambda *_args, **_kwargs: False)
    response = deposit_setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={
            "Authorization": f"Bearer {deposit_setup.token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )
    assert response.status_code == 202
    deposit_id = UUID(response.json()["deposit_id"])
    where_intent = update(FinanceDepositIntent).where(FinanceDepositIntent.id == deposit_id)
    with Session(deposit_setup.engine) as session, session.begin():
        for invalid_values in (
            {"state": "ready"},
            {"failure_code": None},
            {"dispatch_attempts": 1, "dispatch_started_at": datetime.now(UTC)},
            {"merchant_request_id": "not-a-zero-attempt"},
            {"checkout_request_id": "not-a-zero-attempt"},
            {"provider_receipt_id": "not-a-zero-attempt"},
        ):
            values: dict[str, object] = {
                "state": "failed",
                "failure_code": "member_closed_before_dispatch",
                **invalid_values,
            }
            with pytest.raises(IntegrityError) as rejected, session.begin_nested():
                session.execute(where_intent.values(**values))
            diagnostic = getattr(rejected.value.orig, "diag", None)
            assert getattr(diagnostic, "constraint_name", None) == (
                "ck_uvse_finance_deposit_intent_dispatch_state"
            )
        session.execute(
            where_intent.values(state="failed", failure_code="wallet_closed_before_dispatch")
        )

    config = migration_config()
    with deposit_setup.engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0176_closed_membership_admission")
        command.upgrade(config, "head")
        command.check(config)

    with Session(deposit_setup.engine) as session, session.begin():
        row = session.get_one(FinanceDepositIntent, deposit_id)
        assert row.failure_code == "wallet_closed_before_dispatch" and row.dispatch_attempts == 0
        row.failure_code = "member_closed_before_dispatch"

    with (
        pytest.raises(DBAPIError, match="Never-dispatched STK history for closed members"),
        deposit_setup.engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0177_stk_closed_owner")
