"""Approved Group and CBO installments settle once from exact dedicated funds."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from hmac import digest
from uuid import UUID, uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from conftest import migrate, migration_config
from fastapi.testclient import TestClient
from httpx2 import Response
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_installments import (
    _admin,
    _approve_business_plan,
    _body,
    _decision,
    _propose,
    _request_path,
    _review_body,
    _uploaded_body,
)
from test_finance_collective_goal_plans import Case, _case, _key, _proposal, _wait_for_workers
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import (
    finance_collective_goal_installments,
    finance_collective_goal_plans,
    finance_collective_goal_settlements,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    COLLECTIVE_INSTALLMENT_JOURNAL,
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent

_PIN = "123456"


@dataclass(frozen=True, slots=True)
class FundedGoal:
    case: Case
    cycle_id: UUID
    participation_id: UUID
    payer_wallet_id: UUID
    beneficiary_wallet_id: UUID


def _funded_goal(
    setup: Setup,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    *,
    kind: str,
) -> FundedGoal:
    case = _case(setup, engine, monkeypatch, kind=kind, email_domain="example.com")
    proposer, payer_id, _ = case.proposer
    _, beneficiary_id, beneficiary_membership_id = case.beneficiary
    with Session(engine) as session, session.begin():
        pin_material = b"uvse.wallet-pin.v1\0" + payer_id.bytes + b"\0" + _PIN.encode()
        pin_hash = digest(b"p" * 64, pin_material, "sha256").hex()
        session.add(
            WalletPin(
                user_id=payer_id,
                password_hash=hash_password(pin_hash),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        payer_wallet = _fund_synthetic_personal_wallet(
            session, identity_id=payer_id, amount_minor=100_000
        )
        beneficiary_wallet = _fund_synthetic_personal_wallet(
            session, identity_id=beneficiary_id, amount_minor=100
        )
    body = {
        "scope_organization_id": str(case.organization_id),
        "program_type": "organization_goal",
        "title": "Exact installment beneficiary",
        "target_minor": "100000",
        "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        "beneficiary_identity_id": str(beneficiary_id),
        "beneficiary_membership_id": str(beneficiary_membership_id),
    }
    path = "/api/v1/client/grow/contribution-programs"
    denied = setup.client.post(
        path,
        headers=_key(proposer),
        json={**body, "beneficiary_identity_id": str(case.outsider[1])},
    )
    assert denied.status_code == 409, denied.text
    denied = setup.client.post(
        path,
        headers=_key(proposer),
        json={
            **body,
            "beneficiary_identity_id": str(case.outsider[1]),
            "beneficiary_membership_id": str(case.outsider[2]),
        },
    )
    assert denied.status_code == 409, denied.text
    proposed = setup.client.post(path, headers=_key(proposer), json=body)
    assert proposed.status_code == 201, proposed.text
    goal_id = UUID(proposed.json()["program_id"])
    approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{goal_id}/approve",
        headers=_key(case.reviewer),
    )
    assert approved.status_code == 200, approved.text
    data = approved.json()
    funded = FundedGoal(
        replace(case, goal_id=goal_id),
        UUID(data["cycle_id"]),
        UUID(data["participation_id"]),
        payer_wallet,
        beneficiary_wallet,
    )
    _fund(setup, funded, 50_000)
    return funded


def _fund(setup: Setup, funded: FundedGoal, amount: int) -> None:
    payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/payments",
        headers=_key(funded.case.proposer[0]),
        json={
            "participation_id": str(funded.participation_id),
            "amount_minor": str(amount),
            "wallet_pin": _PIN,
        },
    )
    assert payment.status_code == 201, payment.text


def _installment(
    setup: Setup, funded: FundedGoal, plan: dict[str, object], amount: int
) -> tuple[str, dict[str, object], str, dict[str, object]]:
    path = _request_path(funded.case, plan)
    request = setup.client.post(
        path,
        headers=_key(funded.case.proposer[0]),
        json=_uploaded_body(setup, path, funded.case.proposer[0], plan, amount),
    )
    assert request.status_code == 201, request.text
    receipt: dict[str, object] = request.json()
    decision = _decision(path, receipt)
    return (
        decision.replace("/decision", "/settlement"),
        {
            "expected_version": 2,
            "terms_digest": receipt["terms_digest"],
            "cycle_id": str(funded.cycle_id),
        },
        decision,
        _review_body(receipt),
    )


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_exact_approved_installments_settle_once_and_reconcile(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind=kind)
    case = funded.case
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    _add_recent_totp_proof(pg_engine, case.reviewer)
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    paths = [_installment(setup, funded, plan, 30_000) for _ in range(2)]
    first_path, first_body, _, _ = paths[0]
    before_approval = setup.client.post(first_path, headers=_key(case.reviewer), json=first_body)
    assert before_approval.status_code == 409, before_approval.text
    assert (
        before_approval.json()["error"]["code"]
        == "finance_collective_installment_approval_required"
    )
    for _, _, decision, review in paths:
        approved = setup.client.post(decision, headers=_key(case.reviewer), json=review)
        assert approved.status_code == 200, approved.text

    denied = setup.client.post(first_path, headers=_key(case.wrong_reviewer), json=first_body)
    assert denied.status_code == 404, denied.text
    unbound, _ = kyc_reviewer(
        pg_engine,
        role="group_leader" if kind == "group" else "cbo_admin",
        organization_id=case.organization_id,
        kind=kind,
    )
    _add_recent_totp_proof(pg_engine, unbound)
    denied = setup.client.post(first_path, headers=_key(unbound), json=first_body)
    assert denied.status_code == 403 and denied.json()["error"]["code"] == (
        "finance_collective_installment_execution_authority_required"
    )
    stale = setup.client.post(
        first_path, headers=_key(case.reviewer), json={**first_body, "terms_digest": "0" * 64}
    )
    assert stale.status_code == 409
    stale_cycle = setup.client.post(
        first_path, headers=_key(case.reviewer), json={**first_body, "cycle_id": str(uuid4())}
    )
    assert stale_cycle.status_code == 409

    keys = [_key(case.reviewer), _key(case.reviewer)]
    with (
        ThreadPoolExecutor(max_workers=2) as executor,
        closing(TestClient(setup.client.app, client=("198.51.100.22", 50000))) as peer,
    ):
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                text(
                    "SELECT id FROM uvse_finance_contribution_program WHERE id = :goal FOR UPDATE"
                ),
                {"goal": case.goal_id},
            )
            futures = [
                executor.submit(client.post, path, headers=key, json=body)
                for client, key, (path, body, _, _) in zip(
                    (setup.client, peer), keys, paths, strict=True
                )
            ]
            _wait_for_workers(blocker, count=2)
        results = [future.result(timeout=10) for future in futures]
    assert sorted(result.status_code for result in results) == [200, 409], [r.text for r in results]
    assert next(result for result in results if result.status_code == 409).json()["error"][
        "code"
    ] == ("finance_collective_installment_insufficient_custody")

    # Funding a later installment leaves its approved amount and recipient unchanged.
    _fund(setup, funded, 20_000)
    for key, (path, body, _, _) in zip(keys, paths, strict=True):
        result = setup.client.post(path, headers=key, json=body)
        assert result.status_code == 200, result.text
        assert result.json()["state"] == "posted"
        assert setup.client.post(path, headers=key, json=body).json() == result.json()
        assert (
            setup.client.post(path, headers=_key(case.reviewer), json=body).json() == result.json()
        )
        conflict = setup.client.post(path, headers=key, json={**body, "cycle_id": str(uuid4())})
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"
    queue = setup.client.get(_admin(_request_path(case, plan)), headers=case.reviewer)
    assert queue.status_code == 200, queue.text
    assert queue.json()["settled_minor"] == "60000"
    assert all(item["journal_batch_id"] and item["settled_at"] for item in queue.json()["items"])
    reconciled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{funded.cycle_id}/reconcile",
        params={"organization_id": str(case.organization_id)},
        headers=_key(case.reviewer),
    )
    assert reconciled.status_code == 200, reconciled.text
    assert reconciled.json()["ledger_balance_minor"] == "10000"

    refund = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{funded.cycle_id}/refunds",
        headers=_key(case.reviewer),
    )
    assert refund.status_code == 409, refund.text
    assert refund.json()["error"]["code"] == "finance_collective_goal_residual_settlement_required"
    with Session(pg_engine) as session, session.begin():
        cycle = session.get_one(ContributionCycle, funded.cycle_id)
        escrow = session.get_one(ContributionEscrowAccount, cycle.escrow_account_id)
        wallet = session.get_one(FinanceWallet, funded.beneficiary_wallet_id)
        assert session.get_one(FinanceWalletBalance, wallet.id).posted_minor == 60_100
        assert session.get_one(FinanceWalletBalance, funded.payer_wallet_id).posted_minor == 30_000
        assert cycle.collected_minor == 70_000
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=cycle.id, authority=SqlOrganizationAuthority(session)
            )
            == 10_000
        )
        assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
        receipts = list(session.scalars(select(CollectiveGoalInstallmentSettlement)))
        assert len(receipts) == 2
        for posted in receipts:
            batch = session.get_one(FinanceJournalBatch, posted.journal_batch_id)
            assert (batch.audit_record_id, batch.source_type) == (
                posted.audit_record_id,
                COLLECTIVE_INSTALLMENT_JOURNAL,
            )
            entries = {
                (entry.account_id, entry.direction, entry.amount_minor)
                for entry in session.scalars(
                    select(FinanceJournalEntry).where(
                        FinanceJournalEntry.journal_batch_id == batch.id
                    )
                )
            }
            assert entries == {
                (escrow.ledger_account_id, "debit", 30_000),
                (wallet.ledger_account_id, "credit", 30_000),
            }
            audit = session.get_one(AuditRecord, posted.audit_record_id)
            assert audit.scope_id == case.organization_id and audit.details["state"] == "posted"
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(OutboxEvent)
                    .where(OutboxEvent.audit_record_id == audit.id)
                )
                == 1
            )


def _approve(
    setup: Setup, engine: Engine, funded: FundedGoal, *, amount: int = 30_000
) -> tuple[str, dict[str, object]]:
    case = funded.case
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    _add_recent_totp_proof(engine, case.reviewer)
    path, body, decision, review = _installment(setup, funded, plan, amount)
    approved = setup.client.post(decision, headers=_key(case.reviewer), json=review)
    assert approved.status_code == 200, approved.text
    return path, body


@pytest.mark.postgres
def test_migrated_opaque_installments_keep_receipts_without_new_approvals_or_postings(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    case = funded.case
    _add_recent_totp_proof(pg_engine, case.reviewer)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0161_member_exit_review")

    with monkeypatch.context() as legacy:
        legacy.setattr(
            finance_collective_goal_plans, "require_uploaded_evidence", lambda *args, **kwargs: None
        )
        for route in (
            finance_collective_goal_plans,
            finance_collective_goal_installments,
            finance_collective_goal_settlements,
        ):
            legacy.setattr(route, "require_plan_evidence", lambda *_: None)
        legacy.setattr(
            finance_collective_goal_installments, "require_installment_evidence", lambda *_: None
        )
        legacy.setattr(
            finance_collective_goal_settlements, "require_installment_evidence", lambda *_: None
        )
        proposed = setup.client.post(
            case.path,
            headers=_key(case.proposer[0]),
            json=_proposal(
                setup,
                case,
                evidence=[{"reference_id": str(uuid4()), "sha256": "a" * 64}],
            ),
        )
        assert proposed.status_code == 201, proposed.text
        plan = proposed.json()
        _approve_business_plan(setup, case, plan)
        path = _request_path(case, plan)
        original_keys = [_key(case.proposer[0]) for _ in range(3)]
        requests = [_body(plan, 5000) for _ in original_keys]
        receipts = []
        for key, body in zip(original_keys, requests, strict=True):
            receipt = setup.client.post(path, headers=key, json=body)
            assert receipt.status_code == 201, receipt.text
            receipts.append(receipt.json())
        posted, unposted, pending = receipts
        approval_keys = [_key(case.reviewer), _key(case.reviewer)]
        for key, receipt in zip(approval_keys, receipts[:2], strict=True):
            decision = setup.client.post(
                _decision(path, receipt), headers=key, json=_review_body(receipt)
            )
            assert decision.status_code == 200, decision.text

        def settlement(receipt: dict[str, object]) -> tuple[str, dict[str, object]]:
            return _decision(path, receipt).replace("/decision", "/settlement"), {
                "expected_version": 2,
                "terms_digest": receipt["terms_digest"],
                "cycle_id": str(funded.cycle_id),
            }

        posted_path, posted_body = settlement(posted)
        settlement_key = _key(case.reviewer)
        completed = setup.client.post(posted_path, headers=settlement_key, json=posted_body)
        assert completed.status_code == 200, completed.text

    migrate(pg_engine)
    historical = setup.client.get(f"{path}/{posted['installment_id']}", headers=case.proposer[0])
    assert historical.status_code == 200
    assert historical.json()["evidence_reference_id"] == requests[0]["evidence_reference_id"]
    replay = setup.client.post(path, headers=original_keys[0], json=requests[0])
    assert replay.status_code == 201 and replay.json() == posted
    approved_replay = setup.client.post(
        _decision(path, unposted),
        headers=approval_keys[1],
        json=_review_body(unposted),
    )
    assert approved_replay.status_code == 200
    for key in (settlement_key, _key(case.reviewer)):
        replayed = setup.client.post(posted_path, headers=key, json=posted_body)
        assert replayed.status_code == 200 and replayed.json() == completed.json()

    unposted_path, unposted_body = settlement(unposted)
    for blocked in (
        setup.client.post(path, headers=_key(case.proposer[0]), json=_body(plan, 1000)),
        setup.client.post(
            _decision(path, pending), headers=_key(case.reviewer), json=_review_body(pending)
        ),
        setup.client.post(unposted_path, headers=_key(case.reviewer), json=unposted_body),
    ):
        assert blocked.status_code == 404, blocked.text
        assert blocked.json()["error"]["code"] == "finance_collective_evidence_unavailable"
    declined = setup.client.post(
        _decision(path, pending),
        headers=_key(case.reviewer),
        json=_review_body(pending, action="decline"),
    )
    assert declined.status_code == 200 and declined.json()["state"] == "declined"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(CollectiveGoalInstallmentSettlement))
            == 1
        )
        assert (
            session.get_one(FinanceWalletBalance, funded.beneficiary_wallet_id).posted_minor == 5100
        )


@pytest.mark.postgres
def test_pending_payer_refund_wins_and_destination_and_session_are_revalidated(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    path, body = _approve(setup, pg_engine, funded)
    reviewer = funded.case.reviewer
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, funded.beneficiary_wallet_id)
        wallet.state = "frozen"
    frozen = setup.client.post(path, headers=_key(reviewer), json=body)
    assert frozen.status_code == 409 and frozen.json()["error"]["code"] == (
        "finance_collective_installment_beneficiary_wallet_required"
    )
    with Session(pg_engine) as session, session.begin():
        session.get_one(FinanceWallet, funded.beneficiary_wallet_id).state = "active"
    with (
        ThreadPoolExecutor(max_workers=2) as executor,
        closing(TestClient(setup.client.app, client=("198.51.100.22", 50001))) as peer,
    ):
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                text(
                    "SELECT id FROM uvse_finance_contribution_program WHERE id = :goal FOR UPDATE"
                ),
                {"goal": funded.case.goal_id},
            )
            first = executor.submit(
                setup.client.post,
                f"/api/v1/admin/grow/contribution-cycles/{funded.cycle_id}/refunds",
                headers=_key(reviewer),
            )
            _wait_for_workers(blocker, count=1)
            second = executor.submit(peer.post, path, headers=_key(reviewer), json=body)
            _wait_for_workers(blocker, count=2)
        refund, held = first.result(timeout=10), second.result(timeout=10)
    assert refund.status_code == 200, refund.text
    assert held.status_code == 409 and held.json()["error"]["code"] == (
        "finance_collective_installment_cycle_unavailable"
    )
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.count()).select_from(CollectiveGoalInstallmentSettlement))
            == 0
        )
        admin_session = session.scalars(
            select(IdentitySession).where(
                IdentitySession.assignment_id.is_not(None), IdentitySession.revoked_at.is_(None)
            )
        ).all()
        for row in admin_session:
            row.revoked_at = datetime.now(UTC)
    assert setup.client.post(path, headers=_key(reviewer), json=body).status_code == 401


def _forged_installment(engine: Engine, funded: FundedGoal) -> None:
    with Session(engine) as session, session.begin():
        cycle = session.get_one(ContributionCycle, funded.cycle_id)
        escrow = session.get_one(ContributionEscrowAccount, cycle.escrow_account_id)
        wallet = session.get_one(FinanceWallet, funded.beneficiary_wallet_id)
        synthetic = uuid4()
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.collective_installment.posted",
            resource_type="finance_collective_installment",
            resource_id=synthetic,
            request_id=uuid4(),
            scope_id=funded.case.organization_id,
            outcome="success",
        )
        post_journal(
            session,
            source_type=COLLECTIVE_INSTALLMENT_JOURNAL,
            source_id=synthetic,
            audit_record_id=audit.id,
            lines=(
                JournalLine(escrow.ledger_account_id, "debit", 1),
                JournalLine(wallet.ledger_account_id, "credit", 1),
            ),
        )


@pytest.mark.postgres
def test_typed_debit_rejected_without_0129_or_exact_settlement(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    with pytest.raises(DBAPIError, match="requires an exact approved settlement"):
        _forged_installment(pg_engine, funded)
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0129_collective_installment_post")
    assert revision is not None and isinstance(revision.down_revision, str)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0123_collective_goal_custody")
        original_custody_guard = connection.scalar(
            text(
                "SELECT pg_get_functiondef('uvse_collective_custody_journal_guard()'::regprocedure)"
            )
        )
        assert isinstance(original_custody_guard, str)
        assert COLLECTIVE_INSTALLMENT_JOURNAL not in original_custody_guard
    try:
        with pytest.raises(DBAPIError, match="Unsupported collective custody journal"):
            _forged_installment(pg_engine, funded)
    finally:
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, revision.down_revision)
            assert (
                connection.scalar(
                    text(
                        "SELECT to_regprocedure('uvse_require_collective_installment_journal(uuid)')"
                    )
                )
                is None
            )
            command.upgrade(config, "head")
            assert (
                connection.scalar(
                    text(
                        "SELECT pg_get_functiondef('uvse_collective_custody_journal_guard()'::regprocedure)"
                    )
                )
                == original_custody_guard
            )
    with pytest.raises(DBAPIError, match="requires an exact approved settlement"):
        _forged_installment(pg_engine, funded)
    with Session(pg_engine) as session, session.begin():
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=funded.cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 50_000
        )
        assert (
            session.get_one(FinanceWalletBalance, funded.beneficiary_wallet_id).posted_minor == 100
        )
    path, body = _approve(setup, pg_engine, funded)
    settled = setup.client.post(path, headers=_key(funded.case.reviewer), json=body)
    assert settled.status_code == 200, settled.text
    with Session(pg_engine) as session, session.begin():
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=funded.cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 20_000
        )


@pytest.mark.postgres
def test_settlement_rejects_an_unrelated_active_kes_beneficiary_liability(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    path, body = _approve(setup, pg_engine, funded)
    headers = _key(funded.case.reviewer)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, funded.beneficiary_wallet_id)
        canonical_account = wallet.ledger_account_id
        unrelated_account = ensure_account(
            session,
            code="finance:test:unrelated-installment-liability",
            name="Unrelated KES liability",
            account_type="liability",
            normal_side="credit",
        )
        wallet.ledger_account_id = unrelated_account
    rejected = setup.client.post(path, headers=headers, json=body)
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == (
        "finance_collective_installment_beneficiary_wallet_required"
    )

    # Exercise the independent database proof with an otherwise exact real
    # approval, journal, and receipt while admitting the bad fixture in the service.
    def unverified_wallet(
        session: Session, beneficiary_id: UUID | None, custody_ledger_id: UUID
    ) -> FinanceWallet:
        wallet = session.get_one(FinanceWallet, funded.beneficiary_wallet_id)
        assert (
            wallet.identity_id == beneficiary_id and wallet.ledger_account_id != custody_ledger_id
        )
        return wallet

    with monkeypatch.context() as patch:
        patch.setattr(finance_collective_goal_settlements, "_beneficiary_wallet", unverified_wallet)
        blocked = setup.client.post(path, headers=headers, json=body)
    assert blocked.status_code == 503, blocked.text
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(CollectiveGoalInstallmentSettlement.installment_id)) is None
        assert (
            session.scalar(
                select(FinanceJournalBatch.id).where(
                    FinanceJournalBatch.source_type == COLLECTIVE_INSTALLMENT_JOURNAL
                )
            )
            is None
        )
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=funded.cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 50_000
        )
        assert (
            session.get_one(FinanceWalletBalance, funded.beneficiary_wallet_id).posted_minor == 100
        )
        session.get_one(
            FinanceWallet, funded.beneficiary_wallet_id
        ).ledger_account_id = canonical_account
    accepted = setup.client.post(path, headers=headers, json=body)
    assert accepted.status_code == 200, accepted.text


@pytest.mark.postgres
def test_settlement_and_refund_evidence_cannot_be_forged_or_removed(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    path, body = _approve(setup, pg_engine, funded)
    result: Response = setup.client.post(path, headers=_key(funded.case.reviewer), json=body)
    assert result.status_code == 200, result.text
    with Session(pg_engine) as session, session.begin():
        receipt = session.scalars(select(CollectiveGoalInstallmentSettlement)).one()
        with pytest.raises(DBAPIError, match="requires exact immutable journal evidence"):
            with session.begin_nested():
                session.add(
                    FinanceJournalEntry(
                        journal_batch_id=receipt.journal_batch_id,
                        line_number=3,
                        account_id=receipt.beneficiary_ledger_account_id,
                        direction="credit",
                        amount_minor=1,
                        currency="KES",
                    )
                )
                session.flush()
                session.execute(
                    text("SET CONSTRAINTS collective_installment_entry_proof IMMEDIATE")
                )
    with (
        pytest.raises(DBAPIError, match="case-specific settlement"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        payment = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == funded.cycle_id
            )
        ).one()
        session.add(
            ContributionRefund(
                payment_allocation_id=payment.id,
                destination_wallet_id=payment.source_wallet_id,
                amount_minor=payment.amount_minor,
                state="pending_approval",
            )
        )
        session.flush()

    # A pending refund from an ordinary wallet-funded goal cannot be moved onto
    # an already disbursed collective contribution by changing its source row.
    personal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers=_key(funded.case.proposer[0]),
        json={
            "program_type": "personal_goal",
            "scope_organization_id": str(funded.case.organization_id),
            "title": "Unrelated personal goal",
            "target_minor": "10000",
            "due_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
        },
    )
    assert personal.status_code == 201, personal.text
    goal = personal.json()["program_id"]
    approved_personal = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{goal}/approve",
        headers=_key(funded.case.reviewer),
    )
    assert approved_personal.status_code == 200, approved_personal.text
    generic = replace(
        funded,
        cycle_id=UUID(approved_personal.json()["cycle_id"]),
        participation_id=UUID(approved_personal.json()["participation_id"]),
    )
    payer_headers, payer_id, _ = funded.case.proposer
    _prepare_synthetic_goal_payment(pg_engine, payer_headers, payer_id)
    _fund(setup, generic, 1000)
    with Session(pg_engine) as session, session.begin():
        generic_payment = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == generic.cycle_id
            )
        ).one()
        pending = ContributionRefund(
            payment_allocation_id=generic_payment.id,
            destination_wallet_id=generic_payment.source_wallet_id,
            amount_minor=generic_payment.amount_minor,
            state="pending_approval",
        )
        session.add(pending)
        session.flush()
        pending_id = pending.id
    with (
        pytest.raises(DBAPIError, match="case-specific settlement"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        collective = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == funded.cycle_id
            )
        ).one()
        pending = session.get_one(ContributionRefund, pending_id)
        pending.payment_allocation_id = collective.id
        session.flush()
    with (
        pytest.raises(DBAPIError, match="settlement is immutable"),
        pg_engine.begin() as connection,
    ):
        connection.execute(text("DELETE FROM uvse_finance_collective_installment_settlement"))
    with (
        pytest.raises(RuntimeError, match="settlement history must be retained"),
        pg_engine.begin() as connection,
        Operations.context(MigrationContext.configure(connection)),
    ):
        settlement_revision = ScriptDirectory.from_config(migration_config()).get_revision(
            "0129_collective_installment_post"
        )
        assert settlement_revision is not None
        settlement_revision.module.downgrade()
