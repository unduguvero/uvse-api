"""Sponsor budget funding uses held general-wallet value and exact independent approval."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import _wait_for_workers
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK
from uvse_api.api.journeys.finance_grow_matching_budget_expiry import expire_matching_budget_funding
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceDebitLimitPolicy
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudget,
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
def test_sponsor_budget_posts_only_after_independent_general_wallet_approval(
    setup: Setup, pg_engine: Engine
) -> None:
    requester, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    unrelated, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    for headers in (requester, reviewer, unrelated):
        _add_recent_totp_proof(pg_engine, headers)
    with Session(pg_engine) as session, session.begin():
        version = session.execute(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        ).scalar_one()
        sponsor = SqlOrganizationAuthority(session).scope(setup.foundation_id)
        assert sponsor is not None
        wallet = ensure_organization_wallet(session, scope=sponsor)
        wallet_id = wallet.id
        cash = ensure_account(
            session,
            code="test:grow:matching:cash",
            name="Synthetic sponsor cash",
            account_type="asset",
            normal_side="debit",
        )
        seed = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.sponsor_wallet",
            resource_type="finance_wallet",
            resource_id=wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.grow.matching.sponsor_wallet",
            source_id=uuid4(),
            audit_record_id=seed.id,
            lines=(
                JournalLine(cash, "debit", 1000),
                JournalLine(wallet.ledger_account_id, "credit", 1000),
            ),
        )
    url = f"/api/v1/admin/grow/programs/{program_id}/versions/{version}/matching-budget"
    assert setup.client.put(url, headers=unrelated, json={"ceiling_minor": 1000}).status_code == 403
    opened = setup.client.put(url, headers=requester, json={"ceiling_minor": 1000})
    assert opened.status_code == 200, opened.text
    initial = opened.json()
    assert initial["funded_minor"] == "0"
    assert initial["reserved_funding_minor"] == "0"
    funding = {"terms_sha256": initial["terms_sha256"], "amount_minor": 600}
    key = {**requester, "Idempotency-Key": token_urlsafe(24)}
    prepared = setup.client.post(f"{url}/funding", headers=key, json=funding)
    assert prepared.status_code == 201, prepared.text
    request = prepared.json()
    assert request["state"] == "pending"
    assert request["journal_batch_id"] is None
    assert request["approvals_required"] == 1
    assert setup.client.post(f"{url}/funding", headers=key, json=funding).json() == request
    with Session(pg_engine) as session:
        held = session.get_one(FinanceWalletBalance, wallet_id)
        assert (held.posted_minor, held.held_minor) == (1000, 600)
        assert session.scalar(select(func.count()).select_from(GrowMatchingBudgetPosting)) == 0
    over_budget = setup.client.post(
        f"{url}/funding",
        headers={**requester, "Idempotency-Key": token_urlsafe(24)},
        json={**funding, "amount_minor": 401},
    )
    assert over_budget.status_code == 409, over_budget.text
    action = f"{url}/funding/{request['intent_id']}/decision"
    approve = {"request_sha256": request["request_sha256"], "decision": "approved"}
    assert setup.client.put(action, headers=requester, json=approve).status_code == 403
    assert setup.client.put(action, headers=unrelated, json=approve).status_code == 403
    with Session(pg_engine) as blocker, blocker.begin():
        intent = blocker.get_one(GrowMatchingBudgetIntent, UUID(request["intent_id"]))
        blocker.get_one(Identity, intent.requester_id, with_for_update=True)
        busy = setup.client.put(action, headers=reviewer, json=approve)
        assert busy.status_code == 409, busy.text
        assert busy.json()["error"]["code"] == "grow_matching_authority_busy"
        assert busy.headers["retry-after"] == "1"
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        policy_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.debit_limit",
            resource_type="finance_debit_limit_policy",
            request_id=uuid4(),
            outcome="success",
        )
        debit_policy = FinanceDebitLimitPolicy(
            version=1,
            time_zone="Africa/Nairobi",
            member_transaction_minor=1_000,
            member_daily_minor=1_000,
            member_monthly_minor=1_000,
            organization_transaction_minor=1_000,
            organization_daily_minor=1_000,
            organization_monthly_minor=1_000,
            created_audit_id=policy_audit.id,
            published_audit_id=policy_audit.id,
            created_at=now,
            published_at=now,
        )
        session.add(debit_policy)
        session.flush()
        debit_policy_id = debit_policy.id
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            lock_wallet_debit_admission(blocker, wallet_id)
            decision = executor.submit(setup.client.put, action, headers=reviewer, json=approve)
            _wait_for_workers(blocker, count=1, fragment="pg_advisory_xact_lock")
            assert (
                blocker.scalar(select(func.pg_try_advisory_xact_lock(_FINANCE_POLICY_LOCK))) is True
            )
        posted = decision.result(timeout=10)
    assert posted.status_code == 200, posted.text
    result = posted.json()
    assert result["state"] == "funded"
    assert result["approvals_recorded"] == 1
    assert result["journal_batch_id"] is not None
    assert setup.client.put(action, headers=reviewer, json=approve).json() == result
    assert (
        setup.client.get(f"{url}/funding/{request['intent_id']}", headers=reviewer).json() == result
    )
    assert (
        setup.client.put(url, headers=requester, json={"ceiling_minor": 1000}).json()[
            "funded_minor"
        ]
        == "600"
    )
    with Session(pg_engine) as session:
        budget = session.get_one(GrowMatchingBudget, UUID(initial["budget_id"]))
        source = session.get_one(FinanceWallet, wallet_id)
        held = session.get_one(FinanceWalletBalance, wallet_id)
        settlement = session.get_one(GrowMatchingBudgetPosting, UUID(request["intent_id"]))
        audit = session.get_one(AuditRecord, settlement.audit_id)
        assert audit.details["debit_limit_policy_id"] == str(debit_policy_id)
        assert (held.posted_minor, held.held_minor) == (400, 0)
        assert set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == UUID(result["journal_batch_id"]))
            )
        ) == {(source.ledger_account_id, "debit", 600), (budget.ledger_account_id, "credit", 600)}

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        current_version = session.execute(
            select(func.max(FinanceApprovalPolicy.version)).where(
                FinanceApprovalPolicy.policy_key == "finance.organization.source_approval"
            )
        ).scalar_one()
        assert current_version is not None
        policy_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.short_ttl",
            resource_type="finance_approval_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceApprovalPolicy(
                policy_key="finance.organization.source_approval",
                version=current_version + 1,
                approval_ttl_seconds=4,
                state="published",
                created_at=now,
                published_at=now,
                effective_at=now,
                created_audit_record_id=policy_audit.id,
                published_audit_record_id=policy_audit.id,
            )
        )
    waiting = setup.client.post(
        f"{url}/funding",
        headers={**requester, "Idempotency-Key": token_urlsafe(24)},
        json={**funding, "amount_minor": 300},
    )
    assert waiting.status_code == 201, waiting.text
    waiting_case = waiting.json()
    second_requester, second_program = _published_grow_program(
        setup, pg_engine, mode="open", capacity=None
    )
    _add_recent_totp_proof(pg_engine, second_requester)
    with Session(pg_engine) as session:
        second_version = session.scalars(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(second_program)
            )
        ).one()
    second_url = (
        f"/api/v1/admin/grow/programs/{second_program}/versions/{second_version}/matching-budget"
    )
    second_budget = setup.client.put(
        second_url, headers=second_requester, json={"ceiling_minor": 100}
    )
    assert second_budget.status_code == 200, second_budget.text
    second_waiting = setup.client.post(
        f"{second_url}/funding",
        headers={**second_requester, "Idempotency-Key": token_urlsafe(24)},
        json={"terms_sha256": second_budget.json()["terms_sha256"], "amount_minor": 100},
    )
    assert second_waiting.status_code == 201, second_waiting.text
    second_case = second_waiting.json()
    ordered = sorted(
        (
            (UUID(initial["budget_id"]), f"{url}/funding/{waiting_case['intent_id']}"),
            (
                UUID(second_budget.json()["budget_id"]),
                f"{second_url}/funding/{second_case['intent_id']}",
            ),
        )
    )
    deadline = monotonic() + 12
    latest_due = max(
        datetime.fromisoformat(item["expires_at"]) for item in (waiting_case, second_case)
    )
    with Session(pg_engine) as observer:
        while observer.execute(select(func.clock_timestamp())).scalar_one() < latest_due:
            assert monotonic() < deadline
            sleep(0.1)
    with Session(pg_engine) as blocker, blocker.begin():
        blocker.get_one(GrowMatchingBudget, ordered[0][0], with_for_update=True)
        assert expire_matching_budget_funding(pg_engine, environment="test", limit=1) == 1
        assert setup.client.get(ordered[1][1], headers=reviewer).json()["state"] == "expired"
    assert setup.client.get(ordered[0][1], headers=reviewer).json()["state"] == "pending"
    assert expire_matching_budget_funding(pg_engine, environment="test", limit=1) == 1
    assert expire_matching_budget_funding(pg_engine, environment="test") == 0
    after = setup.client.get(f"{url}/funding/{waiting_case['intent_id']}", headers=reviewer)
    assert after.status_code == 200, after.text
    assert after.json()["state"] == "expired"
    read_budget = setup.client.get(url, headers=reviewer)
    assert read_budget.json()["reserved_funding_minor"] == "0"
    assert read_budget.json()["funded_minor"] == "600"
    with Session(pg_engine) as session:
        final_balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (final_balance.posted_minor, final_balance.held_minor) == (400, 0)
