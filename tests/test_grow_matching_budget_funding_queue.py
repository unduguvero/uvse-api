"""Sponsor funding intent discovery exposes only scoped review metadata."""

from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceApprovalTier
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
def test_sponsor_funding_queue_is_private_bounded_and_computes_live_decision_eligibility(
    setup: Setup, pg_engine: Engine
) -> None:
    requester, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    first_reviewer, first_reviewer_assignment = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    second_reviewer, second_reviewer_assignment = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    unrelated, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    for headers in (requester, first_reviewer, second_reviewer, unrelated):
        _add_recent_totp_proof(pg_engine, headers)
    assert first_reviewer_assignment is not None and second_reviewer_assignment is not None
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(
                    identity_id=session.get_one(AdminAssignment, first_reviewer_assignment).user_id,
                    person_id=person.id,
                ),
                IdentityPersonBinding(
                    identity_id=session.get_one(
                        AdminAssignment, second_reviewer_assignment
                    ).user_id,
                    person_id=person.id,
                ),
            ]
        )

    with Session(pg_engine) as session, session.begin():
        version_id = session.scalar(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        )
        sponsor = SqlOrganizationAuthority(session).scope(setup.foundation_id)
        assert version_id is not None and sponsor is not None
        wallet = ensure_organization_wallet(session, scope=sponsor)
        wallet_id = wallet.id
        cash = ensure_account(
            session,
            code="test:grow:matching:queue_cash",
            name="Synthetic matching budget cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.queue_wallet",
            resource_type="finance_wallet",
            resource_id=wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.grow.matching.queue_wallet",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 1500),
                JournalLine(wallet.ledger_account_id, "credit", 1500),
            ),
        )

        policy_key = "finance.organization.source_approval"
        current_version = session.scalar(
            select(func.max(FinanceApprovalPolicy.version)).where(
                FinanceApprovalPolicy.policy_key == policy_key
            )
        )
        policy_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.queue_approval_policy",
            resource_type="finance_approval_policy",
            request_id=uuid4(),
            outcome="success",
        )
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        policy = FinanceApprovalPolicy(
            policy_key=policy_key,
            version=(current_version or 0) + 1,
            approval_ttl_seconds=3600,
            state="draft",
            created_audit_record_id=policy_audit.id,
            created_at=now,
        )
        session.add(policy)
        session.flush()
        session.add(
            FinanceApprovalTier(
                policy_id=policy.id,
                minimum_amount_minor=100,
                additional_approvals=1,
            )
        )
        session.flush()
        policy.state = "published"
        policy.published_audit_record_id = policy_audit.id
        policy.published_at = now
        policy.effective_at = now

    url = f"/api/v1/admin/grow/programs/{program_id}/versions/{version_id}/matching-budget"
    opened = setup.client.put(url, headers=requester, json={"ceiling_minor": 1200})
    assert opened.status_code == 200, opened.text
    budget = opened.json()
    intents: list[dict[str, object]] = []
    for amount in (200, 300, 400):
        response = setup.client.post(
            f"{url}/funding",
            headers={**requester, "Idempotency-Key": token_urlsafe(24)},
            json={"terms_sha256": budget["terms_sha256"], "amount_minor": amount},
        )
        assert response.status_code == 201, response.text
        assert response.json()["approvals_required"] == 2
        intents.append(response.json())

    first, declined, untouched = intents
    decision_url = f"{url}/funding/{first['intent_id']}/decision"
    approved_once = setup.client.put(
        decision_url,
        headers=first_reviewer,
        json={"request_sha256": first["request_sha256"], "decision": "approved"},
    )
    assert approved_once.status_code == 200, approved_once.text
    assert approved_once.json()["state"] == "pending"
    assert approved_once.json()["approvals_recorded"] == 1
    decline = setup.client.put(
        f"{url}/funding/{declined['intent_id']}/decision",
        headers=first_reviewer,
        json={"request_sha256": declined["request_sha256"], "decision": "declined"},
    )
    assert decline.status_code == 200, decline.text
    assert decline.json()["state"] == "declined"

    queue_url = f"{url}/funding"
    before: tuple[int, int, int, int] | None
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        before = (
            balance.posted_minor,
            balance.held_minor,
            session.scalar(select(func.count()).select_from(GrowMatchingBudgetPosting)) or 0,
            session.scalar(select(func.count()).select_from(FinanceJournalEntry)) or 0,
        )

    first_page = setup.client.get(queue_url, headers=first_reviewer, params={"limit": 2})
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["cache-control"] == "no-store"
    assert len(first_page.json()["items"]) == 2
    cursor = first_page.json()["next_after"]
    assert cursor is not None
    second_page = setup.client.get(
        queue_url, headers=first_reviewer, params={"limit": 2, "after": cursor}
    )
    assert second_page.status_code == 200, second_page.text
    assert second_page.headers["cache-control"] == "no-store"
    assert second_page.json()["next_after"] is None
    items = first_page.json()["items"] + second_page.json()["items"]
    by_id = {item["intent_id"]: item for item in items}
    assert set(by_id) == {str(intent["intent_id"]) for intent in intents}
    assert all(
        set(item)
        == {
            "intent_id",
            "request_sha256",
            "amount_minor",
            "state",
            "approvals_required",
            "approvals_recorded",
            "expires_at",
            "journal_batch_id",
            "can_decide",
        }
        for item in items
    )
    assert by_id[first["intent_id"]]["state"] == "pending"
    assert by_id[first["intent_id"]]["approvals_recorded"] == 1
    assert by_id[first["intent_id"]]["can_decide"] is False
    assert by_id[declined["intent_id"]]["state"] == "declined"
    assert by_id[declined["intent_id"]]["can_decide"] is False
    assert by_id[untouched["intent_id"]]["state"] == "pending"
    assert by_id[untouched["intent_id"]]["can_decide"] is True

    second_reviewer_queue = setup.client.get(queue_url, headers=second_reviewer)
    assert second_reviewer_queue.status_code == 200, second_reviewer_queue.text
    second_reviewer_items = {
        item["intent_id"]: item for item in second_reviewer_queue.json()["items"]
    }
    assert second_reviewer_items[first["intent_id"]]["can_decide"] is False
    assert second_reviewer_items[untouched["intent_id"]]["can_decide"] is True

    requester_queue = setup.client.get(queue_url, headers=requester)
    assert requester_queue.status_code == 200, requester_queue.text
    assert all(item["can_decide"] is False for item in requester_queue.json()["items"])

    invalid_cursor = setup.client.get(
        queue_url, headers=first_reviewer, params={"after": str(uuid4())}
    )
    assert invalid_cursor.status_code == 404
    assert invalid_cursor.headers["cache-control"] == "no-store"
    hidden = setup.client.get(queue_url, headers=unrelated)
    assert hidden.status_code == 403
    assert hidden.headers["cache-control"] == "no-store"

    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        after_reads = (
            balance.posted_minor,
            balance.held_minor,
            session.scalar(select(func.count()).select_from(GrowMatchingBudgetPosting)) or 0,
            session.scalar(select(func.count()).select_from(FinanceJournalEntry)) or 0,
        )
        assert after_reads == before
        assert session.scalar(select(func.count()).select_from(GrowMatchingBudgetIntent)) == 3
