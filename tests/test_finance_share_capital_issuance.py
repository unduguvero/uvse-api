"""A full paid-up purchase becomes issued only after independent register proof."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from capital_case_evidence_helpers import inspect_dividend_sources, upload_dividend_sources
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceApprovalTier
from uvse_api.domains.finance.share_capital.dividend_models import (
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    FinanceShareCapitalDividendFunding,
    FinanceShareCapitalDividendPayment,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

pytestmark = pytest.mark.postgres


def _publish_source_approval(engine: Engine, *, ttl: int, additional: int = 0) -> UUID:
    with Session(engine) as session, session.begin():
        key = "finance.organization.source_approval"
        version = session.scalar(
            select(func.max(FinanceApprovalPolicy.version)).where(
                FinanceApprovalPolicy.policy_key == key
            )
        )
        policy = FinanceApprovalPolicy(
            policy_key=key, version=(version or 0) + 1, approval_ttl_seconds=ttl
        )
        session.add(policy)
        session.flush()
        if additional:
            session.add(
                FinanceApprovalTier(
                    policy_id=policy.id, minimum_amount_minor=101, additional_approvals=additional
                )
            )
            session.flush()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        audit = append_audit(
            session,
            actor_type="system",
            action="test.capital.source_approval_published",
            resource_type="finance_approval_policy",
            resource_id=policy.id,
            request_id=uuid4(),
            outcome="success",
        )
        policy.state = "published"
        policy.published_at = now
        policy.effective_at = now
        policy.published_audit_record_id = audit.id
        return policy.id


def test_confirmed_share_issuance_is_exact_private_and_replaces_only_unconfirmed_evidence(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    branch = setup.branch_id
    with Session(pg_engine) as session, session.begin():
        foundation = session.get_one(Organization, branch).parent_id
        _fund_synthetic_personal_wallet(
            session, identity_id=recovery_case.actor[1], amount_minor=100_000
        )
    assert foundation is not None
    maker, _ = kyc_reviewer(pg_engine, role="branch_admin", organization_id=branch, kind="branch")
    reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=foundation, kind="foundation"
    )
    member = recovery_case.actor[0]
    for headers in (maker, reviewer):
        _add_recent_totp_proof(pg_engine, headers)
    bought = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers=_key(member),
        json={"units": 2, "wallet_pin": "123456"},
    )
    assert bought.status_code == 201, bought.text
    purchase = bought.json()["purchase_id"]

    effective = datetime.now(UTC) + timedelta(seconds=15)
    path = f"/api/v1/admin/finance/share-capital/issuers/{branch}"
    draft = setup.client.post(
        f"{path}/terms",
        headers=_key(maker),
        json={
            "issuer_id": str(foundation),
            "class_code": "synthetic_paid_up",
            "expected_version": 0,
            "issuer_classification": "documented_redeemable",
            "legal_document_id": str(uuid4()),
            "legal_document_sha256": "a" * 64,
            "issued_from": (effective - timedelta(days=1)).isoformat(),
            "effective_at": effective.isoformat(),
            "redemption_price_minor": "50000",
            "annual_redemption_units": 5,
            "dividends_eligible": True,
        },
    )
    assert draft.status_code == 201, draft.text
    terms = draft.json()
    approved = setup.client.post(
        f"{path}/terms/{terms['terms_id']}/approve",
        headers=reviewer,
        json={"terms_sha256": terms["terms_sha256"]},
    )
    assert approved.status_code == 200, approved.text
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "SELECT pg_sleep(greatest(0, extract(epoch FROM (:effective - clock_timestamp()))))"
            ),
            {"effective": effective},
        )
        issue_clock = connection.scalar(select(func.clock_timestamp()))
        assert isinstance(issue_clock, datetime)
        issue_time = issue_clock.isoformat()
        journal_count = connection.scalar(select(func.count()).select_from(FinanceJournalBatch))

    endpoint = f"{path}/issuances/{purchase}"
    owner_history = "/api/v1/client/finance/share-capital/issuances"
    original = {
        "expected_revision": 0,
        "issuer_terms_id": terms["terms_id"],
        "register_evidence_id": str(uuid4()),
        "register_evidence_sha256": "b" * 64,
        "issued_at": issue_time,
    }
    first = setup.client.post(endpoint, headers=maker, json=original)
    assert first.status_code == 201 and first.json()["state"] == "proposed", first.text
    assert setup.client.get(owner_history, headers=member).json()["items"] == []
    repeat = setup.client.post(endpoint, headers=maker, json=original)
    assert repeat.status_code == 201 and repeat.json() == first.json(), repeat.text
    change = original | {"expected_revision": 1, "register_evidence_sha256": "d" * 64}
    replaced = setup.client.post(endpoint, headers=maker, json=change)
    assert replaced.status_code == 201, replaced.text
    assert replaced.json()["proposal_revision"] == 2
    assert replaced.json()["terms_sha256"] != first.json()["terms_sha256"]
    wrong = setup.client.post(
        f"{endpoint}/confirm",
        headers=reviewer,
        json={"terms_sha256": first.json()["terms_sha256"]},
    )
    assert wrong.status_code == 409, wrong.text

    current = {"terms_sha256": replaced.json()["terms_sha256"]}
    assert setup.client.post(f"{endpoint}/confirm", headers=maker, json=current).status_code == 404
    confirmed = setup.client.post(f"{endpoint}/confirm", headers=reviewer, json=current)
    assert confirmed.status_code == 200, confirmed.text
    detail = confirmed.json()
    assert (detail["state"], detail["issued_units"], detail["paid_up_minor"]) == (
        "confirmed",
        2,
        "100000",
    )
    assert setup.client.post(f"{endpoint}/confirm", headers=reviewer, json=current).json() == detail
    conflict = setup.client.post(endpoint, headers=maker, json=change | {"expected_revision": 2})
    assert conflict.status_code == 409, conflict.text
    assert setup.client.get(owner_history, headers=member).json() == {
        "items": [detail],
        "next_after": None,
    }
    assert setup.client.get(owner_history, headers=recovery_case.other[0]).json()["items"] == []
    preview_path = f"{path}/dividends/preview"
    preview_body = {
        "declaration_id": str(uuid4()),
        "issuer_terms_id": terms["terms_id"],
        "record_at": datetime.now(UTC).isoformat(),
        "gross_budget_minor": "101",
    }
    preview = setup.client.post(preview_path, headers=maker, json=preview_body)
    assert preview.status_code == 200, preview.text
    items = preview.json()["items"]
    assert len(items) == 1 and items[0]["gross_minor"] == "101"
    assert items[0]["paid_up_units"] == 2 and items[0]["member_id"] == str(recovery_case.actor[1])
    assert (
        setup.client.post(preview_path, headers=reviewer, json=preview_body).json()
        == preview.json()
    )
    assert setup.client.post(preview_path, headers=member, json=preview_body).status_code == 401
    with Session(pg_engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        issuer_scope = authority.scope(foundation)
        custody_scope = authority.scope(branch)
        assert issuer_scope is not None and custody_scope is not None
        issuer_wallet_id = ensure_organization_wallet(session, scope=issuer_scope).id
        wrong_wallet_id = ensure_organization_wallet(session, scope=custody_scope).id
    record_date = datetime.now(UTC).date()
    draft_path = f"{path}/dividends/declarations"
    declaration = (
        preview_body
        | upload_dividend_sources(
            setup, maker, branch, preview_body["issuer_terms_id"], preview_body["declaration_id"]
        )
        | {
            "snapshot_sha256": preview.json()["snapshot_sha256"],
            "source_wallet_id": str(issuer_wallet_id),
            "period_starts_on": (record_date - timedelta(days=365)).isoformat(),
            "period_ends_on": (record_date - timedelta(days=1)).isoformat(),
            "payment_expires_at": (datetime.now(UTC) + timedelta(days=10)).isoformat(),
            "distributable_surplus_minor": "200",
            "issuer_reserve_floor_minor": "10",
            "withholding_by_entitlement": {items[0]["entitlement_id"]: "13"},
        }
    )
    rejected = setup.client.post(
        draft_path,
        headers=_key(maker),
        json=declaration | {"source_wallet_id": str(wrong_wallet_id)},
    )
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "capital_dividend_issuer_wallet_required"
    key = _key(maker)
    proposed = setup.client.post(draft_path, headers=key, json=declaration)
    assert proposed.status_code == 201, proposed.text
    assert proposed.json()["gross_budget_minor"] == "101"
    assert proposed.json()["total_withholding_minor"] == "13"
    assert setup.client.post(draft_path, headers=key, json=declaration).json() == proposed.json()
    view_path = f"{draft_path}/{preview_body['declaration_id']}"
    assert setup.client.get(view_path, headers=reviewer).json() == proposed.json()
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        entitlement = session.scalars(select(FinanceShareCapitalDividendEntitlement)).one()
        assert entitlement.gross_minor == 101 and entitlement.withholding_minor == 13
        entitlement_id = entitlement.id

    with Session(pg_engine) as session, session.begin():
        treasury = session.get_one(FinanceWallet, issuer_wallet_id)
        issuer_asset = ensure_account(
            session,
            code="test:share-capital:dividend-cash",
            name="Synthetic dividend cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="test.capital.synthetic_dividend_cash",
            resource_type="finance_wallet",
            resource_id=treasury.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.capital.synthetic_dividend_cash",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(issuer_asset, "debit", 125),
                JournalLine(treasury.ledger_account_id, "credit", 125),
            ),
        )
        hold_id = create_hold(
            session,
            wallet_id=treasury.id,
            source_type="test.capital.reserve",
            source_id=uuid4(),
            amount_minor=15,
        ).id
        member_before = session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
    approval_body = {"declaration_sha256": proposed.json()["declaration_sha256"]}
    authorize_path = f"{view_path}/approve-funding"
    assert setup.client.post(authorize_path, headers=maker, json=approval_body).status_code == 404
    assert (
        setup.client.post(
            authorize_path,
            headers=reviewer,
            json={"declaration_sha256": "9" * 64},
        ).status_code
        == 409
    )
    inspect_dividend_sources(
        setup,
        reviewer,
        branch,
        preview_body["issuer_terms_id"],
        preview_body["declaration_id"],
        declaration,
    )
    blocked = setup.client.post(authorize_path, headers=reviewer, json=approval_body)
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "capital_dividend_unencumbered_funds_required"
    with Session(pg_engine) as session, session.begin():
        assert (
            session.get(FinanceShareCapitalDividendFunding, UUID(preview_body["declaration_id"]))
            is None
        )
        assert release_hold(session, hold_id=hold_id)
    _publish_source_approval(pg_engine, ttl=259_200, additional=1)
    higher_tier = setup.client.post(authorize_path, headers=reviewer, json=approval_body)
    assert higher_tier.status_code == 409, higher_tier.text
    assert higher_tier.json()["error"]["code"] == "capital_dividend_additional_authority_required"
    _publish_source_approval(pg_engine, ttl=1)
    with pg_engine.begin() as connection:
        connection.execute(text("SELECT pg_sleep(1.05)"))
    stale = setup.client.post(authorize_path, headers=reviewer, json=approval_body)
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "capital_dividend_funding_approval_elapsed"
    policy_id = _publish_source_approval(pg_engine, ttl=259_200)
    approved_funding = setup.client.post(authorize_path, headers=reviewer, json=approval_body)
    assert approved_funding.status_code == 200, approved_funding.text
    assert approved_funding.json()["funded_minor"] == "101"
    assert (
        setup.client.post(authorize_path, headers=reviewer, json=approval_body).json()
        == approved_funding.json()
    )
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, issuer_wallet_id).posted_minor == 24
        funding = session.get_one(
            FinanceShareCapitalDividendFunding, UUID(preview_body["declaration_id"])
        )
        assert funding.approval_policy_id == policy_id
        assert (
            session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
            == member_before
        )

    pay_path = f"{view_path}/entitlements/{entitlement_id}/pay"
    payment = setup.client.post(pay_path, headers=reviewer, json=approval_body)
    assert payment.status_code == 200, payment.text
    receipt = payment.json()
    assert (receipt["gross_minor"], receipt["withholding_minor"], receipt["net_minor"]) == (
        "101",
        "13",
        "88",
    )
    assert setup.client.post(pay_path, headers=reviewer, json=approval_body).json() == receipt
    receipt_path = f"/api/v1/client/finance/share-capital/dividends/{entitlement_id}/receipt"
    assert setup.client.get(receipt_path, headers=member).json() == receipt
    assert setup.client.get(receipt_path, headers=recovery_case.other[0]).status_code == 404
    with Session(pg_engine) as session:
        paid = session.get_one(FinanceShareCapitalDividendPayment, entitlement_id)
        assert set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == paid.journal_batch_id)
            )
        ) == {
            (paid.payable_ledger_id, "debit", 101),
            (paid.destination_ledger_id, "credit", 88),
            (paid.withholding_ledger_id, "credit", 13),
        }
        assert session.get_one(FinanceWalletBalance, issuer_wallet_id).posted_minor == 24
        assert (
            session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
            == member_before + 88
        )

    with Session(pg_engine) as session, session.begin():
        receiving_foundation = Organization(
            kind="foundation", name="Independent synthetic foundation"
        )
        session.add(receiving_foundation)
        session.flush()
        receiving_id = receiving_foundation.id
        session.get_one(Organization, branch).parent_id = receiving_id
    new_reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=receiving_id, kind="foundation"
    )
    _add_recent_totp_proof(pg_engine, new_reviewer)
    for admin in (maker, reviewer, new_reviewer):
        assert setup.client.get(view_path, headers=admin).status_code == 404
    assert (
        setup.client.post(authorize_path, headers=new_reviewer, json=approval_body).status_code
        == 404
    )
    assert setup.client.post(pay_path, headers=new_reviewer, json=approval_body).status_code == 404
    assert (
        setup.client.post(preview_path, headers=new_reviewer, json=preview_body).status_code == 404
    )
    assert setup.client.get(receipt_path, headers=member).json() == receipt
