"""Keep exact disputed share lots and funded dividend entitlements in custody."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from capital_case_evidence_helpers import inspect_dividend_sources, upload_dividend_sources
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_finance_welfare_uses import _admin
from test_share_capital_redemption_funding import _funding_case
from test_share_capital_redemption_quotes import RedemptionFixture, _quote_body
from test_share_capital_redemption_quotes import issued_redemption_lot as issued_redemption_lot
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    FinanceShareCapitalDividendFunding,
    FinanceShareCapitalDividendPayment,
)
from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionPosting,
)
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment, Organization

pytestmark = pytest.mark.postgres


def _file_claim(
    setup: Setup, engine: Engine, issue: RedemptionFixture, admin: dict[str, str]
) -> tuple[str, dict[str, str]]:
    with Session(engine) as session:
        membership = session.get_one(FinanceShareCapitalPurchase, issue.purchase_id).membership_id
    endpoint = f"/api/v1/admin/finance/succession/branches/{issue.custody_id}/claims"
    filed = setup.client.post(
        endpoint,
        headers=_key(admin),
        json={
            "source_membership_id": str(membership),
            "confirmed_share_purchase_id": str(issue.purchase_id),
            "private_evidence_id": str(uuid4()),
            "private_evidence_sha256": "f" * 64,
        },
    )
    assert filed.status_code == 201, filed.text
    return f"{endpoint}/{filed.json()['claim_id']}", {"terms_sha256": filed.json()["terms_sha256"]}


def _verify(setup: Setup, path: str, terms: dict[str, str], actor: dict[str, str]) -> None:
    result = setup.client.post(
        f"{path}/branch-verification", headers=_key(actor), json=terms | {"outcome": "verified"}
    )
    assert result.status_code == 200, result.text


def test_verified_claim_blocks_existing_redemption_and_keeps_asset_held_on_legal_referral(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    issue = issued_redemption_lot
    funded = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
    prepared = setup.client.post(funded.path, headers=_key(funded.funder), json=funded.request)
    assert prepared.status_code == 201, prepared.text
    digest = {"request_sha256": prepared.json()["request_sha256"]}
    approval = digest | {"decision": "approved", "confirm_reserves_and_obligations": True}
    for side, admin in (("branch", issue.branch), ("foundation", issue.foundation)):
        funded.inspect_evidence(setup, admin)
        reviewed = setup.client.post(
            f"{funded.path}/review/{side}", headers=_key(admin), json=approval
        )
        assert reviewed.status_code == 200, reviewed.text

    first_reviewer, first_id = _admin(pg_engine, "branch_admin", issue.custody_id, "branch")
    path, terms = _file_claim(setup, pg_engine, issue, first_reviewer)
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.uvse_succession_purchase_held(issue.purchase_id))) is False
        )
        assert (
            session.scalar(select(func.uvse_succession_redemption_clear(funded.quote_id))) is True
        )
        original_journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    _verify(setup, path, terms, first_reviewer)

    second_reviewer, second_id = _admin(pg_engine, "branch_admin", issue.custody_id, "branch")
    second_path, second_terms = _file_claim(setup, pg_engine, issue, second_reviewer)
    _verify(setup, second_path, second_terms, second_reviewer)
    with Session(pg_engine) as session, session.begin():
        primary = session.get_one(AdminAssignment, first_id)
        revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
        primary.state, primary.revoked_at = "revoked", revoked_at
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(identity_id=recovery_case.actor[1], person_id=person.id),
                IdentityPersonBinding(
                    identity_id=session.get_one(AdminAssignment, second_id).user_id,
                    person_id=person.id,
                ),
            ]
        )
    for claim_path, claim_terms in ((path, terms), (second_path, second_terms)):
        blocked = setup.client.post(
            f"{claim_path}/foundation-review",
            headers=_key(issue.foundation),
            json=claim_terms | {"outcome": "evidence_reviewed"},
        )
        assert blocked.status_code == 409, blocked.text
        assert blocked.json()["error"]["code"] == "succession_branch_verification_stale"
    referred = setup.client.post(
        f"{path}/foundation-review",
        headers=_key(issue.foundation),
        json=terms | {"outcome": "needs_legal_review"},
    )
    assert referred.status_code == 200, referred.text

    denied = setup.client.post(f"{funded.path}/settle", headers=_key(issue.foundation), json=digest)
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "capital_redemption_asset_unavailable"
    fresh_quote = setup.client.post(
        "/api/v1/client/finance/share-capital/redemptions",
        headers=_key(recovery_case.actor[0]),
        json=_quote_body(issue.custody_id, 1),
    )
    assert fresh_quote.status_code == 409, fresh_quote.text
    assert fresh_quote.json()["error"]["code"] == "capital_redemption_insufficient_issued_units"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.uvse_succession_redemption_clear(funded.quote_id))) is False
        )
        assert session.get(FinanceCapitalRedemptionPosting, funded.quote_id) is None
        intent = session.get_one(FinanceCapitalRedemptionFunding, funded.quote_id)
        assert session.get_one(FinanceHold, intent.hold_id).state == "active"
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == original_journals
        )


def test_held_share_dividend_stays_payable_and_private(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    issue = issued_redemption_lot
    treasury = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
    base = f"/api/v1/admin/finance/share-capital/issuers/{issue.custody_id}/dividends"
    with pg_engine.connect() as connection:
        record_at = connection.execute(select(func.clock_timestamp())).scalar_one()
    assert isinstance(record_at, datetime)
    record_day = record_at.astimezone(UTC).date()
    request = {
        "declaration_id": str(uuid4()),
        "issuer_terms_id": str(issue.policy_id),
        "record_at": record_at.isoformat(),
        "gross_budget_minor": "101",
    }
    previewed = setup.client.post(f"{base}/preview", headers=issue.branch, json=request)
    assert previewed.status_code == 200, previewed.text
    preview = previewed.json()
    due = preview["items"][0]
    assert due["member_id"] == str(recovery_case.actor[1]) and due["paid_up_units"] == 4
    declaration = (
        request
        | upload_dividend_sources(
            setup, issue.branch, issue.custody_id, issue.policy_id, request["declaration_id"]
        )
        | {
            "snapshot_sha256": preview["snapshot_sha256"],
            "source_wallet_id": str(treasury.treasury_id),
            "period_starts_on": (record_day - timedelta(days=365)).isoformat(),
            "period_ends_on": (record_day - timedelta(days=1)).isoformat(),
            "payment_expires_at": (record_at + timedelta(days=2)).isoformat(),
            "distributable_surplus_minor": "200",
            "issuer_reserve_floor_minor": "10",
            "withholding_by_entitlement": {due["entitlement_id"]: "13"},
        }
    )
    drafted = setup.client.post(
        f"{base}/declarations", headers=_key(issue.branch), json=declaration
    )
    assert drafted.status_code == 201, drafted.text
    detail = f"{base}/declarations/{request['declaration_id']}"
    approval = {"declaration_sha256": drafted.json()["declaration_sha256"]}
    inspect_dividend_sources(
        setup,
        issue.foundation,
        issue.custody_id,
        issue.policy_id,
        request["declaration_id"],
        declaration,
    )
    funded = setup.client.post(
        f"{detail}/approve-funding", headers=_key(issue.foundation), json=approval
    )
    assert funded.status_code == 200, funded.text

    path, terms = _file_claim(setup, pg_engine, issue, issue.branch)
    _verify(setup, path, terms, issue.branch)
    denied = setup.client.post(
        f"{detail}/entitlements/{due['entitlement_id']}/pay",
        headers=_key(issue.foundation),
        json=approval,
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "capital_dividend_payment_held"
    entitlement_id = UUID(due["entitlement_id"])
    with Session(pg_engine) as session, session.begin():
        assert session.get(FinanceShareCapitalDividendPayment, entitlement_id) is None
        payable = session.get_one(
            FinanceShareCapitalDividendFunding, UUID(request["declaration_id"])
        ).payable_ledger_id
        credits = session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.account_id == payable)
        ).all()
        assert [(entry.direction, entry.amount_minor) for entry in credits] == [("credit", 101)]
        for resource in ("membership_transfer", "organization"):
            append_audit(
                session,
                actor_type="system",
                action="test.succession.audit",
                resource_type=resource,
                resource_id=uuid4(),
                scope_id=issue.custody_id,
                request_id=uuid4(),
                outcome="success",
            )
        new = Organization(kind="foundation", name="Synthetic receiving Foundation")
        session.add(new)
        session.flush()
        new_parent_id = new.id
        session.get_one(Organization, issue.custody_id).parent_id = new_parent_id
    recipient, _ = _admin(pg_engine, "foundation_admin", new_parent_id, "foundation")
    audit = setup.client.get(
        "/api/v1/admin/audit", headers=recipient, params={"organization_id": str(issue.custody_id)}
    )
    assert audit.status_code == 200, audit.text
    events = audit.json()["events"]
    assert any(
        event["action"] == "test.succession.audit" and event["resource_type"] == "organization"
        for event in events
    )
    assert not {"membership_transfer", "finance_succession_claim"} & {
        event["resource_type"] for event in events
    }
