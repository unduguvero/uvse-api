"""Collective savings statements expose only the selected organization's books."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("kind", "role", "purpose"),
    [
        ("group", "group_leader", "group_savings"),
        ("cbo", "cbo_admin", "cbo_savings"),
        ("branch", "branch_admin", "branch_reserve"),
        ("foundation", "foundation_admin", "foundation_reserve"),
    ],
)
def test_exact_owner_statement_is_read_only_and_separate_from_general_wallet(
    setup: Setup, pg_engine: Engine, kind: str, role: str, purpose: str
) -> None:
    organization_id = getattr(setup, f"{kind}_id")
    headers, assignment_id = kyc_reviewer(
        pg_engine, role=role, organization_id=organization_id, kind=kind
    )
    path = f"/api/v1/admin/finance/organizations/{organization_id}/savings"
    denied = setup.client.get(path, headers=setup.admin_headers)
    assert denied.status_code == 403
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    assert setup.client.get(path, headers=member).status_code == 401
    different_id = setup.group_id if kind != "group" else setup.cbo_id
    assert (
        setup.client.get(
            f"/api/v1/admin/finance/organizations/{different_id}/savings", headers=headers
        ).status_code
        == 403
    )

    unopened = setup.client.get(path, headers=headers)
    assert unopened.status_code == 200, unopened.text
    assert unopened.headers["cache-control"] == "no-store"
    assert unopened.json() == {
        "organization_id": str(organization_id),
        "organization_kind": kind,
        "purpose": purpose,
        "state": "not_opened",
        "currency": "KES",
        "posted_minor": "0",
        "items": [],
        "next_before": None,
    }
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(FinanceSavingsAccount)) == 0
        authority = SqlOrganizationAuthority(session)
        scope = authority.scope(organization_id)
        assert scope is not None and scope.kind == OrganizationKind(kind)
        savings = ensure_organization_savings_account(
            session, authority=authority, organization_id=organization_id
        )
        if kind == "cbo":
            ledger = session.get(FinanceAccount, savings.ledger_account_id)
            assert ledger is not None and ledger.code == f"finance:mgr:savings:{organization_id}"
        cash = ensure_account(
            session,
            code="test:organization-savings:cash",
            name="Fixture settlement cash",
            account_type="asset",
            normal_side="debit",
        )
        general = ensure_organization_wallet(session, scope=scope)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.savings_statement",
            resource_type="organization",
            resource_id=organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        posted = datetime.now(UTC)
        for debit, credit, amount in (
            (cash, savings.ledger_account_id, 1_250),
            (savings.ledger_account_id, cash, 250),
            (cash, general.ledger_account_id, 9_999),
        ):
            post_journal(
                session,
                source_type="test.organization_savings.statement",
                source_id=uuid4(),
                audit_record_id=audit.id,
                posted_at=posted,
                lines=(JournalLine(debit, "debit", amount), JournalLine(credit, "credit", amount)),
            )
        general_cursor = session.scalar(
            select(FinanceJournalEntry.id).where(
                FinanceJournalEntry.account_id == general.ledger_account_id
            )
        )
        assert general_cursor is not None

    first = setup.client.get(path, headers=headers, params={"limit": 1})
    assert first.status_code == 200, first.text
    cursor = first.json()["next_before"]
    assert cursor == first.json()["items"][0]["entry_id"]
    second = setup.client.get(path, headers=headers, params={"before": cursor, "limit": 1})
    assert second.status_code == 200, second.text
    assert second.json()["next_before"] is None
    for response in (first, second):
        assert response.json()["state"] == "active"
        assert response.json()["posted_minor"] == "1000"
    items = first.json()["items"] + second.json()["items"]
    assert {(item["direction"], item["amount_minor"]) for item in items} == {
        ("credit", "1250"),
        ("debit", "250"),
    }
    assert all(
        set(item) == {"entry_id", "posted_at", "direction", "amount_minor"} for item in items
    )
    rejected = setup.client.get(path, headers=headers, params={"before": str(general_cursor)})
    assert rejected.status_code == 422
    assert rejected.json()["error"]["code"] == "finance_organization_savings_cursor_invalid"

    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        db_now = session.execute(select(func.clock_timestamp())).scalar_one()
        assignment.expires_at = db_now
    assert setup.client.get(path, headers=headers).status_code == 403
