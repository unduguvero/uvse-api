"""Owner-scoped wallet CSV, exact UTC boundaries and reconciled journal totals."""

import csv
from datetime import UTC, datetime, timedelta
from io import StringIO
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet

_PATH = "/api/v1/client/finance/wallet/statement.csv"


def _post(
    session: Session, *, clock: datetime, identity_id: UUID, wallet_id: UUID, amount_minor: int
) -> None:
    cash_id = ensure_account(
        session,
        code="finance:test:wallet-export:cash",
        name="Synthetic wallet statement cash",
        account_type="asset",
        normal_side="debit",
    )
    wallet = ensure_personal_wallet(session, identity_id=identity_id)
    assert wallet.id == wallet_id
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.wallet_statement_seeded",
        resource_type="finance_wallet",
        resource_id=wallet.id,
        request_id=uuid4(),
        outcome="success",
    )
    wallet_direction, cash_direction = (
        ("credit", "debit") if amount_minor > 0 else ("debit", "credit")
    )
    post_journal(
        session,
        source_type="test.wallet.statement",
        source_id=uuid4(),
        audit_record_id=audit.id,
        posted_at=clock,
        lines=(
            JournalLine(cash_id, cash_direction, abs(amount_minor)),
            JournalLine(wallet.ledger_account_id, wallet_direction, abs(amount_minor)),
        ),
    )


@pytest.mark.postgres
def test_wallet_statement_exports_only_the_selected_owner_and_exact_period(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner, owner_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="wallet-statement-owner@example.com"
    )
    other, other_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="wallet-statement-other@example.com"
    )
    admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    start = (datetime.now(UTC) - timedelta(days=2)).replace(microsecond=0)
    end = start + timedelta(days=1)
    with Session(pg_engine) as session, session.begin():
        wallet_id = ensure_personal_wallet(session, identity_id=owner_id).id
        other_wallet_id = ensure_personal_wallet(session, identity_id=other_id).id
        for clock, amount in (
            (start - timedelta(microseconds=1), 5_000),
            (start, 2_500),
            (end - timedelta(microseconds=1), -1_000),
            (end, 3_200),
        ):
            _post(
                session, clock=clock, identity_id=owner_id, wallet_id=wallet_id, amount_minor=amount
            )
        _post(
            session, clock=start, identity_id=other_id, wallet_id=other_wallet_id, amount_minor=991
        )

    filters = {"start": start.isoformat(), "end": end.isoformat()}
    response = setup.client.get(_PATH, headers=owner, params=filters)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-disposition"] == 'attachment; filename="wallet-statement.csv"'
    rows = list(csv.DictReader(StringIO(response.text)))
    assert [(item["record_type"], item["amount_minor"]) for item in rows] == [
        ("opening", "5000"),
        ("entry", "2500"),
        ("entry", "1000"),
        ("closing", "6500"),
    ]
    assert [item["direction"] for item in rows] == ["", "credit", "debit", ""]
    assert rows[1]["posted_at_utc"] == start.isoformat()
    assert rows[-1]["posted_at_utc"] == end.isoformat()
    assert {item["currency"] for item in rows} == {"KES"}
    assert {item["operation"] for item in rows if item["record_type"] == "entry"} == {
        "test.wallet.statement"
    }

    empty = setup.client.get(
        _PATH,
        headers=owner,
        params={
            "start": (end + timedelta(hours=1)).isoformat(),
            "end": (end + timedelta(hours=2)).isoformat(),
        },
    )
    assert empty.status_code == 200, empty.text
    assert [item["amount_minor"] for item in csv.DictReader(StringIO(empty.text))] == [
        "9700",
        "9700",
    ]

    other_response = setup.client.get(_PATH, headers=other, params=filters)
    assert other_response.status_code == 200, other_response.text
    other_rows = list(csv.DictReader(StringIO(other_response.text)))
    assert [item["amount_minor"] for item in other_rows] == ["0", "991", "991"]
    assert setup.client.get(_PATH, headers=admin, params=filters).status_code in {401, 403}
    reversed_period = setup.client.get(
        _PATH, headers=owner, params={"start": end.isoformat(), "end": start.isoformat()}
    )
    assert reversed_period.status_code == 422
    assert reversed_period.json()["error"]["code"] == "finance_wallet_statement_period_invalid"
    for invalid_range in (
        {"start": "0001-01-01T00:00:00+03:00", "end": "0001-01-02T00:00:00+03:00"},
        {"start": "9999-12-30T23:59:59-03:00", "end": "9999-12-31T23:59:59-03:00"},
    ):
        invalid = setup.client.get(_PATH, headers=owner, params=invalid_range)
        assert invalid.status_code == 422
        assert invalid.json()["error"]["code"] == "finance_wallet_statement_period_invalid"
    with monkeypatch.context() as patch:
        patch.setattr(finance, "_WALLET_EXPORT_LIMIT", 1)
        too_many = setup.client.get(_PATH, headers=owner, params=filters)
    assert too_many.status_code == 422
    assert too_many.json()["error"]["code"] == "finance_wallet_statement_too_many_entries"
    with Session(pg_engine) as session:
        audit_rows = list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == "finance.wallet.statement_exported")
            )
        )
        assert sorted(
            (audit.actor_id, audit.resource_id, audit.details["count"]) for audit in audit_rows
        ) == sorted(
            ((owner_id, wallet_id, 2), (owner_id, wallet_id, 0), (other_id, other_wallet_id, 1))
        )
