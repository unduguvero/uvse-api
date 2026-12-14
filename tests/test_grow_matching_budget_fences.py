"""Exercise the sponsor budget database fences on an approved sandbox posting."""

from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.programs.matching_budget_models import (
    GROW_MATCHING_BUDGET_FUNDING_SOURCE,
    GrowMatchingBudget,
    GrowMatchingBudgetIntent,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

_HOLD_KIND = "finance.grow.matching.budget_funding"


def _proof_audit(session: Session, reference: UUID) -> UUID:
    return append_audit(
        session,
        actor_type="system",
        action="finance.test.grow_matching_budget_proof",
        resource_type="finance_grow_matching_budget_intent",
        resource_id=reference,
        request_id=uuid4(),
        outcome="success",
    ).id


@pytest.mark.postgres
def test_grow_sponsor_budget_rejects_orphan_holds_and_journal_extensions(
    setup: Setup, pg_engine: Engine
) -> None:
    requester, program = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    for headers in (requester, reviewer):
        _add_recent_totp_proof(pg_engine, headers)
    with Session(pg_engine) as session, session.begin():
        version = session.scalars(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(program)
            )
        ).one()
        sponsor = SqlOrganizationAuthority(session).scope(setup.foundation_id)
        assert sponsor is not None
        wallet = ensure_organization_wallet(session, scope=sponsor)
        wallet_id = wallet.id
        cash = ensure_account(
            session,
            code="test:grow:matching:fence-cash",
            name="Synthetic sponsor cash",
            account_type="asset",
            normal_side="debit",
        )
        post_journal(
            session,
            source_type="test.grow.matching.fence_seed",
            source_id=uuid4(),
            audit_record_id=_proof_audit(session, wallet.id),
            lines=(
                JournalLine(cash, "debit", 1_000),
                JournalLine(wallet.ledger_account_id, "credit", 1_000),
            ),
        )
    base = f"/api/v1/admin/grow/programs/{program}/versions/{version}/matching-budget"
    opened = setup.client.put(base, headers=requester, json={"ceiling_minor": 1_000})
    assert opened.status_code == 200, opened.text
    pending = setup.client.post(
        f"{base}/funding",
        headers={**requester, "Idempotency-Key": token_urlsafe(24)},
        json={"terms_sha256": opened.json()["terms_sha256"], "amount_minor": 600},
    )
    assert pending.status_code == 201, pending.text
    intent_id = UUID(pending.json()["intent_id"])
    with Session(pg_engine) as session, session.begin():
        intent = session.get_one(GrowMatchingBudgetIntent, intent_id)
        with pytest.raises(DBAPIError, match="hold finalization requires exact evidence"):
            with session.begin_nested():
                assert consume_hold(session, hold_id=intent.hold_id)
                session.execute(text("SET CONSTRAINTS grow_matching_hold_proof IMMEDIATE"))
        with pytest.raises(DBAPIError, match="holds require the original exact intent"):
            with session.begin_nested():
                create_hold(
                    session,
                    wallet_id=wallet_id,
                    source_type=_HOLD_KIND,
                    source_id=uuid4(),
                    amount_minor=1,
                )
                session.execute(text("SET CONSTRAINTS grow_matching_hold_proof IMMEDIATE"))
        assert session.get_one(FinanceHold, intent.hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 600

    posted = setup.client.put(
        f"{base}/funding/{intent_id}/decision",
        headers=reviewer,
        json={"request_sha256": pending.json()["request_sha256"], "decision": "approved"},
    )
    assert posted.status_code == 200 and posted.json()["state"] == "funded", posted.text
    batch_id = UUID(posted.json()["journal_batch_id"])
    with Session(pg_engine) as session, session.begin():
        budget = session.get_one(GrowMatchingBudget, UUID(opened.json()["budget_id"]))
        wallet = session.get_one(FinanceWallet, wallet_id)
        unrelated = ensure_account(
            session,
            code="test:grow:matching:fence-unrelated",
            name="Synthetic unrelated liability",
            account_type="liability",
            normal_side="credit",
        )
        for destination in (budget.ledger_account_id, unrelated):
            with pytest.raises(DBAPIError, match="exact immutable two-entry journal"):
                with session.begin_nested():
                    session.add_all(
                        [
                            FinanceJournalEntry(
                                journal_batch_id=batch_id,
                                line_number=3,
                                account_id=wallet.ledger_account_id,
                                direction="debit",
                                amount_minor=1,
                            ),
                            FinanceJournalEntry(
                                journal_batch_id=batch_id,
                                line_number=4,
                                account_id=destination,
                                direction="credit",
                                amount_minor=1,
                            ),
                        ]
                    )
                    session.flush()
                    session.execute(text("SET CONSTRAINTS grow_matching_entry_proof IMMEDIATE"))
        with pytest.raises(DBAPIError, match="requires an exact approved posting"):
            with session.begin_nested():
                source = uuid4()
                session.add(
                    FinanceJournalBatch(
                        source_type=GROW_MATCHING_BUDGET_FUNDING_SOURCE,
                        source_id=source,
                        state="posted",
                        audit_record_id=_proof_audit(session, source),
                        fingerprint="a" * 64,
                    )
                )
                session.flush()
                session.execute(text("SET CONSTRAINTS grow_matching_batch_proof IMMEDIATE"))
        for lines in (
            (JournalLine(budget.ledger_account_id, "debit", 1), JournalLine(cash, "credit", 1)),
            (JournalLine(budget.ledger_account_id, "credit", 1), JournalLine(cash, "debit", 1)),
        ):
            with pytest.raises(DBAPIError, match="custody requires a governed journal"):
                with session.begin_nested():
                    source = uuid4()
                    post_journal(
                        session,
                        source_type="test.grow.matching.unrecognized",
                        source_id=source,
                        audit_record_id=_proof_audit(session, source),
                        lines=lines,
                    )
                    session.execute(text("SET CONSTRAINTS grow_matching_entry_proof IMMEDIATE"))
        with pytest.raises(DBAPIError, match="custody cannot be a wallet"):
            with session.begin_nested():
                wallet.ledger_account_id = budget.ledger_account_id
                session.flush()
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalEntry)
                .where(FinanceJournalEntry.journal_batch_id == batch_id)
            )
            == 2
        )
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (400, 0)


@pytest.mark.postgres
def test_empty_grow_matching_budget_migration_round_trip(pg_engine: Engine) -> None:
    config = migration_config()
    version = ScriptDirectory.from_config(config).get_revision("0135_grow_matching_budget_fund")
    assert version is not None and isinstance(version.down_revision, str)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, version.down_revision)
        assert (
            connection.scalar(
                text("SELECT to_regclass('uvse_finance_grow_matching_budget_posting')")
            )
            is None
        )
        assert (
            connection.scalar(
                text("SELECT to_regprocedure('uvse_guard_grow_matching_budget_journal()')")
            )
            is None
        )
        command.upgrade(config, "head")
        assert (
            connection.scalar(
                text("SELECT to_regclass('uvse_finance_grow_matching_budget_posting')")
            )
            is not None
        )
