"""The reusable Greek E2E wallet seed uses real idempotent Finance journals."""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from runpy import run_path
from typing import cast
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.models import Identity


@pytest.mark.postgres
def test_e2e_wallet_funding_is_balanced_audited_and_idempotent(pg_engine) -> None:
    seed_module = run_path(
        str(Path(__file__).resolve().parent.parent / "scripts" / "e2e" / "seed_database.py")
    )
    ensure_funding = cast(Callable[[Engine], int], seed_module["_ensure_wallet_test_funding"])
    identity_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        session.add(
            Identity(
                id=identity_id,
                email="e2e-funding-member@example.test",
                status="active",
                security_version=1,
                activated_at=datetime.now(UTC),
            )
        )
        session.flush()
        wallet = ensure_personal_wallet(session, identity_id=identity_id)
        wallet_id = wallet.id

    assert ensure_funding(pg_engine) == 1
    assert ensure_funding(pg_engine) == 0

    with Session(pg_engine) as session:
        wallet_balance = session.get(FinanceWalletBalance, wallet_id)
        batch = session.scalar(
            select(FinanceJournalBatch).where(
                FinanceJournalBatch.source_type == "e2e.wallet.funding",
                FinanceJournalBatch.source_id == wallet_id,
            )
        )
        assert wallet_balance is not None
        assert wallet_balance.posted_minor == 100_000
        assert wallet_balance.held_minor == 0
        assert batch is not None
        lines = list(
            session.scalars(
                select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == batch.id)
            )
        )
        assert len(lines) == 2
        assert sum(line.amount_minor for line in lines if line.direction == "debit") == 100_000
        assert sum(line.amount_minor for line in lines if line.direction == "credit") == 100_000
        assert batch.audit_record_id is not None
