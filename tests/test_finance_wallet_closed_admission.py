"""First personal wallet admission must serialize with the owner's exit."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier, Event
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.contracts import WalletOwnerAdmissionError
from uvse_api.domains.iam.identities.models import Identity


def _active_member(engine: Engine) -> UUID:
    with Session(engine) as session, session.begin():
        identity = Identity(
            email="first-wallet-member@example.test",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC),
        )
        session.add(identity)
        session.flush()
        return identity.id


@pytest.mark.postgres
def test_first_wallet_cannot_be_created_while_exit_holds_or_has_closed_identity(
    pg_engine: Engine,
) -> None:
    member_id = _active_member(pg_engine)
    authenticated = Event()
    try_provisioning = Event()
    conflict_seen = Event()
    exit_committed = Event()

    def pending_provisioning() -> None:
        with Session(pg_engine) as session, session.begin():
            identity = session.get_one(Identity, member_id)
            assert identity.status == "active"
            authenticated.set()
            assert try_provisioning.wait(timeout=10)
            with pytest.raises(WalletOwnerAdmissionError, match="finance_wallet_provisioning_busy"):
                ensure_personal_wallet(session, identity_id=member_id)
            assert session.scalar(select(FinanceWallet.id)) is None
            conflict_seen.set()
            assert exit_committed.wait(timeout=10)
            with pytest.raises(WalletOwnerAdmissionError, match="finance_wallet_owner_unavailable"):
                ensure_personal_wallet(session, identity_id=member_id)
            assert session.scalar(select(FinanceWallet.id)) is None

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(pending_provisioning)
        assert authenticated.wait(timeout=10)
        with Session(pg_engine) as session, session.begin():
            identity = session.get_one(Identity, member_id, with_for_update=True)
            identity.status = "closed"
            identity.security_version += 1
            session.flush()
            try_provisioning.set()
            assert conflict_seen.wait(timeout=10)
        exit_committed.set()
        future.result(timeout=10)

    with Session(pg_engine) as session:
        assert session.scalar(select(FinanceWallet.id)) is None
        assert session.scalar(select(FinanceWalletBalance.wallet_id)) is None
        assert session.scalar(select(FinanceAccount.id)) is None


@pytest.mark.postgres
def test_concurrent_creation_converges_and_existing_wallet_remains_resolvable_after_closure(
    pg_engine: Engine,
) -> None:
    member_id = _active_member(pg_engine)
    start = Barrier(2, timeout=10)

    def provision() -> UUID:
        with Session(pg_engine) as session, session.begin():
            start.wait()
            return ensure_personal_wallet(session, identity_id=member_id).id

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(provision)
        second = pool.submit(provision)
        wallet_id = first.result(timeout=10)
        assert second.result(timeout=10) == wallet_id

    with Session(pg_engine) as session, session.begin():
        identity = session.get_one(Identity, member_id)
        identity.status = "closed"
        identity.security_version += 1
        wallet = session.get_one(FinanceWallet, wallet_id)
        wallet.state = "closed"

    with Session(pg_engine) as session, session.begin():
        existing = ensure_personal_wallet(session, identity_id=member_id)
        assert (existing.id, existing.state) == (wallet_id, "closed")
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (0, 0)
        assert session.scalar(select(func.count()).select_from(FinanceWallet)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceAccount)) == 1
