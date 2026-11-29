"""Owner-scoped savings accounts remain backed by the financial ledger."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from conftest import migrate, migration_config
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
def test_personal_savings_account_is_owner_scoped_and_ledger_backed(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_personal_savings_account

    with Session(pg_engine) as session, session.begin():
        identity = create_identity(
            session, email=f"personal-savings-{uuid4()}@example.com", request_id=uuid4()
        )
        first = ensure_personal_savings_account(session, owner_identity_id=identity.id)
        second = ensure_personal_savings_account(session, owner_identity_id=identity.id)
        ledger_account = session.get(FinanceAccount, first.ledger_account_id)

        assert first.id == second.id
        assert first.owner_type == "identity"
        assert first.owner_identity_id == identity.id
        assert first.owner_organization_id is None
        assert first.purpose == "personal_savings"
        assert ledger_account is not None
        assert ledger_account.account_type == "liability"
        assert ledger_account.normal_side == "credit"
        assert not hasattr(first, "balance_minor")


@pytest.mark.postgres
def test_organization_savings_accounts_follow_owner_kind(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_organization_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Kinds {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Kinds Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Savings Kinds CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()
        group = Organization(
            kind="group",
            name=f"Savings Kinds Group {uuid4()}",
            parent_id=cbo.id,
            parent_kind="cbo",
        )
        session.add(group)
        session.flush()
        authority = SqlOrganizationAuthority(session)
        owned_accounts = [
            (
                scope.id,
                purpose,
                ensure_organization_savings_account(
                    session,
                    authority=authority,
                    organization_id=scope.id,
                ),
            )
            for scope, purpose in (
                (group, "group_savings"),
                (cbo, "cbo_savings"),
                (branch, "branch_reserve"),
                (foundation, "foundation_reserve"),
            )
        ]

        assert all(
            account.owner_organization_id == owner_id for owner_id, _, account in owned_accounts
        )
        assert all(account.purpose == purpose for _, purpose, account in owned_accounts)
        assert len({account.ledger_account_id for _, _, account in owned_accounts}) == 4
        assert all(
            (ledger := session.get(FinanceAccount, account.ledger_account_id)) is not None
            and ledger.account_type == "liability"
            and ledger.normal_side == "credit"
            for _, _, account in owned_accounts
        )
        from uvse_api.domains.finance.ledger.service import ensure_account

        mismatched_ledger_account_id = ensure_account(
            session,
            code=f"finance:test:savings:purpose-mismatch:{uuid4()}",
            name="Invalid purpose mapping test account",
            account_type="liability",
            normal_side="credit",
        )
        with pytest.raises(DBAPIError, match="owner_purpose"):
            with session.begin_nested():
                session.add(
                    FinanceSavingsAccount(
                        owner_type="organization",
                        owner_organization_id=group.id,
                        owner_organization_kind="group",
                        purpose="cbo_savings",
                        ledger_account_id=mismatched_ledger_account_id,
                    )
                )
                session.flush()


@pytest.mark.postgres
def test_cbo_savings_account_is_idempotent_and_ledger_backed(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Foundation {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()

        authority = SqlOrganizationAuthority(session)
        first = ensure_cbo_savings_account(
            session,
            authority=authority,
            cbo_organization_id=cbo.id,
        )
        second = ensure_cbo_savings_account(
            session,
            authority=authority,
            cbo_organization_id=cbo.id,
        )
        ledger_account = session.get(FinanceAccount, first.ledger_account_id)

        assert first.id == second.id
        assert first.owner_type == "organization"
        assert first.owner_organization_id == cbo.id
        assert first.owner_organization_kind == "cbo"
        assert first.purpose == "cbo_savings"
        assert first.state == "active"
        assert ledger_account is not None
        assert ledger_account.account_type == "liability"
        assert ledger_account.normal_side == "credit"
        assert not hasattr(first, "balance_minor")
        assert (
            session.scalar(
                select(FinanceSavingsAccount.id).where(
                    FinanceSavingsAccount.owner_organization_id == cbo.id,
                    FinanceSavingsAccount.purpose == "cbo_savings",
                )
            )
            == first.id
        )


@pytest.mark.postgres
def test_cbo_savings_account_rejects_non_cbo_owner(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Guard {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Guard Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        with pytest.raises(ValueError, match="finance_savings_cbo_owner_required"):
            ensure_cbo_savings_account(
                session,
                authority=SqlOrganizationAuthority(session),
                cbo_organization_id=branch.id,
            )


@pytest.mark.postgres
def test_concurrent_cbo_savings_account_provisioning_is_idempotent(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Concurrent Savings {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Concurrent Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Concurrent Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id

    barrier = Barrier(2)

    def ensure_once() -> tuple[UUID, UUID]:
        with Session(pg_engine) as session, session.begin():
            authority = SqlOrganizationAuthority(session)
            barrier.wait(timeout=5)
            account = ensure_cbo_savings_account(
                session,
                authority=authority,
                cbo_organization_id=cbo_id,
            )
            return account.id, account.ledger_account_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: ensure_once(), range(2)))
    assert results[0] == results[1]
    with Session(pg_engine) as session:
        count = session.scalar(
            select(FinanceSavingsAccount.id).where(
                FinanceSavingsAccount.owner_organization_id == cbo_id,
                FinanceSavingsAccount.purpose == "cbo_savings",
            )
        )
        assert count == results[0][0]


@pytest.mark.postgres
def test_migration_backfills_legacy_cbo_savings_accounts(pg_engine: Engine) -> None:
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0071_mgr_pending_cycle_rotation")
    assert not inspect(pg_engine).has_table("uvse_finance_savings_account")

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Legacy Savings Foundation {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Legacy Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo_id = uuid4()
        cbo = Organization(
            id=cbo_id,
            kind="cbo",
            name=f"Legacy Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        account = FinanceAccount(
            code=f"finance:mgr:savings:{cbo_id}",
            name="CBO MGR savings",
            account_type="liability",
            normal_side="credit",
        )
        session.add_all([cbo, account])
        session.flush()
        account_id = account.id
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM uvse_finance_account AS account "
                    "JOIN uvse_organization AS organization "
                    "ON account.code = 'finance:mgr:savings:' || organization.id::text "
                    "WHERE organization.id = :cbo_id"
                ),
                {"cbo_id": cbo_id},
            )
            == 1
        )

    migrate(pg_engine)
    with Session(pg_engine) as session:
        mapping = session.scalar(
            select(FinanceSavingsAccount).where(
                FinanceSavingsAccount.owner_organization_id == cbo_id,
                FinanceSavingsAccount.purpose == "cbo_savings",
            )
        )
        assert mapping is not None
        assert mapping.owner_organization_kind == "cbo"
        assert mapping.ledger_account_id == account_id
