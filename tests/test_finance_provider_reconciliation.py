"""Normalized provider statement imports and non-mutating reconciliation."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceProviderStatementLine,
    FinanceProviderStatementResult,
    FinanceProviderStatementRun,
)
from uvse_api.domains.finance.reconciliation.service import (
    NormalizedProviderStatementRecord,
    import_provider_statement,
    reconcile_provider_statement,
)
from uvse_api.domains.finance.requests.models import FinanceDepositIntent
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.infrastructure.jobs.models import DurableJob


def _audit(session: Session, *, action: str, resource_id: UUID | None = None) -> UUID:
    record = append_audit(
        session,
        actor_type="system",
        action=action,
        resource_type="finance_provider_statement",
        resource_id=resource_id,
        request_id=uuid4(),
        outcome="success",
    )
    return record.id


@pytest.fixture
def statement_setup(pg_engine):
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="provider-statement-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        wallet = ensure_personal_wallet(session, identity_id=member.id)
        audit_id = _audit(session, action="finance.test.provider_statement_setup")
        intent = FinanceDepositIntent(
            provider_key="mpesa_daraja_stk",
            member_id=member.id,
            wallet_id=wallet.id,
            currency="KES",
            amount_minor=1_000,
            payer_ciphertext="test-ciphertext",
            payer_digest="a" * 64,
            callback_token_ciphertext="test-ciphertext",
            callback_token_digest="b" * 64,
            state="processing",
            dispatch_attempts=1,
            merchant_request_id="merchant-statement-test",
            checkout_request_id="checkout-statement-test",
            provider_receipt_id="RCPSTATEMENT001",
            created_audit_id=audit_id,
            dispatch_started_at=now,
        )
        session.add(intent)
        session.flush()
        mismatched_intent = FinanceDepositIntent(
            provider_key="mpesa_daraja_stk",
            member_id=member.id,
            wallet_id=wallet.id,
            currency="KES",
            amount_minor=1_000,
            payer_ciphertext="test-ciphertext",
            payer_digest="c" * 64,
            callback_token_ciphertext="test-ciphertext",
            callback_token_digest="d" * 64,
            state="processing",
            dispatch_attempts=1,
            merchant_request_id="merchant-statement-test-2",
            checkout_request_id="checkout-statement-test-2",
            provider_receipt_id="RCPSTATEMENT002",
            created_audit_id=audit_id,
            dispatch_started_at=now,
        )
        session.add(mismatched_intent)
        session.flush()
        intent_id, wallet_id = intent.id, wallet.id
    return pg_engine, intent_id, wallet_id


def _record(
    *,
    line_number: int,
    reference: str,
    amount_minor: int = 1_000,
    currency: str = "KES",
    direction: str = "credit",
    occurred_at: datetime | None = None,
) -> NormalizedProviderStatementRecord:
    return NormalizedProviderStatementRecord(
        line_number=line_number,
        record_kind="deposit",
        provider_reference=reference,
        direction=direction,
        amount_minor=amount_minor,
        currency=currency,
        occurred_at=occurred_at or datetime.now(UTC),
    )


def _import_and_reconcile(
    session: Session,
    *,
    statement_reference: str,
    source_sha256: str,
    records: tuple[NormalizedProviderStatementRecord, ...],
    run_reference: str,
) -> tuple[FinanceProviderStatementBatch, FinanceProviderStatementRun]:
    now = datetime.now(UTC)
    audit_id = _audit(session, action="finance.provider_statement.import")
    batch = import_provider_statement(
        session,
        provider_key="mpesa_daraja_stk",
        statement_reference=statement_reference,
        source_sha256=source_sha256,
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(seconds=1),
        imported_audit_id=audit_id,
        records=records,
    )
    run_audit_id = _audit(
        session, action="finance.provider_statement.reconcile", resource_id=batch.id
    )
    run = reconcile_provider_statement(
        session,
        batch_id=batch.id,
        run_reference=run_reference,
        audit_record_id=run_audit_id,
    )
    return batch, run


@pytest.mark.postgres
def test_statement_reconciliation_records_matches_exceptions_and_never_settles_intents(
    statement_setup,
) -> None:
    engine, intent_id, wallet_id = statement_setup
    records = (
        _record(line_number=1, reference="RCPSTATEMENT001"),
        _record(line_number=2, reference="RCPSTATEMENT001"),
        _record(line_number=3, reference="UNKNOWN-RECEIPT"),
        _record(line_number=4, reference="RCPSTATEMENT002", amount_minor=1_001),
    )
    with Session(engine, expire_on_commit=False) as session, session.begin():
        batch, run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-2026-11-28",
            source_sha256="c" * 64,
            records=records,
            run_reference="reconcile-1",
        )
        results = session.scalars(
            select(FinanceProviderStatementResult)
            .join(
                FinanceProviderStatementLine,
                FinanceProviderStatementLine.id == FinanceProviderStatementResult.statement_line_id,
            )
            .where(FinanceProviderStatementResult.run_id == run.id)
            .order_by(FinanceProviderStatementLine.source_line_number)
        ).all()
        assert [result.outcome for result in results] == [
            "unexpected_provider_success",
            "duplicate_statement_reference",
            "missing_internal_intent",
            "amount_mismatch",
        ]
        assert results[0].deposit_intent_id == intent_id
        assert results[0].expected_amount_minor == 1_000
        assert results[0].observed_amount_minor == 1_000
        assert results[3].expected_amount_minor == 1_000
        assert results[3].observed_amount_minor == 1_001
        assert results[1].duplicate_of_line_id == results[0].statement_line_id
        intent = session.get(FinanceDepositIntent, intent_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert intent is not None and intent.state == "processing"
        assert balance is not None and balance.posted_minor == 0
        assert batch.provider_key == "mpesa_daraja_stk"

        duplicate_audit_id = _audit(session, action="finance.provider_statement.import.overlap")
        overlap_batch = import_provider_statement(
            session,
            provider_key="mpesa_daraja_stk",
            statement_reference="normalized-statement-overlap",
            source_sha256="4" * 64,
            window_start=batch.window_start,
            window_end=batch.window_end,
            imported_audit_id=duplicate_audit_id,
            records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
        )
        overlap_run = reconcile_provider_statement(
            session,
            batch_id=overlap_batch.id,
            run_reference="overlap-run",
            audit_record_id=duplicate_audit_id,
        )
        overlap_result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == overlap_run.id
            )
        )
        assert overlap_result is not None
        assert overlap_result.outcome == "duplicate_statement_reference"
        assert overlap_result.duplicate_of_line_id == results[0].statement_line_id


@pytest.mark.postgres
def test_statement_reconciliation_finds_settled_deposit_missing_from_window(
    statement_setup,
) -> None:
    engine, settled_intent_id, wallet_id = statement_setup
    now = datetime.now(UTC)
    with Session(engine, expire_on_commit=False) as session, session.begin():
        intent = session.get(FinanceDepositIntent, settled_intent_id)
        assert intent is not None
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        clearing = ensure_account(
            session,
            code="finance:mpesa:stk-deposit-clearing",
            name="M-Pesa STK deposit clearing",
            account_type="asset",
            normal_side="debit",
        )
        settlement_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.settle_missing",
            resource_type="finance_deposit",
            resource_id=intent.id,
            request_id=uuid4(),
            outcome="success",
        )
        journal_batch_id = post_journal(
            session,
            source_type="test.provider_statement.settle_missing",
            source_id=intent.id,
            audit_record_id=settlement_audit.id,
            lines=(
                JournalLine(account_id=clearing, direction="debit", amount_minor=1_000),
                JournalLine(
                    account_id=wallet.ledger_account_id,
                    direction="credit",
                    amount_minor=1_000,
                ),
            ),
        )
        intent.state = "settled"
        intent.settled_at = now
        intent.settled_audit_id = settlement_audit.id
        intent.journal_batch_id = journal_batch_id
        _batch, run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-missing-settlement",
            source_sha256="6" * 64,
            records=(_record(line_number=1, reference="RCPSTATEMENT002"),),
            run_reference="missing-settlement-run",
        )
        missing = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id,
                FinanceProviderStatementResult.outcome == "missing_external_statement_record",
            )
        )
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert missing is not None
        assert missing.statement_line_id is None
        assert missing.deposit_intent_id == settled_intent_id
        assert missing.expected_amount_minor == 1_000
        assert missing.expected_currency == "KES"
        assert missing.expected_direction == "credit"
        assert missing.observed_amount_minor is None
        assert missing.observed_currency is None
        assert missing.observed_direction is None
        assert missing.journal_batch_id == journal_batch_id
        assert missing.ledger_consistent is True
        assert intent.state == "settled" and intent.journal_batch_id == journal_batch_id
        assert balance is not None and balance.posted_minor == 1_000

    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Provider statement missing-record findings"):
            command.downgrade(config, "0076_provider_statement_recon")
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
            "0077_finance_missing_stmt"
        )


@pytest.mark.postgres
def test_statement_import_and_reconciliation_replay_are_idempotent(statement_setup) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    records = (_record(line_number=1, reference="RCPSTATEMENT001"),)
    with Session(engine, expire_on_commit=False) as session, session.begin():
        batch, run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-replay",
            source_sha256="d" * 64,
            records=records,
            run_reference="reconcile-replay",
        )
        audit_id = _audit(session, action="finance.provider_statement.import.replay")
        replayed_batch = import_provider_statement(
            session,
            provider_key="mpesa_daraja_stk",
            statement_reference="normalized-statement-replay",
            source_sha256="d" * 64,
            window_start=batch.window_start,
            window_end=batch.window_end,
            imported_audit_id=audit_id,
            records=records,
        )
        replayed_run = reconcile_provider_statement(
            session,
            batch_id=batch.id,
            run_reference="reconcile-replay",
            audit_record_id=audit_id,
        )
        assert replayed_batch.id == batch.id
        assert replayed_run.id == run.id
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementBatch)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementLine)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementRun)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementResult)) == 1


@pytest.mark.postgres
def test_statement_import_rejects_new_rows_under_existing_digest(statement_setup) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    first = _record(line_number=1, reference="RCPSTATEMENT001")
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        values = {
            "provider_key": "mpesa_daraja_stk",
            "statement_reference": "normalized-statement-frozen",
            "source_sha256": "e" * 64,
            "window_start": now - timedelta(days=1),
            "window_end": now + timedelta(seconds=1),
            "imported_audit_id": _audit(session, action="finance.provider_statement.import.freeze"),
        }
        import_provider_statement(session, **values, records=(first,))
        with pytest.raises(ValueError, match="finance_provider_statement_content_conflict"):
            import_provider_statement(
                session,
                **values,
                records=(first, _record(line_number=2, reference="RCPSTATEMENT002")),
            )
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementLine)) == 1


@pytest.mark.postgres
def test_statement_import_atomically_enqueues_one_durable_reconciliation_job(
    statement_setup,
) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    now = datetime.now(UTC)
    records = (_record(line_number=1, reference="RCPSTATEMENT001"),)
    with Session(engine, expire_on_commit=False) as session, session.begin():
        audit_id = _audit(session, action="finance.provider_statement.import.enqueue")
        batch = import_provider_statement(
            session,
            provider_key="mpesa_daraja_stk",
            statement_reference="normalized-statement-enqueue",
            source_sha256="a" * 64,
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(seconds=1),
            imported_audit_id=audit_id,
            records=records,
        )
        replay = import_provider_statement(
            session,
            provider_key="mpesa_daraja_stk",
            statement_reference="normalized-statement-enqueue",
            source_sha256="a" * 64,
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(seconds=1),
            imported_audit_id=audit_id,
            records=records,
        )
        jobs = session.scalars(
            select(DurableJob).where(
                DurableJob.job_type == "finance.provider_statement.reconcile",
                DurableJob.subject_id == batch.id,
            )
        ).all()
        assert replay.id == batch.id
        assert len(jobs) == 1
        assert jobs[0].subject_type == "provider_statement_batch"
        assert jobs[0].status == "pending"


@pytest.mark.postgres
def test_durable_reconciliation_worker_records_result_without_settling_intent(
    statement_setup,
) -> None:
    from uvse_api.api.journeys.finance_provider_statement_worker import (
        dispatch_provider_statement_reconciliation_jobs,
    )

    engine, intent_id, _wallet_id = statement_setup
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        audit_id = _audit(session, action="finance.provider_statement.import.worker")
        batch = import_provider_statement(
            session,
            provider_key="mpesa_daraja_stk",
            statement_reference="normalized-statement-worker",
            source_sha256="b" * 64,
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(seconds=1),
            imported_audit_id=audit_id,
            records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
        )
        batch_id = batch.id

    assert dispatch_provider_statement_reconciliation_jobs(engine, limit=10) == 1
    assert dispatch_provider_statement_reconciliation_jobs(engine, limit=10) == 0
    with Session(engine) as session:
        job = session.scalar(
            select(DurableJob).where(
                DurableJob.job_type == "finance.provider_statement.reconcile",
                DurableJob.subject_id == batch_id,
            )
        )
        run = session.scalar(
            select(FinanceProviderStatementRun).where(
                FinanceProviderStatementRun.batch_id == batch_id
            )
        )
        intent = session.get(FinanceDepositIntent, intent_id)
        balance = session.get(FinanceWalletBalance, statement_setup[2])
        assert job is not None and job.status == "completed"
        assert job.result_type == "finance_provider_statement_run"
        assert run is not None and job.result_id == run.id
        result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id
            )
        )
        assert result is not None and result.outcome == "unexpected_provider_success"
        assert intent is not None and intent.state == "processing"
        assert balance is not None and balance.posted_minor == 0


@pytest.mark.postgres
def test_statement_import_rejects_reference_reuse_with_changed_source(statement_setup) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    with Session(engine, expire_on_commit=False) as session, session.begin():
        batch, _run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-conflict",
            source_sha256="e" * 64,
            records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
            run_reference="conflict-first",
        )
        audit_id = _audit(session, action="finance.provider_statement.import.conflict")
        with pytest.raises(ValueError, match="statement_source_conflict"):
            import_provider_statement(
                session,
                provider_key="mpesa_daraja_stk",
                statement_reference=batch.statement_reference,
                source_sha256="f" * 64,
                window_start=batch.window_start,
                window_end=batch.window_end,
                imported_audit_id=audit_id,
                records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
            )


@pytest.mark.parametrize(
    ("journal_minor", "expected_outcome"), [(1_000, "matched"), (999, "ledger_mismatch")]
)
@pytest.mark.postgres
def test_statement_reconciliation_checks_and_preserves_settled_journal(
    statement_setup, journal_minor: int, expected_outcome: str
) -> None:
    engine, intent_id, wallet_id = statement_setup
    with Session(engine, expire_on_commit=False) as session, session.begin():
        intent = session.get(FinanceDepositIntent, intent_id)
        assert intent is not None
        wallet = session.get(FinanceWallet, intent.wallet_id)
        assert wallet is not None
        cash_account = ensure_account(
            session,
            code="finance:mpesa:stk-deposit-clearing",
            name="M-Pesa STK deposit clearing",
            account_type="asset",
            normal_side="debit",
        )
        settlement_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.settle",
            resource_type="finance_deposit",
            resource_id=intent_id,
            request_id=uuid4(),
            outcome="success",
        )
        journal_batch_id = post_journal(
            session,
            source_type="test.provider_statement.deposit",
            source_id=intent_id,
            audit_record_id=settlement_audit.id,
            lines=(
                JournalLine(account_id=cash_account, direction="debit", amount_minor=journal_minor),
                JournalLine(
                    account_id=wallet.ledger_account_id,
                    direction="credit",
                    amount_minor=journal_minor,
                ),
            ),
        )
        intent.state = "settled"
        intent.settled_at = datetime.now(UTC)
        intent.settled_audit_id = settlement_audit.id
        intent.journal_batch_id = journal_batch_id
        batch, run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-matched",
            source_sha256="1" * 64,
            records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
            run_reference="match-run-1",
        )
        result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id
            )
        )
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert batch.id is not None
        assert result is not None and result.outcome == expected_outcome
        assert result.deposit_intent_id == intent_id
        assert result.journal_batch_id == journal_batch_id
        assert result.ledger_consistent is (expected_outcome == "matched")
        assert intent.state == "settled" and intent.journal_batch_id == journal_batch_id
        assert balance is not None and balance.posted_minor == journal_minor


@pytest.mark.parametrize(
    ("record", "expected_outcome"),
    [
        (
            _record(line_number=1, reference="RCPSTATEMENT001", direction="debit"),
            "direction_mismatch",
        ),
        (_record(line_number=1, reference="RCPSTATEMENT001", currency="USD"), "currency_mismatch"),
    ],
)
@pytest.mark.postgres
def test_statement_reconciliation_records_direction_and_currency_mismatches(
    statement_setup,
    record: NormalizedProviderStatementRecord,
    expected_outcome: str,
) -> None:
    engine, intent_id, _wallet_id = statement_setup
    with Session(engine, expire_on_commit=False) as session, session.begin():
        _batch, run = _import_and_reconcile(
            session,
            statement_reference=f"normalized-statement-{expected_outcome}",
            source_sha256="2" * 64,
            records=(record,),
            run_reference=f"run-{expected_outcome}",
        )
        result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id
            )
        )
        assert result is not None
        assert result.outcome == expected_outcome
        assert result.deposit_intent_id == intent_id


@pytest.mark.postgres
def test_statement_source_evidence_is_append_only(statement_setup) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    with Session(engine, expire_on_commit=False) as session, session.begin():
        batch, _run = _import_and_reconcile(
            session,
            statement_reference="normalized-statement-immutable",
            source_sha256="3" * 64,
            records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
            run_reference="immutable-run",
        )
        line_id = session.scalar(
            select(FinanceProviderStatementLine.id).where(
                FinanceProviderStatementLine.batch_id == batch.id
            )
        )
        assert line_id is not None

    for statement, parameters in (
        (
            "UPDATE uvse_finance_provider_statement_line "
            "SET amount_minor = amount_minor + 1 WHERE id = :line_id",
            {"line_id": line_id},
        ),
        ("TRUNCATE uvse_finance_provider_statement_line CASCADE", {}),
    ):
        with engine.connect() as connection:
            transaction = connection.begin()
            with pytest.raises(DBAPIError, match="append-only"):
                connection.execute(text(statement), parameters)
            transaction.rollback()


@pytest.mark.postgres
def test_concurrent_statement_reimports_share_one_durable_batch(statement_setup) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        audit_id = _audit(session, action="finance.provider_statement.import.concurrent")
        audit_id = UUID(str(audit_id))

    barrier = Barrier(2)
    records = (_record(line_number=1, reference="RCPSTATEMENT001"),)

    def import_once() -> UUID:
        with Session(engine, expire_on_commit=False) as session, session.begin():
            barrier.wait(timeout=10)
            batch = import_provider_statement(
                session,
                provider_key="mpesa_daraja_stk",
                statement_reference="normalized-statement-concurrent",
                source_sha256="9" * 64,
                window_start=now - timedelta(days=1),
                window_end=now + timedelta(seconds=1),
                imported_audit_id=audit_id,
                records=records,
            )
            return batch.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = list(pool.map(lambda _item: import_once(), range(2)))
    assert ids[0] == ids[1]
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementBatch)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementLine)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(DurableJob)
                .where(
                    DurableJob.job_type == "finance.provider_statement.reconcile",
                    DurableJob.subject_id == ids[0],
                )
            )
            == 1
        )

    with Session(engine) as session, session.begin():
        audit_id = _audit(session, action="finance.provider_statement.reconcile.concurrent")
        batch_id = ids[0]
    run_barrier = Barrier(2)

    def reconcile_once() -> UUID:
        with Session(engine, expire_on_commit=False) as session, session.begin():
            run_barrier.wait(timeout=10)
            run = reconcile_provider_statement(
                session,
                batch_id=batch_id,
                run_reference="concurrent-run",
                audit_record_id=audit_id,
            )
            return run.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        run_ids = list(pool.map(lambda _item: reconcile_once(), range(2)))
    assert run_ids[0] == run_ids[1]
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementRun)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementResult)) == 1


@pytest.mark.postgres
def test_concurrent_overlapping_statements_keep_one_provider_reference_match(
    statement_setup,
) -> None:
    engine, _intent_id, _wallet_id = statement_setup
    now = datetime.now(UTC)
    batch_ids: list[UUID] = []
    with Session(engine) as session, session.begin():
        for index in range(2):
            audit_id = _audit(session, action="finance.provider_statement.import.overlap_race")
            batch = import_provider_statement(
                session,
                provider_key="mpesa_daraja_stk",
                statement_reference=f"normalized-statement-overlap-race-{index}",
                source_sha256=str(index + 5) * 64,
                window_start=now - timedelta(days=1),
                window_end=now + timedelta(seconds=1),
                imported_audit_id=audit_id,
                records=(_record(line_number=1, reference="RCPSTATEMENT001"),),
            )
            batch_ids.append(batch.id)
        run_audit_id = _audit(session, action="finance.provider_statement.reconcile.overlap_race")

    barrier = Barrier(2)

    def reconcile(batch_id: UUID) -> UUID:
        with Session(engine, expire_on_commit=False) as session, session.begin():
            barrier.wait(timeout=10)
            run = reconcile_provider_statement(
                session,
                batch_id=batch_id,
                run_reference="overlap-race-run",
                audit_record_id=run_audit_id,
            )
            return run.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(reconcile, batch_ids))
    with Session(engine) as session:
        outcomes = session.scalars(select(FinanceProviderStatementResult.outcome)).all()
        assert sorted(outcomes) == [
            "duplicate_statement_reference",
            "unexpected_provider_success",
        ]
        duplicate = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.outcome == "duplicate_statement_reference"
            )
        )
        first_result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.outcome == "unexpected_provider_success"
            )
        )
        assert duplicate is not None and first_result is not None
        assert duplicate.duplicate_of_line_id == first_result.statement_line_id
