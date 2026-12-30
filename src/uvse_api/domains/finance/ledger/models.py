"""Double-entry KES chart of accounts and append-only journal evidence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    FetchedValue,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceAccount(Base):
    __tablename__ = "uvse_finance_account"
    __table_args__ = (
        CheckConstraint(
            "account_type IN ('asset','liability','equity','income','expense')",
            name="account_type",
        ),
        CheckConstraint("normal_side IN ('debit','credit')", name="normal_side"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("state IN ('active','closed')", name="state"),
        CheckConstraint("length(trim(code)) BETWEEN 1 AND 120", name="code"),
        UniqueConstraint("code", name="uq_uvse_finance_account_code"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    code: Mapped[str] = mapped_column(String(120))
    name: Mapped[str] = mapped_column(String(160))
    account_type: Mapped[str] = mapped_column(String(16))
    normal_side: Mapped[str] = mapped_column(String(8))
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceJournalBatch(Base):
    __tablename__ = "uvse_finance_journal_batch"
    __table_args__ = (
        CheckConstraint("state = 'posted'", name="state"),
        CheckConstraint("length(source_type) BETWEEN 1 AND 80", name="source_type"),
        CheckConstraint("length(fingerprint) = 64", name="fingerprint"),
        UniqueConstraint("source_type", "source_id", name="uq_uvse_finance_journal_source"),
        Index("ix_uvse_finance_journal_batch_audit", "audit_record_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    source_type: Mapped[str] = mapped_column(String(80))
    source_id: Mapped[UUID]
    fingerprint: Mapped[str] = mapped_column(String(64))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT", name="fk_finance_journal_audit")
    )
    state: Mapped[str] = mapped_column(String(16), default="posted", server_default="posted")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceJournalEntry(Base):
    __tablename__ = "uvse_finance_journal_entry"
    # The trigger-managed exit evidence is absent before migration 0182.
    # Ordinary journal reads and writes must also work on older schemas.
    __mapper_args__ = {"eager_defaults": False}
    __table_args__ = (
        CheckConstraint("line_number > 0", name="line_number"),
        CheckConstraint("direction IN ('debit','credit')", name="direction"),
        CheckConstraint(
            "post_exit_case_id IS NULL OR (exit_credit_checked_at IS NOT NULL AND direction = 'credit')",
            name="exit_credit_origin",
        ),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("currency = 'KES'", name="currency"),
        UniqueConstraint("journal_batch_id", "line_number", name="uq_uvse_finance_journal_line"),
        Index("ix_uvse_finance_journal_entry_account", "account_id", "journal_batch_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_journal_batch.id",
            ondelete="RESTRICT",
            name="fk_finance_journal_entry_batch",
        )
    )
    line_number: Mapped[int]
    account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT", name="fk_finance_entry_account")
    )
    direction: Mapped[str] = mapped_column(String(8))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    exit_credit_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), server_default=FetchedValue(), deferred=True
    )
    post_exit_case_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_member_exit_completion.case_id",
            name="fk_finance_journal_exit_credit_completion",
            ondelete="RESTRICT",
        ),
        server_default=FetchedValue(),
        deferred=True,
    )
