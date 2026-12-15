"""Single funding and payment receipts for declared share-capital dividends."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CAPITAL_DIVIDEND_FUNDING_SOURCE = "finance.share_capital.dividend_funding"
CAPITAL_DIVIDEND_PAYOUT_SOURCE = "finance.share_capital.dividend_payment"
CAPITAL_DIVIDEND_FUNDED = "finance.share_capital.dividend_funded"
CAPITAL_DIVIDEND_PAID = "finance.share_capital.dividend_paid"
CAPITAL_DIVIDEND_PAYMENT_RESOURCE = "share_capital_dividend_payment"


class FinanceShareCapitalDividendFunding(Base):
    __tablename__ = "uvse_finance_share_capital_dividend_funding"
    __table_args__ = (
        CheckConstraint("declaration_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint(
            "gross_minor > 0 AND source_held_minor >= 0 AND reserve_floor_minor >= 0",
            name="funding_amounts",
        ),
        CheckConstraint(
            "source_posted_minor >= source_held_minor "
            "AND source_posted_minor - source_held_minor >= gross_minor "
            "AND source_posted_minor - source_held_minor - gross_minor >= reserve_floor_minor",
            name="unencumbered",
        ),
        CheckConstraint("source_ledger_id <> payable_ledger_id", name="distinct_ledgers"),
    )

    declaration_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_dividend_declaration.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    declaration_sha256: Mapped[str] = mapped_column(String(64))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    payable_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"), unique=True
    )
    gross_minor: Mapped[int] = mapped_column(BigInteger)
    source_posted_minor: Mapped[int] = mapped_column(BigInteger)
    source_held_minor: Mapped[int] = mapped_column(BigInteger)
    reserve_floor_minor: Mapped[int] = mapped_column(BigInteger)
    debit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    approved_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceShareCapitalDividendPayment(Base):
    __tablename__ = "uvse_finance_share_capital_dividend_payment"
    __table_args__ = (
        CheckConstraint(
            "gross_minor > 0 AND withholding_minor >= 0 AND withholding_minor <= gross_minor "
            "AND net_minor = gross_minor - withholding_minor",
            name="payment_amounts",
        ),
        CheckConstraint(
            "(withholding_minor = 0 AND withholding_ledger_id IS NULL) OR "
            "(withholding_minor > 0 AND withholding_ledger_id IS NOT NULL)",
            name="withholding_liability",
        ),
        CheckConstraint(
            "payable_ledger_id <> destination_ledger_id AND "
            "(withholding_ledger_id IS NULL OR withholding_ledger_id NOT IN "
            "(payable_ledger_id, destination_ledger_id))",
            name="distinct_ledgers",
        ),
    )

    entitlement_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_dividend_entitlement.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    declaration_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_share_capital_dividend_funding.declaration_id", ondelete="RESTRICT"
        )
    )
    payable_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    withholding_ledger_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    gross_minor: Mapped[int] = mapped_column(BigInteger)
    withholding_minor: Mapped[int] = mapped_column(BigInteger)
    net_minor: Mapped[int] = mapped_column(BigInteger)
    posted_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
