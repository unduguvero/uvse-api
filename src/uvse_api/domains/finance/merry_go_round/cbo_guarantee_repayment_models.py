"""Immutable receipts for manual repayment of an exact CBO guarantee installment."""

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CBO_GUARANTEE_REPAYMENT_SOURCE = "finance.mgr.cbo_guarantee_repayment"
CBO_GUARANTEE_REPAYMENT_ACTION = "finance.contribution.mgr.cbo_guarantee_repaid"
CBO_GUARANTEE_REPAYMENT_RESOURCE = "mgr_cbo_guarantee_repayment"


class MerryGoRoundCboGuaranteeRepayment(Base):
    __tablename__ = "uvse_finance_mgr_cbo_guarantee_repayment"
    __table_args__ = (
        ForeignKeyConstraint(
            ["commitment_id", "ordinal"],
            [
                "uvse_finance_mgr_cbo_guarantee_installment.commitment_id",
                "uvse_finance_mgr_cbo_guarantee_installment.ordinal",
            ],
            name="fk_mgr_cbo_guarantee_repayment_installment",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "commitment_id", "ordinal", name="uq_mgr_cbo_guarantee_repaid_installment"
        ),
        CheckConstraint(
            "amount_minor > 0 AND ordinal > 0 AND session_generation > 0", name="positive"
        ),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
        CheckConstraint(
            "source_wallet_id <> destination_wallet_id AND source_ledger_id <> destination_ledger_id",
            name="distinct_custody",
        ),
        CheckConstraint(
            "source_held_minor >= 0 AND source_posted_before_minor >= source_held_minor "
            "AND source_posted_before_minor - source_held_minor >= amount_minor "
            "AND destination_posted_before_minor >= 0",
            name="source_available",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    commitment_id: Mapped[UUID]
    ordinal: Mapped[int]
    due_date: Mapped[date] = mapped_column(Date())
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    session_generation: Mapped[int] = mapped_column(BigInteger)
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    source_posted_before_minor: Mapped[int] = mapped_column(BigInteger)
    source_held_minor: Mapped[int] = mapped_column(BigInteger)
    destination_posted_before_minor: Mapped[int] = mapped_column(BigInteger)
    pin_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
