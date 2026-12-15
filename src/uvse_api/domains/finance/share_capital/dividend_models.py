"""The retained dividend proposal, its legal evidence and exact gross-to-net schedule."""

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CAPITAL_DIVIDEND_RESOURCE = "share_capital_dividend_declaration"
CAPITAL_DIVIDEND_DRAFTED = "finance.share_capital.dividend_drafted"


class FinanceShareCapitalDividendDeclaration(Base):
    __tablename__ = "uvse_finance_share_capital_dividend_declaration"
    __table_args__ = (
        CheckConstraint(
            "period_starts_on <= period_ends_on AND record_at < payment_expires_at "
            "AND record_at <= drafted_at AND drafted_at < payment_expires_at",
            name="record_window",
        ),
        CheckConstraint(
            "gross_budget_minor > 0 AND distributable_surplus_minor >= gross_budget_minor "
            "AND issuer_reserve_floor_minor >= 0",
            name="budget",
        ),
        CheckConstraint("accounts_sha256 ~ '^[a-f0-9]{64}$'", name="accounts_digest"),
        CheckConstraint("resolution_sha256 ~ '^[a-f0-9]{64}$'", name="resolution_digest"),
        CheckConstraint("withholding_sha256 ~ '^[a-f0-9]{64}$'", name="withholding_digest"),
        CheckConstraint("snapshot_sha256 ~ '^[a-f0-9]{64}$'", name="snapshot_digest"),
        CheckConstraint("declaration_sha256 ~ '^[a-f0-9]{64}$'", name="declaration_digest"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    issuer_terms_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_issuer_approval.terms_id", ondelete="RESTRICT")
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    period_starts_on: Mapped[date] = mapped_column(Date)
    period_ends_on: Mapped[date] = mapped_column(Date)
    record_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payment_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    accounts_evidence_id: Mapped[UUID]
    accounts_sha256: Mapped[str] = mapped_column(String(64))
    resolution_evidence_id: Mapped[UUID]
    resolution_sha256: Mapped[str] = mapped_column(String(64))
    withholding_evidence_id: Mapped[UUID]
    withholding_sha256: Mapped[str] = mapped_column(String(64))
    distributable_surplus_minor: Mapped[int] = mapped_column(BigInteger)
    issuer_reserve_floor_minor: Mapped[int] = mapped_column(BigInteger)
    gross_budget_minor: Mapped[int] = mapped_column(BigInteger)
    snapshot_sha256: Mapped[str] = mapped_column(String(64))
    declaration_sha256: Mapped[str] = mapped_column(String(64))
    drafted_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    draft_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    draft_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    drafted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceShareCapitalDividendEntitlement(Base):
    __tablename__ = "uvse_finance_share_capital_dividend_entitlement"
    __table_args__ = (
        UniqueConstraint("declaration_id", "member_id", name="uq_capital_dividend_member"),
        CheckConstraint(
            "paid_up_units > 0 AND gross_minor >= 0 AND withholding_minor BETWEEN 0 AND gross_minor",
            name="amounts",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    declaration_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_dividend_declaration.id", ondelete="RESTRICT")
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    paid_up_units: Mapped[int] = mapped_column(BigInteger)
    gross_minor: Mapped[int] = mapped_column(BigInteger)
    withholding_minor: Mapped[int] = mapped_column(BigInteger)
