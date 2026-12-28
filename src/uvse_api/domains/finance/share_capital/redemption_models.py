"""Append-only voluntary redemption terms, lot reservations and human decisions."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CAPITAL_REDEMPTION_RESOURCE = "share_capital_redemption"

type RedemptionLane = Literal["holder", "branch", "foundation"]
type RedemptionDecision = Literal["accepted", "approved", "rejected"]


class FinanceShareCapitalRedemptionQuote(Base):
    __tablename__ = "uvse_finance_capital_redemption_quote"
    __table_args__ = (
        CheckConstraint("units > 0", name="units"),
        CheckConstraint(
            "price_minor > 0 AND gross_minor = price_minor * units AND net_minor = gross_minor",
            name="amounts",
        ),
        CheckConstraint("expires_at > opened_at", name="window"),
        CheckConstraint("quote_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        Index("ix_capital_redemption_holder", "holder_id", "id"),
        Index("ix_capital_redemption_branch", "branch_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    issuer_terms_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_issuer_approval.terms_id", ondelete="RESTRICT")
    )
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    custody_foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    holder_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    units: Mapped[int] = mapped_column(BigInteger)
    price_minor: Mapped[int] = mapped_column(BigInteger)
    gross_minor: Mapped[int] = mapped_column(BigInteger)
    net_minor: Mapped[int] = mapped_column(BigInteger)
    quote_sha256: Mapped[str] = mapped_column(String(64))
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class FinanceShareCapitalRedemptionLot(Base):
    __tablename__ = "uvse_finance_capital_redemption_lot"
    __table_args__ = (
        CheckConstraint("units > 0", name="units"),
        Index("ix_capital_redemption_purchase", "purchase_id", "quote_id"),
    )

    quote_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_redemption_quote.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    purchase_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_share_capital_issuance_confirmation.purchase_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    units: Mapped[int] = mapped_column(BigInteger)


class FinanceShareCapitalRedemptionDecision(Base):
    __tablename__ = "uvse_finance_capital_redemption_decision"
    __table_args__ = (
        CheckConstraint(
            "(lane = 'holder' AND disposition = 'accepted' AND assignment_id IS NULL "
            "AND pin_audit_id IS NOT NULL) OR (lane IN ('branch','foundation') "
            "AND disposition IN ('approved','rejected') AND assignment_id IS NOT NULL AND pin_audit_id IS NULL)",
            name="lane",
        ),
        CheckConstraint("quote_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )

    quote_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_redemption_quote.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    lane: Mapped[RedemptionLane] = mapped_column(String(12), primary_key=True)
    disposition: Mapped[RedemptionDecision] = mapped_column(String(12))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    quote_sha256: Mapped[str] = mapped_column(String(64))
    pin_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
