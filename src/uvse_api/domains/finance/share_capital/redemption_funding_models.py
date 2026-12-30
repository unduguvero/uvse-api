"""Exact issuer reserve authorizations and their single paired par settlement."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CAPITAL_REDEMPTION_FUNDING_HOLD = "finance.share_capital.redemption_funding"
CAPITAL_REDEMPTION_RESERVE_SOURCE = "finance.share_capital.redemption_reserve_funded"
CAPITAL_REDEMPTION_PAYMENT_SOURCE = "finance.share_capital.redemption_settled"
CAPITAL_REDEMPTION_FUNDING_RESOURCE = "share_capital_redemption_funding"
CAPITAL_REDEMPTION_RESERVE_PREFIX = "finance:capital:redemption:quote:"


class FinanceCapitalRedemptionFunding(Base):
    __tablename__ = "uvse_finance_capital_redemption_funding"
    __table_args__ = (
        CheckConstraint("amount_minor > 0 AND reserve_floor_minor >= 0", name="amounts"),
        CheckConstraint("expires_at > requested_at", name="window"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        Index("ix_capital_redemption_funding_wallet", "source_wallet_id", "expires_at"),
    )

    quote_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_redemption_quote.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    reserve_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"),
        unique=True,
    )
    hold_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_hold.id", ondelete="RESTRICT"),
        unique=True,
    )
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    reserve_floor_minor: Mapped[int] = mapped_column(BigInteger)
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    request_sha256: Mapped[str] = mapped_column(String(64))
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    requester_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        unique=True,
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceCapitalRedemptionFundingVote(Base):
    __tablename__ = "uvse_finance_capital_redemption_fund_vote"
    __table_args__ = (
        CheckConstraint("side IN ('branch','foundation')", name="side"),
        CheckConstraint("decision IN ('approved','rejected')", name="decision"),
        CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )

    quote_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_redemption_funding.quote_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    side: Mapped[Literal["branch", "foundation"]] = mapped_column(String(12), primary_key=True)
    decision: Mapped[Literal["approved", "rejected"]] = mapped_column(String(10))
    request_sha256: Mapped[str] = mapped_column(String(64))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        unique=True,
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceCapitalRedemptionPosting(Base):
    __tablename__ = "uvse_finance_capital_redemption_posting"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint(
            "issuer_posted_before >= issuer_held_before AND issuer_held_before >= amount_minor",
            name="issuer_balance",
        ),
        CheckConstraint("fund_journal_id <> settlement_journal_id", name="separate_journals"),
        CheckConstraint("fund_audit_id <> settlement_audit_id", name="separate_audits"),
        Index("ix_capital_redemption_posted_at", "posted_at"),
    )

    quote_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_redemption_funding.quote_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    issuer_posted_before: Mapped[int] = mapped_column(BigInteger)
    issuer_held_before: Mapped[int] = mapped_column(BigInteger)
    funding_actor_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    funding_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    funding_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    fund_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        unique=True,
    )
    settlement_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        unique=True,
    )
    fund_journal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"),
        unique=True,
    )
    settlement_journal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"),
        unique=True,
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
