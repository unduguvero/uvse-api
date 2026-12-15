"""Versioned terms for a synthetic issuer's separate share class."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.infrastructure.database.base import Base

CAPITAL_POLICY_DRAFT_RESOURCE = "share_capital_issuer_terms"
CAPITAL_POLICY_DRAFT_ACTION = "finance.share_capital.issuer_terms_drafted"
CAPITAL_POLICY_APPROVAL_ACTION = "finance.share_capital.issuer_terms_approved"

type IssuerClassification = Literal["unverified", "documented_redeemable", "regulated_sacco"]


class FinanceShareCapitalIssuerTerms(Base):
    __tablename__ = "uvse_finance_share_capital_issuer_terms"
    __table_args__ = (
        UniqueConstraint(
            "custody_branch_id", "class_code", "version", name="uq_capital_issuer_class_version"
        ),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("class_code ~ '^[a-z][a-z0-9_-]{1,31}$'", name="class_code"),
        CheckConstraint("legal_document_sha256 ~ '^[a-f0-9]{64}$'", name="legal_document_digest"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint(
            "issuer_classification IN ('unverified', 'documented_redeemable', 'regulated_sacco') "
            "AND (issuer_classification = 'documented_redeemable' OR redemption_price_minor IS NULL) "
            "AND (issuer_classification <> 'unverified' OR NOT dividends_eligible)",
            name="issuer_classification",
        ),
        CheckConstraint(
            f"unit_price_minor = {SHARE_UNIT_PRICE_MINOR}", name="approved_sandbox_unit"
        ),
        CheckConstraint("minimum_retained_units >= 0", name="retained_units"),
        CheckConstraint(
            "(redemption_price_minor IS NULL AND annual_redemption_units IS NULL "
            "AND minimum_retained_units = 0) OR (redemption_price_minor IS NOT NULL "
            "AND redemption_price_minor > 0 AND annual_redemption_units IS NOT NULL "
            "AND annual_redemption_units > 0)",
            name="redemption_limits",
        ),
        CheckConstraint(
            "issued_from <= effective_at AND recorded_at <= effective_at", name="window"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    issuer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    custody_branch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    class_code: Mapped[str] = mapped_column(String(32))
    version: Mapped[int]
    issuer_classification: Mapped[IssuerClassification] = mapped_column(String(24))
    legal_document_id: Mapped[UUID]
    legal_document_sha256: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    issued_from: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    unit_price_minor: Mapped[int] = mapped_column(BigInteger)
    redemption_price_minor: Mapped[int | None] = mapped_column(BigInteger)
    annual_redemption_units: Mapped[int | None] = mapped_column(BigInteger)
    minimum_retained_units: Mapped[int] = mapped_column(BigInteger)
    dividends_eligible: Mapped[bool]
    recorded_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    recorded_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    recorded_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceShareCapitalIssuerApproval(Base):
    __tablename__ = "uvse_finance_share_capital_issuer_approval"
    __table_args__ = (CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),)

    terms_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_issuer_terms.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
