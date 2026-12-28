"""The documented issuance of fully paid shares from an exact capital purchase."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CAPITAL_ISSUANCE_RESOURCE = "share_capital_issuance"
CAPITAL_ISSUANCE_PROPOSED = "finance.share_capital.issuance_proposed"
CAPITAL_ISSUANCE_CONFIRMED = "finance.share_capital.issuance_confirmed"


class FinanceShareCapitalIssuance(Base):
    __tablename__ = "uvse_finance_share_capital_issuance"
    __table_args__ = (
        CheckConstraint("register_evidence_sha256 ~ '^[a-f0-9]{64}$'", name="register_digest"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint("issued_at <= proposed_at", name="issue_time"),
        CheckConstraint("proposal_revision > 0", name="proposal_revision"),
    )

    purchase_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_purchase.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    proposal_revision: Mapped[int] = mapped_column(primary_key=True)
    issuer_terms_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_issuer_approval.terms_id", ondelete="RESTRICT")
    )
    register_evidence_id: Mapped[UUID]
    register_evidence_sha256: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    proposed_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    proposer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    proposal_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceShareCapitalIssuanceConfirmation(Base):
    __tablename__ = "uvse_finance_share_capital_issuance_confirmation"
    __table_args__ = (
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        ForeignKeyConstraint(
            ["purchase_id", "proposal_revision"],
            [
                "uvse_finance_share_capital_issuance.purchase_id",
                "uvse_finance_share_capital_issuance.proposal_revision",
            ],
            name="fk_share_capital_issuance_proposal_revision",
            ondelete="RESTRICT",
        ),
    )

    purchase_id: Mapped[UUID] = mapped_column(primary_key=True)
    proposal_revision: Mapped[int]
    confirmed_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    confirmation_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
