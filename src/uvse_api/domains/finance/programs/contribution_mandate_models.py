"""Evidence of the separate owner authorization for recurring Grow savings."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceGrowContributionMandate(Base):
    __tablename__ = "uvse_finance_grow_contribution_mandate"
    __table_args__ = (
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint("security_version > 0 AND pin_revision > 0", name="proof_revision"),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= authorized_at AND revoked_audit_id IS NOT NULL)",
            name="revocation",
        ),
        ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "identity_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name="fk_grow_contribution_mandate_enrollment",
            ondelete="RESTRICT",
        ),
        Index("ix_grow_contribution_mandate_owner", "program_id", "identity_id", "authorized_at"),
        Index(
            "uq_grow_contribution_mandate_current",
            "enrollment_id",
            unique=True,
            postgresql_where="revoked_at IS NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    enrollment_id: Mapped[UUID]
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    acceptance_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_program_terms_acceptance.id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    security_version: Mapped[int]
    pin_revision: Mapped[int]
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorized_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
