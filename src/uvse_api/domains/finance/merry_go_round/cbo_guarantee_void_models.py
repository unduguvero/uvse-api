"""Retain the cancellation of an unpaid guarantee and its exact CBO refund."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MerryGoRoundCboGuaranteeVoid(Base):
    __tablename__ = "uvse_finance_mgr_cbo_guarantee_void"

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_cbo_guarantee_use.commitment_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    refund_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_refund.id", ondelete="RESTRICT"), unique=True
    )
    reversal_case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_reversal_case.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))
    voided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
