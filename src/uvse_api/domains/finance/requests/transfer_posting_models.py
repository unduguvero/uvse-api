"""Original personal transfer participants and custody at posting time."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceMemberTransferPosting(Base):
    __tablename__ = "uvse_finance_member_transfer_posting"
    __table_args__ = (
        UniqueConstraint(
            "transfer_id", "destination_wallet_id", name="uq_member_transfer_posting_leg"
        ),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("journal_entry_count >= 2", name="journal_shape"),
        CheckConstraint(
            "sender_id <> recipient_id AND source_ledger_id <> destination_ledger_id",
            name="parties",
        ),
        CheckConstraint(
            "num_nonnulls(recipient_membership_id, recipient_cbo_id, recipient_branch_id) IN (0, 3)",
            name="recipient_scope",
        ),
    )

    allocation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request_allocation.id", ondelete="RESTRICT"), primary_key=True
    )
    transfer_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    original_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    destination_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    sender_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    sender_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    sender_membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    recipient_membership_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    sender_cbo_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    recipient_cbo_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    sender_branch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    recipient_branch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    settled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    journal_entry_count: Mapped[int]
