"""Encrypted evidence for an exact collective-goal proposal or installment."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class CollectiveGoalEvidence(Base):
    __tablename__ = "uvse_finance_collective_goal_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "uploader_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_evidence_uploader",
            ondelete="RESTRICT",
        ),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("media_type IN ('image/jpeg', 'image/png')", name="media_type"),
        CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
        UniqueConstraint(
            "goal_id",
            "plan_id",
            "appointment_id",
            "sha256",
            name="uq_collective_evidence_upload",
            postgresql_nulls_not_distinct=True,
        ),
        UniqueConstraint("audit_record_id", name="uq_collective_evidence_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    goal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    # Proposal evidence is bound to the goal. Installment evidence is bound to its exact plan.
    plan_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_collective_goal_plan.id", ondelete="RESTRICT")
    )
    uploader_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(16))
    byte_size: Mapped[int]
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
