"""Immutable governance and member assent for a non-posting MGR CBO guarantee."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

_COMMITMENT = "uvse_finance_mgr_cbo_guarantee_commitment"
_AUDIT = "uvse_audit_record.id"
_IDENTITY = "uvse_identity.id"
_LOGIN = "uvse_session.id"
_ASSIGNMENT = "uvse_admin_assignment.id"
_MEMBERSHIP = "uvse_membership.id"
_ORGANIZATION = "uvse_organization.id"


class MerryGoRoundCboGuaranteeCommitment(Base):
    """One immutable proposed version for one exact assessed obligation."""

    __tablename__ = _COMMITMENT
    __table_args__ = (
        UniqueConstraint("obligation_id", "revision", name="uq_mgr_cbo_guarantee_revision"),
        CheckConstraint("revision > 0 AND membership_version > 0", name="revision"),
        CheckConstraint(
            "principal_minor > 0 AND principal_minor <= outstanding_minor", name="amount"
        ),
        CheckConstraint(
            "(proposer_audience = 'admin' AND proposer_assignment_id IS NOT NULL) OR "
            "(proposer_audience = 'client' AND proposer_assignment_id IS NULL AND proposer_id = member_id)",
            name="proposer",
        ),
        CheckConstraint(
            "terms_sha256 ~ '^[0-9a-f]{64}$' AND agreement_sha256 ~ '^[0-9a-f]{64}$'",
            name="digests",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT")
    )
    revision: Mapped[int]
    member_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(ForeignKey(_MEMBERSHIP, ondelete="RESTRICT"))
    membership_version: Mapped[int]
    group_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    cbo_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    savings_allocation_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_mgr_savings_recovery_application.allocation_id", ondelete="RESTRICT"
        )
    )
    outstanding_minor: Mapped[int] = mapped_column(BigInteger)
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    installments: Mapped[list[dict[str, str | int]]] = mapped_column(JSONB)
    agreement_evidence_id: Mapped[UUID]
    agreement_sha256: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    proposer_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    proposer_audience: Mapped[str] = mapped_column(String(8))
    proposer_assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(_ASSIGNMENT, ondelete="RESTRICT")
    )
    proposer_session_id: Mapped[UUID] = mapped_column(ForeignKey(_LOGIN, ondelete="RESTRICT"))
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True)


class MerryGoRoundCboGuaranteeVote(Base):
    """The decision of one exact incumbent office without substitutes."""

    __tablename__ = "uvse_finance_mgr_cbo_guarantee_vote"
    __table_args__ = (
        UniqueConstraint("commitment_id", "voter_id", name="uq_mgr_cbo_guarantee_voter"),
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint("membership_version > 0 AND appointment_version > 0", name="version"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{_COMMITMENT}.id", ondelete="RESTRICT"), primary_key=True
    )
    office: Mapped[str] = mapped_column(String(24), primary_key=True)
    voter_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(ForeignKey(_MEMBERSHIP, ondelete="RESTRICT"))
    membership_version: Mapped[int]
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    appointment_version: Mapped[int]
    session_id: Mapped[UUID] = mapped_column(ForeignKey(_LOGIN, ondelete="RESTRICT"))
    decision: Mapped[str] = mapped_column(String(12))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    voted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True)


class MerryGoRoundCboGuaranteeAssent(Base):
    """The affected member's exact signed decision before any later use."""

    __tablename__ = "uvse_finance_mgr_cbo_guarantee_assent"
    __table_args__ = (
        CheckConstraint("decision IN ('accepted','declined')", name="decision"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{_COMMITMENT}.id", ondelete="RESTRICT"), primary_key=True
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    session_id: Mapped[UUID] = mapped_column(ForeignKey(_LOGIN, ondelete="RESTRICT"))
    decision: Mapped[str] = mapped_column(String(12))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True)


class MerryGoRoundCboGuaranteeDelivery(Base):
    """One private delivery of the exact written agreement to the signing session."""

    __tablename__ = "uvse_finance_mgr_cbo_guarantee_delivery"
    __table_args__ = (CheckConstraint("agreement_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),)

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{_COMMITMENT}.id", ondelete="RESTRICT"), primary_key=True
    )
    session_id: Mapped[UUID] = mapped_column(
        ForeignKey(_LOGIN, ondelete="RESTRICT"), primary_key=True
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    agreement_sha256: Mapped[str] = mapped_column(String(64))
    delivered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True)
