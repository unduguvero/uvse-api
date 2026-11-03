"""Immutable completion evidence; never a bearer, seed, PIN or recovery-code cache."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class OnboardingCompletion(Base):
    __tablename__ = "uvse_onboarding_completion"
    __table_args__ = (
        UniqueConstraint("id", "user_id"),
        ForeignKeyConstraint(
            ["confirmation_session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["invitation_id", "user_id"],
            ["uvse_registration_receipt.invitation_id", "uvse_registration_receipt.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["platform_grant_id", "user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "(source_type='invitation' AND invitation_id IS NOT NULL AND binding_id IS NOT NULL "
            "AND bootstrap_audit_id IS NULL AND organization_id IS NOT NULL "
            "AND invitation_revision IS NOT NULL AND invitation_revision > 0 "
            "AND placement_version IS NOT NULL AND placement_version > 0 AND platform_grant_id IS NULL "
            "AND ((audience='client' AND target_role='member' AND membership_id IS NOT NULL AND assignment_id IS NULL) "
            "OR (audience='admin' AND target_role IN ('foundation_admin','branch_admin','cbo_admin','group_leader') "
            "AND membership_id IS NULL AND assignment_id IS NOT NULL))) OR "
            "(source_type='bootstrap' AND audience='admin' AND target_role='platform_admin' "
            "AND invitation_id IS NULL AND binding_id IS NULL AND bootstrap_audit_id IS NOT NULL "
            "AND organization_id IS NULL AND invitation_revision IS NULL AND placement_version IS NULL "
            "AND membership_id IS NULL AND assignment_id IS NULL AND platform_grant_id IS NOT NULL)",
            name="source_authority",
        ),
        CheckConstraint("confirmed_state_version > 0 AND security_version > 0", name="versions"),
        CheckConstraint("key_digest ~ '^[0-9a-f]{64}$'", name="key_digest"),
        CheckConstraint("request_fingerprint ~ '^[0-9a-f]{64}$'", name="fingerprint"),
        CheckConstraint("confirmed_evidence_digest ~ '^[0-9a-f]{64}$'", name="evidence_digest"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), unique=True
    )
    audience: Mapped[str] = mapped_column(String(16))
    source_type: Mapped[str] = mapped_column(String(16))
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    invitation_id: Mapped[UUID | None]
    binding_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_onboarding_binding.id", ondelete="RESTRICT")
    )
    bootstrap_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    membership_id: Mapped[UUID | None]
    assignment_id: Mapped[UUID | None]
    platform_grant_id: Mapped[UUID | None]
    target_role: Mapped[str] = mapped_column(String(32))
    invitation_revision: Mapped[int | None]
    placement_version: Mapped[int | None]
    confirmed_state_version: Mapped[int] = mapped_column(BigInteger)
    confirmed_evidence_digest: Mapped[str] = mapped_column(String(64))
    security_version: Mapped[int]
    confirmation_session_id: Mapped[UUID]
    key_digest: Mapped[str] = mapped_column(String(64), unique=True)
    request_fingerprint: Mapped[str] = mapped_column(String(64))
    completed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
