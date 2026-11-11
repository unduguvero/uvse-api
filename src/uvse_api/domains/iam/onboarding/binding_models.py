"""Immutable linkage to the exact invitation-created placement, never a replacement."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, String, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class OnboardingBinding(Base):
    __tablename__ = "uvse_onboarding_binding"
    __table_args__ = (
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
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(audience = 'client' AND membership_id IS NOT NULL AND assignment_id IS NULL) OR "
            "(audience = 'admin' AND membership_id IS NULL AND assignment_id IS NOT NULL)",
            name="placement_audience",
        ),
        CheckConstraint(
            "(target_role = 'member' AND audience = 'client' AND organization_kind IN ('cbo','group')) OR "
            "(target_role = 'foundation_admin' AND audience = 'admin' AND organization_kind = 'foundation') OR "
            "(target_role = 'branch_admin' AND audience = 'admin' AND organization_kind = 'branch') OR "
            "(target_role = 'cbo_admin' AND audience = 'admin' AND organization_kind = 'cbo') OR "
            "(target_role = 'group_leader' AND audience = 'admin' AND organization_kind = 'group')",
            name="role_scope_audience",
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    id: Mapped[UUID] = mapped_column(default=uuid4, unique=True)
    invitation_id: Mapped[UUID] = mapped_column(unique=True)
    audience: Mapped[str] = mapped_column(String(16))
    membership_id: Mapped[UUID | None]
    assignment_id: Mapped[UUID | None]
    organization_id: Mapped[UUID]
    organization_kind: Mapped[str] = mapped_column(String(16))
    target_role: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
