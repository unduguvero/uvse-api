"""Invitations bind a random proof to one email, role, audience and actual scope."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class Invitation(Base):
    __tablename__ = "uvse_invitation"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["issuer_assignment_id", "issuer_user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["issuer_platform_grant_id", "issuer_user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(issuer_assignment_id IS NOT NULL AND issuer_platform_grant_id IS NULL) OR "
            "(issuer_assignment_id IS NULL AND issuer_platform_grant_id IS NOT NULL)",
            name="issuer_authority",
        ),
        CheckConstraint(
            "(target_role = 'member' AND audience = 'client' AND organization_kind IN ('cbo','group')) OR "
            "(target_role = 'foundation_admin' AND audience = 'admin' AND organization_kind = 'foundation') OR "
            "(target_role = 'branch_admin' AND audience = 'admin' AND organization_kind = 'branch') OR "
            "(target_role = 'cbo_admin' AND audience = 'admin' AND organization_kind = 'cbo') OR "
            "(target_role = 'group_leader' AND audience = 'admin' AND organization_kind = 'group')",
            name="role_scope_audience",
        ),
        CheckConstraint(
            "recipient_email = lower(btrim(recipient_email)) AND "
            "length(recipient_email) BETWEEN 3 AND 254",
            name="recipient_email",
        ),
        CheckConstraint("proof_digest ~ '^[0-9a-f]{64}$'", name="proof_digest"),
        CheckConstraint("state IN ('pending','accepted','declined','revoked')", name="state"),
        CheckConstraint("revision > 0", name="revision"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint(
            "(state = 'accepted' AND accepted_by IS NOT NULL AND accepted_at IS NOT NULL) OR "
            "(state <> 'accepted' AND accepted_by IS NULL AND accepted_at IS NULL)",
            name="acceptance",
        ),
        CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="revocation"),
        CheckConstraint(
            "(state = 'declined' AND declined_by IS NOT NULL AND declined_at IS NOT NULL) OR "
            "(state <> 'declined' AND declined_by IS NULL AND declined_at IS NULL)",
            name="decline",
        ),
        CheckConstraint("declined_at IS NULL OR declined_at >= created_at", name="decline_time"),
        Index("ix_invitation_organization_created", "organization_id", "created_at"),
        Index(
            "ix_invitation_recipient_audience_state_id",
            "recipient_email",
            "audience",
            "target_role",
            "state",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    recipient_email: Mapped[str] = mapped_column(String(254))
    audience: Mapped[str] = mapped_column(String(16))
    target_role: Mapped[str] = mapped_column(String(32))
    organization_id: Mapped[UUID]
    organization_kind: Mapped[str] = mapped_column(String(16))
    issuer_user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    issuer_assignment_id: Mapped[UUID | None]
    issuer_platform_grant_id: Mapped[UUID | None]
    proof_digest: Mapped[str] = mapped_column(String(64), unique=True)
    revision: Mapped[int] = mapped_column(default=1, server_default="1")
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    accepted_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    declined_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    declined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    latest_delivery_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_email_delivery.id", ondelete="RESTRICT")
    )
