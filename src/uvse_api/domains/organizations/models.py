"""Typed independent hierarchy and pending/active/suspended/revoked authority."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class Organization(Base):
    __tablename__ = "uvse_organization"
    __table_args__ = (
        UniqueConstraint("id", "kind", name="uq_organization_id_kind"),
        UniqueConstraint("id", "parent_id", name="uq_organization_id_parent"),
        ForeignKeyConstraint(
            ["parent_id", "parent_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(kind = 'foundation' AND parent_id IS NULL AND parent_kind IS NULL) OR "
            "(kind = 'branch' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'foundation') OR "
            "(kind = 'cbo' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'branch') OR "
            "(kind = 'group' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'cbo')",
            name="hierarchy",
        ),
        CheckConstraint("state IN ('active','inactive')", name="state"),
        CheckConstraint("length(trim(name)) > 0", name="name"),
        CheckConstraint("version > 0", name="version"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    kind: Mapped[str] = mapped_column(String(16))
    parent_id: Mapped[UUID | None]
    parent_kind: Mapped[str | None] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(160))
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    contact_name: Mapped[str | None] = mapped_column(String(160))
    contact_email: Mapped[str | None] = mapped_column(String(254))
    contact_phone: Mapped[str | None] = mapped_column(String(32))
    contact_public: Mapped[bool] = mapped_column(default=False, server_default="false")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AdminAssignment(Base):
    __tablename__ = "uvse_admin_assignment"
    __table_args__ = (
        UniqueConstraint("id", "user_id"),
        ForeignKeyConstraint(
            ["organization_id", "scope_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(role = 'foundation_admin' AND scope_kind = 'foundation') OR "
            "(role = 'branch_admin' AND scope_kind = 'branch') OR "
            "(role = 'cbo_admin' AND scope_kind = 'cbo') OR "
            "(role = 'group_leader' AND scope_kind = 'group')",
            name="role_scope",
        ),
        CheckConstraint("state IN ('pending','active','revoked')", name="state"),
        CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="revocation"),
        CheckConstraint("expires_at IS NULL OR expires_at > starts_at", name="validity"),
        CheckConstraint("version > 0", name="version"),
        Index(
            "uq_admin_assignment_current",
            "user_id",
            "role",
            "organization_id",
            unique=True,
            postgresql_where=text("state IN ('pending','active')"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    organization_id: Mapped[UUID]
    scope_kind: Mapped[str] = mapped_column(String(16))
    role: Mapped[str] = mapped_column(String(32))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")


class Membership(Base):
    __tablename__ = "uvse_membership"
    __table_args__ = (
        UniqueConstraint("id", "user_id"),
        UniqueConstraint("id", "cbo_id", name="uq_membership_id_cbo"),
        ForeignKeyConstraint(
            ["cbo_id", "cbo_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["group_id", "group_parent_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("cbo_kind = 'cbo'", name="cbo_kind"),
        CheckConstraint(
            "(group_id IS NULL AND group_parent_id IS NULL) OR "
            "(group_id IS NOT NULL AND group_parent_id IS NOT NULL AND group_parent_id = cbo_id)",
            name="group_parent",
        ),
        CheckConstraint("state IN ('pending','active','suspended','revoked')", name="state"),
        CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="revocation"),
        CheckConstraint("expires_at IS NULL OR expires_at > starts_at", name="validity"),
        CheckConstraint("version > 0", name="version"),
        Index(
            "uq_membership_current",
            "user_id",
            "cbo_id",
            "group_id",
            unique=True,
            postgresql_where=text("state IN ('pending','active','suspended')"),
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    cbo_id: Mapped[UUID]
    cbo_kind: Mapped[str] = mapped_column(String(16), default="cbo", server_default="cbo")
    group_id: Mapped[UUID | None]
    group_parent_id: Mapped[UUID | None]
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")


class ExecutiveAppointment(Base):
    """A Client member's current or historical office in a CBO or Group."""

    __tablename__ = "uvse_executive_appointment"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "member_user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["appointed_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        CheckConstraint("organization_kind IN ('cbo','group')", name="organization_kind"),
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        CheckConstraint("state IN ('active','revoked')", name="state"),
        CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="revocation"),
        CheckConstraint("version > 0", name="version"),
        Index(
            "uq_executive_appointment_member_org_current",
            "membership_id",
            "organization_id",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
        Index(
            "uq_executive_appointment_office_org_current",
            "organization_id",
            "office",
            unique=True,
            postgresql_where=text("state = 'active'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    membership_id: Mapped[UUID]
    member_user_id: Mapped[UUID]
    organization_id: Mapped[UUID]
    organization_kind: Mapped[str] = mapped_column(String(16))
    office: Mapped[str] = mapped_column(String(24))
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    appointed_by: Mapped[UUID]
    appointed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")


class GroupPlacementRequest(Base):
    """A direct CBO member's request to join one of its Groups."""

    __tablename__ = "uvse_group_placement_request"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["group_id", "cbo_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["source_group_id", "cbo_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_group_placement_request_source_group_cbo",
        ),
        CheckConstraint(
            "source_group_id IS NULL OR source_group_id <> group_id",
            name="distinct_source_destination",
        ),
        CheckConstraint("state IN ('pending','approved','rejected','cancelled')", name="state"),
        CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decided_by IS NULL) OR "
            "(state IN ('approved','rejected','cancelled') AND decided_at IS NOT NULL AND decided_by IS NOT NULL)",
            name="decision",
        ),
        CheckConstraint("version > 0", name="version"),
        Index(
            "uq_group_placement_request_pending_membership",
            "membership_id",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_group_placement_request_group_state_id", "group_id", "state", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    membership_id: Mapped[UUID]
    user_id: Mapped[UUID]
    group_id: Mapped[UUID]
    source_group_id: Mapped[UUID | None]
    cbo_id: Mapped[UUID]
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
