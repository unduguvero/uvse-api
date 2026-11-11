"""Persist scoped CBO and Group executive offices.

Revision ID: 0020_executive_appointments
Revises: 0019_exclusive_account_audiences
"""

import sqlalchemy as sa

from alembic import op

revision = "0020_executive_appointments"
down_revision = "0019_exclusive_account_audiences"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_executive_appointment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("member_user_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_kind", sa.String(length=16), nullable=False),
        sa.Column("office", sa.String(length=24), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="active", nullable=False),
        sa.Column("appointed_by", sa.Uuid(), nullable=False),
        sa.Column(
            "appointed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "organization_kind IN ('cbo','group')",
            name=op.f("ck_uvse_executive_appointment_organization_kind"),
        ),
        sa.CheckConstraint(
            "office IN ('chairperson','secretary','treasurer')",
            name=op.f("ck_uvse_executive_appointment_office"),
        ),
        sa.CheckConstraint(
            "state IN ('active','revoked')", name=op.f("ck_uvse_executive_appointment_state")
        ),
        sa.CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name=op.f("ck_uvse_executive_appointment_revocation"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_executive_appointment_version")),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_executive_appointment_membership_id_uvse_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_executive_appointment_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["appointed_by"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_executive_appointment_appointed_by_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_executive_appointment")),
    )
    op.create_index(
        "uq_executive_appointment_member_org_current",
        "uvse_executive_appointment",
        ["membership_id", "organization_id"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_index(
        "uq_executive_appointment_office_org_current",
        "uvse_executive_appointment",
        ["organization_id", "office"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM uvse_executive_appointment)")):
        raise RuntimeError("executive appointment history prevents downgrade")
    op.drop_index(
        "uq_executive_appointment_office_org_current", table_name="uvse_executive_appointment"
    )
    op.drop_index(
        "uq_executive_appointment_member_org_current", table_name="uvse_executive_appointment"
    )
    op.drop_table("uvse_executive_appointment")
