"""Persist Group placement requests for existing CBO members.

Revision ID: 0018_group_placement_requests
Revises: 0017_factor_recovery
"""

import sqlalchemy as sa

from alembic import op

revision = "0018_group_placement_requests"
down_revision = "0017_factor_recovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_group_placement_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "state IN ('pending','approved','rejected','cancelled')",
            name=op.f("ck_uvse_group_placement_request_state"),
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decided_by IS NULL) OR "
            "(state IN ('approved','rejected','cancelled') AND decided_at IS NOT NULL AND decided_by IS NOT NULL)",
            name=op.f("ck_uvse_group_placement_request_decision"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_group_placement_request_version")),
        sa.ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_group_placement_request_membership_id_uvse_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["group_id", "cbo_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_uvse_group_placement_request_group_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_group_placement_request_decided_by_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_group_placement_request")),
    )
    op.create_index(
        "uq_group_placement_request_pending_membership",
        "uvse_group_placement_request",
        ["membership_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index(
        "ix_group_placement_request_group_state_id",
        "uvse_group_placement_request",
        ["group_id", "state", "id"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM uvse_group_placement_request)")):
        raise RuntimeError("group placement request history prevents downgrade")
    op.drop_index(
        "ix_group_placement_request_group_state_id", table_name="uvse_group_placement_request"
    )
    op.drop_index(
        "uq_group_placement_request_pending_membership", table_name="uvse_group_placement_request"
    )
    op.drop_table("uvse_group_placement_request")
