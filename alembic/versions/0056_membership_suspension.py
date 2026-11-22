"""Add reversible membership suspension while retaining current membership uniqueness.

Revision ID: 0056_membership_suspension
Revises: 0055_contribution_closeout
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0056_membership_suspension"
down_revision: str | None = "0055_contribution_closeout"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("uq_membership_current", table_name="uvse_membership")
    op.create_index(
        "uq_membership_current",
        "uvse_membership",
        ["user_id", "cbo_id", "group_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('pending','active','suspended')"),
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("ck_uvse_membership_state"), "uvse_membership", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_membership_state"),
        "uvse_membership",
        "state IN ('pending','active','suspended','revoked')",
    )


def downgrade() -> None:
    suspended_count = op.get_bind().scalar(
        sa.text("SELECT count(*) FROM uvse_membership WHERE state = 'suspended'")
    )
    if suspended_count:
        raise RuntimeError("Cannot downgrade while suspended memberships exist")

    op.drop_index("uq_membership_current", table_name="uvse_membership")
    op.create_index(
        "uq_membership_current",
        "uvse_membership",
        ["user_id", "cbo_id", "group_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('pending','active')"),
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("ck_uvse_membership_state"), "uvse_membership", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_membership_state"),
        "uvse_membership",
        "state IN ('pending','active','revoked')",
    )
