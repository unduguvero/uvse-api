"""Allow recipient-bound Merry-Go-Round payouts to wait for review.

Revision ID: 0058_merry_go_round_payout_hold
Revises: 0057_community_access_notices
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0058_merry_go_round_payout_hold"
down_revision: str | None = "0057_community_access_notices"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_payout_ck_uvse_finance_con_51c9"),
        "uvse_finance_contribution_payout",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_payout_state"),
        "uvse_finance_contribution_payout",
        "state IN ('pending_approval','approved','posted','rejected','held_for_review')",
    )


def downgrade() -> None:
    held_exists = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_contribution_payout "
            "WHERE state = 'held_for_review')"
        )
    )
    if held_exists:
        raise RuntimeError("MGR payout review history must be resolved before downgrade")
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_payout_state"),
        "uvse_finance_contribution_payout",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_payout_ck_uvse_finance_con_51c9"),
        "uvse_finance_contribution_payout",
        "state IN ('pending_approval','approved','posted','rejected')",
    )
