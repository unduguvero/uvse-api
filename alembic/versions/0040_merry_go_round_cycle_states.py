"""Track scheduled MGR rounds until their approved cycle opens.

Revision ID: 0040_merry_go_round_cycle_states
Revises: 0039_merry_go_round
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0040_merry_go_round_cycle_states"
down_revision: str | None = "0039_merry_go_round"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_finance_merry_go_round_round_state"),
        "uvse_finance_merry_go_round_round",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_merry_go_round_round_state"),
        "uvse_finance_merry_go_round_round",
        "state IN ('scheduled','collecting','release_pending','completed','cancelled')",
    )


def downgrade() -> None:
    has_scheduled = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_round "
            "WHERE state = 'scheduled')"
        )
    )
    if has_scheduled:
        raise RuntimeError("Scheduled merry-go-round rounds cannot be safely downgraded")
    op.drop_constraint(
        op.f("ck_uvse_finance_merry_go_round_round_state"),
        "uvse_finance_merry_go_round_round",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_merry_go_round_round_state"),
        "uvse_finance_merry_go_round_round",
        "state IN ('collecting','release_pending','completed','cancelled')",
    )
