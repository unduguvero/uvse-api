"""Require approved member enrollment for newly created obligations.

Revision ID: 0035_contribution_enroll
Revises: 0034_contribution_enroll
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0035_contribution_enroll"
down_revision: str | None = "0034_contribution_enroll"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "uvse_finance_contribution_obligation",
        sa.Column("enrollment_required", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_obligation "
        "WHERE enrollment_required = true) OR EXISTS (SELECT 1 FROM uvse_finance_contribution_subscription) THEN "
        "RAISE EXCEPTION 'enrollment contribution history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_column("uvse_finance_contribution_obligation", "enrollment_required")
