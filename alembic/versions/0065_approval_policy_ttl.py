"""Version configurable approval expiry with the approved 72-hour default.

Revision ID: 0065_approval_policy_ttl
Revises: 0064_finance_eligibility_policy
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0065_approval_policy_ttl"
down_revision: str | None = "0064_finance_eligibility_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "uvse_finance_approval_policy",
        sa.Column(
            "approval_ttl_seconds",
            sa.Integer(),
            server_default="259200",
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_approval_policy_approval_ttl"),
        "uvse_finance_approval_policy",
        "approval_ttl_seconds > 0",
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_approval_policy "
        "WHERE approval_ttl_seconds <> 259200) THEN "
        "RAISE EXCEPTION 'custom approval expiry history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_approval_policy_approval_ttl"),
        "uvse_finance_approval_policy",
        type_="check",
    )
    op.drop_column("uvse_finance_approval_policy", "approval_ttl_seconds")
