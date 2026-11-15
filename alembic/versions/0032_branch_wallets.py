"""Permit scoped Branch wallets in the existing purpose-safe wallet table."""

from collections.abc import Sequence

from alembic import op

revision: str = "0032_branch_wallets"
down_revision: str | None = "0031_contribution_notifications"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_uvse_finance_wallet_owner"), "uvse_finance_wallet", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_finance_wallet_owner"),
        "uvse_finance_wallet",
        "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR "
        "(identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('branch','cbo','group') AND purpose = 'general')",
    )


def downgrade() -> None:
    from sqlalchemy import text

    connection = op.get_bind()
    branch_wallets = connection.execute(
        text(
            "SELECT count(*) FROM uvse_finance_wallet "
            "WHERE organization_kind = 'branch' AND organization_id IS NOT NULL"
        )
    ).scalar_one()
    if branch_wallets:
        raise RuntimeError("Cannot remove Branch wallet support while Branch wallets exist")
    op.drop_constraint(op.f("ck_uvse_finance_wallet_owner"), "uvse_finance_wallet", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_finance_wallet_owner"),
        "uvse_finance_wallet",
        "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR "
        "(identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('cbo','group') AND purpose = 'general')",
    )
