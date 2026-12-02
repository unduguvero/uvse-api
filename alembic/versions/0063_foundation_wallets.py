"""Allow a Foundation to own its scoped general wallet.

Revision ID: 0063_foundation_wallets
Revises: 0062_durable_jobs_leases
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0063_foundation_wallets"
down_revision: str | None = "0062_durable_jobs_leases"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_uvse_finance_wallet_owner"), "uvse_finance_wallet", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_finance_wallet_owner"),
        "uvse_finance_wallet",
        "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR "
        "(identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('foundation','branch','cbo','group') AND purpose = 'general')",
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (
            SELECT 1 FROM uvse_finance_wallet
            WHERE organization_kind = 'foundation' AND organization_id IS NOT NULL
          ) THEN
            RAISE EXCEPTION 'Foundation wallet ownership must be settled before downgrade'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.drop_constraint(op.f("ck_uvse_finance_wallet_owner"), "uvse_finance_wallet", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_finance_wallet_owner"),
        "uvse_finance_wallet",
        "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR "
        "(identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('branch','cbo','group') AND purpose = 'general')",
    )
