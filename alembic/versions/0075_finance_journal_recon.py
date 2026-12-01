"""Persist findings for posted journal batches with unequal totals."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0075_finance_journal_recon"
down_revision: str | None = "0074_goal_withdrawal_notice"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_FINDING_TYPE_CONSTRAINT = "ck_uvse_finance_reconciliation_finding_finding_type"
_JOURNAL_FINDING_TYPE = "journal_batch_unbalanced"


def upgrade() -> None:
    op.add_column(
        "uvse_finance_reconciliation_finding",
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
    )
    has_invalid_finding_target = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_reconciliation_finding WHERE "
            "(finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch') "
            "AND (wallet_id IS NULL OR journal_batch_id IS NOT NULL)) OR "
            "(finding_type = 'journal_batch_unbalanced' AND "
            "(wallet_id IS NOT NULL OR journal_batch_id IS NULL)))"
        )
    )
    if has_invalid_finding_target:
        raise RuntimeError("Existing finance reconciliation findings have invalid target links")
    op.create_foreign_key(
        op.f("fk_uvse_finance_reconciliation_finding_journal_batch_id_uvse_finance_journal_batch"),
        "uvse_finance_reconciliation_finding",
        "uvse_finance_journal_batch",
        ["journal_batch_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.drop_constraint(
        op.f(_FINDING_TYPE_CONSTRAINT),
        "uvse_finance_reconciliation_finding",
        type_="check",
    )
    op.create_check_constraint(
        op.f(_FINDING_TYPE_CONSTRAINT),
        "uvse_finance_reconciliation_finding",
        "finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch',"
        f"'{_JOURNAL_FINDING_TYPE}')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_reconciliation_finding_finding_target"),
        "uvse_finance_reconciliation_finding",
        "(finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch') "
        "AND wallet_id IS NOT NULL AND journal_batch_id IS NULL) OR "
        "(finding_type = 'journal_batch_unbalanced' AND wallet_id IS NULL "
        "AND journal_batch_id IS NOT NULL)",
    )
    op.create_index(
        "uq_finance_reconciliation_active_journal_type",
        "uvse_finance_reconciliation_finding",
        ["journal_batch_id", "finding_type"],
        unique=True,
        postgresql_where=sa.text("state = 'open' AND journal_batch_id IS NOT NULL"),
    )


def downgrade() -> None:
    has_journal_findings = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_reconciliation_finding "
            f"WHERE finding_type = '{_JOURNAL_FINDING_TYPE}')"
        )
    )
    if has_journal_findings:
        raise RuntimeError("Journal reconciliation finding history must be retained")
    op.drop_index(
        "uq_finance_reconciliation_active_journal_type",
        table_name="uvse_finance_reconciliation_finding",
    )
    op.drop_constraint(
        op.f("fk_uvse_finance_reconciliation_finding_journal_batch_id_uvse_finance_journal_batch"),
        "uvse_finance_reconciliation_finding",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f(_FINDING_TYPE_CONSTRAINT),
        "uvse_finance_reconciliation_finding",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_reconciliation_finding_finding_target"),
        "uvse_finance_reconciliation_finding",
        type_="check",
    )
    op.drop_column("uvse_finance_reconciliation_finding", "journal_batch_id")
    op.create_check_constraint(
        op.f(_FINDING_TYPE_CONSTRAINT),
        "uvse_finance_reconciliation_finding",
        "finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch')",
    )
