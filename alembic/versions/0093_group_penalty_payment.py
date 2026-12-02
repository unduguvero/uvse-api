"""Retain immutable scoped Group General Funds payment receipts."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0093_group_penalty_payment"
down_revision: str | None = "0092_group_penalty_assessment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_group_penalty_payment"


def upgrade() -> None:
    op.create_table(
        "uvse_finance_group_penalty_payment",
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("debit_limit_policy_id", sa.Uuid(), nullable=True),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_group_penalty_payment_amount")
        ),
        sa.CheckConstraint(
            "source_wallet_id <> destination_wallet_id",
            name=op.f("ck_uvse_finance_group_penalty_payment_distinct_wallets"),
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["uvse_finance_group_penalty_assessment.cycle_participation_id"],
            name=op.f(
                "fk_uvse_finance_group_penalty_payment_assessment_id_uvse_finance_group_penalty_assessment"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_finance_group_penalty_payment_audit_record_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["debit_limit_policy_id"],
            ["uvse_finance_debit_limit_policy.id"],
            name=op.f(
                "fk_uvse_finance_group_penalty_payment_debit_limit_policy_id_uvse_finance_debit_limit_policy"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"],
            ["uvse_finance_wallet.id"],
            name=op.f(
                "fk_uvse_finance_group_penalty_payment_destination_wallet_id_uvse_finance_wallet"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f(
                "fk_uvse_finance_group_penalty_payment_journal_batch_id_uvse_finance_journal_batch"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"],
            ["uvse_finance_wallet.id"],
            name=op.f("fk_uvse_finance_group_penalty_payment_source_wallet_id_uvse_finance_wallet"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "assessment_id", name=op.f("pk_uvse_finance_group_penalty_payment")
        ),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_group_penalty_payment_audit"),
        sa.UniqueConstraint("journal_batch_id", name="uq_finance_group_penalty_payment_journal"),
    )
    op.create_index(
        "ix_finance_group_penalty_payment_wallet_usage",
        "uvse_finance_group_penalty_payment",
        ["source_wallet_id", "posted_at"],
        unique=False,
    )

    op.execute(
        """CREATE FUNCTION uvse_group_penalty_payment_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Group penalty payment history is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_group_penalty_payment_change BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_payment_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_group_penalty_payment_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_payment_history()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Group penalty payment history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_group_penalty_payment_history()")
