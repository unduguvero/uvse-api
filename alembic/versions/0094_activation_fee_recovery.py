"""Preserve exact activation fee refunds and unavailable-source cases."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0094_activation_fee_recovery"
down_revision: str | None = "0093_group_penalty_payment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_activation_fee_recovery"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("activation_fee_id", sa.Uuid(), nullable=False),
        sa.Column("member_user_id", sa.Uuid(), nullable=False),
        sa.Column("original_wallet_id", sa.Uuid(), nullable=True),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "amount_minor BETWEEN 1 AND 59999",
            name=op.f("ck_uvse_finance_activation_fee_recovery_amount"),
        ),
        sa.CheckConstraint(
            "(reason = 'membership_ended' AND journal_batch_id IS NOT NULL "
            "AND original_wallet_id IS NOT NULL) OR "
            "(reason = 'original_wallet_unavailable' AND journal_batch_id IS NULL "
            "AND original_wallet_id IS NOT NULL) OR "
            "(reason = 'installment_evidence_invalid' AND journal_batch_id IS NULL "
            "AND original_wallet_id IS NULL)",
            name=op.f("ck_uvse_finance_activation_fee_recovery_outcome"),
        ),
        sa.ForeignKeyConstraint(
            ["activation_fee_id", "member_user_id"],
            ["uvse_finance_activation_fee.id", "uvse_finance_activation_fee.member_user_id"],
            name="fk_finance_activation_recovery_fee_member",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["original_wallet_id", "member_user_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name="fk_finance_activation_recovery_wallet_member",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f(
                "fk_uvse_finance_activation_fee_recovery_journal_batch_id_uvse_finance_journal_batch"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_finance_activation_fee_recovery_audit_record_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "activation_fee_id", name=op.f("pk_uvse_finance_activation_fee_recovery")
        ),
        sa.UniqueConstraint("journal_batch_id", name="uq_finance_activation_recovery_journal"),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_activation_recovery_audit"),
    )
    op.execute(
        """CREATE FUNCTION uvse_activation_fee_recovery_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Activation fee recovery history is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_activation_fee_recovery_change BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_activation_fee_recovery_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_activation_fee_recovery_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_activation_fee_recovery_history()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Activation fee recovery history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_activation_fee_recovery_history()")
