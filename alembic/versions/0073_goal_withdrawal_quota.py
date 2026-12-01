"""Add atomic annual quota and immutable personal-goal withdrawal records."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0073_goal_withdrawal_quota"
down_revision: str | None = "0072_finance_savings_account"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_goal_withdrawal_quota",
        sa.Column("member_identity_id", sa.Uuid(), nullable=False),
        sa.Column("calendar_year", sa.Integer(), nullable=False),
        sa.Column("withdrawal_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "calendar_year BETWEEN 1900 AND 9999",
            name=op.f("ck_uvse_finance_goal_withdrawal_quota_calendar_year"),
        ),
        sa.CheckConstraint(
            "withdrawal_count >= 0",
            name=op.f("ck_uvse_finance_goal_withdrawal_quota_withdrawal_count"),
        ),
        sa.ForeignKeyConstraint(
            ["member_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_quota_member_identity_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint(
            "member_identity_id",
            "calendar_year",
            name=op.f("pk_uvse_finance_goal_withdrawal_quota"),
        ),
    )
    op.create_table(
        "uvse_finance_goal_withdrawal",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("cycle_id", sa.Uuid(), nullable=False),
        sa.Column("member_identity_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("calendar_year", sa.Integer(), nullable=False),
        sa.Column("timezone_name", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_uvse_finance_goal_withdrawal_amount")),
        sa.CheckConstraint(
            "calendar_year BETWEEN 1900 AND 9999",
            name=op.f("ck_uvse_finance_goal_withdrawal_calendar_year"),
        ),
        sa.CheckConstraint(
            "length(trim(timezone_name)) BETWEEN 1 AND 64",
            name=op.f("ck_uvse_finance_goal_withdrawal_timezone"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_goal_withdrawal_currency")
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_contribution_program.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_goal_withdrawal_program_id_uvse_finance_contribution_program"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"],
            ["uvse_finance_contribution_cycle.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_cycle_id_uvse_finance_contribution_cycle"),
        ),
        sa.ForeignKeyConstraint(
            ["member_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_member_identity_id_uvse_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"],
            ["uvse_finance_wallet.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_destination_wallet_id_uvse_finance_wallet"),
        ),
        sa.ForeignKeyConstraint(
            ["member_identity_id", "calendar_year"],
            [
                "uvse_finance_goal_withdrawal_quota.member_identity_id",
                "uvse_finance_goal_withdrawal_quota.calendar_year",
            ],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_member_year_quota"),
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_goal_withdrawal_journal_batch_id_uvse_finance_journal_batch"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_goal_withdrawal_audit_record_id_uvse_audit_record"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_goal_withdrawal")),
        sa.UniqueConstraint(
            "member_identity_id",
            "idempotency_key",
            name="uq_uvse_goal_withdrawal_member_idempotency",
        ),
    )
    op.create_index(
        "ix_uvse_goal_withdrawal_cycle_created",
        "uvse_finance_goal_withdrawal",
        ["cycle_id", "created_at"],
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_goal_withdrawal_append_only "
        "BEFORE UPDATE OR DELETE ON uvse_finance_goal_withdrawal "
        "FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_goal_withdrawal_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_goal_withdrawal "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    has_withdrawals = op.get_bind().scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM uvse_finance_goal_withdrawal)")
    )
    if has_withdrawals:
        raise RuntimeError("Goal withdrawal history must be retained before downgrade")
    op.execute(
        "DROP TRIGGER uvse_finance_goal_withdrawal_no_truncate ON uvse_finance_goal_withdrawal"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_goal_withdrawal_append_only ON uvse_finance_goal_withdrawal"
    )
    op.drop_index(
        "ix_uvse_goal_withdrawal_cycle_created", table_name="uvse_finance_goal_withdrawal"
    )
    op.drop_table("uvse_finance_goal_withdrawal")
    op.drop_table("uvse_finance_goal_withdrawal_quota")
