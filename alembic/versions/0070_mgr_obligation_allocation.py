"""Allocate fully funded MGR obligations to capital, savings, and cycle pot."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0070_mgr_obligation_allocation"
down_revision: str | None = "0069_mgr_per_rotation_sequence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "uvse_finance_merry_go_round_obligation_allocation"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("cycle_id", sa.Uuid(), nullable=False),
        sa.Column("participation_id", sa.Uuid(), nullable=False),
        sa.Column("member_identity_id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column("escrow_account_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("share_capital_minor", sa.BigInteger(), nullable=False),
        sa.Column("cbo_savings_minor", sa.BigInteger(), nullable=False),
        sa.Column("cycle_pot_minor", sa.BigInteger(), nullable=False),
        sa.Column("share_capital_account_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_savings_account_id", sa.Uuid(), nullable=False),
        sa.Column("cycle_pot_account_id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "amount_minor > 0 AND amount_minor % 4 = 0",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_amount_exact_split"),
        ),
        sa.CheckConstraint(
            "share_capital_minor > 0 AND cbo_savings_minor > 0 AND cycle_pot_minor > 0",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_split_positive"),
        ),
        sa.CheckConstraint(
            "share_capital_minor * 2 = amount_minor",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_share_capital_split"),
        ),
        sa.CheckConstraint(
            "cbo_savings_minor * 4 = amount_minor",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_cbo_savings_split"),
        ),
        sa.CheckConstraint(
            "cycle_pot_minor * 4 = amount_minor",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_cycle_pot_split"),
        ),
        sa.CheckConstraint(
            "amount_minor = share_capital_minor + cbo_savings_minor + cycle_pot_minor",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_split_conservation"),
        ),
        sa.CheckConstraint(
            "share_capital_account_id <> cbo_savings_account_id AND "
            "share_capital_account_id <> cycle_pot_account_id AND "
            "cbo_savings_account_id <> cycle_pot_account_id",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_distinct_accounts"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'",
            name=op.f("ck_uvse_finance_merry_go_round_obligation_allocation_currency"),
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_contribution_program.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_program_id_uvse_finance_contribution_program"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"],
            ["uvse_finance_contribution_cycle.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_cycle_id_uvse_finance_contribution_cycle"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_participation_id_uvse_finance_contribution_participation"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["member_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_member_identity_id_uvse_identity"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id"],
            ["uvse_organization.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_branch_organization_id_uvse_organization"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id"],
            ["uvse_organization.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_cbo_organization_id_uvse_organization"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["escrow_account_id"],
            ["uvse_finance_contribution_escrow.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_escrow_account_id_uvse_finance_contribution_escrow"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["share_capital_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_share_capital_account_id_uvse_finance_account"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["cbo_savings_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_cbo_savings_account_id_uvse_finance_account"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["cycle_pot_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_cycle_pot_account_id_uvse_finance_account"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_journal_batch_id_uvse_finance_journal_batch"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_merry_go_round_obligation_allocation_audit_record_id_uvse_audit_record"
            ),
        ),
        sa.PrimaryKeyConstraint(
            "id", name=op.f("pk_uvse_finance_merry_go_round_obligation_allocation")
        ),
        sa.UniqueConstraint(
            "cycle_id",
            "participation_id",
            name=op.f("uq_uvse_mgr_obligation_allocation_cycle_participation"),
        ),
    )
    op.create_index(
        "ix_uvse_mgr_obligation_allocation_cycle",
        TABLE,
        ["cycle_id", "created_at"],
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_mgr_obligation_allocation_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'merry_go_round_obligation_allocation_immutable';
        END;
        $$;
        CREATE TRIGGER trg_uvse_finance_mgr_obligation_allocation_immutable
        BEFORE UPDATE OR DELETE ON {TABLE}
        FOR EACH ROW
        EXECUTE FUNCTION uvse_finance_mgr_obligation_allocation_immutable();
        """
    )


def downgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {TABLE} LIMIT 1) THEN
                RAISE EXCEPTION 'cannot remove posted MGR allocation history';
            END IF;
        END;
        $$;
        """
    )
    op.execute(f"DROP TRIGGER trg_uvse_finance_mgr_obligation_allocation_immutable ON {TABLE}")
    op.execute("DROP FUNCTION uvse_finance_mgr_obligation_allocation_immutable()")
    op.drop_index("ix_uvse_mgr_obligation_allocation_cycle", table_name=TABLE)
    op.drop_table(TABLE)
