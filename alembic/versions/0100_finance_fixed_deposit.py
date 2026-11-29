"""Store funded fixed-deposit terms and their single maturity settlement."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0100_finance_fixed_deposit"
down_revision: str | None = "0099_loan_guarantee_withdrawal"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_fixed_deposit"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("liability_account_id", sa.Uuid(), nullable=False),
        sa.Column("funding_journal_id", sa.Uuid(), nullable=False),
        sa.Column("maturity_journal_id", sa.Uuid(), nullable=True),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("interest_minor", sa.BigInteger(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("term_days", sa.Integer(), nullable=False),
        sa.Column("annual_rate_basis_points", sa.Integer(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("funded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("matures_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("matured_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{_TABLE}")),
        sa.ForeignKeyConstraint(
            ["membership_id", "owner_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_fixed_deposit_owner_membership",
        ),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"],
            ["uvse_finance_wallet.id"],
            ondelete="RESTRICT",
            name=op.f(f"fk_{_TABLE}_source_wallet_id_uvse_finance_wallet"),
        ),
        sa.ForeignKeyConstraint(
            ["liability_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f(f"fk_{_TABLE}_liability_account_id_uvse_finance_account"),
        ),
        sa.ForeignKeyConstraint(
            ["funding_journal_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f(f"fk_{_TABLE}_funding_journal_id_uvse_finance_journal_batch"),
        ),
        sa.ForeignKeyConstraint(
            ["maturity_journal_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f(f"fk_{_TABLE}_maturity_journal_id_uvse_finance_journal_batch"),
        ),
        sa.UniqueConstraint("liability_account_id", name=op.f(f"uq_{_TABLE}_liability_account_id")),
        sa.UniqueConstraint("funding_journal_id", name=op.f(f"uq_{_TABLE}_funding_journal_id")),
        sa.UniqueConstraint("maturity_journal_id", name=op.f(f"uq_{_TABLE}_maturity_journal_id")),
        sa.CheckConstraint("currency = 'KES'", name=op.f(f"ck_{_TABLE}_currency")),
        sa.CheckConstraint("policy_version > 0 AND term_days > 0", name=op.f(f"ck_{_TABLE}_terms")),
        sa.CheckConstraint(
            "annual_rate_basis_points BETWEEN 0 AND 10000", name=op.f(f"ck_{_TABLE}_rate")
        ),
        sa.CheckConstraint(
            "principal_minor > 0 AND interest_minor >= 0 AND "
            "interest_minor <= 9223372036854775807 - principal_minor",
            name=op.f(f"ck_{_TABLE}_amounts"),
        ),
        sa.CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_TABLE}_digest")),
        sa.CheckConstraint("matures_at > funded_at", name=op.f(f"ck_{_TABLE}_maturity_time")),
        sa.CheckConstraint(
            "(matured_at IS NULL AND maturity_journal_id IS NULL) OR "
            "(maturity_journal_id IS NOT NULL AND matured_at IS NOT NULL AND matured_at >= matures_at)",
            name=op.f(f"ck_{_TABLE}_maturity_evidence"),
        ),
    )
    op.create_index(
        "ix_fixed_deposit_owner_history", _TABLE, ["owner_identity_id", "funded_at", "id"]
    )
    op.create_index(
        "ix_fixed_deposit_due",
        _TABLE,
        ["matures_at", "id"],
        postgresql_where=sa.text("matured_at IS NULL"),
    )
    op.execute(
        """CREATE FUNCTION uvse_fixed_deposit_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'Funded fixed deposits are immutable' USING ERRCODE = '23514';
            ELSIF TG_OP = 'INSERT' THEN
                IF NEW.matured_at IS NOT NULL OR NEW.maturity_journal_id IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_wallet w
                        JOIN uvse_finance_journal_batch b ON b.id = NEW.funding_journal_id
                        WHERE w.id = NEW.source_wallet_id AND w.identity_id = NEW.owner_identity_id
                          AND w.purpose = 'personal'
                          AND b.source_id = NEW.id AND b.source_type = 'finance.savings.fixed_deposit.funding'
                          AND b.posted_at = NEW.funded_at
                    ) THEN
                    RAISE EXCEPTION 'Fixed deposit must match its original funded wallet' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.matured_at IS NOT NULL OR NEW.matured_at IS NULL
                    OR (to_jsonb(NEW) - ARRAY['matured_at','maturity_journal_id'])
                        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['matured_at','maturity_journal_id'])
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_journal_batch b
                        WHERE b.id = NEW.maturity_journal_id AND b.source_id = NEW.id
                          AND b.source_type = 'finance.savings.fixed_deposit.maturity'
                          AND b.posted_at = NEW.matured_at
                    ) THEN
                    RAISE EXCEPTION 'Only one recorded maturity may settle a fixed deposit' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_fixed_deposit_change BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_fixed_deposit_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_fixed_deposit_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_fixed_deposit_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Fixed-deposit history must be retained before downgrade.")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_fixed_deposit_guard()")
