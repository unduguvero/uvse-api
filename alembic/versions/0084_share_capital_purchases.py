"""Record direct purchases in member-attributed Branch share capital."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0084_share_capital_purchase"
down_revision: str | None = "0083_grow_terms_acceptance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_share_capital_purchase",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("member_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("units", sa.BigInteger(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("units > 0", name=op.f("ck_uvse_finance_share_capital_purchase_units")),
        sa.CheckConstraint(
            "amount_minor = units * 50000",
            name=op.f("ck_uvse_finance_share_capital_purchase_approved_unit_price"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_share_capital_purchase_currency")
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_share_purchase_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_share_purchase_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_wallet_id", "member_identity_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name=op.f("fk_share_purchase_source_wallet"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f("fk_share_purchase_journal"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_share_purchase_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_share_capital_purchase")),
        sa.UniqueConstraint("journal_batch_id", name=op.f("uq_share_purchase_journal")),
    )
    op.create_index(
        "ix_share_purchase_branch_time",
        "uvse_finance_share_capital_purchase",
        ["branch_organization_id", "created_at"],
    )
    op.create_index(
        "ix_share_purchase_member_time",
        "uvse_finance_share_capital_purchase",
        ["member_identity_id", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_share_capital_purchase_immutable()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Share capital purchase history must be retained'
                USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_share_capital_purchase_immutable
        BEFORE UPDATE OR DELETE ON uvse_finance_share_capital_purchase
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_share_capital_purchase_immutable()
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_share_capital_purchase_no_truncate
        BEFORE TRUNCATE ON uvse_finance_share_capital_purchase
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_share_capital_purchase_immutable()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_share_capital_purchase) THEN
                RAISE EXCEPTION 'Share capital purchase history must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_share_capital_purchase_no_truncate "
        "ON uvse_finance_share_capital_purchase"
    )
    op.execute(
        "DROP TRIGGER uvse_share_capital_purchase_immutable ON uvse_finance_share_capital_purchase"
    )
    op.execute("DROP FUNCTION uvse_guard_share_capital_purchase_immutable()")
    op.drop_index("ix_share_purchase_member_time", table_name="uvse_finance_share_capital_purchase")
    op.drop_index("ix_share_purchase_branch_time", table_name="uvse_finance_share_capital_purchase")
    op.drop_table("uvse_finance_share_capital_purchase")
