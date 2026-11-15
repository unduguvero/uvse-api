"""Persist exact destination legs for split and bulk internal transfers."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0033_transfer_legs"
down_revision: str | None = "0032_branch_wallets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_quote_allocation",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("quote_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("leg_number", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "leg_number BETWEEN 0 AND 99", name="ck_uvse_finance_quote_allocation_leg_number"
        ),
        sa.CheckConstraint("amount_minor > 0", name="ck_uvse_finance_quote_allocation_amount"),
        sa.ForeignKeyConstraint(["quote_id"], ["uvse_finance_quote.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("quote_id", "leg_number", name="uq_finance_quote_allocation_leg"),
        sa.UniqueConstraint(
            "quote_id", "destination_wallet_id", name="uq_finance_quote_allocation_wallet"
        ),
    )
    op.create_table(
        "uvse_finance_request_allocation",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("leg_number", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "leg_number BETWEEN 0 AND 99", name="ck_uvse_finance_request_allocation_leg_number"
        ),
        sa.CheckConstraint("amount_minor > 0", name="ck_uvse_finance_request_allocation_amount"),
        sa.ForeignKeyConstraint(["request_id"], ["uvse_finance_request.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id", "leg_number", name="uq_finance_request_allocation_leg"),
        sa.UniqueConstraint(
            "request_id", "destination_wallet_id", name="uq_finance_request_allocation_wallet"
        ),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_quote_allocation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'finance quote allocations are immutable';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_quote
                WHERE id = NEW.quote_id AND state = 'issued'
            ) THEN
                RAISE EXCEPTION 'finance quote allocation parent is unavailable';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_finance_quote_allocation_immutable
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_quote_allocation
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_quote_allocation();
        CREATE FUNCTION uvse_check_finance_quote_allocation_sum() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE expected_amount bigint;
        DECLARE actual_amount bigint;
        BEGIN
            SELECT amount_minor INTO expected_amount FROM uvse_finance_quote
            WHERE id = NEW.quote_id;
            SELECT COALESCE(SUM(amount_minor), 0) INTO actual_amount
            FROM uvse_finance_quote_allocation WHERE quote_id = NEW.quote_id;
            IF actual_amount <> expected_amount THEN
                RAISE EXCEPTION 'finance quote allocations do not conserve the source amount';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER uvse_finance_quote_allocation_conserves_amount
        AFTER INSERT ON uvse_finance_quote_allocation
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION uvse_check_finance_quote_allocation_sum();
        CREATE FUNCTION uvse_guard_finance_request_allocation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'finance request allocations are immutable';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_request
                WHERE id = NEW.request_id AND state = 'pending_approval'
                  AND journal_batch_id IS NULL
            ) THEN
                RAISE EXCEPTION 'finance request allocation parent is unavailable';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_finance_request_allocation_immutable
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_request_allocation
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_request_allocation();
        CREATE FUNCTION uvse_check_finance_request_allocation_sum() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE expected_amount bigint;
        DECLARE actual_amount bigint;
        BEGIN
            SELECT amount_minor INTO expected_amount FROM uvse_finance_request
            WHERE id = NEW.request_id;
            SELECT COALESCE(SUM(amount_minor), 0) INTO actual_amount
            FROM uvse_finance_request_allocation WHERE request_id = NEW.request_id;
            IF actual_amount <> expected_amount THEN
                RAISE EXCEPTION 'finance request allocations do not conserve the source amount';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER uvse_finance_request_allocation_conserves_amount
        AFTER INSERT ON uvse_finance_request_allocation
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION uvse_check_finance_request_allocation_sum();
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER uvse_finance_request_allocation_immutable ON uvse_finance_request_allocation"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_request_allocation_conserves_amount ON uvse_finance_request_allocation"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_quote_allocation_immutable ON uvse_finance_quote_allocation"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_quote_allocation_conserves_amount ON uvse_finance_quote_allocation"
    )
    op.drop_table("uvse_finance_request_allocation")
    op.drop_table("uvse_finance_quote_allocation")
    op.execute("DROP FUNCTION uvse_guard_finance_request_allocation()")
    op.execute("DROP FUNCTION uvse_guard_finance_quote_allocation()")
    op.execute("DROP FUNCTION uvse_check_finance_request_allocation_sum()")
    op.execute("DROP FUNCTION uvse_check_finance_quote_allocation_sum()")
