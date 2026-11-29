"""Protect the approved MGR recipient sequence from mutation.

Revision ID: 0068_mgr_order_immutability
Revises: 0067_fin_activation_fee
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0068_mgr_order_immutability"
down_revision: str | None = "0067_fin_activation_fee"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION uvse_finance_guard_mgr_order_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            program_state text;
        BEGIN
            IF TG_OP = 'INSERT' THEN
                SELECT state INTO program_state
                FROM uvse_finance_contribution_program
                WHERE id = NEW.program_id
                FOR UPDATE;
                IF program_state IS DISTINCT FROM 'proposed' THEN
                    RAISE EXCEPTION 'Merry-go-round recipient order is immutable'
                        USING ERRCODE = '55000';
                END IF;
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Merry-go-round recipient order is immutable'
                USING ERRCODE = '55000';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_uvse_finance_mgr_order_immutable
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_merry_go_round_recipient
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_order_immutable()
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_order_history = bind.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_recipient)")
    )
    if has_order_history:
        raise RuntimeError("Merry-go-round recipient order protection cannot be safely downgraded")
    op.execute(
        "DROP TRIGGER trg_uvse_finance_mgr_order_immutable ON uvse_finance_merry_go_round_recipient"
    )
    op.execute("DROP FUNCTION uvse_finance_guard_mgr_order_immutable()")
