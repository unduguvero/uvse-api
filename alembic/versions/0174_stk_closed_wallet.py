"""Record an STK intent stopped before dispatch without inventing a provider attempt."""

from alembic import op

revision: str = "0174_stk_closed_wallet"
down_revision: str | None = "0173_correction_independence"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_deposit_intent"
_CONSTRAINT = "ck_uvse_finance_deposit_intent_dispatch_state"
_ORIGINAL = (
    "(state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
    "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
    "AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)"
)


def upgrade() -> None:
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.create_check_constraint(
        op.f(_CONSTRAINT),
        _TABLE,
        _ORIGINAL
        + " OR (state = 'failed' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL "
        "AND failure_code IS NOT DISTINCT FROM 'wallet_closed_before_dispatch' "
        "AND merchant_request_id IS NULL AND checkout_request_id IS NULL "
        "AND provider_receipt_id IS NULL AND settled_audit_id IS NULL)",
    )


def downgrade() -> None:
    op.execute(
        """
        LOCK TABLE uvse_finance_deposit_intent IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_deposit_intent
                WHERE state = 'failed' AND dispatch_attempts = 0) THEN
                RAISE EXCEPTION 'Never-dispatched STK history must be retained';
            END IF;
        END $$;
        """
    )
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.create_check_constraint(op.f(_CONSTRAINT), _TABLE, _ORIGINAL)
