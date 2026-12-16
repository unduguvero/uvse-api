"""Record a never-dispatched STK intent when its wallet owner has closed."""

from alembic import op

revision: str = "0177_stk_closed_owner"
down_revision: str | None = "0176_closed_membership_admission"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_deposit_intent"
_CONSTRAINT = "ck_uvse_finance_deposit_intent_dispatch_state"
_READY_OR_ATTEMPTED = (
    "(state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
    "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
    "AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)"
)
_NEVER_DISPATCHED = (
    "(state = 'failed' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL "
    "AND {reason} "
    "AND merchant_request_id IS NULL AND checkout_request_id IS NULL "
    "AND provider_receipt_id IS NULL AND settled_audit_id IS NULL)"
)


def upgrade() -> None:
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.create_check_constraint(
        op.f(_CONSTRAINT),
        _TABLE,
        f"(({_READY_OR_ATTEMPTED}) AND failure_code IS DISTINCT FROM "
        "'member_closed_before_dispatch') OR "
        + _NEVER_DISPATCHED.format(
            reason="failure_code IS NOT NULL AND "
            "failure_code IN ('wallet_closed_before_dispatch','member_closed_before_dispatch')"
        ),
    )


def downgrade() -> None:
    op.execute(
        """
        LOCK TABLE uvse_finance_deposit_intent IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_deposit_intent
                WHERE failure_code = 'member_closed_before_dispatch') THEN
                RAISE EXCEPTION 'Never-dispatched STK history for closed members must be retained';
            END IF;
        END $$;
        """
    )
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.create_check_constraint(
        op.f(_CONSTRAINT),
        _TABLE,
        _READY_OR_ATTEMPTED
        + " OR "
        + _NEVER_DISPATCHED.format(
            reason="failure_code IS NOT DISTINCT FROM 'wallet_closed_before_dispatch'"
        ),
    )
