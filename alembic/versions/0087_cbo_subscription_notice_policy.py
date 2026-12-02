"""Add optional reminder and escalation timing to versioned CBO policies."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0087_cbo_sub_notice_policy"
down_revision: str | None = "0086_loan_applications"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_cbo_subscription_policy"
_CONSTRAINT = "ck_uvse_finance_cbo_subscription_policy_notice_schedule"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("reminder_after_days", sa.Integer(), nullable=True))
    op.add_column(_TABLE, sa.Column("escalation_after_days", sa.Integer(), nullable=True))
    op.create_check_constraint(
        op.f(_CONSTRAINT),
        _TABLE,
        "(reminder_after_days IS NULL AND escalation_after_days IS NULL) OR "
        "(reminder_after_days IS NOT NULL AND escalation_after_days IS NOT NULL AND "
        "reminder_after_days > 0 AND escalation_after_days > reminder_after_days "
        "AND escalation_after_days <= 365)",
    )
    op.execute(
        """CREATE FUNCTION uvse_finance_cbo_subscription_notice_guard()
        RETURNS trigger AS $$
        BEGIN
            IF (NEW.reminder_after_days, NEW.escalation_after_days)
               IS DISTINCT FROM (OLD.reminder_after_days, OLD.escalation_after_days)
            THEN
                RAISE EXCEPTION 'CBO subscription notice policy history is immutable'
                  USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_finance_cbo_subscription_notice_immutable "
        f"BEFORE UPDATE OF reminder_after_days, escalation_after_days ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_finance_cbo_subscription_notice_guard()"
    )


def downgrade() -> None:
    retained = op.get_bind().scalar(
        sa.text(f"SELECT 1 FROM {_TABLE} WHERE reminder_after_days IS NOT NULL LIMIT 1")
    )
    if retained:
        raise RuntimeError("CBO subscription notice policy history must be retained")
    op.execute(f"DROP TRIGGER uvse_finance_cbo_subscription_notice_immutable ON {_TABLE}")
    op.execute("DROP FUNCTION uvse_finance_cbo_subscription_notice_guard()")
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.drop_column(_TABLE, "escalation_after_days")
    op.drop_column(_TABLE, "reminder_after_days")
