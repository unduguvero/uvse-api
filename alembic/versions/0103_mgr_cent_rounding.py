"""Permit deterministic minor-unit remainders on immutable MGR allocations."""

from collections.abc import Sequence

from alembic import op

revision: str = "0103_mgr_cent_rounding"
down_revision: str | None = "0102_mgr_rotation_enrollment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_merry_go_round_obligation_allocation"
_EXACT_SPLIT = {
    "amount_exact_split": "amount_minor > 0 AND amount_minor % 4 = 0",
    "share_capital_split": "share_capital_minor * 2 = amount_minor",
    "cbo_savings_split": "cbo_savings_minor * 4 = amount_minor",
    "cycle_pot_split": "cycle_pot_minor * 4 = amount_minor",
}
_ROUNDED_SPLIT = {
    "amount_minimum": "amount_minor >= 4",
    "share_capital_split": (
        "share_capital_minor = amount_minor / 2 + CASE WHEN amount_minor % 4 = 1 THEN 1 ELSE 0 END"
    ),
    "cbo_savings_split": (
        "cbo_savings_minor = amount_minor / 4 + CASE WHEN amount_minor % 4 = 3 THEN 1 ELSE 0 END"
    ),
    "cycle_pot_split": (
        "cycle_pot_minor = amount_minor / 4 + CASE WHEN amount_minor % 4 >= 2 THEN 1 ELSE 0 END"
    ),
}


def _replace_checks(current: dict[str, str], replacement: dict[str, str]) -> None:
    for suffix in current:
        op.drop_constraint(op.f(f"ck_{_TABLE}_{suffix}"), _TABLE, type_="check")
    for suffix, condition in replacement.items():
        op.create_check_constraint(op.f(f"ck_{_TABLE}_{suffix}"), _TABLE, condition)


def upgrade() -> None:
    _replace_checks(_EXACT_SPLIT, _ROUNDED_SPLIT)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE} WHERE amount_minor % 4 <> 0 LIMIT 1) THEN
                RAISE EXCEPTION 'cannot downgrade posted MGR rounded allocations';
            END IF;
        END;
        $$;
        """
    )
    _replace_checks(_ROUNDED_SPLIT, _EXACT_SPLIT)
