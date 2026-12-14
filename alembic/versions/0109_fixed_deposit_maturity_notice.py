"""Admit a fixed-deposit maturity notice without rewriting inbox history."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0109_fixed_deposit_maturity_notice"
down_revision: str | None = "0107_mgr_voluntary_exit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_notification_inbox"
_CONSTRAINT = "ck_uvse_notification_inbox_notice_kind"
_KIND = "finance.savings.fixed_deposit_matured"


def _notice_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conname = :constraint AND conrelid = 'uvse_notification_inbox'::regclass"
        ),
        {"constraint": _CONSTRAINT},
    )
    if not isinstance(expression, str):
        raise RuntimeError("notification notice-kind constraint is missing")
    return expression


def _replace(expression: str) -> None:
    op.drop_constraint(op.f(_CONSTRAINT), _TABLE, type_="check")
    op.create_check_constraint(op.f(_CONSTRAINT), _TABLE, expression)


def upgrade() -> None:
    _replace(f"({_notice_expression()}) OR notice_kind = '{_KIND}'")


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE} WHERE notice_kind = :kind)"),
        {"kind": _KIND},
    ):
        raise RuntimeError("fixed-deposit maturity inbox history prevents downgrade")
    expression = _notice_expression()
    previous, operator, terminal = expression[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_KIND}'::text)":
        raise RuntimeError("fixed-deposit maturity notice constraint has changed")
    _replace(previous)
