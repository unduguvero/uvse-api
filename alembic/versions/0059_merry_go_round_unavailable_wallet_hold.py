"""Allow fully collected MGR rounds to wait for recipient wallet review.

Revision ID: 0059_mgr_unavailable_wallet_hold
Revises: 0058_merry_go_round_payout_hold
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0059_mgr_unavailable_wallet_hold"
down_revision: str | None = "0058_merry_go_round_payout_hold"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_HOLD_NOTICE_KIND = "'finance.contribution.merry_go_round.payout_held'"


def _notice_constraint_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'ck_uvse_notification_inbox_notice_kind' "
            "AND conrelid = 'uvse_notification_inbox'::regclass"
        )
    )
    if not isinstance(expression, str) or not expression.startswith("CHECK ("):
        raise RuntimeError("notification notice-kind constraint is missing or malformed")
    return expression[7:-1]


def _replace_notice_constraint(expression: str) -> None:
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        expression,
    )


def _without_last_or_condition(expression: str) -> str:
    value = expression.strip()
    while value.startswith("(") and value.endswith(")"):
        depth = 0
        quoted = False
        encloses_all = True
        index = 0
        while index < len(value):
            character = value[index]
            if character == "'":
                if quoted and index + 1 < len(value) and value[index + 1] == "'":
                    index += 2
                    continue
                quoted = not quoted
            elif not quoted and character == "(":
                depth += 1
            elif not quoted and character == ")":
                depth -= 1
                if depth == 0 and index != len(value) - 1:
                    encloses_all = False
                    break
            index += 1
        if not encloses_all:
            break
        value = value[1:-1].strip()

    depth = 0
    quoted = False
    last_or = -1
    index = 0
    while index < len(value):
        character = value[index]
        if character == "'":
            if quoted and index + 1 < len(value) and value[index + 1] == "'":
                index += 2
                continue
            quoted = not quoted
        elif not quoted and character == "(":
            depth += 1
        elif not quoted and character == ")":
            depth -= 1
        elif not quoted and depth == 0 and value.startswith(" OR ", index):
            last_or = index
        index += 1
    if last_or < 0 or _HOLD_NOTICE_KIND not in value[last_or:]:
        raise RuntimeError("MGR hold notice constraint extension is missing")
    return value[:last_or].strip()


def upgrade() -> None:
    op.alter_column(
        "uvse_finance_contribution_payout",
        "destination_wallet_id",
        existing_type=sa.Uuid(),
        existing_nullable=False,
        nullable=True,
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_payout_destination_wallet_hold"),
        "uvse_finance_contribution_payout",
        "destination_wallet_id IS NOT NULL OR state = 'held_for_review'",
    )
    _replace_notice_constraint(
        f"({_notice_constraint_expression()}) OR notice_kind = {_HOLD_NOTICE_KIND}"
    )


def downgrade() -> None:
    bind = op.get_bind()
    unresolved_payout_exists = bind.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_contribution_payout "
            "WHERE destination_wallet_id IS NULL)"
        )
    )
    hold_notice_exists = bind.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_notification_inbox "
            f"WHERE notice_kind = {_HOLD_NOTICE_KIND})"
        )
    )
    if unresolved_payout_exists:
        raise RuntimeError(
            "MGR payouts without a destination wallet must be resolved before downgrade"
        )
    if hold_notice_exists:
        raise RuntimeError("MGR hold notification history must be retained before downgrade")

    _replace_notice_constraint(_without_last_or_condition(_notice_constraint_expression()))
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_payout_destination_wallet_hold"),
        "uvse_finance_contribution_payout",
        type_="check",
    )
    op.alter_column(
        "uvse_finance_contribution_payout",
        "destination_wallet_id",
        existing_type=sa.Uuid(),
        existing_nullable=True,
        nullable=False,
    )
