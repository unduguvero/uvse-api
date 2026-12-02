"""Allow a private notice after a personal-goal withdrawal is posted."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0074_goal_withdrawal_notice"
down_revision: str | None = "0073_goal_withdrawal_quota"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KIND = "'finance.contribution.goal_withdrawal_posted'"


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


def _without_goal_notice(expression: str) -> str:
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
    if last_or < 0 or _NOTICE_KIND not in value[last_or:]:
        raise RuntimeError("goal withdrawal notice constraint extension is missing")
    return value[:last_or].strip()


def upgrade() -> None:
    _replace_notice_constraint(
        f"({_notice_constraint_expression()}) OR notice_kind = {_NOTICE_KIND}"
    )


def downgrade() -> None:
    exists = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_notification_inbox "
            f"WHERE notice_kind = {_NOTICE_KIND})"
        )
    )
    if exists:
        raise RuntimeError("goal withdrawal notice history must be retained before downgrade")
    _replace_notice_constraint(_without_goal_notice(_notice_constraint_expression()))
