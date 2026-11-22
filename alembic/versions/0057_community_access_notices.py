"""Allow notices for membership and Admin assignment lifecycle changes.

Revision ID: 0057_community_access_notices
Revises: 0056_membership_suspension
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0057_community_access_notices"
down_revision: str | None = "0056_membership_suspension"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KINDS = (
    "'community.assignment.revoked'",
    "'community.membership.ended'",
    "'community.membership.suspended'",
    "'community.membership.reactivated'",
)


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
    if last_or < 0:
        raise RuntimeError("community notice constraint extension is missing")
    return value[:last_or].strip()


def upgrade() -> None:
    previous = _notice_constraint_expression()
    notice_values = ",".join(_NOTICE_KINDS)
    _replace_notice_constraint(f"({previous}) OR notice_kind IN ({notice_values})")


def downgrade() -> None:
    existing = op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_notification_inbox "
            "WHERE notice_kind IN (" + ",".join(_NOTICE_KINDS) + "))"
        )
    )
    if existing:
        raise RuntimeError("Community access notice history must be retained before downgrade")
    _replace_notice_constraint(_without_last_or_condition(_notice_constraint_expression()))
