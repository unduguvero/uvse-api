"""Record payment-aware CBO reminder and escalation evidence."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0091_cbo_subscription_overdue"
down_revision: str | None = "0090_cbo_subscription_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_TABLE = "uvse_finance_cbo_subscription_notice"
_INBOX_TABLE = "uvse_notification_inbox"
_KINDS = (
    "finance.cbo_subscription.overdue_reminder",
    "finance.cbo_subscription.overdue_escalation",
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
        _INBOX_TABLE,
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        _INBOX_TABLE,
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
        raise RuntimeError("CBO subscription notice constraint extension is missing")
    extension = value[last_or + 4 :]
    if not all(kind in extension for kind in _KINDS):
        raise RuntimeError("overdue notice constraint extension does not match this revision")
    return value[:last_or].strip()


def upgrade() -> None:
    op.create_table(
        _NOTICE_TABLE,
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("notice_type", sa.String(12), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("remaining_minor", sa.BigInteger(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("obligation_id", "notice_type"),
        sa.ForeignKeyConstraint(
            ["obligation_id"], ["uvse_finance_cbo_subscription_obligation.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("notice_type IN ('reminder','escalation')", name="notice_type"),
        sa.CheckConstraint("remaining_minor > 0", name="remaining"),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_cbo_sub_notice_audit"),
    )
    op.execute(
        """CREATE FUNCTION uvse_cbo_sub_notice_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'CBO subscription notice evidence is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_notice_change BEFORE UPDATE OR DELETE ON {_NOTICE_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_cbo_sub_notice_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_notice_no_truncate BEFORE TRUNCATE ON {_NOTICE_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_cbo_sub_notice_history()"
    )
    previous = _notice_constraint_expression()
    _replace_notice_constraint(f"({previous}) OR notice_kind IN ('{_KINDS[0]}','{_KINDS[1]}')")


def downgrade() -> None:
    database = op.get_bind()
    if database.scalar(sa.text(f"SELECT 1 FROM {_NOTICE_TABLE} LIMIT 1")) or database.scalar(
        sa.text(
            f"SELECT 1 FROM {_INBOX_TABLE} WHERE notice_kind IN (:reminder,:escalation) LIMIT 1"
        ),
        {"reminder": _KINDS[0], "escalation": _KINDS[1]},
    ):
        raise RuntimeError("CBO subscription notice evidence must be retained")
    _replace_notice_constraint(_without_last_or_condition(_notice_constraint_expression()))
    op.drop_table(_NOTICE_TABLE)
    op.execute("DROP FUNCTION uvse_cbo_sub_notice_history()")
