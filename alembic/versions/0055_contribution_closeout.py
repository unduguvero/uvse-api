"""Add audited initiator requests for contribution cycle closeout.

Revision ID: 0055_contribution_closeout
Revises: 0054_group_transfer_provenance
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0055_contribution_closeout"
down_revision: str | None = "0054_group_transfer_provenance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CLOSEOUT_NOTICE_KINDS = (
    "'finance.contribution.closeout_requested',"
    "'finance.contribution.closeout_approved',"
    "'finance.contribution.closeout_declined'",
)
_PREVIOUS_CYCLE_STATES = (
    "'enrolling','scheduled','active','extension_requested','release_pending','completed',"
    "'refund_pending','cancelled','expired'"
)
_CYCLE_STATES = (
    "'enrolling','scheduled','active','extension_requested','completion_requested','end_requested',"
    "'release_pending','completed','refund_pending','cancelled','expired'"
)


def _notice_constraint_expression() -> str:
    connection = op.get_bind()
    expression = connection.scalar(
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
        raise RuntimeError("closeout notice-kind constraint extension is missing")
    return value[:last_or].strip()


def upgrade() -> None:
    op.drop_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        f"state IN ({_CYCLE_STATES})",
    )
    op.create_table(
        "uvse_finance_contribution_closeout_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cycle_id", sa.Uuid(), nullable=False),
        sa.Column("requester_identity_id", sa.Uuid(), nullable=False),
        sa.Column("requester_person_key", sa.Uuid(), nullable=False),
        sa.Column("request_type", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("reviewed_by", sa.Uuid(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("decision_audit_id", sa.Uuid(), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("request_type IN ('completion','end')", name="request_type"),
        sa.CheckConstraint("state IN ('pending','approved','declined')", name="state"),
        sa.CheckConstraint("length(trim(reason)) BETWEEN 10 AND 500", name="reason"),
        sa.CheckConstraint("version > 0", name="version"),
        sa.CheckConstraint(
            "(state = 'pending' AND reviewed_by IS NULL AND reviewed_at IS NULL AND decision_audit_id IS NULL) OR "
            "(state IN ('approved','declined') AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="review",
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["requester_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["reviewed_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_uvse_contribution_closeout_pending_cycle",
        "uvse_finance_contribution_closeout_request",
        ["cycle_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index(
        "ix_uvse_contribution_closeout_cycle_created",
        "uvse_finance_contribution_closeout_request",
        ["cycle_id", "created_at"],
    )
    previous_notice_expression = _notice_constraint_expression()
    notice_values = ",".join(_CLOSEOUT_NOTICE_KINDS)
    _replace_notice_constraint(
        f"({previous_notice_expression}) OR notice_kind IN ({notice_values})"
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            "DO $$ BEGIN "
            "IF EXISTS (SELECT 1 FROM uvse_finance_contribution_closeout_request) THEN "
            "RAISE EXCEPTION 'Contribution closeout history must be retained before downgrade' "
            "USING ERRCODE = '23514'; END IF; "
            "IF EXISTS (SELECT 1 FROM uvse_finance_contribution_cycle "
            "WHERE state IN ('completion_requested','end_requested')) THEN "
            "RAISE EXCEPTION 'Contribution closeout state must be retained before downgrade' "
            "USING ERRCODE = '23514'; END IF; "
            "IF EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind IN ("
            + ",".join(_CLOSEOUT_NOTICE_KINDS)
            + ")) THEN "
            "RAISE EXCEPTION 'Contribution closeout notification history must be retained before downgrade' "
            "USING ERRCODE = '23514'; END IF; END $$"
        )
    )
    current_notice_expression = _notice_constraint_expression()
    _replace_notice_constraint(_without_last_or_condition(current_notice_expression))
    op.drop_index(
        "ix_uvse_contribution_closeout_cycle_created",
        table_name="uvse_finance_contribution_closeout_request",
    )
    op.drop_index(
        "uq_uvse_contribution_closeout_pending_cycle",
        table_name="uvse_finance_contribution_closeout_request",
    )
    op.drop_table("uvse_finance_contribution_closeout_request")
    op.drop_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        f"state IN ({_PREVIOUS_CYCLE_STATES})",
    )
