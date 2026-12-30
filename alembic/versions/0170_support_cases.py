"""Add encrypted in-app support cases and owner-only update notices."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0170_support_cases"
down_revision: str | None = "0169_capital_case_evidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_support_case"
_MESSAGE = "uvse_support_case_message"
_INBOX = "uvse_notification_inbox"
_NOTICE_CHECK = "ck_uvse_notification_inbox_notice_kind"
_NOTICE_KIND = "support.case.updated"


def _notice_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conrelid = 'uvse_notification_inbox'::regclass AND conname = :name"
        ),
        {"name": _NOTICE_CHECK},
    )
    if not isinstance(expression, str):
        raise RuntimeError("Notification notice-kind constraint is missing")
    return expression


def _replace_notice_constraint(expression: str) -> None:
    op.drop_constraint(op.f(_NOTICE_CHECK), _INBOX, type_="check")
    op.create_check_constraint(op.f(_NOTICE_CHECK), _INBOX, expression)


def _reference(name: str, table: str) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=False,
    )


def upgrade() -> None:
    _replace_notice_constraint(f"({_notice_expression()}) OR notice_kind IN ('{_NOTICE_KIND}')")
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("owner_id", "uvse_identity"),
        sa.Column("subject_ciphertext", sa.Text(), nullable=False),
        sa.Column("state", sa.String(8), server_default="open", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("state IN ('open','closed')", name="state"),
        sa.CheckConstraint("version > 0", name="version"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_time"),
    )
    op.create_index("ix_support_case_owner_updated", _CASE, ["owner_id", "updated_at", "id"])
    op.create_index(
        "ix_support_case_queue_updated",
        _CASE,
        ["state", "updated_at", "id"],
        postgresql_where=sa.text("state = 'open'"),
    )
    op.create_table(
        _MESSAGE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("case_id", _CASE),
        _reference("sender_id", "uvse_identity"),
        sa.Column("sender", sa.String(8), nullable=False),
        sa.Column("case_version", sa.Integer(), nullable=False),
        sa.Column("body_ciphertext", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("sender IN ('member','support')", name="sender"),
        sa.CheckConstraint("case_version > 0", name="case_version"),
        sa.UniqueConstraint("case_id", "case_version", name="uq_support_case_message_version"),
    )
    op.create_index("ix_support_case_message_history", _MESSAGE, ["case_id", "case_version"])
    op.execute(f"""
        CREATE FUNCTION uvse_support_case_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' OR TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Support case history is retained' USING ERRCODE = '23514';
            END IF;
            IF NEW.id <> OLD.id OR NEW.owner_id <> OLD.owner_id
              OR NEW.subject_ciphertext <> OLD.subject_ciphertext
              OR NEW.created_at <> OLD.created_at OR NEW.version <> OLD.version + 1
              OR NEW.updated_at < OLD.updated_at
              OR NEW.state NOT IN ('open','closed') THEN
                RAISE EXCEPTION 'Support case updates require a serialized revision'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER {_CASE}_guard BEFORE UPDATE OR DELETE ON {_CASE}
            FOR EACH ROW EXECUTE FUNCTION uvse_support_case_guard();
        CREATE TRIGGER {_CASE}_retain BEFORE TRUNCATE ON {_CASE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_support_case_guard();

        CREATE FUNCTION uvse_support_case_message_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Support messages are immutable' USING ERRCODE = '23514';
        END;
        $$;
        CREATE TRIGGER {_MESSAGE}_immutable BEFORE UPDATE OR DELETE ON {_MESSAGE}
            FOR EACH ROW EXECUTE FUNCTION uvse_support_case_message_immutable();
        CREATE TRIGGER {_MESSAGE}_retain BEFORE TRUNCATE ON {_MESSAGE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_support_case_message_immutable();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_INBOX} IN ACCESS EXCLUSIVE MODE")
    op.execute(f"LOCK TABLE {_CASE}, {_MESSAGE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_INBOX} WHERE notice_kind = :kind)"),
        {"kind": _NOTICE_KIND},
    ):
        raise RuntimeError("Retain support case notifications before downgrade")
    expression = _notice_expression()
    if not expression.startswith("(") or not expression.endswith(")"):
        raise RuntimeError("Support notice constraint has changed")
    previous, operator, terminal = expression[1:-1].rpartition(" OR ")
    if not operator or f"'{_NOTICE_KIND}'" not in terminal:
        raise RuntimeError("Support notice constraint has changed")
    _replace_notice_constraint(previous)
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_CASE})")):
        raise RuntimeError("Retain support case history before downgrade")
    op.execute(f"""
        DROP TRIGGER {_MESSAGE}_immutable ON {_MESSAGE};
        DROP TRIGGER {_MESSAGE}_retain ON {_MESSAGE};
        DROP TRIGGER {_CASE}_guard ON {_CASE};
        DROP TRIGGER {_CASE}_retain ON {_CASE};
        DROP FUNCTION uvse_support_case_message_immutable();
        DROP FUNCTION uvse_support_case_guard();
    """)
    op.drop_table(_MESSAGE)
    op.drop_table(_CASE)
