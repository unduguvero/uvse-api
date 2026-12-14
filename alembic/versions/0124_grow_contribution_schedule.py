"""Own recurring Grow checkpoints without moving money."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0124_grow_contribution_schedule"
down_revision: str | None = "0122_grow_contribution_mandate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEDULE = "uvse_finance_grow_contribution_schedule"
_OBLIGATION = "uvse_finance_grow_contribution_obligation"


def upgrade() -> None:
    op.create_table(
        _SCHEDULE,
        sa.Column("mandate_id", sa.Uuid(), primary_key=True),
        sa.Column("next_installment", sa.Integer(), nullable=True),
        sa.Column("next_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["mandate_id"], ["uvse_finance_grow_contribution_mandate.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "(next_installment IS NULL AND next_due_at IS NULL AND next_check_at IS NULL) OR "
            "(next_installment IS NOT NULL AND next_installment > 0 AND next_due_at IS NOT NULL "
            "AND next_check_at IS NOT NULL AND next_check_at >= next_due_at)",
            name="cursor",
        ),
    )
    op.create_index("ix_grow_contribution_schedule_due", _SCHEDULE, ["next_check_at", "mandate_id"])
    op.create_table(
        _OBLIGATION,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("mandate_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("installment", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.ForeignKeyConstraint(
            ["mandate_id"], ["uvse_finance_grow_contribution_mandate.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id"], ["uvse_finance_grow_program_enrollment.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("installment > 0 AND amount_minor > 0", name="installment"),
        sa.CheckConstraint("recorded_at >= due_at", name="due"),
        sa.UniqueConstraint(
            "enrollment_id", "installment", name="uq_grow_contribution_installment"
        ),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_grow_contribution_due_at(terms jsonb, ordinal integer)
        RETURNS timestamptz LANGUAGE sql STABLE AS $$
            SELECT CASE
                WHEN terms IS NULL OR ordinal < 1 OR ordinal > (terms ->> 'installments')::integer
                THEN NULL
                WHEN terms ->> 'frequency' = 'weekly'
                THEN ((terms ->> 'first_due_at')::timestamptz AT TIME ZONE 'UTC'
                      + make_interval(weeks => ordinal - 1)) AT TIME ZONE 'UTC'
                WHEN terms ->> 'frequency' = 'monthly'
                THEN ((terms ->> 'first_due_at')::timestamptz AT TIME ZONE 'UTC'
                      + make_interval(months => ordinal - 1)) AT TIME ZONE 'UTC'
            END
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_grow_contribution_obligation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow contribution obligations are immutable' USING ERRCODE = '23514';
            END IF;
            IF NEW.recorded_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_contribution_mandate m
                JOIN uvse_finance_grow_contribution_schedule s ON s.mandate_id = m.id
                JOIN uvse_finance_grow_program_version v ON v.id = m.version_id
                JOIN uvse_audit_record a ON a.id = NEW.audit_id
                WHERE m.id = NEW.mandate_id AND m.enrollment_id = NEW.enrollment_id
                  AND m.revoked_at IS NULL AND m.authorized_at <= NEW.due_at
                  AND s.next_installment = NEW.installment AND s.next_due_at = NEW.due_at
                  AND v.state = 'published' AND v.recurring_contribution IS NOT NULL
                  AND NEW.amount_minor = (v.recurring_contribution ->> 'amount_minor')::bigint
                  AND NEW.due_at = uvse_grow_contribution_due_at(v.recurring_contribution, NEW.installment)
                  AND a.actor_type = 'system' AND a.outcome = 'success'
                  AND a.action = 'finance.grow.contribution_installment_due'
                  AND a.resource_type = 'finance_grow_contribution_obligation'
                  AND a.resource_id = NEW.id AND a.scope_id = m.program_id
            ) THEN
                RAISE EXCEPTION 'Grow installment requires exact due terms and authorization'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_grow_contribution_obligation_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_OBLIGATION} FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_contribution_obligation()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_grow_contribution_obligation_retained BEFORE TRUNCATE "
        f"ON {_OBLIGATION} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_contribution_obligation()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_SCHEDULE}, {_OBLIGATION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_OBLIGATION})")):
        raise RuntimeError("Grow scheduled contribution evidence must be retained")
    op.drop_table(_OBLIGATION)
    op.drop_table(_SCHEDULE)
    op.execute("DROP FUNCTION uvse_guard_grow_contribution_obligation()")
    op.execute("DROP FUNCTION uvse_grow_contribution_due_at(jsonb, integer)")
