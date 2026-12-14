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
        sa.Column("unsupported_audit_id", sa.Uuid(), nullable=True, unique=True),
        sa.ForeignKeyConstraint(
            ["mandate_id"], ["uvse_finance_grow_contribution_mandate.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["unsupported_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "(next_installment IS NULL AND next_due_at IS NULL AND next_check_at IS NULL) OR "
            "(next_installment IS NOT NULL AND next_installment > 0 AND next_due_at IS NOT NULL "
            "AND next_check_at IS NOT NULL AND next_check_at >= next_due_at "
            "AND unsupported_audit_id IS NULL)",
            name="cursor",
        ),
    )
    op.create_index("ix_grow_contribution_schedule_due", _SCHEDULE, ["next_check_at", "mandate_id"])
    op.execute(
        """
        CREATE FUNCTION uvse_guard_grow_unsupported_schedule() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (
                    SELECT 1 FROM uvse_finance_grow_contribution_schedule
                    WHERE unsupported_audit_id IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'Unsupported Grow schedule evidence is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            ELSIF TG_OP IN ('UPDATE', 'DELETE') AND OLD.unsupported_audit_id IS NOT NULL THEN
                RAISE EXCEPTION 'Unsupported Grow schedule evidence is immutable' USING ERRCODE = '23514';
            ELSIF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            IF NEW.unsupported_audit_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_contribution_mandate m
                JOIN uvse_audit_record a ON a.id = NEW.unsupported_audit_id
                WHERE m.id = NEW.mandate_id AND a.resource_id = m.id AND a.scope_id = m.program_id
                  AND a.actor_type = 'system' AND a.actor_id IS NULL AND a.outcome = 'failure'
                  AND a.action = 'finance.grow.contribution_schedule_unsupported'
                  AND a.resource_type = 'finance_grow_contribution_schedule'
                  AND a.details = jsonb_build_object('reason_code', 'unsupported_recurring_terms')
            ) THEN
                RAISE EXCEPTION 'Unsupported Grow schedule requires exact audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_guard_grow_unsupported_schedule BEFORE INSERT OR UPDATE OR DELETE
        ON uvse_finance_grow_contribution_schedule FOR EACH ROW
        EXECUTE FUNCTION uvse_guard_grow_unsupported_schedule();
        CREATE TRIGGER uvse_retain_grow_unsupported_schedule BEFORE TRUNCATE
        ON uvse_finance_grow_contribution_schedule FOR EACH STATEMENT
        EXECUTE FUNCTION uvse_guard_grow_unsupported_schedule();
        """
    )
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
        RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT AS $$
        DECLARE
            anchor_text text := terms ->> 'first_due_at';
            anchor timestamp := anchor_text::timestamptz AT TIME ZONE 'UTC';
            fraction text := to_char(anchor, 'US');
            due timestamp;
        BEGIN
            IF ordinal < 1 OR ordinal > (terms ->> 'installments')::integer
               OR anchor_text IS DISTINCT FROM (
                   to_char(anchor, 'YYYY-MM-DD"T"HH24:MI:SS')
                   || CASE WHEN fraction = '000000' THEN '' ELSE '.' || fraction END || '+00:00'
               ) THEN
                RETURN NULL;
            END IF;
            due := CASE terms ->> 'frequency'
                WHEN 'weekly' THEN anchor + make_interval(weeks => ordinal - 1)
                WHEN 'monthly' THEN anchor + make_interval(months => ordinal - 1)
            END;
            IF due >= timestamp '10000-01-01' THEN
                RETURN NULL;
            END IF;
            RETURN due AT TIME ZONE 'UTC';
        EXCEPTION WHEN datetime_field_overflow OR invalid_datetime_format
            OR numeric_value_out_of_range OR invalid_parameter_value THEN
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_grow_contribution_obligation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            program_ref uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow contribution obligations are immutable' USING ERRCODE = '23514';
            END IF;
            SELECT m.program_id INTO program_ref FROM uvse_finance_grow_contribution_mandate m
            WHERE m.id = NEW.mandate_id;
            PERFORM id FROM uvse_finance_grow_program WHERE id = program_ref FOR UPDATE;
            PERFORM id FROM uvse_finance_grow_contribution_mandate
            WHERE id = NEW.mandate_id AND program_id = program_ref FOR UPDATE;
            PERFORM mandate_id FROM uvse_finance_grow_contribution_schedule
            WHERE mandate_id = NEW.mandate_id FOR UPDATE;
            IF NEW.recorded_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_contribution_mandate m
                JOIN uvse_finance_grow_contribution_schedule s ON s.mandate_id = m.id
                JOIN uvse_finance_grow_program_version v ON v.id = m.version_id AND v.program_id = m.program_id
                JOIN uvse_finance_grow_program_enrollment e ON e.id = m.enrollment_id
                JOIN uvse_audit_record a ON a.id = NEW.audit_id
                WHERE m.id = NEW.mandate_id AND m.program_id = program_ref AND m.enrollment_id = NEW.enrollment_id
                  AND m.revoked_at IS NULL AND e.state = 'enrolled' AND m.authorized_at <= NEW.due_at
                  AND s.next_installment = NEW.installment AND s.next_due_at = NEW.due_at
                  AND s.unsupported_audit_id IS NULL AND s.next_check_at <= NEW.recorded_at
                  AND v.state = 'published' AND v.recurring_contribution IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_grow_program_version newer
                      WHERE newer.program_id = m.program_id AND newer.state = 'published' AND newer.version > v.version
                  )
                  AND NEW.amount_minor = (v.recurring_contribution ->> 'amount_minor')::bigint
                  AND NEW.due_at = uvse_grow_contribution_due_at(v.recurring_contribution, NEW.installment)
                  AND uvse_grow_contribution_due_at(
                      v.recurring_contribution, (v.recurring_contribution ->> 'installments')::integer
                  ) IS NOT NULL
                  AND a.actor_type = 'system' AND a.actor_id IS NULL AND a.outcome = 'success'
                  AND a.action = 'finance.grow.contribution_installment_due'
                  AND a.resource_type = 'finance_grow_contribution_obligation'
                  AND a.resource_id = NEW.id AND a.scope_id = m.program_id
                  AND a.occurred_at <= NEW.recorded_at
                  AND a.details = jsonb_build_object('count', NEW.installment, 'amount_minor', NEW.amount_minor)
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
    op.execute(
        """
        CREATE FUNCTION uvse_lock_grow_program_publication() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM id FROM uvse_finance_grow_program WHERE id = NEW.program_id FOR UPDATE NOWAIT;
            -- Write a new row version so a prior repeatable-read snapshot cannot lock stale terms.
            UPDATE uvse_finance_grow_program SET created_at = created_at WHERE id = NEW.program_id;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_lock_grow_program_publication BEFORE INSERT OR UPDATE
        ON uvse_finance_grow_program_version FOR EACH ROW WHEN (NEW.state = 'published')
        EXECUTE FUNCTION uvse_lock_grow_program_publication();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_SCHEDULE}, {_OBLIGATION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_OBLIGATION}) "
            f"OR EXISTS (SELECT 1 FROM {_SCHEDULE} WHERE unsupported_audit_id IS NOT NULL)"
        )
    ):
        raise RuntimeError("Grow scheduled contribution evidence must be retained")
    op.execute(
        "DROP TRIGGER uvse_lock_grow_program_publication ON uvse_finance_grow_program_version"
    )
    op.execute("DROP FUNCTION uvse_lock_grow_program_publication()")
    op.drop_table(_OBLIGATION)
    op.drop_table(_SCHEDULE)
    op.execute("DROP FUNCTION uvse_guard_grow_unsupported_schedule()")
    op.execute("DROP FUNCTION uvse_guard_grow_contribution_obligation()")
    op.execute("DROP FUNCTION uvse_grow_contribution_due_at(jsonb, integer)")
