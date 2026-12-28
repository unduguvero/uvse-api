"""Seal optional structured recurring savings terms with each Grow program version."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0121_grow_recurring_terms"
down_revision: str | None = "0120_collective_installments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("uvse_finance_grow_program_version", "uvse_finance_grow_program_proposal")
_RECURRING_TERMS_CHECK = r"""
CASE
    WHEN recurring_contribution IS NULL THEN true
    WHEN jsonb_typeof(recurring_contribution) = 'object'
         AND recurring_contribution ?& ARRAY['amount_minor','frequency','first_due_at','installments']
         AND recurring_contribution - ARRAY['amount_minor','frequency','first_due_at','installments'] = '{}'::jsonb
         AND jsonb_typeof(recurring_contribution -> 'amount_minor') = 'string'
         AND recurring_contribution ->> 'amount_minor' ~ '^[1-9][0-9]{0,18}$'
         AND jsonb_typeof(recurring_contribution -> 'installments') = 'number'
         AND recurring_contribution ->> 'installments' ~ '^[1-9][0-9]{0,9}$'
         AND recurring_contribution ->> 'frequency' IN ('weekly','monthly')
         AND jsonb_typeof(recurring_contribution -> 'first_due_at') = 'string'
         AND recurring_contribution ->> 'first_due_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?\+00:00$'
    THEN
         (recurring_contribution ->> 'installments')::numeric <= 2147483647
         AND (recurring_contribution ->> 'amount_minor')::numeric *
             (recurring_contribution ->> 'installments')::numeric <= 9223372036854775807
         AND (recurring_contribution ->> 'first_due_at')::timestamptz >= enrollment_opens_at
    ELSE false
END
"""


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(table, sa.Column("recurring_contribution", postgresql.JSONB(), nullable=True))
        op.create_check_constraint(
            op.f(f"ck_{table}_recurring_terms"), table, _RECURRING_TERMS_CHECK
        )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_grow_program_acceptance_digest() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            published_terms text;
            contribution jsonb;
            expected text;
            separator bytea := decode('00', 'hex');
        BEGIN
            SELECT terms, recurring_contribution
              INTO published_terms, contribution
            FROM uvse_finance_grow_program_version
            WHERE id = NEW.version_id AND program_id = NEW.program_id AND state = 'published';
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Grow program acceptance requires published terms' USING ERRCODE = '23514';
            END IF;
            IF contribution IS NULL THEN
                expected := encode(sha256(convert_to(published_terms, 'UTF8')), 'hex');
            ELSE
                expected := encode(sha256(
                    convert_to('uvse.grow.program-terms.v2', 'UTF8') || separator ||
                    convert_to(contribution ->> 'amount_minor', 'UTF8') || separator ||
                    convert_to(contribution ->> 'frequency', 'UTF8') || separator ||
                    convert_to(contribution ->> 'first_due_at', 'UTF8') || separator ||
                    convert_to(contribution ->> 'installments', 'UTF8') || separator ||
                    convert_to(published_terms, 'UTF8')
                ), 'hex');
            END IF;
            IF NEW.terms_sha256 IS DISTINCT FROM expected THEN
                RAISE EXCEPTION 'Grow program acceptance digest does not match published terms'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_grow_program_acceptance_digest BEFORE INSERT
        ON uvse_finance_grow_program_terms_acceptance FOR EACH ROW
        EXECUTE FUNCTION uvse_guard_grow_program_acceptance_digest()
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {', '.join(_TABLES)} IN ACCESS EXCLUSIVE MODE")
    for table in _TABLES:
        if op.get_bind().scalar(
            sa.text(
                f"SELECT EXISTS (SELECT 1 FROM {table} WHERE recurring_contribution IS NOT NULL)"
            )
        ):
            raise RuntimeError("Grow recurring contribution terms history must be retained")
    op.execute(
        "DROP TRIGGER uvse_grow_program_acceptance_digest "
        "ON uvse_finance_grow_program_terms_acceptance"
    )
    op.execute("DROP FUNCTION uvse_guard_grow_program_acceptance_digest()")
    for table in reversed(_TABLES):
        op.drop_constraint(op.f(f"ck_{table}_recurring_terms"), table, type_="check")
        op.drop_column(table, "recurring_contribution")
