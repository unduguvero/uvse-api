"""Store bounded, versioned Grow membership cohort rules."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0104_grow_eligibility_rules"
down_revision: str | None = "0103_mgr_cent_rounding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VERSION = "uvse_finance_grow_program_version"
_PROPOSAL = "uvse_finance_grow_program_proposal"
_TABLES = (_VERSION, _PROPOSAL)
_RULE_SHAPE = (
    "eligibility_rules IS NULL OR ("
    "jsonb_typeof(eligibility_rules) = 'object' AND "
    "eligibility_rules ? 'eligible_organization_ids' AND "
    "eligibility_rules - 'eligible_organization_ids' = '{}'::jsonb AND "
    "jsonb_typeof(eligibility_rules -> 'eligible_organization_ids') = 'array'"
    ")"
)


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(
            table,
            sa.Column("eligibility_rules", JSONB(astext_type=sa.Text()), nullable=True),
        )
        op.create_check_constraint(op.f(f"ck_{table}_eligibility_rules_shape"), table, _RULE_SHAPE)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_VERSION}, {_PROPOSAL} IN ACCESS EXCLUSIVE MODE")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_VERSION} WHERE eligibility_rules IS NOT NULL LIMIT 1)
               OR EXISTS (SELECT 1 FROM {_PROPOSAL} WHERE eligibility_rules IS NOT NULL LIMIT 1) THEN
                RAISE EXCEPTION 'Grow program eligibility rules must be retained';
            END IF;
        END;
        $$;
        """
    )
    for table in reversed(_TABLES):
        op.drop_constraint(op.f(f"ck_{table}_eligibility_rules_shape"), table, type_="check")
        op.drop_column(table, "eligibility_rules")
