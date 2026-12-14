"""Retain exact owner-authorized personal goal terms revisions."""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0114_goal_continuation"
down_revision: str | None = "0111_goal_withdrawal_exception"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_goal_continuation"
_GUARD = "uvse_guard_goal_continuation"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action", sa.String(8), nullable=False),
        sa.Column("previous_version", sa.Integer(), nullable=False),
        sa.Column("retained_minor", sa.BigInteger(), nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("previous_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "owner_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_continuation_membership",
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("audit_id"),
        sa.UniqueConstraint("cycle_id", "previous_version", name="uq_goal_continuation_revision"),
        sa.CheckConstraint("previous_version > 0", name="previous_version"),
        sa.CheckConstraint("retained_minor > 0", name="retained"),
        sa.CheckConstraint(
            "(action = 'extend' AND target_minor = retained_minor AND due_at > previous_due_at) OR "
            "(action = 'rollover' AND target_minor > retained_minor AND due_at >= previous_due_at)",
            name="terms",
        ),
        sa.CheckConstraint("due_at > approved_at", name="window"),
    )
    op.execute(
        f"""
        CREATE FUNCTION {_GUARD}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Personal goal continuation history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1
                  FROM uvse_finance_contribution_cycle cycle
                  JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                  JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                 WHERE cycle.id = NEW.cycle_id AND cycle.state = 'active'
                   AND cycle.version = NEW.previous_version + 1
                   AND cycle.target_minor = NEW.target_minor AND cycle.due_at = NEW.due_at
                   AND cycle.collected_minor = NEW.retained_minor
                   AND program.program_type = 'personal_goal' AND program.owner_type = 'member'
                   AND program.beneficiary_type = 'member' AND program.owner_identity_id = NEW.owner_id
                   AND program.initiator_identity_id = NEW.owner_id
                   AND program.beneficiary_identity_id = NEW.owner_id
                   AND audit.actor_type = 'user' AND audit.actor_id = NEW.owner_id
                   AND audit.action = 'finance.contribution.goal_continued'
                   AND audit.resource_type = 'contribution_goal_continuation'
                   AND audit.resource_id = NEW.id AND audit.scope_id = program.scope_organization_id
                   AND audit.outcome = 'success' AND audit.details->>'purpose' = NEW.action
                   AND audit.details->>'amount_minor' = NEW.target_minor::text
                   AND audit.details->>'version' = cycle.version::text
                   AND NEW.approved_at <= clock_timestamp() AND NEW.due_at > clock_timestamp()
            ) THEN
                RAISE EXCEPTION 'Personal goal continuation lacks bound evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER {_GUARD} BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {_GUARD}()"
    )
    op.execute(
        f"CREATE TRIGGER {_GUARD}_truncate BEFORE TRUNCATE ON {_TABLE} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION {_GUARD}()"
    )


def downgrade() -> None:
    op.execute(
        f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE}) THEN
                RAISE EXCEPTION 'Personal goal continuation history must be retained'
                    USING ERRCODE = '23514';
            END IF;
        END $$;
        """
    )
    op.drop_table(_TABLE)
    op.execute(f"DROP FUNCTION {_GUARD}()")
