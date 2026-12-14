"""Persist the link to a separately funded owner-authorized personal goal."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "0118_goal_tranche"
down_revision: str | None = "0117_mgr_recovery_attempt"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_goal_tranche"
_GUARD = "uvse_guard_goal_tranche"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("source_cycle_id", UUID(as_uuid=True), nullable=False),
        sa.Column("tranche_cycle_id", UUID(as_uuid=True), nullable=False),
        sa.Column("owner_id", UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", UUID(as_uuid=True), nullable=False),
        sa.Column("source_version", sa.Integer(), nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_id", UUID(as_uuid=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["tranche_cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "owner_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_tranche_membership",
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("tranche_cycle_id", name="uq_goal_tranche_new_cycle"),
        sa.UniqueConstraint("audit_id", name="uq_goal_tranche_audit"),
        sa.CheckConstraint("source_cycle_id <> tranche_cycle_id", name="distinct_cycles"),
        sa.CheckConstraint("source_version > 0", name="source_version"),
        sa.CheckConstraint("target_minor > 0 AND due_at > opened_at", name="terms"),
    )
    op.execute(
        f"""
        CREATE FUNCTION {_GUARD}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Personal goal tranche history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1
                  FROM uvse_finance_contribution_cycle source_cycle
                  JOIN uvse_finance_contribution_program source_goal
                    ON source_goal.id = source_cycle.program_id
                  JOIN uvse_finance_contribution_cycle tranche
                    ON tranche.id = NEW.tranche_cycle_id
                  JOIN uvse_finance_contribution_program tranche_goal
                    ON tranche_goal.id = tranche.program_id
                  JOIN uvse_finance_contribution_escrow escrow ON escrow.id = tranche.escrow_account_id
                  JOIN uvse_membership member ON member.id = NEW.membership_id AND member.user_id = NEW.owner_id
                  JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                  JOIN uvse_organization branch ON branch.id = cbo.parent_id
                  LEFT JOIN uvse_organization member_group ON member_group.id = member.group_id
                  JOIN uvse_finance_contribution_cycle_participation assignment
                    ON assignment.cycle_id = tranche.id
                  JOIN uvse_finance_contribution_participation participant
                    ON participant.id = assignment.participation_id
                  JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                 WHERE source_cycle.id = NEW.source_cycle_id
                   AND source_cycle.version = NEW.source_version
                   AND source_cycle.target_minor = source_cycle.collected_minor
                   AND source_cycle.state IN ('active','completion_requested','release_pending','completed')
                   AND source_goal.state IN ('active','completed')
                   AND source_goal.program_type = 'personal_goal' AND source_goal.owner_type = 'member'
                   AND source_goal.beneficiary_type = 'member' AND source_goal.owner_identity_id = NEW.owner_id
                   AND source_goal.initiator_identity_id = NEW.owner_id
                   AND source_goal.beneficiary_identity_id = NEW.owner_id
                   AND source_goal.id <> tranche_goal.id
                   AND tranche.state = 'active' AND tranche.cycle_number = 1 AND tranche.collected_minor = 0
                   AND tranche.target_minor = NEW.target_minor AND tranche.due_at = NEW.due_at
                   AND tranche.due_at > clock_timestamp() AND tranche.escrow_account_id IS NOT NULL
                   AND tranche_goal.state = 'active' AND tranche.program_version = tranche_goal.version
                   AND tranche_goal.program_type = 'personal_goal' AND tranche_goal.owner_type = 'member'
                   AND tranche_goal.beneficiary_type = 'member' AND tranche_goal.owner_identity_id = NEW.owner_id
                   AND tranche_goal.initiator_identity_id = NEW.owner_id
                   AND tranche_goal.beneficiary_identity_id = NEW.owner_id
                   AND tranche_goal.scope_organization_id = COALESCE(member.group_id, member.cbo_id)
                   AND member.state = 'active' AND member.starts_at <= clock_timestamp()
                   AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                   AND cbo.kind = 'cbo' AND cbo.state = 'active'
                   AND branch.kind = 'branch' AND branch.state = 'active'
                   AND (
                       member.group_id IS NULL OR (
                           member_group.kind = 'group' AND member_group.state = 'active'
                           AND member_group.parent_id = cbo.id
                       )
                   )
                   AND escrow.branch_organization_id = branch.id AND escrow.state = 'active'
                   AND escrow.currency = 'KES'
                   AND participant.program_id = tranche_goal.id AND participant.identity_id = NEW.owner_id
                   AND participant.target_type = 'member' AND participant.state = 'approved'
                   AND participant.assigned_minor = tranche.target_minor
                   AND assignment.assigned_minor = tranche.target_minor AND assignment.state = 'enrolled'
                   AND NOT EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_participation other
                       WHERE other.program_id = tranche_goal.id AND other.id <> participant.id
                   )
                   AND audit.actor_type = 'user' AND audit.actor_id = NEW.owner_id
                   AND audit.action = 'finance.contribution.goal_tranche_opened'
                   AND audit.resource_type = 'contribution_goal_tranche'
                   AND audit.resource_id = NEW.id AND audit.scope_id = tranche_goal.scope_organization_id
                   AND audit.outcome = 'success' AND audit.details->>'amount_minor' = tranche.target_minor::text
                   AND audit.details->>'version' = NEW.source_version::text
                   AND NEW.opened_at <= clock_timestamp()
            ) THEN
                RAISE EXCEPTION 'Personal goal tranche lacks exact opening evidence' USING ERRCODE = '23514';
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
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    op.execute(
        f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE}) THEN
                RAISE EXCEPTION 'Personal goal tranche history must be retained' USING ERRCODE = '23514';
            END IF;
        END $$;
        """
    )
    op.drop_table(_TABLE)
    op.execute(f"DROP FUNCTION {_GUARD}()")
