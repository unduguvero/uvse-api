"""Lock new collective goal contributions to a program-specific liability."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "0123_collective_goal_custody"
down_revision: str | None = "0118_goal_tranche"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_ESCROW = "uvse_finance_contribution_escrow"
_PROGRAM = "uvse_finance_contribution_program"
_CYCLE = "uvse_finance_contribution_cycle"
_ACCOUNT = "uvse_finance_account"
_WALLET = "uvse_finance_wallet"
_ENTRY = "uvse_finance_journal_entry"
_POOL = "uq_uvse_contribution_escrow_branch_pool"
_BRANCH = "uq_uvse_contribution_escrow_branch"
_GOAL = "uq_uvse_contribution_escrow_goal"
_FK = "fk_uvse_contribution_escrow_goal"


def upgrade() -> None:
    op.add_column(_ESCROW, sa.Column("goal_program_id", UUID(as_uuid=True)))
    op.create_foreign_key(_FK, _ESCROW, _PROGRAM, ["goal_program_id"], ["id"], ondelete="RESTRICT")
    op.create_unique_constraint(_GOAL, _ESCROW, ["goal_program_id"])
    op.create_index(
        _POOL,
        _ESCROW,
        ["branch_organization_id"],
        unique=True,
        postgresql_where=sa.text("goal_program_id IS NULL"),
    )
    op.drop_constraint(_BRANCH, _ESCROW, type_="unique")
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_escrow_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.goal_program_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Collective custody is retained' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF TG_OP = 'UPDATE' THEN
                IF OLD.goal_program_id IS DISTINCT FROM NEW.goal_program_id
                   OR (OLD.goal_program_id IS NOT NULL AND
                       ROW(OLD.id, OLD.branch_organization_id, OLD.ledger_account_id)
                       IS DISTINCT FROM
                       ROW(NEW.id, NEW.branch_organization_id, NEW.ledger_account_id)) THEN
                    RAISE EXCEPTION 'Collective custody binding is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.goal_program_id IS NULL THEN
                RETURN NEW;
            END IF;
            PERFORM 1 FROM uvse_finance_contribution_program
                WHERE id = NEW.goal_program_id FOR UPDATE;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_program p
                JOIN uvse_organization org ON org.id = p.owner_organization_id
                JOIN uvse_organization parent ON parent.id = org.parent_id
                JOIN uvse_organization branch
                  ON branch.id = CASE WHEN org.kind = 'group' THEN parent.parent_id
                                      ELSE org.parent_id END
                JOIN uvse_organization root ON root.id = branch.parent_id
                WHERE p.id = NEW.goal_program_id AND p.state = 'proposed'
                  AND p.program_type = 'organization_goal' AND p.owner_type = 'organization'
                  AND p.scope_organization_id = org.id AND org.kind IN ('group', 'cbo')
                  AND branch.kind = 'branch' AND branch.id = NEW.branch_organization_id
                  AND org.state = 'active' AND parent.state = 'active'
                  AND branch.state = 'active' AND root.state = 'active'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_cycle c WHERE c.program_id = p.id
                  )
            ) OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_account a
                WHERE a.id = NEW.ledger_account_id
                  AND a.code = 'finance:contribution:escrow:goal:' || NEW.goal_program_id
                  AND a.account_type = 'liability' AND a.normal_side = 'credit'
                  AND a.state = 'active' AND a.currency = 'KES'
                  AND NOT EXISTS (SELECT 1 FROM uvse_finance_wallet w WHERE w.ledger_account_id = a.id)
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry j WHERE j.account_id = a.id
                  )
            ) THEN
                RAISE EXCEPTION 'Invalid collective custody binding' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_cycle_guard() RETURNS trigger AS $$
        DECLARE
            expected_escrow uuid;
            escrow_goal uuid;
        BEGIN
            SELECT id INTO expected_escrow FROM uvse_finance_contribution_escrow
              WHERE goal_program_id = NEW.program_id;
            SELECT goal_program_id INTO escrow_goal FROM uvse_finance_contribution_escrow
              WHERE id = NEW.escrow_account_id;
            IF (expected_escrow IS NOT NULL AND NEW.escrow_account_id IS DISTINCT FROM expected_escrow)
               OR (escrow_goal IS NOT NULL AND escrow_goal IS DISTINCT FROM NEW.program_id)
               OR (TG_OP = 'UPDATE' AND expected_escrow IS NOT NULL AND
                   ROW(OLD.program_id, OLD.escrow_account_id) IS DISTINCT FROM
                   ROW(NEW.program_id, NEW.escrow_account_id))
               OR (TG_OP = 'UPDATE' AND OLD.program_id IS DISTINCT FROM NEW.program_id AND
                   EXISTS (SELECT 1 FROM uvse_finance_contribution_escrow
                           WHERE goal_program_id = OLD.program_id)) THEN
                RAISE EXCEPTION 'Collective cycle custody mismatch' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_owner_guard() RETURNS trigger AS $$
        BEGIN
            IF ROW(OLD.owner_type, OLD.owner_organization_id, OLD.scope_organization_id, OLD.program_type)
               IS DISTINCT FROM
               ROW(NEW.owner_type, NEW.owner_organization_id, NEW.scope_organization_id, NEW.program_type)
               AND EXISTS (SELECT 1 FROM uvse_finance_contribution_escrow WHERE goal_program_id = OLD.id)
            THEN
                RAISE EXCEPTION 'Collective custody ownership is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_wallet_guard() RETURNS trigger AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_account WHERE id = NEW.ledger_account_id
                  AND code LIKE 'finance:contribution:escrow:goal:%'
            ) THEN
                RAISE EXCEPTION 'Collective custody cannot be a wallet' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_chart_guard() RETURNS trigger AS $$
        BEGIN
            IF OLD.code LIKE 'finance:contribution:escrow:goal:%'
               OR NEW.code LIKE 'finance:contribution:escrow:goal:%' THEN
                IF ROW(OLD.code, OLD.account_type, OLD.normal_side, OLD.currency)
                   IS DISTINCT FROM ROW(NEW.code, NEW.account_type, NEW.normal_side, NEW.currency)
                THEN
                    RAISE EXCEPTION 'Collective custody chart binding is immutable' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_journal_guard() RETURNS trigger AS $$
        DECLARE
            custody_id uuid;
            goal_id uuid;
            source_wallet_account uuid;
            counter_direction text;
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_account WHERE id = NEW.account_id
                  AND code LIKE 'finance:contribution:escrow:goal:%'
            ) THEN
                RETURN NEW;
            END IF;
            SELECT id, goal_program_id INTO custody_id, goal_id
              FROM uvse_finance_contribution_escrow
              WHERE ledger_account_id = NEW.account_id AND state = 'active';
            IF NEW.direction = 'credit' THEN
                SELECT w.ledger_account_id INTO source_wallet_account
                  FROM uvse_finance_journal_batch j
                  JOIN uvse_finance_contribution_payment_command cmd ON cmd.id = j.source_id
                  JOIN uvse_finance_contribution_payment_allocation payment
                    ON payment.payment_command_id = cmd.id AND payment.journal_batch_id = j.id
                  JOIN uvse_finance_contribution_cycle c
                    ON c.id = cmd.cycle_id AND c.id = payment.cycle_id
                  JOIN uvse_finance_contribution_program p ON p.id = c.program_id
                  JOIN uvse_finance_wallet w
                    ON w.id = cmd.source_wallet_id AND w.id = payment.source_wallet_id
                  JOIN uvse_audit_record audit ON audit.id = j.audit_record_id
                  WHERE j.id = NEW.journal_batch_id AND j.source_type = 'finance.contribution.payment'
                    AND audit.id = cmd.audit_record_id AND audit.actor_id = cmd.payer_identity_id
                    AND audit.action = 'finance.contribution.payment_posted' AND audit.resource_id = c.id
                    AND audit.scope_id = p.scope_organization_id AND audit.outcome = 'success'
                    AND cmd.funding_basis = 'owner_wallet' AND cmd.state = 'posted'
                    AND cmd.journal_batch_id = j.id AND cmd.amount_minor = NEW.amount_minor
                    AND payment.program_id = goal_id AND c.program_id = goal_id
                    AND payment.escrow_account_id = custody_id AND c.escrow_account_id = custody_id
                    AND payment.amount_minor = NEW.amount_minor AND w.purpose = 'personal'
                    AND cmd.participation_id = payment.participation_id
                    AND cmd.payer_identity_id = payment.payer_identity_id
                    AND cmd.payer_identity_id = w.identity_id;
                counter_direction := 'debit';
            ELSE
                SELECT w.ledger_account_id INTO source_wallet_account
                  FROM uvse_finance_journal_batch j
                  JOIN uvse_finance_contribution_refund refund ON refund.id = j.source_id
                  JOIN uvse_finance_contribution_payment_allocation payment
                    ON payment.id = refund.payment_allocation_id
                  JOIN uvse_finance_contribution_cycle c ON c.id = payment.cycle_id
                  JOIN uvse_finance_contribution_program p ON p.id = c.program_id
                  JOIN uvse_finance_wallet w
                    ON w.id = refund.destination_wallet_id AND w.id = payment.source_wallet_id
                  JOIN uvse_audit_record audit ON audit.id = j.audit_record_id
                  WHERE j.id = NEW.journal_batch_id AND j.source_type = 'finance.contribution.refund'
                    AND audit.action = 'finance.contribution.refund_posted' AND audit.resource_id = c.id
                    AND audit.scope_id = p.scope_organization_id AND audit.outcome = 'success'
                    AND audit.actor_id IN (refund.owner_approved_by, refund.branch_approved_by)
                    AND refund.state = 'posted' AND refund.journal_batch_id = j.id
                    AND refund.branch_approved_by IS NOT NULL AND refund.owner_approved_by IS NOT NULL
                    AND refund.amount_minor = NEW.amount_minor AND payment.refunded_minor = NEW.amount_minor
                    AND payment.program_id = goal_id AND c.program_id = goal_id
                    AND payment.escrow_account_id = custody_id AND c.escrow_account_id = custody_id
                    AND w.identity_id = payment.payer_identity_id AND w.purpose = 'personal';
                counter_direction := 'credit';
            END IF;
            IF source_wallet_account IS NULL OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_journal_entry line
                  WHERE line.journal_batch_id = NEW.journal_batch_id
                    AND line.account_id = source_wallet_account AND line.direction = counter_direction
                    AND line.amount_minor = NEW.amount_minor
            ) OR (SELECT count(*) FROM uvse_finance_journal_entry line
                  WHERE line.journal_batch_id = NEW.journal_batch_id) <> 2 THEN
                RAISE EXCEPTION 'Unsupported collective custody journal' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute(
        f"CREATE TRIGGER collective_custody_escrow BEFORE INSERT OR UPDATE OR DELETE ON {_ESCROW} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_custody_escrow_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_cycle AFTER INSERT OR UPDATE ON {_CYCLE} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_cycle_guard()"
    )
    op.execute(
        "CREATE TRIGGER collective_custody_owner BEFORE UPDATE OF owner_type, owner_organization_id, "
        f"scope_organization_id, program_type ON {_PROGRAM} FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_owner_guard()"
    )
    op.execute(
        f"CREATE TRIGGER collective_custody_wallet BEFORE INSERT OR UPDATE OF ledger_account_id ON {_WALLET} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_custody_wallet_guard()"
    )
    op.execute(
        f"CREATE TRIGGER collective_custody_chart BEFORE UPDATE ON {_ACCOUNT} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_custody_chart_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_journal AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_journal_guard()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_ESCROW} IN ACCESS EXCLUSIVE MODE")
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_ESCROW} WHERE goal_program_id IS NOT NULL) THEN
                RAISE EXCEPTION 'Collective custody survives downgrade' USING ERRCODE = '55000';
            END IF;
        END $$;
    """)
    for name, table in (
        ("journal", _ENTRY),
        ("chart", _ACCOUNT),
        ("wallet", _WALLET),
        ("owner", _PROGRAM),
        ("cycle", _CYCLE),
        ("escrow", _ESCROW),
    ):
        op.execute(f"DROP TRIGGER collective_custody_{name} ON {table}")
        op.execute(f"DROP FUNCTION uvse_collective_custody_{name}_guard()")
    op.create_unique_constraint(_BRANCH, _ESCROW, ["branch_organization_id"])
    op.drop_index(_POOL, table_name=_ESCROW)
    op.drop_constraint(_GOAL, _ESCROW, type_="unique")
    op.drop_constraint(_FK, _ESCROW, type_="foreignkey")
    op.drop_column(_ESCROW, "goal_program_id")
