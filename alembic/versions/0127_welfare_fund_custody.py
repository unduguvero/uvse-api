"""Keep welfare liabilities separate and retain any balance at deadline closure."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0127_welfare_fund_custody"
down_revision: str | None = "0126_welfare_fund_proposals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_welfare_fund"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("proposal_id", sa.Uuid(), primary_key=True),
        sa.Column("ledger_account_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("opened_audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_audit_id", sa.Uuid(), nullable=True, unique=True),
        sa.ForeignKeyConstraint(
            ["proposal_id"], ["uvse_finance_welfare_fund_proposal.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["ledger_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["opened_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["closed_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "(closed_at IS NULL AND closed_audit_id IS NULL) OR "
            "(closed_at IS NOT NULL AND closed_at >= opened_at AND closed_audit_id IS NOT NULL)",
            name="closeout",
        ),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_welfare_fund_custody() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            declared_deadline timestamptz;
            declared_group uuid;
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'Welfare fund custody history must be retained' USING ERRCODE = '23514';
            END IF;
            SELECT closes_at, group_id INTO declared_deadline, declared_group
            FROM uvse_finance_welfare_fund_proposal WHERE id = NEW.proposal_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Welfare fund needs a retained proposal' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                PERFORM id FROM uvse_finance_account WHERE id = NEW.ledger_account_id FOR UPDATE;
                IF NEW.closed_at IS NOT NULL OR NEW.closed_audit_id IS NOT NULL
                   OR NEW.opened_at > clock_timestamp() OR declared_deadline <= clock_timestamp()
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_account g
                       JOIN uvse_audit_record a ON a.id = NEW.opened_audit_id
                       JOIN uvse_admin_assignment reviewer ON reviewer.user_id = a.actor_id
                       JOIN uvse_identity actor ON actor.id = a.actor_id
                       WHERE g.id = NEW.ledger_account_id
                         AND g.code = 'finance:welfare:fund:' || NEW.proposal_id::text
                         AND g.account_type = 'liability' AND g.normal_side = 'credit'
                         AND g.currency = 'KES' AND g.state = 'active'
                         AND actor.status = 'active'
                         AND reviewer.organization_id = declared_group AND reviewer.scope_kind = 'group'
                         AND reviewer.role = 'group_leader' AND reviewer.state = 'active'
                         AND reviewer.starts_at <= clock_timestamp()
                         AND (reviewer.expires_at IS NULL OR reviewer.expires_at > clock_timestamp())
                         AND a.actor_type = 'user' AND a.outcome = 'success'
                         AND a.action = 'finance.welfare.fund.opened'
                         AND a.resource_type = 'finance_welfare_fund'
                         AND a.resource_id = NEW.proposal_id AND a.scope_id = declared_group
                   ) OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_welfare_fund_proposal p
                       JOIN uvse_organization g ON g.id = p.group_id AND g.parent_id = p.cbo_id
                       JOIN uvse_organization c ON c.id = p.cbo_id AND c.parent_id = p.branch_id
                       JOIN uvse_organization b ON b.id = p.branch_id
                       JOIN uvse_organization f ON f.id = b.parent_id
                       JOIN uvse_membership m ON m.id = p.beneficiary_membership_id
                       JOIN uvse_identity i ON i.id = p.beneficiary_id AND i.id = m.user_id
                       WHERE p.id = NEW.proposal_id AND m.group_id = p.group_id AND m.cbo_id = p.cbo_id
                         AND g.state = 'active' AND c.state = 'active' AND b.state = 'active'
                         AND f.state = 'active' AND i.status = 'active' AND m.state = 'active'
                         AND m.starts_at <= clock_timestamp()
                         AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
                   ) OR EXISTS (SELECT 1 FROM uvse_finance_wallet WHERE ledger_account_id = NEW.ledger_account_id)
                     OR EXISTS (SELECT 1 FROM uvse_finance_journal_entry WHERE account_id = NEW.ledger_account_id)
                THEN
                    RAISE EXCEPTION 'Welfare funding requires a new dedicated liability and current authority'
                        USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.closed_at IS NOT NULL OR NEW.closed_at IS NULL
                   OR NEW.closed_at < declared_deadline OR NEW.closed_at > clock_timestamp()
                   OR (to_jsonb(OLD) - ARRAY['closed_at','closed_audit_id'])
                      IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['closed_at','closed_audit_id'])
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_audit_record a WHERE a.id = NEW.closed_audit_id
                         AND a.actor_type = 'system' AND a.outcome = 'success'
                         AND a.action = 'finance.welfare.fund.closed'
                         AND a.resource_type = 'finance_welfare_fund'
                         AND a.resource_id = NEW.proposal_id AND a.scope_id = declared_group
                         AND a.details ->> 'purpose' = 'case_specific_hold'
                   )
                THEN
                    RAISE EXCEPTION 'Welfare custody only permits a recorded deadline closure'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_fund_custody_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_TABLE} FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_fund_custody()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_fund_custody_retained BEFORE TRUNCATE "
        f"ON {_TABLE} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_welfare_fund_custody()"
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_welfare_wallet_binding() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_account
                WHERE id = NEW.ledger_account_id AND code LIKE 'finance:welfare:fund:%'
            ) THEN
                RAISE EXCEPTION 'A welfare liability cannot become a wallet' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_welfare_wallet_binding BEFORE INSERT OR UPDATE OF ledger_account_id
        ON uvse_finance_wallet FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_wallet_binding()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_welfare_journal_line() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            closed timestamptz;
        BEGIN
            SELECT closed_at INTO closed FROM uvse_finance_welfare_fund
            WHERE ledger_account_id = NEW.account_id FOR SHARE;
            IF FOUND AND (closed IS NOT NULL OR NEW.direction <> 'credit') THEN
                RAISE EXCEPTION 'Welfare custody requires a governed settlement'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_welfare_journal_line BEFORE INSERT ON uvse_finance_journal_entry
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_journal_line()
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Welfare custody history must be retained")
    op.execute("DROP TRIGGER uvse_welfare_journal_line ON uvse_finance_journal_entry")
    op.execute("DROP TRIGGER uvse_welfare_wallet_binding ON uvse_finance_wallet")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_guard_welfare_journal_line()")
    op.execute("DROP FUNCTION uvse_guard_welfare_wallet_binding()")
    op.execute("DROP FUNCTION uvse_guard_welfare_fund_custody()")
