"""Retain governed MGR reversal cases, decisions and exact split journal links."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0106_mgr_allocation_reversal"
down_revision: str | None = "0105_fixed_deposit_rollover"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_mgr_reversal_case"
_APPROVAL = "uvse_finance_mgr_reversal_approval"
_REVERSAL = "uvse_finance_mgr_allocation_reversal"
_PAYMENT = "uvse_finance_contribution_payment_allocation"
_REFUND = "uvse_finance_contribution_refund"


def _reference(name: str, table: str, *, nullable: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name, sa.Uuid(), sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"), nullable=nullable
    )


def upgrade() -> None:
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("cycle_id", "uvse_finance_contribution_cycle"),
        _reference("group_id", "uvse_organization"),
        _reference("branch_id", "uvse_organization"),
        sa.Column("snapshot_digest", sa.String(64), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("reason_code", sa.String(48), nullable=False),
        sa.Column("state", sa.String(12), nullable=False, server_default="pending"),
        sa.Column("blocker", sa.String(48), nullable=True),
        _reference("opened_audit_id", "uvse_audit_record"),
        _reference("posted_audit_id", "uvse_audit_record", nullable=True),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("opened_audit_id"),
        sa.UniqueConstraint("posted_audit_id"),
        sa.CheckConstraint("length(snapshot_digest) = 64", name="snapshot"),
        sa.CheckConstraint("amount_minor >= 0", name="amount"),
        sa.CheckConstraint(
            "(state = 'pending' AND posted_at IS NULL AND posted_audit_id IS NULL) OR "
            "(state = 'posted' AND posted_at IS NOT NULL AND posted_audit_id IS NOT NULL "
            "AND blocker IS NULL)",
            name="posting",
        ),
    )
    op.create_index("ix_mgr_reversal_case_cycle", _CASE, ["cycle_id"])
    op.create_index(
        "uq_mgr_reversal_case_posted",
        _CASE,
        ["cycle_id"],
        unique=True,
        postgresql_where=sa.text("state = 'posted'"),
    )
    op.create_table(
        _APPROVAL,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("case_id", _CASE),
        sa.Column("side", sa.String(8), nullable=False),
        _reference("identity_id", "uvse_identity"),
        _reference("assignment_id", "uvse_admin_assignment"),
        _reference("audit_id", "uvse_audit_record"),
        sa.UniqueConstraint("audit_id"),
        sa.UniqueConstraint("case_id", "side", name="uq_mgr_reversal_approval_side"),
        sa.UniqueConstraint("case_id", "identity_id", name="uq_mgr_reversal_approval_identity"),
        sa.CheckConstraint("side IN ('group','branch')", name="side"),
    )
    op.create_table(
        _REVERSAL,
        sa.Column(
            "allocation_id",
            sa.Uuid(),
            sa.ForeignKey(
                "uvse_finance_merry_go_round_obligation_allocation.id", ondelete="RESTRICT"
            ),
            primary_key=True,
        ),
        _reference("case_id", _CASE),
        _reference("journal_batch_id", "uvse_finance_journal_batch"),
        sa.UniqueConstraint("journal_batch_id"),
    )
    op.create_index("ix_mgr_allocation_reversal_case", _REVERSAL, ["case_id"])
    op.execute(
        """
        CREATE FUNCTION uvse_mgr_reversal_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'MGR reversal history is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    for table in (_CASE, _APPROVAL, _REVERSAL):
        events = "DELETE" if table == _CASE else "UPDATE OR DELETE"
        op.execute(
            f"CREATE TRIGGER mgr_reversal_immutable BEFORE {events} ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_reversal_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER mgr_reversal_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_mgr_reversal_immutable()"
        )
    op.execute(
        """
        CREATE FUNCTION uvse_mgr_reversal_case_guard() RETURNS trigger AS $$
        BEGIN
            IF (TG_OP = 'INSERT' AND NEW.state <> 'pending')
                OR (TG_OP = 'UPDATE' AND (
                    OLD.state = 'posted' OR
                    (to_jsonb(NEW) - ARRAY['state','blocker','posted_at','posted_audit_id'])
                    IS DISTINCT FROM
                    (to_jsonb(OLD) - ARRAY['state','blocker','posted_at','posted_audit_id'])
                ))
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record a
                    JOIN uvse_finance_contribution_cycle c ON c.id = NEW.cycle_id
                    JOIN uvse_finance_contribution_program p ON p.id = c.program_id
                    JOIN uvse_organization g ON g.id = NEW.group_id
                    JOIN uvse_organization cbo ON cbo.id = g.parent_id
                    JOIN uvse_organization b ON b.id = cbo.parent_id
                    WHERE a.id = NEW.opened_audit_id
                      AND a.action = 'finance.contribution.mgr_reversal_requested' AND a.actor_type = 'user'
                      AND a.resource_type = 'merry_go_round_reversal'
                      AND a.resource_id = NEW.id AND a.scope_id = NEW.group_id
                      AND a.details->>'terms_sha256' = 'sha256:' || NEW.snapshot_digest
                      AND a.details->>'reason_code' = NEW.reason_code
                      AND p.program_type = 'merry_go_round' AND p.scope_organization_id = g.id
                      AND g.kind = 'group' AND cbo.kind = 'cbo' AND b.kind = 'branch'
                      AND NEW.branch_id = b.id
                ) THEN
                RAISE EXCEPTION 'Invalid MGR reversal case' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"CREATE TRIGGER mgr_reversal_case_guard BEFORE INSERT OR UPDATE ON {_CASE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_reversal_case_guard()"
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_mgr_reversal_approval_guard() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} c
                JOIN uvse_audit_record a ON a.id = NEW.audit_id
                JOIN uvse_audit_record opening ON opening.id = c.opened_audit_id
                JOIN uvse_admin_assignment s ON s.id = NEW.assignment_id
                WHERE c.id = NEW.case_id AND c.state = 'pending'
                  AND a.action = 'finance.contribution.mgr_reversal_approved'
                  AND a.resource_type = 'merry_go_round_reversal'
                  AND a.resource_id = c.id AND a.scope_id = c.group_id
                  AND a.actor_id = NEW.identity_id AND s.user_id = NEW.identity_id
                  AND opening.actor_id <> NEW.identity_id
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_identity_person_binding opener
                      JOIN uvse_identity_person_binding reviewer ON reviewer.person_id = opener.person_id
                      WHERE opener.identity_id = opening.actor_id AND reviewer.identity_id = NEW.identity_id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_identity_person_event opener
                      JOIN uvse_identity_person_event reviewer ON reviewer.person_id = opener.person_id
                      WHERE opener.identity_id = opening.actor_id AND reviewer.identity_id = NEW.identity_id
                        AND opener.event_type = 'linked' AND reviewer.event_type = 'linked'
                  )
                  AND a.details->>'terms_sha256' = 'sha256:' || c.snapshot_digest
                  AND (
                      (NEW.side = 'group' AND s.organization_id = c.group_id AND s.role = 'group_leader')
                      OR (NEW.side = 'branch' AND s.organization_id = c.branch_id AND s.role = 'branch_admin')
                  )
            ) THEN
                RAISE EXCEPTION 'Invalid MGR reversal approval' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"CREATE TRIGGER mgr_reversal_approval_guard BEFORE INSERT ON {_APPROVAL} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_reversal_approval_guard()"
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_mgr_reversal_settlement_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_REVERSAL}' THEN
                IF EXISTS (
                    SELECT 1 FROM {_CASE} c WHERE c.id = NEW.case_id AND c.state = 'posted'
                ) THEN
                    RETURN NEW;
                END IF;
                RAISE EXCEPTION 'MGR inverse journal requires a posted case'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_allocation_reversal_guard';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} c
                JOIN uvse_finance_contribution_cycle cy ON cy.id = c.cycle_id
                JOIN uvse_audit_record audit ON audit.id = c.posted_audit_id
                WHERE c.id = NEW.id AND c.state = 'posted'
                  AND cy.state = 'cancelled' AND cy.ended_at = c.posted_at
                  AND cy.collected_minor = c.amount_minor
                  AND audit.action = 'finance.contribution.mgr_reversal_posted'
                  AND audit.resource_type = 'merry_go_round_reversal'
                  AND audit.resource_id = c.id AND audit.scope_id = c.group_id
                  AND (SELECT count(*) FROM {_APPROVAL} a WHERE a.case_id = c.id) = 2
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_payout p
                      WHERE p.cycle_id = cy.id AND (p.state <> 'rejected' OR p.journal_batch_id IS NOT NULL)
                  )
                  AND EXISTS (SELECT 1 FROM {_REVERSAL} r WHERE r.case_id = c.id)
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_merry_go_round_obligation_allocation original
                      WHERE original.cycle_id = cy.id AND NOT EXISTS (
                          SELECT 1 FROM {_REVERSAL} r WHERE r.case_id = c.id AND r.allocation_id = original.id
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM {_REVERSAL} r
                      JOIN uvse_finance_merry_go_round_obligation_allocation original ON original.id = r.allocation_id
                      JOIN uvse_finance_journal_batch journal ON journal.id = r.journal_batch_id
                      WHERE r.case_id = c.id AND (
                          original.cycle_id <> cy.id
                          OR journal.source_id <> original.id
                          OR journal.source_type <> 'finance.contribution.merry_go_round_reversal'
                          OR journal.audit_record_id <> c.posted_audit_id
                          OR EXISTS (
                              (SELECT account_id, direction, amount_minor
                               FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id)
                              EXCEPT ALL
                              (SELECT account_id, CASE direction WHEN 'debit' THEN 'credit' ELSE 'debit' END, amount_minor
                               FROM uvse_finance_journal_entry WHERE journal_batch_id = original.journal_batch_id)
                          )
                          OR (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) <> 4
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_payment_allocation pa
                      WHERE pa.cycle_id = cy.id AND (
                          pa.refunded_minor <> pa.amount_minor OR NOT EXISTS (
                              SELECT 1 FROM uvse_finance_contribution_refund refund
                              JOIN uvse_finance_journal_batch journal ON journal.id = refund.journal_batch_id
                              JOIN uvse_finance_wallet wallet ON wallet.id = pa.source_wallet_id
                              JOIN uvse_finance_contribution_escrow escrow ON escrow.id = pa.escrow_account_id
                              WHERE refund.payment_allocation_id = pa.id AND refund.state = 'posted'
                                AND refund.destination_wallet_id = pa.source_wallet_id
                                AND refund.amount_minor = pa.amount_minor
                                AND refund.posted_at = c.posted_at
                                AND refund.owner_approved_by = (
                                    SELECT a.identity_id FROM {_APPROVAL} a WHERE a.case_id = c.id AND a.side = 'group'
                                )
                                AND refund.branch_approved_by = (
                                    SELECT a.identity_id FROM {_APPROVAL} a WHERE a.case_id = c.id AND a.side = 'branch'
                                )
                                AND journal.source_id = refund.id AND journal.audit_record_id = c.posted_audit_id
                                AND journal.source_type = 'finance.contribution.refund'
                                AND 2 = (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id)
                                AND EXISTS (
                                    SELECT 1 FROM uvse_finance_journal_entry entry
                                    WHERE entry.journal_batch_id = journal.id AND entry.account_id = wallet.ledger_account_id
                                      AND entry.direction = 'credit' AND entry.amount_minor = refund.amount_minor
                                )
                                AND EXISTS (
                                    SELECT 1 FROM uvse_finance_journal_entry entry
                                    WHERE entry.journal_batch_id = journal.id AND entry.account_id = escrow.ledger_account_id
                                      AND entry.direction = 'debit' AND entry.amount_minor = refund.amount_minor
                                )
                          )
                      )
                  )
            ) THEN
                RAISE EXCEPTION 'MGR settlement must retain exact approved journals'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_reversal_settlement_guard';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER mgr_reversal_settlement_guard AFTER UPDATE ON {_CASE} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state = 'posted') "
        "EXECUTE FUNCTION uvse_mgr_reversal_settlement_guard()"
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_mgr_reversal_insert_guard() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} c
                JOIN uvse_finance_merry_go_round_obligation_allocation a ON a.id = NEW.allocation_id
                WHERE c.id = NEW.case_id AND c.state = 'pending' AND a.cycle_id = c.cycle_id
            ) THEN
                RAISE EXCEPTION 'MGR inverse journal requires its exact pending case'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_allocation_reversal_guard';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"CREATE TRIGGER mgr_allocation_reversal_insert BEFORE INSERT ON {_REVERSAL} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_reversal_insert_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER mgr_allocation_reversal_guard AFTER INSERT ON {_REVERSAL} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_mgr_reversal_settlement_guard()"
    )

    op.execute(
        f"""
        CREATE FUNCTION uvse_mgr_reversal_retained_payment() RETURNS trigger AS $$
        DECLARE candidate_ids uuid[] := ARRAY[]::uuid[];
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM {_CASE} WHERE state = 'posted') THEN
                    RAISE EXCEPTION 'Posted MGR reversal payment history is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF TG_TABLE_NAME = '{_PAYMENT}' THEN
                IF TG_OP <> 'INSERT' THEN
                    candidate_ids := array_append(candidate_ids, OLD.cycle_id);
                END IF;
                IF TG_OP <> 'DELETE' THEN
                    candidate_ids := array_append(candidate_ids, NEW.cycle_id);
                END IF;
            ELSE
                SELECT ARRAY(
                    SELECT p.cycle_id FROM {_PAYMENT} p WHERE p.id = ANY(
                        CASE TG_OP
                            WHEN 'INSERT' THEN ARRAY[NEW.payment_allocation_id]
                            WHEN 'DELETE' THEN ARRAY[OLD.payment_allocation_id]
                            ELSE ARRAY[OLD.payment_allocation_id, NEW.payment_allocation_id]
                        END
                    )
                ) INTO candidate_ids;
            END IF;
            IF EXISTS (
                SELECT 1 FROM {_CASE} WHERE cycle_id = ANY(candidate_ids) AND state = 'posted'
            ) THEN
                RAISE EXCEPTION 'Posted MGR reversal payment history is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    for table in (_PAYMENT, _REFUND):
        op.execute(
            f"CREATE TRIGGER mgr_reversal_retained_payment BEFORE INSERT OR UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_reversal_retained_payment()"
        )
        op.execute(
            f"CREATE TRIGGER mgr_reversal_retained_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_mgr_reversal_retained_payment()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_CASE}, {_APPROVAL}, {_REVERSAL} IN ACCESS EXCLUSIVE MODE")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_CASE}) THEN
                RAISE EXCEPTION 'Cannot remove retained MGR reversal cases' USING ERRCODE = '23514';
            END IF;
        END;
        $$
        """
    )
    for table in (_PAYMENT, _REFUND):
        op.execute(f"DROP TRIGGER mgr_reversal_retained_truncate ON {table}")
        op.execute(f"DROP TRIGGER mgr_reversal_retained_payment ON {table}")
    op.execute("DROP FUNCTION uvse_mgr_reversal_retained_payment()")
    for table in (_REVERSAL, _APPROVAL, _CASE):
        op.drop_table(table)
    op.execute("DROP FUNCTION uvse_mgr_reversal_insert_guard()")
    op.execute("DROP FUNCTION uvse_mgr_reversal_settlement_guard()")
    op.execute("DROP FUNCTION uvse_mgr_reversal_approval_guard()")
    op.execute("DROP FUNCTION uvse_mgr_reversal_case_guard()")
    op.execute("DROP FUNCTION uvse_mgr_reversal_immutable()")
