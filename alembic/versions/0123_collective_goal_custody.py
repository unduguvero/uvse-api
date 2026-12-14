"""Lock new collective goal contributions to a program-specific liability."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "0123_collective_goal_custody"
down_revision: str | None = "0122_grow_contribution_mandate"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_ESCROW = "uvse_finance_contribution_escrow"
_PROGRAM = "uvse_finance_contribution_program"
_CYCLE = "uvse_finance_contribution_cycle"
_ACCOUNT = "uvse_finance_account"
_WALLET = "uvse_finance_wallet"
_ENTRY = "uvse_finance_journal_entry"
_REFUND = "uvse_finance_contribution_refund"
_COMMAND = "uvse_finance_contribution_payment_command"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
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
    for side in ("branch", "owner"):
        column = f"{side}_approval_assignment_id"
        op.add_column(_REFUND, sa.Column(column, UUID(as_uuid=True)))
        op.create_foreign_key(
            f"fk_uvse_contribution_refund_{side}_authority",
            _REFUND,
            "uvse_admin_assignment",
            [column, f"{side}_approved_by"],
            ["id", "user_id"],
            ondelete="RESTRICT",
        )
        audit_column = f"{side}_approval_audit_id"
        op.add_column(_REFUND, sa.Column(audit_column, UUID(as_uuid=True)))
        op.create_foreign_key(
            f"fk_uvse_contribution_refund_{side}_audit",
            _REFUND,
            "uvse_audit_record",
            [audit_column],
            ["id"],
            ondelete="RESTRICT",
        )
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
        CREATE FUNCTION uvse_collective_refund_approval_digest(
            refund_id uuid, approval_side text, assignment_id uuid, actor_id uuid
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT 'sha256:' || encode(sha256(
                convert_to('uvse.collective.refund.authority.v2', 'UTF8')
                || uuid_send(refund.id) || uuid_send(payment.id) || uuid_send(payment.payment_command_id)
                || uuid_send(payment.cycle_id) || uuid_send(payment.program_id)
                || uuid_send(payment.payer_identity_id) || uuid_send(payment.source_wallet_id)
                || uuid_send(payment.escrow_account_id) || uuid_send(payment.journal_batch_id)
                || uuid_send(refund.destination_wallet_id)
                || int8send(payment.amount_minor) || int8send(refund.amount_minor)
                || uuid_send(assignment_id) || uuid_send(actor_id)
                || uuid_send(CASE WHEN approval_side = 'branch_custodian' THEN custody.branch_organization_id
                                  ELSE program.owner_organization_id END)
                || convert_to(approval_side, 'UTF8')
            ), 'hex')
            FROM uvse_finance_contribution_refund refund
            JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = refund.payment_allocation_id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = payment.cycle_id
            JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
            JOIN uvse_finance_contribution_escrow custody ON custody.id = cycle.escrow_account_id
            WHERE refund.id = refund_id AND program.program_type = 'organization_goal'
              AND approval_side IN ('branch_custodian', 'owner_admin')
              AND refund.destination_wallet_id = payment.source_wallet_id
              AND payment.escrow_account_id = custody.id AND payment.program_id = program.id
        $$;
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_refund_approval_matches(
            refund_id uuid, approval_side text
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_refund refund
                JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = refund.payment_allocation_id
                JOIN uvse_finance_contribution_program program ON program.id = payment.program_id
                JOIN uvse_audit_record audit ON audit.id =
                    CASE WHEN approval_side = 'branch_custodian' THEN refund.branch_approval_audit_id
                         ELSE refund.owner_approval_audit_id END
                WHERE refund.id = refund_id AND audit.outcome = 'success' AND audit.actor_type = 'user'
                  AND audit.actor_id = CASE WHEN approval_side = 'branch_custodian' THEN refund.branch_approved_by
                                            ELSE refund.owner_approved_by END
                  AND audit.scope_id = program.scope_organization_id
                  AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = payment.cycle_id
                  AND (
                      audit.action = 'finance.contribution.refund_approved'
                      OR (audit.action = 'finance.contribution.refund_posted' AND refund.state = 'posted'
                          AND EXISTS (
                              SELECT 1 FROM uvse_finance_journal_batch batch
                              WHERE batch.id = refund.journal_batch_id AND batch.audit_record_id = audit.id
                                AND batch.source_id = refund.id AND batch.source_type = 'finance.contribution.refund'
                          ))
                  )
                  AND audit.details->>'terms_sha256' = uvse_collective_refund_approval_digest(
                      refund.id, approval_side,
                      CASE WHEN approval_side = 'branch_custodian' THEN refund.branch_approval_assignment_id
                           ELSE refund.owner_approval_assignment_id END,
                      audit.actor_id
                  )
            )
        $$;
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_refund_approval_current(
            refund_id uuid, approval_side text, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT uvse_collective_refund_approval_matches(refund_id, approval_side)
               AND EXISTS (
                SELECT 1 FROM uvse_finance_contribution_refund refund
                JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = refund.payment_allocation_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = payment.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                JOIN uvse_finance_contribution_escrow custody ON custody.id = cycle.escrow_account_id
                JOIN uvse_organization owner_scope ON owner_scope.id = program.owner_organization_id
                JOIN uvse_organization parent ON parent.id = owner_scope.parent_id
                JOIN uvse_organization branch_scope ON branch_scope.id = custody.branch_organization_id
                JOIN uvse_organization foundation ON foundation.id = branch_scope.parent_id
                JOIN uvse_admin_assignment grant_row ON grant_row.id =
                    CASE WHEN approval_side = 'branch_custodian' THEN refund.branch_approval_assignment_id
                         ELSE refund.owner_approval_assignment_id END
                JOIN uvse_identity identity ON identity.id = grant_row.user_id
                WHERE refund.id = refund_id AND program.program_type = 'organization_goal'
                  AND identity.status = 'active' AND grant_row.state = 'active'
                  AND grant_row.starts_at <= checked_at
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > checked_at)
                  AND owner_scope.state = 'active' AND parent.state = 'active'
                  AND branch_scope.state = 'active' AND foundation.state = 'active'
                  AND branch_scope.id = CASE WHEN owner_scope.kind = 'group'
                                             THEN parent.parent_id ELSE owner_scope.parent_id END
                  AND (
                      (approval_side = 'branch_custodian' AND grant_row.role = 'branch_admin'
                         AND grant_row.organization_id = branch_scope.id)
                      OR (approval_side = 'owner_admin' AND grant_row.organization_id = owner_scope.id
                          AND ((owner_scope.kind = 'group' AND grant_row.role = 'group_leader')
                               OR (owner_scope.kind = 'cbo' AND grant_row.role = 'cbo_admin')))
                  )
            )
        $$;
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_refund_guard() RETURNS trigger AS $$
        DECLARE
            owner_org uuid;
            branch_org uuid;
            checked_at timestamptz;
            recorded uvse_finance_contribution_refund%ROWTYPE;
        BEGIN
            IF TG_OP <> 'INSERT' AND (
                OLD.branch_approval_audit_id IS NOT NULL OR OLD.owner_approval_audit_id IS NOT NULL OR EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                    JOIN uvse_finance_contribution_cycle cycle ON cycle.id = payment.cycle_id
                    JOIN uvse_finance_contribution_program p ON p.id = cycle.program_id
                    WHERE payment.id = OLD.payment_allocation_id AND p.program_type = 'organization_goal'
                )
            ) THEN
                IF OLD.state = 'posted' THEN
                    IF TG_OP = 'DELETE' OR OLD IS DISTINCT FROM NEW THEN
                        RAISE EXCEPTION 'Collective refund history is immutable' USING ERRCODE = '23514';
                    END IF;
                    RETURN NEW;
                END IF;
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'Collective refund request is retained' USING ERRCODE = '23514';
                END IF;
                IF TG_OP = 'UPDATE' AND ROW(OLD.payment_allocation_id, OLD.destination_wallet_id, OLD.amount_minor)
                    IS DISTINCT FROM ROW(NEW.payment_allocation_id, NEW.destination_wallet_id, NEW.amount_minor)
                THEN
                    RAISE EXCEPTION 'Collective refund approval audit does not match its authority'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            SELECT p.owner_organization_id, escrow.branch_organization_id INTO owner_org, branch_org
              FROM uvse_finance_contribution_payment_allocation payment
              JOIN uvse_finance_contribution_cycle c ON c.id = payment.cycle_id
              JOIN uvse_finance_contribution_program p ON p.id = c.program_id
              JOIN uvse_finance_contribution_escrow escrow ON escrow.id = c.escrow_account_id
              WHERE payment.id = NEW.payment_allocation_id AND p.program_type = 'organization_goal';
            IF owner_org IS NULL THEN
                IF NEW.branch_approval_audit_id IS NOT NULL OR NEW.owner_approval_audit_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Collective refund approval audit does not match its authority'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            -- Read the settled row because a command can flush before its audit is appended.
            SELECT * INTO recorded FROM uvse_finance_contribution_refund WHERE id = NEW.id;
            IF NOT FOUND THEN
                RETURN NEW;
            END IF;
            IF (recorded.branch_approval_audit_id IS NOT NULL AND
                NOT uvse_collective_refund_approval_matches(NEW.id, 'branch_custodian'))
               OR (recorded.owner_approval_audit_id IS NOT NULL AND
                   NOT uvse_collective_refund_approval_matches(NEW.id, 'owner_admin'))
               OR (TG_OP = 'INSERT' AND
                   (((recorded.branch_approved_by IS NOT NULL OR recorded.branch_approval_assignment_id IS NOT NULL)
                     AND recorded.branch_approval_audit_id IS NULL)
                    OR ((recorded.owner_approved_by IS NOT NULL OR recorded.owner_approval_assignment_id IS NOT NULL)
                        AND recorded.owner_approval_audit_id IS NULL)))
               OR (TG_OP = 'UPDATE' AND
                   ((recorded.branch_approval_audit_id IS NULL AND
                     (OLD.branch_approval_audit_id IS NOT NULL OR
                      recorded.branch_approved_by IS DISTINCT FROM OLD.branch_approved_by OR
                      recorded.branch_approval_assignment_id IS DISTINCT FROM OLD.branch_approval_assignment_id))
                     OR (recorded.owner_approval_audit_id IS NULL AND
                         (OLD.owner_approval_audit_id IS NOT NULL OR
                          recorded.owner_approved_by IS DISTINCT FROM OLD.owner_approved_by OR
                          recorded.owner_approval_assignment_id IS DISTINCT FROM OLD.owner_approval_assignment_id))))
               OR (recorded.state = 'posted' AND
                   (recorded.branch_approval_audit_id IS NULL OR recorded.owner_approval_audit_id IS NULL))
            THEN
                RAISE EXCEPTION 'Collective refund approval audit does not match its authority'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.state <> 'posted' THEN
                RETURN NEW;
            END IF;
            IF NEW.posted_at IS NULL THEN
                RAISE EXCEPTION 'Collective refund settlement time is missing' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch batch
                JOIN uvse_audit_record branch_audit ON branch_audit.id = NEW.branch_approval_audit_id
                JOIN uvse_audit_record owner_audit ON owner_audit.id = NEW.owner_approval_audit_id
                WHERE batch.id = NEW.journal_batch_id
                  AND batch.source_id = NEW.id AND batch.source_type = 'finance.contribution.refund'
                  AND (
                      (batch.audit_record_id = branch_audit.id
                       AND branch_audit.action = 'finance.contribution.refund_posted'
                       AND owner_audit.action = 'finance.contribution.refund_approved')
                      OR (batch.audit_record_id = owner_audit.id
                          AND owner_audit.action = 'finance.contribution.refund_posted'
                          AND branch_audit.action = 'finance.contribution.refund_approved')
                  )
            ) THEN
                RAISE EXCEPTION 'Collective refund journal requires its two exact approval audits'
                    USING ERRCODE = '23514';
            END IF;
            checked_at := clock_timestamp();
            IF NOT EXISTS (
                SELECT 1 FROM uvse_admin_assignment owner_assignment
                JOIN uvse_identity owner_identity ON owner_identity.id = owner_assignment.user_id
                JOIN uvse_organization owner_scope ON owner_scope.id = owner_assignment.organization_id
                JOIN uvse_organization parent ON parent.id = owner_scope.parent_id
                JOIN uvse_admin_assignment branch_assignment
                  ON branch_assignment.id = NEW.branch_approval_assignment_id
                JOIN uvse_identity branch_identity ON branch_identity.id = branch_assignment.user_id
                JOIN uvse_organization branch_scope ON branch_scope.id = branch_assignment.organization_id
                JOIN uvse_organization foundation ON foundation.id = branch_scope.parent_id
                WHERE owner_assignment.id = NEW.owner_approval_assignment_id
                  AND owner_scope.id = owner_org AND branch_scope.id = branch_org
                  AND branch_scope.id = CASE WHEN owner_scope.kind = 'group'
                                            THEN parent.parent_id ELSE owner_scope.parent_id END
                  AND owner_assignment.user_id = NEW.owner_approved_by
                  AND branch_assignment.user_id = NEW.branch_approved_by
                  AND branch_assignment.user_id <> owner_assignment.user_id
                  AND owner_identity.status = 'active' AND branch_identity.status = 'active'
                  AND owner_assignment.state = 'active' AND branch_assignment.state = 'active'
                  AND owner_assignment.starts_at <= checked_at AND branch_assignment.starts_at <= checked_at
                  AND (owner_assignment.expires_at IS NULL OR owner_assignment.expires_at > checked_at)
                  AND (branch_assignment.expires_at IS NULL OR branch_assignment.expires_at > checked_at)
                  AND owner_scope.state = 'active' AND parent.state = 'active'
                  AND branch_scope.state = 'active' AND foundation.state = 'active'
                  AND branch_assignment.role = 'branch_admin'
                  AND ((owner_scope.kind = 'group' AND owner_assignment.role = 'group_leader')
                       OR (owner_scope.kind = 'cbo' AND owner_assignment.role = 'cbo_admin'))
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_identity_person_binding first_link
                      JOIN uvse_identity_person_binding second_link USING (person_id)
                      WHERE first_link.identity_id = owner_identity.id
                        AND second_link.identity_id = branch_identity.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_identity_person_event first_link
                      JOIN uvse_identity_person_event second_link USING (person_id)
                      WHERE first_link.identity_id = owner_identity.id
                        AND second_link.identity_id = branch_identity.id
                        AND first_link.event_type = 'linked' AND second_link.event_type = 'linked'
                  )
            ) THEN
                RAISE EXCEPTION 'Collective refund approvals are stale' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payment_allocation p
                JOIN uvse_finance_contribution_payment_command cmd ON cmd.id = p.payment_command_id
                JOIN uvse_finance_contribution_cycle c ON c.id = p.cycle_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = c.escrow_account_id
                JOIN uvse_finance_wallet wallet ON wallet.id = cmd.source_wallet_id
                JOIN uvse_finance_journal_batch original ON original.id = cmd.journal_batch_id
                JOIN uvse_finance_journal_batch reversal ON reversal.id = NEW.journal_batch_id
                JOIN uvse_finance_journal_entry original_debit ON original_debit.journal_batch_id = original.id
                JOIN uvse_finance_journal_entry original_credit ON original_credit.journal_batch_id = original.id
                JOIN uvse_finance_journal_entry return_debit ON return_debit.journal_batch_id = reversal.id
                JOIN uvse_finance_journal_entry return_credit ON return_credit.journal_batch_id = reversal.id
                WHERE p.id = NEW.payment_allocation_id AND p.escrow_account_id = escrow.id
                  AND p.program_id = c.program_id AND cmd.cycle_id = c.id
                  AND cmd.state = 'posted' AND cmd.funding_basis = 'owner_wallet'
                  AND cmd.participation_id = p.participation_id AND cmd.payer_identity_id = p.payer_identity_id
                  AND cmd.amount_minor = p.amount_minor AND p.refunded_minor = NEW.amount_minor
                  AND wallet.id = p.source_wallet_id AND wallet.id = NEW.destination_wallet_id
                  AND wallet.identity_id = p.payer_identity_id AND wallet.purpose = 'personal'
                  AND original.id = p.journal_batch_id AND original.source_id = cmd.id
                  AND original.source_type = 'finance.contribution.payment'
                  AND original.audit_record_id = cmd.audit_record_id
                  AND reversal.source_id = NEW.id AND reversal.source_type = 'finance.contribution.refund'
                  AND original_debit.account_id = wallet.ledger_account_id AND original_debit.direction = 'debit'
                  AND original_credit.account_id = escrow.ledger_account_id AND original_credit.direction = 'credit'
                  AND return_debit.account_id = escrow.ledger_account_id AND return_debit.direction = 'debit'
                  AND return_credit.account_id = wallet.ledger_account_id AND return_credit.direction = 'credit'
                  AND original_debit.amount_minor = p.amount_minor AND original_credit.amount_minor = p.amount_minor
                  AND return_debit.amount_minor = NEW.amount_minor AND return_credit.amount_minor = NEW.amount_minor
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = original.id) = 2
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = reversal.id) = 2
            ) THEN
                RAISE EXCEPTION 'Collective refund lacks original-source journal proof' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_evidence_guard() RETURNS trigger AS $$
        DECLARE
            dedicated boolean;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_contribution_payment_command' THEN
                IF OLD.state = 'posted' AND EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_cycle c
                    JOIN uvse_finance_contribution_escrow e ON e.id = c.escrow_account_id
                    WHERE c.id = OLD.cycle_id AND e.goal_program_id IS NOT NULL
                ) AND (TG_OP = 'DELETE' OR OLD IS DISTINCT FROM NEW) THEN
                    RAISE EXCEPTION 'Posted custody command is immutable' USING ERRCODE = '23514';
                END IF;
            ELSE
                SELECT goal_program_id IS NOT NULL INTO dedicated FROM uvse_finance_contribution_escrow
                    WHERE id = OLD.escrow_account_id;
                IF dedicated AND (TG_OP = 'DELETE' OR
                    (to_jsonb(OLD) - 'refunded_minor') IS DISTINCT FROM (to_jsonb(NEW) - 'refunded_minor'))
                THEN
                    RAISE EXCEPTION 'Posted custody allocation is immutable' USING ERRCODE = '23514';
                END IF;
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE FUNCTION uvse_collective_custody_refund_counter_guard() RETURNS trigger AS $$
        BEGIN
            IF NEW.refunded_minor IS DISTINCT FROM OLD.refunded_minor
               AND EXISTS (SELECT 1 FROM uvse_finance_contribution_escrow
                           WHERE id = NEW.escrow_account_id AND goal_program_id IS NOT NULL)
               AND NOT EXISTS (
                   SELECT 1 FROM uvse_finance_contribution_refund refund
                   JOIN uvse_finance_journal_batch j ON j.id = refund.journal_batch_id
                   JOIN uvse_finance_contribution_escrow escrow ON escrow.id = NEW.escrow_account_id
                   JOIN uvse_finance_wallet wallet ON wallet.id = NEW.source_wallet_id
                   JOIN uvse_finance_journal_entry debit ON debit.journal_batch_id = j.id
                   JOIN uvse_finance_journal_entry credit ON credit.journal_batch_id = j.id
                   WHERE refund.payment_allocation_id = NEW.id AND refund.state = 'posted'
                     AND refund.destination_wallet_id = NEW.source_wallet_id
                     AND refund.amount_minor = NEW.refunded_minor AND NEW.refunded_minor = NEW.amount_minor
                     AND j.source_id = refund.id AND j.source_type = 'finance.contribution.refund'
                     AND OLD.refunded_minor = 0
                     AND debit.account_id = escrow.ledger_account_id AND debit.direction = 'debit'
                     AND credit.account_id = wallet.ledger_account_id AND credit.direction = 'credit'
                     AND debit.amount_minor = NEW.refunded_minor AND credit.amount_minor = NEW.refunded_minor
                     AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = j.id) = 2
               ) THEN
                RAISE EXCEPTION 'Collective refund counter requires original-source journal proof'
                    USING ERRCODE = '23514';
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
            ELSIF EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch
                WHERE id = NEW.journal_batch_id AND source_type = 'finance.collective_installment.posted'
            ) THEN
                IF to_regprocedure('uvse_require_collective_installment_journal(uuid)') IS NULL THEN
                    RAISE EXCEPTION 'Unsupported collective custody journal' USING ERRCODE = '23514';
                END IF;
                PERFORM uvse_require_collective_installment_journal(NEW.journal_batch_id);
                RETURN NEW;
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
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_refund AFTER INSERT OR UPDATE ON {_REFUND} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_refund_guard()"
    )
    op.execute(
        f"CREATE TRIGGER collective_custody_retain_refund BEFORE DELETE ON {_REFUND} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_custody_refund_guard()"
    )
    for role, table in (("command_evidence", _COMMAND), ("allocation_evidence", _ALLOCATION)):
        op.execute(
            f"CREATE TRIGGER collective_custody_{role} BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_collective_custody_evidence_guard()"
        )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_refund_counter AFTER UPDATE ON {_ALLOCATION} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_refund_counter_guard()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_REFUND}, {_ESCROW} IN ACCESS EXCLUSIVE MODE")
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_ESCROW} WHERE goal_program_id IS NOT NULL)
               OR EXISTS (SELECT 1 FROM {_REFUND}
                          WHERE branch_approval_assignment_id IS NOT NULL
                             OR owner_approval_assignment_id IS NOT NULL) THEN
                RAISE EXCEPTION 'Collective custody survives downgrade' USING ERRCODE = '55000';
            END IF;
        END $$;
    """)
    op.execute(f"DROP TRIGGER collective_custody_retain_refund ON {_REFUND}")
    for name, table in (
        ("refund_counter", _ALLOCATION),
        ("refund", _REFUND),
        ("journal", _ENTRY),
        ("chart", _ACCOUNT),
        ("wallet", _WALLET),
        ("owner", _PROGRAM),
        ("cycle", _CYCLE),
        ("escrow", _ESCROW),
    ):
        op.execute(f"DROP TRIGGER collective_custody_{name} ON {table}")
        op.execute(f"DROP FUNCTION uvse_collective_custody_{name}_guard()")
    op.execute(f"DROP TRIGGER collective_custody_command_evidence ON {_COMMAND}")
    op.execute(f"DROP TRIGGER collective_custody_allocation_evidence ON {_ALLOCATION}")
    op.execute("DROP FUNCTION uvse_collective_custody_evidence_guard()")
    op.execute("DROP FUNCTION uvse_collective_refund_approval_current(uuid, text, timestamptz)")
    op.execute("DROP FUNCTION uvse_collective_refund_approval_matches(uuid, text)")
    op.execute("DROP FUNCTION uvse_collective_refund_approval_digest(uuid, text, uuid, uuid)")
    for side in ("branch", "owner"):
        op.drop_constraint(f"fk_uvse_contribution_refund_{side}_audit", _REFUND, type_="foreignkey")
        op.drop_column(_REFUND, f"{side}_approval_audit_id")
        op.drop_constraint(
            f"fk_uvse_contribution_refund_{side}_authority", _REFUND, type_="foreignkey"
        )
        op.drop_column(_REFUND, f"{side}_approval_assignment_id")
    op.create_unique_constraint(_BRANCH, _ESCROW, ["branch_organization_id"])
    op.drop_index(_POOL, table_name=_ESCROW)
    op.drop_constraint(_GOAL, _ESCROW, type_="unique")
    op.drop_constraint(_FK, _ESCROW, type_="foreignkey")
    op.drop_column(_ESCROW, "goal_program_id")
