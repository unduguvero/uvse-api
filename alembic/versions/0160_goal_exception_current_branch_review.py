"""Fix new moved-goal exception review to the member's current Branch."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0160_goal_exc_branch_review"
down_revision: str | None = "0159_goal_exception_portability"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "LOCK TABLE uvse_finance_goal_exception, uvse_finance_goal_withdrawal "
        "IN SHARE ROW EXCLUSIVE MODE"
    )
    op.execute(
        "ALTER FUNCTION uvse_guard_goal_exception() RENAME TO uvse_guard_goal_exception_before_0160"
    )
    op.execute(
        "ALTER FUNCTION uvse_check_goal_exception_portable_receipt() "
        "RENAME TO uvse_check_goal_exception_portable_receipt_before_0160"
    )
    op.execute("DROP TRIGGER uvse_goal_exception_history ON uvse_finance_goal_exception")
    op.execute(
        "DROP TRIGGER uvse_goal_withdrawal_exception_receipt ON uvse_finance_goal_withdrawal"
    )
    op.execute("DROP TRIGGER uvse_goal_exception_decision_receipt ON uvse_finance_goal_exception")
    op.execute(
        """
        CREATE FUNCTION uvse_guard_goal_exception() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'pending' OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record a
                    JOIN uvse_finance_contribution_program p ON p.id = NEW.program_id
                    JOIN uvse_finance_contribution_cycle c ON c.id = NEW.cycle_id
                    JOIN uvse_finance_contribution_escrow e ON e.id = NEW.escrow_id
                    JOIN uvse_finance_wallet w ON w.id = NEW.wallet_id
                    JOIN uvse_membership m ON m.id = NEW.membership_id
                         AND m.user_id = NEW.member_identity_id
                    JOIN uvse_organization cbo ON cbo.id = m.cbo_id
                         AND cbo.kind = 'cbo' AND cbo.state = 'active'
                    JOIN uvse_organization branch ON branch.id = cbo.parent_id
                         AND branch.kind = 'branch' AND branch.state = 'active'
                    LEFT JOIN uvse_organization grp ON grp.id = m.group_id
                         AND grp.parent_id = cbo.id AND grp.kind = 'group' AND grp.state = 'active'
                    WHERE a.id = NEW.audit_record_id AND a.actor_id = NEW.member_identity_id
                      AND a.actor_type = 'user' AND a.action = 'finance.contribution.goal_exception_requested'
                      AND a.scope_id = NEW.branch_id AND a.resource_id = NEW.id
                      AND a.resource_type = 'contribution_goal_exception' AND a.outcome = 'success'
                      AND a.details->>'terms_sha256' = 'sha256:' || NEW.terms_digest
                      AND p.program_type = 'personal_goal' AND p.owner_type = 'member'
                      AND p.owner_identity_id = NEW.member_identity_id
                      AND p.initiator_identity_id = NEW.member_identity_id
                      AND p.beneficiary_type = 'member'
                      AND p.beneficiary_identity_id = NEW.member_identity_id
                      AND p.state = 'active' AND p.version = NEW.program_version
                      AND c.program_id = p.id AND c.program_version = p.version
                      AND (c.state = 'active' OR (NEW.kind = 'close' AND c.state = 'expired'))
                      AND c.version = NEW.cycle_version
                      AND c.collected_minor = NEW.original_balance_minor
                      AND c.collected_minor < c.target_minor AND c.escrow_account_id = e.id
                      AND e.state = 'active'
                      AND (
                          e.branch_organization_id = branch.id
                          OR e.branch_organization_id =
                             uvse_member_portable_goal_branch(p.id, m.id, NEW.member_identity_id)
                      )
                      AND w.identity_id = NEW.member_identity_id AND w.purpose = 'personal'
                      AND w.state = 'active'
                      AND branch.id = NEW.branch_id
                      AND m.state = 'active' AND m.starts_at <= clock_timestamp()
                      AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
                      AND (m.group_id IS NULL OR grp.id IS NOT NULL)
                      AND coalesce(grp.id, cbo.id) = NEW.member_scope_id
                      AND (
                          p.scope_organization_id IN (cbo.id, grp.id)
                          OR e.branch_organization_id =
                             uvse_member_portable_goal_branch(p.id, m.id, NEW.member_identity_id)
                      )
                      AND EXISTS (
                          SELECT 1 FROM uvse_finance_goal_withdrawal_quota q
                          WHERE q.member_identity_id = NEW.member_identity_id
                            AND q.calendar_year = NEW.calendar_year AND q.withdrawal_count >= 3
                      )
                ) THEN
                    RAISE EXCEPTION 'Invalid goal exception request evidence' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.state = 'pending' AND NEW.state = ANY (ARRAY['approved','declined'])
               AND (to_jsonb(OLD) - ARRAY['state','decided_by','assignment_id','decided_at','decision_audit_id'])
                 = (to_jsonb(NEW) - ARRAY['state','decided_by','assignment_id','decided_at','decision_audit_id']) THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Goal exception history is immutable' USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_check_goal_exception_portable_receipt()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            proposal uvse_finance_goal_exception%ROWTYPE;
            receipt uvse_finance_goal_withdrawal%ROWTYPE;
            proof_clock timestamptz;
            case_id uuid;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_goal_withdrawal' THEN
                case_id := NEW.exception_id;
            ELSE
                case_id := NEW.id;
            END IF;
            SELECT * INTO proposal FROM uvse_finance_goal_exception e WHERE e.id = case_id;
            SELECT * INTO receipt FROM uvse_finance_goal_withdrawal w WHERE w.exception_id = case_id;
            IF proposal.state = 'pending' THEN
                IF receipt.id IS NOT NULL THEN
                    RAISE EXCEPTION 'Goal exception cannot post before approval' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;

            PERFORM id FROM uvse_identity
            WHERE id IN (proposal.member_identity_id, proposal.decided_by) ORDER BY id FOR SHARE;
            PERFORM id FROM uvse_admin_assignment WHERE id = proposal.assignment_id FOR SHARE;
            PERFORM id FROM uvse_membership WHERE id = proposal.membership_id FOR SHARE;
            PERFORM current_membership.id
            FROM uvse_membership current_membership
            JOIN uvse_finance_contribution_escrow escrow ON escrow.id = proposal.escrow_id
            WHERE current_membership.user_id = proposal.member_identity_id
              AND current_membership.state = 'active'
              AND (current_membership.id = proposal.membership_id OR
                   uvse_member_portable_goal_branch(
                       proposal.program_id, current_membership.id, proposal.member_identity_id
                   ) = escrow.branch_organization_id)
            ORDER BY current_membership.id FOR SHARE OF current_membership;
            proof_clock := clock_timestamp();
            IF NOT EXISTS (
                SELECT 1 FROM uvse_admin_assignment a
                JOIN uvse_identity reviewer ON reviewer.id = a.user_id AND reviewer.status = 'active'
                JOIN uvse_identity owner ON owner.id = proposal.member_identity_id AND owner.status = 'active'
                JOIN uvse_organization branch ON branch.id = proposal.branch_id
                     AND branch.kind = 'branch' AND branch.state = 'active'
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                     AND foundation.kind = 'foundation' AND foundation.state = 'active'
                JOIN uvse_finance_contribution_program p ON p.id = proposal.program_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = proposal.escrow_id
                     AND escrow.state = 'active'
                JOIN uvse_audit_record proof ON proof.id = proposal.decision_audit_id
                WHERE a.id = proposal.assignment_id AND a.user_id = proposal.decided_by
                  AND a.organization_id = branch.id
                  AND a.role = 'branch_admin' AND a.scope_kind = 'branch' AND a.state = 'active'
                  AND a.starts_at <= proof_clock AND (a.expires_at IS NULL OR a.expires_at > proof_clock)
                  AND EXISTS (
                      SELECT 1
                      FROM uvse_membership m
                      JOIN uvse_organization cbo ON cbo.id = m.cbo_id
                           AND cbo.kind = 'cbo' AND cbo.state = 'active'
                      JOIN uvse_organization member_branch ON member_branch.id = cbo.parent_id
                           AND member_branch.kind = 'branch' AND member_branch.state = 'active'
                      JOIN uvse_organization member_foundation ON member_foundation.id = member_branch.parent_id
                           AND member_foundation.kind = 'foundation' AND member_foundation.state = 'active'
                      LEFT JOIN uvse_organization grp ON grp.id = m.group_id
                           AND grp.parent_id = cbo.id AND grp.kind = 'group' AND grp.state = 'active'
                      WHERE m.user_id = owner.id AND m.state = 'active' AND m.starts_at <= proof_clock
                        AND (m.expires_at IS NULL OR m.expires_at > proof_clock)
                        AND (m.group_id IS NULL OR grp.id IS NOT NULL)
                        AND member_foundation.id = foundation.id
                        AND (
                            (m.id = proposal.membership_id
                             AND member_branch.id = proposal.branch_id
                             AND coalesce(grp.id, cbo.id) = proposal.member_scope_id
                             AND escrow.branch_organization_id = proposal.branch_id
                             AND p.scope_organization_id IN (cbo.id, grp.id))
                            OR
                            (uvse_member_portable_goal_branch(p.id, m.id, owner.id)
                                 = escrow.branch_organization_id
                             AND EXISTS (
                                 SELECT 1
                                 FROM uvse_membership historical
                                 JOIN uvse_organization original_cbo ON original_cbo.id = historical.cbo_id
                                      AND original_cbo.kind = 'cbo' AND original_cbo.state = 'active'
                                 LEFT JOIN uvse_organization original_group ON original_group.id = historical.group_id
                                      AND original_group.parent_id = original_cbo.id
                                      AND original_group.kind = 'group' AND original_group.state = 'active'
                                 WHERE historical.id = proposal.membership_id
                                   AND historical.user_id = owner.id
                                   AND coalesce(original_group.id, original_cbo.id) = proposal.member_scope_id
                                   AND original_cbo.parent_id = proposal.branch_id
                                   AND (historical.group_id IS NULL OR original_group.id IS NOT NULL)
                             ))
                        )
                  )
                  AND proof.actor_id = proposal.decided_by AND proof.actor_type = 'user'
                  AND proof.action = 'finance.contribution.goal_exception_' || proposal.state
                  AND proof.resource_type = 'contribution_goal_exception' AND proof.resource_id = case_id
                  AND proof.scope_id = proposal.branch_id AND proof.outcome = 'success'
                  AND proof.details->>'terms_sha256' = 'sha256:' || proposal.terms_digest
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_binding first
                JOIN uvse_identity_person_binding second ON first.person_id = second.person_id
                WHERE first.identity_id = proposal.member_identity_id AND second.identity_id = proposal.decided_by
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_event first
                JOIN uvse_identity_person_event second ON first.person_id = second.person_id
                WHERE first.identity_id = proposal.member_identity_id AND second.identity_id = proposal.decided_by
                  AND first.event_type = 'linked' AND second.event_type = 'linked'
            ) THEN
                RAISE EXCEPTION 'Invalid goal exception decision authority' USING ERRCODE = '23514';
            END IF;
            IF proposal.state = 'declined' THEN
                IF receipt.id IS NOT NULL THEN
                    RAISE EXCEPTION 'Declined goal exception cannot post' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF receipt.id IS NULL OR receipt.program_id <> proposal.program_id
               OR receipt.cycle_id <> proposal.cycle_id OR receipt.member_identity_id <> proposal.member_identity_id
               OR receipt.destination_wallet_id <> proposal.wallet_id OR receipt.amount_minor <> proposal.amount_minor
               OR receipt.calendar_year <> proposal.calendar_year OR receipt.timezone_name <> proposal.timezone_name
               OR extract(year from (proof_clock AT TIME ZONE proposal.timezone_name)) <> proposal.calendar_year
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_finance_contribution_cycle c
                   JOIN uvse_finance_contribution_program p ON p.id = c.program_id
                   JOIN uvse_finance_contribution_escrow e ON e.id = proposal.escrow_id AND e.state = 'active'
                   JOIN uvse_finance_wallet w ON w.id = proposal.wallet_id
                   JOIN uvse_finance_journal_batch batch ON batch.id = receipt.journal_batch_id
                   JOIN uvse_audit_record audit ON audit.id = receipt.audit_record_id
                   WHERE c.id = receipt.cycle_id AND c.program_id = proposal.program_id
                     AND c.escrow_account_id = e.id
                     AND w.identity_id = proposal.member_identity_id AND w.purpose = 'personal'
                     AND c.version = proposal.cycle_version + 1
                     AND c.collected_minor = proposal.original_balance_minor - proposal.amount_minor
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                         JOIN uvse_finance_contribution_participation participant ON participant.id = payment.participation_id
                         WHERE payment.cycle_id = c.id AND (
                             payment.program_id <> p.id OR payment.escrow_account_id <> e.id
                             OR payment.payer_identity_id <> proposal.member_identity_id OR payment.source_wallet_id <> w.id
                             OR participant.program_id <> p.id
                             OR participant.identity_id IS DISTINCT FROM proposal.member_identity_id
                         )
                     )
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_goal_withdrawal other
                         WHERE other.cycle_id = c.id AND (
                             other.member_identity_id <> proposal.member_identity_id OR other.destination_wallet_id <> w.id
                         )
                     )
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_contribution_refund book
                         JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = book.payment_allocation_id
                         WHERE payment.cycle_id = c.id AND book.state IN ('pending_approval','approved')
                     )
                     AND c.collected_minor = (
                         SELECT coalesce(sum(payment.amount_minor), 0)
                         FROM uvse_finance_contribution_payment_allocation payment WHERE payment.cycle_id = c.id
                     ) - (
                         SELECT coalesce(sum(book.amount_minor), 0)
                         FROM uvse_finance_contribution_refund book
                         JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = book.payment_allocation_id
                         WHERE payment.cycle_id = c.id AND book.state = 'posted'
                     ) - (
                         SELECT coalesce(sum(other.amount_minor), 0)
                         FROM uvse_finance_goal_withdrawal other WHERE other.cycle_id = c.id
                     )
                     AND ((
                         proposal.kind = 'withdrawal' AND p.state = 'active' AND c.state = 'active'
                         AND p.version = proposal.program_version
                     ) OR (
                         proposal.kind = 'close' AND p.state = 'cancelled' AND c.state = 'cancelled'
                         AND p.version = proposal.program_version + 1 AND c.ended_at = proposal.decided_at
                         AND NOT EXISTS (
                             SELECT 1 FROM uvse_finance_contribution_participation participant
                             WHERE participant.program_id = p.id AND participant.identity_id IS DISTINCT FROM proposal.member_identity_id
                               AND participant.state NOT IN ('declined','removed')
                         )
                         AND NOT EXISTS (
                             SELECT 1 FROM uvse_finance_contribution_cycle other
                             WHERE other.program_id = p.id AND other.id <> c.id
                               AND (other.collected_minor <> 0 OR other.state NOT IN ('completed','cancelled','expired'))
                         )
                     ))
                     AND audit.actor_id = proposal.decided_by AND audit.actor_type = 'user'
                     AND audit.action = 'finance.contribution.goal_withdrawal_posted'
                     AND audit.resource_type = 'contribution_goal_withdrawal' AND audit.resource_id = receipt.id
                     AND audit.scope_id = p.scope_organization_id AND audit.outcome = 'success'
                     AND batch.audit_record_id = audit.id AND batch.source_id = receipt.id
                     AND batch.source_type = 'finance.contribution.goal_withdrawal'
                     AND (SELECT count(*) FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id) = 2
                     AND EXISTS (
                         SELECT 1 FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id
                           AND j.account_id = e.ledger_account_id AND j.direction = 'debit'
                           AND j.amount_minor = receipt.amount_minor AND j.currency = 'KES'
                     )
                     AND EXISTS (
                         SELECT 1 FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id
                           AND j.account_id = w.ledger_account_id AND j.direction = 'credit'
                           AND j.amount_minor = receipt.amount_minor AND j.currency = 'KES'
                     )
               ) THEN
                RAISE EXCEPTION 'Goal exception receipt must match exact decision and ledger'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_goal_exception_history
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_goal_exception
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_goal_exception();
        CREATE CONSTRAINT TRIGGER uvse_goal_exception_decision_receipt
        AFTER UPDATE ON uvse_finance_goal_exception
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION uvse_check_goal_exception_portable_receipt();
        CREATE CONSTRAINT TRIGGER uvse_goal_withdrawal_exception_receipt
        AFTER INSERT ON uvse_finance_goal_withdrawal
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.exception_id IS NOT NULL)
        EXECUTE FUNCTION uvse_check_goal_exception_portable_receipt();
        """
    )


def downgrade() -> None:
    op.execute(
        "LOCK TABLE uvse_finance_goal_exception, uvse_finance_goal_withdrawal "
        "IN SHARE ROW EXCLUSIVE MODE"
    )
    if op.get_bind().scalar(
        sa.text(
            """
            SELECT EXISTS (
                SELECT 1
                FROM uvse_finance_goal_exception proposal
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = proposal.escrow_id
                WHERE escrow.branch_organization_id <> proposal.branch_id
            )
            """
        )
    ):
        raise RuntimeError(
            "Goal exception cases with separate reviewer and custody Branches require 0160"
        )
    op.execute(
        "DROP TRIGGER uvse_goal_withdrawal_exception_receipt ON uvse_finance_goal_withdrawal"
    )
    op.execute("DROP TRIGGER uvse_goal_exception_decision_receipt ON uvse_finance_goal_exception")
    op.execute("DROP TRIGGER uvse_goal_exception_history ON uvse_finance_goal_exception")
    op.execute("DROP FUNCTION uvse_check_goal_exception_portable_receipt()")
    op.execute("DROP FUNCTION uvse_guard_goal_exception()")
    op.execute(
        "ALTER FUNCTION uvse_guard_goal_exception_before_0160() RENAME TO uvse_guard_goal_exception"
    )
    op.execute(
        "ALTER FUNCTION uvse_check_goal_exception_portable_receipt_before_0160() "
        "RENAME TO uvse_check_goal_exception_portable_receipt"
    )
    op.execute(
        """
        CREATE TRIGGER uvse_goal_exception_history
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_goal_exception
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_goal_exception();
        CREATE CONSTRAINT TRIGGER uvse_goal_exception_decision_receipt
        AFTER UPDATE ON uvse_finance_goal_exception
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION uvse_check_goal_exception_portable_receipt();
        CREATE CONSTRAINT TRIGGER uvse_goal_withdrawal_exception_receipt
        AFTER INSERT ON uvse_finance_goal_withdrawal
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.exception_id IS NOT NULL)
        EXECUTE FUNCTION uvse_check_goal_exception_portable_receipt();
        """
    )
