"""Restore exact original personal savings on governed post-split MGR cancellation."""

from collections.abc import Sequence

from alembic import op

revision: str = "0143_mgr_savings_reversal"
down_revision: str | None = "0142_mgr_savings_application"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_mgr_reversal_case"
_APPROVAL = "uvse_finance_mgr_reversal_approval"
_REVERSAL = "uvse_finance_mgr_allocation_reversal"


def _install_savings_evidence() -> None:
    op.execute("""
        CREATE FUNCTION uvse_mgr_cycle_has_cbo_guarantee(cycle_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payment_command command
                WHERE command.cycle_id = cycle_ref AND command.state = 'posted'
                  AND command.funding_basis = 'overdue_cbo_guarantee'
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_void_proven(refund_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_mgr_reversal_savings_digest(cycle_ref uuid)
        RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.mgr.reversal.original_sources.v2',
                cycle.id, cycle.program_id, cycle.program_version, cycle.escrow_account_id, cycle.target_minor,
                (SELECT jsonb_agg(jsonb_build_array(
                    payment.id, payment.payment_command_id, payment.journal_batch_id,
                    payment.participation_id, payment.payer_identity_id, payment.escrow_account_id,
                    payment.source_wallet_id, payment.source_savings_account_id,
                    payment.amount_minor, payment.currency
                ) ORDER BY payment.id)
                 FROM uvse_finance_contribution_payment_allocation payment WHERE payment.cycle_id = cycle.id),
                (SELECT jsonb_agg(jsonb_build_array(
                    split.id, split.journal_batch_id, split.participation_id, split.member_identity_id,
                    split.escrow_account_id,
                    split.branch_organization_id, split.cbo_organization_id,
                    split.share_capital_account_id, split.share_capital_minor,
                    split.cbo_savings_account_id, split.cbo_savings_minor,
                    split.cycle_pot_account_id, split.cycle_pot_minor, split.amount_minor
                ) ORDER BY split.id)
                 FROM uvse_finance_merry_go_round_obligation_allocation split WHERE split.cycle_id = cycle.id)
            )::text, 'UTF8')), 'hex')
            FROM uvse_finance_contribution_cycle cycle
            WHERE cycle.id = cycle_ref AND (
                uvse_mgr_cycle_has_cbo_guarantee(cycle.id) OR EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                    WHERE payment.cycle_id = cycle.id AND payment.source_savings_account_id IS NOT NULL
                )
            )
        $$;

        CREATE FUNCTION uvse_mgr_reversal_journal_pair(
            journal_ref uuid, audit_ref uuid, source_kind text, source_ref uuid,
            debit_ref uuid, credit_ref uuid, amount_ref bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch journal WHERE journal.id = journal_ref
                  AND journal.state = 'posted' AND journal.source_id = source_ref
                  AND journal.source_type = source_kind AND journal.audit_record_id = audit_ref
                  AND debit_ref <> credit_ref
                  AND 2 = (SELECT count(*) FROM uvse_finance_journal_entry
                           WHERE journal_batch_id = journal.id)
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry entry WHERE entry.journal_batch_id = journal.id
                        AND entry.account_id = debit_ref AND entry.direction = 'debit'
                        AND entry.amount_minor = amount_ref AND entry.currency = 'KES'
                  )
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry entry WHERE entry.journal_batch_id = journal.id
                        AND entry.account_id = credit_ref AND entry.direction = 'credit'
                        AND entry.amount_minor = amount_ref AND entry.currency = 'KES'
                  )
            )
        $$;

        CREATE FUNCTION uvse_mgr_exact_reversal_refund(case_ref uuid, payment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_mgr_reversal_case reversal
                JOIN uvse_finance_contribution_payment_allocation payment
                  ON payment.cycle_id = reversal.cycle_id AND payment.id = payment_ref
                JOIN uvse_finance_contribution_refund refund ON refund.payment_allocation_id = payment.id
                JOIN uvse_finance_journal_batch restored ON restored.id = refund.journal_batch_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = payment.escrow_account_id
                JOIN uvse_finance_mgr_reversal_approval group_approval
                  ON group_approval.case_id = reversal.id AND group_approval.side = 'group'
                JOIN uvse_finance_mgr_reversal_approval branch_approval
                  ON branch_approval.case_id = reversal.id AND branch_approval.side = 'branch'
                LEFT JOIN uvse_finance_wallet wallet ON wallet.id = payment.source_wallet_id
                LEFT JOIN uvse_finance_savings_account savings ON savings.id = payment.source_savings_account_id
                LEFT JOIN uvse_finance_account savings_ledger ON savings_ledger.id = savings.ledger_account_id
                WHERE reversal.id = case_ref AND reversal.state = 'posted'
                  AND refund.state = 'posted' AND refund.posted_at = reversal.posted_at
                  AND restored.audit_record_id = reversal.posted_audit_id AND restored.state = 'posted'
                  AND refund.amount_minor = payment.amount_minor AND payment.refunded_minor = payment.amount_minor
                  AND refund.owner_approved_by = group_approval.identity_id
                  AND refund.branch_approved_by = branch_approval.identity_id
                  AND refund.destination_wallet_id IS NOT DISTINCT FROM payment.source_wallet_id
                  AND refund.destination_savings_account_id IS NOT DISTINCT FROM payment.source_savings_account_id
                  AND CASE WHEN payment.source_savings_account_id IS NULL THEN (
                      uvse_mgr_reversal_journal_pair(
                          refund.journal_batch_id, reversal.posted_audit_id,
                          'finance.contribution.refund', refund.id, escrow.ledger_account_id,
                          wallet.ledger_account_id, refund.amount_minor
                      ) AND (
                          uvse_mgr_reversal_savings_digest(payment.cycle_id) IS NULL OR EXISTS (
                              SELECT 1 FROM uvse_finance_contribution_payment_command command
                              WHERE command.id = payment.payment_command_id AND command.state = 'posted'
                                AND command.funding_basis IN ('owner_wallet','overdue_wallet_recovery')
                                AND command.source_wallet_id = wallet.id AND command.source_savings_account_id IS NULL
                                AND command.journal_batch_id = payment.journal_batch_id
                                AND command.cycle_id = payment.cycle_id
                                AND command.participation_id = payment.participation_id
                                AND command.payer_identity_id = payment.payer_identity_id
                                AND command.amount_minor = payment.amount_minor
                                AND command.currency = 'KES' AND payment.currency = 'KES'
                                AND wallet.identity_id = payment.payer_identity_id AND wallet.organization_id IS NULL
                                AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                                AND uvse_mgr_reversal_journal_pair(
                                    payment.journal_batch_id, command.audit_record_id, 'finance.contribution.payment',
                                    command.id, wallet.ledger_account_id, escrow.ledger_account_id, payment.amount_minor
                                )
                          )
                      ) OR uvse_mgr_cbo_guarantee_void_proven(refund.id)
                  ) ELSE (
                      restored.posted_at = reversal.posted_at
                      AND savings.owner_type = 'identity' AND savings.owner_identity_id = payment.payer_identity_id
                      AND savings.purpose = 'personal_savings' AND savings.currency = 'KES'
                      AND savings_ledger.code = 'finance:savings:personal:' || payment.payer_identity_id::text
                      AND savings_ledger.currency = 'KES' AND savings_ledger.account_type = 'liability'
                      AND savings_ledger.normal_side = 'credit'
                      AND NOT EXISTS (
                          SELECT 1 FROM uvse_finance_wallet bound WHERE bound.ledger_account_id = savings_ledger.id
                      )
                      AND uvse_mgr_savings_refund_proven(refund.id)
                  ) END
            )
        $$;

        CREATE FUNCTION uvse_mgr_savings_reversal_authorities(case_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_mgr_reversal_case reversal
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = reversal.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                JOIN uvse_organization member_group ON member_group.id = reversal.group_id
                JOIN uvse_organization cbo ON cbo.id = member_group.parent_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id AND branch.id = reversal.branch_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                JOIN uvse_finance_merry_go_round_round turn ON turn.cycle_id = cycle.id
                JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.id = turn.recipient_id
                JOIN uvse_audit_record opening ON opening.id = reversal.opened_audit_id
                JOIN uvse_finance_mgr_reversal_approval group_approval
                  ON group_approval.case_id = reversal.id AND group_approval.side = 'group'
                JOIN uvse_finance_mgr_reversal_approval branch_approval
                  ON branch_approval.case_id = reversal.id AND branch_approval.side = 'branch'
                WHERE reversal.id = case_ref AND turn.state = 'cancelled'
                  AND turn.completed_at = reversal.posted_at AND recipient.program_id = program.id
                  AND program.program_type = 'merry_go_round' AND program.owner_type = 'organization'
                  AND program.owner_organization_id = member_group.id AND program.scope_organization_id = member_group.id
                  AND member_group.kind = 'group' AND member_group.state = 'active'
                  AND cbo.kind = 'cbo' AND cbo.state = 'active' AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_cycle newer WHERE newer.program_id = program.id
                        AND newer.cycle_number > cycle.cycle_number
                  )
                  AND NOT uvse_finance_group_same_person(group_approval.identity_id, branch_approval.identity_id)
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                      LEFT JOIN uvse_finance_wallet wallet ON wallet.id = payment.source_wallet_id
                      LEFT JOIN uvse_finance_savings_account savings ON savings.id = payment.source_savings_account_id
                      LEFT JOIN uvse_finance_account ledger
                        ON ledger.id = coalesce(wallet.ledger_account_id, savings.ledger_account_id)
                      WHERE payment.cycle_id = cycle.id
                        AND (coalesce(wallet.state, savings.state) IS DISTINCT FROM 'active'
                             OR ledger.state IS DISTINCT FROM 'active')
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_mgr_reversal_approval vote
                      JOIN uvse_admin_assignment assignment ON assignment.id = vote.assignment_id
                      JOIN uvse_identity reviewer ON reviewer.id = vote.identity_id
                      WHERE vote.case_id = reversal.id AND (
                          reviewer.status <> 'active' OR reviewer.activated_at IS NULL
                          OR reviewer.activated_at > reversal.posted_at
                          OR assignment.user_id <> reviewer.id OR assignment.state <> 'active'
                          OR assignment.starts_at > reversal.posted_at
                          OR (assignment.expires_at IS NOT NULL AND assignment.expires_at <= reversal.posted_at)
                          OR (vote.side = 'group' AND (
                              assignment.role <> 'group_leader' OR assignment.organization_id <> member_group.id))
                          OR (vote.side = 'branch' AND (
                              assignment.role <> 'branch_admin' OR assignment.organization_id <> branch.id))
                          OR uvse_finance_group_same_person(reviewer.id, opening.actor_id)
                          OR uvse_finance_group_same_person(reviewer.id, recipient.identity_id)
                          OR EXISTS (
                              SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                              WHERE payment.cycle_id = cycle.id
                                AND uvse_finance_group_same_person(reviewer.id, payment.payer_identity_id)
                          )
                      )
                  )
            )
        $$;

        CREATE FUNCTION uvse_mgr_savings_reversal_opening_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE expected text;
        BEGIN
            expected := uvse_mgr_reversal_savings_digest(NEW.cycle_id);
            IF expected IS NOT NULL AND expected <> NEW.snapshot_digest THEN
                RAISE EXCEPTION 'MGR savings reversal must bind the original funding and split evidence'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_savings_reversal_opening_guard
            BEFORE INSERT ON uvse_finance_mgr_reversal_case
            FOR EACH ROW EXECUTE FUNCTION uvse_mgr_savings_reversal_opening_guard();

        CREATE FUNCTION uvse_mgr_savings_reversal_receipt_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                JOIN uvse_finance_merry_go_round_obligation_allocation split ON split.cycle_id = payment.cycle_id
                WHERE payment.id = NEW.payment_allocation_id AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_mgr_reversal_case reversal
                    WHERE reversal.cycle_id = payment.cycle_id AND reversal.state = 'posted'
                      AND uvse_mgr_exact_reversal_refund(reversal.id, payment.id)
                )
            ) THEN
                RAISE EXCEPTION 'Post-split MGR savings restoration requires the exact governed cancellation'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_savings_reversal_receipt_guard';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER mgr_savings_reversal_receipt_guard
            AFTER INSERT OR UPDATE ON uvse_finance_contribution_refund
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.state = 'posted' AND NEW.destination_savings_account_id IS NOT NULL)
            EXECUTE FUNCTION uvse_mgr_savings_reversal_receipt_guard();
    """)


_LEGACY_REFUND_PROOF = f"""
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
"""
_SAVINGS_REFUND_PROOF = """
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                      WHERE payment.cycle_id = cy.id AND NOT uvse_mgr_exact_reversal_refund(c.id, payment.id)
                  )
                  AND (
                      uvse_mgr_reversal_savings_digest(cy.id) IS NULL
                      OR (c.snapshot_digest = uvse_mgr_reversal_savings_digest(cy.id)
                          AND audit.details->>'terms_sha256' = 'sha256' || chr(58) || c.snapshot_digest
                          AND uvse_mgr_savings_reversal_authorities(c.id))
                  )
"""


def _install_settlement_guard(*, savings: bool) -> None:
    refund_proof = _SAVINGS_REFUND_PROOF if savings else _LEGACY_REFUND_PROOF
    pre_split_guarantee = "OR uvse_mgr_cycle_has_cbo_guarantee(cy.id)" if savings else ""
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_mgr_reversal_settlement_guard() RETURNS trigger AS $$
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
                  AND (EXISTS (SELECT 1 FROM {_REVERSAL} r WHERE r.case_id = c.id) {pre_split_guarantee})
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
                  {refund_proof}
            ) THEN
                RAISE EXCEPTION 'MGR settlement must retain exact approved journals'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_reversal_settlement_guard';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)


def upgrade() -> None:
    _install_savings_evidence()
    _install_settlement_guard(savings=True)


def downgrade() -> None:
    op.execute("""
        LOCK TABLE uvse_finance_mgr_reversal_case, uvse_finance_contribution_refund IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_mgr_reversal_case reversal
                WHERE uvse_mgr_reversal_savings_digest(reversal.cycle_id) IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'Cannot downgrade retained MGR savings reversal approvals';
            END IF;
        END $$;
    """)
    _install_settlement_guard(savings=False)
    op.execute("""
        DROP TRIGGER mgr_savings_reversal_receipt_guard ON uvse_finance_contribution_refund;
        DROP FUNCTION uvse_mgr_savings_reversal_receipt_guard();
        DROP TRIGGER mgr_savings_reversal_opening_guard ON uvse_finance_mgr_reversal_case;
        DROP FUNCTION uvse_mgr_savings_reversal_opening_guard();
        DROP FUNCTION uvse_mgr_savings_reversal_authorities(uuid);
        DROP FUNCTION uvse_mgr_exact_reversal_refund(uuid, uuid);
        DROP FUNCTION uvse_mgr_reversal_journal_pair(uuid, uuid, text, uuid, uuid, uuid, bigint);
        DROP FUNCTION uvse_mgr_reversal_savings_digest(uuid);
        DROP FUNCTION uvse_mgr_cbo_guarantee_void_proven(uuid);
        DROP FUNCTION uvse_mgr_cycle_has_cbo_guarantee(uuid);
    """)
