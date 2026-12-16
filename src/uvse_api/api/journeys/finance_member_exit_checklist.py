"""Identify outstanding work without presenting a closure authorization."""

from typing import Literal
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_exit_inventory import _read_inventory
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.finance.member_exit.models import MemberExitCase

type ExitBlocker = Literal[
    "personal_wallet_balance",
    "wallet_holds",
    "personal_savings_balance",
    "retained_share_capital",
    "unmatured_fixed_deposits",
    "personal_goal_settlement",
    "pending_wallet_requests",
    "pending_provider_operations",
    "pending_financial_disputes",
    "collective_commitments",
    "pending_member_benefits",
    "unresolved_penalties",
    "outstanding_repayment_or_guarantee",
    "open_capital_request",
    "other_memberships_or_roles",
    "reconciliation_required",
]

# Test every current condition directly. The owner's history page is deliberately
# bounded and may exclude an older outstanding item.
_CHECKLIST = text("""
    WITH owner_wallet AS (
        SELECT id FROM uvse_finance_wallet
        WHERE identity_id = :member AND purpose = 'personal' AND organization_id IS NULL
    )
    SELECT array_remove(ARRAY[
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_hold h JOIN owner_wallet w ON w.id = h.wallet_id WHERE h.state = 'active'
      ) THEN 'wallet_holds' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_fixed_deposit d WHERE d.owner_identity_id = :member AND d.matured_at IS NULL
      ) THEN 'unmatured_fixed_deposits' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_contribution_program p
        JOIN uvse_finance_contribution_cycle c ON c.program_id = p.id
        WHERE p.program_type = 'personal_goal' AND p.owner_identity_id = :member
          AND c.state NOT IN ('completed','cancelled') AND c.collected_minor > 0
      ) OR EXISTS (
        -- A cycle total or terminal state cannot settle an individual co-saver's payment.
        SELECT 1 FROM uvse_finance_contribution_payment_allocation a
        JOIN uvse_finance_contribution_program p ON p.id = a.program_id
        WHERE a.payer_identity_id = :member AND p.program_type = 'personal_goal'
          AND p.owner_identity_id IS DISTINCT FROM :member
          AND (a.refunded_minor <> a.amount_minor OR NOT EXISTS (
            SELECT 1 FROM uvse_finance_contribution_refund r
            JOIN uvse_finance_contribution_escrow e ON e.id = a.escrow_account_id
            JOIN uvse_finance_wallet w ON w.id = a.source_wallet_id
              AND w.identity_id = a.payer_identity_id AND w.purpose = 'personal'
              AND w.organization_id IS NULL
            JOIN uvse_finance_journal_batch j ON j.id = r.journal_batch_id
              AND j.source_type = 'finance.contribution.refund' AND j.source_id = r.id
            JOIN uvse_audit_record audit ON audit.id = j.audit_record_id
              AND audit.action = 'finance.contribution.refund_posted' AND audit.outcome = 'success'
              AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = a.cycle_id
              AND audit.scope_id = p.scope_organization_id
            JOIN uvse_finance_journal_entry debit ON debit.journal_batch_id = j.id
              AND debit.account_id = e.ledger_account_id AND debit.direction = 'debit'
              AND debit.amount_minor = a.amount_minor
            JOIN uvse_finance_journal_entry credit ON credit.journal_batch_id = j.id
              AND credit.account_id = w.ledger_account_id AND credit.direction = 'credit'
              AND credit.amount_minor = a.amount_minor
            WHERE r.payment_allocation_id = a.id AND r.state = 'posted'
              AND r.destination_wallet_id = w.id AND r.amount_minor = a.amount_minor
              AND 2 = (
                  SELECT count(*) FROM uvse_finance_journal_entry entry
                  WHERE entry.journal_batch_id = j.id
              )
          ))
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_goal_exception e WHERE e.member_identity_id = :member AND e.state = 'pending'
      ) THEN 'personal_goal_settlement' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_request r
        WHERE r.state IN ('pending_approval','approved','processing','needs_reconciliation')
          AND (r.source_wallet_id IN (SELECT id FROM owner_wallet)
            OR r.destination_wallet_id IN (SELECT id FROM owner_wallet)
            OR EXISTS (
                 SELECT 1 FROM uvse_finance_request_allocation a
                 JOIN owner_wallet w ON w.id = a.destination_wallet_id
                 WHERE a.request_id = r.id
            ))
      ) THEN 'pending_wallet_requests' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_deposit_intent d
        WHERE d.member_id = :member AND d.state IN ('ready','dispatching','processing','needs_reconciliation')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_payout_intent p JOIN uvse_finance_request r ON r.id = p.request_id
        JOIN owner_wallet w ON w.id = r.source_wallet_id
        WHERE p.state IN ('ready','dispatching','processing','needs_reconciliation')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_payout_reversal_intent p
        WHERE p.member_id = :member AND p.state IN ('ready','dispatching','processing','needs_reconciliation')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_provider_correction correction
        JOIN uvse_finance_payout_intent payout ON payout.id = correction.payout_intent_id
        JOIN uvse_finance_request request ON request.id = payout.request_id
        JOIN owner_wallet wallet ON wallet.id = request.source_wallet_id
        WHERE correction.state IN ('ready','proposed')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_provider_statement_case c
        JOIN uvse_finance_provider_statement_result result ON result.id = c.finding_id
        LEFT JOIN uvse_finance_deposit_intent deposit ON deposit.id = result.deposit_intent_id
        LEFT JOIN uvse_finance_payout_intent payout ON payout.id = result.payout_intent_id
        LEFT JOIN uvse_finance_request request ON request.id = payout.request_id
        LEFT JOIN uvse_finance_payout_reversal_intent reversal ON reversal.id = result.payout_reversal_intent_id
        WHERE deposit.member_id = :member OR reversal.member_id = :member
          OR request.source_wallet_id IN (SELECT id FROM owner_wallet)
      ) THEN 'pending_provider_operations' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_transfer_dispute d
        LEFT JOIN uvse_finance_transfer_dispute_review r ON r.dispute_id = d.id
        LEFT JOIN uvse_finance_transfer_dispute_settlement s ON s.dispute_id = d.id
        LEFT JOIN uvse_finance_transfer_dispute_consent c ON c.dispute_id = d.id
        LEFT JOIN uvse_finance_transfer_dispute_revocation v ON v.dispute_id = d.id
        WHERE s.dispute_id IS NULL AND v.dispute_id IS NULL
          AND c.decision IS DISTINCT FROM 'declined'
          AND (
              (d.opened_by = :member AND r.dispute_id IS NULL)
              OR (
                  r.decision = 'approved' AND r.expires_at > clock_timestamp()
                  AND (d.opened_by = :member OR d.destination_wallet_id IN (SELECT id FROM owner_wallet))
              )
          )
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_activation_fee fee
        WHERE fee.member_user_id = :member AND fee.funded_minor > 0 AND fee.completed_at IS NULL
      ) THEN 'pending_financial_disputes' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_contribution_subscription s
        JOIN uvse_finance_contribution_obligation o ON o.id = s.obligation_id
        WHERE s.member_id = :member AND s.state IN ('invited','requested','active') AND o.state = 'open'
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_contribution_participation s
        JOIN uvse_finance_contribution_program p ON p.id = s.program_id
        WHERE s.identity_id = :member AND s.state IN ('invited','accepted','requested','approved')
          AND p.program_type <> 'personal_goal' AND p.state IN ('approved','active','paused')
          AND (p.program_type <> 'merry_go_round' OR EXISTS (
              SELECT 1 FROM uvse_finance_merry_go_round_recipient roster WHERE roster.program_id = p.id
                AND roster.identity_id = :member
                AND roster.rotation_number = (
                    SELECT max(current_row.rotation_number)
                    FROM uvse_finance_merry_go_round_recipient current_row
                    WHERE current_row.program_id = p.id)
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_merry_go_round_exit departure WHERE departure.recipient_id = roster.id)
          ))
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_mgr_enrollment e
        JOIN uvse_finance_contribution_program p ON p.id = e.program_id
        WHERE e.identity_id = :member AND e.state IN ('requested','approved')
          AND p.state IN ('proposed','approved','active','paused')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_contribution_payment_command p
        WHERE p.payer_identity_id = :member AND p.state = 'pending'
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_contribution_refund r
        JOIN uvse_finance_contribution_payment_allocation a ON a.id = r.payment_allocation_id
        WHERE a.payer_identity_id = :member AND r.state IN ('pending_approval','approved')
      ) OR uvse_member_has_collective_residual(:member) OR EXISTS (
        SELECT 1 FROM uvse_membership_transfer m WHERE m.member_id = :member AND m.state = 'pending'
      ) THEN 'collective_commitments' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_contribution_payout p
        WHERE p.beneficiary_identity_id = :member
          AND p.state IN ('pending_approval','approved','held_for_review')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_collective_goal_plan plan
        JOIN uvse_finance_contribution_program program ON program.id = plan.goal_id
        WHERE plan.beneficiary_identity_id = :member
          AND program.state IN ('approved','active','paused')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_welfare_fund_proposal p
        JOIN uvse_finance_welfare_fund f ON f.proposal_id = p.id
        WHERE p.beneficiary_id = :member AND (f.closed_at IS NULL OR EXISTS (
          SELECT 1 FROM uvse_finance_welfare_residual_terms terms WHERE terms.proposal_id = p.id
            AND 0 <> coalesce((
                SELECT sum(CASE e.direction WHEN 'credit' THEN e.amount_minor ELSE -e.amount_minor END)
                FROM uvse_finance_journal_entry e WHERE e.account_id = f.ledger_account_id
            ), 0)
        ))
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_grow_matching_claim c
        LEFT JOIN uvse_finance_grow_matching_verification v ON v.claim_id = c.id
        LEFT JOIN uvse_finance_grow_matching_grant_settlement s ON s.claim_id = c.id
        WHERE c.subject_id = :member AND (v.claim_id IS NULL OR v.decision = 'verified') AND s.claim_id IS NULL
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_share_capital_dividend_entitlement e
        JOIN uvse_finance_share_capital_dividend_funding f ON f.declaration_id = e.declaration_id
        LEFT JOIN uvse_finance_share_capital_dividend_payment p ON p.entitlement_id = e.id
        WHERE e.member_id = :member AND e.gross_minor > 0 AND p.entitlement_id IS NULL
      ) THEN 'pending_member_benefits' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_group_penalty_assessment a
        LEFT JOIN uvse_finance_group_penalty_payment p ON p.assessment_id = a.cycle_participation_id
        LEFT JOIN uvse_finance_group_penalty_waiver w ON w.assessment_id = a.cycle_participation_id
        WHERE a.member_id = :member AND a.amount_minor > coalesce(p.amount_minor, 0)
          AND w.assessment_id IS NULL
      ) THEN 'unresolved_penalties' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_commitment c
        JOIN uvse_finance_mgr_cbo_guarantee_installment i ON i.commitment_id = c.id
        LEFT JOIN uvse_finance_mgr_cbo_guarantee_repayment p
            ON p.commitment_id = i.commitment_id AND p.ordinal = i.ordinal
        LEFT JOIN uvse_finance_mgr_cbo_guarantee_void v ON v.commitment_id = c.id
        WHERE c.member_id = :member AND p.commitment_id IS NULL AND v.commitment_id IS NULL
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_loan l
        WHERE l.borrower_identity_id = :member AND l.state NOT IN ('closed','cancelled')
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_loan_application a
        WHERE a.borrower_identity_id = :member AND a.state IN ('review_pending','approved')
          AND NOT EXISTS (
              SELECT 1 FROM uvse_finance_loan l WHERE l.loan_application_id = a.id
          )
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_loan_guarantee_offer o
        JOIN uvse_finance_loan_guarantee_decision d ON d.offer_id = o.id
        JOIN uvse_finance_loan_application a ON a.id = o.application_id
        LEFT JOIN uvse_finance_loan l ON l.loan_application_id = a.id
        LEFT JOIN uvse_finance_loan_guarantee_withdrawal w ON w.offer_id = o.id
        WHERE (a.borrower_identity_id = :member OR o.guarantor_identity_id = :member)
          AND d.state = 'accepted' AND w.offer_id IS NULL
          AND a.state NOT IN ('rejected','cancelled','expired')
          AND (l.id IS NULL OR l.state NOT IN ('closed','cancelled'))
      ) THEN 'outstanding_repayment_or_guarantee' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_capital_redemption_quote q
        WHERE q.holder_id = :member AND uvse_capital_redemption_open(q.id, clock_timestamp())
      ) THEN 'open_capital_request' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_membership m WHERE m.user_id = :member AND m.id <> :membership
          AND m.state IN ('pending','active','suspended') AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp())
      ) OR EXISTS (
        SELECT 1 FROM uvse_admin_assignment a WHERE a.user_id = :member AND a.state <> 'revoked'
          AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
      ) OR EXISTS (
        SELECT 1 FROM uvse_platform_grant g WHERE g.user_id = :member AND g.status <> 'revoked'
          AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
      ) OR EXISTS (
        SELECT 1 FROM uvse_executive_appointment e WHERE e.member_user_id = :member AND e.state = 'active'
      ) THEN 'other_memberships_or_roles' END,
      CASE WHEN EXISTS (
        SELECT 1 FROM uvse_finance_reconciliation_finding f
        JOIN owner_wallet w ON w.id = f.wallet_id WHERE f.state = 'open'
      ) OR EXISTS (
        SELECT 1 FROM uvse_finance_succession_claim c
        JOIN uvse_finance_succession_decision b ON b.claim_id = c.id AND b.lane = 'branch'
        LEFT JOIN uvse_finance_succession_decision f ON f.claim_id = c.id AND f.lane = 'foundation'
        WHERE c.subject_id = :member AND b.outcome = 'verified'
          AND f.outcome IS DISTINCT FROM 'insufficient_evidence'
      ) THEN 'reconciliation_required' END
    ], NULL)
""")


def current_exit_blockers(session: Session, case: MemberExitCase) -> list[str]:
    """Return current evidence categories, with wallet and savings reconciliation."""
    blockers: set[str] = set(
        session.execute(
            _CHECKLIST, {"member": case.member_id, "membership": case.membership_id}
        ).scalar_one()
    )
    _add_asset_positions(session, case.member_id, blockers)
    return sorted(blockers)


def _add_asset_positions(session: Session, member_id: UUID, blockers: set[str]) -> None:
    try:
        inventory = _read_inventory(session, member_id)
    except JourneyError as error:
        if error.status != 503:
            raise
        blockers.add("reconciliation_required")
        return
    if inventory.personal_wallet is not None and int(inventory.personal_wallet.posted_minor):
        blockers.add("personal_wallet_balance")
    if int(inventory.personal_savings.principal_minor):
        blockers.add("personal_savings_balance")
    if any(int(item.total_capital_minor) for item in inventory.share_capital_history):
        blockers.add("retained_share_capital")
