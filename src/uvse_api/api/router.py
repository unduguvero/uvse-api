"""Versioned independent API composition; business capabilities are explicit."""

from fastapi import APIRouter

from uvse_api.api.journeys.audit import router as audit_router
from uvse_api.api.journeys.authentication import router as authentication_router
from uvse_api.api.journeys.community import router as community_router
from uvse_api.api.journeys.community_membership_transfer import router as membership_transfer_router
from uvse_api.api.journeys.completion import router as completion_router
from uvse_api.api.journeys.factor_recovery import router as factor_recovery_router
from uvse_api.api.journeys.finance import router as finance_router
from uvse_api.api.journeys.finance_activation import router as finance_activation_router
from uvse_api.api.journeys.finance_cbo_subscription_funding import (
    router as finance_cbo_subscription_funding_router,
)
from uvse_api.api.journeys.finance_cbo_subscription_policies import (
    router as finance_cbo_subscription_policies_router,
)
from uvse_api.api.journeys.finance_collective_goal_evidence import (
    router as finance_collective_goal_evidence_router,
)
from uvse_api.api.journeys.finance_collective_goal_installments import (
    router as finance_collective_goal_installments_router,
)
from uvse_api.api.journeys.finance_collective_goal_plans import (
    router as finance_collective_goal_plans_router,
)
from uvse_api.api.journeys.finance_collective_goal_residual import (
    router as finance_collective_goal_residual_router,
)
from uvse_api.api.journeys.finance_collective_goal_settlements import (
    router as finance_collective_goal_settlements_router,
)
from uvse_api.api.journeys.finance_contribution_programs import router as finance_programs_router
from uvse_api.api.journeys.finance_contributions import router as finance_contributions_router
from uvse_api.api.journeys.finance_deposits import router as finance_deposits_router
from uvse_api.api.journeys.finance_eligibility import router as finance_eligibility_router
from uvse_api.api.journeys.finance_emergency_review import router as finance_emergency_review_router
from uvse_api.api.journeys.finance_exit_inventory import router as finance_exit_inventory_router
from uvse_api.api.journeys.finance_fixed_deposits import router as finance_fixed_deposits_router
from uvse_api.api.journeys.finance_former_member_payouts import (
    router as finance_former_member_payouts_router,
)
from uvse_api.api.journeys.finance_former_member_receipts import (
    router as former_member_receipts_router,
)
from uvse_api.api.journeys.finance_goal_continuation import (
    router as finance_goal_continuation_router,
)
from uvse_api.api.journeys.finance_goal_exceptions import router as finance_goal_exceptions_router
from uvse_api.api.journeys.finance_goal_tranches import router as finance_goal_tranches_router
from uvse_api.api.journeys.finance_group_penalty_payments import (
    router as finance_group_penalty_payments_router,
)
from uvse_api.api.journeys.finance_group_penalty_policy import (
    router as finance_group_penalty_policy_router,
)
from uvse_api.api.journeys.finance_group_penalty_waivers import (
    router as finance_group_penalty_waivers_router,
)
from uvse_api.api.journeys.finance_grow_contribution_mandates import (
    router as finance_grow_contribution_mandates_router,
)
from uvse_api.api.journeys.finance_grow_matching import router as finance_grow_matching_router
from uvse_api.api.journeys.finance_grow_matching_budget_funding_queue import (
    router as finance_grow_matching_budget_funding_queue_router,
)
from uvse_api.api.journeys.finance_grow_matching_budgets import (
    router as finance_grow_matching_budgets_router,
)
from uvse_api.api.journeys.finance_grow_matching_cbo_queue import (
    router as finance_grow_matching_cbo_queue_router,
)
from uvse_api.api.journeys.finance_grow_matching_grants import (
    router as finance_grow_matching_grants_router,
)
from uvse_api.api.journeys.finance_grow_matching_sponsor_queue import (
    router as finance_grow_matching_sponsor_queue_router,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    router as finance_grow_program_catalogue_router,
)
from uvse_api.api.journeys.finance_investment_catalogue import (
    router as finance_investment_catalogue_router,
)
from uvse_api.api.journeys.finance_investment_governance import (
    router as finance_investment_governance_router,
)
from uvse_api.api.journeys.finance_loan_products import router as finance_loan_products_router
from uvse_api.api.journeys.finance_member_exit import router as finance_member_exit_router
from uvse_api.api.journeys.finance_merry_go_round import router as merry_go_round_router
from uvse_api.api.journeys.finance_merry_go_round_collection import (
    router as merry_go_round_collection_router,
)
from uvse_api.api.journeys.finance_merry_go_round_enrollment import (
    router as merry_go_round_enrollment_router,
)
from uvse_api.api.journeys.finance_merry_go_round_reversal import (
    router as merry_go_round_reversal_router,
)
from uvse_api.api.journeys.finance_mgr_cbo_guarantee_queue import (
    router as finance_mgr_cbo_guarantee_queue_router,
)
from uvse_api.api.journeys.finance_mgr_cbo_guarantee_repayment import (
    router as finance_mgr_cbo_guarantee_repayment_router,
)
from uvse_api.api.journeys.finance_mgr_cbo_guarantee_use import (
    router as finance_mgr_cbo_guarantee_use_router,
)
from uvse_api.api.journeys.finance_mgr_cbo_guarantees import (
    router as finance_mgr_cbo_guarantees_router,
)
from uvse_api.api.journeys.finance_mgr_discipline import router as finance_mgr_discipline_router
from uvse_api.api.journeys.finance_mgr_recovery import router as finance_mgr_recovery_router
from uvse_api.api.journeys.finance_mgr_savings_recovery import (
    router as finance_mgr_savings_recovery_router,
)
from uvse_api.api.journeys.finance_organization_savings import (
    router as finance_organization_savings_router,
)
from uvse_api.api.journeys.finance_organization_savings_funding import (
    router as finance_organization_savings_funding_router,
)
from uvse_api.api.journeys.finance_organization_savings_wallet_funding import (
    router as finance_organization_savings_wallet_funding_router,
)
from uvse_api.api.journeys.finance_personal_savings import router as finance_personal_savings_router
from uvse_api.api.journeys.finance_provider_cases import router as finance_provider_cases_router
from uvse_api.api.journeys.finance_provider_corrections import (
    router as finance_provider_corrections_router,
)
from uvse_api.api.journeys.finance_provider_payout_costs import (
    router as finance_provider_payout_costs_router,
)
from uvse_api.api.journeys.finance_provider_statements import (
    router as finance_provider_statements_router,
)
from uvse_api.api.journeys.finance_requests import router as finance_requests_router
from uvse_api.api.journeys.finance_restrictions import router as finance_restrictions_router
from uvse_api.api.journeys.finance_reversals import router as finance_reversals_router
from uvse_api.api.journeys.finance_share_capital import router as finance_share_capital_router
from uvse_api.api.journeys.finance_share_capital_dividend_declarations import (
    router as finance_share_capital_dividend_declarations_router,
)
from uvse_api.api.journeys.finance_share_capital_dividend_preview import (
    router as finance_share_capital_dividend_preview_router,
)
from uvse_api.api.journeys.finance_share_capital_dividend_settlement import (
    router as finance_share_capital_dividend_settlement_router,
)
from uvse_api.api.journeys.finance_share_capital_evidence import (
    router as finance_share_capital_evidence_router,
)
from uvse_api.api.journeys.finance_share_capital_issuance import (
    router as finance_share_capital_issuance_router,
)
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    router as finance_share_capital_issuer_terms_router,
)
from uvse_api.api.journeys.finance_share_capital_redemption import (
    router as finance_share_capital_redemption_router,
)
from uvse_api.api.journeys.finance_share_capital_redemption_funding import (
    router as finance_share_capital_redemption_funding_router,
)
from uvse_api.api.journeys.finance_succession import router as finance_succession_router
from uvse_api.api.journeys.finance_transfer_dispute_settlement import (
    router as finance_transfer_dispute_settlement_router,
)
from uvse_api.api.journeys.finance_transfer_disputes import (
    router as finance_transfer_disputes_router,
)
from uvse_api.api.journeys.finance_wallet_limits import router as finance_wallet_limits_router
from uvse_api.api.journeys.finance_welfare_contributions import (
    router as finance_welfare_contributions_router,
)
from uvse_api.api.journeys.finance_welfare_evidence import router as finance_welfare_evidence_router
from uvse_api.api.journeys.finance_welfare_funds import (
    client_router as finance_welfare_client_funds_router,
)
from uvse_api.api.journeys.finance_welfare_funds import router as finance_welfare_funds_router
from uvse_api.api.journeys.finance_welfare_settlement_queue import (
    router as finance_welfare_settlement_queue_router,
)
from uvse_api.api.journeys.finance_welfare_settlements import (
    router as finance_welfare_settlements_router,
)
from uvse_api.api.journeys.finance_welfare_uses import (
    review_queue_router as finance_welfare_review_queue_router,
)
from uvse_api.api.journeys.finance_welfare_uses import router as finance_welfare_uses_router
from uvse_api.api.journeys.former_member_password_reset import (
    router as former_member_password_reset_router,
)
from uvse_api.api.journeys.identity_links import router as identity_links_router
from uvse_api.api.journeys.kyc import router as kyc_router
from uvse_api.api.journeys.notifications import router as notifications_router
from uvse_api.api.journeys.payment_callbacks import router as payment_callbacks_router
from uvse_api.api.journeys.profile_avatars import router as profile_avatars_router
from uvse_api.api.journeys.resend_webhook import router as resend_webhook_router
from uvse_api.api.journeys.router import router as journeys_router
from uvse_api.api.journeys.security import router as security_router
from uvse_api.api.journeys.sessions import router as sessions_router
from uvse_api.api.journeys.support import router as support_router
from uvse_api.api.journeys.workspace_switch import router as workspace_switch_router
from uvse_api.api.journeys.workspaces import router as workspace_router
from uvse_api.api.platform import router as platform_router
from uvse_api.domains.registry import register_domain_routers

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(platform_router)
api_router.include_router(journeys_router)
api_router.include_router(security_router)
api_router.include_router(kyc_router)
api_router.include_router(completion_router)
api_router.include_router(factor_recovery_router)
api_router.include_router(finance_router)
api_router.include_router(finance_wallet_limits_router)
api_router.include_router(finance_activation_router)
api_router.include_router(finance_cbo_subscription_policies_router)
api_router.include_router(finance_cbo_subscription_funding_router)
api_router.include_router(finance_collective_goal_plans_router)
api_router.include_router(finance_collective_goal_evidence_router)
api_router.include_router(finance_collective_goal_residual_router)
api_router.include_router(finance_collective_goal_installments_router)
api_router.include_router(finance_collective_goal_settlements_router)
api_router.include_router(finance_requests_router)
api_router.include_router(finance_emergency_review_router)
api_router.include_router(finance_transfer_disputes_router)
api_router.include_router(finance_transfer_dispute_settlement_router)
api_router.include_router(finance_provider_statements_router)
api_router.include_router(finance_provider_payout_costs_router)
api_router.include_router(finance_provider_cases_router)
api_router.include_router(finance_provider_corrections_router)
api_router.include_router(finance_personal_savings_router)
api_router.include_router(finance_welfare_funds_router)
api_router.include_router(finance_welfare_client_funds_router)
api_router.include_router(finance_welfare_contributions_router)
api_router.include_router(finance_welfare_uses_router)
api_router.include_router(finance_welfare_evidence_router)
api_router.include_router(finance_welfare_review_queue_router)
api_router.include_router(finance_welfare_settlements_router)
api_router.include_router(finance_welfare_settlement_queue_router)
api_router.include_router(finance_organization_savings_router)
api_router.include_router(finance_organization_savings_funding_router)
api_router.include_router(finance_organization_savings_wallet_funding_router)
api_router.include_router(finance_fixed_deposits_router)
api_router.include_router(finance_exit_inventory_router)
api_router.include_router(finance_member_exit_router)
api_router.include_router(former_member_receipts_router)
api_router.include_router(finance_former_member_payouts_router)
api_router.include_router(former_member_password_reset_router)
api_router.include_router(finance_succession_router)
api_router.include_router(finance_goal_continuation_router)
api_router.include_router(finance_goal_exceptions_router)
api_router.include_router(finance_goal_tranches_router)
api_router.include_router(finance_group_penalty_payments_router)
api_router.include_router(finance_group_penalty_policy_router)
api_router.include_router(finance_group_penalty_waivers_router)
api_router.include_router(finance_restrictions_router)
api_router.include_router(finance_reversals_router)
api_router.include_router(finance_share_capital_router)
api_router.include_router(finance_share_capital_evidence_router)
api_router.include_router(finance_share_capital_dividend_declarations_router)
api_router.include_router(finance_share_capital_dividend_settlement_router)
api_router.include_router(finance_share_capital_dividend_preview_router)
api_router.include_router(finance_share_capital_issuance_router)
api_router.include_router(finance_share_capital_issuer_terms_router)
api_router.include_router(finance_share_capital_redemption_router)
api_router.include_router(finance_share_capital_redemption_funding_router)
api_router.include_router(finance_deposits_router)
api_router.include_router(finance_eligibility_router)
api_router.include_router(finance_grow_program_catalogue_router)
api_router.include_router(finance_grow_matching_router)
api_router.include_router(finance_grow_matching_cbo_queue_router)
api_router.include_router(finance_grow_matching_grants_router)
api_router.include_router(finance_grow_matching_sponsor_queue_router)
api_router.include_router(finance_grow_matching_budgets_router)
api_router.include_router(finance_grow_matching_budget_funding_queue_router)
api_router.include_router(finance_grow_contribution_mandates_router)
api_router.include_router(finance_investment_catalogue_router)
api_router.include_router(finance_investment_governance_router)
api_router.include_router(finance_loan_products_router)
api_router.include_router(finance_contributions_router)
api_router.include_router(finance_programs_router)
api_router.include_router(merry_go_round_router)
api_router.include_router(merry_go_round_collection_router)
api_router.include_router(merry_go_round_enrollment_router)
api_router.include_router(merry_go_round_reversal_router)
api_router.include_router(finance_mgr_recovery_router)
api_router.include_router(finance_mgr_cbo_guarantee_queue_router)
api_router.include_router(finance_mgr_cbo_guarantee_repayment_router)
api_router.include_router(finance_mgr_cbo_guarantee_use_router)
api_router.include_router(finance_mgr_savings_recovery_router)
api_router.include_router(finance_mgr_cbo_guarantees_router)
api_router.include_router(finance_mgr_discipline_router)
api_router.include_router(identity_links_router)
api_router.include_router(authentication_router)
api_router.include_router(sessions_router)
api_router.include_router(support_router)
api_router.include_router(workspace_router)
api_router.include_router(workspace_switch_router)
api_router.include_router(community_router)
api_router.include_router(membership_transfer_router)
api_router.include_router(audit_router)
api_router.include_router(notifications_router)
api_router.include_router(payment_callbacks_router)
api_router.include_router(profile_avatars_router)
api_router.include_router(resend_webhook_router)
register_domain_routers(api_router)
