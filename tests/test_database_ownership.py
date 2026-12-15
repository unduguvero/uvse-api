"""Autogeneration must ignore Django tables and reject accidental model ownership."""

import pytest
from sqlalchemy import Column, Integer, MetaData, Table

from uvse_api.infrastructure.database.ownership import (
    owned_table_names,
    table_name_in_scope,
    validate_owned_metadata,
)


def test_default_manifest_owns_only_independent_owned_tables() -> None:
    assert owned_table_names() == frozenset(
        {
            "uvse_audit_record",
            "uvse_outbox",
            "uvse_durable_job",
            "uvse_durable_schedule",
            "uvse_idempotency_record",
            "uvse_identity",
            "uvse_password_credential",
            "uvse_password_reset_challenge",
            "uvse_platform_grant",
            "uvse_bootstrap_reservation",
            "uvse_organization",
            "uvse_admin_assignment",
            "uvse_membership",
            "uvse_executive_appointment",
            "uvse_group_placement_request",
            "uvse_session",
            "uvse_legal_document",
            "uvse_current_legal",
            "uvse_consent_evidence",
            "uvse_invitation",
            "uvse_registration_receipt",
            "uvse_email_verification_challenge",
            "uvse_email_delivery",
            "uvse_resend_webhook_event",
            "uvse_rate_limit_bucket",
            "uvse_profile",
            "uvse_profile_avatar",
            "uvse_onboarding_progress",
            "uvse_onboarding_binding",
            "uvse_onboarding_completion",
            "uvse_completion_recovery_challenge",
            "uvse_completion_session_issuance",
            "uvse_login_challenge",
            "uvse_refresh_family",
            "uvse_refresh_token",
            "uvse_mfa_factor",
            "uvse_mfa_recovery_bundle",
            "uvse_mfa_recovery_code",
            "uvse_mfa_session_proof",
            "uvse_wallet_pin",
            "uvse_kyc_case",
            "uvse_kyc_asset",
            "uvse_kyc_review",
            "uvse_kyc_tax_pin_review",
            "uvse_notification_inbox",
            "uvse_finance_account",
            "uvse_finance_journal_batch",
            "uvse_finance_journal_entry",
            "uvse_finance_wallet",
            "uvse_finance_wallet_balance",
            "uvse_finance_withdrawal_destination",
            "uvse_finance_hold",
            "uvse_finance_group_governance_case",
            "uvse_finance_group_governance_vote",
            "uvse_finance_group_penalty_assessment",
            "uvse_finance_group_penalty_payment",
            "uvse_finance_group_penalty_policy_proposal",
            "uvse_finance_group_penalty_policy_version",
            "uvse_finance_group_penalty_policy_vote",
            "uvse_finance_group_penalty_rotation_policy",
            "uvse_finance_group_penalty_resolution",
            "uvse_finance_group_penalty_waiver",
            "uvse_finance_fee_policy",
            "uvse_finance_debit_limit_policy",
            "uvse_finance_cbo_subscription_policy",
            "uvse_finance_cbo_subscription",
            "uvse_finance_cbo_subscription_notice",
            "uvse_finance_cbo_subscription_obligation",
            "uvse_finance_cbo_subscription_payment",
            "uvse_finance_cbo_subscription_receipt",
            "uvse_finance_grow_contribution_mandate",
            "uvse_finance_grow_contribution_obligation",
            "uvse_finance_grow_contribution_schedule",
            "uvse_finance_grow_savings_custody",
            "uvse_finance_grow_savings_funding",
            "uvse_finance_grow_program",
            "uvse_finance_grow_matching_claim",
            "uvse_finance_grow_matching_grant_approval",
            "uvse_finance_grow_matching_grant_settlement",
            "uvse_finance_grow_matching_budget",
            "uvse_finance_grow_matching_budget_intent",
            "uvse_finance_grow_matching_budget_decision",
            "uvse_finance_grow_matching_budget_posting",
            "uvse_finance_grow_matching_milestone",
            "uvse_finance_grow_matching_verification",
            "uvse_finance_grow_program_enrollment",
            "uvse_finance_grow_program_proposal",
            "uvse_finance_grow_program_terms_acceptance",
            "uvse_finance_grow_program_version",
            "uvse_finance_investment_draft",
            "uvse_finance_investment_opportunity",
            "uvse_finance_investment_version",
            "uvse_finance_share_capital_purchase",
            "uvse_finance_share_capital_dividend_declaration",
            "uvse_finance_share_capital_dividend_entitlement",
            "uvse_finance_share_capital_issuance",
            "uvse_finance_share_capital_issuance_confirmation",
            "uvse_finance_share_capital_issuer_approval",
            "uvse_finance_share_capital_issuer_terms",
            "uvse_finance_capital_redemption_decision",
            "uvse_finance_capital_redemption_lot",
            "uvse_finance_capital_redemption_quote",
            "uvse_finance_loan_product_policy",
            "uvse_finance_loan_application",
            "uvse_finance_loan_guarantee_offer",
            "uvse_finance_loan_guarantee_decision",
            "uvse_finance_loan_guarantee_withdrawal",
            "uvse_finance_loan",
            "uvse_finance_eligibility_policy",
            "uvse_finance_eligibility_member_snapshot",
            "uvse_finance_activation_fee",
            "uvse_finance_activation_fee_payment",
            "uvse_finance_activation_fee_recovery",
            "uvse_finance_approval_policy",
            "uvse_finance_approval_tier",
            "uvse_finance_quote",
            "uvse_finance_quote_allocation",
            "uvse_finance_request",
            "uvse_finance_request_allocation",
            "uvse_finance_transfer_dispute",
            "uvse_finance_transfer_dispute_consent",
            "uvse_finance_transfer_dispute_review",
            "uvse_finance_transfer_dispute_revocation",
            "uvse_finance_transfer_dispute_scope",
            "uvse_finance_member_transfer_posting",
            "uvse_finance_transfer_dispute_settlement",
            "uvse_finance_approval_decision",
            "uvse_finance_payout_intent",
            "uvse_finance_payout_reversal_intent",
            "uvse_finance_payout_reversal_event",
            "uvse_finance_deposit_intent",
            "uvse_finance_deposit_callback_receipt",
            "uvse_finance_provider_event",
            "uvse_finance_status_query",
            "uvse_finance_contribution_obligation",
            "uvse_finance_contribution_payment",
            "uvse_finance_contribution_subscription",
            "uvse_finance_contribution_reminder",
            "uvse_finance_contribution_program",
            "uvse_finance_contribution_cycle",
            "uvse_finance_contribution_cycle_participation",
            "uvse_finance_contribution_cycle_reminder",
            "uvse_finance_contribution_extension_request",
            "uvse_finance_contribution_closeout_request",
            "uvse_finance_contribution_escrow",
            "uvse_finance_contribution_participation",
            "uvse_finance_contribution_payment_allocation",
            "uvse_finance_contribution_payment_command",
            "uvse_finance_contribution_payout",
            "uvse_finance_contribution_refund",
            "uvse_finance_merry_go_round_obligation_allocation",
            "uvse_finance_merry_go_round_recipient",
            "uvse_finance_mgr_discipline_case",
            "uvse_finance_mgr_discipline_decision",
            "uvse_finance_mgr_discipline_notice",
            "uvse_finance_mgr_discipline_response",
            "uvse_finance_mgr_discipline_roster_seal",
            "uvse_finance_mgr_discipline_vote",
            "uvse_finance_mgr_recovery_attempt",
            "uvse_finance_mgr_savings_recovery_application",
            "uvse_finance_mgr_cbo_guarantee_assent",
            "uvse_finance_mgr_cbo_guarantee_commitment",
            "uvse_finance_mgr_cbo_guarantee_vote",
            "uvse_finance_mgr_cbo_guarantee_use",
            "uvse_finance_mgr_cbo_guarantee_installment",
            "uvse_finance_mgr_cbo_guarantee_repayment",
            "uvse_finance_mgr_recovery_mandate",
            "uvse_finance_mgr_recovery_notice",
            "uvse_finance_mgr_recovery_visibility",
            "uvse_finance_mgr_savings_recovery_mandate",
            "uvse_finance_mgr_savings_recovery_notice",
            "uvse_finance_mgr_allocation_reversal",
            "uvse_finance_mgr_enrollment",
            "uvse_finance_mgr_reversal_approval",
            "uvse_finance_mgr_reversal_case",
            "uvse_finance_mgr_cbo_guarantee_void",
            "uvse_finance_mgr_terms_notice",
            "uvse_finance_mgr_terms_outcome",
            "uvse_finance_mgr_terms_proposal",
            "uvse_finance_mgr_terms_vote",
            "uvse_finance_mgr_wallet_mandate",
            "uvse_finance_merry_go_round_round",
            "uvse_finance_merry_go_round_exit",
            "uvse_finance_reconciliation_finding",
            "uvse_finance_provider_statement_batch",
            "uvse_finance_provider_statement_line",
            "uvse_finance_provider_statement_reference",
            "uvse_finance_provider_statement_run",
            "uvse_finance_provider_statement_result",
            "uvse_finance_provider_statement_case",
            "uvse_finance_savings_account",
            "uvse_finance_organization_savings_member_funding",
            "uvse_finance_org_savings_wallet_movement",
            "uvse_finance_org_savings_wallet_movement_decision",
            "uvse_finance_collective_installment",
            "uvse_finance_collective_installment_decision",
            "uvse_finance_welfare_fund_proposal",
            "uvse_finance_welfare_fund",
            "uvse_finance_welfare_contribution",
            "uvse_finance_welfare_settlement",
            "uvse_finance_welfare_residual_terms",
            "uvse_finance_welfare_use_case",
            "uvse_finance_welfare_use_decision",
            "uvse_finance_fixed_deposit",
            "uvse_finance_fixed_deposit_rollover",
            "uvse_finance_collective_goal_plan",
            "uvse_finance_collective_goal_plan_vote",
            "uvse_finance_collective_installment",
            "uvse_finance_collective_installment_decision",
            "uvse_finance_collective_installment_settlement",
            "uvse_finance_goal_withdrawal_quota",
            "uvse_finance_goal_continuation",
            "uvse_finance_goal_tranche",
            "uvse_finance_goal_exception",
            "uvse_finance_goal_withdrawal",
            "uvse_verified_person",
            "uvse_identity_person_binding",
            "uvse_identity_link_request",
            "uvse_identity_person_event",
            "uvse_factor_recovery_case",
            "uvse_factor_recovery_evidence",
            "uvse_factor_recovery_review",
            "uvse_factor_recovery_enrollment",
        }
    )
    assert not table_name_in_scope("helpdesk_ticketcategory", "table", frozenset())
    assert not table_name_in_scope("users_customuser", "table", frozenset())


def test_metadata_must_be_approved_explicitly() -> None:
    metadata = MetaData()
    Table("helpdesk_ticketcategory", metadata, Column("id", Integer, primary_key=True))
    with pytest.raises(RuntimeError, match="unapproved tables"):
        validate_owned_metadata(metadata, frozenset())


def test_new_owned_table_allowed_after_manifest_review() -> None:
    m = {
        "schema_version": 2,
        "new_table_prefix": "uvse_",
        "fastapi_owned_tables": ["uvse_outbox"],
    }
    approved = owned_table_names(m)
    metadata = MetaData()
    Table("uvse_outbox", metadata, Column("id", Integer, primary_key=True))
    validate_owned_metadata(metadata, approved)
    assert table_name_in_scope("uvse_outbox", "table", approved)


def test_new_table_cannot_claim_legacy_prefix() -> None:
    with pytest.raises(RuntimeError, match="uvse_ prefix"):
        owned_table_names(
            {
                "schema_version": 2,
                "new_table_prefix": "uvse_",
                "fastapi_owned_tables": ["users_customuser"],
            }
        )


def test_ownership_cannot_enable_historical_table_handoffs() -> None:
    with pytest.raises(RuntimeError, match="Unsupported ownership fields"):
        owned_table_names(
            {
                "schema_version": 2,
                "new_table_prefix": "uvse_",
                "fastapi_owned_tables": [],
                "legacy_handoffs": [{"table": "helpdesk_ticketcategory"}],
            }
        )


def test_non_table_types_remain_in_scope_for_owned_tables() -> None:
    assert table_name_in_scope("id", "column", frozenset())


def test_old_ownership_schema_is_not_accepted() -> None:
    with pytest.raises(RuntimeError, match="Unsupported schema-ownership"):
        owned_table_names({"schema_version": 1, "fastapi_owned_tables": []})
