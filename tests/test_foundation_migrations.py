"""Exercise real owned migrations, immutable audit and PostgreSQL constraints."""

import hashlib
import re
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import checked_test_url, migrate, migration_config
from psycopg import Error
from sqlalchemy import Connection, Engine, inspect, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceReconciliationFinding,
)


def _assert_migration_head(connection: Connection) -> None:
    head = ScriptDirectory.from_config(migration_config()).get_current_head()
    assert connection.scalar(text("SELECT version_num FROM alembic_version")) == head


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://u@remote/uvse_foundation_test",
        "postgresql+psycopg://u@localhost/application",
        "postgresql+psycopg://u@localhost/uvse_foundation_test?host=remote",
        "postgresql+psycopg://u@localhost/uvse_foundation_test?dbname=historical",
        "sqlite:///uvse_foundation_test",
    ],
)
def test_test_database_guard_rejects_unsafe_targets_before_connecting(url: str) -> None:
    with pytest.raises(ValueError, match="localhost/uvse_foundation_test"):
        checked_test_url(url)


@pytest.mark.parametrize("name", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"])
def test_database_guard_refuses_environment_routing_overrides(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "untrusted-routing-override")
    with pytest.raises(ValueError, match="environment routing"):
        checked_test_url("postgresql+psycopg://u@localhost/uvse_foundation_test")


@pytest.mark.postgres
def test_fresh_owned_migrations_match_metadata(pg_engine: Engine) -> None:
    assert set(inspect(pg_engine).get_table_names()) == {
        "alembic_version",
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
        "uvse_membership_transfer",
        "uvse_membership_transfer_vote",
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
        "uvse_support_case",
        "uvse_support_case_message",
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
        "uvse_finance_eligibility_policy",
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
        "uvse_finance_grow_matching_claim_file",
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
        "uvse_finance_capital_case_evidence",
        "uvse_finance_capital_case_evidence_read",
        "uvse_finance_share_capital_dividend_entitlement",
        "uvse_finance_share_capital_dividend_funding",
        "uvse_finance_share_capital_dividend_payment",
        "uvse_finance_share_capital_issuance",
        "uvse_finance_share_capital_issuance_confirmation",
        "uvse_finance_share_capital_issuer_approval",
        "uvse_finance_share_capital_issuer_terms",
        "uvse_finance_capital_redemption_decision",
        "uvse_finance_capital_redemption_lot",
        "uvse_finance_capital_redemption_quote",
        "uvse_finance_capital_redemption_funding",
        "uvse_finance_capital_redemption_fund_vote",
        "uvse_finance_capital_redemption_posting",
        "uvse_finance_loan_product_policy",
        "uvse_finance_loan_application",
        "uvse_finance_loan_guarantee_offer",
        "uvse_finance_loan_guarantee_decision",
        "uvse_finance_loan_guarantee_withdrawal",
        "uvse_finance_loan",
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
        "uvse_finance_emergency_review_scope",
        "uvse_finance_emergency_review",
        "uvse_finance_succession_claim",
        "uvse_finance_member_exit_case",
        "uvse_finance_member_exit_completion",
        "uvse_finance_member_exit_review",
        "uvse_finance_exit_payout_case",
        "uvse_finance_exit_payout_review",
        "uvse_finance_exit_payout_failure",
        "uvse_finance_exit_payout_settlement",
        "uvse_finance_succession_decision",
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
        "uvse_finance_mgr_cbo_guarantee_delivery",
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
        "uvse_verified_person",
        "uvse_identity_person_binding",
        "uvse_identity_link_request",
        "uvse_identity_person_event",
        "uvse_finance_reconciliation_finding",
        "uvse_finance_provider_payout_cost_posting",
        "uvse_finance_provider_correction",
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
        "uvse_finance_welfare_fund_proposal",
        "uvse_finance_welfare_proposal_evidence",
        "uvse_finance_welfare_fund",
        "uvse_finance_welfare_contribution",
        "uvse_finance_welfare_settlement",
        "uvse_finance_welfare_residual_terms",
        "uvse_finance_welfare_use_case",
        "uvse_finance_welfare_use_decision",
        "uvse_finance_welfare_use_evidence",
        "uvse_finance_welfare_use_evidence_read",
        "uvse_finance_fixed_deposit",
        "uvse_finance_fixed_deposit_rollover",
        "uvse_finance_goal_withdrawal_quota",
        "uvse_finance_collective_goal_plan",
        "uvse_finance_collective_goal_plan_vote",
        "uvse_finance_collective_goal_evidence",
        "uvse_finance_collective_installment",
        "uvse_finance_collective_installment_decision",
        "uvse_finance_collective_installment_settlement",
        "uvse_finance_collective_residual_case",
        "uvse_finance_collective_residual_settlement",
        "uvse_finance_collective_residual_vote",
        "uvse_finance_goal_continuation",
        "uvse_finance_goal_tranche",
        "uvse_finance_goal_exception",
        "uvse_finance_goal_withdrawal",
        "uvse_factor_recovery_case",
        "uvse_factor_recovery_evidence",
        "uvse_factor_recovery_review",
        "uvse_factor_recovery_enrollment",
    }
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.check(config)


@pytest.mark.postgres
def test_empty_grow_catalogue_migration_downgrades_and_reupgrades(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        connection.exec_driver_sql("TRUNCATE uvse_finance_grow_contribution_schedule")
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0079_finance_cbo_subscriptions")
        assert not inspect(connection).has_table("uvse_finance_grow_program")
        assert not inspect(connection).has_table("uvse_finance_grow_program_enrollment")
        assert not inspect(connection).has_table("uvse_finance_grow_contribution_mandate")
        assert not inspect(connection).has_table("uvse_finance_grow_contribution_obligation")
        assert not inspect(connection).has_table("uvse_finance_grow_contribution_schedule")
        assert not inspect(connection).has_table("uvse_finance_grow_savings_custody")
        assert not inspect(connection).has_table("uvse_finance_grow_savings_funding")
        assert (
            connection.exec_driver_sql(
                "SELECT to_regprocedure('uvse_guard_grow_savings_wallet_binding()')"
            ).scalar_one()
            is None
        )
        assert not inspect(connection).has_table("uvse_finance_grow_program_proposal")
        assert not inspect(connection).has_table("uvse_finance_grow_program_terms_acceptance")
        assert not inspect(connection).has_table("uvse_finance_grow_program_version")
        assert not inspect(connection).has_table("uvse_finance_share_capital_purchase")
        command.upgrade(config, "head")
        assert (
            connection.exec_driver_sql(
                "SELECT to_regprocedure('uvse_guard_grow_savings_wallet_binding()')"
            ).scalar_one()
            is not None
        )
        command.check(config)
        _assert_migration_head(connection)


@pytest.mark.postgres
def test_foundation_wallet_migration_refuses_to_remove_persisted_owner(pg_engine: Engine) -> None:
    foundation_id, account_id, wallet_id = uuid4(), uuid4(), uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'foundation',NULL,NULL,'Migration Test Foundation')"
            ),
            {"id": foundation_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_account (id,code,name,account_type,normal_side) "
                "VALUES (:id,'wallet:migration:foundation','Migration test Foundation wallet',"
                "'liability','credit')"
            ),
            {"id": account_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_wallet "
                "(id,organization_id,organization_kind,purpose,ledger_account_id,account_number) "
                "VALUES (:id,:organization_id,'foundation','general',:account_id,'F0ND-0000-0000-0001')"
            ),
            {"id": wallet_id, "organization_id": foundation_id, "account_id": account_id},
        )
        connection.execute(
            text("INSERT INTO uvse_finance_wallet_balance (wallet_id) VALUES (:wallet_id)"),
            {"wallet_id": wallet_id},
        )

    with pytest.raises(DBAPIError, match="Foundation wallet ownership must be settled"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0062_durable_jobs_leases")


@pytest.mark.postgres
def test_eligibility_policy_migration_preserves_published_policy_history(
    pg_engine: Engine,
) -> None:
    foundation_id, branch_id, actor_id, policy_id = (uuid4() for _ in range(4))
    created_audit_id, published_audit_id = uuid4(), uuid4()
    created_request_id, published_request_id = uuid4(), uuid4()
    published_at = datetime.now(UTC)
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'foundation',NULL,NULL,'Eligibility Policy Foundation')"
            ),
            {"id": foundation_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'branch',:foundation_id,'foundation','Eligibility Policy Branch')"
            ),
            {"id": branch_id, "foundation_id": foundation_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_identity (id,email,status,security_version,created_at) "
                "VALUES (:id,'eligibility-policy-migration@example.com','pending',1,:now)"
            ),
            {"id": actor_id, "now": published_at},
        )
        for audit_id, request_id, action in (
            (created_audit_id, created_request_id, "finance.eligibility_policy.draft.created"),
            (published_audit_id, published_request_id, "finance.eligibility_policy.published"),
        ):
            connection.execute(
                text(
                    "INSERT INTO uvse_audit_record "
                    "(id,actor_id,actor_type,action,resource_type,resource_id,scope_id,request_id,"
                    "outcome,details) VALUES (:id,:actor_id,'user',:action,"
                    "'finance_eligibility_policy',:resource_id,:scope_id,:request_id,'success','{}'::jsonb)"
                ),
                {
                    "id": audit_id,
                    "actor_id": actor_id,
                    "action": action,
                    "resource_id": policy_id,
                    "scope_id": branch_id,
                    "request_id": request_id,
                },
            )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_eligibility_policy "
                "(id,branch_organization_id,branch_organization_kind,version,state,kyc_required,"
                "activation_fee_required,grace_period_seconds,created_by,created_audit_record_id,"
                "published_audit_record_id,published_at,effective_at) "
                "VALUES (:id,:branch_id,'branch',1,'published',false,false,0,:actor_id,:created_audit,"
                ":published_audit,:published_at,:published_at)"
            ),
            {
                "id": policy_id,
                "branch_id": branch_id,
                "actor_id": actor_id,
                "created_audit": created_audit_id,
                "published_audit": published_audit_id,
                "published_at": published_at,
            },
        )

    with pytest.raises(DBAPIError, match="published finance eligibility policy is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_eligibility_policy SET grace_period_seconds=1 "
                    "WHERE id=:policy_id"
                ),
                {"policy_id": policy_id},
            )

    with pytest.raises(DBAPIError, match="Finance eligibility policy history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0063_foundation_wallets")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)


@pytest.mark.postgres
def test_finance_eligibility_member_snapshot_is_immutable_and_blocks_downgrade(
    pg_engine: Engine,
) -> None:
    foundation_id, branch_id, cbo_id, actor_id, member_id, membership_id, policy_id, snapshot_id = (
        uuid4() for _ in range(8)
    )
    created_audit_id, published_audit_id = uuid4(), uuid4()
    created_request_id, published_request_id = uuid4(), uuid4()
    published_at = datetime.now(UTC)
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'foundation',NULL,NULL,'Eligibility Snapshot Foundation')"
            ),
            {"id": foundation_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'branch',:parent_id,'foundation','Eligibility Snapshot Branch')"
            ),
            {"id": branch_id, "parent_id": foundation_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                "VALUES (:id,'cbo',:parent_id,'branch','Eligibility Snapshot CBO')"
            ),
            {"id": cbo_id, "parent_id": branch_id},
        )
        for identity_id, email, status in (
            (actor_id, "eligibility-snapshot-admin@example.com", "pending"),
            (member_id, "eligibility-snapshot-member@example.com", "active"),
        ):
            connection.execute(
                text(
                    "INSERT INTO uvse_identity "
                    "(id,email,status,security_version,activated_at,created_at) "
                    "VALUES (:id,:email,:status,1,:activated_at,:now)"
                ),
                {
                    "id": identity_id,
                    "email": email,
                    "status": status,
                    "activated_at": published_at if status == "active" else None,
                    "now": published_at,
                },
            )
        for audit_id, request_id, action in (
            (created_audit_id, created_request_id, "finance.eligibility_policy.draft.created"),
            (published_audit_id, published_request_id, "finance.eligibility_policy.published"),
        ):
            connection.execute(
                text(
                    "INSERT INTO uvse_audit_record "
                    "(id,actor_id,actor_type,action,resource_type,resource_id,scope_id,request_id,"
                    "outcome,details) VALUES (:id,:actor_id,'user',:action,"
                    "'finance_eligibility_policy',:resource_id,:scope_id,:request_id,'success','{}'::jsonb)"
                ),
                {
                    "id": audit_id,
                    "actor_id": actor_id,
                    "action": action,
                    "resource_id": policy_id,
                    "scope_id": branch_id,
                    "request_id": request_id,
                },
            )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_eligibility_policy "
                "(id,branch_organization_id,branch_organization_kind,version,state,kyc_required,"
                "activation_fee_required,grace_period_seconds,created_by,created_audit_record_id,"
                "published_audit_record_id,published_at,effective_at) "
                "VALUES (:id,:branch_id,'branch',1,'published',false,false,0,:actor_id,:created_audit,"
                ":published_audit,:published_at,:published_at)"
            ),
            {
                "id": policy_id,
                "branch_id": branch_id,
                "actor_id": actor_id,
                "created_audit": created_audit_id,
                "published_audit": published_audit_id,
                "published_at": published_at,
            },
        )
        connection.execute(
            text(
                "INSERT INTO uvse_membership "
                "(id,user_id,cbo_id,cbo_kind,group_id,group_parent_id,state,starts_at) "
                "VALUES (:id,:user_id,:cbo_id,'cbo',NULL,NULL,'active',:starts_at)"
            ),
            {
                "id": membership_id,
                "user_id": member_id,
                "cbo_id": cbo_id,
                "starts_at": published_at,
            },
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_eligibility_member_snapshot "
                "(id,policy_id,branch_organization_id,branch_organization_kind,membership_id,"
                "member_user_id,cbo_organization_id,kyc_required,activation_fee_required,"
                "grace_period_seconds,effective_at) "
                "VALUES (:id,:policy_id,:branch_id,'branch',:membership_id,:member_id,:cbo_id,"
                "false,false,0,:effective_at)"
            ),
            {
                "id": snapshot_id,
                "policy_id": policy_id,
                "branch_id": branch_id,
                "membership_id": membership_id,
                "member_id": member_id,
                "cbo_id": cbo_id,
                "effective_at": published_at,
            },
        )

    with pytest.raises(
        DBAPIError, match="Finance eligibility member requirement snapshots are immutable"
    ):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_eligibility_member_snapshot "
                    "SET grace_period_seconds=1 WHERE id=:snapshot_id"
                ),
                {"snapshot_id": snapshot_id},
            )

    with pytest.raises(
        DBAPIError, match="Finance eligibility member requirement snapshots must be retained"
    ):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0065_approval_policy_ttl")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)


@pytest.mark.postgres
def test_sanity_provenance_upgrade_backfills_legacy_documents_without_losing_immutability(
    pg_engine: Engine,
) -> None:
    document_id = uuid4()
    operator_id = uuid4()
    request_id = uuid4()
    published_at = datetime(2026, 11, 19, 10, 30, tzinfo=UTC)
    content = "Previously published privacy notice."
    content_hash = hashlib.sha256(content.encode()).hexdigest()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0046_identity_wallet_identifiers")
        connection.execute(
            text(
                "INSERT INTO uvse_legal_document "
                "(id, document_type, version, content_hash, title, content, published_at, "
                "operator_id, reason_code, request_id) VALUES "
                "(:id, 'privacy_policy', 'legacy-v1', :content_hash, 'Privacy Notice', "
                ":content, :published_at, :operator_id, 'legacy_test', :request_id)"
            ),
            {
                "id": document_id,
                "content_hash": content_hash,
                "content": content,
                "published_at": published_at,
                "operator_id": operator_id,
                "request_id": request_id,
            },
        )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        command.check(config)
        migrated = connection.execute(
            text(
                "SELECT content, content_hash, published_at, effective_at, operator_id, request_id "
                "FROM uvse_legal_document WHERE id = :id"
            ),
            {"id": document_id},
        ).one()
        assert migrated == (
            content,
            content_hash,
            published_at,
            published_at,
            operator_id,
            request_id,
        )
        assert connection.scalar(
            text(
                "SELECT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = "
                "'uvse_legal_document_immutable' AND NOT tgisinternal)"
            )
        )

    with pytest.raises(DBAPIError):
        with pg_engine.begin() as connection:
            connection.execute(
                text("UPDATE uvse_legal_document SET content = 'Changed' WHERE id = :id"),
                {"id": document_id},
            )


@pytest.mark.postgres
def test_identifier_migration_backfills_and_reserves_existing_records(pg_engine: Engine) -> None:
    identity_id, duplicate_identity_id, ledger_account_id, wallet_id = (uuid4() for _ in range(4))
    now = datetime.now(UTC)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0045_password_reset")
        connection.execute(
            text(
                "INSERT INTO uvse_identity "
                "(id,email,status,security_version,created_at,activated_at) "
                "VALUES (:id,'backfill@example.com','active',1,:now,:now)"
            ),
            {"id": identity_id, "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_profile "
                "(user_id,first_name,middle_name,last_name,phone,revision,updated_at) "
                "VALUES (:id,'Backfill',NULL,'Member','+254700000001',1,:now)"
            ),
            {"id": identity_id, "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_identity "
                "(id,email,status,security_version,created_at) "
                "VALUES (:id,'duplicate-backfill@example.com','pending',1,:now)"
            ),
            {"id": duplicate_identity_id, "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_profile "
                "(user_id,first_name,middle_name,last_name,phone,revision,updated_at) "
                "VALUES (:id,'Backfill',NULL,'Member','+254700000002',1,:now)"
            ),
            {"id": duplicate_identity_id, "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_account "
                "(id,code,name,account_type,normal_side) "
                "VALUES (:id,'wallet:backfill','Backfill wallet','liability','credit')"
            ),
            {"id": ledger_account_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_wallet "
                "(id,identity_id,purpose,ledger_account_id,currency,state,version) "
                "VALUES (:id,:identity,'personal',:ledger,'KES','active',1)"
            ),
            {"id": wallet_id, "identity": identity_id, "ledger": ledger_account_id},
        )

    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        command.check(config)
        usernames = connection.scalars(
            text(
                "SELECT username FROM uvse_identity "
                "WHERE id IN (:first_id, :second_id) ORDER BY username"
            ),
            {"first_id": identity_id, "second_id": duplicate_identity_id},
        ).all()
        assert len(usernames) == 2
        assert usernames.count("backfillmember") == 1
        assert all(
            username == "backfillmember" or re.fullmatch(r"backfillmember[a-z0-9]{2,5}", username)
            for username in usernames
        )
        account_number = connection.scalar(
            text("SELECT account_number FROM uvse_finance_wallet WHERE id=:id"), {"id": wallet_id}
        )
        assert account_number is not None
        assert len(account_number) == 19 and account_number.count("-") == 3

    with pytest.raises(DBAPIError):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO uvse_identity "
                    "(id,email,username,status,security_version,created_at) "
                    "VALUES (:id,'invalid-username@example.com','invalid_name','pending',1,:now)"
                ),
                {"id": uuid4(), "now": now},
            )

    with pytest.raises(DBAPIError):
        with pg_engine.begin() as connection:
            connection.execute(
                text("UPDATE uvse_identity SET username='changed_member' WHERE id=:id"),
                {"id": identity_id},
            )
    with pytest.raises(DBAPIError):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_wallet SET account_number='AAAA-BBBB-CCCC-DDDD' WHERE id=:id"
                ),
                {"id": wallet_id},
            )


@pytest.mark.postgres
def test_identifier_migration_refuses_active_identity_without_profile(pg_engine: Engine) -> None:
    identity_id = uuid4()
    now = datetime.now(UTC)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0045_password_reset")
        connection.execute(
            text(
                "INSERT INTO uvse_identity "
                "(id,email,status,security_version,created_at,activated_at) "
                "VALUES (:id,'missing-profile@example.com','active',1,:now,:now)"
            ),
            {"id": identity_id, "now": now},
        )

    with pytest.raises(RuntimeError, match="active identities without profiles"):
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    assert "username" not in {
        column["name"] for column in inspect(pg_engine).get_columns("uvse_identity")
    }


@pytest.mark.postgres
def test_finance_payout_reversal_schema_is_one_shot_and_auditable(pg_engine: Engine) -> None:
    inspector = inspect(pg_engine)
    intent_checks = {
        constraint["name"]: constraint["sqltext"]
        for constraint in inspector.get_check_constraints("uvse_finance_payout_reversal_intent")
    }
    assert "ck_uvse_finance_payout_reversal_intent_provider" in intent_checks
    assert "ck_uvse_finance_payout_reversal_intent_amounts" in intent_checks
    assert "ck_uvse_finance_payout_reversal_intent_state" in intent_checks
    assert "ck_uvse_finance_payout_reversal_intent_dispatch_attempts" in intent_checks
    assert "ck_uvse_finance_payout_reversal_intent_dispatch_state" in intent_checks
    assert "ck_uvse_finance_payout_reversal_intent_settlement" in intent_checks
    assert {
        tuple(constraint["column_names"])
        for constraint in inspector.get_unique_constraints("uvse_finance_payout_reversal_intent")
    } >= {("payout_intent_id",), ("provider_key", "provider_receipt_id")}
    foreign_keys = inspector.get_foreign_keys("uvse_finance_payout_reversal_intent")
    payout_fk = next(
        fk for fk in foreign_keys if fk["referred_table"] == "uvse_finance_payout_intent"
    )
    assert (payout_fk.get("options") or {}).get("ondelete") == "RESTRICT"

    event_checks = {
        constraint["name"]: constraint["sqltext"]
        for constraint in inspector.get_check_constraints("uvse_finance_payout_reversal_event")
    }
    assert "ck_uvse_finance_payout_reversal_event_event_kind" in event_checks
    assert "ck_uvse_finance_payout_reversal_event_event_digest" in event_checks
    assert {
        tuple(constraint["column_names"])
        for constraint in inspector.get_unique_constraints("uvse_finance_payout_reversal_event")
    } >= {("event_digest",)}


@pytest.mark.postgres
def test_contribution_enrollment_constraints_and_empty_downgrade(pg_engine: Engine) -> None:
    inspector = inspect(pg_engine)
    request_columns = {column["name"] for column in inspector.get_columns("uvse_finance_request")}
    assert {"requester_audience", "requester_assignment_id"} <= request_columns
    obligation_columns = {
        column["name"] for column in inspector.get_columns("uvse_finance_contribution_obligation")
    }
    assert "enrollment_required" in obligation_columns

    subscription_checks = {
        constraint["name"]: constraint["sqltext"]
        for constraint in inspector.get_check_constraints("uvse_finance_contribution_subscription")
    }
    assert "ck_uvse_finance_contribution_subscription_state" in subscription_checks
    assert "ck_uvse_finance_contribution_subscription_active_assignment" in subscription_checks
    assert "ck_uvse_finance_contribution_subscription_assigned_amount" in subscription_checks
    assert {
        tuple(constraint["column_names"])
        for constraint in inspector.get_unique_constraints("uvse_finance_contribution_subscription")
    } >= {("obligation_id", "member_id")}

    reminder_checks = {
        constraint["name"]: constraint["sqltext"]
        for constraint in inspector.get_check_constraints("uvse_finance_contribution_reminder")
    }
    assert "ck_uvse_finance_contribution_reminder_lead_time" in reminder_checks
    assert "ck_uvse_finance_contribution_reminder_completion" in reminder_checks
    assert {
        tuple(constraint["column_names"])
        for constraint in inspector.get_unique_constraints("uvse_finance_contribution_reminder")
    } >= {("obligation_id", "lead_time_seconds")}

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0033_transfer_legs")
    assert "uvse_finance_contribution_subscription" not in inspect(pg_engine).get_table_names()
    assert "uvse_finance_contribution_reminder" not in inspect(pg_engine).get_table_names()
    assert "requester_audience" not in {
        column["name"] for column in inspect(pg_engine).get_columns("uvse_finance_request")
    }
    migrate(pg_engine)


@pytest.mark.postgres
def test_deliberate_migration_downgrade_and_upgrade(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "base")
    assert set(inspect(pg_engine).get_table_names()) == {"alembic_version"}
    migrate(pg_engine)
    assert "uvse_audit_record" in inspect(pg_engine).get_table_names()


def _insert_group_transfer_history(connection: Connection) -> tuple[UUID, UUID, UUID]:
    foundation_id = uuid4()
    branch_id = uuid4()
    cbo_id = uuid4()
    source_group_id = uuid4()
    destination_group_id = uuid4()
    member_id = uuid4()
    membership_id = uuid4()
    request_id = uuid4()
    organizations = (
        (foundation_id, "foundation", None, None, "Transfer Test Foundation"),
        (branch_id, "branch", foundation_id, "foundation", "Transfer Test Branch"),
        (cbo_id, "cbo", branch_id, "branch", "Transfer Test CBO"),
        (source_group_id, "group", cbo_id, "cbo", "Transfer Source"),
        (destination_group_id, "group", cbo_id, "cbo", "Transfer Destination"),
    )
    for organization_id, kind, parent_id, parent_kind, name in organizations:
        connection.execute(
            text(
                "INSERT INTO uvse_organization "
                "(id, kind, parent_id, parent_kind, name) "
                "VALUES (:id, :kind, :parent_id, :parent_kind, :name)"
            ),
            {
                "id": organization_id,
                "kind": kind,
                "parent_id": parent_id,
                "parent_kind": parent_kind,
                "name": name,
            },
        )
    connection.execute(
        text(
            "INSERT INTO uvse_identity (id, email, status, security_version, activated_at) "
            "VALUES (:id, 'transfer-migration@example.com', 'active', 1, now())"
        ),
        {"id": member_id},
    )
    connection.execute(
        text(
            "INSERT INTO uvse_membership "
            "(id, user_id, cbo_id, group_id, group_parent_id, state) "
            "VALUES (:id, :user_id, :cbo_id, :group_id, :cbo_id, 'active')"
        ),
        {
            "id": membership_id,
            "user_id": member_id,
            "cbo_id": cbo_id,
            "group_id": source_group_id,
        },
    )
    connection.execute(
        text(
            "INSERT INTO uvse_group_placement_request "
            "(id, membership_id, user_id, group_id, source_group_id, cbo_id, state, version) "
            "VALUES (:id, :membership_id, :user_id, :group_id, :source_group_id, "
            ":cbo_id, 'pending', 1)"
        ),
        {
            "id": request_id,
            "membership_id": membership_id,
            "user_id": member_id,
            "group_id": destination_group_id,
            "source_group_id": source_group_id,
            "cbo_id": cbo_id,
        },
    )
    return request_id, member_id, cbo_id


@pytest.mark.postgres
def test_group_transfer_migration_downgrade_preserves_provenance(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        request_id, _, _ = _insert_group_transfer_history(connection)

    with pytest.raises(DBAPIError, match="Group transfer provenance must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0053_merry_go_round_notices")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)
        assert (
            connection.scalar(
                text("SELECT source_group_id FROM uvse_group_placement_request WHERE id = :id"),
                {"id": request_id},
            )
            is not None
        )


@pytest.mark.postgres
def test_group_transfer_migration_downgrade_preserves_notice_history(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        _, member_id, cbo_id = _insert_group_transfer_history(connection)
        audit_id = uuid4()
        request_id = uuid4()
        resource_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id, actor_id, actor_type, action, resource_type, resource_id, scope_id, "
                "request_id, outcome, details) VALUES "
                "(:id, :actor_id, 'user', 'group_transfer.requested', "
                "'group_placement_request', :resource_id, :scope_id, :request_id, "
                "'success', '{}'::jsonb)"
            ),
            {
                "id": audit_id,
                "actor_id": member_id,
                "resource_id": resource_id,
                "scope_id": cbo_id,
                "request_id": request_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO uvse_notification_inbox "
                "(id, recipient_id, audit_record_id, audience, notice_kind, category, title, "
                "message, severity, resource_type, resource_id, dedupe_key) VALUES "
                "(:id, :recipient_id, :audit_id, 'admin', "
                "'community.group_transfer.requested', 'organization', 'Transfer requested', "
                "'A Group transfer is awaiting review.', 'action_required', "
                "'group_placement_request', :resource_id, :dedupe_key)"
            ),
            {
                "id": uuid4(),
                "recipient_id": member_id,
                "audit_id": audit_id,
                "resource_id": resource_id,
                "dedupe_key": uuid4().hex,
            },
        )

    with pytest.raises(DBAPIError, match="Group transfer notification history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0053_merry_go_round_notices")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_notification_inbox "
                    "WHERE notice_kind = 'community.group_transfer.requested'"
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_closeout_migration_downgrade_restores_previous_schema(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0054_group_transfer_provenance")
        assert (
            "uvse_finance_contribution_closeout_request"
            not in inspect(connection).get_table_names()
        )
        notice_constraint = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_uvse_notification_inbox_notice_kind' "
                "AND conrelid = 'uvse_notification_inbox'::regclass"
            )
        )
        assert isinstance(notice_constraint, str)
        assert "finance.contribution.closeout_" not in notice_constraint
        command.upgrade(config, "head")
        command.check(config)
        assert "uvse_finance_contribution_closeout_request" in inspect(connection).get_table_names()


@pytest.mark.postgres
def test_closeout_migration_refuses_to_discard_notification_history(pg_engine: Engine) -> None:
    recipient_id = uuid4()
    audit_id = uuid4()
    closeout_id = uuid4()
    request_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_identity "
                "(id,email,status,security_version,activated_at) "
                "VALUES (:id,'closeout-history@example.com','active',1,now())"
            ),
            {"id": recipient_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_id,actor_type,action,resource_type,resource_id,request_id,outcome,details) "
                "VALUES (:id,:actor_id,'user','finance.contribution.closeout_requested',"
                "'contribution_closeout_request',:resource_id,:request_id,'success','{}'::jsonb)"
            ),
            {
                "id": audit_id,
                "actor_id": recipient_id,
                "resource_id": closeout_id,
                "request_id": request_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO uvse_notification_inbox "
                "(id,recipient_id,audit_record_id,audience,notice_kind,category,title,message,"
                "severity,resource_type,resource_id,dedupe_key) VALUES "
                "(:id,:recipient_id,:audit_id,'client','finance.contribution.closeout_requested',"
                "'finance','Closeout requested','A closeout is awaiting review.',"
                "'action_required','contribution_closeout_request',:resource_id,:dedupe_key)"
            ),
            {
                "id": uuid4(),
                "recipient_id": recipient_id,
                "audit_id": audit_id,
                "resource_id": closeout_id,
                "dedupe_key": uuid4().hex,
            },
        )

    with pytest.raises(
        DBAPIError, match="Contribution closeout notification history must be retained"
    ):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0054_group_transfer_provenance")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_notification_inbox "
                    "WHERE notice_kind = 'finance.contribution.closeout_requested'"
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_community_access_notice_migration_downgrade_restores_previous_constraint(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0056_membership_suspension")
        constraint = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_uvse_notification_inbox_notice_kind' "
                "AND conrelid = 'uvse_notification_inbox'::regclass"
            )
        )
        assert isinstance(constraint, str)
        assert "community.membership.suspended" not in constraint
        assert "community.assignment.revoked" not in constraint
        command.upgrade(config, "head")
        command.check(config)


@pytest.mark.postgres
def test_merry_go_round_payout_hold_migration_revises_state_constraint(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0057_community_access_notices")
        previous_constraint = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_uvse_finance_contribution_payout_ck_uvse_finance_con_51c9' "
                "AND conrelid = 'uvse_finance_contribution_payout'::regclass"
            )
        )
        assert isinstance(previous_constraint, str)
        assert "held_for_review" not in previous_constraint

        command.upgrade(config, "head")
        revised_constraint = connection.scalar(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_uvse_finance_contribution_payout_state' "
                "AND conrelid = 'uvse_finance_contribution_payout'::regclass"
            )
        )
        assert isinstance(revised_constraint, str)
        assert "held_for_review" in revised_constraint
        command.check(config)


@pytest.mark.postgres
def test_community_access_notice_migration_refuses_to_discard_notice_history(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        _, member_id, cbo_id = _insert_group_transfer_history(connection)
        membership_id = connection.scalar(
            text("SELECT id FROM uvse_membership WHERE user_id = :user_id"),
            {"user_id": member_id},
        )
        assert membership_id is not None
        audit_id = uuid4()
        notice_request_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id, actor_id, actor_type, action, resource_type, resource_id, scope_id, "
                "request_id, outcome, details) VALUES "
                "(:id, :actor_id, 'user', 'memberships.suspend', 'membership', "
                ":resource_id, :scope_id, :request_id, 'success', '{}'::jsonb)"
            ),
            {
                "id": audit_id,
                "actor_id": member_id,
                "resource_id": membership_id,
                "scope_id": cbo_id,
                "request_id": notice_request_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO uvse_notification_inbox "
                "(id, recipient_id, audit_record_id, audience, notice_kind, category, title, "
                "message, severity, resource_type, resource_id, organization_id, dedupe_key) "
                "VALUES (:id, :recipient_id, :audit_id, 'client', "
                "'community.membership.suspended', 'organization', 'Membership suspended', "
                "'Access through this membership is suspended.', 'action_required', "
                "'membership', :resource_id, :organization_id, :dedupe_key)"
            ),
            {
                "id": uuid4(),
                "recipient_id": member_id,
                "audit_id": audit_id,
                "resource_id": membership_id,
                "organization_id": cbo_id,
                "dedupe_key": uuid4().hex,
            },
        )

    with pytest.raises(RuntimeError, match="Community access notice history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0056_membership_suspension")

    with pg_engine.connect() as connection:
        _assert_migration_head(connection)
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_notification_inbox "
                    "WHERE notice_kind = 'community.membership.suspended'"
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_finance_default_fee_and_approval_policies_are_seeded(pg_engine: Engine) -> None:
    with pg_engine.connect() as connection:
        fee = connection.execute(
            text(
                "SELECT version, state, threshold_minor, rate_basis_points, rounding, "
                "provider_charge_minor FROM uvse_finance_fee_policy "
                "WHERE policy_key='kes.withdrawal.platform'"
            )
        ).one()
        approval = connection.execute(
            text(
                "SELECT version, state FROM uvse_finance_approval_policy "
                "WHERE policy_key='finance.organization.source_approval'"
            )
        ).one()
        tiers = connection.execute(
            text(
                "SELECT minimum_amount_minor, additional_approvals FROM uvse_finance_approval_tier "
                "WHERE policy_id=(SELECT id FROM uvse_finance_approval_policy "
                "WHERE policy_key='finance.organization.source_approval' AND version=1)"
            )
        ).all()
        audit_count = connection.scalar(text("SELECT count(*) FROM uvse_audit_record"))
    assert fee == (1, "published", 20_000, 200, "half_up", 0)
    assert approval == (1, "published")
    assert tiers == [(0, 0)]
    assert audit_count == 0


@pytest.mark.postgres
def test_published_finance_fee_policy_is_immutable(pg_engine: Engine) -> None:
    with pytest.raises(DBAPIError, match="published finance policy is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_fee_policy SET rate_basis_points=300 "
                    "WHERE policy_key='kes.withdrawal.platform' AND version=1"
                )
            )


@pytest.mark.postgres
def test_finance_policy_constraints_reject_invalid_versions_amounts_and_tiers(
    pg_engine: Engine,
) -> None:
    audit_id = uuid4()
    policy_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','finance.policy.test','finance_policy',:request,'success','{}')"
            ),
            {"id": audit_id, "request": uuid4()},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_finance_approval_policy "
                "(id,policy_key,version,state,created_audit_record_id) "
                "VALUES (:id,'test.approval',1,'draft',:audit)"
            ),
            {"id": policy_id, "audit": audit_id},
        )

    invalid_fee_values = [
        (
            "same-version",
            "kes.withdrawal.platform",
            1,
            "KES",
            20_000,
            200,
            "draft",
            None,
            None,
            "23505",
        ),
        ("invalid-rate", "test.withdrawal", 1, "KES", 0, 10_001, "draft", None, None, "23514"),
        ("invalid-currency", "test.fx", 1, "USD", 0, 0, "draft", None, None, "23514"),
        (
            "missing-effective",
            "test.missing-effective",
            1,
            "KES",
            0,
            0,
            "published",
            None,
            None,
            "23514",
        ),
    ]
    for (
        key,
        policy_key,
        version,
        currency,
        threshold,
        rate,
        state,
        published,
        effective,
        sqlstate,
    ) in invalid_fee_values:
        with pytest.raises(DBAPIError) as failure:
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO uvse_finance_fee_policy "
                        "(id,policy_key,version,state,currency,threshold_minor,rate_basis_points,"
                        "created_audit_record_id,published_at,effective_at) VALUES "
                        "(:id,:policy_key,:version,:state,:currency,:threshold,:rate,:audit,:published,:effective)"
                    ),
                    {
                        "id": uuid4(),
                        "policy_key": policy_key,
                        "version": version,
                        "state": state,
                        "currency": currency,
                        "threshold": threshold,
                        "rate": rate,
                        "audit": audit_id,
                        "published": published,
                        "effective": effective,
                    },
                )
        assert getattr(failure.value.orig, "sqlstate", None) == sqlstate

    for minimum, additional in [(-1, 0), (0, 11)]:
        with pytest.raises(DBAPIError) as failure:
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO uvse_finance_approval_tier "
                        "(id,policy_id,minimum_amount_minor,additional_approvals) "
                        "VALUES (:id,:policy,:minimum,:additional)"
                    ),
                    {
                        "id": uuid4(),
                        "policy": policy_id,
                        "minimum": minimum,
                        "additional": additional,
                    },
                )
        assert getattr(failure.value.orig, "sqlstate", None) == "23514"


@pytest.mark.postgres
def test_upgrade_from_foundation_preserves_existing_evidence_and_replays(pg_engine: Engine) -> None:
    audit_id, event_id, replay_id, resource_id = (uuid4() for _ in range(4))
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0001_foundation")
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','foundation.seeded','identity',:request,'success','{}')"
            ),
            {"id": audit_id, "request": uuid4()},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_outbox (id,audit_record_id,event_type,resource_type,resource_id) "
                "VALUES (:id,:audit,'foundation.seeded','identity',:resource)"
            ),
            {"id": event_id, "audit": audit_id, "resource": resource_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_idempotency_record "
                "(id,principal_id,operation,key_digest,fingerprint,status_code,response) "
                "VALUES (:id,:principal,'foundation.command',:digest,:fingerprint,200,'{\"state\":\"preserved\"}')"
            ),
            {
                "id": replay_id,
                "principal": resource_id,
                "digest": "a" * 64,
                "fingerprint": "b" * 64,
            },
        )
        command.upgrade(config, "head")

        command.check(config)
        assert (
            connection.scalar(
                text("SELECT action FROM uvse_audit_record WHERE id=:id"), {"id": audit_id}
            )
            == "foundation.seeded"
        )
        assert (
            connection.scalar(
                text("SELECT audit_record_id FROM uvse_outbox WHERE id=:id"), {"id": event_id}
            )
            == audit_id
        )
        assert connection.scalar(
            text("SELECT response FROM uvse_idempotency_record WHERE id=:id"), {"id": replay_id}
        ) == {"state": "preserved"}


@pytest.mark.postgres
def test_kyc_migration_downgrade_refuses_to_discard_passport_number(pg_engine: Engine) -> None:
    user_id = uuid4()
    now = datetime.now(UTC)
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_identity (id,email,status,security_version,created_at) "
                "VALUES (:id,'passport-downgrade@example.com','pending',1,:now)"
            ),
            {"id": user_id, "now": now},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_kyc_case "
                "(user_id,state,revision,passport_ciphertext,updated_at) "
                "VALUES (:id,'pending_verification',1,:ciphertext,:now)"
            ),
            {"id": user_id, "ciphertext": b"p" * 29, "now": now},
        )
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(
            DBAPIError, match="KYC document and tax review evidence cannot be discarded"
        ):
            command.downgrade(config, "0048_private_profile_avatars")

    assert "passport_ciphertext" in {
        column["name"] for column in inspect(pg_engine).get_columns("uvse_kyc_case")
    }


@pytest.mark.postgres
def test_audit_cannot_be_updated_deleted_or_truncated(pg_engine: Engine) -> None:
    event_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','identity.created','identity',:request,'success','{}')"
            ),
            {"id": event_id, "request": uuid4()},
        )
    for statement in [
        "UPDATE uvse_audit_record SET action='tampered'",
        "DELETE FROM uvse_audit_record",
        "TRUNCATE uvse_audit_record CASCADE",
    ]:
        with pytest.raises(DBAPIError, match="append-only"):
            with pg_engine.begin() as connection:
                connection.exec_driver_sql(statement)
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT action FROM uvse_audit_record WHERE id=:id"), {"id": event_id}
            )
            == "identity.created"
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
                    "JOIN pg_namespace n ON n.oid=p.pronamespace "
                    "WHERE t.tgrelid='uvse_audit_record'::regclass AND NOT t.tgisinternal "
                    "AND n.nspname=current_schema()"
                )
            )
            == 2
        )


@pytest.mark.postgres
def test_outbox_rejects_missing_audit_and_invalid_lifecycle(pg_engine: Engine) -> None:
    audit_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','identity.created','identity',:request,'success','{}')"
            ),
            {"id": audit_id, "request": uuid4()},
        )
    cases = [
        ("invented", 0, None, audit_id, "23514"),
        ("pending", -1, None, audit_id, "23514"),
        ("leased", 1, None, audit_id, "23514"),
        ("pending", 0, uuid4(), audit_id, "23514"),
        ("pending", 0, None, uuid4(), "23503"),
    ]
    for status, attempts, lease_token, reference, sqlstate in cases:
        with pytest.raises(DBAPIError) as failure:
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO uvse_outbox "
                        "(id,audit_record_id,event_type,resource_type,resource_id,status,attempts,lease_token) "
                        "VALUES (:id,:audit,'identity.created','identity',:resource,:status,:attempts,:token)"
                    ),
                    {
                        "id": uuid4(),
                        "audit": reference,
                        "resource": uuid4(),
                        "status": status,
                        "attempts": attempts,
                        "token": lease_token,
                    },
                )
        assert isinstance(failure.value.orig, Error)
        assert failure.value.orig.sqlstate == sqlstate


@pytest.mark.postgres
def test_journal_reconciliation_migration_refuses_to_discard_findings(
    pg_engine: Engine,
) -> None:
    batch_id = uuid4()
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.reconciliation_finding",
            resource_type="finance_journal_batch",
            resource_id=batch_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceJournalBatch(
                id=batch_id,
                source_type="test.reconciliation_finding_migration",
                source_id=uuid4(),
                fingerprint="c" * 64,
                audit_record_id=audit.id,
            )
        )
        session.flush()
        session.add(
            FinanceReconciliationFinding(
                journal_batch_id=batch_id,
                finding_type="journal_batch_unbalanced",
                expected_minor=250,
                observed_minor=0,
                state="open",
            )
        )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Journal reconciliation finding history"):
            command.downgrade(config, "0074_goal_withdrawal_notice")

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
            "0075_finance_journal_recon"
        )
        assert "journal_batch_id" in {
            column["name"]
            for column in inspect(connection).get_columns("uvse_finance_reconciliation_finding")
        }


@pytest.mark.postgres
def test_provider_statement_migration_refuses_to_discard_imported_evidence(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement_migration",
            resource_type="finance_provider_statement",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceProviderStatementBatch(
                provider_key="mpesa_daraja_stk",
                statement_reference="migration-retention-test",
                source_sha256="a" * 64,
                window_start=datetime(2026, 11, 27, tzinfo=UTC),
                window_end=datetime(2026, 11, 28, tzinfo=UTC),
                imported_audit_id=audit.id,
            )
        )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Provider statement reconciliation evidence"):
            command.downgrade(config, "0075_finance_journal_recon")

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
            "0076_provider_statement_recon"
        )
        assert "uvse_finance_provider_statement_line" in inspect(connection).get_table_names()


@pytest.mark.postgres
def test_empty_provider_statement_migration_downgrades_and_reupgrades(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0075_finance_journal_recon")
        assert "uvse_finance_provider_statement_line" not in inspect(connection).get_table_names()
        command.upgrade(config, "head")
        command.check(config)
    with pg_engine.connect() as connection:
        _assert_migration_head(connection)
        assert "uvse_finance_provider_statement_line" in inspect(connection).get_table_names()
