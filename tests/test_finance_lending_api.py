"""CBO Admins can prepare scoped loan policy drafts but cannot enable them."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application as application_workflow
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.lending.models import (
    FinanceLoan,
    FinanceLoanApplication,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.finance.policies.debit_limits import lock_member_wallet_for_movement
from uvse_api.domains.finance.savings.personal import move_personal_savings
from uvse_api.domains.finance.share_capital.service import purchase_share_capital
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


def _add_recent_totp_proof(pg_engine: Engine, headers: dict[str, str]) -> None:
    token = headers["Authorization"].partition(" ")[2]
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        factor = MfaFactor(
            user_id=identity_session.user_id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="encrypted-test-secret",
            created_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=1),
            verified_at=now,
            last_counter=1,
            revision=1,
        )
        session.add(factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=identity_session.id,
                user_id=identity_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=identity_session.security_version,
                audience=identity_session.audience,
                method="totp",
                verified_at=now,
            )
        )


def _add_synthetic_enabled_product(pg_engine: Engine, setup: Setup) -> None:
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.loan.synthetic_policy.enabled_for_test",
            resource_type="finance_loan_product_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceLoanProductPolicy(
                cbo_organization_id=setup.cbo_id,
                cbo_organization_kind="cbo",
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                foundation_organization_id=setup.foundation_id,
                foundation_organization_kind="foundation",
                product_code="synthetic.member.loan",
                rationale="Synthetic test-only terms; never a production product.",
                version=1,
                state="published",
                interest_enabled=False,
                interest_rate_basis_points=None,
                tenor_days=30,
                repayment_frequency="synthetic-monthly",
                product_limit_minor=100_000,
                affordability_policy_reference="synthetic-affordability",
                collateral_policy_reference="synthetic-collateral",
                penalty_policy_reference="synthetic-penalty",
                grace_period_days=0,
                approval_policy_reference="synthetic-approval",
                provider_custody_approval_reference="synthetic-custody",
                compliance_approval_reference="synthetic-compliance",
                operational_readiness_reference="synthetic-operations",
                governance_approval_reference="synthetic-governance",
                terms_digest="d" * 64,
                is_enabled=True,
                created_audit_record_id=audit.id,
                published_audit_record_id=audit.id,
                published_at=now,
            )
        )


@pytest.mark.postgres
def test_cbo_admin_creates_only_disabled_loan_policy_drafts(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    collection = f"/api/v1/admin/finance/cbos/{setup.cbo_id}/loan-product-policies"
    create_url = f"{collection}/drafts"
    body = {
        "expected_version": 0,
        "product_code": "member.loan",
        "rationale": "Synthetic test-only proposal; no live lending terms are approved.",
    }
    attempted_activation = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "four_x_approved": True, "is_enabled": True},
    )
    assert attempted_activation.status_code == 422

    no_mfa = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert no_mfa.status_code == 403
    assert no_mfa.json()["error"]["code"] == "mfa_recent_proof_required"

    _add_recent_totp_proof(pg_engine, admin)
    idempotency_key = token_urlsafe(24)
    created = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": idempotency_key},
        json=body,
    )
    assert created.status_code == 201, created.text
    draft = created.json()
    assert draft["state"] == "draft"
    assert draft["is_enabled"] is False
    assert draft["collateral_multiple"] == 3
    assert draft["four_x_approved"] is False
    assert "interest_activation" in draft["readiness_gaps"]
    assert draft["product_code"] == "member.loan"

    replay = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": idempotency_key},
        json=body,
    )
    assert replay.status_code == 201
    assert replay.json() == draft

    four_x = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            **body,
            "product_code": "member.loan.4x",
            "collateral_multiple": 4,
        },
    )
    assert four_x.status_code == 201, four_x.text
    assert four_x.json()["collateral_multiple"] == 4
    assert four_x.json()["four_x_approved"] is False
    assert four_x.json()["is_enabled"] is False
    assert "collateral_multiple_approval" in four_x.json()["readiness_gaps"]

    stale = setup.client.post(
        create_url,
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "expected_version": 0},
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "finance_loan_policy_revision_conflict"

    history = setup.client.get(collection, headers=admin)
    assert history.status_code == 200, history.text
    assert len(history.json()["items"]) == 2

    member, _ = kyc_reviewer(
        pg_engine,
        role="member",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    available = setup.client.get("/api/v1/client/finance/loan-products", headers=member)
    assert available.status_code == 200, available.text
    assert available.json() == {"cbo_organization_id": str(setup.cbo_id), "items": []}

    branch_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    denied = setup.client.get(collection, headers=branch_admin)
    assert denied.status_code == 403

    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceLoanProductPolicy)
                .where(
                    FinanceLoanProductPolicy.cbo_organization_id == setup.cbo_id,
                    FinanceLoanProductPolicy.is_enabled.is_(True),
                )
            )
            == 0
        )


@pytest.mark.postgres
def test_member_loan_application_draft_is_scoped_idempotent_and_nonbinding(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    member, _ = kyc_reviewer(
        pg_engine,
        role="member",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    _add_synthetic_enabled_product(pg_engine, setup)

    catalogue = setup.client.get("/api/v1/client/finance/loan-products", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    assert [item["product_code"] for item in catalogue.json()["items"]] == ["synthetic.member.loan"]

    create_url = "/api/v1/client/finance/loan-applications/drafts"
    body = {
        "product_code": "synthetic.member.loan",
        "requested_principal_minor": 50_000,
    }
    no_mfa = setup.client.post(
        create_url,
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert no_mfa.status_code == 403
    assert no_mfa.json()["error"]["code"] == "mfa_recent_proof_required"

    _add_recent_totp_proof(pg_engine, member)
    idempotency_key = token_urlsafe(24)
    created = setup.client.post(
        create_url,
        headers={**member, "Idempotency-Key": idempotency_key},
        json=body,
    )
    assert created.status_code == 201, created.text
    draft = created.json()
    assert draft["state"] == "draft"
    assert draft["cbo_organization_id"] == str(setup.cbo_id)
    assert draft["product_policy_version"] == 1
    assert draft["requested_principal_minor"] == "50000"
    assert draft["terms_digest"] == "d" * 64

    replay = setup.client.post(
        create_url,
        headers={**member, "Idempotency-Key": idempotency_key},
        json=body,
    )
    assert replay.status_code == 201
    assert replay.json() == draft
    conflict = setup.client.post(
        create_url,
        headers={**member, "Idempotency-Key": idempotency_key},
        json={**body, "requested_principal_minor": 40_000},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"

    history = setup.client.get("/api/v1/client/finance/loan-applications", headers=member)
    assert history.status_code == 200, history.text
    assert history.json()["items"] == [draft]
    other_member, _ = kyc_reviewer(
        pg_engine,
        role="member",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    other_history = setup.client.get(
        "/api/v1/client/finance/loan-applications",
        headers=other_member,
    )
    assert other_history.status_code == 200, other_history.text
    assert other_history.json()["items"] == []

    context = setup.client.get("/api/v1/auth/session?audience=client", headers=other_member)
    assert context.status_code == 200, context.text
    recipient = context.json()
    offer_route = (
        f"/api/v1/client/finance/loan-applications/{draft['application_id']}/guarantee-offers"
    )
    received_route = "/api/v1/client/finance/loan-guarantee-offers"
    offer_body = {
        "guarantor_identity_id": recipient["user_id"],
        "guarantor_membership_id": recipient["membership_id"],
        "maximum_liability_minor": 20_000,
    }
    offer_headers = {**member, "Idempotency-Key": token_urlsafe(24)}
    offered = setup.client.post(offer_route, headers=offer_headers, json=offer_body)
    assert offered.status_code == 201, offered.text
    invitation = offered.json()
    assert invitation["maximum_liability_minor"] == "20000"
    assert invitation["status"] == "offered" and invitation["terms_digest"] == "d" * 64
    assert "reserves no assets" in invitation["risk_disclosure"]
    offer_replay = setup.client.post(offer_route, headers=offer_headers, json=offer_body)
    assert offer_replay.status_code == 201 and offer_replay.json() == invitation
    received = setup.client.get(received_route, headers=other_member)
    assert received.status_code == 200 and received.json()["items"] == [invitation]
    assert setup.client.get(received_route, headers=member).json()["items"] == []
    decision_route = f"{received_route}/{invitation['offer_id']}/decision"
    disclosed = setup.client.get(decision_route, headers=other_member)
    assert disclosed.json()["terms"] == {
        "terms_digest": "d" * 64,
        "loan_principal_minor": "50000",
        "interest_enabled": False,
        "interest_rate_basis_points": None,
        "tenor_days": 30,
        "repayment_frequency": "synthetic-monthly",
    }
    decision_body = {"decision": "accepted", "disclosure_digest": invitation["disclosure_digest"]}
    missing_step_up = setup.client.post(
        decision_route,
        headers={**other_member, "Idempotency-Key": token_urlsafe(24)},
        json=decision_body,
    )
    assert missing_step_up.status_code == 403
    assert missing_step_up.json()["error"]["code"] == "mfa_recent_proof_required"

    _add_recent_totp_proof(pg_engine, other_member)
    decision_headers = {**other_member, "Idempotency-Key": token_urlsafe(24)}
    responded = setup.client.post(decision_route, headers=decision_headers, json=decision_body)
    assert responded.status_code == 201, responded.text
    assert responded.json()["decision"] == "accepted"
    assert (
        setup.client.post(decision_route, headers=decision_headers, json=decision_body).json()
        == responded.json()
    )
    assert (
        setup.client.get(decision_route, headers=other_member).json()["decision"]
        == responded.json()
    )
    assert setup.client.get(decision_route, headers=member).status_code == 404

    withdrawal_route = f"{received_route}/{invitation['offer_id']}/withdrawal"
    available = setup.client.get(withdrawal_route, headers=other_member)
    assert available.json() == {"can_withdraw": True, "withdrawal": None}
    assert setup.client.get(withdrawal_route, headers=member).status_code == 404
    denied_withdrawal = setup.client.post(
        withdrawal_route, headers={**member, "Idempotency-Key": token_urlsafe(24)}
    )
    assert denied_withdrawal.status_code == 404
    withdraw_headers = {**other_member, "Idempotency-Key": token_urlsafe(24)}
    withdrawn = setup.client.post(withdrawal_route, headers=withdraw_headers)
    assert withdrawn.status_code == 201, withdrawn.text
    assert withdrawn.json()["offer_id"] == invitation["offer_id"]
    assert setup.client.post(withdrawal_route, headers=withdraw_headers).json() == withdrawn.json()
    assert setup.client.get(withdrawal_route, headers=other_member).json() == {
        "can_withdraw": False,
        "withdrawal": withdrawn.json(),
    }
    assert (
        setup.client.get(decision_route, headers=other_member).json()["decision"]
        == responded.json()
    )

    nonowner = setup.client.post(
        offer_route,
        headers={**other_member, "Idempotency-Key": token_urlsafe(24)},
        json=offer_body,
    )
    assert nonowner.status_code == 404

    with Session(pg_engine) as session, session.begin():
        application = session.scalar(
            select(FinanceLoanApplication).where(
                FinanceLoanApplication.id == draft["application_id"]
            )
        )
        assert application is not None
        application.state = "approved"
        session.flush()
        session.add(
            FinanceLoan(
                loan_application_id=application.id,
                borrower_identity_id=application.borrower_identity_id,
                membership_id=application.membership_id,
                cbo_organization_id=application.cbo_organization_id,
                branch_organization_id=application.branch_organization_id,
                foundation_organization_id=application.foundation_organization_id,
                loan_product_policy_id=application.loan_product_policy_id,
                product_policy_version=application.product_policy_version,
                terms_digest=application.terms_digest,
                principal_minor=application.requested_principal_minor,
                currency="KES",
                state="approved",
                created_audit_record_id=application.created_audit_record_id,
            )
        )

    active_loan_denied = setup.client.post(
        create_url,
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert active_loan_denied.status_code == 409
    assert active_loan_denied.json()["error"]["code"] == "finance_loan_active_loan_exists"

    invalidated_offer = setup.client.get(received_route, headers=other_member)
    assert invalidated_offer.json()["items"][0]["status"] == "unavailable"

    with monkeypatch.context() as override:
        production = application_workflow.get_settings().model_copy(
            update={"environment": "production"}
        )
        override.setattr(application_workflow, "get_settings", lambda: production)
        fenced = setup.client.get(received_route, headers=other_member)
        assert fenced.status_code == 503
        assert fenced.json()["error"]["code"] == "finance_loan_guarantee_sandbox_unavailable"

    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceLoanApplication)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceLoan)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0


@pytest.mark.postgres
def test_borrower_collateral_preview_uses_reconciled_branch_shares(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    borrower, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    other, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    _add_synthetic_enabled_product(pg_engine, setup)
    _add_recent_totp_proof(pg_engine, borrower)
    created = setup.client.post(
        "/api/v1/client/finance/loan-applications/drafts",
        headers={**borrower, "Idempotency-Key": token_urlsafe(24)},
        json={"product_code": "synthetic.member.loan", "requested_principal_minor": 90_000},
    )
    assert created.status_code == 201, created.text
    application_id = created.json()["application_id"]
    route = f"/api/v1/client/finance/loan-applications/{application_id}/collateral-preview"

    empty = setup.client.get(route, headers=borrower)
    assert empty.status_code == 200, empty.text
    assert empty.json()["share_collateral_estimate_minor"] == "0"

    with Session(pg_engine) as session, session.begin():
        application = session.get(FinanceLoanApplication, UUID(application_id))
        assert application is not None
        borrower_id = application.borrower_identity_id
        membership_id = application.membership_id
        _fund_synthetic_personal_wallet(session, identity_id=borrower_id, amount_minor=150_000)

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        membership = SqlOrganizationAuthority(session).membership(
            membership_id, borrower_id, now=now, lock=True
        )
        assert membership is not None
        wallet = lock_member_wallet_for_movement(session, borrower_id)
        purchase_share_capital(
            session,
            membership=membership,
            branch_organization_id=setup.branch_id,
            source_wallet_id=wallet.id,
            units=2,
            environment="test",
            actor_identity_id=borrower_id,
            request_id=uuid4(),
        )
        move_personal_savings(
            session,
            membership=membership,
            wallet=wallet,
            amount_minor=20_000,
            movement="funding",
            environment="test",
            request_id=uuid4(),
        )
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    preview = setup.client.get(route, headers=borrower)
    assert preview.status_code == 200, preview.text
    assert preview.headers["cache-control"] == "no-store"
    assert preview.json() == {
        "application_id": application_id,
        "currency": "KES",
        "share_capital_minor": "100000",
        "whole_share_units": 2,
        "residual_minor": "0",
        "share_factor_basis_points": 5_000,
        "share_collateral_estimate_minor": "50000",
        "savings_principal_estimate_minor": "20000",
    }
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceLoan)) == 0
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )

    assert setup.client.get(route, headers=other).status_code == 404
    with monkeypatch.context() as override:
        production = application_workflow.get_settings().model_copy(
            update={"environment": "production"}
        )
        override.setattr(application_workflow, "get_settings", lambda: production)
        fenced = setup.client.get(route, headers=borrower)
        assert fenced.status_code == 503
        assert fenced.json()["error"]["code"] == "finance_loan_collateral_sandbox_unavailable"

    with Session(pg_engine) as session, session.begin():
        cash_account = ensure_account(
            session,
            code="finance:test:collateral:cash",
            name="Synthetic collateral test cash",
            account_type="asset",
            normal_side="debit",
        )
        share_account = ensure_account(
            session,
            code=f"finance:mgr:share:{setup.branch_id}:{borrower_id}",
            name="MGR member attributed Branch share capital",
            account_type="liability",
            normal_side="credit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.unmatched_share_credit",
            resource_type="finance_loan_application",
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.collateral.unmatched_share_credit",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash_account, "debit", 250),
                JournalLine(share_account, "credit", 250),
            ),
        )

    unreconciled = setup.client.get(route, headers=borrower)
    assert unreconciled.status_code == 409
    assert unreconciled.json()["error"]["code"] == "finance_share_capital_reconciliation_required"


@pytest.mark.postgres
def test_group_member_loan_application_uses_cbo_product_ancestry(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    member, _ = kyc_reviewer(
        pg_engine,
        role="member",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    token = member["Authorization"].partition(" ")[2]
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert identity_session is not None and identity_session.membership_id is not None
        membership = session.get(Membership, identity_session.membership_id)
        assert membership is not None
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id

    _add_synthetic_enabled_product(pg_engine, setup)
    _add_recent_totp_proof(pg_engine, member)
    created = setup.client.post(
        "/api/v1/client/finance/loan-applications/drafts",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={
            "product_code": "synthetic.member.loan",
            "requested_principal_minor": 50_000,
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["cbo_organization_id"] == str(setup.cbo_id)
