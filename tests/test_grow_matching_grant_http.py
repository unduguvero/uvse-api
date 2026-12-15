"""An exact sponsor can approve and settle a verified matching grant once."""

from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_matching_evidence import _upload_claim_receipt
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy
from uvse_api.domains.finance.programs.matching_grant_models import (
    GrowMatchingGrantApproval,
    GrowMatchingGrantSettlement,
)
from uvse_api.domains.finance.programs.matching_models import GrowMatchingVerification
from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _publish_ttl(engine: Engine, seconds: int) -> None:
    with Session(engine) as session, session.begin():
        key = "finance.organization.source_approval"
        version = session.execute(
            select(func.max(FinanceApprovalPolicy.version)).where(
                FinanceApprovalPolicy.policy_key == key
            )
        ).scalar_one()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.grant_ttl",
            resource_type="finance_approval_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceApprovalPolicy(
                policy_key=key,
                version=version + 1,
                approval_ttl_seconds=seconds,
                state="published",
                created_at=now,
                published_at=now,
                effective_at=now,
                created_audit_record_id=audit.id,
                published_audit_record_id=audit.id,
            )
        )


@pytest.mark.postgres
@pytest.mark.parametrize("expire_first", [False, True])
def test_matching_grant_uses_funded_sponsor_budget_after_exact_cbo_verification(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, expire_first: bool
) -> None:
    sponsor, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    independent_funder, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    verifier, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    for headers in (sponsor, independent_funder, verifier):
        _add_recent_totp_proof(pg_engine, headers)
    member, member_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-matching-grant-owner@example.test", group_id=setup.group_id
    )
    nonowner, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-matching-grant-nonowner@example.test", group_id=setup.group_id
    )
    with Session(pg_engine) as session, session.begin():
        version_id = session.execute(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        ).scalar_one()
        member_wallet = ensure_personal_wallet(session, identity_id=member_id)
        member_wallet_id = member_wallet.id
        owner_scope = SqlOrganizationAuthority(session).scope(setup.foundation_id)
        assert owner_scope is not None
        wallet = ensure_organization_wallet(session, scope=owner_scope)
        source = ensure_account(
            session,
            code="test:grow:matching:grant:cash",
            name="Synthetic sponsor budget cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.grow.matching.grant_sponsor",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.grow.matching.grant_sponsor",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(source, "debit", 1000),
                JournalLine(wallet.ledger_account_id, "credit", 1000),
            ),
        )
        post_journal(
            session,
            source_type="test.grow.matching.initial_member_balance",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(source, "debit", 75),
                JournalLine(member_wallet.ledger_account_id, "credit", 75),
            ),
        )
        create_hold(
            session,
            wallet_id=member_wallet_id,
            source_type="test.grow.matching.member_hold",
            source_id=uuid4(),
            amount_minor=50,
        )
    admin = f"/api/v1/admin/grow/programs/{program_id}"
    client = f"/api/v1/client/grow/programs/{program_id}"
    version = f"{admin}/versions/{version_id}"
    budget_url = f"{version}/matching-budget"
    budget = setup.client.put(budget_url, headers=sponsor, json={"ceiling_minor": 500})
    assert budget.status_code == 200, budget.text
    now = datetime.now(UTC)
    milestone_path = f"{version}/matching-milestones/supplies"
    milestone = setup.client.put(
        milestone_path,
        headers=sponsor,
        json={
            "code": "supplies",
            "opens_at": (now - timedelta(hours=1)).isoformat(),
            "closes_at": (now + timedelta(days=2)).isoformat(),
            "cap_bps": 5000,
            "maximum_award_minor": 400,
        },
    )
    assert milestone.status_code == 200, milestone.text
    terms = milestone.json()
    catalogue = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrolled = setup.client.post(f"{catalogue}/enroll", headers=_key(member))
    assert enrolled.status_code == 201, enrolled.text
    accepted = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(member),
        json={
            "accepted": True,
            "version_id": str(version_id),
            "terms_sha256": enrolled.json()["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    target_milestone = f"{client}/matching-milestones/{terms['milestone_id']}"
    attachment = _upload_claim_receipt(setup, member, target_milestone)
    claim = setup.client.post(
        f"{target_milestone}/claims",
        headers=_key(member),
        json={
            "terms_sha256": terms["terms_sha256"],
            "expense_minor": 1000,
            **attachment,
        },
    )
    assert claim.status_code == 201, claim.text
    evidence = claim.json()
    case_url = f"{admin}/matching-claims/{evidence['claim_id']}"
    assert setup.client.get(f"{case_url}/evidence", headers=sponsor).status_code == 404
    assert setup.client.get(f"{case_url}/evidence", headers=verifier).status_code == 200
    verified = setup.client.put(
        f"{case_url}/verification",
        headers=verifier,
        json={
            "claim_sha256": evidence["claim_sha256"],
            "decision": "verified",
            "eligible_minor": 900,
            **attachment,
        },
    )
    assert verified.status_code == 200, verified.text
    if not expire_first:
        with Session(pg_engine) as session, session.begin():
            verifier_id = session.get_one(
                GrowMatchingVerification, UUID(evidence["claim_id"])
            ).verified_by
            session.get_one(Identity, verifier_id).status = "suspended"
        assert setup.client.get(f"{case_url}/grant-offer", headers=sponsor).status_code == 409
        with Session(pg_engine) as session, session.begin():
            session.get_one(Identity, verifier_id).status = "active"
    offer = setup.client.get(f"{case_url}/grant-offer", headers=sponsor)
    assert offer.status_code == 200, offer.text
    assert offer.json()["available_budget_minor"] == "0"
    assert offer.json()["maximum_match_minor"] == "400"
    approval = {
        "claim_sha256": evidence["claim_sha256"],
        "verification_audit_id": offer.json()["verification_audit_id"],
        "amount_minor": 400,
    }
    assert (
        setup.client.put(f"{case_url}/grant-approval", headers=verifier, json=approval).status_code
        == 403
    )
    assert (
        setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=approval).status_code
        == 409
    )

    funding = setup.client.post(
        f"{budget_url}/funding",
        headers=_key(sponsor),
        json={"terms_sha256": budget.json()["terms_sha256"], "amount_minor": 500},
    )
    assert funding.status_code == 201, funding.text
    intent = funding.json()
    funded = setup.client.put(
        f"{budget_url}/funding/{intent['intent_id']}/decision",
        headers=independent_funder,
        json={"request_sha256": intent["request_sha256"], "decision": "approved"},
    )
    assert funded.status_code == 200 and funded.json()["state"] == "funded", funded.text
    if expire_first:
        _publish_ttl(pg_engine, 20)
    accepted = setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=approval)
    assert accepted.status_code == 200, accepted.text
    authority = accepted.json()
    assert authority["state"] == "approved"
    assert (
        setup.client.get(f"{case_url}/grant-offer", headers=sponsor).json()[
            "available_budget_minor"
        ]
        == "100"
    )
    settle_url = f"{case_url}/grant-settlement"
    if expire_first:
        original = authority
        renewal = {**approval, "renew_expired_approval_sha256": original["approval_sha256"]}
        premature_renewal = setup.client.put(
            f"{case_url}/grant-approval", headers=sponsor, json=renewal
        )
        assert premature_renewal.status_code == 409, premature_renewal.text
        expiry = datetime.fromisoformat(original["expires_at"])
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "SELECT pg_sleep(greatest(0, extract(epoch FROM (:expiry - clock_timestamp()))))"
                ),
                {"expiry": expiry},
            )
        expired = setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=approval)
        assert expired.json() == {**original, "state": "expired"}
        open_offer = setup.client.get(f"{case_url}/grant-offer", headers=sponsor).json()
        assert open_offer["available_budget_minor"] == "500"
        assert open_offer["renewable_approval_sha256"] == original["approval_sha256"]
        assert (
            setup.client.post(
                settle_url, headers=sponsor, json={"approval_sha256": original["approval_sha256"]}
            ).status_code
            == 409
        )
        _publish_ttl(pg_engine, 259200)
        renewed = setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=renewal)
        assert renewed.status_code == 200, renewed.text
        authority = renewed.json()
        assert authority["approval_sha256"] != original["approval_sha256"]
        assert (
            setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=renewal).json()
            == authority
        )
        assert (
            setup.client.put(f"{case_url}/grant-approval", headers=sponsor, json=approval).json()
            == expired.json()
        )
        assert (
            setup.client.get(f"{case_url}/grant-offer", headers=sponsor).json()[
                "available_budget_minor"
            ]
            == "100"
        )
    settle = {"approval_sha256": authority["approval_sha256"]}
    assert setup.client.post(settle_url, headers=independent_funder, json=settle).status_code == 409
    assert setup.client.post(settle_url, headers=verifier, json=settle).status_code == 403
    settings_without_private_storage = application.get_settings().model_copy(
        update={"private_asset_encryption_key": None}
    )
    if not expire_first:
        with monkeypatch.context() as scope:
            scope.setattr(application, "get_settings", lambda: settings_without_private_storage)
            held = setup.client.post(settle_url, headers=sponsor, json=settle)
        assert held.status_code == 503, held.text
        assert held.json()["error"]["code"] == "private_storage_configuration_required"
        with Session(pg_engine) as session:
            assert (
                session.scalar(select(func.count()).select_from(GrowMatchingGrantSettlement)) == 0
            )
            assert session.get_one(FinanceWalletBalance, member_wallet_id).posted_minor == 75
    posted = setup.client.post(settle_url, headers=sponsor, json=settle)
    assert posted.status_code == 200, posted.text
    receipt = posted.json()
    assert receipt["state"] == "posted"
    assert receipt["amount_minor"] == "400"
    assert setup.client.post(settle_url, headers=sponsor, json=settle).json() == receipt
    if not expire_first:
        with monkeypatch.context() as scope:
            scope.setattr(application, "get_settings", lambda: settings_without_private_storage)
            assert setup.client.post(settle_url, headers=sponsor, json=settle).json() == receipt
    owner_receipt = f"{client}/matching-claims/{evidence['claim_id']}/grant"
    assert setup.client.get(owner_receipt, headers=member).json() == receipt
    assert setup.client.get(owner_receipt, headers=nonowner).status_code == 404
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(GrowMatchingGrantApproval)) == (
            2 if expire_first else 1
        )
        assert session.scalar(select(func.count()).select_from(GrowMatchingGrantSettlement)) == 1
        balance = session.get_one(FinanceWalletBalance, member_wallet_id)
        assert balance.posted_minor == 475
        assert balance.held_minor == 50
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(
                    OutboxEvent.resource_id == UUID(evidence["claim_id"]),
                    OutboxEvent.event_type == "finance.grow.matching.grant_paid",
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalEntry)
                .where(FinanceJournalEntry.journal_batch_id == UUID(receipt["journal_batch_id"]))
            )
            == 2
        )
    with pytest.raises(
        DBAPIError, match="Grow matching grant journal requires its exact debit and credit"
    ):
        with pg_engine.begin() as connection:
            connection.execute(
                text("""
                INSERT INTO uvse_finance_journal_entry
                    (id, journal_batch_id, line_number, account_id, direction, amount_minor, currency)
                SELECT gen_random_uuid(), journal_batch_id, line_number + 2, account_id, direction, amount_minor, currency
                FROM uvse_finance_journal_entry WHERE journal_batch_id = :journal
            """),
                {"journal": UUID(receipt["journal_batch_id"])},
            )
