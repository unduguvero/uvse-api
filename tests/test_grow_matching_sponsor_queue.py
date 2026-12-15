"""Sponsor Grow discovery stays exact-scope, private and read-only."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_matching_evidence import _key, _matching_request
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
from uvse_api.domains.finance.programs.matching_models import GrowMatchingVerification


@pytest.mark.postgres
def test_sponsor_discovers_only_custodied_claims_and_own_published_programs(
    setup: Setup, pg_engine: Engine
) -> None:
    case = _matching_request(setup, pg_engine)
    submitted = setup.client.post(case.submission, headers=_key(case.member), json=case.request)
    assert submitted.status_code == 201, submitted.text
    claim = submitted.json()
    claim_id = UUID(claim["claim_id"])
    admin_claim = f"/api/v1/admin/grow/programs/{case.program_id}/matching-claims/{claim_id}"

    evidence_read = setup.client.get(f"{admin_claim}/evidence", headers=case.reviewer)
    assert evidence_read.status_code == 200, evidence_read.text
    verified = setup.client.put(
        f"{admin_claim}/verification",
        headers=case.reviewer,
        json={
            "claim_sha256": claim["claim_sha256"],
            "decision": "verified",
            "eligible_minor": 850,
            "evidence_id": case.request["evidence_id"],
            "evidence_sha256": case.request["evidence_sha256"],
        },
    )
    assert verified.status_code == 200, verified.text

    programs = setup.client.get("/api/v1/admin/grow/matching-grant-programs", headers=case.sponsor)
    assert programs.status_code == 200, programs.text
    assert programs.headers["cache-control"] == "no-store"
    program_items = programs.json()["items"]
    matching_program = next(
        item for item in program_items if item["program_id"] == str(case.program_id)
    )
    assert matching_program["published_version_id"] == str(case.version_id)
    assert matching_program["budget_state"] == "not_configured"
    assert matching_program["available_budget_minor"] is None

    claims = setup.client.get(
        f"/api/v1/admin/grow/programs/{case.program_id}/matching-grant-claims",
        headers=case.sponsor,
    )
    assert claims.status_code == 200, claims.text
    assert claims.headers["cache-control"] == "no-store"
    items = claims.json()["items"]
    assert len(items) == 1
    item = items[0]
    with Session(pg_engine) as session:
        verification = session.get_one(GrowMatchingVerification, claim_id)
    assert item["claim_id"] == str(claim_id)
    assert item["claim_sha256"] == claim["claim_sha256"]
    assert item["verification_audit_id"] == str(verification.audit_id)
    assert item["eligible_minor"] == "850"
    assert item["maximum_match_minor"] == "400"
    assert item["budget_state"] == "not_configured"
    assert item["available_budget_minor"] is None
    assert item["grant_state"] == "ready"
    assert item["settlement_ready"] is False
    assert item["approval_sha256"] is None
    rendered = str(item)
    evidence_id = str(case.request["evidence_id"])
    evidence_sha256 = str(case.request["evidence_sha256"])
    assert "member_id" not in rendered
    assert "evidence_id" not in rendered
    assert "evidence_sha256" not in rendered
    assert evidence_id not in rendered
    assert evidence_sha256 not in rendered

    budget = setup.client.put(
        f"/api/v1/admin/grow/programs/{case.program_id}/versions/{case.version_id}/matching-budget",
        headers=case.sponsor,
        json={"ceiling_minor": 500},
    )
    assert budget.status_code == 200, budget.text
    with Session(pg_engine) as session:
        entries_before = session.scalar(select(func.count()).select_from(FinanceJournalEntry))
    unfunded = setup.client.get(
        f"/api/v1/admin/grow/programs/{case.program_id}/matching-grant-claims",
        headers=case.sponsor,
    )
    assert unfunded.status_code == 200, unfunded.text
    unfunded_item = unfunded.json()["items"][0]
    assert unfunded_item["budget_state"] == "unfunded"
    assert unfunded_item["available_budget_minor"] == "0"
    assert unfunded_item["settlement_ready"] is False
    with Session(pg_engine) as session:
        entries_after = session.scalar(select(func.count()).select_from(FinanceJournalEntry))
    assert entries_after == entries_before

    other_scope, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, other_scope)
    denied = setup.client.get(
        f"/api/v1/admin/grow/programs/{case.program_id}/matching-grant-claims",
        headers=other_scope,
    )
    assert denied.status_code == 404


@pytest.mark.postgres
def test_sponsor_program_discovery_is_limited_to_selected_exact_organization(
    setup: Setup, pg_engine: Engine
) -> None:
    sponsor, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    _add_recent_totp_proof(pg_engine, sponsor)
    branch_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, branch_admin)
    now = datetime.now(UTC)
    branch_program = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers=_key(branch_admin),
        json={
            "title": "Branch Grow Cohort",
            "objective": "Support local business milestones.",
            "sponsor": "Branch Grow team",
            "scope_organization_id": str(setup.branch_id),
            "eligibility": "Active members of this Branch community.",
            "eligibility_rules": None,
            "capacity": None,
            "enrollment_mode": "open",
            "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
            "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
            "schedule": "Monthly cohort sessions.",
            "budget_minor": None,
            "benefits": "Business mentoring.",
            "terms": "Participation terms v1.",
            "recurring_contribution": None,
        },
    )
    assert branch_program.status_code == 201, branch_program.text
    program_id = branch_program.json()["program_id"]
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers=_key(branch_admin),
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    programs = setup.client.get("/api/v1/admin/grow/matching-grant-programs", headers=branch_admin)
    assert programs.status_code == 200, programs.text
    assert [item["program_id"] for item in programs.json()["items"]] == [program_id]
