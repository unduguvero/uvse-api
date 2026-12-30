"""Settle the exact issued par amount from dedicated issuer-funded custody."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from capital_case_evidence_helpers import evidence_path, inspect_source, upload_source
from conftest import migrate, migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_share_capital_redemption_quotes import (
    RedemptionFixture,
    _approve,
    _confirm,
    _quote_body,
    _restrict_redemption_holder,
)
from test_share_capital_redemption_quotes import (
    branch_issued_redemption_lot as branch_issued_redemption_lot,
)
from test_share_capital_redemption_quotes import issued_redemption_lot as issued_redemption_lot
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import (
    finance_share_capital_redemption,
    finance_share_capital_redemption_funding,
)
from uvse_api.api.journeys.finance_share_capital_redemption_expiry import (
    expire_share_capital_redemption_funding,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceDebitLimitPolicy
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    CAPITAL_REDEMPTION_FUNDING_HOLD,
    CAPITAL_REDEMPTION_RESERVE_PREFIX,
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionFundingVote,
    FinanceCapitalRedemptionPosting,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionDecision,
    FinanceShareCapitalRedemptionQuote,
)
from uvse_api.domains.finance.share_capital.service import (
    read_member_share_capital_history,
    read_share_capital_aggregate,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

_CLIENT = "/api/v1/client/finance/share-capital/redemptions"
pytestmark = pytest.mark.postgres


@dataclass(frozen=True, slots=True)
class FundingCase:
    quote_id: UUID
    quote_sha: str
    path: str
    treasury_id: UUID
    funder: dict[str, str]
    request: dict[str, object]
    other_hold_id: UUID
    evidence_url: str

    def inspect_evidence(self, setup: Setup, reviewer: dict[str, str]) -> None:
        inspect_source(
            setup, self.evidence_url, reviewer, str(self.request["funding_evidence_sha256"])
        )


def _funding_case(
    setup: Setup,
    engine: Engine,
    recovery: RecoveryFixture,
    redemption: RedemptionFixture,
    *,
    short_ttl: bool,
) -> FundingCase:
    holder = recovery.actor[0]
    branch_issuer = redemption.funder_id == redemption.custody_id
    funder, _ = kyc_reviewer(
        engine,
        role="branch_admin" if branch_issuer else "foundation_admin",
        organization_id=redemption.funder_id,
        kind="branch" if branch_issuer else "foundation",
    )
    _add_recent_totp_proof(engine, funder)
    with Session(engine) as session, session.begin():
        issuer_scope = SqlOrganizationAuthority(session).scope(redemption.funder_id)
        assert issuer_scope is not None
        issuer = ensure_organization_wallet(session, scope=issuer_scope)
        issuer_id = issuer.id
        cash = ensure_account(
            session,
            code="test:capital:redemption:issuer:funds",
            name="Synthetic issuer treasury cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="test.capital.redemption.issuer_seeded",
            resource_type="finance_wallet",
            resource_id=issuer.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.capital.redemption.issuer_seeded",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 200_000),
                JournalLine(issuer.ledger_account_id, "credit", 200_000),
            ),
        )
        other_hold = create_hold(
            session,
            wallet_id=issuer_id,
            source_type="test.capital.redemption.unrelated",
            source_id=uuid4(),
            amount_minor=10_000,
        ).id
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        version = session.scalar(
            select(func.max(FinanceApprovalPolicy.version)).where(
                FinanceApprovalPolicy.policy_key == "finance.organization.source_approval"
            )
        )
        policy = append_audit(
            session,
            actor_type="system",
            action="test.capital.redemption.finance_policy_published",
            resource_type="finance_approval_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceApprovalPolicy(
                policy_key="finance.organization.source_approval",
                version=(version or 0) + 1,
                approval_ttl_seconds=8 if short_ttl else 259_200,
                state="published",
                created_at=now,
                published_at=now,
                effective_at=now,
                created_audit_record_id=policy.id,
                published_audit_record_id=policy.id,
            )
        )
        cap = append_audit(
            session,
            actor_type="system",
            action="test.capital.redemption.debit_limits_published",
            resource_type="finance_debit_limit_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=100_000,
                member_daily_minor=100_000,
                member_monthly_minor=100_000,
                organization_transaction_minor=100_000,
                organization_daily_minor=100_000,
                organization_monthly_minor=100_000,
                created_audit_id=cap.id,
                published_audit_id=cap.id,
                created_at=now,
                published_at=now,
            )
        )
    booked = setup.client.post(
        _CLIENT, headers=_key(holder), json=_quote_body(redemption.custody_id, 2)
    )
    assert booked.status_code == 201, booked.text
    quote_id, digest = UUID(booked.json()["quote_id"]), booked.json()["quote_sha256"]
    target = f"{redemption.admin}/{quote_id}"
    accepted = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=_key(holder), json=_confirm(digest)
    )
    assert accepted.status_code == 200, accepted.text
    for side, actor in (("branch", redemption.branch), ("foundation", redemption.foundation)):
        decision = setup.client.post(
            f"{target}/review/{side}", headers=_key(actor), json=_approve(digest)
        )
        assert decision.status_code == 200, decision.text
    evidence_url, document = upload_source(
        setup, funder, redemption.custody_id, redemption.policy_id, quote_id, "redemption_funding"
    )
    return FundingCase(
        quote_id,
        digest,
        f"{target}/funding",
        issuer_id,
        funder,
        {
            "quote_sha256": digest,
            "funding_evidence_id": document["evidence_id"],
            "funding_evidence_sha256": document["evidence_sha256"],
            "reserve_floor_minor": "80000",
        },
        other_hold,
        evidence_url,
    )


@pytest.mark.parametrize("restrict_holder", (False, True), ids=("eligible", "restricted"))
def test_par_redemption_posts_exact_dedicated_budget_and_retirement_once(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    monkeypatch: pytest.MonkeyPatch,
    restrict_holder: bool,
) -> None:
    fixture = issued_redemption_lot
    clocks: list[datetime] = []
    evaluate = finance_share_capital_redemption._holder_eligibility

    def observe(*args):
        selection = evaluate(*args)
        clocks.append(selection.evaluated_at)
        return selection

    monkeypatch.setattr(finance_share_capital_redemption, "_holder_eligibility", observe)
    case = _funding_case(setup, pg_engine, recovery_case, fixture, short_ttl=False)
    with Session(pg_engine) as session:
        holder_membership = session.get_one(Membership, recovery_case.actor[2])
        assert holder_membership.group_id == setup.group_id
        decision = session.get_one(
            FinanceShareCapitalRedemptionDecision, (case.quote_id, "foundation")
        )
        assert len(clocks) == 2 and decision.decided_at == clocks[-1]
        approval_at = decision.decided_at
    if restrict_holder:
        boundary = _restrict_redemption_holder(setup, pg_engine)
        assert approval_at < boundary
        eligibility = setup.client.get(
            "/api/v1/client/finance/eligibility", headers=recovery_case.actor[0]
        )
        assert eligibility.status_code == 200 and eligibility.json()["restricted"], eligibility.text
    extra_url, extra = upload_source(
        setup,
        case.funder,
        fixture.custody_id,
        fixture.policy_id,
        case.quote_id,
        "redemption_funding",
        media_type="application/pdf",
    )
    with Session(pg_engine) as session:
        initial_journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        member_before = session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
    forbidden = setup.client.post(case.path, headers=_key(fixture.branch), json=case.request)
    assert forbidden.status_code == 404, forbidden.text
    unsupported = setup.client.post(
        case.path,
        headers=_key(case.funder),
        json=case.request | {"funding_evidence_id": str(uuid4())},
    )
    assert unsupported.status_code == 409, unsupported.text
    assert unsupported.json()["error"]["code"] == "capital_case_evidence_unavailable"
    excess = setup.client.post(
        case.path,
        headers=_key(case.funder),
        json=case.request | {"reserve_floor_minor": "100000"},
    )
    assert (
        excess.status_code == 409
        and excess.json()["error"]["code"]
        == "capital_redemption_issuer_unencumbered_funds_required"
    )
    prepared = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
    assert prepared.status_code == 201, prepared.text
    reserve = prepared.json()
    assert reserve["state"] == "awaiting_branch"
    assert reserve["funding_evidence_id"] == case.request["funding_evidence_id"]
    assert reserve["funding_evidence_sha256"] == case.request["funding_evidence_sha256"]
    summary_reader, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=fixture.custody_id, kind="branch"
    )
    summary = setup.client.get(case.path, headers=summary_reader)
    assert summary.status_code == 200, summary.text
    private_fields = {"funding_evidence_id", "funding_evidence_sha256"}
    assert summary.json() == {
        key: value for key, value in reserve.items() if key not in private_fields
    }
    for value in (
        reserve["funding_evidence_id"],
        reserve["funding_evidence_sha256"],
        extra["evidence_id"],
        extra["evidence_sha256"],
    ):
        assert value not in summary.text
    catalogue_path = evidence_path(fixture.custody_id, case.quote_id, "redemption_funding")
    terms = {"issuer_terms_id": str(fixture.policy_id)}
    unproved = setup.client.get(catalogue_path, headers=summary_reader, params=terms)
    assert unproved.status_code == 403, unproved.text
    assert unproved.json()["error"]["code"] == "mfa_recent_proof_required"
    catalogue = setup.client.get(catalogue_path, headers=fixture.branch, params=terms)
    assert catalogue.status_code == 200, catalogue.text
    assert catalogue.headers["cache-control"] == "no-store"
    items = catalogue.json()["items"]
    assert catalogue.json()["next_after"] is None and len(items) == 1
    assert items[0]["evidence_id"] == reserve["funding_evidence_id"]
    assert items[0]["evidence_sha256"] == reserve["funding_evidence_sha256"]
    assert setup.client.get(extra_url, headers=fixture.branch).status_code == 404
    with Session(pg_engine) as session, session.begin():
        position = session.get_one(FinanceWalletBalance, case.treasury_id)
        assert (position.posted_minor, position.held_minor) == (200_000, 110_000)
        issuer = session.get_one(FinanceWallet, case.treasury_id)
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(session, source=issuer, total_debit_minor=1, environment="test")
    exact = {"request_sha256": reserve["request_sha256"]}
    confirmation = exact | {"decision": "approved", "confirm_reserves_and_obligations": True}
    branch_key = _key(fixture.branch)
    premature = setup.client.post(
        f"{case.path}/review/branch", headers=branch_key, json=confirmation
    )
    assert premature.status_code == 409, premature.text
    assert premature.json()["error"]["code"] == "capital_case_evidence_review_required"
    case.inspect_evidence(setup, fixture.branch)
    branch_vote = setup.client.post(
        f"{case.path}/review/branch", headers=branch_key, json=confirmation
    )
    assert branch_vote.status_code == 200, branch_vote.text
    assert branch_vote.json()["funding_evidence_id"] == reserve["funding_evidence_id"]
    self_vote = setup.client.post(
        f"{case.path}/review/foundation", headers=_key(case.funder), json=confirmation
    )
    assert self_vote.status_code == 403, self_vote.text
    case.inspect_evidence(setup, fixture.foundation)
    voted = setup.client.post(
        f"{case.path}/review/foundation", headers=_key(fixture.foundation), json=confirmation
    )
    assert voted.status_code == 200 and voted.json()["state"] == "approved", voted.text
    with Session(pg_engine) as session, session.begin():
        session.get_one(FinanceWallet, recovery_case.wallet_id).state = "frozen"
    settle_key = _key(fixture.foundation)
    failed = setup.client.post(f"{case.path}/settle", headers=settle_key, json=exact)
    assert failed.status_code == 409, failed.text
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == initial_journals
        )
        assert session.get_one(FinanceWalletBalance, case.treasury_id).held_minor == 110_000
        session.get_one(FinanceWallet, recovery_case.wallet_id).state = "active"
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(
            setup.client.post, f"{case.path}/settle", headers=settle_key, json=exact
        )
        second = pool.submit(
            setup.client.post, f"{case.path}/settle", headers=settle_key, json=exact
        )
        completed = first.result()
        replayed = second.result()
    assert completed.status_code == 200 and completed.json()["state"] == "settled", completed.text
    assert replayed.status_code == 200 and replayed.json() == completed.json(), replayed.text
    settled_summary = setup.client.get(case.path, headers=summary_reader)
    assert settled_summary.status_code == 200, settled_summary.text
    assert settled_summary.json() == {
        key: value for key, value in completed.json().items() if key not in private_fields
    }
    assert (
        setup.client.post(f"{case.path}/settle", headers=settle_key, json=exact).json()
        == completed.json()
    )
    member_view = setup.client.get(
        f"{_CLIENT}/{case.quote_id}", headers=recovery_case.actor[0]
    ).json()
    assert member_view["state"] == "settled" and member_view["net_minor"] == "100000"
    with Session(pg_engine) as session:
        issuer_name = session.get_one(Organization, fixture.funder_id).name
    assert member_view["issuer_name"] == issuer_name
    member_history = setup.client.get(_CLIENT, headers=recovery_case.actor[0], params={"limit": 1})
    assert member_history.status_code == 200, member_history.text
    assert member_history.json()["next_after"] is None
    assert member_history.json()["items"] == [member_view]
    with Session(pg_engine) as session, session.begin():
        assert initial_journals is not None
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == initial_journals + 2
        )
        payment = session.get_one(FinanceCapitalRedemptionPosting, case.quote_id)
        audit = session.get_one(AuditRecord, payment.settlement_audit_id)
        assert audit.action == "finance.share_capital.redemption_settled"
        assert audit.resource_id == case.quote_id and audit.outcome == "success"
        funding = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
        issuer = session.get_one(FinanceWallet, case.treasury_id)
        member = session.get_one(FinanceWallet, recovery_case.wallet_id)
        account_id = session.scalar(
            text("SELECT id FROM uvse_finance_account WHERE code = :code"),
            {
                "code": f"finance:mgr:share:{fixture.custody_id}:{recovery_case.actor[1]}",
            },
        )
        assert account_id is not None

        def entries(batch: UUID) -> set[object]:
            return set(
                session.execute(
                    select(
                        FinanceJournalEntry.account_id,
                        FinanceJournalEntry.direction,
                        FinanceJournalEntry.amount_minor,
                    ).where(FinanceJournalEntry.journal_batch_id == batch)
                )
            )

        assert entries(payment.fund_journal_id) == {
            (issuer.ledger_account_id, "debit", 100_000),
            (funding.reserve_ledger_id, "credit", 100_000),
        }
        assert entries(payment.settlement_journal_id) == {
            (account_id, "debit", 100_000),
            (issuer.ledger_account_id, "credit", 100_000),
            (funding.reserve_ledger_id, "debit", 100_000),
            (member.ledger_account_id, "credit", 100_000),
        }
        assert session.get_one(FinanceHold, funding.hold_id).state == "consumed"
        assert session.get_one(FinanceHold, case.other_hold_id).state == "active"
        position = session.get_one(FinanceWalletBalance, issuer.id)
        assert (position.posted_minor, position.held_minor) == (200_000, 10_000)
        assert (
            session.get_one(FinanceWalletBalance, member.id).posted_minor == member_before + 100_000
        )
        assert (
            session.scalar(
                select(
                    func.uvse_capital_redeemed_units(
                        fixture.purchase_id, payment.posted_at - timedelta(microseconds=1)
                    )
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.uvse_capital_redeemed_units(fixture.purchase_id, payment.posted_at))
            )
            == 2
        )
        history = read_member_share_capital_history(
            session, member_identity_id=recovery_case.actor[1]
        )
        assert len(history) == 1 and history[0].position.total_capital_minor == 100_000
        branch = read_share_capital_aggregate(
            session,
            organization_id=fixture.custody_id,
            organization_kind=OrganizationKind.BRANCH,
        )
        assert branch.total_capital_minor == 100_000 and branch.owned_share_units == 2
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(session, source=issuer, total_debit_minor=1, environment="test")


@pytest.mark.parametrize("prepared_before_guard", (False, True), ids=("new-hold", "legacy-hold"))
def test_legacy_redemption_approved_at_restriction_boundary_cannot_reserve_or_advance_funding(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    prepared_before_guard: bool,
) -> None:
    fixture = issued_redemption_lot
    case = _funding_case(setup, pg_engine, recovery_case, fixture, short_ttl=False)
    review = f"{case.path}/review/branch"
    funding_confirmation: dict[str, object] | None = None
    if prepared_before_guard:
        prepared = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
        assert prepared.status_code == 201, prepared.text
        case.inspect_evidence(setup, fixture.branch)
        funding_confirmation = {
            "request_sha256": prepared.json()["request_sha256"],
            "decision": "approved",
            "confirm_reserves_and_obligations": True,
        }
    with Session(pg_engine) as session:
        final_approval = session.get_one(
            FinanceShareCapitalRedemptionDecision, (case.quote_id, "foundation")
        ).decided_at
        before_journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    # Simulate a pre-fix approval whose original decision time was already on the boundary.
    _restrict_redemption_holder(setup, pg_engine, effective_at=final_approval)
    if funding_confirmation is not None:
        denied = setup.client.post(review, headers=_key(fixture.branch), json=funding_confirmation)
    else:
        denied = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "capital_redemption_holder_review_required"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before_journals
        )
        audit = session.scalar(
            select(AuditRecord.id).where(
                AuditRecord.resource_id == case.quote_id,
                AuditRecord.action == "finance.share_capital.redemption_funding_approved",
                AuditRecord.outcome == "success",
            )
        )
        assert audit is None
        position = session.get_one(FinanceWalletBalance, case.treasury_id)
        assert position.posted_minor == 200_000
        if prepared_before_guard:
            intent = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
            assert (
                session.get(FinanceCapitalRedemptionFundingVote, (case.quote_id, "branch")) is None
            )
            assert session.get_one(FinanceHold, intent.hold_id).state == "active"
            assert position.held_minor == 110_000
        else:
            assert session.get(FinanceCapitalRedemptionFunding, case.quote_id) is None
            assert position.held_minor == 10_000
            assert (
                session.scalar(
                    select(FinanceHold.id).where(
                        FinanceHold.source_type == CAPITAL_REDEMPTION_FUNDING_HOLD,
                        FinanceHold.source_id == case.quote_id,
                    )
                )
                is None
            )
            assert (
                session.scalar(
                    select(FinanceAccount.id).where(
                        FinanceAccount.code == f"{CAPITAL_REDEMPTION_RESERVE_PREFIX}{case.quote_id}"
                    )
                )
                is None
            )
    if funding_confirmation is not None:
        rejected = setup.client.post(
            review,
            headers=_key(fixture.branch),
            json=funding_confirmation | {"decision": "rejected"},
        )
        assert rejected.status_code == 200 and rejected.json()["state"] == "rejected", rejected.text
        with Session(pg_engine) as session:
            intent = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
            assert session.get_one(FinanceHold, intent.hold_id).state == "released"
            assert session.get_one(FinanceWalletBalance, case.treasury_id).held_minor == 10_000
            assert session.get_one(FinanceHold, case.other_hold_id).state == "active"
            assert (
                session.scalar(select(func.count()).select_from(FinanceJournalBatch))
                == before_journals
            )


def test_expiry_releases_only_its_exact_issuer_funding_hold(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    case = _funding_case(setup, pg_engine, recovery_case, issued_redemption_lot, short_ttl=True)
    prepared = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
    assert prepared.status_code == 201, prepared.text
    digest = prepared.json()["request_sha256"]
    approval = {
        "request_sha256": digest,
        "decision": "approved",
        "confirm_reserves_and_obligations": True,
    }
    for side, reviewer in (
        ("branch", issued_redemption_lot.branch),
        ("foundation", issued_redemption_lot.foundation),
    ):
        case.inspect_evidence(setup, reviewer)
        voted = setup.client.post(
            f"{case.path}/review/{side}", headers=_key(reviewer), json=approval
        )
        assert voted.status_code == 200, voted.text
    with pg_engine.begin() as connection:
        initial_journals = connection.scalar(select(func.count()).select_from(FinanceJournalBatch))
        connection.execute(
            text("""
                CREATE FUNCTION test_pause_capital_redemption_settlement() RETURNS trigger
                LANGUAGE plpgsql AS $$
                BEGIN
                    PERFORM pg_sleep(least(12, greatest(0, extract(
                        epoch FROM (funding.expires_at - clock_timestamp())
                    ))) + 0.02)
                    FROM uvse_finance_capital_redemption_funding funding
                    WHERE funding.quote_id = NEW.source_id;
                    RETURN NEW;
                END;
                $$;
                CREATE TRIGGER pause_redemption_settlement BEFORE INSERT ON uvse_finance_journal_batch
                    FOR EACH ROW WHEN (NEW.source_type = 'finance.share_capital.redemption_settled')
                    EXECUTE FUNCTION test_pause_capital_redemption_settlement();
            """)
        )
    late = setup.client.post(
        f"{case.path}/settle",
        headers=_key(issued_redemption_lot.foundation),
        json={"request_sha256": digest},
    )
    assert late.status_code == 409, late.text
    assert late.json()["error"]["code"] == "capital_redemption_funding_evidence_changed", late.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == initial_journals
        )
        funding = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
        assert session.get_one(FinanceHold, funding.hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, case.treasury_id).held_minor == 110_000
    assert expire_share_capital_redemption_funding(pg_engine, environment="test") == 1
    assert expire_share_capital_redemption_funding(pg_engine, environment="test") == 0
    view = setup.client.get(f"{_CLIENT}/{case.quote_id}", headers=recovery_case.actor[0])
    assert view.status_code == 200 and view.json()["state"] == "expired", view.text
    with Session(pg_engine) as session:
        funding = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
        assert session.get_one(FinanceHold, funding.hold_id).state == "expired"
        assert session.get_one(FinanceHold, case.other_hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, case.treasury_id).held_minor == 10_000
        assert session.get(FinanceCapitalRedemptionPosting, case.quote_id) is None
        audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.share_capital.redemption_funding_expired",
                AuditRecord.resource_id == case.quote_id,
            )
        ).one()
        assert audit.scope_id == issued_redemption_lot.custody_id
        assert audit.actor_type == "system" and audit.actor_id is None
        assert audit.details == {"terms_sha256": f"sha256:{funding.request_sha256}"}
        assert (
            session.scalar(
                select(
                    func.uvse_capital_redemption_lot_available(
                        issued_redemption_lot.purchase_id, None, datetime.now(UTC)
                    )
                )
            )
            == 4
        )


def test_branch_reparent_keeps_pending_redemption_private_and_hold_intact(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    branch_issued_redemption_lot: RedemptionFixture,
) -> None:
    fixture = branch_issued_redemption_lot
    case = _funding_case(setup, pg_engine, recovery_case, fixture, short_ttl=False)
    prepared = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
    assert prepared.status_code == 201, prepared.text
    digest = prepared.json()["request_sha256"]
    approval = {
        "request_sha256": digest,
        "decision": "approved",
        "confirm_reserves_and_obligations": True,
    }
    branch_review = f"{case.path}/review/branch"
    branch_key = _key(fixture.branch)
    case.inspect_evidence(setup, fixture.branch)
    voted = setup.client.post(branch_review, headers=branch_key, json=approval)
    assert voted.status_code == 200, voted.text
    with Session(pg_engine) as session, session.begin():
        branch = session.get_one(Organization, fixture.custody_id)
        quote = session.get_one(FinanceShareCapitalRedemptionQuote, case.quote_id)
        assert branch.parent_id == quote.custody_foundation_id
        replacement = Organization(kind="foundation", name="Synthetic replacement Foundation")
        session.add(replacement)
        session.flush()
        new_parent_id = replacement.id
        branch.parent_id = new_parent_id
    new_reviewer, new_assignment_id = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=new_parent_id, kind="foundation"
    )
    assert new_assignment_id is not None
    _add_recent_totp_proof(pg_engine, new_reviewer)
    assert setup.client.get(case.evidence_url, headers=new_reviewer).status_code == 404
    assert setup.client.get(case.evidence_url, headers=fixture.branch).status_code == 404
    issuer_detail = f"{fixture.admin}/{case.quote_id}/issuer"
    for actor in (new_reviewer, fixture.branch, fixture.foundation):
        issuer_response = setup.client.get(issuer_detail, headers=actor)
        assert issuer_response.status_code == 404, issuer_response.text
    for actor in (new_reviewer, fixture.branch):
        history = setup.client.get(fixture.admin, headers=actor)
        assert history.status_code == 200 and history.json()["items"] == [], history.text
        detail = setup.client.get(case.path, headers=actor)
        assert detail.status_code == 404, detail.text
    replay = setup.client.post(branch_review, headers=branch_key, json=approval)
    assert replay.status_code == 404, replay.text
    rejection = approval | {"decision": "rejected", "confirm_reserves_and_obligations": False}
    rejected = setup.client.post(
        f"{case.path}/review/foundation", headers=_key(new_reviewer), json=rejection
    )
    assert rejected.status_code == 404, rejected.text
    original_review = setup.client.get(fixture.admin, headers=fixture.foundation)
    assert original_review.status_code == 404, original_review.text
    member = setup.client.get(f"{_CLIENT}/{case.quote_id}", headers=recovery_case.actor[0])
    assert member.status_code == 200 and member.json()["quote_sha256"] == case.quote_sha

    with (
        pytest.raises(IntegrityError) as dropped,
        Session(pg_engine) as session,
        session.begin(),
    ):
        assignment = session.get_one(AdminAssignment, new_assignment_id)
        actor = session.scalars(
            select(IdentitySession).where(IdentitySession.assignment_id == assignment.id)
        ).one()
        audit = append_audit(
            session,
            actor_id=assignment.user_id,
            actor_type="user",
            action="finance.share_capital.redemption_funding_rejected",
            resource_type="share_capital_redemption_funding",
            resource_id=case.quote_id,
            scope_id=fixture.custody_id,
            request_id=uuid4(),
            outcome="success",
            details={"terms_sha256": f"sha256:{digest}", "assignment_id": str(assignment.id)},
        )
        session.add(
            FinanceCapitalRedemptionFundingVote(
                quote_id=case.quote_id,
                side="foundation",
                decision="rejected",
                request_sha256=digest,
                reviewer_id=assignment.user_id,
                assignment_id=assignment.id,
                session_id=actor.id,
                audit_id=audit.id,
                decided_at=session.execute(select(func.clock_timestamp())).scalar_one(),
            )
        )
    diagnostic = getattr(dropped.value.orig, "diag", None)
    assert getattr(diagnostic, "constraint_name", None) == "capital_redemption_funding_proof"
    with Session(pg_engine) as session:
        funding = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
        assert session.get_one(FinanceHold, funding.hold_id).state == "active"
        assert session.get_one(FinanceWalletBalance, case.treasury_id).held_minor == 110_000
        assert session.get(FinanceCapitalRedemptionPosting, case.quote_id) is None


@pytest.mark.parametrize("historically_posted", [False, True])
def test_previous_redemption_receipts_survive_custody_upgrade_and_open_cases_hold(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    historically_posted: bool,
) -> None:
    # Rehearse the old reference-only contract on its own schema before upgrading.
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0168_collective_residual_gates")
    issue = issued_redemption_lot
    old_receipt = None
    with monkeypatch.context() as legacy:
        legacy.setattr(
            finance_share_capital_redemption_funding, "require_bound_material", lambda *_args: None
        )
        legacy.setattr(
            finance_share_capital_redemption_funding, "require_review_delivery", lambda *_args: None
        )
        legacy.setattr(
            __name__ + ".upload_source",
            lambda *_args: (
                "",
                {
                    "evidence_id": str(uuid4()),
                    "evidence_sha256": "d" * 64,
                    "page_count": None,
                    "byte_size": 1,
                },
            ),
        )
        case = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
        requested = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
        assert requested.status_code == 201, requested.text
        exact = {"request_sha256": requested.json()["request_sha256"]}
        approval = exact | {"decision": "approved", "confirm_reserves_and_obligations": True}
        for side, reviewer in (("branch", issue.branch), ("foundation", issue.foundation)):
            reviewed = setup.client.post(
                f"{case.path}/review/{side}", headers=_key(reviewer), json=approval
            )
            assert reviewed.status_code == 200, reviewed.text
        settle_path = f"{case.path}/settle"
        settlement_key = _key(issue.foundation)
        if historically_posted:
            old_receipt = setup.client.post(settle_path, headers=settlement_key, json=exact)
            assert old_receipt.status_code == 200, old_receipt.text

    migrate(pg_engine)
    with Session(pg_engine) as session:
        before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    actual = setup.client.post(settle_path, headers=settlement_key, json=exact)
    if historically_posted:
        assert old_receipt is not None
        assert actual.json() == old_receipt.json()
    else:
        assert actual.status_code == 409, actual.text
        assert actual.json()["error"]["code"] == "capital_case_evidence_unavailable"
        with Session(pg_engine) as session:
            intent = session.get_one(FinanceCapitalRedemptionFunding, case.quote_id)
            assert session.get_one(FinanceHold, intent.hold_id).state == "active"
            assert session.get(FinanceCapitalRedemptionPosting, case.quote_id) is None
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before
    config = migration_config()
    if historically_posted:
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, "0168_collective_residual_gates")
    else:
        with (
            pytest.raises(IntegrityError, match="Unresolved legacy redemption funding"),
            pg_engine.begin() as connection,
        ):
            config.attributes["connection"] = connection
            command.downgrade(config, "0168_collective_residual_gates")
