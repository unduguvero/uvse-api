"""Real paid and issued lots back private, exact nonposting redemption cases."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import digest as hmac_digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_group_penalty_waivers import Member
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests, finance_restrictions
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionDecision,
    FinanceShareCapitalRedemptionLot,
)
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership, Organization

pytestmark = pytest.mark.postgres
_CLIENT = "/api/v1/client/finance/share-capital/redemptions"
_CLASS = "synthetic_redeemable"


@dataclass(frozen=True, slots=True)
class RedemptionFixture:
    branch: dict[str, str]
    foundation: dict[str, str]
    funder_id: UUID
    custody_id: UUID
    purchase_id: UUID
    policy_id: UUID

    @property
    def admin(self) -> str:
        return f"/api/v1/admin/finance/share-capital/issuers/{self.custody_id}/redemptions"


@pytest.fixture
def issued_redemption_lot(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, monkeypatch: pytest.MonkeyPatch
) -> RedemptionFixture:
    return _issued_redemption_lot(
        setup, pg_engine, recovery_case.actor, monkeypatch, branch_issuer=False
    )


@pytest.fixture
def branch_issued_redemption_lot(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, monkeypatch: pytest.MonkeyPatch
) -> RedemptionFixture:
    return _issued_redemption_lot(
        setup, pg_engine, recovery_case.actor, monkeypatch, branch_issuer=True
    )


def _issued_redemption_lot(
    setup: Setup,
    pg_engine: Engine,
    holder: Member,
    monkeypatch: pytest.MonkeyPatch,
    *,
    branch_issuer: bool,
) -> RedemptionFixture:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    branch = setup.branch_id
    with Session(pg_engine) as session, session.begin():
        foundation = session.get_one(Organization, branch).parent_id
        _fund_synthetic_personal_wallet(session, identity_id=holder[1], amount_minor=200_000)
    assert foundation is not None
    legal_issuer_id = branch if branch_issuer else foundation
    registrar, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch, kind="branch"
    )
    reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=foundation, kind="foundation"
    )
    for auth in (registrar, reviewer):
        _add_recent_totp_proof(pg_engine, auth)
    purchased = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers=_key(holder[0]),
        json={"units": 4, "wallet_pin": "123456"},
    )
    assert purchased.status_code == 201, purchased.text
    purchase = UUID(purchased.json()["purchase_id"])
    effective = datetime.now(UTC) + timedelta(seconds=15)
    issuer = f"/api/v1/admin/finance/share-capital/issuers/{branch}"
    terms = setup.client.post(
        f"{issuer}/terms",
        headers=_key(registrar),
        json={
            "issuer_id": str(legal_issuer_id),
            "class_code": _CLASS,
            "expected_version": 0,
            "issuer_classification": "documented_redeemable",
            "legal_document_id": str(uuid4()),
            "legal_document_sha256": "a" * 64,
            "issued_from": (effective - timedelta(days=1)).isoformat(),
            "effective_at": effective.isoformat(),
            "redemption_price_minor": "50000",
            "annual_redemption_units": 3,
            "minimum_retained_units": 1,
            "dividends_eligible": True,
        },
    )
    assert terms.status_code == 201, terms.text
    policy = UUID(terms.json()["terms_id"])
    approved = setup.client.post(
        f"{issuer}/terms/{policy}/approve",
        headers=reviewer,
        json={"terms_sha256": terms.json()["terms_sha256"]},
    )
    assert approved.status_code == 200, approved.text
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "SELECT pg_sleep(greatest(0, extract(epoch FROM (:effective - clock_timestamp()))))"
            ),
            {"effective": effective},
        )
        issued_at = connection.scalar(select(func.clock_timestamp()))
        assert isinstance(issued_at, datetime)
    endpoint = f"{issuer}/issuances/{purchase}"
    proposed = setup.client.post(
        endpoint,
        headers=registrar,
        json={
            "expected_revision": 0,
            "issuer_terms_id": str(policy),
            "register_evidence_id": str(uuid4()),
            "register_evidence_sha256": "b" * 64,
            "issued_at": issued_at.isoformat(),
        },
    )
    assert proposed.status_code == 201, proposed.text
    confirmed = setup.client.post(
        f"{endpoint}/confirm",
        headers=reviewer,
        json={"terms_sha256": proposed.json()["terms_sha256"]},
    )
    assert confirmed.status_code == 200 and confirmed.json()["issued_units"] == 4, confirmed.text
    return RedemptionFixture(registrar, reviewer, legal_issuer_id, branch, purchase, policy)


def _quote_body(branch_id: UUID, units: int) -> dict[str, object]:
    return {"custody_branch_id": str(branch_id), "class_code": _CLASS, "units": units}


def _confirm(digest: str) -> dict[str, object]:
    return {"quote_sha256": digest, "confirm_redemption": True, "wallet_pin": "123456"}


def _approve(digest: str) -> dict[str, object]:
    return {"quote_sha256": digest, "decision": "approved", "confirm_unencumbered": True}


def test_member_and_independent_approvals_reserve_only_exact_capital_without_posting(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    deal = issued_redemption_lot
    holder = recovery_case.actor[0]
    with Session(pg_engine) as session:
        initial_wallet = session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
        initial_journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    quote_key = _key(holder)
    booked = setup.client.post(_CLIENT, headers=quote_key, json=_quote_body(deal.custody_id, 2))
    assert booked.status_code == 201, booked.text
    detail = booked.json()
    quote_id, digest = UUID(detail["quote_id"]), detail["quote_sha256"]
    endpoint = f"{_CLIENT}/{quote_id}"
    branch = f"{deal.admin}/{quote_id}/review/branch"
    foundation = f"{deal.admin}/{quote_id}/review/foundation"
    assert detail["gross_minor"] == detail["net_minor"] == "100000"
    assert detail["deductions_minor"] == "0"
    assert detail["lots"] == [{"purchase_id": str(deal.purchase_id), "units": 2}]
    with Session(pg_engine) as session:
        issuer_name = session.get_one(Organization, deal.funder_id).name
    assert detail["issuer_name"] == issuer_name
    history = setup.client.get(_CLIENT, headers=holder, params={"limit": 1})
    assert history.status_code == 200, history.text
    assert history.headers["cache-control"] == "no-store"
    assert history.json() == {"items": [detail], "next_after": None}
    end_of_history = setup.client.get(
        _CLIENT, headers=holder, params={"limit": 1, "after": str(quote_id)}
    )
    assert end_of_history.status_code == 200, end_of_history.text
    assert end_of_history.json() == {"items": [], "next_after": None}
    detail_read = setup.client.get(endpoint, headers=holder)
    assert detail_read.headers["cache-control"] == "no-store"
    assert detail_read.json() == detail
    foreign_cursor = setup.client.get(
        _CLIENT, headers=recovery_case.other[0], params={"after": str(quote_id)}
    )
    assert foreign_cursor.status_code == 404
    assert foreign_cursor.json()["error"]["code"] == "capital_redemption_unavailable"
    assert (
        setup.client.post(_CLIENT, headers=quote_key, json=_quote_body(deal.custody_id, 2)).json()
        == detail
    )
    denied = setup.client.post(_CLIENT, headers=_key(holder), json=_quote_body(deal.custody_id, 2))
    assert (
        denied.status_code == 409
        and denied.json()["error"]["code"] == "capital_redemption_annual_limit"
    )
    assert setup.client.get(endpoint, headers=recovery_case.other[0]).status_code == 404
    assert (
        setup.client.post(branch, headers=_key(deal.branch), json=_approve(digest)).status_code
        == 409
    )
    assert (
        setup.client.post(
            f"{endpoint}/accept", headers=_key(holder), json=_confirm("f" * 64)
        ).status_code
        == 409
    )
    assert (
        setup.client.post(
            f"{endpoint}/accept",
            headers=_key(holder),
            json=_confirm(digest) | {"wallet_pin": "111111"},
        ).status_code
        == 422
    )
    accept_key = _key(holder)
    accepted = setup.client.post(f"{endpoint}/accept", headers=accept_key, json=_confirm(digest))
    assert accepted.status_code == 200 and accepted.json()["state"] == "branch_review", (
        accepted.text
    )
    assert accepted.headers["cache-control"] == "no-store"
    assert accepted.json()["issuer_name"] == issuer_name
    assert (
        setup.client.post(f"{endpoint}/accept", headers=accept_key, json=_confirm(digest)).json()
        == accepted.json()
    )
    assert (
        setup.client.post(
            foundation, headers=_key(deal.foundation), json=_approve(digest)
        ).status_code
        == 409
    )
    assert (
        setup.client.post(branch, headers=_key(deal.foundation), json=_approve(digest)).status_code
        == 404
    )
    assert (
        setup.client.post(
            branch,
            headers=_key(deal.branch),
            json=_approve(digest) | {"confirm_unencumbered": False},
        ).status_code
        == 409
    )
    reviewed = setup.client.post(branch, headers=_key(deal.branch), json=_approve(digest))
    assert reviewed.status_code == 200 and reviewed.json()["state"] == "foundation_review", (
        reviewed.text
    )
    final_key = _key(deal.foundation)
    confirmed = setup.client.post(foundation, headers=final_key, json=_approve(digest))
    assert confirmed.status_code == 200 and confirmed.json()["state"] == "funding_pending", (
        confirmed.text
    )
    assert (
        setup.client.post(foundation, headers=final_key, json=_approve(digest)).json()
        == confirmed.json()
    )
    admin_history = setup.client.get(deal.admin, headers=deal.foundation).json()
    assert admin_history["items"] == [confirmed.json()]
    assert "issuer_name" not in admin_history["items"][0]
    member_history = setup.client.get(_CLIENT, headers=holder, params={"limit": 1})
    assert member_history.status_code == 200, member_history.text
    assert member_history.json()["items"] == [confirmed.json() | {"issuer_name": issuer_name}]
    assert member_history.json()["next_after"] is None
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == initial_journals
        )
        assert (
            session.get_one(FinanceWalletBalance, recovery_case.wallet_id).posted_minor
            == initial_wallet
        )
        assert len(session.scalars(select(FinanceShareCapitalRedemptionDecision)).all()) == 3
        assert (
            session.get_one(FinanceShareCapitalRedemptionLot, (quote_id, deal.purchase_id)).units
            == 2
        )
        assert (
            session.scalar(
                select(func.uvse_capital_redeemed_units(deal.purchase_id, datetime.now(UTC)))
            )
            == 0
        )
        with (
            pytest.raises(DBAPIError, match="redemption evidence is immutable"),
            session.begin_nested(),
        ):
            session.execute(
                text(
                    "UPDATE uvse_finance_capital_redemption_lot SET units = 1 WHERE quote_id = :id"
                ),
                {"id": quote_id},
            )


def _restrict_redemption_holder(
    setup: Setup, engine: Engine, *, effective_at: datetime | None = None
) -> datetime:
    with Session(engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert isinstance(now, datetime)
        boundary = effective_at if effective_at is not None else now
        _publish_kyc_requirement(
            session,
            setup,
            published_at=boundary - timedelta(minutes=1),
            notice_effective_at=boundary,
        )
    return boundary


@pytest.mark.parametrize("side", ("branch", "foundation"))
def test_restricted_holder_cannot_receive_new_redemption_approval_but_review_can_reject(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    side: str,
) -> None:
    deal = issued_redemption_lot
    holder = recovery_case.actor[0]
    quoted = setup.client.post(_CLIENT, headers=_key(holder), json=_quote_body(deal.custody_id, 2))
    assert quoted.status_code == 201, quoted.text
    quote = quoted.json()
    quote_id, digest = UUID(quote["quote_id"]), quote["quote_sha256"]
    acceptance_key = _key(holder)
    accepted = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=acceptance_key, json=_confirm(digest)
    )
    assert accepted.status_code == 200, accepted.text
    admin = f"{deal.admin}/{quote_id}/review"
    branch_key = _key(deal.branch)
    if side == "foundation":
        branch = setup.client.post(f"{admin}/branch", headers=branch_key, json=_approve(digest))
        assert branch.status_code == 200, branch.text
    boundary = _restrict_redemption_holder(setup, pg_engine)
    after = setup.client.get("/api/v1/client/finance/eligibility", headers=holder)
    assert after.status_code == 200 and after.json()["blockers"] == ["kyc"], after.text
    assert datetime.fromisoformat(after.json()["effective_at"]) == boundary
    denied_quote = setup.client.post(
        _CLIENT, headers=_key(holder), json=_quote_body(deal.custody_id, 1)
    )
    assert denied_quote.status_code == 403, denied_quote.text
    assert denied_quote.json()["error"]["code"] == "finance_member_restricted"
    acceptance_replay = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=acceptance_key, json=_confirm(digest)
    )
    assert acceptance_replay.status_code == 200, acceptance_replay.text
    assert acceptance_replay.json()["quote_sha256"] == digest
    if side == "foundation":
        replay = setup.client.post(f"{admin}/branch", headers=branch_key, json=_approve(digest))
        assert replay.status_code == 200 and replay.json()["state"] == "foundation_review", (
            replay.text
        )

    actor = deal.branch if side == "branch" else deal.foundation
    endpoint = f"{admin}/{side}"
    with Session(pg_engine) as session:
        before_journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    denied = setup.client.post(endpoint, headers=_key(actor), json=_approve(digest))
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "capital_redemption_holder_review_required"
    with Session(pg_engine) as session:
        assert session.get(FinanceShareCapitalRedemptionDecision, (quote_id, side)) is None
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before_journals
        )

    rejected = setup.client.post(
        endpoint,
        headers=_key(actor),
        json={"quote_sha256": digest, "decision": "rejected", "confirm_unencumbered": False},
    )
    assert rejected.status_code == 200 and rejected.json()["state"] == "rejected", rejected.text
    with Session(pg_engine) as session:
        decision = session.get_one(FinanceShareCapitalRedemptionDecision, (quote_id, side))
        assert decision.disposition == "rejected" and decision.decided_at >= boundary
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before_journals
        )


def _hold_eligibility_until(
    monkeypatch: pytest.MonkeyPatch, *, holder_id: UUID, boundary: datetime
) -> None:
    read = finance_restrictions.get_kyc_snapshot

    def locked_snapshot(session: Session, user_id: UUID, *, lock: bool = False):
        snapshot = read(session, user_id, lock=lock)
        if lock and user_id == holder_id:
            assert session.execute(select(func.clock_timestamp())).scalar_one() < boundary
            session.execute(
                text(
                    "SELECT pg_sleep(greatest(0, extract(epoch FROM (:boundary - clock_timestamp()))) + 0.001)"
                ),
                {"boundary": boundary},
            )
        return snapshot

    monkeypatch.setattr(finance_restrictions, "get_kyc_snapshot", locked_snapshot)


@pytest.mark.parametrize("action", ("quote", "accept"))
def test_holder_admission_rechecks_eligibility_when_restriction_starts_during_lock_waits(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    holder, holder_id, _ = recovery_case.actor
    request = _quote_body(issued_redemption_lot.custody_id, 2)
    path = _CLIENT
    if action == "accept":
        response = setup.client.post(path, headers=_key(holder), json=request)
        assert response.status_code == 201, response.text
        quote = response.json()
        path = f"{_CLIENT}/{quote['quote_id']}/accept"
        request = _confirm(quote["quote_sha256"])
    with Session(pg_engine) as session:
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert isinstance(now, datetime)
        boundary = now + timedelta(seconds=4)
    _restrict_redemption_holder(setup, pg_engine, effective_at=boundary)
    _hold_eligibility_until(monkeypatch, holder_id=holder_id, boundary=boundary)
    refused = setup.client.post(path, headers=_key(holder), json=request)
    assert refused.status_code == 403, refused.text
    assert refused.json()["error"]["code"] == "finance_member_restricted"


def test_redemption_approval_refuses_holder_whose_membership_expires_during_review(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deal = issued_redemption_lot
    holder, holder_id, membership_id = recovery_case.actor
    quoted = setup.client.post(_CLIENT, headers=_key(holder), json=_quote_body(deal.custody_id, 2))
    assert quoted.status_code == 201, quoted.text
    quote = quoted.json()
    quote_id, digest = UUID(quote["quote_id"]), quote["quote_sha256"]
    accepted = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=_key(holder), json=_confirm(digest)
    )
    assert accepted.status_code == 200, accepted.text
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert isinstance(now, datetime)
        boundary = now + timedelta(seconds=4)
        session.get_one(Membership, membership_id).expires_at = boundary
    _hold_eligibility_until(monkeypatch, holder_id=holder_id, boundary=boundary)
    refused = setup.client.post(
        f"{deal.admin}/{quote_id}/review/branch", headers=_key(deal.branch), json=_approve(digest)
    )
    assert refused.status_code == 409, refused.text
    assert refused.json()["error"]["code"] == "capital_redemption_holder_review_required"
    with Session(pg_engine) as session:
        assert session.get(FinanceShareCapitalRedemptionDecision, (quote_id, "branch")) is None


def test_redemption_review_locks_and_applies_the_holders_current_branch_after_a_move(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    holder = _seed_contribution_client_member(
        setup, pg_engine, email="capital-branch-move@example.test", group_id=setup.group_id
    )
    owner, holder_id, _ = holder
    _add_recent_totp_proof(pg_engine, owner)
    with Session(pg_engine) as session, session.begin():
        pin = hmac_digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + holder_id.bytes + b"\0" + b"123456", "sha256"
        )
        session.add(
            WalletPin(
                user_id=holder_id,
                password_hash=hash_password(pin.hex()),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        branch = Organization(
            kind="branch",
            name="Current policy Branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        branch_id = branch.id
        cbo = Organization(
            kind="cbo", name="Current membership CBO", parent_id=branch_id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id
    deal = _issued_redemption_lot(setup, pg_engine, holder, monkeypatch, branch_issuer=False)
    destination, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, destination)
    moved = setup.client.post(
        "/api/v1/client/community/membership-transfers",
        headers=_key(owner),
        json={
            "destination_cbo_id": str(cbo_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert moved.status_code == 201, moved.text
    transfer = moved.json()
    path = f"/api/v1/admin/community/membership-transfers/{transfer['transfer_id']}/review"
    approval = {"terms_sha256": transfer["terms_sha256"], "decision": "approved"}
    origin = setup.client.post(path, headers=deal.branch, json=approval)
    assert origin.status_code == 200, origin.text
    completed = setup.client.post(path, headers=destination, json=approval)
    assert completed.status_code == 200 and completed.json()["state"] == "approved", completed.text
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert isinstance(now, datetime)
        login = IdentitySession(
            user_id=holder_id,
            audience="client",
            purpose="business",
            security_version=1,
            membership_id=UUID(completed.json()["destination_membership_id"]),
            token_digest=sha256(token.encode()).hexdigest(),
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(login)
        session.flush()
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == holder_id)).one()
        session.add(
            MfaSessionProof(
                session_id=login.id,
                user_id=holder_id,
                factor_id=factor.id,
                factor_revision=factor.revision,
                security_version=login.security_version,
                audience=login.audience,
                method="totp",
                verified_at=now,
            )
        )
    current = {"Authorization": f"Bearer {token}"}
    quoted = setup.client.post(_CLIENT, headers=_key(current), json=_quote_body(deal.custody_id, 2))
    assert quoted.status_code == 201, quoted.text
    quote = quoted.json()
    quote_id, digest = UUID(quote["quote_id"]), quote["quote_sha256"]
    accepted = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=_key(current), json=_confirm(digest)
    )
    assert accepted.status_code == 200, accepted.text
    review = f"{deal.admin}/{quote_id}/review/branch"
    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as session, session.begin():
            session.get_one(Organization, branch_id, with_for_update=True)
            attempt = pool.submit(
                setup.client.post, review, headers=_key(deal.branch), json=_approve(digest)
            )
            busy = attempt.result(timeout=6)
    assert busy.status_code == 409, busy.text
    assert busy.json()["error"]["code"] == "capital_redemption_busy"

    _restrict_redemption_holder(replace(setup, branch_id=branch_id), pg_engine)
    denied = setup.client.post(review, headers=_key(deal.branch), json=_approve(digest))
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "capital_redemption_holder_review_required"
    with Session(pg_engine) as session:
        assert session.get(FinanceShareCapitalRedemptionDecision, (quote_id, "branch")) is None


def test_competing_quotes_and_rejection_release_only_their_lot_reservations(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    deal = issued_redemption_lot
    holder = recovery_case.actor[0]
    request = _quote_body(deal.custody_id, 2)
    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(
            executor.map(
                lambda _: setup.client.post(_CLIENT, headers=_key(holder), json=request), range(2)
            )
        )
    assert sorted(response.status_code for response in responses) == [201, 409]
    detail = next(response.json() for response in responses if response.status_code == 201)
    quote_id, digest = detail["quote_id"], detail["quote_sha256"]
    accepted = setup.client.post(
        f"{_CLIENT}/{quote_id}/accept", headers=_key(holder), json=_confirm(digest)
    )
    assert accepted.status_code == 200, accepted.text
    separate = setup.client.post(
        _CLIENT, headers=_key(holder), json=_quote_body(deal.custody_id, 1)
    )
    assert separate.status_code == 201, separate.text
    rejected = setup.client.post(
        f"{deal.admin}/{quote_id}/review/branch",
        headers=_key(deal.branch),
        json=_approve(digest) | {"decision": "rejected", "confirm_unencumbered": False},
    )
    assert rejected.status_code == 200 and rejected.json()["state"] == "rejected", rejected.text
    reopened = setup.client.post(_CLIENT, headers=_key(holder), json=request)
    assert reopened.status_code == 201, reopened.text
    first_page = setup.client.get(_CLIENT, headers=holder, params={"limit": 2})
    assert first_page.status_code == 200, first_page.text
    assert [item["quote_id"] for item in first_page.json()["items"]] == [
        reopened.json()["quote_id"],
        separate.json()["quote_id"],
    ]
    assert first_page.json()["next_after"] == separate.json()["quote_id"]
    second_page = setup.client.get(
        _CLIENT,
        headers=holder,
        params={"limit": 2, "after": first_page.json()["next_after"]},
    )
    assert second_page.status_code == 200, second_page.text
    assert [item["quote_id"] for item in second_page.json()["items"]] == [quote_id]
    assert second_page.json()["next_after"] is None
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(
                    func.uvse_capital_redemption_lot_available(
                        deal.purchase_id, None, datetime.now(UTC)
                    )
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(
                    func.uvse_capital_redemption_lot_available(
                        deal.purchase_id, None, datetime.now(UTC) + timedelta(days=4)
                    )
                )
            )
            == 4
        )


def test_admin_can_read_foundation_issuer_name_with_existing_scope_and_no_store(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    deal = issued_redemption_lot
    quoted = setup.client.post(
        _CLIENT,
        headers=_key(recovery_case.actor[0]),
        json=_quote_body(deal.custody_id, 1),
    )
    assert quoted.status_code == 201, quoted.text
    quote_id = quoted.json()["quote_id"]
    with Session(pg_engine) as session:
        expected_name = session.get_one(Organization, deal.funder_id).name

    endpoint = f"{deal.admin}/{quote_id}/issuer"
    for reviewer in (deal.branch, deal.foundation):
        response = setup.client.get(endpoint, headers=_key(reviewer))
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "issuer_id": str(deal.funder_id),
            "issuer_name": expected_name,
        }

    renamed_name = f"{expected_name} (renamed)"
    with Session(pg_engine) as session, session.begin():
        session.get_one(Organization, deal.funder_id).name = renamed_name
    renamed = setup.client.get(endpoint, headers=_key(deal.branch))
    assert renamed.status_code == 200, renamed.text
    assert renamed.headers["cache-control"] == "no-store"
    assert renamed.json() == {"issuer_id": str(deal.funder_id), "issuer_name": renamed_name}

    wrong_branch = setup.client.get(
        f"/api/v1/admin/finance/share-capital/issuers/{deal.funder_id}/redemptions/{quote_id}/issuer",
        headers=_key(deal.foundation),
    )
    assert wrong_branch.status_code == 404
    unknown_quote = setup.client.get(f"{deal.admin}/{uuid4()}/issuer", headers=_key(deal.branch))
    assert unknown_quote.status_code == 404
    wrong_audience = setup.client.get(endpoint, headers=_key(recovery_case.actor[0]))
    assert wrong_audience.status_code == 401


def test_admin_can_read_branch_issuer_name_from_approved_branch_terms(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    branch_issued_redemption_lot: RedemptionFixture,
) -> None:
    deal = branch_issued_redemption_lot
    quoted = setup.client.post(
        _CLIENT,
        headers=_key(recovery_case.actor[0]),
        json=_quote_body(deal.custody_id, 1),
    )
    assert quoted.status_code == 201, quoted.text
    with Session(pg_engine) as session:
        expected_name = session.get_one(Organization, deal.funder_id).name

    response = setup.client.get(
        f"{deal.admin}/{quoted.json()['quote_id']}/issuer", headers=_key(deal.foundation)
    )
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "issuer_id": str(deal.funder_id),
        "issuer_name": expected_name,
    }
