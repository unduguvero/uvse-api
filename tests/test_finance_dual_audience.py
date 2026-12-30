"""L10 keeps separately verified Admin and member capacities at their own finance gates."""

from datetime import timedelta
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_grow_program_catalogue_http import _published_grow_program
from test_returning_login_http import completed, current_totp
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    private_secret,
    registration_body,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.kyc.models import KycCase
from uvse_api.domains.finance.activation.models import ACTIVATION_FEE_MINOR
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.programs.models import FinanceGrowProgramTermsAcceptance
from uvse_api.domains.finance.share_capital.models import (
    SHARE_CAPITAL_PURCHASE_SOURCE,
    SHARE_UNIT_PRICE_MINOR,
    FinanceShareCapitalPurchase,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority

_MEMBER_EMAIL = "new@example.com"
_ADMIN_EMAIL = "linked-branch-admin@example.com"
_PURCHASE = "/api/v1/client/finance/share-capital/purchases"


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _onboard_branch_admin(setup: Setup, engine: Engine) -> str:
    invitation = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": _ADMIN_EMAIL,
            "target_role": "branch_admin",
            "organization_id": str(setup.branch_id),
        },
    )
    assert invitation.status_code == 201, invitation.json().get("error", {}).get("code")
    invitation_secret = private_secret(engine, setup.crypto, invitation.json()["id"])
    registration = setup.client.post(
        "/api/v1/auth/register",
        headers=_key({}),
        json=registration_body(setup, invitation_secret, "admin"),
    )
    assert registration.status_code == 201
    headers = {"Authorization": f"Bearer {registration.json()['access_token']}"}
    base = "/api/v1/onboarding/admin"
    profile = setup.client.put(
        base + "/profile",
        headers=headers,
        json={
            "first_name": "Amina",
            "last_name": "User",
            "middle_name": None,
            "phone": "+254712345679",
            "expected_revision": 0,
        },
    )
    assert profile.status_code == 200
    enrollment = setup.client.post(base + "/totp/enrollment", headers=headers)
    assert enrollment.status_code == 201
    factor = enrollment.json()
    confirmed = setup.client.post(
        base + "/totp/confirm",
        headers=headers,
        json={
            "enrollment_id": factor["enrollment_id"],
            "code": pyotp.TOTP(factor["secret"]).now(),
        },
    )
    assert confirmed.status_code == 200
    acknowledged = setup.client.post(
        base + "/recovery/acknowledge",
        headers=headers,
        json={"bundle_id": confirmed.json()["bundle_id"], "acknowledged": True},
    )
    assert acknowledged.status_code == 200
    pin = setup.client.post(
        base + "/wallet-pin", headers=headers, json={"pin": "123456", "confirmation": "123456"}
    )
    assert pin.status_code == 200
    summary = setup.client.get(base + "/summary", headers=headers)
    assert summary.status_code == 200
    activated = setup.client.post(
        base + "/confirm",
        headers=_key(headers),
        json={"state_version": summary.json()["state_version"], "confirmed": True},
    )
    assert activated.status_code == 200
    return str(factor["secret"])


def _returning_session(
    setup: Setup, engine: Engine, *, audience: str, email: str, role: str, secret: str
) -> tuple[dict[str, str], UUID]:
    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "correct private password 123", "audience": audience},
    )
    assert challenge.status_code == 200
    proved = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": audience,
            "challenge_token": challenge.json()["challenge_token"],
            "code": current_totp(engine, secret),
        },
    )
    assert proved.status_code == 200
    proof = proved.json()
    (context,) = proof["preview"]["contexts"]
    reference = context["reference"]
    assert reference["kind"] == ("membership" if audience == "client" else "admin_assignment")
    ready = setup.client.post(
        "/api/v1/auth/login/complete",
        json={"audience": audience, "proof_token": proof["proof_token"], "context": reference},
    )
    assert ready.status_code == 200
    business = ready.json()
    assert business["purpose"] == "business" and business["role"] == role
    return {"Authorization": f"Bearer {business['access_token']}"}, UUID(reference["id"])


@pytest.mark.postgres
def test_linked_administrator_can_purchase_only_in_eligible_member_capacity(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member_secret = completed(setup, pg_engine, "client", "member")
    admin_secret = _onboard_branch_admin(setup, pg_engine)
    # Seed only recorded verification, as the link API already requires it for both accounts.
    with Session(pg_engine) as session, session.begin():
        identities = {
            actor.email: actor.id
            for actor in session.scalars(
                select(Identity).where(Identity.email.in_((_ADMIN_EMAIL, _MEMBER_EMAIL)))
            )
        }
        admin_id, member_id = identities[_ADMIN_EMAIL], identities[_MEMBER_EMAIL]
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        for identity_id in (admin_id, member_id):
            session.add(KycCase(user_id=identity_id, state="verified", revision=1, updated_at=now))
        start_balance = ACTIVATION_FEE_MINOR + SHARE_UNIT_PRICE_MINOR
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=start_balance
        )

    member, membership_id = _returning_session(
        setup,
        pg_engine,
        audience="client",
        email=_MEMBER_EMAIL,
        role="member",
        secret=member_secret,
    )
    admin, _ = _returning_session(
        setup,
        pg_engine,
        audience="admin",
        email=_ADMIN_EMAIL,
        role="branch_admin",
        secret=admin_secret,
    )
    linked = setup.client.post(
        "/api/v1/client/identity-links",
        headers=member,
        json={"target_email": _ADMIN_EMAIL, "target_audience": "admin"},
    )
    assert linked.status_code == 202, linked.text
    pending = setup.client.get("/api/v1/admin/identity-links/pending", headers=admin)
    assert pending.status_code == 200, pending.text
    (link,) = pending.json()["items"]
    accepted = setup.client.post(
        f"/api/v1/admin/identity-links/{link['request_id']}/accept", headers=admin
    )
    assert accepted.status_code == 200, accepted.text
    with Session(pg_engine) as session:
        assert SqlPersonLinkAuthority(session).shared_person(admin_id, member_id) is not None

    scoped_admin = "/api/v1/admin/finance/share-capital"
    scope = {"organization_id": str(setup.branch_id)}
    assert setup.client.get(scoped_admin, params=scope, headers=admin).status_code == 200
    assert setup.client.get(scoped_admin, params=scope, headers=member).status_code == 401
    purchase_body = {"units": 1, "wallet_pin": "123456"}
    denied_audience = setup.client.post(_PURCHASE, headers=_key(admin), json=purchase_body)
    assert denied_audience.status_code == 401

    _, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    program = f"/api/v1/client/grow/program-catalogue/{program_id}"
    assert setup.client.post(f"{program}/enroll", headers=_key(admin)).status_code == 401
    enrolled = setup.client.post(f"{program}/enroll", headers=_key(member))
    assert enrolled.status_code == 201, enrolled.text

    policy_path = f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies"
    with Session(pg_engine) as session:
        notice_at = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=5
        )
    created = setup.client.post(
        f"{policy_path}/drafts",
        headers=_key(admin),
        json={
            "expected_version": 0,
            "activation_fee_required": True,
            "kyc_required": False,
            "grace_period_seconds": 0,
            "notice_effective_at": notice_at.isoformat(),
        },
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["policy_id"]
    published = setup.client.post(
        f"{policy_path}/{policy_id}/publish",
        headers=_key(admin),
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    with Session(pg_engine) as session:
        deadline = monotonic() + 10
        while session.execute(select(func.clock_timestamp())).scalar_one() < notice_at:
            assert monotonic() < deadline
            sleep(0.05)

    terms = enrolled.json()
    consent = setup.client.post(
        f"{program}/terms/accept",
        headers=_key(member),
        json={
            "accepted": True,
            "version_id": terms["version_id"],
            "terms_sha256": terms["terms_sha256"],
        },
    )
    assert consent.status_code == 201, consent.text
    restricted = setup.client.post(_PURCHASE, headers=_key(member), json=purchase_body)
    assert restricted.status_code == 403, restricted.text
    assert restricted.json()["error"]["code"] == "finance_member_restricted"
    assert restricted.json()["error"]["blockers"] == ["activation_fee"]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceShareCapitalPurchase)) == 0
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == start_balance

    fee = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers=_key(member),
        json={
            "amount_minor": str(ACTIVATION_FEE_MINOR),
            "wallet_pin": "123456",
            "review": {"membership_id": str(membership_id), "expected_version": None},
        },
    )
    assert fee.status_code == 201, fee.text
    assert fee.json()["satisfied"] is True
    eligibility = setup.client.get("/api/v1/client/finance/eligibility", headers=member)
    assert eligibility.status_code == 200 and eligibility.json()["restricted"] is False
    with Session(pg_engine) as session, session.begin():
        hold = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test.dual_audience",
            source_id=uuid4(),
            amount_minor=SHARE_UNIT_PRICE_MINOR,
        )
        hold_id = hold.id
    held = setup.client.post(_PURCHASE, headers=_key(member), json=purchase_body)
    assert held.status_code == 422, held.text
    assert held.json()["error"]["code"] == "finance_insufficient_available_funds"
    with Session(pg_engine) as session, session.begin():
        assert release_hold(session, hold_id=hold_id)
    invalid_pin = setup.client.post(
        _PURCHASE, headers=_key(member), json={**purchase_body, "wallet_pin": "654321"}
    )
    assert invalid_pin.status_code == 422
    assert invalid_pin.json()["error"]["code"] == "wallet_pin_invalid"

    key = _key(member)
    purchased = setup.client.post(_PURCHASE, headers=key, json=purchase_body)
    assert purchased.status_code == 201, purchased.text
    receipt = purchased.json()
    replay = setup.client.post(_PURCHASE, headers=key, json=purchase_body)
    assert replay.status_code == 201 and replay.json() == receipt
    with Session(pg_engine) as session:
        row = session.scalars(select(FinanceShareCapitalPurchase)).one()
        assert str(row.id) == receipt["purchase_id"] and row.member_identity_id == member_id
        assert row.membership_id == membership_id and row.branch_organization_id == setup.branch_id
        assert row.source_wallet_id == wallet_id and row.amount_minor == SHARE_UNIT_PRICE_MINOR
        journal = session.get(FinanceJournalBatch, row.journal_batch_id)
        audit = session.get(AuditRecord, row.created_audit_id)
        assert journal is not None and journal.source_type == SHARE_CAPITAL_PURCHASE_SOURCE
        assert (
            audit is not None
            and audit.actor_id == member_id
            and journal.audit_record_id == audit.id
        )
        wallet = session.get(FinanceWallet, wallet_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert wallet is not None and wallet.identity_id == member_id
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (0, 0)
        entries = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == row.journal_batch_id
            )
        ).all()
        assert {(line.direction, line.amount_minor) for line in entries} == {
            ("debit", SHARE_UNIT_PRICE_MINOR),
            ("credit", SHARE_UNIT_PRICE_MINOR),
        }
        debit = next(line for line in entries if line.direction == "debit")
        assert debit.account_id == wallet.ledger_account_id
        assert (
            session.scalar(select(func.count()).select_from(FinanceGrowProgramTermsAcceptance)) == 1
        )

    logout = setup.client.post("/api/v1/auth/logout", headers=member, json={"audience": "client"})
    assert logout.status_code == 204
    assert setup.client.post(_PURCHASE, headers=key, json=purchase_body).status_code == 401
    assert setup.client.get(scoped_admin, params=scope, headers=admin).status_code == 200
