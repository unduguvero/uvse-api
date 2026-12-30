"""Prove exact dual review, preserved custody and protected cross-scope history."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionSubscription,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership, Organization
from uvse_api.domains.organizations.transfer_models import (
    MembershipTransfer,
    MembershipTransferVote,
)

_CLIENT = "/api/v1/client/community/membership-transfers"
_CONTEXT = "/api/v1/client/community/membership-context"
_ADMIN = "/api/v1/admin/community/membership-transfers"
pytestmark = pytest.mark.postgres


def test_membership_action_context_limits_destination_lookup_to_exact_active_cbo(
    setup: Setup, pg_engine: Engine
) -> None:
    member, _, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="lookup-member@example.test", group_id=setup.group_id
    )
    destination_id = uuid4()
    short_name_destinations = sorted((uuid4(), uuid4()))
    with Session(pg_engine) as session, session.begin():
        unrelated_foundation = Organization(
            id=uuid4(), kind="foundation", name="Synthetic other Foundation"
        )
        session.add(unrelated_foundation)
        session.flush()
        unrelated_branch = Organization(
            id=uuid4(),
            kind="branch",
            parent_id=unrelated_foundation.id,
            parent_kind="foundation",
            name="Synthetic other Branch",
        )
        session.add(unrelated_branch)
        session.flush()
        local_branch_name = session.get_one(Organization, setup.branch_id).name
        for organization_id, branch_id, state, name in (
            (destination_id, setup.branch_id, "active", "Synthetic named CBO"),
            (uuid4(), setup.branch_id, "inactive", "Synthetic named CBO"),
            (uuid4(), unrelated_branch.id, "active", "Synthetic named CBO"),
            (uuid4(), setup.branch_id, "active", "Synthetic named CBO Extra"),
            (short_name_destinations[0], setup.branch_id, "active", "A"),
            (short_name_destinations[1], setup.branch_id, "active", "A"),
        ):
            session.add(
                Organization(
                    id=organization_id,
                    kind="cbo",
                    parent_id=branch_id,
                    parent_kind="branch",
                    name=name,
                    state=state,
                    contact_email="private-directory@example.test",
                )
            )

    own = setup.client.get(_CONTEXT, headers=member)
    assert own.status_code == 200
    assert own.headers["Cache-Control"] == "no-store"
    assert own.json() == {
        "membership_id": str(membership_id),
        "membership_version": 1,
        "source_cbo_id": str(setup.cbo_id),
        "destinations": [],
        "next_destination_after": None,
    }
    matches = setup.client.get(
        _CONTEXT, headers=member, params={"destination_name": " synthetic named cbo "}
    )
    assert matches.status_code == 200
    assert matches.json()["destinations"] == [
        {
            "cbo_id": str(destination_id),
            "cbo_name": "Synthetic named CBO",
            "branch_name": local_branch_name,
        }
    ]
    assert (
        setup.client.get(
            _CONTEXT, headers=member, params={"destination_name": "Synthetic named"}
        ).json()["destinations"]
        == []
    )
    first = setup.client.get(
        _CONTEXT, headers=member, params={"destination_name": "a", "limit": 1}
    ).json()
    assert [item["cbo_id"] for item in first["destinations"]] == [str(short_name_destinations[0])]
    second = setup.client.get(
        _CONTEXT,
        headers=member,
        params={"destination_name": "a", "limit": 1, "after": first["next_destination_after"]},
    ).json()
    assert [item["cbo_id"] for item in second["destinations"]] == [str(short_name_destinations[1])]
    assert second["next_destination_after"] is None
    assert setup.client.get(_CONTEXT).status_code == 401


@pytest.mark.parametrize("cross_branch", [False, True])
def test_membership_transfer_requires_two_exact_admins_and_preserves_assets(
    setup: Setup, pg_engine: Engine, cross_branch: bool
) -> None:
    member, member_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="transferring-member@example.test", group_id=setup.group_id
    )
    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="out-of-case-member@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        destination_branch = setup.branch_id
        if cross_branch:
            branch = Organization(
                id=uuid4(),
                kind="branch",
                parent_id=setup.foundation_id,
                parent_kind="foundation",
                name="Synthetic destination Branch",
            )
            session.add(branch)
            session.flush()
            destination_branch = branch.id
        destination = Organization(
            id=uuid4(),
            kind="cbo",
            parent_id=destination_branch,
            parent_kind="branch",
            name="Synthetic destination CBO",
        )
        session.add(destination)
        session.flush()
        destination_id = destination.id
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=12_345
        )
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        office = ExecutiveAppointment(
            membership_id=membership_id,
            member_user_id=member_id,
            organization_id=setup.group_id,
            organization_kind="group",
            office="treasurer",
            appointed_by=member_id,
        )
        session.add(office)
        session.flush()
        office_id = office.id

    role, kind = ("branch_admin", "branch") if cross_branch else ("cbo_admin", "cbo")
    source_org = setup.branch_id if cross_branch else setup.cbo_id
    destination_org = destination_branch if cross_branch else destination_id
    source, _ = kyc_reviewer(pg_engine, role=role, organization_id=source_org, kind=kind)
    target, _ = kyc_reviewer(pg_engine, role=role, organization_id=destination_org, kind=kind)
    foundation, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    for headers in (member, source, target, foundation):
        _add_recent_totp_proof(pg_engine, headers)
    context = setup.client.get(
        _CONTEXT, headers=member, params={"destination_name": "Synthetic destination CBO"}
    )
    assert context.status_code == 200
    version = context.json()["membership_version"]
    assert [item["cbo_id"] for item in context.json()["destinations"]] == [str(destination_id)]
    assert setup.client.get(_CONTEXT, headers=source).status_code in {401, 403}
    body = {
        "destination_cbo_id": str(destination_id),
        "expected_source_version": version,
        "confirm_existing_ownership": True,
    }
    key = _key(member)
    opened = setup.client.post(_CLIENT, headers=key, json=body)
    assert opened.status_code == 201, opened.text
    receipt = opened.json()
    transfer_id = UUID(receipt["transfer_id"])
    endpoint = f"{_ADMIN}/{transfer_id}"
    terms = {"terms_sha256": receipt["terms_sha256"], "decision": "approved"}
    assert setup.client.get(_CLIENT, headers=outsider).json()["items"] == []
    assert setup.client.get(endpoint, headers=foundation).status_code == 404
    assert setup.client.get(endpoint, headers=target).json() == receipt
    assert setup.client.get(_ADMIN, headers=source).json()["items"] == [receipt]
    assert setup.client.get(_ADMIN, headers=target).json()["items"] == [receipt]
    pending = setup.client.post(f"{endpoint}/review", headers=source, json=terms)
    assert pending.status_code == 409, pending.text
    assert pending.json()["error"]["code"] == "membership_transfer_collective_commitments_pending"
    with Session(pg_engine) as session, session.begin():
        office_row = session.get_one(ExecutiveAppointment, office_id)
        office_row.revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
        office_row.state = "revoked"
        assert session.scalar(select(func.count()).select_from(MembershipTransferVote)) == 0
    first = setup.client.post(f"{endpoint}/review", headers=source, json=terms)
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "pending" and first.json()["approved_sides"] == ["source"]
    assert (
        setup.client.post(f"{endpoint}/review", headers=source, json=terms).json() == first.json()
    )
    with Session(pg_engine) as session, session.begin():
        assert session.get_one(Membership, membership_id).state == "active"
        obligation_id, subscription_id = uuid4(), uuid4()
        obligation_audit = append_audit(
            session,
            actor_type="system",
            action="test.membership_transfer.obligation_created",
            resource_type="finance_contribution_obligation",
            resource_id=obligation_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        subscription_audit = append_audit(
            session,
            actor_type="system",
            action="test.membership_transfer.subscription_approved",
            resource_type="finance_contribution_subscription",
            resource_id=subscription_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            ContributionObligation(
                id=obligation_id,
                organization_id=setup.group_id,
                organization_kind="group",
                created_by=member_id,
                created_audit_id=obligation_audit.id,
                title="Synthetic collective commitment",
                target_minor=3_000,
                enrollment_required=True,
            )
        )
        session.flush()
        session.add(
            ContributionSubscription(
                id=subscription_id,
                obligation_id=obligation_id,
                member_id=member_id,
                state="active",
                assigned_amount_minor=3_000,
                decision_audit_id=subscription_audit.id,
            )
        )
    blocked_final = setup.client.post(f"{endpoint}/review", headers=target, json=terms)
    assert blocked_final.status_code == 409, blocked_final.text
    assert (
        blocked_final.json()["error"]["code"]
        == "membership_transfer_collective_commitments_pending"
    )
    with Session(pg_engine) as session, session.begin():
        assert session.get_one(Membership, membership_id).state == "active"
        assert session.scalar(select(func.count()).select_from(MembershipTransferVote)) == 1
        session.get_one(ContributionSubscription, subscription_id).state = "cancelled"

    moved = setup.client.post(f"{endpoint}/review", headers=target, json=terms)
    assert moved.status_code == 200, moved.text
    completed = moved.json()
    assert completed["state"] == "approved" and completed["approved_sides"] == [
        "source",
        "destination",
    ]
    assert setup.client.post(f"{endpoint}/review", headers=target, json=terms).json() == completed
    assert setup.client.get(_CLIENT, headers=member).json()["items"] == [completed]
    with Session(pg_engine) as session:
        old = session.get_one(Membership, membership_id)
        new = session.get_one(Membership, UUID(completed["destination_membership_id"]))
        assert (old.state, old.group_id, old.cbo_id) == ("revoked", setup.group_id, setup.cbo_id)
        assert (new.state, new.user_id, new.cbo_id, new.group_id) == (
            "active",
            member_id,
            destination_id,
            None,
        )
        assert old.revoked_at == new.starts_at
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 12_345
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        assert session.get_one(MembershipTransfer, transfer_id).destination_membership_id == new.id
