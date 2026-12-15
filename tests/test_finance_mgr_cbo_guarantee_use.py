"""A governed CBO guarantee debits its exact general wallet once."""

from concurrent.futures import ThreadPoolExecutor
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_cbo_guarantee_terms import (
    _agreement_sha,
    _route,
    _run_wallet_recovery,
    _seed_cbo,
    _terms_body,
)
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_organization_savings_wallet_funding import _limits
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_mgr_cbo_guarantee_use, finance_requests
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
)
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeInstallment,
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt import current_rotation_strikes
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment

pytestmark = pytest.mark.postgres
_PAYMENT_SOURCE = "finance.contribution.mgr.cbo_guarantee_payment"


def _approver(engine: Engine, setup: Setup) -> tuple[dict[str, str], UUID]:
    actor, assignment = kyc_reviewer(
        engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    assert assignment is not None
    _add_recent_totp_proof(engine, actor)
    return actor, assignment


def test_cbo_guarantee_uses_exact_independent_approval_once_and_retains_original_debt(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case = recovery_case
    wallet_id, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    author, _ = _approver(pg_engine, setup)
    reviewer, reviewer_assignment = _approver(pg_engine, setup)
    linked, linked_assignment = _approver(pg_engine, setup)
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, branch)
    principal = 37_655
    terms = _terms_body(principal)
    proposal = setup.client.post(_route(case, "admin"), headers=author, json=terms)
    assert proposal.status_code == 200, proposal.text
    commitment_id = UUID(proposal.json()["commitment_id"])
    digest = proposal.json()["terms_sha256"]
    path = f"/api/v1/admin/grow/merry-go-round/cbo-guarantees/{commitment_id}/use"
    client = path.replace("/admin/", "/client/")
    approval = {"terms_sha256": digest}
    with Session(pg_engine) as session:
        original_journal_count = session.scalar(
            select(func.count()).select_from(FinanceJournalBatch)
        )
        original_own_balance = session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
        original_cycle_balance = session.get_one(ContributionCycle, case.cycle_id).collected_minor
    assert setup.client.post(path, headers=reviewer, json=approval).status_code == 409
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        voted = setup.client.post(
            f"{client.removesuffix('/use')}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", **approval},
        )
        assert voted.status_code == 200, voted.text
    assert setup.client.post(path, headers=reviewer, json=approval).status_code == 409
    agreement_sha = _agreement_sha(setup, case.actor, client.removesuffix("/use"))
    accepted = setup.client.post(
        f"{client.removesuffix('/use')}/assent",
        headers=case.actor[0],
        json={
            "decision": "accepted",
            "wallet_pin": "123456",
            "agreement_sha256": agreement_sha,
            **approval,
        },
    )
    assert accepted.status_code == 200 and accepted.json()["state"] == "ready_for_admin", (
        accepted.text
    )
    queue = "/api/v1/admin/grow/merry-go-round/cbo-guarantee-queue"
    reviewed = setup.client.get(queue, headers=reviewer)
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json() == {
        "items": [
            {
                "commitment_id": str(commitment_id),
                "obligation_id": str(case.obligation_id),
                "principal_minor": str(principal),
                "terms_sha256": digest,
                "state": "ready_for_admin",
                "office": None,
            }
        ],
        "next_after": None,
    }
    assert setup.client.get(queue, headers=author).json()["items"] == []
    assert setup.client.get(queue, headers=branch).status_code == 404
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(
                    identity_id=session.get_one(AdminAssignment, linked_assignment).user_id,
                    person_id=person.id,
                ),
                IdentityPersonBinding(identity_id=officers[0][1], person_id=person.id),
            ]
        )
        hold = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test.mgr.cbo_guarantee",
            source_id=uuid4(),
            amount_minor=20_000,
        )
        hold_id = hold.id
    for wrong in (author, linked, branch):
        denied = setup.client.post(path, headers=wrong, json=approval)
        assert denied.status_code == 404, denied.text
    blocked = setup.client.post(path, headers=reviewer, json=approval)
    assert blocked.status_code == 409, blocked.text
    with Session(pg_engine) as session, session.begin():
        assert session.get(MerryGoRoundCboGuaranteeUse, commitment_id) is None
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == original_journal_count
        )
        assert release_hold(session, hold_id=hold_id)
    assert setup.client.get(queue, headers=reviewer).json()["items"] == reviewed.json()["items"]
    assert setup.client.get(queue, headers=linked).json()["items"] == []
    savings = "/api/v1/client/finance/personal-savings"
    savings_body = {"amount_minor": 1000, "wallet_pin": "123456"}
    funded = setup.client.post(f"{savings}/funding", headers=_key(case.actor), json=savings_body)
    assert funded.status_code == 201, funded.text
    changed = setup.client.post(path, headers=reviewer, json=approval)
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "mgr_cbo_guarantee_terms_not_ready"
    )
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundCboGuaranteeUse, commitment_id) is None
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000
        position = read_personal_savings_position(session, owner_identity_id=case.actor[1])
        assert position.principal_minor == 1000
    withdrew = setup.client.post(
        f"{savings}/withdrawals", headers=_key(case.actor), json=savings_body
    )
    assert withdrew.status_code == 201, withdrew.text

    _limits(pg_engine, organization_limit=40_000)
    original_post = finance_mgr_cbo_guarantee_use.post_contribution_payment

    def reject_orphan(session: Session, **_kwargs: object) -> ContributionPaymentAllocation:
        with (
            pytest.raises(DBAPIError, match="exact posted use and unpaid schedule"),
            session.begin_nested(),
        ):
            session.execute(text("SET CONSTRAINTS mgr_cbo_guarantee_use_proof IMMEDIATE"))
        raise JourneyError("test_approval_rolled_back", 409)

    with monkeypatch.context() as orphan:
        orphan.setattr(finance_mgr_cbo_guarantee_use, "post_contribution_payment", reject_orphan)
        denied = setup.client.post(path, headers=reviewer, json=approval)
        assert (
            denied.status_code == 409
            and denied.json()["error"]["code"] == "test_approval_rolled_back"
        )
    assert finance_mgr_cbo_guarantee_use.post_contribution_payment is original_post
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundCboGuaranteeUse, commitment_id) is None

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as competitor, competitor.begin():
            lock_wallet_debit_admission(competitor, wallet_id)
            in_flight = executor.submit(setup.client.post, path, headers=reviewer, json=approval)
            busy = in_flight.result(timeout=45)
            assert (
                busy.status_code == 409
                and busy.json()["error"]["code"] == "mgr_cbo_guarantee_source_busy"
            )
    posted = setup.client.post(path, headers=reviewer, json=approval)
    replayed = setup.client.post(path, headers=reviewer, json=approval)
    assert posted.status_code == replayed.status_code == 200, (posted.text, replayed.text)
    saved = posted.json()
    assert replayed.json() == saved and saved["principal_minor"] == str(principal)
    stored_terms = terms["installments"]
    assert isinstance(stored_terms, list)
    assert saved["installments"] == [
        {"ordinal": index, **installment} for index, installment in enumerate(stored_terms, start=1)
    ]
    assert setup.client.get(client, headers=case.actor[0]).json() == saved
    assert setup.client.get(client, headers=case.other[0]).status_code == 404
    assert setup.client.get(path, headers=author).status_code == 404
    assert setup.client.get(path, headers=reviewer).json() == saved
    with Session(pg_engine) as session:
        use = session.get_one(MerryGoRoundCboGuaranteeUse, commitment_id)
        assert use.state == "posted" and use.principal_minor == principal
        assert use.debit_limit_policy_id is not None
        assert (
            use.source_wallet_id == wallet_id and str(use.allocation_id) == saved["allocation_id"]
        )
        installments = session.scalars(
            select(MerryGoRoundCboGuaranteeInstallment)
            .where(MerryGoRoundCboGuaranteeInstallment.commitment_id == commitment_id)
            .order_by(MerryGoRoundCboGuaranteeInstallment.ordinal)
        ).all()
        assert sum(item.amount_minor for item in installments) == principal
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == _PAYMENT_SOURCE)
            )
            == 1
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000 - principal
        assert (
            session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
            == original_own_balance
        )
        assert (
            session.get_one(ContributionCycle, case.cycle_id).collected_minor
            == original_cycle_balance + principal
        )
        assert (
            session.get_one(ContributionPaymentCommand, use.payment_command_id).funding_basis
            == "overdue_cbo_guarantee"
        )
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(use.allocation_id)))
            is True
        )
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 1
        )
        wallet = session.get_one(FinanceWallet, wallet_id)
        assert (
            authorize_wallet_debit(
                session, source=wallet, total_debit_minor=2345, environment="test"
            )
            == use.debit_limit_policy_id
        )
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session, source=wallet, total_debit_minor=2346, environment="test"
            )

    with (
        pytest.raises(DBAPIError, match="exact posted use and unpaid schedule"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text("""
            INSERT INTO uvse_finance_journal_entry
                (id, journal_batch_id, line_number, account_id, direction, amount_minor, currency)
            SELECT gen_random_uuid(), journal_batch_id, line_number + 2, account_id, direction, amount_minor, currency
            FROM uvse_finance_journal_entry WHERE journal_batch_id = :journal
        """),
            {"journal": UUID(saved["journal_batch_id"])},
        )
    with (
        pytest.raises(DBAPIError, match="written installments are immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        installment = session.get_one(MerryGoRoundCboGuaranteeInstallment, (commitment_id, 1))
        installment.amount_minor += 1
    with Session(pg_engine) as session, session.begin():
        reviewer_grant = session.get_one(AdminAssignment, reviewer_assignment)
        revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
        reviewer_grant.state = "revoked"
        reviewer_grant.revoked_at = revoked_at
    assert setup.client.post(path, headers=reviewer, json=approval).status_code == 404
    assert setup.client.get(client, headers=case.actor[0]).json() == saved
    with Session(pg_engine) as session:
        use = session.get_one(MerryGoRoundCboGuaranteeUse, commitment_id)
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(use.allocation_id)))
            is True
        )


def test_cbo_guarantee_leaves_available_ordinary_savings_untouched(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case = recovery_case
    wallet_id, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    savings = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers=_key(case.actor),
        json={"amount_minor": 5000, "wallet_pin": "123456"},
    )
    assert savings.status_code == 201, savings.text
    principal = 32_655
    proposal = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(principal))
    assert proposal.status_code == 200, proposal.text
    agreement = proposal.json()
    commitment_id = UUID(agreement["commitment_id"])
    ref = {"terms_sha256": agreement["terms_sha256"]}
    client = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        voted = setup.client.post(
            f"{client}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", **ref},
        )
        assert voted.status_code == 200, voted.text
    agreement_sha = _agreement_sha(setup, case.actor, client)
    accepted = setup.client.post(
        f"{client}/assent",
        headers=case.actor[0],
        json={
            "decision": "accepted",
            "wallet_pin": "123456",
            "agreement_sha256": agreement_sha,
            **ref,
        },
    )
    assert accepted.status_code == 200 and accepted.json()["state"] == "ready_for_admin", (
        accepted.text
    )
    approver, _ = _approver(pg_engine, setup)
    used = setup.client.post(
        f"{client.replace('/client/', '/admin/')}/use", headers=approver, json=ref
    )
    assert used.status_code == 200, used.text
    assert used.json()["principal_minor"] == str(principal)
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000 - principal
        assert session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor == 7_655
        assert (
            read_personal_savings_position(session, owner_identity_id=case.actor[1]).principal_minor
            == 5000
        )
        assert session.get_one(ContributionCycle, case.cycle_id).collected_minor == 45_000
        use = session.get_one(MerryGoRoundCboGuaranteeUse, commitment_id)
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(use.allocation_id)))
            is True
        )
