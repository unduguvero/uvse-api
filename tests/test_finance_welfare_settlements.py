"""Welfare settlements apply dual approval once and preserve disclosed custody."""

from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from pydantic import SecretStr
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_welfare_contributions import record_synthetic_welfare_contribution
from test_finance_welfare_contributions import welfare_pin_settings as welfare_pin_settings
from test_finance_welfare_funds import legacy_welfare_proposal
from test_finance_welfare_uses import _admin, _body, _custodied_body, _open, _read_evidence
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.eligibility import evaluate_member_eligibility
from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.welfare.custody import close_expired_welfare_funds
from uvse_api.domains.finance.welfare.funding_models import WelfareContribution
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.settlement_models import (
    WELFARE_SETTLEMENT_SOURCE,
    WelfareSettlement,
)
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase, WelfareUseDecision
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent

pytestmark = [pytest.mark.postgres, pytest.mark.usefixtures("welfare_pin_settings")]


def _key(actor: dict[str, str]) -> dict[str, str]:
    return {**actor, "Idempotency-Key": token_urlsafe(24)}


def _make_case(
    setup: Setup,
    path: str,
    leader: dict[str, str],
    amount: int,
    *,
    kind: str = "payout",
) -> tuple[str, dict[str, str]]:
    result = setup.client.post(
        f"{path}/use-cases",
        headers=_key(leader),
        json=_custodied_body(setup, path, leader, amount, kind=kind),
    )
    assert result.status_code == 201, result.text
    row = result.json()
    return f"{path}/use-cases/{row['case_id']}", {"case_sha256": row["case_sha256"]}


def _approve(setup: Setup, case: str, data: dict[str, str], actor: dict[str, str]) -> None:
    _read_evidence(setup, case, actor)
    response = setup.client.put(
        f"{case}/decision", json={**data, "decision": "approved"}, headers=actor
    )
    assert response.status_code == 200, response.text


def _wallet(engine: Engine, beneficiary: UUID) -> UUID:
    with Session(engine) as session, session.begin():
        return _fund_synthetic_personal_wallet(session, identity_id=beneficiary, amount_minor=100)


def _restrict_debits(engine: Engine, branch_id: UUID, assignment_id: UUID) -> None:
    with Session(engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        admin = session.get_one(AdminAssignment, assignment_id).user_id
        policy_id = uuid4()
        audits = [
            append_audit(
                session,
                actor_type="user",
                actor_id=admin,
                action=action,
                resource_type="finance_eligibility_policy",
                resource_id=policy_id,
                scope_id=branch_id,
                request_id=uuid4(),
                outcome="success",
            )
            for action in (
                "finance.eligibility_policy.draft.created",
                "finance.eligibility_policy.published",
            )
        ]
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=branch_id,
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=now,
                created_by=admin,
                created_audit_record_id=audits[0].id,
                published_audit_record_id=audits[1].id,
                created_at=now,
                published_at=now,
                effective_at=now,
            )
        )


def test_posted_welfare_amount_counts_once_and_target_stays_met(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, branch_grant = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    other_branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=1000)
    wallet_id = _wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
    _restrict_debits(pg_engine, setup.branch_id, branch_grant)
    assert setup.client.get(path, headers=leader).json()["target_met"] is True
    first, first_data = _make_case(setup, path, leader, 600)
    _approve(setup, first, first_data, cbo)
    without_mfa, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    denied_digest = setup.client.post(
        f"{first}/settlement",
        json={"case_sha256": "0" * 64},
        headers=_key(without_mfa),
    )
    assert denied_digest.status_code == 403
    assert denied_digest.json()["error"]["code"] == "mfa_recent_proof_required"
    pending = setup.client.post(f"{first}/settlement", json=first_data, headers=_key(branch))
    assert pending.status_code == 409
    assert pending.json()["error"]["code"] == "finance_welfare_dual_approval_required"
    _approve(setup, first, first_data, branch)
    assert (
        setup.client.post(f"{first}/settlement", json=first_data, headers=_key(cbo)).status_code
        == 403
    )
    denied = setup.client.post(f"{first}/settlement", json=first_data, headers=_key(other_branch))
    assert denied.status_code == 403
    key = _key(branch)
    wrong_evidence_key = application.get_settings().model_copy(
        update={"private_asset_encryption_key": SecretStr(urlsafe_b64encode(b"r" * 32).decode())}
    )
    with monkeypatch.context() as scope:
        scope.setattr(application, "get_settings", lambda: wrong_evidence_key)
        unreadable = setup.client.post(f"{first}/settlement", json=first_data, headers=key)
    assert unreadable.status_code == 503
    assert unreadable.json()["error"]["code"] == "finance_welfare_evidence_unavailable"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(WelfareSettlement)) == 0
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 100
    with ThreadPoolExecutor(max_workers=2) as threads:
        calls = [
            threads.submit(setup.client.post, f"{first}/settlement", json=first_data, headers=key)
            for _ in range(2)
        ]
        responses = [call.result(timeout=10) for call in calls]
    assert all(item.status_code == 200 for item in responses), [item.text for item in responses]
    assert responses[0].json() == responses[1].json()
    with monkeypatch.context() as scope:
        scope.setattr(application, "get_settings", lambda: wrong_evidence_key)
        assert (
            setup.client.post(f"{first}/settlement", json=first_data, headers=key).json()
            == responses[0].json()
        )
    assert (
        setup.client.post(f"{first}/settlement", json=first_data, headers=_key(branch)).json()
        == responses[0].json()
    )
    first_read = setup.client.get(first, headers=leader)
    assert first_read.status_code == 200 and first_read.json()["state"] == "posted"
    assert first_read.json()["journal_batch_id"] == responses[0].json()["journal_batch_id"]
    fund_view = setup.client.get(path, headers=leader).json()
    assert fund_view["restricted_balance_minor"] == "400"
    assert fund_view["recognized_funding_minor"] == "1000"
    assert fund_view["target_met"] is True

    # The posted amount is subtracted from cash, and the outstanding case only
    # is subtracted from reservations. A new case can still spend the remainder.
    second, second_data = _make_case(setup, path, leader, 400)
    over = setup.client.post(f"{path}/use-cases", json=_body(1), headers=_key(leader))
    assert over.status_code == 409
    assert over.json()["error"]["code"] == "finance_welfare_unencumbered_balance_required"
    _approve(setup, second, second_data, branch)
    _approve(setup, second, second_data, cbo)
    conflict = setup.client.post(f"{second}/settlement", json=second_data, headers=key)
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"
    result = setup.client.post(f"{second}/settlement", json=second_data, headers=_key(branch))
    assert result.status_code == 200, result.text
    assert setup.client.get(path, headers=leader).json()["restricted_balance_minor"] == "0"
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1100
        wallet = session.get_one(FinanceWallet, wallet_id)
        fund = session.get_one(WelfareFund, fund_id)
        form = session.get_one(WelfareFundProposal, fund_id)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        member = SqlOrganizationAuthority(session).membership(
            form.beneficiary_membership_id,
            beneficiary,
            now=now,
        )
        assert member is not None
        restriction = evaluate_member_eligibility(
            session,
            membership=member,
            branch_organization_id=setup.branch_id,
            kyc_verified_for_scope=False,
            now=now,
        )
        assert restriction.pending_requirements == ("kyc",)
        receipts = list(session.scalars(select(WelfareSettlement)))
        assert len(receipts) == 2
        for posted in receipts:
            journal = session.get_one(FinanceJournalBatch, posted.journal_batch_id)
            assert (journal.source_type, journal.source_id, journal.audit_record_id) == (
                WELFARE_SETTLEMENT_SOURCE,
                posted.case_id,
                posted.audit_id,
            )
            assert set(
                session.execute(
                    select(
                        FinanceJournalEntry.account_id,
                        FinanceJournalEntry.direction,
                        FinanceJournalEntry.amount_minor,
                    ).where(FinanceJournalEntry.journal_batch_id == journal.id)
                )
            ) == {
                (fund.ledger_account_id, "debit", posted.amount_minor),
                (wallet.ledger_account_id, "credit", posted.amount_minor),
            }
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(OutboxEvent)
                    .where(OutboxEvent.audit_record_id == posted.audit_id)
                )
                == 1
            )
    with (
        pytest.raises(DBAPIError, match="Private welfare proposal evidence requires retention"),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0164_grow_matching_claim_files")


def _wait_past(engine: Engine, deadline: datetime) -> None:
    stop = monotonic() + 75
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        while True:
            now = connection.execute(select(func.clock_timestamp())).scalar_one()
            if now >= deadline:
                return
            assert monotonic() < stop
            sleep(0.05)


def test_legacy_approved_welfare_case_is_held_after_private_evidence_upgrade(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, leader_assignment = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_assignment = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, branch_assignment = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    fund_path, fund_id, beneficiary = legacy_welfare_proposal(
        setup, pg_engine, leader_assignment, target=1000, opened=True
    )
    _wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0164_grow_matching_claim_files")

    case_id, evidence_id = uuid4(), uuid4()
    evidence_sha256 = "e" * 64
    with Session(pg_engine) as session, session.begin():
        proposal = session.get_one(WelfareFundProposal, fund_id)
        requester = session.get_one(AdminAssignment, leader_assignment).user_id
        case_sha256 = sha256(
            "\0".join(
                (
                    "uvse.welfare.use.v1",
                    str(fund_id),
                    proposal.terms_sha256,
                    "",
                    str(requester),
                    str(leader_assignment),
                    "payout",
                    "500",
                    str(evidence_id),
                    evidence_sha256,
                )
            ).encode("utf8")
        ).hexdigest()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=requester,
            action="finance.welfare.use.requested",
            resource_type="finance_welfare_use_case",
            resource_id=case_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "terms_sha256": f"sha256:{case_sha256}",
                "assignment_id": str(leader_assignment),
            },
        )
        session.execute(
            text("""
                INSERT INTO uvse_finance_welfare_use_case
                    (id, fund_id, requester_id, requester_assignment_id, kind, amount_minor,
                     evidence_id, evidence_sha256, case_sha256, requested_at, audit_id)
                VALUES (:id, :fund, :requester, :assignment, 'payout', 500, :evidence, :evidence_sha256,
                        :case_sha256, clock_timestamp(), :audit)
            """),
            {
                "id": case_id,
                "fund": fund_id,
                "requester": requester,
                "assignment": leader_assignment,
                "evidence": evidence_id,
                "evidence_sha256": evidence_sha256,
                "case_sha256": case_sha256,
                "audit": audit.id,
            },
        )
        for side, assignment, scope in (
            ("cbo", cbo_assignment, setup.cbo_id),
            ("branch", branch_assignment, setup.branch_id),
        ):
            reviewer = session.get_one(AdminAssignment, assignment).user_id
            vote = append_audit(
                session,
                actor_type="user",
                actor_id=reviewer,
                action="finance.welfare.use.decided",
                resource_type="finance_welfare_use_case",
                resource_id=case_id,
                scope_id=scope,
                request_id=uuid4(),
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{case_sha256}",
                    "assignment_id": str(assignment),
                    "state": "approved",
                    "purpose": side,
                },
            )
            session.execute(
                text("""
                    INSERT INTO uvse_finance_welfare_use_decision
                        (id, case_id, reviewer_id, reviewer_assignment_id, side, decision,
                         case_sha256, decided_at, audit_id)
                    VALUES (:id, :case, :reviewer, :assignment, :side, 'approved',
                            :case_sha256, clock_timestamp(), :audit)
                """),
                {
                    "id": uuid4(),
                    "case": case_id,
                    "reviewer": reviewer,
                    "assignment": assignment,
                    "side": side,
                    "case_sha256": case_sha256,
                    "audit": vote.id,
                },
            )
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    case_path = f"{fund_path}/use-cases/{case_id}"
    assert setup.client.get(f"{case_path}/evidence", headers=cbo).status_code == 404
    earlier = setup.client.put(
        f"{case_path}/decision",
        json={"case_sha256": case_sha256, "decision": "approved"},
        headers=cbo,
    )
    assert earlier.status_code == 200, earlier.text
    blocked = setup.client.post(
        f"{case_path}/settlement", json={"case_sha256": case_sha256}, headers=_key(branch)
    )
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "finance_welfare_evidence_review_required"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(WelfareSettlement)) == 0
    with (
        pytest.raises(DBAPIError, match="Private welfare evidence requires retention"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, "0164_grow_matching_claim_files")


def test_lapsed_ordinary_case_cannot_spend_disclosed_closed_residual(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    allowed, fund_id, deadline, beneficiary = _open(
        setup,
        pg_engine,
        leader,
        target=800,
        residual=True,
        deadline_seconds=60,
    )
    hold_only, hold_id, hold_deadline, _ = _open(
        setup,
        pg_engine,
        leader,
        target=800,
        deadline_seconds=60,
    )
    wallet_id = _wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
    record_synthetic_welfare_contribution(setup, pg_engine, hold_id, 1000)
    lapse, data = _make_case(setup, allowed, leader, 850)
    _approve(setup, lapse, data, cbo)
    _approve(setup, lapse, data, branch)
    _wait_past(pg_engine, max(deadline, hold_deadline))
    failed = setup.client.post(f"{lapse}/settlement", json=data, headers=_key(branch))
    assert (
        failed.status_code == 409
        and failed.json()["error"]["code"] == "finance_welfare_fund_closed"
    )
    assert close_expired_welfare_funds(pg_engine, environment="test") == 2
    blocked = setup.client.post(
        f"{hold_only}/use-cases",
        json=_body(200, kind="residual_beneficiary"),
        headers=_key(leader),
    )
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == (
        "finance_welfare_residual_use_not_disclosed"
    )
    residual, body = _make_case(setup, allowed, leader, 800, kind="residual_beneficiary")
    _approve(setup, residual, body, cbo)
    _approve(setup, residual, body, branch)
    posted = setup.client.post(f"{residual}/settlement", json=body, headers=_key(branch))
    assert posted.status_code == 200, posted.text
    assert posted.json()["kind"] == "residual_beneficiary"
    assert setup.client.get(allowed, headers=leader).json()["restricted_balance_minor"] == "200"
    assert setup.client.get(hold_only, headers=leader).json()["restricted_balance_minor"] == "1000"
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 900


def _post_raw(session: Session, fund_id: UUID, case_id: UUID, wallet_id: UUID) -> None:
    record = session.get_one(WelfareUseCase, case_id)
    fund = session.get_one(WelfareFund, fund_id)
    form = session.get_one(WelfareFundProposal, fund_id)
    wallet = session.get_one(FinanceWallet, wallet_id)
    choices = {
        item.side: item
        for item in session.scalars(
            select(WelfareUseDecision).where(WelfareUseDecision.case_id == case_id)
        )
    }
    cbo, branch = choices["cbo"], choices["branch"]
    fingerprint = sha256(
        "\0".join(
            str(value)
            for value in (
                "uvse.welfare.settlement.v1",
                form.id,
                record.id,
                record.case_sha256,
                record.audit_id,
                cbo.audit_id,
                branch.audit_id,
                branch.reviewer_assignment_id,
                form.beneficiary_id,
                wallet.id,
                wallet.ledger_account_id,
                record.amount_minor,
            )
        ).encode("ascii")
    ).hexdigest()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=branch.reviewer_id,
        action=WELFARE_SETTLEMENT_SOURCE,
        resource_type="finance_welfare_use_case",
        resource_id=case_id,
        scope_id=form.branch_id,
        request_id=uuid4(),
        outcome="success",
        details={
            "state": "posted",
            "amount_minor": record.amount_minor,
            "terms_sha256": f"sha256:{fingerprint}",
            "assignment_id": str(branch.reviewer_assignment_id),
        },
    )
    now = session.execute(select(func.clock_timestamp())).scalar_one()
    journal = post_journal(
        session,
        source_type=WELFARE_SETTLEMENT_SOURCE,
        source_id=case_id,
        audit_record_id=audit.id,
        posted_at=now,
        lines=(
            JournalLine(fund.ledger_account_id, "debit", record.amount_minor),
            JournalLine(wallet.ledger_account_id, "credit", record.amount_minor),
        ),
    )
    session.add(
        WelfareSettlement(
            case_id=case_id,
            fund_id=fund_id,
            cbo_decision_id=cbo.id,
            branch_decision_id=branch.id,
            wallet_id=wallet.id,
            wallet_ledger_account_id=wallet.ledger_account_id,
            amount_minor=record.amount_minor,
            posted_at=now,
            journal_batch_id=journal,
            audit_id=audit.id,
        )
    )
    session.flush()


def test_wallet_chart_binding_and_current_independence_cannot_drift(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_grant = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=500, partial=True)
    wallet_id = _wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 400)
    case, data = _make_case(setup, path, leader, 200)
    _approve(setup, case, data, cbo)
    _approve(setup, case, data, branch)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, wallet_id)
        original = wallet.ledger_account_id
        wallet.ledger_account_id = ensure_account(
            session,
            code="test:welfare:wrong-liability",
            name="Synthetic other liability",
            account_type="liability",
            normal_side="credit",
        )
    denied = setup.client.post(f"{case}/settlement", json=data, headers=_key(branch))
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_welfare_beneficiary_wallet_required"
    with (
        pytest.raises(DBAPIError, match="exact beneficiary wallet"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        _post_raw(session, fund_id, UUID(case.rsplit("/", 1)[-1]), wallet_id)
    with Session(pg_engine) as session, session.begin():
        session.get_one(FinanceWallet, wallet_id).ledger_account_id = original
        other = session.get_one(AdminAssignment, cbo_grant).user_id
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        person_id = person.id
        session.add_all(
            IdentityPersonBinding(person_id=person.id, identity_id=who)
            for who in (other, beneficiary)
        )
    denied = setup.client.post(f"{case}/settlement", json=data, headers=_key(branch))
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "finance_welfare_review_independence_required"
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        link_id = uuid4()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=other,
            action="identity.link.accepted",
            resource_type="identity_link_request",
            resource_id=link_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            IdentityLinkRequest(
                id=link_id,
                kind="link",
                state="accepted",
                requester_id=beneficiary,
                target_id=other,
                requester_audience="client",
                target_audience="admin",
                person_id=person_id,
                audit_record_id=audit.id,
                created_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=9),
                accepted_at=now,
            )
        )
        session.flush()
        session.add_all(
            IdentityPersonEvent(
                person_id=person_id,
                identity_id=identity_id,
                request_id=link_id,
                event_type="linked",
                actor_id=other,
                audience=audience,
                audit_record_id=audit.id,
            )
            for identity_id, audience in ((beneficiary, "client"), (other, "admin"))
        )
        session.execute(
            delete(IdentityPersonBinding).where(IdentityPersonBinding.person_id == person_id)
        )
    historical = setup.client.post(f"{case}/settlement", json=data, headers=_key(branch))
    assert historical.status_code == 403
    assert historical.json()["error"]["code"] == "finance_welfare_review_independence_required"
    assert setup.client.get(path, headers=leader).json()["restricted_balance_minor"] == "400"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(WelfareSettlement)) == 0
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 100


def test_upgrade_does_not_recognize_legacy_unattributed_welfare_credits(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    leader, assignment = _admin(pg_engine, "group_leader", setup.group_id, "group")
    path, fund_id, beneficiary = legacy_welfare_proposal(
        setup, pg_engine, assignment, target=500, partial=True, opened=True
    )
    wallet = _wallet(pg_engine, beneficiary)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0131_welfare_wallet_funding")
    with (
        pytest.raises(DBAPIError, match="Welfare custody requires a governed settlement"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        fund = session.get_one(WelfareFund, fund_id)
        recipient = session.get_one(FinanceWallet, wallet)
        audit = append_audit(
            session,
            actor_type="system",
            action=WELFARE_SETTLEMENT_SOURCE,
            resource_type="finance_welfare_use_case",
            resource_id=uuid4(),
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type=WELFARE_SETTLEMENT_SOURCE,
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(fund.ledger_account_id, "debit", 1),
                JournalLine(recipient.ledger_account_id, "credit", 1),
            ),
        )
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0128_welfare_use_decisions")
    with Session(pg_engine) as session, session.begin():
        fund = session.get_one(WelfareFund, fund_id)
        source = ensure_account(
            session,
            code="test:welfare:historic-fixture",
            name="Synthetic historical credit",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.welfare_custody",
            resource_type="finance_welfare_fund",
            resource_id=fund_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.welfare.historical",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(source, "debit", 1000),
                JournalLine(fund.ledger_account_id, "credit", 1000),
            ),
        )
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    status = setup.client.get(path, headers=leader)
    assert status.status_code == 409
    assert status.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
    refused = setup.client.post(f"{path}/use-cases", headers=_key(leader), json=_body(100))
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
    with pg_engine.begin() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_welfare_settlement")) == 0


def _post_fixture_payout(
    setup: Setup,
    engine: Engine,
    path: str,
    leader: dict[str, str],
) -> UUID:
    cbo, _ = _admin(engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(engine, "branch_admin", setup.branch_id, "branch")
    case, data = _make_case(setup, path, leader, 200)
    _approve(setup, case, data, cbo)
    _approve(setup, case, data, branch)
    response = setup.client.post(f"{case}/settlement", json=data, headers=_key(branch))
    assert response.status_code == 200, response.text
    return UUID(response.json()["journal_batch_id"])


def _additional_fixture_account(session: Session, suffix: str) -> UUID:
    return ensure_account(
        session,
        code=f"test:welfare:journal-fault:{suffix}",
        name="Synthetic unrelated account",
        account_type="asset",
        normal_side="debit",
    )


def _copy_fixture_lines(session: Session, batch_id: UUID, *, unrelated: bool) -> None:
    originals = list(
        session.scalars(
            select(FinanceJournalEntry)
            .where(FinanceJournalEntry.journal_batch_id == batch_id)
            .order_by(FinanceJournalEntry.line_number)
        )
    )
    assert len(originals) == 2
    for index, line in enumerate(originals, start=3):
        account = _additional_fixture_account(session, str(index)) if unrelated else line.account_id
        session.add(
            FinanceJournalEntry(
                account_id=account,
                journal_batch_id=batch_id,
                line_number=index,
                direction=line.direction,
                amount_minor=line.amount_minor,
            )
        )
    session.flush()


def test_settled_welfare_journal_rejects_appending_any_ledger_line(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    fund_path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=400)
    _wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 500)
    batch_id = _post_fixture_payout(setup, pg_engine, fund_path, leader)
    with (
        pytest.raises(DBAPIError, match="original two journal lines"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.add(
            FinanceJournalEntry(
                account_id=_additional_fixture_account(session, "credit"),
                journal_batch_id=batch_id,
                line_number=3,
                direction="credit",
                amount_minor=1,
            )
        )
    for unrelated in (False, True):
        with (
            pytest.raises(DBAPIError, match="original two journal lines"),
            Session(pg_engine) as session,
            session.begin(),
        ):
            _copy_fixture_lines(session, batch_id, unrelated=unrelated)
    assert setup.client.get(fund_path, headers=leader).json()["restricted_balance_minor"] == "300"


@pytest.mark.parametrize(
    "settlement", [False, True], ids=["duplicate-funding", "off-custody-settlement"]
)
def test_reconciliation_refuses_malformed_historical_welfare_receipt_batches(
    setup: Setup,
    pg_engine: Engine,
    settlement: bool,
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    fund_path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=400)
    _wallet(pg_engine, beneficiary)
    receipt = record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 500)
    if settlement:
        batch_id = _post_fixture_payout(setup, pg_engine, fund_path, leader)
        fence = "welfare_settlement_entry_proof"
    else:
        with Session(pg_engine) as session:
            batch_id = session.get_one(
                WelfareContribution, UUID(receipt["contribution_id"])
            ).journal_batch_id
        fence = "uvse_welfare_credit_receipt"

    # Represent older malformed receipts with one narrowly disabled trigger on
    # this disposable database. Restore the trigger before reading the fund.
    with Session(pg_engine) as session, session.begin():
        session.execute(text(f"ALTER TABLE uvse_finance_journal_entry DISABLE TRIGGER {fence}"))
        _copy_fixture_lines(session, batch_id, unrelated=settlement)
        session.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
        session.execute(text(f"ALTER TABLE uvse_finance_journal_entry ENABLE TRIGGER {fence}"))

    status = setup.client.get(fund_path, headers=leader)
    assert status.status_code == 409
    assert status.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
    new_case = setup.client.post(f"{fund_path}/use-cases", headers=_key(leader), json=_body(1))
    assert new_case.status_code == 409
    assert new_case.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
