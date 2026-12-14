"""Fence reconciliation evidence and decisions with current platform authority."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_provider_statement_worker
from uvse_api.api.journeys.finance_provider_statement_worker import (
    dispatch_provider_statement_reconciliation_jobs,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceProviderStatementCase,
    FinanceProviderStatementRun,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import execute_job

_STATEMENTS = "/api/v1/admin/finance/provider-statements"
_CASES = "/api/v1/admin/finance/provider-statement-cases"


def _second_operator(engine: Engine) -> dict[str, str]:
    token = token_urlsafe(32)
    with Session(engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        person = Identity(
            email="statement-redrive-second@example.test", status="active", activated_at=now
        )
        session.add(person)
        session.flush()
        legal = get_legal_policy(session)
        legal.record_consents(
            person.id,
            tuple(
                AcceptedLegalReference(
                    row.id, row.document_type, row.version, row.content_hash, True
                )
                for row in legal.current_documents()
            ),
            uuid4(),
        )
        grant = PlatformGrant(user_id=person.id, status="active", starts_at=now)
        session.add(grant)
        session.flush()
        session.add(
            IdentitySession(
                user_id=person.id,
                platform_grant_id=grant.id,
                security_version=person.security_version,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                created_at=now,
                expires_at=now + timedelta(minutes=30),
            )
        )
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": token_urlsafe(24)}


@pytest.mark.postgres
@pytest.mark.parametrize("permanent", [False, True])
def test_provider_statement_redrive_is_audited_scoped_and_fenced(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, permanent: bool
) -> None:
    administrator = setup.admin_headers
    _add_recent_totp_proof(pg_engine, administrator)
    end = datetime.now(UTC) - timedelta(minutes=1)
    imported = setup.client.post(
        _STATEMENTS,
        headers=administrator,
        json={
            "provider_key": "mpesa_daraja_stk",
            "statement_reference": "SYNTHETIC-REDRIVE",
            "window_start": (end - timedelta(minutes=10)).isoformat(),
            "window_end": end.isoformat(),
            "records": [],
        },
    )
    assert imported.status_code == 201, imported.text
    batch_id = imported.json()["batch_id"]
    path = f"{_STATEMENTS}/{batch_id}/redrive"
    scoped_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    assert setup.client.get(path, headers=scoped_admin).status_code == 403

    failed_leases = []

    def fail_before_matching(_session, lease):
        failed_leases.append(lease)
        if permanent:
            raise ValueError("synthetic invalid input")
        raise RuntimeError("synthetic temporary crash")

    with monkeypatch.context() as patch:
        patch.setattr(finance_provider_statement_worker, "_MAX_ATTEMPTS", 1)
        patch.setattr(
            finance_provider_statement_worker,
            "_execute_statement_reconciliation",
            fail_before_matching,
        )
        assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1

    snapshot = setup.client.get(path, headers=administrator)
    assert snapshot.status_code == 200, snapshot.text
    assert snapshot.json() == {
        "batch_id": batch_id,
        "attempt_count": 1,
        "lease_generation": 1,
        "job_status": "dead_letter",
        "redrive_available": not permanent,
    }
    payload = {"expected_lease_generation": 1}
    wrong_generation = setup.client.post(
        path,
        headers={**administrator, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_lease_generation": 2},
    )
    assert wrong_generation.status_code == 409
    if permanent:
        assert setup.client.post(path, headers=administrator, json=payload).status_code == 409
        assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 0
        return
    with Session(pg_engine) as session, session.begin():
        job = session.scalars(select(DurableJob)).one()
        job.attempts = 0
    assert not setup.client.get(path, headers=administrator).json()["redrive_available"]
    assert setup.client.post(path, headers=administrator, json=payload).status_code == 409
    with Session(pg_engine) as session, session.begin():
        job = session.scalars(select(DurableJob)).one()
        job.attempts = 2
    assert not setup.client.get(path, headers=administrator).json()["redrive_available"]
    with Session(pg_engine) as session, session.begin():
        job = session.scalars(select(DurableJob)).one()
        job.attempts = 1
        job.correlation_id = uuid4()
    assert setup.client.get(path, headers=administrator).status_code == 404
    with Session(pg_engine) as session, session.begin():
        job = session.scalars(select(DurableJob)).one()
        job.correlation_id = job.subject_id

    conflicting = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, conflicting)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(setup.client.post, path, headers=administrator, json=payload)
        second = pool.submit(setup.client.post, path, headers=conflicting, json=payload)
        outcomes = first.result(timeout=10), second.result(timeout=10)
    assert sorted(outcome.status_code for outcome in outcomes) == [200, 409]
    winning_headers = administrator if outcomes[0].status_code == 200 else conflicting
    receipt = next(outcome.json() for outcome in outcomes if outcome.status_code == 200)
    assert receipt["job_status"] == "pending" and receipt["attempt_count"] == 0
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 0
    with Session(pg_engine) as session, session.begin():
        assert not execute_job(session, failed_leases[0], fail_before_matching)
    assert setup.client.get(path, headers=administrator).json()["job_status"] == "completed"
    assert setup.client.post(path, headers=winning_headers, json=payload).json() == receipt
    with Session(pg_engine) as session:
        jobs = list(session.scalars(select(DurableJob)))
        assert len(jobs) == 1 and jobs[0].lease_generation == 2
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementRun)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        audit = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "finance.provider_statement.redriven")
        ).one()
        assert str(audit.resource_id) == batch_id
        assert audit.details == {
            "purpose": "sandbox_statement_reconciliation",
            "previous_state": "dead_letter",
            "count": 1,
            "version": 1,
        }
    with Session(pg_engine) as session, session.begin():
        # A stale administrative snapshot cannot re-open a committed reconciliation.
        job = session.scalars(select(DurableJob)).one()
        job.status = "dead_letter"
        job.completed_at = None
        job.result_type = None
        job.result_id = None
        job.last_error_code = "handler_failed"
    assert not setup.client.get(path, headers=administrator).json()["redrive_available"]


@pytest.mark.postgres
@pytest.mark.parametrize("operation", ["import", "claim", "read", "redrive"])
def test_platform_grant_revoked_while_reconciliation_request_is_waiting(
    setup: Setup, pg_engine: Engine, operation: str
) -> None:
    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    end = datetime.now(UTC) - timedelta(seconds=5)
    start = end - timedelta(hours=1)
    statement = {
        "provider_key": "mpesa_daraja_stk",
        "statement_reference": "SYNTHETIC-AUTHORITY-TEST",
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "records": [
            {
                "line_number": 1,
                "record_kind": "deposit",
                "provider_reference": "SYNTHETIC-REC-7821",
                "direction": "credit",
                "amount_minor": "1000",
                "currency": "KES",
                "occurred_at": start.isoformat(),
            }
        ],
    }
    finding = None
    batch_id = None
    if operation != "import":
        imported = setup.client.post(_STATEMENTS, headers=setup.admin_headers, json=statement)
        assert imported.status_code == 201, imported.text
        if operation == "redrive":
            batch_id = imported.json()["batch_id"]
            with Session(pg_engine) as session, session.begin():
                job = session.scalars(select(DurableJob)).one()
                job.status = "dead_letter"
                job.attempts = job.lease_generation = 1
                job.last_error_code = "handler_failed"
        else:
            assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
            cases = setup.client.get(_CASES, headers=setup.admin_headers)
            assert cases.status_code == 200, cases.text
            finding = cases.json()["items"][0]["finding"]["finding_id"]

    def request():
        if operation == "import":
            return setup.client.post(_STATEMENTS, headers=setup.admin_headers, json=statement)
        if operation == "claim":
            return setup.client.post(
                f"{_CASES}/{finding}/actions",
                headers=setup.admin_headers,
                json={"action": "claim", "expected_version": 0},
            )
        if operation == "redrive":
            return setup.client.post(
                f"{_STATEMENTS}/{batch_id}/redrive",
                headers=setup.admin_headers,
                json={"expected_lease_generation": 1},
            )
        return setup.client.get(_CASES, headers=setup.admin_headers)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as holder, holder.begin():
            grant = holder.scalar(
                select(PlatformGrant)
                .join(IdentitySession, IdentitySession.platform_grant_id == PlatformGrant.id)
                .where(
                    IdentitySession.token_digest
                    == hashlib.sha256(setup.admin_token.encode()).hexdigest()
                )
                .with_for_update(of=PlatformGrant)
            )
            assert grant is not None
            backend = holder.scalar(text("SELECT pg_backend_pid()"))
            pending = pool.submit(request)
            deadline = monotonic() + 8
            blocked = False
            while monotonic() < deadline:
                blocked = holder.scalar(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted "
                        "AND :backend = ANY(pg_blocking_pids(pid)))"
                    ),
                    {"backend": backend},
                )
                if blocked or pending.done():
                    break
                sleep(0.025)
            assert blocked, "Reconciliation request did not wait for the current platform grant"
            revoked_at = holder.scalar(select(func.clock_timestamp()))
            assert revoked_at is not None
            grant.status = "revoked"
            grant.revoked_at = revoked_at
        rejected = pending.result(timeout=10)
    assert rejected.status_code == 403, rejected.text
    assert rejected.json()["error"]["code"] == "finance_provider_statement_access_denied"
    assert "7821" not in rejected.text

    with Session(pg_engine) as session:
        prior_imports = int(operation != "import")
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementBatch)) == (
            prior_imports
        )
        assert session.scalar(select(func.count()).select_from(IdempotencyRecord)) == prior_imports
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementCase)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        if operation == "redrive":
            assert session.scalars(select(DurableJob)).one().status == "dead_letter"
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.provider_statement_case.changed")
            )
            == 0
        )
