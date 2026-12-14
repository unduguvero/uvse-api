"""Fence reconciliation evidence and decisions with current platform authority."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_provider_statement_worker import (
    dispatch_provider_statement_reconciliation_jobs,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceProviderStatementCase,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord

_STATEMENTS = "/api/v1/admin/finance/provider-statements"
_CASES = "/api/v1/admin/finance/provider-statement-cases"


@pytest.mark.postgres
@pytest.mark.parametrize("operation", ["import", "claim", "read"])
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
    if operation != "import":
        imported = setup.client.post(_STATEMENTS, headers=setup.admin_headers, json=statement)
        assert imported.status_code == 201, imported.text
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
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.provider_statement_case.changed")
            )
            == 0
        )
