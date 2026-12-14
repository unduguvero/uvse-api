"""Platform Finance import and read-only reconciliation for normalized sandbox statements."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, StrictInt, field_validator, model_validator
from sqlalchemy import Select, case, func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceProviderStatementLine,
    FinanceProviderStatementResult,
    FinanceProviderStatementRun,
)
from uvse_api.domains.finance.reconciliation.service import (
    PROVIDER_STATEMENT_JOB_TYPE,
    NormalizedProviderStatementRecord,
    import_provider_statement,
    lock_provider_statement,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.jobs.models import DurableJob

router = APIRouter(
    prefix="/admin/finance/provider-statements",
    tags=["Finance provider statements"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 413, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
Provider = Literal["mpesa_daraja_stk", "mpesa_daraja_b2c"]
JobStatus = Literal["pending", "leased", "completed", "dead_letter", "unavailable"]
Direction = Literal["debit", "credit"]
Finding = Literal[
    "ledger_mismatch",
    "unexpected_provider_success",
    "missing_internal_intent",
    "duplicate_statement_reference",
    "amount_mismatch",
    "currency_mismatch",
    "direction_mismatch",
    "missing_external_statement_record",
]


class ProviderStatementRecord(Contract):
    line_number: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
    record_kind: Literal["deposit", "payout", "payout_reversal"]
    provider_reference: Annotated[str, Field(strict=True, pattern=r"^[A-Z0-9][A-Z0-9-]{5,39}$")]
    direction: Direction
    amount_minor: Annotated[str, Field(strict=True, pattern=r"^[1-9][0-9]{0,18}$")]
    currency: Annotated[str, Field(strict=True, pattern=r"^[A-Z]{3}$")]
    occurred_at: AwareDatetime

    @field_validator("provider_reference")
    @classmethod
    def machine_receipt(cls, value: str) -> str:
        if not any("A" <= character <= "Z" for character in value):
            raise ValueError("A machine receipt reference is required")
        return value

    @field_validator("amount_minor")
    @classmethod
    def signed_minor(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("Unsupported minor units")
        return value


class ProviderStatementImport(Contract):
    provider_key: Provider
    statement_reference: Annotated[
        str, Field(strict=True, pattern=r"^[A-Za-z][A-Za-z0-9_.:-]{2,79}$")
    ]
    window_start: AwareDatetime
    window_end: AwareDatetime
    records: Annotated[list[ProviderStatementRecord], Field(max_length=128)]

    @model_validator(mode="after")
    def statement_window(self) -> Self:
        if not timedelta(0) < self.window_end - self.window_start <= timedelta(days=1):
            raise ValueError("Select a single statement window up to one day")
        if any(
            not self.window_start <= record.occurred_at < self.window_end for record in self.records
        ):
            raise ValueError("Statement rows must occur within the stated window")
        return self


class ProviderStatementBatchView(Contract):
    batch_id: UUID
    provider_key: Provider
    statement_reference: str
    window_start: datetime
    window_end: datetime
    imported_at: datetime
    source_sha256: str
    line_count: int
    job_status: JobStatus


class ProviderStatementBatchPage(Contract):
    items: list[ProviderStatementBatchView]
    next_before: UUID | None


class ProviderStatementFindingView(Contract):
    finding_id: UUID
    outcome: Finding
    receipt_suffix: str | None
    source_line_number: int | None
    expected_minor: str | None
    observed_minor: str | None
    expected_currency: str | None
    observed_currency: str | None
    expected_direction: Direction | None
    observed_direction: Direction | None
    intent_id: UUID | None
    journal_batch_id: UUID | None
    evaluated_at: datetime


class ProviderStatementFindingsPage(Contract):
    batch: ProviderStatementBatchView
    run_id: UUID | None
    items: list[ProviderStatementFindingView]
    next_before: UUID | None


def provider_finding_view(
    row: FinanceProviderStatementResult, number: int | None, suffix: str | None
) -> ProviderStatementFindingView:
    return ProviderStatementFindingView(
        finding_id=row.id,
        outcome=cast(Finding, row.outcome),
        receipt_suffix=suffix,
        source_line_number=number,
        expected_minor=str(row.expected_amount_minor)
        if row.expected_amount_minor is not None
        else None,
        observed_minor=str(row.observed_amount_minor)
        if row.observed_amount_minor is not None
        else None,
        expected_currency=row.expected_currency,
        observed_currency=row.observed_currency,
        expected_direction=cast(Direction | None, row.expected_direction),
        observed_direction=cast(Direction | None, row.observed_direction),
        intent_id=row.deposit_intent_id or row.payout_intent_id or row.payout_reversal_intent_id,
        journal_batch_id=row.journal_batch_id,
        evaluated_at=row.evaluated_at,
    )


def _require_operator(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, *, write: bool = False
) -> None:
    if not workflow.authorizer.authorize(
        actor, "finance.provider_statement.manage", ResourceScope("finance_provider_statement")
    ):
        raise JourneyError("finance_provider_statement_access_denied", 403)
    if write:
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        if workflow.settings.environment == "production":
            raise JourneyError("finance_provider_statement_intake_unavailable", 503)


def _retain_operator_authority(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, *, write: bool = False
) -> None:
    # For writes, the initial MFA check already holds the identity exclusively.
    # This check binds the selected session and grant after the operation's waits.
    try:
        workflow.session_view(actor)
    except PermissionError:
        raise JourneyError("finance_provider_statement_access_denied", 403) from None
    _require_operator(workflow, actor, write=write)


def _batch_fields() -> Select[FinanceProviderStatementBatch, int, str, UUID | None]:
    line_count = (
        select(func.count())
        .select_from(FinanceProviderStatementLine)
        .where(FinanceProviderStatementLine.batch_id == FinanceProviderStatementBatch.id)
        .scalar_subquery()
    )
    return select(
        FinanceProviderStatementBatch, line_count, DurableJob.status, DurableJob.result_id
    ).outerjoin(
        DurableJob,
        (DurableJob.job_type == PROVIDER_STATEMENT_JOB_TYPE)
        & (DurableJob.subject_type == "provider_statement_batch")
        & (
            DurableJob.dedupe_key
            == func.concat("provider-statement:", FinanceProviderStatementBatch.id)
        ),
    )


def _batch_view(
    row: FinanceProviderStatementBatch, line_count: int, job_status: str | None
) -> ProviderStatementBatchView:
    return ProviderStatementBatchView(
        batch_id=row.id,
        provider_key=cast(Provider, row.provider_key),
        statement_reference=row.statement_reference,
        window_start=row.window_start,
        window_end=row.window_end,
        imported_at=row.imported_at,
        source_sha256=row.source_sha256,
        line_count=line_count,
        job_status=cast(JobStatus, job_status or "unavailable"),
    )


@router.post("", response_model=ProviderStatementBatchView, status_code=201)
def ingest_provider_statement(
    body: ProviderStatementImport, key: IdempotencyKey, request: Request
) -> ProviderStatementBatchView | JSONResponse:
    def run(session: Session) -> ProviderStatementBatchView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def import_command() -> ProviderStatementBatchView:
            _require_operator(workflow, actor, write=True)
            start, end = body.window_start.astimezone(UTC), body.window_end.astimezone(UTC)
            now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            if end > now:
                raise JourneyError("finance_provider_statement_window_invalid", 422)
            records = tuple(
                NormalizedProviderStatementRecord(
                    line_number=item.line_number,
                    record_kind=item.record_kind,
                    provider_reference=item.provider_reference,
                    direction=item.direction,
                    amount_minor=int(item.amount_minor),
                    currency=item.currency,
                    occurred_at=item.occurred_at.astimezone(UTC),
                )
                for item in sorted(body.records, key=lambda item: item.line_number)
            )
            canonical = [
                body.provider_key,
                body.statement_reference,
                start.isoformat(),
                end.isoformat(),
                [
                    [
                        row.line_number,
                        row.record_kind,
                        row.provider_reference,
                        row.direction,
                        row.amount_minor,
                        row.currency,
                        row.occurred_at.isoformat(),
                    ]
                    for row in records
                ],
            ]
            source_digest = hashlib.sha256(
                b"uvse.finance.provider_statement.canonical.v1\0"
                + json.dumps(canonical, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            ).hexdigest()

            def persist() -> StoredResult:
                lock_provider_statement(session, body.provider_key, body.statement_reference)
                previous = session.scalar(
                    select(FinanceProviderStatementBatch).where(
                        FinanceProviderStatementBatch.provider_key == body.provider_key,
                        FinanceProviderStatementBatch.statement_reference
                        == body.statement_reference,
                    )
                )
                candidate_id = previous.id if previous is not None else uuid4()
                if previous is None:
                    imported = append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.provider_statement.imported",
                        resource_type="finance_provider_statement",
                        resource_id=candidate_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "sandbox_statement", "count": len(records)},
                    )
                    audit_id = imported.id
                else:
                    audit_id = previous.imported_audit_id
                try:
                    batch = import_provider_statement(
                        session,
                        provider_key=body.provider_key,
                        statement_reference=body.statement_reference,
                        source_sha256=source_digest,
                        window_start=start,
                        window_end=end,
                        imported_audit_id=audit_id,
                        records=records,
                        candidate_id=candidate_id,
                    )
                except ValueError as error:
                    code = str(error)
                    if code in {
                        "finance_provider_statement_source_conflict",
                        "finance_provider_statement_content_conflict",
                    }:
                        raise JourneyError(code, 409) from None
                    raise JourneyError("finance_provider_statement_invalid", 422) from None
                # Import receipts report acceptance. Current worker progress is read separately.
                return StoredResult(
                    201, _batch_view(batch, len(records), "pending").model_dump(mode="json")
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.provider_statement.import",
                    key=key,
                    payload={"source_sha256": source_digest},
                    command=lambda current: persist(),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _retain_operator_authority(workflow, actor, write=True)
            return ProviderStatementBatchView.model_validate(stored.body)

        return command(request, session, import_command)

    return execute(request, run)


@router.get("", response_model=ProviderStatementBatchPage)
def read_provider_statement_batches(
    request: Request,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> ProviderStatementBatchPage | JSONResponse:
    def run(session: Session) -> ProviderStatementBatchPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> ProviderStatementBatchPage:
            _require_operator(workflow, actor)
            statement = _batch_fields()
            if before is not None:
                past = session.get(FinanceProviderStatementBatch, before)
                if past is None:
                    raise JourneyError("finance_provider_statement_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(
                        FinanceProviderStatementBatch.imported_at, FinanceProviderStatementBatch.id
                    )
                    < (past.imported_at, past.id)
                )
            rows = session.execute(
                statement.order_by(
                    FinanceProviderStatementBatch.imported_at.desc(),
                    FinanceProviderStatementBatch.id.desc(),
                ).limit(limit + 1)
            ).all()
            _retain_operator_authority(workflow, actor)
            return ProviderStatementBatchPage(
                items=[_batch_view(row, count, status) for row, count, status, _ in rows[:limit]],
                next_before=rows[limit - 1][0].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/{batch_id}/findings", response_model=ProviderStatementFindingsPage)
def read_provider_statement_findings(
    batch_id: UUID,
    request: Request,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> ProviderStatementFindingsPage | JSONResponse:
    def run(session: Session) -> ProviderStatementFindingsPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> ProviderStatementFindingsPage:
            _require_operator(workflow, actor)
            result = session.execute(
                _batch_fields().where(FinanceProviderStatementBatch.id == batch_id)
            ).one_or_none()
            if result is None:
                raise JourneyError("finance_provider_statement_batch_unavailable", 404)
            batch, count, status, run_id = result
            view = _batch_view(batch, count, status)
            if run_id is None:
                _retain_operator_authority(workflow, actor)
                return ProviderStatementFindingsPage(
                    batch=view, run_id=None, items=[], next_before=None
                )
            run_row = session.get(FinanceProviderStatementRun, run_id)
            if run_row is None or run_row.batch_id != batch.id:
                raise JourneyError("finance_provider_statement_run_unavailable", 503)
            finding = FinanceProviderStatementResult
            line = FinanceProviderStatementLine
            receipt_suffix = case(
                (func.length(line.provider_reference) >= 6, func.right(line.provider_reference, 4))
            )
            statement = (
                select(finding, line.source_line_number, receipt_suffix)
                .outerjoin(
                    line,
                    line.id == finding.statement_line_id,
                )
                .where(finding.run_id == run_id, finding.outcome != "matched")
            )
            if before is not None:
                cursor = session.get(finding, before)
                if cursor is None or cursor.run_id != run_id or cursor.outcome == "matched":
                    raise JourneyError("finance_provider_statement_cursor_invalid", 422)
                statement = statement.where(finding.id < before)
            rows = session.execute(statement.order_by(finding.id.desc()).limit(limit + 1)).all()
            items = [
                provider_finding_view(row, number, suffix) for row, number, suffix in rows[:limit]
            ]
            _retain_operator_authority(workflow, actor)
            return ProviderStatementFindingsPage(
                batch=view,
                run_id=run_id,
                items=items,
                next_before=items[-1].finding_id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)
