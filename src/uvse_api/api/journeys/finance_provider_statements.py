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
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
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
_REDRIVABLE_ERRORS = (
    "attempts_exhausted",
    "handler_failed",
    "dependency_unavailable",
    "temporary_unavailable",
)
Direction = Literal["debit", "credit"]
type StatementMinor = Annotated[str, Field(strict=True, pattern=r"^[1-9][0-9]{0,18}$")]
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


class ProviderStatementPayoutCharge(Contract):
    amount_minor: StatementMinor
    currency: Literal["KES"]
    debited_from: Literal["b2c_clearing"]

    @field_validator("amount_minor")
    @classmethod
    def signed_minor(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("Unsupported minor units")
        return value


class ProviderStatementRecord(Contract):
    line_number: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
    record_kind: Literal["deposit", "payout", "payout_reversal"]
    provider_reference: Annotated[str, Field(strict=True, pattern=r"^[A-Z0-9][A-Z0-9-]{5,39}$")]
    direction: Direction
    amount_minor: StatementMinor
    currency: Annotated[str, Field(strict=True, pattern=r"^[A-Z]{3}$")]
    occurred_at: AwareDatetime
    provider_charge: ProviderStatementPayoutCharge | None = None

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

    @model_validator(mode="after")
    def payout_charge_evidence(self) -> Self:
        if self.provider_charge is not None and (
            self.record_kind != "payout" or self.direction != "debit" or self.currency != "KES"
        ):
            raise ValueError("Provider charge evidence requires a KES payout debit")
        return self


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


class ProviderStatementRedriveRequest(Contract):
    expected_lease_generation: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]


class ProviderStatementRedriveView(Contract):
    batch_id: UUID
    attempt_count: int
    lease_generation: int
    job_status: JobStatus
    redrive_available: bool


def _statement_job(session: Session, batch_id: UUID, *, lock: bool = False) -> DurableJob:
    query = select(DurableJob).where(
        DurableJob.job_type == PROVIDER_STATEMENT_JOB_TYPE,
        DurableJob.subject_type == "provider_statement_batch",
        DurableJob.subject_id == batch_id,
        DurableJob.correlation_id == batch_id,
        DurableJob.dedupe_key == f"provider-statement:{batch_id}",
        DurableJob.scope_id.is_(None),
        DurableJob.generation.is_(None),
        DurableJob.payload_schema_version == 1,
    )
    if lock:
        query = query.with_for_update()
    row = session.scalar(query.execution_options(populate_existing=True))
    if row is None or session.get(FinanceProviderStatementBatch, batch_id) is None:
        raise JourneyError("finance_provider_statement_job_unavailable", 404)
    return row


def _redrive_view(session: Session, job: DurableJob) -> ProviderStatementRedriveView:
    has_result = session.scalar(
        select(
            select(FinanceProviderStatementRun.id)
            .where(FinanceProviderStatementRun.batch_id == job.subject_id)
            .exists()
        )
    )
    return ProviderStatementRedriveView(
        batch_id=job.subject_id,
        attempt_count=job.attempts,
        lease_generation=job.lease_generation,
        job_status=cast(JobStatus, job.status),
        redrive_available=(
            job.status == "dead_letter"
            and 0 < job.attempts <= job.lease_generation
            and job.last_error_code in _REDRIVABLE_ERRORS
            and job.result_id is None
            and not has_result
        ),
    )


@router.get("/{batch_id}/redrive", response_model=ProviderStatementRedriveView)
def read_provider_statement_redrive(
    batch_id: UUID, request: Request
) -> ProviderStatementRedriveView | JSONResponse:
    def run(session: Session) -> ProviderStatementRedriveView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> ProviderStatementRedriveView:
            _require_operator(workflow, actor)
            job = _statement_job(session, batch_id)
            result = _redrive_view(session, job)
            _retain_operator_authority(workflow, actor)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                result.redrive_available = False
            return result

        return command(request, session, read)

    return execute(request, run)


@router.post("/{batch_id}/redrive", response_model=ProviderStatementRedriveView)
def redrive_provider_statement(
    batch_id: UUID, body: ProviderStatementRedriveRequest, key: IdempotencyKey, request: Request
) -> ProviderStatementRedriveView | JSONResponse:
    def run(session: Session) -> ProviderStatementRedriveView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def redrive() -> ProviderStatementRedriveView:
            _require_operator(workflow, actor, write=True)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_provider_statement_redrive_unavailable", 503)

            def persist(current: Session) -> StoredResult:
                job = _statement_job(current, batch_id, lock=True)
                previous = _redrive_view(current, job)
                _retain_operator_authority(workflow, actor, write=True)
                if (
                    not previous.redrive_available
                    or job.lease_generation != body.expected_lease_generation
                ):
                    raise JourneyError("finance_provider_statement_redrive_conflict", 409)
                append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.provider_statement.redriven",
                    resource_type="finance_provider_statement",
                    resource_id=batch_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "sandbox_statement_reconciliation",
                        "previous_state": job.status,
                        "count": job.attempts,
                        "version": job.lease_generation,
                    },
                )
                job.status = "pending"
                job.attempts = 0
                job.last_error_code = None
                job.next_attempt_at = current.execute(select(func.clock_timestamp())).scalar_one()
                current.flush()
                receipt = ProviderStatementRedriveView(
                    batch_id=batch_id,
                    attempt_count=0,
                    lease_generation=job.lease_generation,
                    job_status="pending",
                    redrive_available=False,
                )
                return StoredResult(200, receipt.model_dump(mode="json"))

            try:
                outcome = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.provider_statement.redrive:{batch_id}",
                    key=key,
                    payload=body.model_dump(mode="json"),
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _retain_operator_authority(workflow, actor, write=True)
            return ProviderStatementRedriveView.model_validate(outcome.body)

        return command(request, session, redrive)

    return execute(request, run)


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
            if (
                any(item.provider_charge is not None for item in body.records)
                and workflow.settings.environment != "test"
                and not is_local_sandbox(workflow.settings)
            ):
                raise JourneyError("finance_provider_payout_cost_unavailable", 503)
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
                    provider_charge_minor=int(item.provider_charge.amount_minor)
                    if item.provider_charge is not None
                    else None,
                    provider_charge_source=item.provider_charge.debited_from
                    if item.provider_charge is not None
                    else None,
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
                        *row.charge_fields(),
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
