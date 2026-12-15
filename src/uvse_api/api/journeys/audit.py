"""Read-only Admin audit access constrained to the current organization scope."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import command, execute
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.merry_go_round.discipline_models import DISCIPLINE_RESOURCE
from uvse_api.domains.iam.contracts import Audience, ResourceScope

router = APIRouter(
    tags=["Audit"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 422, 429, 503)},
)

_SAFE_DETAIL_KEYS = {
    "state",
    "previous_state",
    "reason_code",
    "version",
    "count",
    "audience",
    "purpose",
}


def _safe_details(value: object) -> dict[str, str | int | bool | None]:
    """Project historical JSON through the same allowlist as current audit writes."""
    if not isinstance(value, dict):
        return {}
    return {
        key: item
        for key, item in value.items()
        if key in _SAFE_DETAIL_KEYS
        and isinstance(key, str)
        and (item is None or isinstance(item, str | int | bool))
    }


class AuditEventView(Contract):
    id: UUID
    actor_type: Literal["user", "operator", "system"]
    actor_id: UUID | None
    action: str
    resource_type: str
    resource_id: UUID | None
    scope_id: UUID | None
    request_id: UUID
    outcome: Literal["success", "denied", "failure"]
    details: dict[str, str | int | bool | None]
    occurred_at: datetime


class AuditListResponse(Contract):
    organization_id: UUID
    events: list[AuditEventView]


@router.get("/admin/audit", response_model=AuditListResponse)
def list_audit(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AuditListResponse | JSONResponse:
    def run(session: Session) -> AuditListResponse | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("audit_read", str(actor.user_id), limit=120)

        def read() -> AuditListResponse:
            scope = workflow.organizations.scope(organization_id, lock=True)
            if scope is None or not workflow.authorizer.authorize(
                actor,
                "audit.read",
                ResourceScope(
                    "audit_record",
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise PermissionError("audit_access_denied")
            rows = session.scalars(
                select(AuditRecord)
                .where(
                    AuditRecord.scope_id == scope.organization_id,
                    AuditRecord.resource_type.not_in(
                        (
                            DISCIPLINE_RESOURCE,
                            "finance_transfer_dispute",
                            "finance_grow_matching_claim",
                            "finance_organization_savings_member_contribution",
                            "finance_welfare_fund",
                            "finance_welfare_contribution",
                            "finance_welfare_fund_proposal",
                            "finance_welfare_use_case",
                        )
                    ),
                )
                .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id.desc())
                .limit(limit)
            )
            events = [
                AuditEventView.model_validate(
                    {
                        "id": row.id,
                        "actor_type": row.actor_type,
                        "actor_id": row.actor_id,
                        "action": row.action,
                        "resource_type": row.resource_type,
                        "resource_id": row.resource_id,
                        "scope_id": row.scope_id,
                        "request_id": row.request_id,
                        "outcome": row.outcome,
                        "details": _safe_details(row.details),
                        "occurred_at": row.occurred_at,
                    }
                )
                for row in rows
            ]
            return AuditListResponse(organization_id=scope.organization_id, events=events)

        return command(request, session, read)

    return execute(request, run)
