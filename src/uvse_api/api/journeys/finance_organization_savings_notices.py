"""Private in-app notices for organization savings transfers and member receipts."""

from uuid import UUID

from sqlalchemy.orm import Session

from uvse_api.domains.finance.savings.organization_wallet_funding import FUNDING_RESOURCE
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletMovement,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService

MEMBER_CONTRIBUTION_RESOURCE = "finance_organization_savings_member_contribution"

_TERMINATION_NOTICE = {
    "declined": "finance.transfer.rejected",
    "cancelled": "finance.transfer.cancelled",
    "expired": "finance.transfer.expired",
}


def notify_savings_party(
    session: Session,
    *,
    audit_id: UUID,
    organization_id: UUID,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    resource_type: str,
    resource_id: UUID,
) -> None:
    NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=audit_id,
            recipient_id=recipient_id,
            audience=audience,
            notice_kind=notice_kind,
            resource_type=resource_type,
            resource_id=resource_id,
            organization_id=organization_id,
        ),
        audit_record_id=audit_id,
    )


def notify_savings_requester(
    session: Session,
    request: OrganizationSavingsWalletMovement,
    *,
    audit_id: UUID,
    notice_kind: str,
) -> None:
    notify_savings_party(
        session,
        audit_id=audit_id,
        organization_id=request.organization_id,
        recipient_id=request.requester_id,
        audience=Audience.CLIENT,
        notice_kind=notice_kind,
        resource_type=FUNDING_RESOURCE,
        resource_id=request.id,
    )


def notify_savings_termination(
    session: Session, request: OrganizationSavingsWalletMovement
) -> None:
    if request.final_audit_id is None:
        raise ValueError("finance_org_savings_terminal_notice_without_audit")
    notify_savings_requester(
        session,
        request,
        audit_id=request.final_audit_id,
        notice_kind=_TERMINATION_NOTICE[request.state],
    )
