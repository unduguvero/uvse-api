"""Apply current Finance restrictions to exact, already assigned MGR installments."""

from uuid import UUID

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import get_kyc_snapshot
from uvse_api.domains.compliance.kyc.contracts import KycStatus
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycleParticipation,
    ContributionParticipation,
)
from uvse_api.domains.finance.merry_go_round.collection import (
    CollectionSkipped,
    database_clock,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.service import merry_go_round_cycle_roster
from uvse_api.domains.finance.policies.eligibility import evaluate_member_eligibility
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationKind


def require_mgr_installment_admission(
    session: Session, *, enrollment_id: UUID, cycle_id: UUID, membership: MembershipSnapshot
) -> None:
    """A restricted member may settle an assignment admitted before the restriction."""
    if membership.scope.kind is not OrganizationKind.GROUP or len(membership.scope.ancestry) != 4:
        raise CollectionSkipped("scope_changed")
    kyc = get_kyc_snapshot(session, membership.user_id, lock=True)
    status = evaluate_member_eligibility(
        session,
        membership=membership,
        branch_organization_id=membership.scope.ancestry[2],
        kyc_verified_for_scope=(
            kyc.status is KycStatus.VERIFIED and kyc.organization_id == membership.group_id
        ),
        now=database_clock(session),
    )
    if not status.restricted:
        return
    if status.effective_at is None:
        raise CollectionSkipped("member_restricted")

    # The same database transaction creates the assignment snapshot and its immutable
    # approval/preparation audit. An earlier program or roster alone proves no assignment.
    recipient = MerryGoRoundRecipient
    admitted = session.scalar(
        merry_go_round_cycle_roster(cycle_id)
        .join(
            ContributionParticipation,
            (ContributionParticipation.program_id == recipient.program_id)
            & (ContributionParticipation.identity_id == recipient.identity_id),
        )
        .join(
            ContributionCycleParticipation,
            (ContributionCycleParticipation.participation_id == ContributionParticipation.id)
            & (ContributionCycleParticipation.cycle_id == MerryGoRoundRound.cycle_id),
        )
        .join(
            AuditRecord,
            (AuditRecord.scope_id == membership.group_id)
            & (AuditRecord.outcome == "success")
            & (AuditRecord.occurred_at == ContributionCycleParticipation.created_at),
        )
        .where(
            ContributionCycleParticipation.id == enrollment_id,
            ContributionCycleParticipation.state == "enrolled",
            ContributionParticipation.state == "approved",
            recipient.membership_id == membership.id,
            recipient.identity_id == membership.user_id,
            recipient.approved_at < status.effective_at,
            recipient.created_at < status.effective_at,
            ContributionCycleParticipation.created_at < status.effective_at,
            or_(
                and_(
                    MerryGoRoundRound.round_number == 1,
                    AuditRecord.actor_type == "user",
                    AuditRecord.actor_id == recipient.approved_by,
                    AuditRecord.action == "finance.contribution.merry_go_round_approved",
                    AuditRecord.resource_type == "finance_merry_go_round_round",
                    AuditRecord.resource_id == MerryGoRoundRound.id,
                ),
                and_(
                    AuditRecord.actor_type == "system",
                    AuditRecord.action == "finance.contribution.cycle_prepared",
                    AuditRecord.resource_type == "finance_contribution_cycle",
                    AuditRecord.resource_id == MerryGoRoundRound.cycle_id,
                ),
            ),
        )
        .limit(1)
    )
    if admitted is None:
        raise CollectionSkipped("member_restricted")
