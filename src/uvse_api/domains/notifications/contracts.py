"""Transactional mail queue boundary; proofs never become general event payloads."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import SecretStr

from uvse_api.domains.iam.contracts import Audience


class EmailQueue(Protocol):
    def enqueue_email(
        self,
        *,
        recipient: str,
        template: str,
        secret: SecretStr,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
        valid_until: datetime | None = None,
    ) -> UUID: ...

    def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int: ...


@dataclass(frozen=True, slots=True)
class NotificationCopy:
    category: str
    title: str
    message: str
    severity: str = "info"


@dataclass(frozen=True, slots=True)
class NotificationEvent:
    """Trusted domain event resolved to one recipient and product audience."""

    event_id: UUID
    recipient_id: UUID
    audience: Audience
    notice_kind: str
    resource_type: str
    resource_id: UUID
    organization_id: UUID | None = None
    maximum_minor: int | None = None


MGR_RECOVERY_NOTICE_KIND = "finance.contribution.mgr.recovery_notice"
MGR_SAVINGS_RECOVERY_NOTICE_KIND = "finance.contribution.mgr.savings_recovery_notice"
MGR_DISCIPLINE_NOTICE_KIND = "finance.contribution.mgr.discipline_notice"


NOTIFICATION_COPY: dict[str, NotificationCopy] = {
    "support.case.updated": NotificationCopy(
        "system",
        "Support case updated",
        "An update is available in your support case. Sign in to review it.",
        "action_required",
    ),
    "community.membership_transfer.requested": NotificationCopy(
        "organization",
        "Membership move requested",
        "A member requested a move between communities. Open the case to review your approval.",
        "action_required",
    ),
    "community.membership_transfer.approved": NotificationCopy(
        "organization",
        "Membership move approved",
        "Your membership has moved. Sign in and choose the new community to continue.",
    ),
    "community.membership_transfer.rejected": NotificationCopy(
        "organization",
        "Membership move declined",
        "Your membership move was declined. Open your request to see its status.",
        "action_required",
    ),
    "community.membership_transfer.cancelled": NotificationCopy(
        "organization",
        "Membership move cancelled",
        "Your membership move was cancelled.",
        "info",
    ),
    "community.assignment.role_changed": NotificationCopy(
        "organization",
        "Workspace access updated",
        "An administrator changed your organization role or workspace. Review your access before continuing.",
        "action_required",
    ),
    "community.assignment.revoked": NotificationCopy(
        "organization",
        "Workspace access removed",
        "An administrator removed your access to this workspace. Sign in to review your current assignments.",
        "action_required",
    ),
    "community.membership.ended": NotificationCopy(
        "organization",
        "Membership ended",
        "Your membership in this community has ended. Contact an administrator if this was unexpected.",
        "action_required",
    ),
    "community.membership.suspended": NotificationCopy(
        "organization",
        "Membership suspended",
        "Access through this membership is suspended. Contact an administrator if you need help.",
        "action_required",
    ),
    "community.membership.reactivated": NotificationCopy(
        "organization",
        "Membership restored",
        "Your membership is active again. Sign in to continue.",
    ),
    "community.group_transfer.requested": NotificationCopy(
        "organization",
        "Group transfer needs review",
        "A member transfer is waiting for this Group Leader. Review the request in Community.",
        "action_required",
    ),
    "community.group_transfer.approved": NotificationCopy(
        "organization",
        "Group transfer approved",
        "Your membership moved to the destination Group.",
    ),
    "community.group_transfer.rejected": NotificationCopy(
        "organization",
        "Group transfer declined",
        "Your membership remains in the source Group.",
        "action_required",
    ),
    MGR_DISCIPLINE_NOTICE_KIND: NotificationCopy(
        "finance",
        "Merry-go-round participation review",
        "Your Group may review your future merry-go-round participation after you respond or seven calendar days after this notice becomes available. Review the case in Grow.",
        "action_required",
    ),
    MGR_SAVINGS_RECOVERY_NOTICE_KIND: NotificationCopy(
        "finance",
        "Review personal savings recovery",
        "Your ordinary personal savings are the source. The maximum is KES {maximum}. A separate mandate is required. Recovery can start no sooner than 24 hours after this notice is available.",
        "action_required",
    ),
    MGR_RECOVERY_NOTICE_KIND: NotificationCopy(
        "finance",
        "Overdue merry-go-round contribution",
        "Your contribution deadline has passed. Review the outstanding amount and any own-wallet recovery authorization. An authorized attempt may begin at least 24 hours after this notice becomes available.",
        "action_required",
    ),
    "finance.contribution.mgr.rotation_terms_acceptance": NotificationCopy(
        "finance",
        "Review next-rotation terms",
        "Your Group approved updated contribution terms for the next merry-go-round rotation. Review the amount and frequency before accepting.",
        "action_required",
    ),
    "finance.contribution.program_submitted": NotificationCopy(
        "finance",
        "Contribution proposal submitted",
        "Your contribution proposal is awaiting review.",
    ),
    "finance.contribution.program_review_required": NotificationCopy(
        "finance",
        "Contribution proposal review",
        "A contribution proposal is ready for your review.",
    ),
    "finance.contribution.program_approved": NotificationCopy(
        "finance", "Contribution approved", "Your contribution is approved and ready in Grow."
    ),
    "finance.contribution.program_declined": NotificationCopy(
        "finance",
        "Contribution proposal declined",
        "Your contribution proposal was declined. Review the Admin's reason in Grow.",
        "action_required",
    ),
    "finance.contribution.cycle_prepared": NotificationCopy(
        "finance",
        "Recurring contribution cycle review",
        "A recurring contribution cycle is ready for your review in Grow.",
        "action_required",
    ),
    "finance.contribution.cycle_scheduled": NotificationCopy(
        "finance",
        "Next contribution cycle scheduled",
        "The next cycle is scheduled. Review your participation in Grow before it starts.",
    ),
    "finance.contribution.cycle_started": NotificationCopy(
        "finance",
        "Contribution cycle started",
        "A new contribution cycle is open. You can make payments in Grow.",
    ),
    "finance.contribution.merry_go_round.turn_scheduled": NotificationCopy(
        "finance",
        "Merry-go-round payout turn scheduled",
        "The Group scheduled you as the recipient for an upcoming payout. Review your round in Grow.",
        "action_required",
    ),
    "finance.contribution.merry_go_round.payout_held": NotificationCopy(
        "finance",
        "Merry-go-round payout needs review",
        "The fully funded round cannot reach its recipient wallet. Review the release in Admin before any payout is posted.",
        "action_required",
    ),
    "finance.contribution.merry_go_round.cycle_completed": NotificationCopy(
        "finance",
        "Merry-go-round cycle completed",
        "The rotation payout completed. Review the cycle statement and history in Grow.",
    ),
    "finance.contribution.merry_go_round_restarted": NotificationCopy(
        "finance",
        "Merry-go-round restarted",
        "The Group approved another rotation. Review the next cycle in Grow.",
    ),
    "finance.contribution.merry_go_round_stopped": NotificationCopy(
        "finance",
        "Merry-go-round ended",
        "The Group ended this rotation. Review its final history in Grow.",
    ),
    "finance.contribution.cycle_cancelled": NotificationCopy(
        "finance",
        "Contribution cycle not opened",
        "No active participants remained for this cycle. Review the program in Grow.",
        "action_required",
    ),
    "finance.contribution.cycle_expired": NotificationCopy(
        "finance",
        "Contribution cycle deadline passed",
        "This contribution cycle has expired. Review extension or closeout options in Grow.",
        "action_required",
    ),
    "finance.contribution.cycle_opt_out_confirmed": NotificationCopy(
        "finance",
        "Cycle opt-out confirmed",
        "You will not be included in this contribution cycle.",
    ),
    "finance.contribution.cycle_participant_opted_out": NotificationCopy(
        "finance",
        "Recurring cycle participation changed",
        "A member opted out of the upcoming cycle. Review the updated total in Grow.",
    ),
    "finance.contribution.extension_requested": NotificationCopy(
        "finance",
        "Deadline extension requested",
        "A contribution goal deadline extension is waiting for your review.",
        "action_required",
    ),
    "finance.contribution.extension_approved": NotificationCopy(
        "finance",
        "Deadline extension approved",
        "Your contribution goal has a new approved deadline.",
    ),
    "finance.contribution.extension_declined": NotificationCopy(
        "finance",
        "Deadline extension declined",
        "Your contribution goal deadline request was declined. Check Grow for next steps.",
        "action_required",
    ),
    "finance.contribution.closeout_requested": NotificationCopy(
        "finance",
        "Contribution closeout requested",
        "A contribution completion or end request is waiting for your review in Grow.",
        "action_required",
    ),
    "finance.contribution.closeout_approved": NotificationCopy(
        "finance",
        "Contribution closeout approved",
        "Your contribution closeout request was approved. Review its payout or refund status in Grow.",
        "action_required",
    ),
    "finance.contribution.closeout_declined": NotificationCopy(
        "finance",
        "Contribution closeout declined",
        "Your contribution closeout request was declined. Review the program in Grow.",
        "action_required",
    ),
    "finance.collective_residual.posted": NotificationCopy(
        "finance",
        "Collective goal refund posted",
        "Your share of the cancelled goal's remaining funds returned to your original wallet. Review the credit in Finance.",
    ),
    "finance.cbo_subscription.obligation_due": NotificationCopy(
        "finance",
        "CBO subscription obligation due",
        "A subscription period is due. Open Finance to review its approved amount and due date.",
        "action_required",
    ),
    "finance.cbo_subscription.overdue_reminder": NotificationCopy(
        "finance",
        "CBO subscription payment overdue",
        "Open Finance to review the outstanding amount for this subscription period.",
        "action_required",
    ),
    "finance.cbo_subscription.overdue_escalation": NotificationCopy(
        "finance",
        "CBO subscription requires Branch follow-up",
        "A CBO subscription is overdue. Contact the CBO to review its payment status.",
        "action_required",
    ),
    "sessions.refresh_reused": NotificationCopy(
        "security",
        "Account security update",
        "A reused session credential was detected. That session was signed out.",
        "security",
    ),
    "sessions.logged_out_all": NotificationCopy(
        "security",
        "Account security update",
        "Your account was signed out on all devices in Client and Admin.",
        "security",
    ),
    "sessions.signed_in": NotificationCopy(
        "security", "Account security update", "A new session signed into your account.", "security"
    ),
    "sessions.recovered": NotificationCopy(
        "security",
        "Account security update",
        "Your initial account session was replaced after completion recovery.",
        "security",
    ),
    "mfa.verified": NotificationCopy(
        "security", "Account security update", "Your authenticator was enabled."
    ),
    "mfa.recovery_generated": NotificationCopy(
        "security",
        "Account security update",
        "New recovery codes were generated. Previous codes are invalid.",
        "security",
    ),
    "mfa.recovery_consumed": NotificationCopy(
        "security",
        "Account security update",
        "A recovery code was used to verify your account.",
        "security",
    ),
    "wallet_pin.created": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was configured."
    ),
    "wallet_pin.changed": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was changed."
    ),
    "wallet_pin.reset": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was reset.", "security"
    ),
    "onboarding.completed": NotificationCopy(
        "system", "Setup complete", "Your account setup is complete."
    ),
    "finance.transfer.approval_requested": NotificationCopy(
        "finance",
        "Transfer approval needed",
        "An organization transfer request needs review in Admin.",
        "action_required",
    ),
    "finance.transfer.request_submitted": NotificationCopy(
        "finance",
        "Transfer request submitted",
        "Your request is waiting for approval. Sign in to review its status.",
    ),
    "finance.transfer.approved": NotificationCopy(
        "finance",
        "Transfer request approved",
        "Your request was approved and is being processed.",
    ),
    "finance.transfer.rejected": NotificationCopy(
        "finance",
        "Transfer request declined",
        "Your request was declined. Sign in to review the decision.",
    ),
    "finance.transfer.cancelled": NotificationCopy(
        "finance",
        "Transfer request cancelled",
        "Your transfer request was cancelled and its funds were released.",
    ),
    "finance.transfer.expired": NotificationCopy(
        "finance",
        "Transfer request expired",
        "Your transfer request expired and its funds were released.",
    ),
    "finance.transfer.posted": NotificationCopy(
        "finance",
        "Transfer completed",
        "Your transfer is complete. Sign in to review the receipt.",
    ),
    "finance.contribution.paid": NotificationCopy(
        "finance",
        "Contribution received",
        "Your contribution payment was posted and applied to its obligation.",
    ),
    "finance.savings.fixed_deposit_matured": NotificationCopy(
        "finance",
        "Fixed deposit matured",
        "Your fixed deposit term has ended. Open savings to see how it was settled.",
    ),
    "finance.contribution.goal_withdrawal_posted": NotificationCopy(
        "finance",
        "Goal withdrawal posted",
        "Your goal withdrawal was posted to your personal wallet.",
    ),
    "finance.contribution.invited": NotificationCopy(
        "finance",
        "Contribution invitation",
        "You were invited to join a contribution. Review it in Finance.",
    ),
    "finance.contribution.join_requested": NotificationCopy(
        "finance",
        "Contribution request",
        "A member requested to join a contribution. Review it in Admin.",
    ),
    "finance.contribution.invitation_accepted": NotificationCopy(
        "finance",
        "Invitation accepted",
        "A member accepted the contribution invitation. Assign their amount in Admin.",
    ),
    "finance.contribution.invitation_declined": NotificationCopy(
        "finance", "Invitation declined", "A member declined the contribution invitation."
    ),
    "finance.contribution.organization_invited": NotificationCopy(
        "finance",
        "Organization contribution invitation",
        "Your organization was invited to join a contribution goal. Review it in Admin Grow.",
        "action_required",
    ),
    "finance.contribution.organization_invitation_accepted": NotificationCopy(
        "finance",
        "Organization invitation accepted",
        "The invited organization accepted. Eligible members can now request to join.",
    ),
    "finance.contribution.organization_invitation_declined": NotificationCopy(
        "finance",
        "Organization invitation declined",
        "The invited organization declined the contribution invitation.",
    ),
    "finance.contribution.join_approved": NotificationCopy(
        "finance",
        "Contribution approved",
        "Your contribution subscription is approved. Review your assigned amount in Finance.",
    ),
    "finance.contribution.join_declined": NotificationCopy(
        "finance",
        "Contribution request declined",
        "Your request to join the contribution was declined.",
    ),
    "finance.contribution.deadline_72h": NotificationCopy(
        "finance", "Contribution deadline", "Your assigned contribution balance is due in 3 days."
    ),
    "finance.contribution.deadline_24h": NotificationCopy(
        "finance", "Contribution deadline", "Your assigned contribution balance is due in 24 hours."
    ),
    "finance.contribution.deadline_6h": NotificationCopy(
        "finance", "Contribution deadline", "Your assigned contribution balance is due in 6 hours."
    ),
    "finance.contribution.deadline_1h": NotificationCopy(
        "finance", "Contribution deadline", "Your assigned contribution balance is due in 1 hour."
    ),
    "finance.withdrawal.processing": NotificationCopy(
        "finance",
        "Withdrawal processing",
        "Your withdrawal is being processed. Sign in to check its status.",
    ),
    "finance.deposit.requested": NotificationCopy(
        "finance",
        "Deposit prompt sent",
        "Approve the M-Pesa prompt on your phone to complete this wallet deposit.",
    ),
    "finance.deposit.completed": NotificationCopy(
        "finance",
        "Deposit completed",
        "Your M-Pesa deposit was received and added to your wallet.",
    ),
    "finance.deposit.failed": NotificationCopy(
        "finance",
        "Deposit not completed",
        "Your M-Pesa deposit was not completed. No funds were added to your wallet.",
    ),
    "finance.deposit.reconciliation": NotificationCopy(
        "finance",
        "Deposit under review",
        "We are checking the M-Pesa deposit result. Do not retry until its status is resolved.",
        "action_required",
    ),
    "finance.withdrawal.request_submitted": NotificationCopy(
        "finance",
        "Withdrawal request submitted",
        "Your withdrawal request is recorded. Sign in to review its status.",
    ),
    "finance.withdrawal.approval_requested": NotificationCopy(
        "finance",
        "Withdrawal approval needed",
        "An organization withdrawal request needs review in Admin.",
        "action_required",
    ),
    "finance.withdrawal.approved": NotificationCopy(
        "finance",
        "Withdrawal request approved",
        "Your withdrawal is approved and waiting for provider processing.",
    ),
    "finance.withdrawal.more_approvals_required": NotificationCopy(
        "finance",
        "More withdrawal approvals needed",
        "Your withdrawal needs another authorized approval before it can be sent.",
        "action_required",
    ),
    "finance.withdrawal.rejected": NotificationCopy(
        "finance",
        "Withdrawal request declined",
        "Your withdrawal request was declined and its funds were released.",
    ),
    "finance.withdrawal.cancelled": NotificationCopy(
        "finance",
        "Withdrawal request cancelled",
        "Your withdrawal request was cancelled and its funds were released.",
    ),
    "finance.withdrawal.expired": NotificationCopy(
        "finance",
        "Withdrawal request expired",
        "Your withdrawal request expired and its funds were released.",
    ),
    "finance.withdrawal.completed": NotificationCopy(
        "finance",
        "Withdrawal completed",
        "Your withdrawal is complete. Sign in to review the receipt.",
    ),
    "finance.withdrawal.failed": NotificationCopy(
        "finance",
        "Withdrawal update",
        "Your withdrawal needs attention. Sign in to review its status.",
        "action_required",
    ),
    "finance.withdrawal.reconciliation": NotificationCopy(
        "finance",
        "Withdrawal status pending",
        "We are confirming the withdrawal status. Sign in for updates.",
    ),
    "finance.withdrawal.reversal.requested": NotificationCopy(
        "finance",
        "Withdrawal reversal requested",
        "Your completed withdrawal reversal request is queued for Daraja processing.",
    ),
    "finance.withdrawal.reversal.failed": NotificationCopy(
        "finance",
        "Withdrawal reversal failed",
        "Daraja did not complete the reversal. Review the transaction in Finance.",
        "action_required",
    ),
    "finance.withdrawal.reversal.reconciliation": NotificationCopy(
        "finance",
        "Withdrawal reversal under review",
        "We are checking the reversal result. Your wallet will update after confirmation.",
        "action_required",
    ),
    "finance.withdrawal.reversal.completed": NotificationCopy(
        "finance",
        "Withdrawal reversed",
        "The reversed withdrawal and fee have been restored to your wallet.",
    ),
    "finance.policy.changed": NotificationCopy(
        "finance",
        "Finance policy updated",
        "A finance policy affecting your organization was updated.",
    ),
    "identity.link.requested": NotificationCopy(
        "security",
        "Identity link request",
        "A verified person asked to link a separate UVSE account. Review this request in Settings.",
        "action_required",
    ),
    "identity.link.accepted": NotificationCopy(
        "security",
        "Identity accounts linked",
        "A separate UVSE account was linked to your verified person record.",
    ),
    "identity.link.unlink_requested": NotificationCopy(
        "security",
        "Identity unlink request",
        "A linked UVSE account asked to unlink. Review this request in Settings.",
        "action_required",
    ),
    "identity.link.unlinked": NotificationCopy(
        "security",
        "Identity accounts unlinked",
        "A UVSE account was removed from your verified person record.",
        "security",
    ),
    "identity.link.declined": NotificationCopy(
        "security",
        "Identity request declined",
        "A request to change linked UVSE identities was declined.",
    ),
    "finance.wallet.frozen": NotificationCopy(
        "finance",
        "Wallet requires attention",
        "A wallet operation is temporarily restricted. Sign in for details.",
        "action_required",
    ),
}

SECURITY_NOTICE_TEXT = {
    kind: copy.message
    for kind, copy in NOTIFICATION_COPY.items()
    if copy.category == "security" or kind == "onboarding.completed"
}


class SecurityNoticeQueue(Protocol):
    def enqueue_notice(
        self,
        *,
        recipient: str,
        notice_kind: str,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
    ) -> UUID: ...


class DomainEmailQueue(Protocol):
    def enqueue_event_email(
        self,
        *,
        recipient: str,
        event: NotificationEvent,
        audit_record_id: UUID,
    ) -> UUID: ...
