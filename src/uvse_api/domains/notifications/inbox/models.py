"""Recipient-owned in-app security notices, separate from email delivery state."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class NotificationInboxItem(Base):
    __tablename__ = "uvse_notification_inbox"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "notice_kind IN ("
            "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
            "'sessions.recovered','mfa.verified','mfa.recovery_generated',"
            "'mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed',"
            "'wallet_pin.reset','onboarding.completed','finance.transfer.approval_requested',"
            "'finance.transfer.request_submitted','finance.transfer.approved',"
            "'finance.transfer.rejected','finance.transfer.posted',"
            "'finance.transfer.cancelled','finance.transfer.expired',"
            "'finance.withdrawal.processing','finance.withdrawal.completed',"
            "'finance.withdrawal.failed','finance.withdrawal.reconciliation',"
            "'finance.withdrawal.reversal.requested','finance.withdrawal.reversal.failed',"
            "'finance.withdrawal.reversal.reconciliation','finance.withdrawal.reversal.completed',"
            "'finance.withdrawal.request_submitted','finance.withdrawal.approval_requested',"
            "'finance.withdrawal.approved','finance.withdrawal.rejected',"
            "'finance.withdrawal.more_approvals_required','finance.withdrawal.cancelled','finance.withdrawal.expired',"
            "'finance.deposit.requested','finance.deposit.completed','finance.deposit.failed','finance.deposit.reconciliation',"
            "'finance.contribution.paid','finance.contribution.goal_withdrawal_posted',"
            "'finance.contribution.invited',"
            "'finance.contribution.join_requested','finance.contribution.invitation_accepted',"
            "'finance.contribution.invitation_declined','finance.contribution.join_approved',"
            "'finance.contribution.join_declined','finance.contribution.deadline_72h',"
            "'finance.contribution.deadline_24h','finance.contribution.deadline_6h',"
            "'finance.contribution.deadline_1h',"
            "'finance.contribution.program_submitted','finance.contribution.program_approved',"
            "'finance.contribution.program_review_required','finance.contribution.program_declined',"
            "'finance.contribution.extension_requested',"
            "'finance.contribution.organization_invited',"
            "'finance.contribution.organization_invitation_accepted',"
            "'finance.contribution.organization_invitation_declined',"
            "'finance.contribution.cycle_prepared','finance.contribution.cycle_scheduled',"
            "'finance.contribution.cycle_started','finance.contribution.cycle_opt_out_confirmed',"
            "'finance.contribution.merry_go_round.turn_scheduled',"
            "'finance.contribution.merry_go_round.payout_held',"
            "'finance.contribution.merry_go_round.cycle_completed',"
            "'finance.contribution.merry_go_round_restarted','finance.contribution.merry_go_round_stopped',"
            "'finance.contribution.cycle_cancelled',"
            "'finance.contribution.cycle_expired',"
            "'finance.contribution.cycle_participant_opted_out',"
            "'finance.contribution.extension_approved','finance.contribution.extension_declined',"
            "'finance.contribution.closeout_requested','finance.contribution.closeout_approved',"
            "'finance.contribution.closeout_declined',"
            "'finance.collective_residual.posted',"
            "'finance.cbo_subscription.obligation_due',"
            "'finance.cbo_subscription.overdue_reminder','finance.cbo_subscription.overdue_escalation',"
            "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested',"
            "'identity.link.unlinked','identity.link.declined','community.assignment.role_changed',"
            "'community.assignment.revoked','community.membership.ended',"
            "'community.membership.suspended','community.membership.reactivated',"
            "'community.group_transfer.requested','community.group_transfer.approved',"
            "'community.group_transfer.rejected',"
            "'community.membership_transfer.requested','community.membership_transfer.approved',"
            "'community.membership_transfer.rejected','community.membership_transfer.cancelled',"
            "'finance.policy.changed','finance.wallet.frozen','finance.savings.fixed_deposit_matured','finance.contribution.mgr.rotation_terms_acceptance','finance.contribution.mgr.recovery_notice','finance.contribution.mgr.discipline_notice','finance.contribution.mgr.savings_recovery_notice','support.case.updated')",
            name="notice_kind",
        ),
        CheckConstraint("read_at IS NULL OR read_at >= created_at", name="read_time"),
        CheckConstraint("archived_at IS NULL OR archived_at >= created_at", name="archive_time"),
        CheckConstraint(
            "category IN ('security','finance','organization','system')", name="category"
        ),
        CheckConstraint("severity IN ('info','action_required','security')", name="severity"),
        UniqueConstraint(
            "recipient_id",
            "audience",
            "dedupe_key",
            name="uq_uvse_notification_inbox_recipient_dedupe",
        ),
        Index(
            "ix_uvse_notification_inbox_owner_audience_created",
            "recipient_id",
            "audience",
            "created_at",
            "id",
        ),
        Index(
            "ix_uvse_notification_inbox_unread",
            "recipient_id",
            "audience",
            "created_at",
            "id",
            postgresql_where=text("read_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"))
    audit_record_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id"))
    audience: Mapped[str] = mapped_column(String(16))
    notice_kind: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(String(120))
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(24))
    resource_type: Mapped[str | None] = mapped_column(String(80))
    resource_id: Mapped[UUID | None]
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_organization.id",
            ondelete="RESTRICT",
            name="fk_uvse_notification_inbox_organization",
        )
    )
    dedupe_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
