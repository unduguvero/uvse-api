"""Record auditable Admin decline decisions for Grow proposals.

Revision ID: 0050_contrib_decline
Revises: 0049_kyc_tax_review
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0050_contrib_decline"
down_revision: str | None = "0049_kyc_tax_review"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KINDS = (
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
    "'finance.contribution.paid','finance.contribution.invited',"
    "'finance.contribution.join_requested','finance.contribution.invitation_accepted',"
    "'finance.contribution.invitation_declined','finance.contribution.join_approved',"
    "'finance.contribution.join_declined','finance.contribution.deadline_72h',"
    "'finance.contribution.deadline_24h','finance.contribution.deadline_6h',"
    "'finance.contribution.deadline_1h',"
    "'finance.contribution.program_submitted','finance.contribution.program_approved',"
    "'finance.contribution.program_declined','finance.contribution.program_review_required',"
    "'finance.contribution.extension_requested','finance.contribution.cycle_prepared',"
    "'finance.contribution.cycle_scheduled','finance.contribution.cycle_started',"
    "'finance.contribution.cycle_cancelled','finance.contribution.cycle_expired',"
    "'finance.contribution.cycle_opt_out_confirmed','finance.contribution.cycle_participant_opted_out',"
    "'finance.contribution.extension_approved','finance.contribution.extension_declined',"
    "'finance.contribution.merry_go_round_restarted','finance.contribution.merry_go_round_stopped',"
    "'finance.contribution.organization_invited',"
    "'finance.contribution.organization_invitation_accepted',"
    "'finance.contribution.organization_invitation_declined',"
    "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested',"
    "'identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen'"
)


def upgrade() -> None:
    op.add_column(
        "uvse_finance_contribution_program",
        sa.Column("declined_by", sa.Uuid(), nullable=True),
    )
    op.add_column(
        "uvse_finance_contribution_program",
        sa.Column("declined_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "uvse_finance_contribution_program",
        sa.Column("decline_reason", sa.String(length=500), nullable=True),
    )
    op.create_foreign_key(
        op.f("fk_uvse_finance_contribution_program_declined_by_uvse_identity"),
        "uvse_finance_contribution_program",
        "uvse_identity",
        ["declined_by"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_program_declined_review"),
        "uvse_finance_contribution_program",
        "(state = 'declined' AND declined_by IS NOT NULL AND declined_at IS NOT NULL AND decline_reason IS NOT NULL) OR "
        "(state <> 'declined' AND declined_by IS NULL AND declined_at IS NULL AND decline_reason IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_program_decline_reason"),
        "uvse_finance_contribution_program",
        "decline_reason IS NULL OR length(trim(decline_reason)) BETWEEN 10 AND 500",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_contribution_program_declined_time"),
        "uvse_finance_contribution_program",
        "declined_at IS NULL OR declined_at >= created_at",
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        f"notice_kind IN ({_NOTICE_KINDS})",
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_program "
        "WHERE state = 'declined') OR EXISTS (SELECT 1 FROM uvse_notification_inbox "
        "WHERE notice_kind = 'finance.contribution.program_declined') THEN "
        "RAISE EXCEPTION 'contribution proposal decline history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    notice_kinds = _NOTICE_KINDS.replace(
        "'finance.contribution.program_declined','finance.contribution.program_review_required',",
        "'finance.contribution.program_review_required',",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        f"notice_kind IN ({notice_kinds})",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_program_declined_time"),
        "uvse_finance_contribution_program",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_program_decline_reason"),
        "uvse_finance_contribution_program",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_contribution_program_declined_review"),
        "uvse_finance_contribution_program",
        type_="check",
    )
    op.drop_constraint(
        op.f("fk_uvse_finance_contribution_program_declined_by_uvse_identity"),
        "uvse_finance_contribution_program",
        type_="foreignkey",
    )
    op.drop_column("uvse_finance_contribution_program", "decline_reason")
    op.drop_column("uvse_finance_contribution_program", "declined_at")
    op.drop_column("uvse_finance_contribution_program", "declined_by")
