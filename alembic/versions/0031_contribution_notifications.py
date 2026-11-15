"""Allow privacy-safe contribution payment notices in the owned inbox.

Revision ID: 0031_contribution_notifications
Revises: 0030_finance_contributions
"""

from alembic import op

revision = "0031_contribution_notifications"
down_revision = "0030_finance_contributions"
branch_labels = None
depends_on = None


_NOTICE_KINDS = (
    "notice_kind IN ("
    "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
    "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
    "'finance.transfer.approval_requested','finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
    "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed','finance.withdrawal.reconciliation','finance.withdrawal.request_submitted','finance.withdrawal.approval_requested','finance.withdrawal.approved','finance.withdrawal.rejected','finance.withdrawal.more_approvals_required','finance.withdrawal.cancelled','finance.withdrawal.expired',"
    "'finance.deposit.requested','finance.deposit.completed','finance.deposit.failed','finance.deposit.reconciliation','finance.contribution.paid',"
    "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested','identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')"
)


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        _NOTICE_KINDS,
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_notification_inbox "
        "WHERE notice_kind = 'finance.contribution.paid') THEN "
        "RAISE EXCEPTION 'contribution notification history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        _NOTICE_KINDS.replace("'finance.contribution.paid',", ""),
    )
