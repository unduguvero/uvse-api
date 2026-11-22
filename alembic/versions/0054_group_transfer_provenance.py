"""Record source Groups for same-CBO membership transfers.

Revision ID: 0054_group_transfer_provenance
Revises: 0053_merry_go_round_notices
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0054_group_transfer_provenance"
down_revision: str | None = "0053_merry_go_round_notices"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PREVIOUS_NOTICE_KINDS = (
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
    "'identity.link.unlinked','identity.link.declined','community.assignment.role_changed',"
    "'finance.policy.changed','finance.wallet.frozen',"
    "'finance.contribution.merry_go_round.turn_scheduled',"
    "'finance.contribution.merry_go_round.cycle_completed'"
)
_NOTICE_KINDS = (
    _PREVIOUS_NOTICE_KINDS.removesuffix("'finance.contribution.merry_go_round.cycle_completed'")
    + "'finance.contribution.merry_go_round.cycle_completed',"
    "'community.group_transfer.requested','community.group_transfer.approved',"
    "'community.group_transfer.rejected'"
)


def upgrade() -> None:
    op.add_column(
        "uvse_group_placement_request",
        sa.Column("source_group_id", sa.Uuid(), nullable=True),
    )
    op.create_foreign_key(
        "fk_group_placement_request_source_group_cbo",
        "uvse_group_placement_request",
        "uvse_organization",
        ["source_group_id", "cbo_id"],
        ["id", "parent_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        op.f("ck_uvse_group_placement_request_distinct_source_destination"),
        "uvse_group_placement_request",
        "source_group_id IS NULL OR source_group_id <> group_id",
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
        sa.text(
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind IN ("
            "'community.group_transfer.requested','community.group_transfer.approved',"
            "'community.group_transfer.rejected')) THEN "
            "RAISE EXCEPTION 'Group transfer notification history must be retained before downgrade' "
            "USING ERRCODE = '23514'; END IF; END $$"
        )
    )
    op.execute(
        sa.text(
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_group_placement_request "
            "WHERE source_group_id IS NOT NULL) THEN "
            "RAISE EXCEPTION 'Group transfer provenance must be retained before downgrade' "
            "USING ERRCODE = '23514'; END IF; END $$"
        )
    )
    op.drop_constraint(
        op.f("ck_uvse_group_placement_request_distinct_source_destination"),
        "uvse_group_placement_request",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        f"notice_kind IN ({_PREVIOUS_NOTICE_KINDS})",
    )
    op.drop_constraint(
        "fk_group_placement_request_source_group_cbo",
        "uvse_group_placement_request",
        type_="foreignkey",
    )
    op.drop_column("uvse_group_placement_request", "source_group_id")
