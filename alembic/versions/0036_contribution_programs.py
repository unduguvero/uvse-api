"""Finance-owned contribution programs, cycles and restricted escrow.

Revision ID: 0036_contribution_programs
Revises: 0035_contribution_enroll
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0036_contribution_programs"
down_revision: str | None = "0035_contribution_enroll"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KINDS = (
    "notice_kind IN ("
    "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
    "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
    "'finance.transfer.approval_requested','finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
    "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed','finance.withdrawal.reconciliation','finance.withdrawal.request_submitted','finance.withdrawal.approval_requested','finance.withdrawal.approved','finance.withdrawal.rejected','finance.withdrawal.more_approvals_required','finance.withdrawal.cancelled','finance.withdrawal.expired',"
    "'finance.deposit.requested','finance.deposit.completed','finance.deposit.failed','finance.deposit.reconciliation',"
    "'finance.contribution.paid','finance.contribution.invited','finance.contribution.join_requested','finance.contribution.invitation_accepted','finance.contribution.invitation_declined','finance.contribution.join_approved','finance.contribution.join_declined','finance.contribution.deadline_72h','finance.contribution.deadline_24h','finance.contribution.deadline_6h','finance.contribution.deadline_1h',"
    "'finance.contribution.program_submitted','finance.contribution.program_approved','finance.contribution.program_review_required',"
    "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested','identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')"
)


def upgrade() -> None:
    op.create_table(
        "uvse_finance_contribution_escrow",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("branch_organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "branch_organization_kind", sa.String(16), server_default="branch", nullable=False
        ),
        sa.Column("ledger_account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["ledger_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("branch_organization_id", name="uq_uvse_contribution_escrow_branch"),
        sa.UniqueConstraint("ledger_account_id", name="uq_uvse_contribution_escrow_ledger"),
        sa.CheckConstraint(
            "state IN ('active','frozen','closed')",
            name="ck_uvse_finance_contribution_escrow_state",
        ),
        sa.CheckConstraint("currency = 'KES'", name="ck_uvse_finance_contribution_escrow_currency"),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name="ck_uvse_finance_contribution_escrow_branch_kind",
        ),
    )
    op.create_table(
        "uvse_finance_contribution_program",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("owner_type", sa.String(16), nullable=False),
        sa.Column("owner_identity_id", postgresql.UUID(as_uuid=True)),
        sa.Column("owner_organization_id", postgresql.UUID(as_uuid=True)),
        sa.Column("scope_organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("initiator_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("program_type", sa.String(24), nullable=False),
        sa.Column("funding_mode", sa.String(32), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("description", sa.String(2000), server_default="", nullable=False),
        sa.Column("category", sa.String(48), server_default="general", nullable=False),
        sa.Column("beneficiary_type", sa.String(16), nullable=False),
        sa.Column("beneficiary_identity_id", postgresql.UUID(as_uuid=True)),
        sa.Column("beneficiary_organization_id", postgresql.UUID(as_uuid=True)),
        sa.Column("recurrence", sa.String(16)),
        sa.Column("proposed_target_minor", sa.BigInteger()),
        sa.Column("proposed_due_at", sa.DateTime(timezone=True)),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(32), server_default="proposed", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["owner_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["owner_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["scope_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["initiator_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "owner_type IN ('member','organization')",
            name="ck_uvse_finance_contribution_program_owner_type",
        ),
        sa.CheckConstraint(
            "(owner_type = 'member' AND owner_identity_id IS NOT NULL AND owner_organization_id IS NULL) OR (owner_type = 'organization' AND owner_identity_id IS NULL AND owner_organization_id IS NOT NULL)",
            name="ck_uvse_finance_contribution_program_owner",
        ),
        sa.CheckConstraint(
            "program_type IN ('personal_goal','organization_goal','welfare','merry_go_round')",
            name="ck_uvse_finance_contribution_program_program_type",
        ),
        sa.CheckConstraint(
            "funding_mode IN ('fixed_total','matched_per_participant','rotation')",
            name="ck_uvse_finance_contribution_program_funding_mode",
        ),
        sa.CheckConstraint(
            "state IN ('proposed','pending_admin_approval','approved','active','paused','completed','cancelled','declined')",
            name="ck_uvse_finance_contribution_program_state",
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name="ck_uvse_finance_contribution_program_currency"
        ),
        sa.CheckConstraint(
            "proposed_target_minor IS NULL OR proposed_target_minor > 0",
            name="ck_uvse_finance_contribution_program_proposed_target",
        ),
        sa.CheckConstraint("version > 0", name="ck_uvse_finance_contribution_program_version"),
        sa.CheckConstraint(
            "(beneficiary_type = 'member' AND beneficiary_identity_id IS NOT NULL AND beneficiary_organization_id IS NULL) OR (beneficiary_type = 'organization' AND beneficiary_identity_id IS NULL AND beneficiary_organization_id IS NOT NULL)",
            name="ck_uvse_finance_contribution_program_beneficiary",
        ),
    )
    op.create_index(
        "ix_uvse_contribution_program_scope_state",
        "uvse_finance_contribution_program",
        ["scope_organization_id", "state"],
    )
    op.create_table(
        "uvse_finance_contribution_cycle",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cycle_number", sa.Integer(), nullable=False),
        sa.Column("program_version", sa.Integer(), nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("collected_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(24), server_default="enrolling", nullable=False),
        sa.Column("escrow_account_id", postgresql.UUID(as_uuid=True)),
        sa.Column("starts_at", sa.DateTime(timezone=True)),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True)),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["escrow_account_id"], ["uvse_finance_contribution_escrow.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "program_id", "cycle_number", name="uq_uvse_finance_contribution_cycle_number"
        ),
        sa.CheckConstraint(
            "cycle_number > 0", name="ck_uvse_finance_contribution_cycle_cycle_number"
        ),
        sa.CheckConstraint("target_minor > 0", name="ck_uvse_finance_contribution_cycle_target"),
        sa.CheckConstraint(
            "collected_minor >= 0 AND collected_minor <= target_minor",
            name="ck_uvse_finance_contribution_cycle_collected",
        ),
        sa.CheckConstraint("currency = 'KES'", name="ck_uvse_finance_contribution_cycle_currency"),
        sa.CheckConstraint(
            "state IN ('enrolling','active','extension_requested','release_pending','completed','refund_pending','cancelled','expired')",
            name="ck_uvse_finance_contribution_cycle_state",
        ),
    )
    op.create_index(
        "ix_uvse_contribution_cycle_due", "uvse_finance_contribution_cycle", ["state", "due_at"]
    )
    op.create_table(
        "uvse_finance_contribution_participation",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_type", sa.String(16), nullable=False),
        sa.Column("identity_id", postgresql.UUID(as_uuid=True)),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True)),
        sa.Column("state", sa.String(16), server_default="requested", nullable=False),
        sa.Column("assigned_minor", sa.BigInteger()),
        sa.Column("approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("accepted_at", sa.DateTime(timezone=True)),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "target_type IN ('member','organization')",
            name="ck_uvse_finance_contribution_participation_target_type",
        ),
        sa.CheckConstraint(
            "(target_type = 'member' AND identity_id IS NOT NULL AND organization_id IS NULL) OR (target_type = 'organization' AND identity_id IS NULL AND organization_id IS NOT NULL)",
            name="ck_uvse_finance_contribution_participation_target",
        ),
        sa.CheckConstraint(
            "state IN ('suggested','invited','accepted','requested','approved','declined','removed')",
            name="ck_uvse_finance_contribution_participation_state",
        ),
        sa.CheckConstraint(
            "assigned_minor IS NULL OR assigned_minor > 0",
            name="ck_uvse_finance_contribution_participation_assigned",
        ),
    )
    op.create_index(
        "uq_uvse_contribution_participant_member",
        "uvse_finance_contribution_participation",
        ["program_id", "identity_id"],
        unique=True,
        postgresql_where=sa.text("target_type = 'member'"),
    )
    op.create_index(
        "uq_uvse_contribution_participant_org",
        "uvse_finance_contribution_participation",
        ["program_id", "organization_id"],
        unique=True,
        postgresql_where=sa.text("target_type = 'organization'"),
    )
    op.create_table(
        "uvse_finance_contribution_payment_command",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("participation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payer_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_wallet_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("journal_batch_id", postgresql.UUID(as_uuid=True)),
        sa.Column("audit_record_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["payer_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint(
            "payer_identity_id", "idempotency_key", name="uq_uvse_contribution_payment_idempotency"
        ),
        sa.CheckConstraint(
            "amount_minor > 0", name="ck_uvse_finance_contribution_payment_command_amount"
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name="ck_uvse_finance_contribution_payment_command_currency"
        ),
        sa.CheckConstraint(
            "state IN ('pending','posted','cancelled')",
            name="ck_uvse_finance_contribution_payment_command_state",
        ),
        sa.CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR (state <> 'posted' AND journal_batch_id IS NULL)",
            name="ck_uvse_finance_contribution_payment_command_settlement",
        ),
    )
    op.create_table(
        "uvse_finance_contribution_payment_allocation",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("participation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payer_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_wallet_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("escrow_account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payment_command_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("journal_batch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("refunded_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["payer_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["escrow_account_id"], ["uvse_finance_contribution_escrow.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["payment_command_id"],
            ["uvse_finance_contribution_payment_command.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("payment_command_id", name="uq_uvse_contribution_payment_command"),
        sa.CheckConstraint(
            "amount_minor > 0", name="ck_uvse_finance_contribution_payment_allocation_amount"
        ),
        sa.CheckConstraint(
            "refunded_minor >= 0 AND refunded_minor <= amount_minor",
            name="ck_uvse_finance_contribution_payment_allocation_refunded",
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name="ck_uvse_finance_contribution_payment_allocation_currency"
        ),
    )
    op.create_table(
        "uvse_finance_contribution_payout",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("beneficiary_identity_id", postgresql.UUID(as_uuid=True)),
        sa.Column("beneficiary_organization_id", postgresql.UUID(as_uuid=True)),
        sa.Column("destination_wallet_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(24), server_default="pending_approval", nullable=False),
        sa.Column("branch_approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("owner_approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("journal_batch_id", postgresql.UUID(as_uuid=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("posted_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["branch_approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["owner_approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("cycle_id", name="uq_uvse_contribution_payout_cycle"),
        sa.CheckConstraint("amount_minor > 0", name="ck_uvse_finance_contribution_payout_amount"),
        sa.CheckConstraint(
            "state IN ('pending_approval','approved','posted','rejected')",
            name="ck_uvse_finance_contribution_payout_state",
        ),
        sa.CheckConstraint(
            "(beneficiary_identity_id IS NOT NULL AND beneficiary_organization_id IS NULL) OR (beneficiary_identity_id IS NULL AND beneficiary_organization_id IS NOT NULL)",
            name="ck_uvse_finance_contribution_payout_beneficiary",
        ),
        sa.CheckConstraint(
            "branch_approved_by IS NULL OR owner_approved_by IS NULL OR branch_approved_by <> owner_approved_by",
            name="ck_uvse_finance_contribution_payout_distinct_approvers",
        ),
        sa.CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR (state <> 'posted' AND journal_batch_id IS NULL)",
            name="ck_uvse_finance_contribution_payout_settlement",
        ),
    )
    op.create_table(
        "uvse_finance_contribution_refund",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("payment_allocation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("destination_wallet_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(24), server_default="pending_approval", nullable=False),
        sa.Column("branch_approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("owner_approved_by", postgresql.UUID(as_uuid=True)),
        sa.Column("journal_batch_id", postgresql.UUID(as_uuid=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("posted_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["payment_allocation_id"],
            ["uvse_finance_contribution_payment_allocation.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["branch_approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["owner_approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("payment_allocation_id", name="uq_uvse_contribution_refund_allocation"),
        sa.CheckConstraint("amount_minor > 0", name="ck_uvse_finance_contribution_refund_amount"),
        sa.CheckConstraint(
            "state IN ('pending_approval','approved','posted','rejected')",
            name="ck_uvse_finance_contribution_refund_state",
        ),
        sa.CheckConstraint(
            "branch_approved_by IS NULL OR owner_approved_by IS NULL OR branch_approved_by <> owner_approved_by",
            name="ck_uvse_finance_contribution_refund_distinct_approvers",
        ),
        sa.CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR (state <> 'posted' AND journal_batch_id IS NULL)",
            name="ck_uvse_finance_contribution_refund_settlement",
        ),
    )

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
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_program) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_cycle) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_participation) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_payment_allocation) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_payment_command) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_payout) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_refund) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_contribution_escrow) "
        "OR EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind IN "
        "('finance.contribution.program_submitted','finance.contribution.program_approved','finance.contribution.program_review_required')) "
        "THEN RAISE EXCEPTION 'contribution program financial history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        _NOTICE_KINDS.replace(
            "'finance.contribution.program_submitted','finance.contribution.program_approved','finance.contribution.program_review_required',",
            "",
        ),
    )
    op.drop_table("uvse_finance_contribution_refund")
    op.drop_table("uvse_finance_contribution_payout")
    op.drop_table("uvse_finance_contribution_payment_allocation")
    op.drop_table("uvse_finance_contribution_payment_command")
    op.drop_index(
        "uq_uvse_contribution_participant_org",
        table_name="uvse_finance_contribution_participation",
    )
    op.drop_index(
        "uq_uvse_contribution_participant_member",
        table_name="uvse_finance_contribution_participation",
    )
    op.drop_table("uvse_finance_contribution_participation")
    op.drop_index("ix_uvse_contribution_cycle_due", table_name="uvse_finance_contribution_cycle")
    op.drop_table("uvse_finance_contribution_cycle")
    op.drop_index(
        "ix_uvse_contribution_program_scope_state", table_name="uvse_finance_contribution_program"
    )
    op.drop_table("uvse_finance_contribution_program")
    op.drop_table("uvse_finance_contribution_escrow")
