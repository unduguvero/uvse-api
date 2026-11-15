"""Persist Branch request authority and contribution enrollment/reminders.

Revision ID: 0034_contribution_enroll
Revises: 0033_transfer_legs
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0034_contribution_enroll"
down_revision: str | None = "0033_transfer_legs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KINDS = (
    "notice_kind IN ("
    "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
    "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
    "'finance.transfer.approval_requested','finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
    "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed','finance.withdrawal.reconciliation','finance.withdrawal.request_submitted','finance.withdrawal.approval_requested','finance.withdrawal.approved','finance.withdrawal.rejected','finance.withdrawal.more_approvals_required','finance.withdrawal.cancelled','finance.withdrawal.expired',"
    "'finance.deposit.requested','finance.deposit.completed','finance.deposit.failed','finance.deposit.reconciliation','finance.contribution.paid',"
    "'finance.contribution.invited','finance.contribution.join_requested','finance.contribution.invitation_accepted','finance.contribution.invitation_declined','finance.contribution.join_approved','finance.contribution.join_declined',"
    "'finance.contribution.deadline_72h','finance.contribution.deadline_24h','finance.contribution.deadline_6h','finance.contribution.deadline_1h',"
    "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested','identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')"
)


def upgrade() -> None:
    op.add_column(
        "uvse_finance_request",
        sa.Column(
            "requester_audience", sa.String(length=16), server_default="client", nullable=False
        ),
    )
    op.add_column(
        "uvse_finance_request", sa.Column("requester_assignment_id", sa.Uuid(), nullable=True)
    )
    op.create_foreign_key(
        op.f("fk_uvse_finance_request_requester_assignment_id_uvse_admin_assignment"),
        "uvse_finance_request",
        "uvse_admin_assignment",
        ["requester_assignment_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_source_authority"), "uvse_finance_request", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_source_authority"),
        "uvse_finance_request",
        "(requester_audience = 'client' AND source_organization_id IS NULL AND source_kind IS NULL AND requester_appointment_id IS NULL AND requester_assignment_id IS NULL AND required_approvals = 0) OR "
        "(requester_audience = 'client' AND source_organization_id IS NOT NULL AND source_kind IN ('cbo','group') AND requester_appointment_id IS NOT NULL AND requester_assignment_id IS NULL AND required_approvals >= 1) OR "
        "(requester_audience = 'admin' AND source_organization_id IS NOT NULL AND source_kind = 'branch' AND requester_appointment_id IS NULL AND requester_assignment_id IS NOT NULL AND required_approvals = 0)",
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_reject_finance_request_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
          IF TG_OP <> 'UPDATE' OR
             OLD.quote_id IS DISTINCT FROM NEW.quote_id OR
             OLD.operation IS DISTINCT FROM NEW.operation OR
             OLD.source_wallet_id IS DISTINCT FROM NEW.source_wallet_id OR
             OLD.destination_wallet_id IS DISTINCT FROM NEW.destination_wallet_id OR
             OLD.source_organization_id IS DISTINCT FROM NEW.source_organization_id OR
             OLD.source_kind IS DISTINCT FROM NEW.source_kind OR
             OLD.requester_id IS DISTINCT FROM NEW.requester_id OR
             OLD.requester_audience IS DISTINCT FROM NEW.requester_audience OR
             OLD.requester_appointment_id IS DISTINCT FROM NEW.requester_appointment_id OR
             OLD.requester_assignment_id IS DISTINCT FROM NEW.requester_assignment_id OR
             OLD.requester_person_key IS DISTINCT FROM NEW.requester_person_key OR
             OLD.amount_minor IS DISTINCT FROM NEW.amount_minor OR
             OLD.platform_fee_minor IS DISTINCT FROM NEW.platform_fee_minor OR
             OLD.total_debit_minor IS DISTINCT FROM NEW.total_debit_minor OR
             OLD.approval_policy_id IS DISTINCT FROM NEW.approval_policy_id OR
             OLD.approval_policy_version IS DISTINCT FROM NEW.approval_policy_version OR
             OLD.required_approvals IS DISTINCT FROM NEW.required_approvals OR
             OLD.snapshot_digest IS DISTINCT FROM NEW.snapshot_digest OR
             OLD.justification IS DISTINCT FROM NEW.justification OR
             OLD.expires_at IS DISTINCT FROM NEW.expires_at THEN
            RAISE EXCEPTION 'finance request snapshot is immutable' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )

    op.create_table(
        "uvse_finance_contribution_subscription",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("assigned_amount_minor", sa.BigInteger(), nullable=True),
        sa.Column("invited_by", sa.Uuid(), nullable=True),
        sa.Column("invitation_audit_id", sa.Uuid(), nullable=True),
        sa.Column("decision_audit_id", sa.Uuid(), nullable=True),
        sa.Column("invited_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("responded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "state IN ('invited','requested','active','declined','cancelled')",
            name=op.f("ck_uvse_finance_contribution_subscription_state"),
        ),
        sa.CheckConstraint(
            "assigned_amount_minor IS NULL OR assigned_amount_minor > 0",
            name=op.f("ck_uvse_finance_contribution_subscription_assigned_amount"),
        ),
        sa.CheckConstraint(
            "state <> 'active' OR (assigned_amount_minor IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_contribution_subscription_active_assignment"),
        ),
        sa.ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_contribution_subscription_obligation_id_uvse_finance_contribution_obligation"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["member_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_contribution_subscription_member_id_uvse_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["invited_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_contribution_subscription_invited_by_uvse_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["invitation_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_contribution_subscription_invitation_audit_id_uvse_audit_record"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_contribution_subscription_decision_audit_id_uvse_audit_record"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_contribution_subscription")),
        sa.UniqueConstraint(
            "obligation_id", "member_id", name=op.f("uq_contribution_subscription_member")
        ),
    )
    op.create_index(
        "ix_contribution_subscription_obligation_state",
        "uvse_finance_contribution_subscription",
        ["obligation_id", "state", "member_id"],
    )
    op.create_table(
        "uvse_finance_contribution_reminder",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("lead_time_seconds", sa.Integer(), nullable=False),
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "lead_time_seconds IN (259200,86400,21600,3600)",
            name=op.f("ck_uvse_finance_contribution_reminder_lead_time"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','completed','skipped')",
            name=op.f("ck_uvse_finance_contribution_reminder_state"),
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND completed_at IS NULL) OR (state IN ('completed','skipped') AND completed_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_contribution_reminder_completion"),
        ),
        sa.ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_contribution_reminder_obligation_id_uvse_finance_contribution_obligation"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_contribution_reminder")),
        sa.UniqueConstraint(
            "obligation_id", "lead_time_seconds", name=op.f("uq_contribution_reminder_stage")
        ),
    )
    op.create_index(
        "ix_contribution_reminder_due",
        "uvse_finance_contribution_reminder",
        ["state", "scheduled_at", "id"],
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
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_subscription) OR "
        "EXISTS (SELECT 1 FROM uvse_finance_contribution_reminder) OR "
        "EXISTS (SELECT 1 FROM uvse_finance_request WHERE requester_audience = 'admin' OR requester_assignment_id IS NOT NULL) OR "
        "EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind LIKE 'finance.contribution.%' AND notice_kind <> 'finance.contribution.paid') THEN "
        "RAISE EXCEPTION 'contribution enrollment/reminder history and Branch finance requests must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        _NOTICE_KINDS.replace(
            "'finance.contribution.invited','finance.contribution.join_requested','finance.contribution.invitation_accepted','finance.contribution.invitation_declined','finance.contribution.join_approved','finance.contribution.join_declined',",
            "",
        ).replace(
            "'finance.contribution.deadline_72h','finance.contribution.deadline_24h','finance.contribution.deadline_6h','finance.contribution.deadline_1h',",
            "",
        ),
    )
    op.drop_index("ix_contribution_reminder_due", table_name="uvse_finance_contribution_reminder")
    op.drop_table("uvse_finance_contribution_reminder")
    op.drop_index(
        "ix_contribution_subscription_obligation_state",
        table_name="uvse_finance_contribution_subscription",
    )
    op.drop_table("uvse_finance_contribution_subscription")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_reject_finance_request_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
          IF TG_OP <> 'UPDATE' OR
             OLD.quote_id IS DISTINCT FROM NEW.quote_id OR
             OLD.operation IS DISTINCT FROM NEW.operation OR
             OLD.source_wallet_id IS DISTINCT FROM NEW.source_wallet_id OR
             OLD.destination_wallet_id IS DISTINCT FROM NEW.destination_wallet_id OR
             OLD.source_organization_id IS DISTINCT FROM NEW.source_organization_id OR
             OLD.source_kind IS DISTINCT FROM NEW.source_kind OR
             OLD.requester_id IS DISTINCT FROM NEW.requester_id OR
             OLD.requester_appointment_id IS DISTINCT FROM NEW.requester_appointment_id OR
             OLD.requester_person_key IS DISTINCT FROM NEW.requester_person_key OR
             OLD.amount_minor IS DISTINCT FROM NEW.amount_minor OR
             OLD.platform_fee_minor IS DISTINCT FROM NEW.platform_fee_minor OR
             OLD.total_debit_minor IS DISTINCT FROM NEW.total_debit_minor OR
             OLD.approval_policy_id IS DISTINCT FROM NEW.approval_policy_id OR
             OLD.approval_policy_version IS DISTINCT FROM NEW.approval_policy_version OR
             OLD.required_approvals IS DISTINCT FROM NEW.required_approvals OR
             OLD.snapshot_digest IS DISTINCT FROM NEW.snapshot_digest OR
             OLD.justification IS DISTINCT FROM NEW.justification OR
             OLD.expires_at IS DISTINCT FROM NEW.expires_at THEN
            RAISE EXCEPTION 'finance request snapshot is immutable' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_source_authority"), "uvse_finance_request", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_source_authority"),
        "uvse_finance_request",
        "(source_organization_id IS NULL AND source_kind IS NULL AND requester_appointment_id IS NULL AND required_approvals = 0) OR "
        "(source_organization_id IS NOT NULL AND source_kind IS NOT NULL AND source_kind IN ('cbo','group') AND requester_appointment_id IS NOT NULL AND required_approvals >= 1)",
    )
    op.drop_constraint(
        op.f("fk_uvse_finance_request_requester_assignment_id_uvse_admin_assignment"),
        "uvse_finance_request",
        type_="foreignkey",
    )
    op.drop_column("uvse_finance_request", "requester_assignment_id")
    op.drop_column("uvse_finance_request", "requester_audience")
