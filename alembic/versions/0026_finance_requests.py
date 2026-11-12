"""Persist internal transfer requests and append-only approvals.

Revision ID: 0026_finance_requests
Revises: 0025_iam_verified_person_links
"""

import sqlalchemy as sa

from alembic import op

revision = "0026_finance_requests"
down_revision = "0025_iam_verified_person_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind", "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        "notice_kind IN ("
        "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
        "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created',"
        "'wallet_pin.changed','wallet_pin.reset','onboarding.completed','finance.transfer.approval_requested',"
        "'finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected',"
        "'finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
        "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed',"
        "'finance.withdrawal.reconciliation','identity.link.requested','identity.link.accepted',"
        "'identity.link.unlink_requested','identity.link.unlinked','identity.link.declined',"
        "'finance.policy.changed','finance.wallet.frozen')",
    )
    op.create_table(
        "uvse_finance_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("quote_id", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.String(24), server_default="internal_transfer", nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("source_organization_id", sa.Uuid(), nullable=True),
        sa.Column("source_kind", sa.String(16), nullable=True),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("requester_appointment_id", sa.Uuid(), nullable=True),
        sa.Column("requester_person_key", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("platform_fee_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("total_debit_minor", sa.BigInteger(), nullable=False),
        sa.Column("approval_policy_id", sa.Uuid(), nullable=False),
        sa.Column("approval_policy_version", sa.Integer(), nullable=False),
        sa.Column("required_approvals", sa.Integer(), nullable=False),
        sa.Column("snapshot_digest", sa.String(64), nullable=False),
        sa.Column("justification", sa.String(240), nullable=True),
        sa.Column("state", sa.String(24), server_default="pending_approval", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("settled_audit_id", sa.Uuid(), nullable=True),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "operation = 'internal_transfer'", name=op.f("ck_uvse_finance_request_operation")
        ),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_request_currency")),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_uvse_finance_request_amount")),
        sa.CheckConstraint(
            "platform_fee_minor = 0", name=op.f("ck_uvse_finance_request_internal_fee")
        ),
        sa.CheckConstraint(
            "total_debit_minor = amount_minor", name=op.f("ck_uvse_finance_request_total_debit")
        ),
        sa.CheckConstraint(
            "required_approvals BETWEEN 0 AND 11",
            name=op.f("ck_uvse_finance_request_required_approvals"),
        ),
        sa.CheckConstraint(
            "state IN ('pending_approval','posted','rejected','cancelled','expired')",
            name=op.f("ck_uvse_finance_request_state"),
        ),
        sa.CheckConstraint(
            "source_wallet_id <> destination_wallet_id",
            name=op.f("ck_uvse_finance_request_different_wallets"),
        ),
        sa.CheckConstraint(
            "length(snapshot_digest) = 64", name=op.f("ck_uvse_finance_request_snapshot_digest")
        ),
        sa.CheckConstraint(
            "(source_organization_id IS NULL AND source_kind IS NULL AND requester_appointment_id IS NULL AND required_approvals = 0) OR "
            "(source_organization_id IS NOT NULL AND source_kind IS NOT NULL AND source_kind IN ('cbo','group') AND requester_appointment_id IS NOT NULL AND required_approvals >= 1)",
            name=op.f("ck_uvse_finance_request_source_authority"),
        ),
        sa.CheckConstraint(
            "(state IN ('pending_approval','cancelled','expired','rejected') AND settled_at IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'posted' AND settled_at IS NOT NULL AND journal_batch_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_request_settlement"),
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_finance_request_revision")),
        sa.ForeignKeyConstraint(["quote_id"], ["uvse_finance_quote.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["source_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["requester_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["requester_appointment_id"], ["uvse_executive_appointment.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["approval_policy_id"], ["uvse_finance_approval_policy.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["settled_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_request")),
        sa.UniqueConstraint("quote_id", name=op.f("uq_uvse_finance_request_quote")),
    )
    op.create_index(
        "ix_finance_request_requester_created",
        "uvse_finance_request",
        ["requester_id", "created_at"],
    )
    op.create_index(
        "ix_finance_request_source_state",
        "uvse_finance_request",
        ["source_organization_id", "state", "created_at"],
    )
    op.create_table(
        "uvse_finance_approval_decision",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("approver_id", sa.Uuid(), nullable=False),
        sa.Column("assignment_id", sa.Uuid(), nullable=False),
        sa.Column("approver_person_key", sa.String(36), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(240), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "decision IN ('approved','rejected')",
            name=op.f("ck_uvse_finance_approval_decision_decision"),
        ),
        sa.CheckConstraint(
            "length(approver_person_key) = 36",
            name=op.f("ck_uvse_finance_approval_decision_person_key"),
        ),
        sa.ForeignKeyConstraint(["request_id"], ["uvse_finance_request.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["approver_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["assignment_id"], ["uvse_admin_assignment.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_approval_decision")),
        sa.UniqueConstraint("request_id", "approver_id", name=op.f("uq_finance_decision_approver")),
        sa.UniqueConstraint(
            "request_id", "approver_person_key", name=op.f("uq_finance_decision_person")
        ),
    )
    op.create_index(
        "ix_finance_decision_request_created",
        "uvse_finance_approval_decision",
        ["request_id", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_reject_finance_request_snapshot_mutation() RETURNS trigger AS $$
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
    op.execute(
        "CREATE TRIGGER uvse_finance_request_snapshot_immutable BEFORE UPDATE OR DELETE "
        "ON uvse_finance_request FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_request_snapshot_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_request_no_truncate BEFORE TRUNCATE ON uvse_finance_request "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_request_snapshot_mutation()"
    )
    op.execute(
        """
        CREATE FUNCTION uvse_reject_finance_decision_mutation() RETURNS trigger AS $$
        BEGIN
          RAISE EXCEPTION 'finance approval decisions are append-only' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_decision_append_only BEFORE UPDATE OR DELETE "
        "ON uvse_finance_approval_decision FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_decision_no_truncate BEFORE TRUNCATE ON uvse_finance_approval_decision "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER uvse_finance_decision_no_truncate ON uvse_finance_approval_decision")
    op.execute("DROP TRIGGER uvse_finance_decision_append_only ON uvse_finance_approval_decision")
    op.execute("DROP FUNCTION uvse_reject_finance_decision_mutation()")
    op.execute("DROP TRIGGER uvse_finance_request_no_truncate ON uvse_finance_request")
    op.execute("DROP TRIGGER uvse_finance_request_snapshot_immutable ON uvse_finance_request")
    op.execute("DROP FUNCTION uvse_reject_finance_request_snapshot_mutation()")
    op.drop_index(
        "ix_finance_decision_request_created", table_name="uvse_finance_approval_decision"
    )
    op.drop_table("uvse_finance_approval_decision")
    op.drop_index("ix_finance_request_source_state", table_name="uvse_finance_request")
    op.drop_index("ix_finance_request_requester_created", table_name="uvse_finance_request")
    op.drop_table("uvse_finance_request")
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind", "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        "notice_kind IN ("
        "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
        "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created',"
        "'wallet_pin.changed','wallet_pin.reset','onboarding.completed','finance.transfer.approval_requested',"
        "'finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected',"
        "'finance.transfer.posted','finance.withdrawal.processing','finance.withdrawal.completed',"
        "'finance.withdrawal.failed','finance.withdrawal.reconciliation','identity.link.requested',"
        "'identity.link.accepted','identity.link.unlink_requested','identity.link.unlinked',"
        "'identity.link.declined','finance.policy.changed','finance.wallet.frozen')",
    )
