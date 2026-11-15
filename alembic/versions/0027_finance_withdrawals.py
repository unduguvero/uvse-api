"""Add provider-safe KES withdrawal intents and verified event evidence.

Revision ID: 0027_finance_withdrawals
Revises: 0026_finance_requests
"""

import sqlalchemy as sa

from alembic import op

revision = "0027_finance_withdrawals"
down_revision = "0026_finance_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("uvse_finance_quote", sa.Column("recipient_ciphertext", sa.String(2048)))
    op.add_column("uvse_finance_quote", sa.Column("recipient_digest", sa.String(64)))
    op.add_column("uvse_finance_quote", sa.Column("recipient_last_four", sa.String(4)))
    op.create_check_constraint(
        op.f("ck_uvse_finance_quote_recipient"),
        "uvse_finance_quote",
        "(operation = 'internal_transfer' AND recipient_ciphertext IS NULL AND recipient_digest IS NULL AND recipient_last_four IS NULL) OR "
        "(operation = 'withdrawal' AND recipient_ciphertext IS NOT NULL AND length(recipient_digest) = 64 AND recipient_last_four ~ '^[0-9]{4}$')",
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_reject_finance_quote_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            IF ROW(NEW.id, NEW.actor_id, NEW.source_wallet_id, NEW.destination_wallet_id,
                    NEW.operation, NEW.currency, NEW.amount_minor, NEW.platform_fee_minor,
                    NEW.provider_charge_minor, NEW.total_debit_minor, NEW.fee_policy_id,
                    NEW.approval_policy_id, NEW.fee_policy_version, NEW.approval_policy_version,
                    NEW.required_source_approvals, NEW.snapshot_digest, NEW.audit_record_id,
                    NEW.created_at, NEW.expires_at, NEW.recipient_ciphertext, NEW.recipient_digest,
                    NEW.recipient_last_four)
                IS DISTINCT FROM
                ROW(OLD.id, OLD.actor_id, OLD.source_wallet_id, OLD.destination_wallet_id,
                    OLD.operation, OLD.currency, OLD.amount_minor, OLD.platform_fee_minor,
                    OLD.provider_charge_minor, OLD.total_debit_minor, OLD.fee_policy_id,
                    OLD.approval_policy_id, OLD.fee_policy_version, OLD.approval_policy_version,
                    OLD.required_source_approvals, OLD.snapshot_digest, OLD.audit_record_id,
                    OLD.created_at, OLD.expires_at, OLD.recipient_ciphertext, OLD.recipient_digest,
                    OLD.recipient_last_four)
                OR NOT (OLD.state = 'issued' AND NEW.state IN ('expired','invalidated','consumed')) THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        "notice_kind IN ("
        "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
        "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created',"
        "'wallet_pin.changed','wallet_pin.reset','onboarding.completed','finance.transfer.approval_requested',"
        "'finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected',"
        "'finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
        "'finance.withdrawal.request_submitted','finance.withdrawal.approval_requested',"
        "'finance.withdrawal.approved','finance.withdrawal.more_approvals_required','finance.withdrawal.rejected','finance.withdrawal.cancelled',"
        "'finance.withdrawal.expired','finance.withdrawal.processing','finance.withdrawal.completed',"
        "'finance.withdrawal.failed','finance.withdrawal.reconciliation',"
        "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested',"
        "'identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_operation"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_internal_fee"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_total_debit"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(op.f("ck_uvse_finance_request_state"), "uvse_finance_request", type_="check")
    op.drop_constraint(
        op.f("ck_uvse_finance_request_different_wallets"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_settlement"), "uvse_finance_request", type_="check"
    )
    op.alter_column(
        "uvse_finance_request", "destination_wallet_id", existing_type=sa.Uuid(), nullable=True
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_operation"),
        "uvse_finance_request",
        "operation IN ('internal_transfer','withdrawal')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_platform_fee"),
        "uvse_finance_request",
        "platform_fee_minor >= 0",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_total_debit"),
        "uvse_finance_request",
        "total_debit_minor = amount_minor + platform_fee_minor",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_state"),
        "uvse_finance_request",
        "state IN ('pending_approval','approved','processing','needs_reconciliation','posted','failed','rejected','cancelled','expired')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_operation_destination"),
        "uvse_finance_request",
        "(operation = 'internal_transfer' AND destination_wallet_id IS NOT NULL AND destination_wallet_id <> source_wallet_id AND platform_fee_minor = 0) OR "
        "(operation = 'withdrawal' AND destination_wallet_id IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_settlement"),
        "uvse_finance_request",
        "(state IN ('pending_approval','approved','processing','needs_reconciliation','cancelled','expired','rejected','failed') AND settled_at IS NULL AND journal_batch_id IS NULL) OR "
        "(state = 'posted' AND settled_at IS NOT NULL AND journal_batch_id IS NOT NULL)",
    )

    op.create_table(
        "uvse_finance_payout_intent",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(32), nullable=False),
        sa.Column("state", sa.String(32), server_default="ready", nullable=False),
        sa.Column("recipient_ciphertext", sa.String(2048), nullable=False),
        sa.Column("recipient_digest", sa.String(64), nullable=False),
        sa.Column("callback_token_ciphertext", sa.String(2048), nullable=False),
        sa.Column("callback_token_digest", sa.String(64), nullable=False),
        sa.Column("originator_conversation_id", sa.String(80), nullable=True),
        sa.Column("conversation_id", sa.String(80), nullable=True),
        sa.Column("provider_receipt_id", sa.String(40), nullable=True),
        sa.Column("failure_code", sa.String(40), nullable=True),
        sa.Column("dispatch_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("settled_audit_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("dispatch_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "provider_key = 'mpesa_daraja_b2c'", name="ck_uvse_finance_payout_intent_provider"
        ),
        sa.CheckConstraint(
            "state IN ('ready','dispatching','processing','needs_reconciliation','settled','failed','cancelled')",
            name="ck_uvse_finance_payout_intent_state",
        ),
        sa.CheckConstraint(
            "dispatch_attempts BETWEEN 0 AND 1",
            name="ck_uvse_finance_payout_intent_dispatch_attempts",
        ),
        sa.CheckConstraint(
            "length(recipient_digest) = 64", name="ck_uvse_finance_payout_intent_recipient_digest"
        ),
        sa.CheckConstraint(
            "length(callback_token_digest) = 64",
            name="ck_uvse_finance_payout_intent_callback_token_digest",
        ),
        sa.CheckConstraint("revision > 0", name="ck_uvse_finance_payout_intent_revision"),
        sa.CheckConstraint(
            "(state IN ('ready','cancelled') AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="ck_uvse_finance_payout_intent_dispatch_state",
        ),
        sa.CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL)",
            name="ck_uvse_finance_payout_intent_settlement",
        ),
        sa.ForeignKeyConstraint(["request_id"], ["uvse_finance_request.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["settled_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_uvse_finance_payout_intent"),
        sa.UniqueConstraint("request_id", name="uq_finance_payout_intent_request"),
        sa.UniqueConstraint(
            "provider_key", "originator_conversation_id", name="uq_finance_payout_originator"
        ),
        sa.UniqueConstraint(
            "provider_key", "provider_receipt_id", name="uq_finance_payout_receipt"
        ),
        sa.UniqueConstraint("callback_token_digest", name="uq_finance_payout_callback_token"),
    )
    op.create_index(
        "ix_finance_payout_intent_state", "uvse_finance_payout_intent", ["state", "created_at"]
    )
    op.execute(
        """
        CREATE FUNCTION uvse_reject_payout_intent_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
          IF TG_OP <> 'UPDATE' OR
             OLD.request_id IS DISTINCT FROM NEW.request_id OR
             OLD.provider_key IS DISTINCT FROM NEW.provider_key OR
             OLD.recipient_ciphertext IS DISTINCT FROM NEW.recipient_ciphertext OR
             OLD.recipient_digest IS DISTINCT FROM NEW.recipient_digest OR
             OLD.callback_token_ciphertext IS DISTINCT FROM NEW.callback_token_ciphertext OR
             OLD.callback_token_digest IS DISTINCT FROM NEW.callback_token_digest OR
             OLD.created_audit_id IS DISTINCT FROM NEW.created_audit_id THEN
            RAISE EXCEPTION 'finance payout intent snapshot is immutable' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_payout_intent_snapshot_immutable BEFORE UPDATE OR DELETE "
        "ON uvse_finance_payout_intent FOR EACH ROW EXECUTE FUNCTION uvse_reject_payout_intent_snapshot_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_payout_intent_no_truncate BEFORE TRUNCATE ON uvse_finance_payout_intent "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_payout_intent_snapshot_mutation()"
    )
    op.create_table(
        "uvse_finance_provider_event",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("payout_intent_id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(32), nullable=False),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.Column("body_digest", sa.String(64), nullable=False),
        sa.Column("event_kind", sa.String(16), nullable=False),
        sa.Column("outcome_code", sa.String(40), nullable=False),
        sa.Column("provider_receipt_id", sa.String(40), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "provider_key = 'mpesa_daraja_b2c'", name="ck_uvse_finance_provider_event_provider"
        ),
        sa.CheckConstraint(
            "event_kind IN ('result','timeout')", name="ck_uvse_finance_provider_event_event_kind"
        ),
        sa.CheckConstraint(
            "length(event_digest) = 64", name="ck_uvse_finance_provider_event_event_digest"
        ),
        sa.CheckConstraint(
            "length(body_digest) = 64", name="ck_uvse_finance_provider_event_body_digest"
        ),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"], ["uvse_finance_payout_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_uvse_finance_provider_event"),
        sa.UniqueConstraint(
            "provider_key", "event_digest", name="uq_finance_provider_event_digest"
        ),
    )
    op.create_index(
        "ix_finance_provider_event_intent",
        "uvse_finance_provider_event",
        ["payout_intent_id", "received_at"],
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_provider_event_append_only BEFORE UPDATE OR DELETE "
        "ON uvse_finance_provider_event FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_provider_event_no_truncate BEFORE TRUNCATE ON uvse_finance_provider_event "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_quote WHERE operation = 'withdrawal') OR
             EXISTS (SELECT 1 FROM uvse_finance_request WHERE operation = 'withdrawal') OR
             EXISTS (SELECT 1 FROM uvse_finance_payout_intent) OR
             EXISTS (SELECT 1 FROM uvse_finance_provider_event) OR
             EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind LIKE 'finance.withdrawal.%') THEN
            RAISE EXCEPTION 'finance withdrawal data must be retained before downgrade' USING ERRCODE = '23514';
          END IF;
        END $$
        """
    )
    op.execute("DROP TRIGGER uvse_finance_payout_intent_no_truncate ON uvse_finance_payout_intent")
    op.execute(
        "DROP TRIGGER uvse_finance_payout_intent_snapshot_immutable ON uvse_finance_payout_intent"
    )
    op.execute("DROP FUNCTION uvse_reject_payout_intent_snapshot_mutation()")
    op.execute(
        "DROP TRIGGER uvse_finance_provider_event_no_truncate ON uvse_finance_provider_event"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_provider_event_append_only ON uvse_finance_provider_event"
    )
    op.drop_index("ix_finance_provider_event_intent", table_name="uvse_finance_provider_event")
    op.drop_table("uvse_finance_provider_event")
    op.drop_index("ix_finance_payout_intent_state", table_name="uvse_finance_payout_intent")
    op.drop_table("uvse_finance_payout_intent")
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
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
    op.drop_constraint(
        op.f("ck_uvse_finance_request_settlement"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_operation_destination"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(op.f("ck_uvse_finance_request_state"), "uvse_finance_request", type_="check")
    op.drop_constraint(
        op.f("ck_uvse_finance_request_total_debit"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_platform_fee"), "uvse_finance_request", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_request_operation"), "uvse_finance_request", type_="check"
    )
    op.alter_column(
        "uvse_finance_request", "destination_wallet_id", existing_type=sa.Uuid(), nullable=False
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_operation"),
        "uvse_finance_request",
        "operation = 'internal_transfer'",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_internal_fee"),
        "uvse_finance_request",
        "platform_fee_minor = 0",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_total_debit"),
        "uvse_finance_request",
        "total_debit_minor = amount_minor",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_state"),
        "uvse_finance_request",
        "state IN ('pending_approval','posted','rejected','cancelled','expired')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_different_wallets"),
        "uvse_finance_request",
        "source_wallet_id <> destination_wallet_id",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_request_settlement"),
        "uvse_finance_request",
        "(state IN ('pending_approval','cancelled','expired','rejected') AND settled_at IS NULL AND journal_batch_id IS NULL) OR (state = 'posted' AND settled_at IS NOT NULL AND journal_batch_id IS NOT NULL)",
    )
    op.execute("DROP TRIGGER uvse_finance_quote_no_truncate ON uvse_finance_quote")
    op.execute("DROP TRIGGER uvse_finance_quote_immutable ON uvse_finance_quote")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_reject_finance_quote_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            IF ROW(NEW.id, NEW.actor_id, NEW.source_wallet_id, NEW.destination_wallet_id,
                    NEW.operation, NEW.currency, NEW.amount_minor, NEW.platform_fee_minor,
                    NEW.provider_charge_minor, NEW.total_debit_minor, NEW.fee_policy_id,
                    NEW.approval_policy_id, NEW.fee_policy_version, NEW.approval_policy_version,
                    NEW.required_source_approvals, NEW.snapshot_digest, NEW.audit_record_id,
                    NEW.created_at, NEW.expires_at)
                IS DISTINCT FROM
                ROW(OLD.id, OLD.actor_id, OLD.source_wallet_id, OLD.destination_wallet_id,
                    OLD.operation, OLD.currency, OLD.amount_minor, OLD.platform_fee_minor,
                    OLD.provider_charge_minor, OLD.total_debit_minor, OLD.fee_policy_id,
                    OLD.approval_policy_id, OLD.fee_policy_version, OLD.approval_policy_version,
                    OLD.required_source_approvals, OLD.snapshot_digest, OLD.audit_record_id,
                    OLD.created_at, OLD.expires_at)
                OR NOT (OLD.state = 'issued' AND NEW.state IN ('expired','invalidated','consumed')) THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_quote_immutable BEFORE UPDATE OR DELETE "
        "ON uvse_finance_quote FOR EACH ROW "
        "EXECUTE FUNCTION uvse_reject_finance_quote_snapshot_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_quote_no_truncate BEFORE TRUNCATE ON uvse_finance_quote "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_quote_snapshot_mutation()"
    )
    op.drop_constraint(op.f("ck_uvse_finance_quote_recipient"), "uvse_finance_quote", type_="check")
    op.drop_column("uvse_finance_quote", "recipient_last_four")
    op.drop_column("uvse_finance_quote", "recipient_digest")
    op.drop_column("uvse_finance_quote", "recipient_ciphertext")
