"""Add asynchronous Daraja status-query attempts for payout reconciliation.

Revision ID: 0028_finance_status_queries
Revises: 0027_finance_withdrawals
"""

import sqlalchemy as sa

from alembic import op

revision = "0028_finance_status_queries"
down_revision = "0027_finance_withdrawals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        "event_kind IN ('result','timeout','status_result','status_timeout')",
    )
    op.create_table(
        "uvse_finance_status_query",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("payout_intent_id", sa.Uuid(), nullable=False),
        sa.Column("initiated_by", sa.Uuid(), nullable=False),
        sa.Column("original_conversation_id", sa.String(length=80), nullable=False),
        sa.Column("state", sa.String(length=32), server_default="queued", nullable=False),
        sa.Column("dispatch_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("query_originator_conversation_id", sa.String(length=80), nullable=True),
        sa.Column("query_conversation_id", sa.String(length=80), nullable=True),
        sa.Column("provider_status", sa.String(length=40), nullable=True),
        sa.Column("requested_audit_id", sa.Uuid(), nullable=False),
        sa.Column("completed_audit_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("dispatch_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "state IN ('queued','dispatching','processing','result_received','needs_reconciliation','failed')",
            name=op.f("ck_uvse_finance_status_query_state"),
        ),
        sa.CheckConstraint(
            "dispatch_attempts BETWEEN 0 AND 1",
            name=op.f("ck_uvse_finance_status_query_dispatch_attempts"),
        ),
        sa.CheckConstraint(
            "(state = 'queued' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','result_received','needs_reconciliation','failed') AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_status_query_dispatch_state"),
        ),
        sa.CheckConstraint(
            "length(original_conversation_id) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_finance_status_query_original_conversation_id"),
        ),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"], ["uvse_finance_payout_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["initiated_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["requested_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["completed_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_uvse_finance_status_query"),
    )
    op.create_index(
        "ix_finance_status_query_state",
        "uvse_finance_status_query",
        ["state", "created_at"],
    )
    op.create_index(
        "uq_finance_status_query_active_intent",
        "uvse_finance_status_query",
        ["payout_intent_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('queued','dispatching','processing')"),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_reject_finance_status_query_mutation() RETURNS trigger AS $$
        BEGIN
          IF TG_OP <> 'UPDATE' OR
             OLD.id IS DISTINCT FROM NEW.id OR
             OLD.payout_intent_id IS DISTINCT FROM NEW.payout_intent_id OR
             OLD.initiated_by IS DISTINCT FROM NEW.initiated_by OR
             OLD.original_conversation_id IS DISTINCT FROM NEW.original_conversation_id OR
             OLD.requested_audit_id IS DISTINCT FROM NEW.requested_audit_id OR
             OLD.created_at IS DISTINCT FROM NEW.created_at OR
             NOT (
               (OLD.state = 'queued' AND NEW.state IN ('dispatching','failed')) OR
               (OLD.state = 'dispatching' AND NEW.state IN ('processing','result_received','needs_reconciliation','failed')) OR
               (OLD.state = 'processing' AND NEW.state IN ('result_received','needs_reconciliation','failed')) OR
               (OLD.state = 'result_received' AND NEW.state = 'needs_reconciliation') OR
               (OLD.state = NEW.state)
             ) THEN
            RAISE EXCEPTION 'finance status query history is immutable' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_status_query_mutation BEFORE UPDATE OR DELETE "
        "ON uvse_finance_status_query FOR EACH ROW "
        "EXECUTE FUNCTION uvse_reject_finance_status_query_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_status_query_no_truncate BEFORE TRUNCATE "
        "ON uvse_finance_status_query FOR EACH STATEMENT "
        "EXECUTE FUNCTION uvse_reject_finance_status_query_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_status_query) OR
             EXISTS (SELECT 1 FROM uvse_finance_provider_event WHERE event_kind IN ('status_result','status_timeout')) THEN
            RAISE EXCEPTION 'finance status query history must be retained before downgrade' USING ERRCODE = '23514';
          END IF;
        END $$
        """
    )
    op.execute("DROP TRIGGER uvse_finance_status_query_no_truncate ON uvse_finance_status_query")
    op.execute("DROP TRIGGER uvse_finance_status_query_mutation ON uvse_finance_status_query")
    op.execute("DROP FUNCTION uvse_reject_finance_status_query_mutation()")
    op.drop_index("uq_finance_status_query_active_intent", table_name="uvse_finance_status_query")
    op.drop_index("ix_finance_status_query_state", table_name="uvse_finance_status_query")
    op.drop_table("uvse_finance_status_query")
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        "event_kind IN ('result','timeout')",
    )
