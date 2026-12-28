"""Retain exact callback evidence and decisions for sandbox provider corrections."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0171_provider_corrections"
down_revision: str | None = "0170_support_cases"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_provider_correction"
_REVERSAL_EVENT = "uvse_finance_payout_reversal_event"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("payout_intent_id", sa.Uuid(), nullable=False),
        sa.Column("reversal_intent_id", sa.Uuid(), nullable=True),
        sa.Column("reversal_event_id", sa.Uuid(), nullable=True),
        sa.Column("status_query_id", sa.Uuid(), nullable=True),
        sa.Column("status_event_id", sa.Uuid(), nullable=True),
        sa.Column("evidence_audit_id", sa.Uuid(), nullable=False),
        sa.Column("proposal_audit_id", sa.Uuid(), nullable=True),
        sa.Column("proposal_grant_id", sa.Uuid(), nullable=True),
        sa.Column("decision_audit_id", sa.Uuid(), nullable=True),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("terms", JSONB(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"], ["uvse_finance_payout_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["reversal_intent_id"], ["uvse_finance_payout_reversal_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["reversal_event_id"], ["uvse_finance_payout_reversal_event.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["status_query_id"], ["uvse_finance_status_query.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["status_event_id"], ["uvse_finance_provider_event.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["evidence_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["proposal_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["proposal_grant_id"], ["uvse_platform_grant.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "reversal_event_id", name="uq_finance_provider_correction_reversal_event"
        ),
        sa.UniqueConstraint("status_event_id", name="uq_finance_provider_correction_status_event"),
        sa.CheckConstraint(
            "(kind = 'payout_reversal' AND reversal_event_id IS NOT NULL "
            "AND reversal_intent_id IS NOT NULL AND status_event_id IS NULL "
            "AND status_query_id IS NULL) OR "
            "(kind = 'terminal_failure_hold_release' AND reversal_event_id IS NULL "
            "AND reversal_intent_id IS NULL AND status_event_id IS NOT NULL "
            "AND status_query_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_provider_correction_evidence"),
        ),
        sa.CheckConstraint(
            "(state = 'ready' AND version = 1 AND proposal_audit_id IS NULL "
            "AND proposal_grant_id IS NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'proposed' AND version = 2 AND proposal_audit_id IS NOT NULL "
            "AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state IN ('applied','rejected') AND version = 3 "
            "AND proposal_audit_id IS NOT NULL AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NOT NULL "
            "AND ((journal_batch_id IS NOT NULL) = "
            "(state = 'applied' AND kind = 'payout_reversal')))",
            name=op.f("ck_uvse_finance_provider_correction_state"),
        ),
        sa.CheckConstraint(
            "terms_sha256 ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_provider_correction_terms_digest"),
        ),
    )
    op.create_index("ix_finance_provider_correction_created", _TABLE, ["created_at", "id"])
    op.create_index(
        "uq_finance_provider_correction_applied",
        _TABLE,
        ["kind", "payout_intent_id"],
        unique=True,
        postgresql_where=sa.text("state = 'applied'"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_provider_correction_history() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            transition_audit uuid;
            expected_action text;
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'ready' OR NEW.version <> 1 THEN
                    RAISE EXCEPTION 'provider correction must start with evidence' USING ERRCODE = '23514';
                END IF;
                transition_audit := NEW.evidence_audit_id;
                expected_action := 'finance.provider_correction.evidence_recorded';
            ELSIF (to_jsonb(OLD) - ARRAY['state','version','proposal_audit_id','proposal_grant_id','decision_audit_id','journal_batch_id'])
               IS DISTINCT FROM
               (to_jsonb(NEW) - ARRAY['state','version','proposal_audit_id','proposal_grant_id','decision_audit_id','journal_batch_id'])
               OR NEW.version <> OLD.version + 1
               OR (OLD.state = 'ready' AND NEW.state <> 'proposed')
               OR (OLD.state = 'proposed' AND (
                   NEW.state NOT IN ('applied', 'rejected')
                   OR NEW.proposal_audit_id IS DISTINCT FROM OLD.proposal_audit_id
                   OR NEW.proposal_grant_id IS DISTINCT FROM OLD.proposal_grant_id
               ))
               OR OLD.state NOT IN ('ready', 'proposed') THEN
                RAISE EXCEPTION 'provider correction history is immutable' USING ERRCODE = '23514';
            ELSIF NEW.state = 'proposed' THEN
                transition_audit := NEW.proposal_audit_id;
                expected_action := 'finance.provider_correction.proposed';
            ELSE
                transition_audit := NEW.decision_audit_id;
                expected_action := 'finance.provider_correction.' || NEW.state;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = transition_audit
                  AND audit.resource_type = 'finance_provider_correction'
                  AND audit.resource_id = NEW.id AND audit.scope_id IS NULL
                  AND audit.outcome = 'success' AND audit.action = expected_action
                  AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                  AND audit.details->>'purpose' = NEW.kind
                  AND audit.actor_type = CASE WHEN TG_OP = 'INSERT' THEN 'system' ELSE 'user' END
                  AND (NEW.state <> 'proposed' OR EXISTS (
                      SELECT 1 FROM uvse_platform_grant grant_row
                      WHERE grant_row.id = NEW.proposal_grant_id AND grant_row.user_id = audit.actor_id
                  ))
            ) THEN
                RAISE EXCEPTION 'provider correction requires matching audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER provider_correction_history BEFORE INSERT OR UPDATE ON {_TABLE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_provider_correction_history();
        CREATE TRIGGER provider_correction_no_delete BEFORE DELETE ON {_TABLE}
            FOR EACH ROW EXECUTE FUNCTION uvse_finance_provider_statement_append_only();
        CREATE TRIGGER provider_correction_no_truncate BEFORE TRUNCATE ON {_TABLE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_finance_provider_statement_append_only();
        CREATE TRIGGER provider_reversal_event_no_change BEFORE UPDATE OR DELETE ON {_REVERSAL_EVENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_finance_provider_statement_append_only();
        CREATE TRIGGER provider_reversal_event_no_truncate BEFORE TRUNCATE ON {_REVERSAL_EVENT}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_finance_provider_statement_append_only();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Provider correction evidence must be retained")
    op.execute(f"DROP TRIGGER provider_reversal_event_no_change ON {_REVERSAL_EVENT}")
    op.execute(f"DROP TRIGGER provider_reversal_event_no_truncate ON {_REVERSAL_EVENT}")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_guard_provider_correction_history()")
