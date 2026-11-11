"""Independent transactional audit, outbox and idempotency foundation.

Revision ID: 0001_foundation
Revises: none
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0001_foundation"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_audit_record",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("actor_id", sa.Uuid()),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("resource_type", sa.String(80), nullable=False),
        sa.Column("resource_id", sa.Uuid()),
        sa.Column("scope_id", sa.Uuid()),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "actor_type IN ('user','operator','system')",
            name=op.f("ck_uvse_audit_record_actor_type"),
        ),
        sa.CheckConstraint(
            "outcome IN ('success','denied','failure')", name=op.f("ck_uvse_audit_record_outcome")
        ),
        sa.CheckConstraint(
            "actor_type = 'system' OR actor_id IS NOT NULL",
            name=op.f("ck_uvse_audit_record_actor_identity"),
        ),
    )
    op.execute("""
        CREATE FUNCTION uvse_reject_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit records are append-only' USING ERRCODE = '55000';
        END;
        $$
    """)
    op.execute(
        "CREATE TRIGGER uvse_audit_no_mutation BEFORE UPDATE OR DELETE ON uvse_audit_record FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_audit_no_truncate BEFORE TRUNCATE ON uvse_audit_record FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.create_table(
        "uvse_outbox",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "audit_record_id", sa.Uuid(), sa.ForeignKey("uvse_audit_record.id"), nullable=False
        ),
        sa.Column("event_type", sa.String(120), nullable=False),
        sa.Column("resource_type", sa.String(80), nullable=False),
        sa.Column("resource_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "available_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("lease_token", sa.Uuid()),
        sa.Column("leased_until", sa.DateTime(timezone=True)),
        sa.Column("last_error_code", sa.String(64)),
        sa.CheckConstraint(
            "status IN ('pending','leased','sent','dead_letter')",
            name=op.f("ck_uvse_outbox_status"),
        ),
        sa.CheckConstraint("attempts >= 0", name=op.f("ck_uvse_outbox_attempts")),
        sa.CheckConstraint(
            "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL) OR (status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL)",
            name=op.f("ck_uvse_outbox_lease"),
        ),
    )
    op.create_index("ix_uvse_outbox_due", "uvse_outbox", ["status", "available_at"])
    op.create_table(
        "uvse_idempotency_record",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.String(120), nullable=False),
        sa.Column("key_digest", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint(
            "principal_id", "operation", "key_digest", name="uq_uvse_idempotency_command"
        ),
        sa.CheckConstraint(
            "status_code BETWEEN 200 AND 299", name=op.f("ck_uvse_idempotency_record_status_code")
        ),
    )


def downgrade() -> None:
    """Explicit destructive operator migration only; runtime DML remains immutable."""
    op.drop_table("uvse_idempotency_record")
    op.drop_index("ix_uvse_outbox_due", table_name="uvse_outbox")
    op.drop_table("uvse_outbox")
    op.drop_table("uvse_audit_record")
    op.execute("DROP FUNCTION uvse_reject_audit_mutation()")
