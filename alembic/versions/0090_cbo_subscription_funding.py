"""Preserve approved CBO funding holds and exact-period settlement receipts."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0090_cbo_subscription_funding"
down_revision: str | None = "0089_wallet_debit_limits"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PAYMENT = "uvse_finance_cbo_subscription_payment"
_RECEIPT = "uvse_finance_cbo_subscription_receipt"


def upgrade() -> None:
    op.create_table(
        "uvse_finance_cbo_subscription_payment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("requester_assignment_id", sa.Uuid(), nullable=False),
        sa.Column("requester_person_key", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=True),
        sa.Column("reviewer_assignment_id", sa.Uuid(), nullable=True),
        sa.Column("decision_audit_id", sa.Uuid(), nullable=True),
        sa.Column("cancellation_audit_id", sa.Uuid(), nullable=True),
        sa.Column("hold_id", sa.Uuid(), nullable=True),
        sa.Column("debit_limit_policy_id", sa.Uuid(), nullable=True),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(state = 'cancelled') = (cancellation_audit_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_cancellation"),
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND decision_audit_id IS NULL AND hold_id IS NULL) OR (state = 'rejected' AND decision_audit_id IS NOT NULL AND hold_id IS NULL) OR (state IN ('held','settled') AND decision_audit_id IS NOT NULL AND hold_id IS NOT NULL) OR (state = 'cancelled' AND (decision_audit_id IS NULL) = (hold_id IS NULL))",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_decision_evidence"),
        ),
        sa.CheckConstraint(
            "(state = 'settled') = (settled_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_settlement"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','held','settled','rejected','cancelled')",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_state"),
        ),
        sa.CheckConstraint(
            "(reviewer_id IS NULL AND reviewer_assignment_id IS NULL AND decision_audit_id IS NULL) OR (reviewer_id IS NOT NULL AND reviewer_id <> requester_id AND reviewer_assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_reviewer"),
        ),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_cbo_subscription_payment_amount")
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_approval_window"),
        ),
        sa.CheckConstraint(
            "hold_id IS NOT NULL OR debit_limit_policy_id IS NULL",
            name=op.f("ck_uvse_finance_cbo_subscription_payment_debit_policy"),
        ),
        sa.ForeignKeyConstraint(
            ["cancellation_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_cancellation_audit_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_created_audit_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["debit_limit_policy_id"],
            ["uvse_finance_debit_limit_policy.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_debit_limit_policy_id_uvse_finance_debit_limit_policy"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_decision_audit_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"],
            ["uvse_finance_hold.id"],
            name=op.f("fk_uvse_finance_cbo_subscription_payment_hold_id_uvse_finance_hold"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_cbo_subscription_obligation.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_obligation_id_uvse_finance_cbo_subscription_obligation"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requester_assignment_id"],
            ["uvse_admin_assignment.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_requester_assignment_id_uvse_admin_assignment"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_finance_cbo_subscription_payment_requester_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_assignment_id"],
            ["uvse_admin_assignment.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_reviewer_assignment_id_uvse_admin_assignment"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_finance_cbo_subscription_payment_reviewer_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"],
            ["uvse_finance_wallet.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_payment_source_wallet_id_uvse_finance_wallet"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_cbo_subscription_payment")),
        sa.UniqueConstraint("hold_id", name="uq_finance_cbo_sub_payment_hold"),
    )
    op.create_index(
        "ix_finance_cbo_sub_payment_obligation",
        "uvse_finance_cbo_subscription_payment",
        ["obligation_id", "state", "expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_finance_cbo_sub_payment_wallet_usage",
        "uvse_finance_cbo_subscription_payment",
        ["source_wallet_id", "state", "settled_at"],
        unique=False,
    )
    op.create_table(
        "uvse_finance_cbo_subscription_receipt",
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("foundation_subscription_account_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_cbo_subscription_receipt_amount")
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_finance_cbo_subscription_receipt_audit_record_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["foundation_subscription_account_id"],
            ["uvse_finance_account.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_receipt_foundation_subscription_account_id_uvse_finance_account"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_receipt_journal_batch_id_uvse_finance_journal_batch"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_cbo_subscription_obligation.id"],
            name=op.f(
                "fk_uvse_finance_cbo_subscription_receipt_obligation_id_uvse_finance_cbo_subscription_obligation"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "obligation_id", name=op.f("pk_uvse_finance_cbo_subscription_receipt")
        ),
        sa.UniqueConstraint("journal_batch_id", name="uq_finance_cbo_sub_receipt_journal"),
    )

    op.execute(
        """CREATE FUNCTION uvse_cbo_sub_payment_history() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                RAISE EXCEPTION 'CBO subscription funding evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF (OLD.id, OLD.obligation_id, OLD.source_wallet_id, OLD.amount_minor, OLD.requester_id,
                OLD.requester_assignment_id, OLD.requester_person_key, OLD.created_audit_id,
                OLD.created_at, OLD.expires_at) IS DISTINCT FROM
               (NEW.id, NEW.obligation_id, NEW.source_wallet_id, NEW.amount_minor, NEW.requester_id,
                NEW.requester_assignment_id, NEW.requester_person_key, NEW.created_audit_id,
                NEW.created_at, NEW.expires_at)
               OR NOT ((OLD.state = 'pending' AND NEW.state IN ('held','rejected','cancelled'))
                    OR (OLD.state = 'held' AND NEW.state IN ('settled','cancelled')))
               OR (OLD.state = 'held' AND (OLD.hold_id, OLD.decision_audit_id, OLD.reviewer_id,
                   OLD.reviewer_assignment_id, OLD.debit_limit_policy_id) IS DISTINCT FROM
                   (NEW.hold_id, NEW.decision_audit_id, NEW.reviewer_id, NEW.reviewer_assignment_id,
                    NEW.debit_limit_policy_id))
            THEN
                RAISE EXCEPTION 'CBO subscription funding evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_payment_change BEFORE UPDATE OR DELETE ON {_PAYMENT} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_cbo_sub_payment_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_payment_no_truncate BEFORE TRUNCATE ON {_PAYMENT} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_cbo_sub_payment_history()"
    )
    op.execute(
        """CREATE FUNCTION uvse_cbo_sub_receipt_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'CBO subscription receipt is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_receipt_change BEFORE UPDATE OR DELETE ON {_RECEIPT} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_cbo_sub_receipt_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_cbo_sub_receipt_no_truncate BEFORE TRUNCATE ON {_RECEIPT} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_cbo_sub_receipt_history()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_PAYMENT} LIMIT 1")) or op.get_bind().scalar(
        sa.text(f"SELECT 1 FROM {_RECEIPT} LIMIT 1")
    ):
        raise RuntimeError("CBO subscription funding and receipt evidence must be retained")
    op.drop_table(_RECEIPT)
    op.drop_table(_PAYMENT)
    op.execute("DROP FUNCTION uvse_cbo_sub_receipt_history()")
    op.execute("DROP FUNCTION uvse_cbo_sub_payment_history()")
