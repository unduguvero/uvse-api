"""Bind one exact fully paid purchase to an independently confirmed share class."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0151_share_capital_issuance"
down_revision: str | None = "0150_share_capital_issuer_terms"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ISSUANCE = "uvse_finance_share_capital_issuance"
_CONFIRMATION = "uvse_finance_share_capital_issuance_confirmation"
_TERMS = "uvse_finance_share_capital_issuer_terms"
_TERMS_APPROVAL = "uvse_finance_share_capital_issuer_approval"
_PURCHASE = "uvse_finance_share_capital_purchase"


def upgrade() -> None:
    op.create_table(
        _ISSUANCE,
        sa.Column(
            "purchase_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_PURCHASE}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("proposal_revision", sa.Integer(), primary_key=True),
        sa.Column(
            "issuer_terms_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_TERMS_APPROVAL}.terms_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("register_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("register_evidence_sha256", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "proposed_by",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "proposer_assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "proposal_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("register_evidence_sha256 ~ '^[a-f0-9]{64}$'", name="register_digest"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.CheckConstraint("issued_at <= proposed_at", name="issue_time"),
        sa.CheckConstraint("proposal_revision > 0", name="proposal_revision"),
    )
    op.create_table(
        _CONFIRMATION,
        sa.Column("purchase_id", sa.Uuid(), primary_key=True),
        sa.Column("proposal_revision", sa.Integer(), nullable=False),
        sa.Column(
            "confirmed_by",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column(
            "confirmation_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.ForeignKeyConstraint(
            ["purchase_id", "proposal_revision"],
            [f"{_ISSUANCE}.purchase_id", f"{_ISSUANCE}.proposal_revision"],
            name="fk_share_capital_issuance_proposal_revision",
            ondelete="RESTRICT",
        ),
    )
    _install_purchase_proof()
    _install_review_guards()


def _install_purchase_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_issuance_digest(
            purchase_ref uuid, revision_ref integer, issuer_terms_ref uuid, register_ref uuid, register_digest text,
            issue_clock timestamptz, decision_clock timestamptz
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.share_capital.issuance.v1', purchase.id, revision_ref, purchase.branch_organization_id,
                purchase.member_identity_id, purchase.units, purchase.amount_minor, purchase.journal_batch_id,
                purchase.created_audit_id, terms.id, terms.terms_sha256, register_ref,
                register_digest, extract(epoch from issue_clock)
            )::text, 'UTF8')), 'hex')
            FROM {_PURCHASE} purchase
            JOIN {_TERMS} terms ON terms.id = issuer_terms_ref
            JOIN {_TERMS_APPROVAL} approved ON approved.terms_id = terms.id
            JOIN uvse_finance_wallet wallet ON wallet.id = purchase.source_wallet_id
            JOIN uvse_finance_account capital
              ON capital.code = 'finance:mgr:share:' || terms.custody_branch_id::text || ':' || purchase.member_identity_id::text
            JOIN uvse_audit_record payment_audit ON payment_audit.id = purchase.created_audit_id
            WHERE purchase.id = purchase_ref AND purchase.branch_organization_id = terms.custody_branch_id
              AND terms.issuer_classification <> 'unverified'
              AND issue_clock >= greatest(terms.issued_from, purchase.created_at) AND issue_clock <= decision_clock
              AND terms.effective_at <= decision_clock AND approved.approved_at <= decision_clock
              AND purchase.currency = 'KES' AND wallet.currency = 'KES'
              AND wallet.identity_id = purchase.member_identity_id AND wallet.purpose = 'personal'
              AND wallet.organization_id IS NULL AND capital.currency = 'KES'
              AND capital.account_type = 'liability' AND capital.normal_side = 'credit'
              AND purchase.units > 0 AND purchase.amount_minor = purchase.units * terms.unit_price_minor
              AND payment_audit.action = 'finance.share_capital.direct_purchase_posted'
              AND payment_audit.resource_type = 'finance_share_capital_purchase'
              AND payment_audit.resource_id = purchase.id AND payment_audit.scope_id = terms.custody_branch_id
              AND payment_audit.actor_id = purchase.member_identity_id
              AND payment_audit.actor_type = 'user' AND payment_audit.outcome = 'success'
              AND payment_audit.details->'units' = to_jsonb(purchase.units)
              AND payment_audit.details->'amount_minor' = to_jsonb(purchase.amount_minor)
              AND payment_audit.details->'unit_price_minor' = to_jsonb(terms.unit_price_minor)
              AND uvse_mgr_reversal_journal_pair(
                  purchase.journal_batch_id, payment_audit.id, 'finance.share_capital.direct_purchase',
                  purchase.id, wallet.ledger_account_id, capital.id, purchase.amount_minor
              )
              AND NOT EXISTS (
                  SELECT 1 FROM {_TERMS} later JOIN {_TERMS_APPROVAL} later_approval ON later_approval.terms_id = later.id
                  WHERE later.custody_branch_id = terms.custody_branch_id AND later.class_code = terms.class_code
                    AND later.version > terms.version AND later.effective_at <= decision_clock
                    AND later_approval.approved_at <= decision_clock
              )
        $$;
    """)


def _install_review_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_issuance() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE purchase {_PURCHASE}%ROWTYPE; previous {_ISSUANCE}%ROWTYPE;
                foundation_ref uuid; proof text; current_revision integer;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Share issuance evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Share issuance requires a current database snapshot' USING ERRCODE = '23514',
                    CONSTRAINT = 'share_capital_issuance_proof';
            END IF;
            SELECT * INTO purchase FROM {_PURCHASE} WHERE id = NEW.purchase_id;
            SELECT branch.parent_id INTO foundation_ref FROM uvse_organization branch
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            WHERE branch.id = purchase.branch_organization_id AND branch.state = 'active'
              AND foundation.state = 'active' FOR UPDATE OF branch;
            SELECT coalesce(max(proposal_revision), 0) INTO current_revision FROM {_ISSUANCE}
            WHERE purchase_id = NEW.purchase_id;
            IF TG_TABLE_NAME = '{_ISSUANCE}' THEN
                proof := uvse_capital_issuance_digest(
                    NEW.purchase_id, NEW.proposal_revision, NEW.issuer_terms_id, NEW.register_evidence_id,
                    NEW.register_evidence_sha256, NEW.issued_at, NEW.proposed_at
                );
                IF foundation_ref IS NULL OR proof IS DISTINCT FROM NEW.terms_sha256
                    OR NEW.proposal_revision <> current_revision + 1
                    OR EXISTS (SELECT 1 FROM {_CONFIRMATION} WHERE purchase_id = NEW.purchase_id)
                    OR NEW.proposed_at < transaction_timestamp() OR NEW.proposed_at > clock_timestamp()
                    OR uvse_finance_group_same_person(NEW.proposed_by, purchase.member_identity_id)
                    OR NOT uvse_share_capital_issuer_staff(
                        NEW.proposer_assignment_id, NEW.proposed_by, purchase.branch_organization_id,
                        'branch_admin', NEW.proposed_at
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.proposal_audit_id
                          AND audit.action = 'finance.share_capital.issuance_proposed'
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.proposed_by
                          AND audit.outcome = 'success' AND audit.resource_type = 'share_capital_issuance'
                          AND audit.resource_id = purchase.id AND audit.scope_id = purchase.branch_organization_id
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                    )
                THEN
                    RAISE EXCEPTION 'Unproved share issuance proposal' USING ERRCODE = '23514',
                        CONSTRAINT = 'share_capital_issuance_proof';
                END IF;
            ELSE
                SELECT * INTO previous FROM {_ISSUANCE}
                WHERE purchase_id = NEW.purchase_id AND proposal_revision = NEW.proposal_revision;
                proof := uvse_capital_issuance_digest(
                    previous.purchase_id, previous.proposal_revision, previous.issuer_terms_id, previous.register_evidence_id,
                    previous.register_evidence_sha256, previous.issued_at, NEW.confirmed_at
                );
                IF foundation_ref IS NULL OR proof IS DISTINCT FROM NEW.terms_sha256
                    OR NEW.proposal_revision <> current_revision
                    OR previous.terms_sha256 IS DISTINCT FROM NEW.terms_sha256
                    OR NEW.confirmed_at < greatest(transaction_timestamp(), previous.proposed_at)
                    OR NEW.confirmed_at > clock_timestamp()
                    OR uvse_finance_group_same_person(NEW.confirmed_by, purchase.member_identity_id)
                    OR uvse_finance_group_same_person(NEW.confirmed_by, previous.proposed_by)
                    OR uvse_finance_group_same_person(previous.proposed_by, purchase.member_identity_id)
                    OR NOT uvse_share_capital_issuer_staff(
                        previous.proposer_assignment_id, previous.proposed_by,
                        purchase.branch_organization_id, 'branch_admin', NEW.confirmed_at
                    )
                    OR NOT uvse_share_capital_issuer_staff(
                        NEW.assignment_id, NEW.confirmed_by, foundation_ref, 'foundation_admin', NEW.confirmed_at
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.confirmation_audit_id
                          AND audit.action = 'finance.share_capital.issuance_confirmed'
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.confirmed_by
                          AND audit.outcome = 'success' AND audit.resource_type = 'share_capital_issuance'
                          AND audit.resource_id = purchase.id AND audit.scope_id = purchase.branch_organization_id
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                    )
                THEN
                    RAISE EXCEPTION 'Unproved independent share issuance confirmation' USING ERRCODE = '23514',
                        CONSTRAINT = 'share_capital_issuance_proof';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER share_capital_issuance_guard BEFORE INSERT OR UPDATE OR DELETE ON {_ISSUANCE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_issuance();
        CREATE TRIGGER share_capital_issuance_retain BEFORE TRUNCATE ON {_ISSUANCE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_issuance();
        CREATE TRIGGER share_capital_issuance_confirmation_guard BEFORE INSERT OR UPDATE OR DELETE ON {_CONFIRMATION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_issuance();
        CREATE TRIGGER share_capital_issuance_confirmation_retain BEFORE TRUNCATE ON {_CONFIRMATION}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_issuance();
    """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_ISSUANCE}, {_CONFIRMATION} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_ISSUANCE}) THEN
                RAISE EXCEPTION 'Retain documented share issuance before downgrade';
            END IF;
        END $$;
        DROP TRIGGER share_capital_issuance_confirmation_retain ON {_CONFIRMATION};
        DROP TRIGGER share_capital_issuance_confirmation_guard ON {_CONFIRMATION};
        DROP TRIGGER share_capital_issuance_retain ON {_ISSUANCE};
        DROP TRIGGER share_capital_issuance_guard ON {_ISSUANCE};
        DROP FUNCTION uvse_guard_capital_issuance();
        DROP FUNCTION uvse_capital_issuance_digest(uuid, integer, uuid, uuid, text, timestamptz, timestamptz);
    """)
    op.drop_table(_CONFIRMATION)
    op.drop_table(_ISSUANCE)
