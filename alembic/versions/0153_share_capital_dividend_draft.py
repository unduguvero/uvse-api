"""Retain a proposed dividend, legal evidence, exact holdings and tax schedule."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0153_capital_dividend_draft"
down_revision: str | None = "0152_capital_redemption_quote"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DECLARATION = "uvse_finance_share_capital_dividend_declaration"
_ENTITLEMENT = "uvse_finance_share_capital_dividend_entitlement"
_TERMS = "uvse_finance_share_capital_issuer_terms"
_APPROVAL = "uvse_finance_share_capital_issuer_approval"


def upgrade() -> None:
    op.create_table(
        _DECLARATION,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "issuer_terms_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_APPROVAL}.terms_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "source_wallet_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("period_starts_on", sa.Date(), nullable=False),
        sa.Column("period_ends_on", sa.Date(), nullable=False),
        sa.Column("record_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payment_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accounts_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("accounts_sha256", sa.String(64), nullable=False),
        sa.Column("resolution_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("resolution_sha256", sa.String(64), nullable=False),
        sa.Column("withholding_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("withholding_sha256", sa.String(64), nullable=False),
        sa.Column("distributable_surplus_minor", sa.BigInteger(), nullable=False),
        sa.Column("issuer_reserve_floor_minor", sa.BigInteger(), nullable=False),
        sa.Column("gross_budget_minor", sa.BigInteger(), nullable=False),
        sa.Column("snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("declaration_sha256", sa.String(64), nullable=False),
        sa.Column(
            "drafted_by",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "draft_assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "draft_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("drafted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "period_starts_on <= period_ends_on AND record_at < payment_expires_at "
            "AND record_at <= drafted_at AND drafted_at < payment_expires_at",
            name="record_window",
        ),
        sa.CheckConstraint(
            "gross_budget_minor > 0 AND distributable_surplus_minor >= gross_budget_minor "
            "AND issuer_reserve_floor_minor >= 0",
            name="budget",
        ),
        sa.CheckConstraint("accounts_sha256 ~ '^[a-f0-9]{64}$'", name="accounts_digest"),
        sa.CheckConstraint("resolution_sha256 ~ '^[a-f0-9]{64}$'", name="resolution_digest"),
        sa.CheckConstraint("withholding_sha256 ~ '^[a-f0-9]{64}$'", name="withholding_digest"),
        sa.CheckConstraint("snapshot_sha256 ~ '^[a-f0-9]{64}$'", name="snapshot_digest"),
        sa.CheckConstraint("declaration_sha256 ~ '^[a-f0-9]{64}$'", name="declaration_digest"),
    )
    op.create_table(
        _ENTITLEMENT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "declaration_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_DECLARATION}.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "member_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("paid_up_units", sa.BigInteger(), nullable=False),
        sa.Column("gross_minor", sa.BigInteger(), nullable=False),
        sa.Column("withholding_minor", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "paid_up_units > 0 AND gross_minor >= 0 AND withholding_minor BETWEEN 0 AND gross_minor",
            name="amounts",
        ),
        sa.UniqueConstraint("declaration_id", "member_id", name="uq_capital_dividend_member"),
    )
    _install_guards()


def _install_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_dividend_custody_current(terms_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_TERMS} terms
                JOIN {_APPROVAL} approval ON approval.terms_id = terms.id
                JOIN uvse_admin_assignment original ON original.id = approval.assignment_id
                JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                WHERE terms.id = terms_ref AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND original.organization_id = foundation.id AND original.role = 'foundation_admin'
                  AND terms.issuer_id IN (branch.id, foundation.id)
            )
        $$;

        CREATE FUNCTION uvse_capital_dividend_single_custody(terms_ref uuid, record_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT EXISTS (
                SELECT 1 FROM {_TERMS} terms
                JOIN {_TERMS} other ON other.issuer_id = terms.issuer_id AND other.class_code = terms.class_code
                JOIN {_APPROVAL} approved ON approved.terms_id = other.id
                WHERE terms.id = terms_ref AND other.custody_branch_id <> terms.custody_branch_id
                  AND other.dividends_eligible AND other.issuer_classification <> 'unverified'
                  AND other.effective_at <= record_at AND approved.approved_at <= record_at
            )
        $$;

        CREATE FUNCTION uvse_capital_dividend_ownership_proven(declaration_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH declaration AS (
                SELECT draft.id, draft.gross_budget_minor, draft.record_at, terms.issuer_id,
                       terms.custody_branch_id, terms.class_code
                FROM {_DECLARATION} draft JOIN {_TERMS} terms ON terms.id = draft.issuer_terms_id
                WHERE draft.id = declaration_ref
            ), issued AS (
                SELECT bought.member_identity_id, bought.units,
                       uvse_capital_redeemed_units(bought.id, draft.record_at) AS retired,
                       (
                           issued.terms_sha256 = confirmed.terms_sha256
                           AND confirmed.terms_sha256 IS NOT DISTINCT FROM uvse_capital_issuance_digest(
                               issued.purchase_id, issued.proposal_revision, issued.issuer_terms_id,
                               issued.register_evidence_id, issued.register_evidence_sha256,
                               issued.issued_at, confirmed.confirmed_at
                           )
                       ) AS proven
                FROM declaration draft
                JOIN uvse_finance_share_capital_purchase bought
                  ON bought.branch_organization_id = draft.custody_branch_id
                JOIN uvse_finance_share_capital_issuance_confirmation confirmed ON confirmed.purchase_id = bought.id
                JOIN uvse_finance_share_capital_issuance issued
                  ON issued.purchase_id = confirmed.purchase_id AND issued.proposal_revision = confirmed.proposal_revision
                JOIN {_TERMS} original ON original.id = issued.issuer_terms_id
                WHERE confirmed.confirmed_at <= draft.record_at AND issued.issued_at <= draft.record_at
                  AND original.issuer_id = draft.issuer_id AND original.class_code = draft.class_code
            ), expected AS (
                SELECT member_identity_id, sum(units - retired) AS paid_up_units
                FROM issued GROUP BY member_identity_id HAVING sum(units - retired) > 0
            ), recorded AS (
                SELECT id, member_id, paid_up_units, gross_minor FROM {_ENTITLEMENT}
                WHERE declaration_id = declaration_ref
            ), fractions AS (
                SELECT line.id, line.gross_minor, draft.gross_budget_minor,
                       floor(draft.gross_budget_minor::numeric * line.paid_up_units / totals.units) AS base_minor,
                       mod(draft.gross_budget_minor::numeric * line.paid_up_units, totals.units) AS remainder
                FROM recorded line CROSS JOIN declaration draft
                CROSS JOIN (SELECT sum(paid_up_units) AS units FROM expected) totals
                WHERE totals.units > 0
            ), allocation AS (
                SELECT gross_minor, base_minor, gross_budget_minor - sum(base_minor) OVER () AS remaining_minor,
                       row_number() OVER (ORDER BY remainder DESC, id) AS rank
                FROM fractions
            )
            SELECT EXISTS (SELECT 1 FROM expected)
                AND NOT EXISTS (SELECT 1 FROM issued WHERE NOT proven OR retired IS NULL OR retired < 0 OR retired > units)
                AND NOT EXISTS (
                    SELECT 1 FROM expected FULL JOIN recorded ON recorded.member_id = expected.member_identity_id
                    WHERE recorded.paid_up_units IS DISTINCT FROM expected.paid_up_units
                )
                AND NOT EXISTS (
                    SELECT 1 FROM allocation WHERE gross_minor <> base_minor + (rank <= remaining_minor)::integer
                )
        $$;

        CREATE FUNCTION uvse_capital_dividend_declaration_digest(
            declaration_ref uuid, terms_ref uuid, wallet_ref uuid, period_from date, period_to date,
            record_ref timestamptz, payment_expires_ref timestamptz, accounts_id uuid, accounts_digest text,
            resolution_id uuid, resolution_digest text, withholding_id uuid, withholding_digest text,
            surplus_ref bigint, floor_ref bigint, gross_ref bigint, snapshot_digest text, schedule jsonb
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.share_capital.dividend.declaration.v1', declaration_ref, terms_ref, wallet_ref,
                to_char(period_from, 'YYYY-MM-DD'), to_char(period_to, 'YYYY-MM-DD'),
                extract(epoch from record_ref), extract(epoch from payment_expires_ref), accounts_id,
                accounts_digest, resolution_id, resolution_digest, withholding_id, withholding_digest,
                surplus_ref, floor_ref, gross_ref, snapshot_digest, schedule
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_capital_dividend_recorded_schedule(declaration_ref uuid)
        RETURNS text LANGUAGE sql STABLE AS $$
            SELECT uvse_capital_dividend_declaration_digest(
                draft.id, draft.issuer_terms_id, draft.source_wallet_id, draft.period_starts_on,
                draft.period_ends_on, draft.record_at, draft.payment_expires_at,
                draft.accounts_evidence_id, draft.accounts_sha256, draft.resolution_evidence_id,
                draft.resolution_sha256, draft.withholding_evidence_id, draft.withholding_sha256,
                draft.distributable_surplus_minor, draft.issuer_reserve_floor_minor,
                draft.gross_budget_minor, draft.snapshot_sha256,
                (SELECT jsonb_agg(jsonb_build_array(
                    line.id, line.member_id, line.paid_up_units, line.gross_minor, line.withholding_minor
                ) ORDER BY line.id) FROM {_ENTITLEMENT} line WHERE line.declaration_id = draft.id)
            ) FROM {_DECLARATION} draft WHERE draft.id = declaration_ref
        $$;

        CREATE FUNCTION uvse_guard_capital_dividend_draft() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Dividend declaration evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_DECLARATION}' AND NOT EXISTS (
                SELECT 1 FROM {_TERMS} terms JOIN {_APPROVAL} approved ON approved.terms_id = terms.id
                JOIN uvse_finance_wallet wallet ON wallet.id = NEW.source_wallet_id
                JOIN uvse_audit_record audit ON audit.id = NEW.draft_audit_id
                JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
                JOIN uvse_organization issuer ON issuer.id = terms.issuer_id
                WHERE terms.id = NEW.issuer_terms_id AND terms.dividends_eligible
                  AND terms.issuer_classification <> 'unverified'
                  AND terms.effective_at <= NEW.record_at AND approved.approved_at <= NEW.record_at
                  AND uvse_capital_dividend_custody_current(terms.id)
                  AND uvse_capital_dividend_single_custody(terms.id, NEW.record_at)
                  AND issuer.state = 'active' AND branch.state = 'active'
                  AND (issuer.id = branch.id OR issuer.id = branch.parent_id)
                  AND wallet.organization_id = terms.issuer_id AND wallet.organization_kind = issuer.kind
                  AND wallet.purpose = 'general' AND wallet.identity_id IS NULL AND wallet.currency = 'KES'
                  AND wallet.state = 'active'
                  AND NEW.drafted_at BETWEEN transaction_timestamp() AND clock_timestamp()
                  AND NEW.period_ends_on <= (NEW.record_at AT TIME ZONE 'Africa/Nairobi')::date
                  AND uvse_share_capital_issuer_staff(
                      NEW.draft_assignment_id, NEW.drafted_by, terms.custody_branch_id, 'branch_admin', NEW.drafted_at
                  )
                  AND audit.action = 'finance.share_capital.dividend_drafted' AND audit.outcome = 'success'
                  AND audit.resource_type = 'share_capital_dividend_declaration' AND audit.resource_id = NEW.id
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.drafted_by
                  AND audit.scope_id = terms.custody_branch_id
                  AND audit.details->>'terms_sha256' = 'sha256:' || NEW.declaration_sha256
            ) THEN
                RAISE EXCEPTION 'Unproved dividend declaration' USING ERRCODE = '23514',
                    CONSTRAINT = 'share_capital_dividend_draft_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_capital_dividend_schedule() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE draft_id uuid; budget bigint; digest text;
        BEGIN
            IF TG_TABLE_NAME = '{_DECLARATION}' THEN draft_id := NEW.id;
            ELSE draft_id := NEW.declaration_id;
            END IF;
            SELECT gross_budget_minor, declaration_sha256 INTO budget, digest
            FROM {_DECLARATION} draft WHERE draft.id = draft_id;
            IF digest IS DISTINCT FROM uvse_capital_dividend_recorded_schedule(draft_id)
                OR NOT uvse_capital_dividend_ownership_proven(draft_id)
                OR budget IS DISTINCT FROM (
                    SELECT sum(gross_minor) FROM {_ENTITLEMENT} entitlement WHERE entitlement.declaration_id = draft_id
                )
                OR EXISTS (
                    SELECT 1 FROM {_ENTITLEMENT} entitlement
                    JOIN {_DECLARATION} draft ON draft.id = entitlement.declaration_id
                    WHERE draft.id = draft_id AND uvse_finance_group_same_person(draft.drafted_by, entitlement.member_id)
                )
            THEN
                RAISE EXCEPTION 'Dividend schedule does not reconcile to its exact declaration'
                    USING ERRCODE = '23514', CONSTRAINT = 'share_capital_dividend_schedule_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER share_capital_dividend_draft_guard BEFORE INSERT OR UPDATE OR DELETE ON {_DECLARATION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_draft();
        CREATE TRIGGER share_capital_dividend_draft_retain BEFORE TRUNCATE ON {_DECLARATION}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_dividend_draft();
        CREATE TRIGGER share_capital_dividend_entitlement_retain BEFORE UPDATE OR DELETE ON {_ENTITLEMENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_draft();
        CREATE TRIGGER share_capital_dividend_entitlement_not_truncated BEFORE TRUNCATE ON {_ENTITLEMENT}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_dividend_draft();
        CREATE CONSTRAINT TRIGGER share_capital_dividend_declaration_proof AFTER INSERT ON {_DECLARATION}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_schedule();
        CREATE CONSTRAINT TRIGGER share_capital_dividend_entitlement_proof AFTER INSERT ON {_ENTITLEMENT}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_schedule();
    """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_DECLARATION}, {_ENTITLEMENT} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_DECLARATION}) THEN
                RAISE EXCEPTION 'Retain declared dividend evidence before downgrade';
            END IF;
        END $$;
        DROP TRIGGER share_capital_dividend_entitlement_proof ON {_ENTITLEMENT};
        DROP TRIGGER share_capital_dividend_declaration_proof ON {_DECLARATION};
        DROP TRIGGER share_capital_dividend_entitlement_not_truncated ON {_ENTITLEMENT};
        DROP TRIGGER share_capital_dividend_entitlement_retain ON {_ENTITLEMENT};
        DROP TRIGGER share_capital_dividend_draft_retain ON {_DECLARATION};
        DROP TRIGGER share_capital_dividend_draft_guard ON {_DECLARATION};
        DROP FUNCTION uvse_guard_capital_dividend_schedule();
        DROP FUNCTION uvse_guard_capital_dividend_draft();
        DROP FUNCTION uvse_capital_dividend_recorded_schedule(uuid);
        DROP FUNCTION uvse_capital_dividend_ownership_proven(uuid);
        DROP FUNCTION uvse_capital_dividend_single_custody(uuid, timestamptz);
        DROP FUNCTION uvse_capital_dividend_custody_current(uuid);
        DROP FUNCTION uvse_capital_dividend_declaration_digest(
            uuid, uuid, uuid, date, date, timestamptz, timestamptz, uuid, text, uuid, text,
            uuid, text, bigint, bigint, bigint, text, jsonb
        );
    """)
    op.drop_table(_ENTITLEMENT)
    op.drop_table(_DECLARATION)
