"""Retain exact synthetic share-class terms and their independent authorization."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0150_share_capital_issuer_terms"
down_revision: str | None = "0149_finance_emergency_review"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TERMS = "uvse_finance_share_capital_issuer_terms"
_APPROVAL = "uvse_finance_share_capital_issuer_approval"


def upgrade() -> None:
    op.create_table(
        _TERMS,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "issuer_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "custody_branch_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("class_code", sa.String(32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("issuer_classification", sa.String(24), nullable=False),
        sa.Column("legal_document_id", sa.Uuid(), nullable=False),
        sa.Column("legal_document_sha256", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("issued_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("unit_price_minor", sa.BigInteger(), nullable=False),
        sa.Column("redemption_price_minor", sa.BigInteger()),
        sa.Column("annual_redemption_units", sa.BigInteger()),
        sa.Column("minimum_retained_units", sa.BigInteger(), nullable=False),
        sa.Column("dividends_eligible", sa.Boolean(), nullable=False),
        sa.Column(
            "recorded_by",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "recorded_assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "recorded_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "custody_branch_id", "class_code", "version", name="uq_capital_issuer_class_version"
        ),
        sa.CheckConstraint("version > 0", name="version"),
        sa.CheckConstraint("class_code ~ '^[a-z][a-z0-9_-]{1,31}$'", name="class_code"),
        sa.CheckConstraint(
            "legal_document_sha256 ~ '^[a-f0-9]{64}$'", name="legal_document_digest"
        ),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.CheckConstraint(
            "issuer_classification IN ('unverified', 'documented_redeemable', 'regulated_sacco') "
            "AND (issuer_classification = 'documented_redeemable' OR redemption_price_minor IS NULL) "
            "AND (issuer_classification <> 'unverified' OR NOT dividends_eligible)",
            name="issuer_classification",
        ),
        sa.CheckConstraint("unit_price_minor = 50000", name="approved_sandbox_unit"),
        sa.CheckConstraint("minimum_retained_units >= 0", name="retained_units"),
        sa.CheckConstraint(
            "(redemption_price_minor IS NULL AND annual_redemption_units IS NULL "
            "AND minimum_retained_units = 0) OR (redemption_price_minor IS NOT NULL "
            "AND redemption_price_minor > 0 AND annual_redemption_units IS NOT NULL "
            "AND annual_redemption_units > 0)",
            name="redemption_limits",
        ),
        sa.CheckConstraint(
            "issued_from <= effective_at AND recorded_at <= effective_at", name="window"
        ),
    )
    op.create_table(
        _APPROVAL,
        sa.Column(
            "terms_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_TERMS}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column(
            "approved_by",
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
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )
    _install_checks()


def _install_checks() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_share_capital_issuer_terms_digest(
            issuer_ref uuid, custody_ref uuid, class_ref text, version_ref integer, classification_ref text,
            document_ref uuid, document_digest text, issued_ref timestamptz, effective_ref timestamptz,
            unit_price bigint, redemption_price bigint, annual_units bigint, minimum_units bigint,
            dividends_enabled boolean
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.share_capital.issuer_terms.v1', issuer_ref, custody_ref, class_ref, version_ref, classification_ref,
                document_ref, document_digest, extract(epoch from issued_ref), extract(epoch from effective_ref),
                unit_price, redemption_price, annual_units, minimum_units, dividends_enabled
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_share_capital_issuer_staff(
            assignment_ref uuid, reviewer_ref uuid, scope_ref uuid, role_ref text, clock_ref timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_admin_assignment assignment
                JOIN uvse_identity reviewer ON reviewer.id = assignment.user_id
                WHERE assignment.id = assignment_ref AND reviewer.id = reviewer_ref
                  AND assignment.organization_id = scope_ref AND assignment.role = role_ref
                  AND assignment.state = 'active' AND assignment.starts_at <= clock_ref
                  AND (assignment.expires_at IS NULL OR assignment.expires_at > clock_ref)
                  AND reviewer.status = 'active' AND reviewer.activated_at <= clock_ref
            )
        $$;

        CREATE FUNCTION uvse_guard_share_capital_issuer_terms() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE foundation_ref uuid; current_revision integer;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Share capital issuer evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Share capital issuer terms require a current database snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'share_capital_issuer_terms_proof';
            END IF;
            SELECT branch.parent_id INTO foundation_ref FROM uvse_organization branch
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            WHERE branch.id = NEW.custody_branch_id AND branch.kind = 'branch' AND branch.state = 'active'
              AND foundation.kind = 'foundation' AND foundation.state = 'active'
            FOR UPDATE OF branch;
            SELECT coalesce(max(version), 0) INTO current_revision FROM {_TERMS}
            WHERE custody_branch_id = NEW.custody_branch_id AND class_code = NEW.class_code;
            IF foundation_ref IS NULL OR NEW.issuer_id NOT IN (NEW.custody_branch_id, foundation_ref)
                OR NEW.version <> current_revision + 1
                OR NEW.recorded_at < transaction_timestamp() OR NEW.recorded_at > clock_timestamp()
                OR NOT uvse_share_capital_issuer_staff(
                    NEW.recorded_assignment_id, NEW.recorded_by, NEW.custody_branch_id, 'branch_admin', NEW.recorded_at
                )
                OR EXISTS (
                    SELECT 1 FROM {_TERMS} current WHERE current.custody_branch_id = NEW.custody_branch_id
                      AND current.class_code = NEW.class_code AND current.issuer_id <> NEW.issuer_id
                )
                OR NEW.terms_sha256 <> uvse_share_capital_issuer_terms_digest(
                    NEW.issuer_id, NEW.custody_branch_id, NEW.class_code, NEW.version, NEW.issuer_classification, NEW.legal_document_id,
                    NEW.legal_document_sha256, NEW.issued_from, NEW.effective_at, NEW.unit_price_minor,
                    NEW.redemption_price_minor, NEW.annual_redemption_units, NEW.minimum_retained_units, NEW.dividends_eligible
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.recorded_audit_id
                      AND audit.action = 'finance.share_capital.issuer_terms_drafted'
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.recorded_by AND audit.outcome = 'success'
                      AND audit.resource_type = 'share_capital_issuer_terms' AND audit.resource_id = NEW.id
                      AND audit.scope_id = NEW.custody_branch_id
                      AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                )
            THEN
                RAISE EXCEPTION 'Unproved share capital issuer terms' USING ERRCODE = '23514',
                    CONSTRAINT = 'share_capital_issuer_terms_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER share_capital_issuer_terms_guard BEFORE INSERT OR UPDATE OR DELETE ON {_TERMS}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_share_capital_issuer_terms();
        CREATE TRIGGER share_capital_issuer_terms_retain BEFORE TRUNCATE ON {_TERMS}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_share_capital_issuer_terms();

        CREATE FUNCTION uvse_guard_share_capital_issuer_approval() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE terms {_TERMS}%ROWTYPE; foundation_ref uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Share capital issuer approval is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Share capital issuer approval requires a current database snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'share_capital_issuer_approval_proof';
            END IF;
            SELECT draft.* INTO terms FROM {_TERMS} draft WHERE draft.id = NEW.terms_id;
            SELECT branch.parent_id INTO foundation_ref FROM uvse_organization branch
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            WHERE branch.id = terms.custody_branch_id AND branch.state = 'active' AND foundation.state = 'active'
            FOR UPDATE OF branch;
            IF foundation_ref IS NULL OR NEW.approved_at < greatest(transaction_timestamp(), terms.recorded_at)
                OR NEW.approved_at > least(clock_timestamp(), terms.effective_at)
                OR NEW.terms_sha256 <> terms.terms_sha256
                OR uvse_finance_group_same_person(NEW.approved_by, terms.recorded_by)
                OR NOT uvse_share_capital_issuer_staff(
                    terms.recorded_assignment_id, terms.recorded_by, terms.custody_branch_id, 'branch_admin', NEW.approved_at
                )
                OR NOT uvse_share_capital_issuer_staff(
                    NEW.assignment_id, NEW.approved_by, foundation_ref, 'foundation_admin', NEW.approved_at
                )
                OR EXISTS (
                    SELECT 1 FROM {_TERMS} newer WHERE newer.custody_branch_id = terms.custody_branch_id
                      AND newer.class_code = terms.class_code AND newer.version > terms.version
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.action = 'finance.share_capital.issuer_terms_approved'
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.approved_by AND audit.outcome = 'success'
                      AND audit.resource_type = 'share_capital_issuer_terms' AND audit.resource_id = NEW.terms_id
                      AND audit.scope_id = terms.custody_branch_id
                      AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                )
            THEN
                RAISE EXCEPTION 'Unproved independent share capital approval' USING ERRCODE = '23514',
                    CONSTRAINT = 'share_capital_issuer_approval_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER share_capital_issuer_approval_guard BEFORE INSERT OR UPDATE OR DELETE ON {_APPROVAL}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_share_capital_issuer_approval();
        CREATE TRIGGER share_capital_issuer_approval_retain BEFORE TRUNCATE ON {_APPROVAL}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_share_capital_issuer_approval();
    """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_TERMS}, {_APPROVAL} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_TERMS}) THEN
                RAISE EXCEPTION 'Retain share capital issuer terms before downgrade';
            END IF;
        END $$;
        DROP TRIGGER share_capital_issuer_approval_retain ON {_APPROVAL};
        DROP TRIGGER share_capital_issuer_approval_guard ON {_APPROVAL};
        DROP TRIGGER share_capital_issuer_terms_retain ON {_TERMS};
        DROP TRIGGER share_capital_issuer_terms_guard ON {_TERMS};
        DROP FUNCTION uvse_guard_share_capital_issuer_approval();
        DROP FUNCTION uvse_guard_share_capital_issuer_terms();
        DROP FUNCTION uvse_share_capital_issuer_staff(uuid, uuid, uuid, text, timestamptz);
        DROP FUNCTION uvse_share_capital_issuer_terms_digest(uuid, uuid, text, integer, text, uuid, text,
            timestamptz, timestamptz, bigint, bigint, bigint, bigint, boolean);
    """)
    op.drop_table(_APPROVAL)
    op.drop_table(_TERMS)
