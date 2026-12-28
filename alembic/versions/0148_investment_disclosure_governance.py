"""Authorize scoped sandbox investment publication through a separate review."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0148_investment_disclosure"
down_revision: str | None = "0147_mgr_cbo_guarantee_void"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DRAFT = "uvse_finance_investment_draft"
_OPPORTUNITY = "uvse_finance_investment_opportunity"
_VERSION = "uvse_finance_investment_version"
_LEGACY_ENTRY = """BEGIN
            IF NOT EXISTS ("""
_GOVERNED_ENTRY = """BEGIN
            IF NEW.reviewer_session_id IS NOT NULL OR EXISTS (
                SELECT 1 FROM uvse_finance_investment_draft draft WHERE draft.id = NEW.id
            ) THEN
                PERFORM uvse_require_investment_publication(NEW);
                RETURN NEW;
            END IF;
            -- Historical operator fixtures may continue to seed synthetic disclosures.
            IF NEW.provider_reference !~ '^synthetic-[a-z0-9_.:-]+$'
                OR NEW.provider_authorization_reference !~ '^synthetic-[a-z0-9_.:-]+$'
                OR NEW.disclosure_reference !~ '^synthetic-[a-z0-9_.:-]+$'
            THEN
                RAISE EXCEPTION 'Investment catalogue only accepts synthetic evidence'
                    USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS ("""


def _install_legacy_dispatch(*, governed: bool) -> None:
    before, after = (
        (_LEGACY_ENTRY, _GOVERNED_ENTRY) if governed else (_GOVERNED_ENTRY, _LEGACY_ENTRY)
    )
    op.execute(f"""
        DO $migration$
        DECLARE installed text;
        BEGIN
            SELECT pg_get_functiondef('uvse_investment_version_evidence()'::regprocedure)
              INTO STRICT installed;
            IF length(installed) - length(replace(installed, $before${before}$before$, ''))
                <> length($before${before}$before$)
            THEN
                RAISE EXCEPTION 'Unexpected prior installation of investment version evidence';
            END IF;
            EXECUTE replace(installed, $before${before}$before$, $after${after}$after$);
        END
        $migration$;
    """)


def _ref(name: str, table: str) -> sa.Column[UUID]:
    return sa.Column(
        name, sa.Uuid(), sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"), nullable=False
    )


def upgrade() -> None:
    op.add_column(_VERSION, sa.Column("reviewer_session_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f(f"fk_{_VERSION}_reviewer_session_id_uvse_session"),
        _VERSION,
        "uvse_session",
        ["reviewer_session_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_table(
        _DRAFT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("opportunity_id", _OPPORTUNITY),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("sponsor_name", sa.String(160), nullable=False),
        sa.Column("provider_name", sa.String(160), nullable=False),
        sa.Column("provider_reference", sa.String(64), nullable=False),
        sa.Column("provider_authorization_reference", sa.String(64), nullable=False),
        sa.Column("provider_authorization_sha256", sa.String(64), nullable=False),
        sa.Column("disclosure_reference", sa.String(64), nullable=False),
        sa.Column("terms", sa.String(4000), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("risk_disclosure", sa.String(4000), nullable=False),
        sa.Column("risk_sha256", sa.String(64), nullable=False),
        sa.Column("review_sha256", sa.String(64), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ref("drafter_id", "uvse_identity"),
        _ref("drafter_assignment_id", "uvse_admin_assignment"),
        _ref("drafter_session_id", "uvse_session"),
        _ref("draft_audit_id", "uvse_audit_record"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("draft_audit_id"),
        sa.CheckConstraint("version > 0", name="version"),
        sa.CheckConstraint(
            "(effective_at IS NULL OR effective_at < expires_at) AND created_at < expires_at",
            name="window",
        ),
        sa.CheckConstraint(
            "length(trim(title)) > 0 AND length(trim(sponsor_name)) > 0 "
            "AND length(trim(provider_name)) > 0 "
            "AND length(trim(risk_disclosure)) > 0 AND length(trim(terms)) > 0",
            name="required_disclosures",
        ),
        sa.CheckConstraint(
            "provider_reference ~ '^synthetic-[a-z0-9_.:-]+$' "
            "AND provider_authorization_reference ~ '^synthetic-[a-z0-9_.:-]+$' "
            "AND disclosure_reference ~ '^synthetic-[a-z0-9_.:-]+$'",
            name="synthetic_references",
        ),
        sa.CheckConstraint(
            "terms_sha256 = encode(sha256(convert_to(terms, 'UTF8')), 'hex') "
            "AND risk_sha256 = encode(sha256(convert_to(risk_disclosure, 'UTF8')), 'hex') "
            "AND provider_authorization_sha256 ~ '^[a-f0-9]{64}$' "
            "AND review_sha256 ~ '^[a-f0-9]{64}$'",
            name="disclosure_hashes",
        ),
    )
    op.create_index("ix_investment_draft_opportunity", _DRAFT, ["opportunity_id", "id"])
    _install_governance()
    _install_legacy_dispatch(governed=True)


def _install_governance() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_investment_staff(
            scope_ref uuid, identity_ref uuid, assignment_ref uuid, session_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_admin_assignment staff
                JOIN uvse_organization sponsor ON sponsor.id = staff.organization_id
                LEFT JOIN uvse_organization foundation ON foundation.id = sponsor.parent_id
                JOIN uvse_identity actor ON actor.id = staff.user_id
                JOIN uvse_session login ON login.user_id = actor.id AND login.assignment_id = staff.id
                JOIN uvse_mfa_session_proof proof ON proof.session_id = login.id
                JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                LEFT JOIN uvse_refresh_family refresh ON refresh.session_id = login.id
                WHERE staff.id = assignment_ref AND staff.user_id = identity_ref
                  AND sponsor.id = scope_ref AND sponsor.kind = staff.scope_kind AND sponsor.state = 'active'
                  AND (sponsor.kind = 'foundation' AND staff.role = 'foundation_admin'
                       OR sponsor.kind = 'branch' AND staff.role = 'branch_admin'
                          AND foundation.kind = 'foundation' AND foundation.state = 'active')
                  AND staff.state = 'active' AND staff.starts_at <= checked_at
                  AND (staff.expires_at IS NULL OR staff.expires_at > checked_at)
                  AND actor.status = 'active' AND actor.activated_at <= checked_at
                  AND login.id = session_ref AND login.audience = 'admin' AND login.purpose = 'business'
                  AND login.revoked_at IS NULL AND login.created_at <= checked_at AND login.expires_at > checked_at
                  AND login.security_version = actor.security_version
                  AND (refresh.id IS NULL OR (refresh.revoked_at IS NULL AND refresh.created_at <= checked_at
                      AND checked_at < least(refresh.idle_expires_at, refresh.absolute_expires_at)
                      AND refresh.version = login.credential_generation))
                  AND proof.user_id = actor.id AND proof.audience = 'admin' AND proof.method = 'totp'
                  AND proof.security_version = actor.security_version AND proof.verified_at <= checked_at
                  AND proof.verified_at + interval '300 seconds' > checked_at
                  AND factor.user_id = actor.id AND factor.state = 'verified' AND factor.revision = proof.factor_revision
            )
        $$;

        CREATE FUNCTION uvse_investment_draft_digest(draft {_DRAFT}) RETURNS text
        LANGUAGE sql IMMUTABLE AS $$
            SELECT encode(sha256(convert_to(string_agg(
                octet_length(convert_to(value, 'UTF8'))::text || ':' || value, '' ORDER BY position
            ), 'UTF8')), 'hex')
            FROM unnest(ARRAY[
                'uvse-investment-draft-v1',
                draft.opportunity_id::text,
                draft.id::text,
                draft.version::text,
                coalesce(((extract(epoch FROM draft.effective_at) * 1000000)::bigint)::text, ''),
                ((extract(epoch FROM draft.expires_at) * 1000000)::bigint)::text,
                draft.title, draft.sponsor_name, draft.provider_name, draft.provider_reference,
                draft.provider_authorization_reference, draft.provider_authorization_sha256,
                draft.disclosure_reference, draft.terms_sha256, draft.risk_sha256
            ]) WITH ORDINALITY AS fields(value, position)
        $$;

        CREATE FUNCTION uvse_require_investment_draft() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE sponsor_ref uuid; checked_at timestamptz;
        BEGIN
            -- Identity links and publication use a consistent identity-before-catalogue order.
            PERFORM 1 FROM uvse_identity WHERE id = NEW.drafter_id FOR UPDATE;
            SELECT scope_organization_id INTO sponsor_ref FROM {_OPPORTUNITY}
            WHERE id = NEW.opportunity_id FOR UPDATE;
            checked_at := clock_timestamp();
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted')
                OR NEW.created_at < transaction_timestamp() OR NEW.created_at > checked_at
                OR NEW.expires_at <= checked_at OR coalesce(NEW.effective_at < checked_at, false)
                OR NEW.version <> coalesce((
                    SELECT max(version) FROM {_VERSION} WHERE opportunity_id = NEW.opportunity_id
                ), 0) + 1
                OR NEW.review_sha256 IS DISTINCT FROM uvse_investment_draft_digest(NEW)
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_organization WHERE id = sponsor_ref AND name = NEW.sponsor_name
                )
                OR NOT uvse_investment_staff(
                    sponsor_ref, NEW.drafter_id, NEW.drafter_assignment_id, NEW.drafter_session_id, checked_at
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.draft_audit_id
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.drafter_id
                      AND audit.action = 'finance.investment.disclosure.drafted' AND audit.outcome = 'success'
                      AND audit.resource_type = 'finance_investment_opportunity_draft'
                      AND audit.resource_id = NEW.id AND audit.scope_id = sponsor_ref
                      AND audit.details ->> 'assignment_id' = NEW.drafter_assignment_id::text
                      AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.review_sha256
                      AND audit.occurred_at >= transaction_timestamp() AND audit.occurred_at <= checked_at
                )
            THEN
                RAISE EXCEPTION 'Investment draft requires exact current sponsor evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'investment_governed_draft';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER investment_draft_evidence BEFORE INSERT ON {_DRAFT}
            FOR EACH ROW EXECUTE FUNCTION uvse_require_investment_draft();
        CREATE TRIGGER investment_draft_retained BEFORE UPDATE OR DELETE ON {_DRAFT}
            FOR EACH ROW EXECUTE FUNCTION uvse_investment_catalogue_immutable();
        CREATE TRIGGER investment_draft_not_truncated BEFORE TRUNCATE ON {_DRAFT}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_investment_catalogue_immutable();

        CREATE FUNCTION uvse_require_investment_publication(published {_VERSION}) RETURNS void
        LANGUAGE plpgsql AS $$
        DECLARE
            draft {_DRAFT}%ROWTYPE; reviewer uuid; grant_ref text; origin uuid;
            sponsor_ref uuid; checked_at timestamptz; latest {_VERSION}%ROWTYPE;
        BEGIN
            SELECT * INTO draft FROM {_DRAFT} WHERE id = published.id;
            SELECT actor_id, details ->> 'assignment_id' INTO reviewer, grant_ref
            FROM uvse_audit_record WHERE id = published.approval_audit_id;
            origin := draft.drafter_id;
            PERFORM id FROM uvse_identity WHERE id IN (origin, reviewer) ORDER BY id FOR UPDATE;
            SELECT scope_organization_id INTO sponsor_ref FROM {_OPPORTUNITY}
            WHERE id = draft.opportunity_id FOR UPDATE;
            SELECT * INTO latest FROM {_VERSION} WHERE opportunity_id = draft.opportunity_id
            ORDER BY version DESC LIMIT 1;
            checked_at := clock_timestamp();
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted')
                OR draft.id IS NULL OR reviewer IS NULL OR grant_ref IS NULL
                OR grant_ref !~ '^[a-f0-9]{{8}}(-[a-f0-9]{{4}}){{3}}-[a-f0-9]{{12}}$'
                OR published.reviewer_session_id IS NULL
                OR uvse_finance_group_same_person(reviewer, origin)
                OR NOT uvse_investment_staff(
                    sponsor_ref, reviewer, grant_ref::uuid, published.reviewer_session_id, checked_at
                )
                OR draft.version <> coalesce(latest.version, 0) + 1
                OR draft.expires_at <= checked_at
                OR published.effective_at < coalesce(latest.effective_at, '-infinity'::timestamptz)
                OR (draft.effective_at IS NOT NULL AND (
                    draft.effective_at <= checked_at OR draft.effective_at <> published.effective_at
                ))
                OR (draft.effective_at IS NULL AND (
                    published.effective_at < transaction_timestamp() OR published.effective_at > checked_at
                ))
                OR ROW(
                    draft.opportunity_id, draft.version, draft.title, draft.sponsor_name, draft.provider_name,
                    draft.provider_reference, draft.provider_authorization_reference, draft.disclosure_reference,
                    draft.terms, draft.terms_sha256, draft.risk_disclosure, draft.risk_sha256, draft.expires_at
                ) IS DISTINCT FROM ROW(
                    published.opportunity_id, published.version, published.title, published.sponsor_name,
                    published.provider_name, published.provider_reference, published.provider_authorization_reference,
                    published.disclosure_reference, published.terms, published.terms_sha256, published.risk_disclosure,
                    published.risk_sha256, published.expires_at
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record approval
                    JOIN uvse_audit_record provider ON provider.id = published.provider_audit_id
                    WHERE approval.id = published.approval_audit_id
                      AND approval.actor_type = 'user' AND approval.actor_id = reviewer
                      AND approval.action = 'finance.investment.disclosure.approved' AND approval.outcome = 'success'
                      AND approval.resource_type = 'finance_investment_opportunity_version'
                      AND approval.resource_id = draft.id AND approval.scope_id = sponsor_ref
                      AND approval.details ->> 'terms_sha256' = 'sha256:' || draft.review_sha256
                      AND approval.occurred_at >= transaction_timestamp()
                      AND approval.occurred_at <= published.effective_at
                      AND provider.actor_type = 'user' AND provider.actor_id = reviewer
                      AND provider.action = 'finance.investment.provider_authorization.recorded'
                      AND provider.outcome = 'success' AND provider.request_id = approval.request_id
                      AND provider.resource_type = approval.resource_type
                      AND provider.resource_id = draft.id AND provider.scope_id = sponsor_ref
                      AND provider.details ->> 'assignment_id' = grant_ref
                      AND provider.details ->> 'terms_sha256' = 'sha256:' || draft.provider_authorization_sha256
                      AND provider.details ->> 'source_system' = draft.provider_reference
                      AND provider.details ->> 'reason_code' = draft.provider_authorization_reference
                      AND provider.occurred_at >= transaction_timestamp()
                      AND provider.occurred_at <= published.effective_at
                )
            THEN
                RAISE EXCEPTION 'Investment publication requires exact independent sponsor evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'investment_governed_publication';
            END IF;
        END;
        $$;
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_DRAFT}, {_VERSION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_DRAFT})")):
        raise RuntimeError("Investment disclosure governance history requires retention.")
    _install_legacy_dispatch(governed=False)
    op.execute(f"DROP FUNCTION uvse_require_investment_publication({_VERSION})")
    op.execute(f"DROP FUNCTION uvse_investment_draft_digest({_DRAFT})")
    op.drop_table(_DRAFT)
    op.execute("DROP FUNCTION uvse_require_investment_draft()")
    op.execute("DROP FUNCTION uvse_investment_staff(uuid,uuid,uuid,uuid,timestamptz)")
    op.drop_column(_VERSION, "reviewer_session_id")
