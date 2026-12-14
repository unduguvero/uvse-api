"""Store separately authorized investment disclosures in their approved scope."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0101_investment_catalogue"
down_revision: str | None = "0100_finance_fixed_deposit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OPPORTUNITY = "uvse_finance_investment_opportunity"
_VERSION = "uvse_finance_investment_version"


def upgrade() -> None:
    op.create_table(
        _OPPORTUNITY,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scope_organization_id", sa.Uuid(), nullable=False),
        sa.Column("scope_kind", sa.String(16), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{_OPPORTUNITY}")),
        sa.CheckConstraint(
            "scope_kind IN ('foundation', 'branch')", name=op.f(f"ck_{_OPPORTUNITY}_scope_kind")
        ),
        sa.ForeignKeyConstraint(
            ["scope_organization_id", "scope_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_investment_opportunity_scope",
        ),
    )
    op.create_index(
        "ix_investment_opportunity_scope", _OPPORTUNITY, ["scope_organization_id", "id"]
    )
    op.create_table(
        _VERSION,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("opportunity_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("sponsor_name", sa.String(160), nullable=False),
        sa.Column("provider_name", sa.String(160), nullable=False),
        sa.Column("provider_reference", sa.String(64), nullable=False),
        sa.Column("provider_authorization_reference", sa.String(64), nullable=False),
        sa.Column("disclosure_reference", sa.String(64), nullable=False),
        sa.Column("terms", sa.String(4000), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("risk_disclosure", sa.String(4000), nullable=False),
        sa.Column("risk_sha256", sa.String(64), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approval_audit_id", sa.Uuid(), nullable=False),
        sa.Column("provider_audit_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{_VERSION}")),
        sa.ForeignKeyConstraint(
            ["opportunity_id"],
            [f"{_OPPORTUNITY}.id"],
            ondelete="RESTRICT",
            name="fk_investment_version_opportunity",
        ),
        sa.ForeignKeyConstraint(
            ["approval_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_investment_version_approval",
        ),
        sa.ForeignKeyConstraint(
            ["provider_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_investment_version_provider",
        ),
        sa.UniqueConstraint("opportunity_id", "version", name="uq_investment_opportunity_version"),
        sa.CheckConstraint("version > 0", name=op.f(f"ck_{_VERSION}_version")),
        sa.CheckConstraint("effective_at < expires_at", name=op.f(f"ck_{_VERSION}_window")),
        sa.CheckConstraint(
            "approval_audit_id <> provider_audit_id", name=op.f(f"ck_{_VERSION}_distinct_evidence")
        ),
        sa.CheckConstraint(
            "length(trim(title)) > 0 AND length(trim(sponsor_name)) > 0 "
            "AND length(trim(provider_name)) > 0 "
            "AND length(trim(risk_disclosure)) > 0 AND length(trim(terms)) > 0",
            name=op.f(f"ck_{_VERSION}_required_disclosures"),
        ),
        sa.CheckConstraint(
            "provider_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$' "
            "AND provider_authorization_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$' "
            "AND disclosure_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$'",
            name=op.f(f"ck_{_VERSION}_references"),
        ),
        sa.CheckConstraint(
            "terms_sha256 = encode(sha256(convert_to(terms, 'UTF8')), 'hex') "
            "AND risk_sha256 = encode(sha256(convert_to(risk_disclosure, 'UTF8')), 'hex')",
            name=op.f(f"ck_{_VERSION}_disclosure_hashes"),
        ),
    )
    op.execute(
        """CREATE FUNCTION uvse_investment_catalogue_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Investment catalogue history is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    for table in (_OPPORTUNITY, _VERSION):
        op.execute(
            f"CREATE TRIGGER investment_history_change BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_investment_catalogue_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER investment_history_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_investment_catalogue_immutable()"
        )

    op.execute(
        """CREATE FUNCTION uvse_investment_version_evidence() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM uvse_finance_investment_opportunity opportunity
                JOIN uvse_audit_record approval ON approval.id = NEW.approval_audit_id
                JOIN uvse_audit_record provider ON provider.id = NEW.provider_audit_id
                WHERE opportunity.id = NEW.opportunity_id
                  AND approval.actor_type = 'operator'
                  AND approval.action = 'finance.investment.disclosure.approved'
                  AND approval.resource_type = 'finance_investment_opportunity_version'
                  AND approval.outcome = 'success'
                  AND approval.resource_id = NEW.id
                  AND approval.scope_id = opportunity.scope_organization_id
                  AND approval.details ->> 'version' = NEW.version::text
                  AND approval.details ->> 'reason_code' = NEW.disclosure_reference
                  -- Length-prefix each UTF-8 field and represent UTC dates as epoch microseconds.
                  AND approval.details ->> 'source_content_hash' = (
                      SELECT 'h' || left(encode(sha256(convert_to(string_agg(
                          octet_length(convert_to(value, 'UTF8'))::text || ':' || value,
                          '' ORDER BY position
                      ), 'UTF8')), 'hex'), 63)
                      FROM unnest(ARRAY[
                          'uvse-investment-review-v1',
                          opportunity.scope_organization_id::text,
                          opportunity.scope_kind,
                          opportunity.id::text,
                          NEW.id::text,
                          NEW.version::text,
                          ((extract(epoch FROM NEW.effective_at) * 1000000)::bigint)::text,
                          ((extract(epoch FROM NEW.expires_at) * 1000000)::bigint)::text,
                          NEW.title,
                          NEW.sponsor_name,
                          NEW.provider_name,
                          NEW.provider_reference,
                          NEW.provider_authorization_reference,
                          NEW.disclosure_reference,
                          NEW.terms_sha256,
                          NEW.risk_sha256
                      ]) WITH ORDINALITY AS material(value, position)
                  )
                  AND approval.occurred_at <= NEW.effective_at
                  AND provider.actor_type = 'operator'
                  AND provider.action = 'finance.investment.provider_authorization.recorded'
                  AND provider.resource_type = 'finance_investment_opportunity_version'
                  AND provider.outcome = 'success'
                  AND provider.resource_id = NEW.id
                  AND provider.scope_id = opportunity.scope_organization_id
                  AND provider.details ->> 'version' = NEW.version::text
                  AND provider.details ->> 'source_system' = NEW.provider_reference
                  AND provider.details ->> 'reason_code' = NEW.provider_authorization_reference
                  AND provider.occurred_at <= NEW.effective_at
            ) THEN
                RAISE EXCEPTION 'Investment disclosure requires matching review evidence'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER investment_version_evidence BEFORE INSERT ON {_VERSION} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_investment_version_evidence()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_OPPORTUNITY} LIMIT 1")):
        raise RuntimeError("Investment catalogue history must be retained before downgrade.")
    op.drop_table(_VERSION)
    op.drop_table(_OPPORTUNITY)
    op.execute("DROP FUNCTION uvse_investment_version_evidence()")
    op.execute("DROP FUNCTION uvse_investment_catalogue_immutable()")
