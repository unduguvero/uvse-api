"""Immutable, scope-bound disclosures for read-only investment discovery."""

from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

type InvestmentScopeKind = Literal["foundation", "branch"]


class InvestmentDisclosure:
    title: Mapped[str] = mapped_column(String(160))
    sponsor_name: Mapped[str] = mapped_column(String(160))
    provider_name: Mapped[str] = mapped_column(String(160))
    provider_reference: Mapped[str] = mapped_column(String(64))
    provider_authorization_reference: Mapped[str] = mapped_column(String(64))
    disclosure_reference: Mapped[str] = mapped_column(String(64))
    terms: Mapped[str] = mapped_column(String(4000))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    risk_disclosure: Mapped[str] = mapped_column(String(4000))
    risk_sha256: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceInvestmentOpportunity(Base):
    """Stable audience scope for every version of an opportunity."""

    __tablename__ = "uvse_finance_investment_opportunity"
    __table_args__ = (
        CheckConstraint("scope_kind IN ('foundation', 'branch')", name="scope_kind"),
        ForeignKeyConstraint(
            ["scope_organization_id", "scope_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_investment_opportunity_scope",
        ),
        Index("ix_investment_opportunity_scope", "scope_organization_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    scope_organization_id: Mapped[UUID]
    scope_kind: Mapped[InvestmentScopeKind] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceInvestmentVersion(InvestmentDisclosure, Base):
    """An approved disclosure snapshot with separate issuer authorization evidence."""

    __tablename__ = "uvse_finance_investment_version"
    __table_args__ = (
        UniqueConstraint("opportunity_id", "version", name="uq_investment_opportunity_version"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("effective_at < expires_at", name="window"),
        CheckConstraint("approval_audit_id <> provider_audit_id", name="distinct_evidence"),
        CheckConstraint(
            "length(trim(title)) > 0 AND length(trim(sponsor_name)) > 0 "
            "AND length(trim(provider_name)) > 0 "
            "AND length(trim(risk_disclosure)) > 0 AND length(trim(terms)) > 0",
            name="required_disclosures",
        ),
        CheckConstraint(
            "provider_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$' "
            "AND provider_authorization_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$' "
            "AND disclosure_reference ~ '^[a-z][a-z0-9_.:-]{0,63}$'",
            name="references",
        ),
        CheckConstraint(
            "terms_sha256 = encode(sha256(convert_to(terms, 'UTF8')), 'hex') "
            "AND risk_sha256 = encode(sha256(convert_to(risk_disclosure, 'UTF8')), 'hex')",
            name="disclosure_hashes",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    opportunity_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_investment_opportunity.id",
            ondelete="RESTRICT",
            name="fk_investment_version_opportunity",
        )
    )
    version: Mapped[int]
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approval_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id", ondelete="RESTRICT", name="fk_investment_version_approval"
        )
    )
    provider_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id", ondelete="RESTRICT", name="fk_investment_version_provider"
        )
    )
    reviewer_session_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )


class FinanceInvestmentDraft(InvestmentDisclosure, Base):
    """Immutable exact disclosure before an independent scoped decision."""

    __tablename__ = "uvse_finance_investment_draft"
    __table_args__ = (
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "(effective_at IS NULL OR effective_at < expires_at) AND created_at < expires_at",
            name="window",
        ),
        CheckConstraint(
            "length(trim(title)) > 0 AND length(trim(sponsor_name)) > 0 "
            "AND length(trim(provider_name)) > 0 "
            "AND length(trim(risk_disclosure)) > 0 AND length(trim(terms)) > 0",
            name="required_disclosures",
        ),
        CheckConstraint(
            "provider_reference ~ '^synthetic-[a-z0-9_.:-]+$' "
            "AND provider_authorization_reference ~ '^synthetic-[a-z0-9_.:-]+$' "
            "AND disclosure_reference ~ '^synthetic-[a-z0-9_.:-]+$'",
            name="synthetic_references",
        ),
        CheckConstraint(
            "terms_sha256 = encode(sha256(convert_to(terms, 'UTF8')), 'hex') "
            "AND risk_sha256 = encode(sha256(convert_to(risk_disclosure, 'UTF8')), 'hex') "
            "AND provider_authorization_sha256 ~ '^[a-f0-9]{64}$' "
            "AND review_sha256 ~ '^[a-f0-9]{64}$'",
            name="disclosure_hashes",
        ),
        Index("ix_investment_draft_opportunity", "opportunity_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    opportunity_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_investment_opportunity.id", ondelete="RESTRICT")
    )
    version: Mapped[int]
    effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provider_authorization_sha256: Mapped[str] = mapped_column(String(64))
    review_sha256: Mapped[str] = mapped_column(String(64))
    drafter_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    drafter_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    drafter_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    draft_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
