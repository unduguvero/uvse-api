"""Versioned lending product terms and disabled-by-default activation state."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceLoanProductPolicy(Base):
    """CBO-scoped product version; no terms or active product are seeded by default."""

    __tablename__ = "uvse_finance_loan_product_policy"
    __table_args__ = (
        ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_cbo",
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_cbo_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_branch_foundation",
        ),
        ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_foundation",
        ),
        ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_created_audit",
        ),
        ForeignKeyConstraint(
            ["published_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_policy_published_audit",
        ),
        UniqueConstraint(
            "cbo_organization_id",
            "product_code",
            "version",
            name="uq_finance_loan_policy_product_version",
        ),
        UniqueConstraint(
            "id", "cbo_organization_id", "version", name="uq_finance_loan_policy_scope_version"
        ),
        CheckConstraint("cbo_organization_kind = 'cbo'", name="cbo_kind"),
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        CheckConstraint("foundation_organization_kind = 'foundation'", name="foundation_kind"),
        CheckConstraint("length(trim(product_code)) BETWEEN 1 AND 80", name="product_code"),
        CheckConstraint("length(trim(rationale)) BETWEEN 1 AND 500", name="rationale"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("state IN ('draft','published')", name="state"),
        CheckConstraint("borrower_scope = 'member'", name="borrower_scope"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("collateral_multiple IN (3,4)", name="collateral_multiple"),
        CheckConstraint(
            "interest_rate_basis_points IS NULL OR interest_rate_basis_points >= 0",
            name="interest_rate",
        ),
        CheckConstraint("tenor_days IS NULL OR tenor_days > 0", name="tenor"),
        CheckConstraint(
            "product_limit_minor IS NULL OR product_limit_minor > 0", name="product_limit"
        ),
        CheckConstraint("grace_period_days IS NULL OR grace_period_days >= 0", name="grace_period"),
        CheckConstraint(
            "terms_digest IS NULL OR terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"
        ),
        CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND published_audit_record_id IS NULL) OR "
            "(state = 'published' AND published_at IS NOT NULL "
            "AND published_audit_record_id IS NOT NULL)",
            name="publication_evidence",
        ),
        CheckConstraint(
            "NOT is_enabled OR (state = 'published' AND interest_enabled IS NOT NULL "
            "AND (collateral_multiple = 3 OR four_x_approved = true) "
            "AND (interest_enabled = false OR interest_rate_basis_points IS NOT NULL) "
            "AND (interest_enabled = true OR interest_rate_basis_points IS NULL "
            "OR interest_rate_basis_points = 0) "
            "AND tenor_days IS NOT NULL AND repayment_frequency IS NOT NULL "
            "AND length(trim(repayment_frequency)) > 0 AND product_limit_minor IS NOT NULL "
            "AND affordability_policy_reference IS NOT NULL "
            "AND length(trim(affordability_policy_reference)) > 0 "
            "AND collateral_policy_reference IS NOT NULL "
            "AND length(trim(collateral_policy_reference)) > 0 "
            "AND penalty_policy_reference IS NOT NULL "
            "AND length(trim(penalty_policy_reference)) > 0 "
            "AND grace_period_days IS NOT NULL AND approval_policy_reference IS NOT NULL "
            "AND length(trim(approval_policy_reference)) > 0 "
            "AND provider_custody_approval_reference IS NOT NULL "
            "AND length(trim(provider_custody_approval_reference)) > 0 "
            "AND compliance_approval_reference IS NOT NULL "
            "AND length(trim(compliance_approval_reference)) > 0 "
            "AND operational_readiness_reference IS NOT NULL "
            "AND length(trim(operational_readiness_reference)) > 0 "
            "AND governance_approval_reference IS NOT NULL "
            "AND length(trim(governance_approval_reference)) > 0 "
            "AND terms_digest IS NOT NULL)",
            name="enabled_terms_ready",
        ),
        Index(
            "uq_finance_loan_policy_enabled_product",
            "cbo_organization_id",
            "product_code",
            unique=True,
            postgresql_where=text("is_enabled"),
        ),
        Index(
            "ix_finance_loan_policy_catalogue",
            "cbo_organization_id",
            "state",
            "product_code",
            "version",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cbo_organization_id: Mapped[UUID]
    cbo_organization_kind: Mapped[str] = mapped_column(
        String(16), default="cbo", server_default="cbo"
    )
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    foundation_organization_id: Mapped[UUID]
    foundation_organization_kind: Mapped[str] = mapped_column(
        String(16), default="foundation", server_default="foundation"
    )
    product_code: Mapped[str] = mapped_column(String(80))
    rationale: Mapped[str] = mapped_column(String(500))
    version: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16), default="draft", server_default="draft")
    borrower_scope: Mapped[str] = mapped_column(
        String(16), default="member", server_default="member"
    )
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    collateral_multiple: Mapped[int] = mapped_column(Integer, default=3, server_default="3")
    four_x_approved: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    same_branch_guarantor_allowed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    interest_enabled: Mapped[bool | None] = mapped_column(Boolean)
    interest_rate_basis_points: Mapped[int | None] = mapped_column(Integer)
    tenor_days: Mapped[int | None] = mapped_column(Integer)
    repayment_frequency: Mapped[str | None] = mapped_column(String(80))
    product_limit_minor: Mapped[int | None] = mapped_column(BigInteger)
    affordability_policy_reference: Mapped[str | None] = mapped_column(String(240))
    collateral_policy_reference: Mapped[str | None] = mapped_column(String(240))
    penalty_policy_reference: Mapped[str | None] = mapped_column(String(240))
    grace_period_days: Mapped[int | None] = mapped_column(Integer)
    approval_policy_reference: Mapped[str | None] = mapped_column(String(240))
    provider_custody_approval_reference: Mapped[str | None] = mapped_column(String(240))
    compliance_approval_reference: Mapped[str | None] = mapped_column(String(240))
    operational_readiness_reference: Mapped[str | None] = mapped_column(String(240))
    governance_approval_reference: Mapped[str | None] = mapped_column(String(240))
    terms_digest: Mapped[str | None] = mapped_column(String(64))
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    created_audit_record_id: Mapped[UUID]
    published_audit_record_id: Mapped[UUID | None]
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceLoanApplication(Base):
    """Member application intent bound to the exact enabled product version."""

    __tablename__ = "uvse_finance_loan_application"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "borrower_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_borrower_membership",
        ),
        ForeignKeyConstraint(
            ["membership_id", "cbo_organization_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_membership_cbo",
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_cbo",
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_cbo_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_branch_foundation",
        ),
        ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_foundation",
        ),
        ForeignKeyConstraint(
            ["loan_product_policy_id", "cbo_organization_id", "product_policy_version"],
            [
                "uvse_finance_loan_product_policy.id",
                "uvse_finance_loan_product_policy.cbo_organization_id",
                "uvse_finance_loan_product_policy.version",
            ],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_policy_version",
        ),
        ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_created_audit",
        ),
        UniqueConstraint(
            "id",
            "borrower_identity_id",
            "membership_id",
            "cbo_organization_id",
            "branch_organization_id",
            "foundation_organization_id",
            "loan_product_policy_id",
            "product_policy_version",
            "terms_digest",
            name="uq_finance_loan_application_loan_binding",
        ),
        CheckConstraint("cbo_organization_kind = 'cbo'", name="cbo_kind"),
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        CheckConstraint("foundation_organization_kind = 'foundation'", name="foundation_kind"),
        CheckConstraint("product_code = lower(trim(product_code))", name="product_code"),
        CheckConstraint("requested_principal_minor > 0", name="requested_principal"),
        CheckConstraint("product_limit_minor > 0", name="product_limit"),
        CheckConstraint(
            "requested_principal_minor <= product_limit_minor", name="product_limit_bound"
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("collateral_multiple IN (3,4)", name="collateral_multiple"),
        CheckConstraint(
            "collateral_multiple = 3 OR four_x_approved = true", name="four_x_approval"
        ),
        CheckConstraint(
            "state IN ('draft','security_pending','review_pending','approved',"
            "'rejected','cancelled','expired')",
            name="state",
        ),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        Index(
            "ix_finance_loan_application_borrower_state",
            "borrower_identity_id",
            "state",
            "created_at",
        ),
        Index(
            "ix_finance_loan_application_cbo_state",
            "cbo_organization_id",
            "state",
            "created_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    borrower_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    cbo_organization_id: Mapped[UUID]
    cbo_organization_kind: Mapped[str] = mapped_column(
        String(16), default="cbo", server_default="cbo"
    )
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    foundation_organization_id: Mapped[UUID]
    foundation_organization_kind: Mapped[str] = mapped_column(
        String(16), default="foundation", server_default="foundation"
    )
    loan_product_policy_id: Mapped[UUID]
    product_code: Mapped[str] = mapped_column(String(80))
    product_policy_version: Mapped[int] = mapped_column(Integer)
    requested_principal_minor: Mapped[int] = mapped_column(BigInteger)
    product_limit_minor: Mapped[int] = mapped_column(BigInteger)
    collateral_multiple: Mapped[int] = mapped_column(Integer)
    four_x_approved: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    same_branch_guarantor_allowed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    terms_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(24), default="draft", server_default="draft")
    created_audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceLoan(Base):
    """Approved member loan record; posting and disbursement are separate lifecycle steps."""

    __tablename__ = "uvse_finance_loan"
    __table_args__ = (
        ForeignKeyConstraint(
            [
                "loan_application_id",
                "borrower_identity_id",
                "membership_id",
                "cbo_organization_id",
                "branch_organization_id",
                "foundation_organization_id",
                "loan_product_policy_id",
                "product_policy_version",
                "terms_digest",
            ],
            [
                "uvse_finance_loan_application.id",
                "uvse_finance_loan_application.borrower_identity_id",
                "uvse_finance_loan_application.membership_id",
                "uvse_finance_loan_application.cbo_organization_id",
                "uvse_finance_loan_application.branch_organization_id",
                "uvse_finance_loan_application.foundation_organization_id",
                "uvse_finance_loan_application.loan_product_policy_id",
                "uvse_finance_loan_application.product_policy_version",
                "uvse_finance_loan_application.terms_digest",
            ],
            ondelete="RESTRICT",
            name="fk_finance_loan_application_binding",
        ),
        ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_loan_created_audit",
        ),
        UniqueConstraint("loan_application_id", name="uq_finance_loan_application"),
        UniqueConstraint("id", "borrower_identity_id", name="uq_finance_loan_id_borrower"),
        CheckConstraint("principal_minor > 0", name="principal"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(
            "state IN ('approved','disbursing','active','arrears','defaulted','restructured',"
            "'written_off','closed','cancelled')",
            name="state",
        ),
        CheckConstraint(
            "(state = 'closed' AND closed_at IS NOT NULL) OR "
            "(state <> 'closed' AND closed_at IS NULL)",
            name="closed_at",
        ),
        Index(
            "uq_finance_loan_one_active_per_borrower",
            "borrower_identity_id",
            unique=True,
            postgresql_where=text(
                "state IN ('approved','disbursing','active','arrears','defaulted',"
                "'restructured','written_off')"
            ),
        ),
        Index("ix_finance_loan_cbo_state", "cbo_organization_id", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    loan_application_id: Mapped[UUID]
    borrower_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    cbo_organization_id: Mapped[UUID]
    branch_organization_id: Mapped[UUID]
    foundation_organization_id: Mapped[UUID]
    loan_product_policy_id: Mapped[UUID]
    product_policy_version: Mapped[int] = mapped_column(Integer)
    terms_digest: Mapped[str] = mapped_column(String(64))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(24), default="approved", server_default="approved")
    created_audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceLoanGuaranteeOffer(Base):
    """Immutable sandbox invitation to review a future, capped guarantee."""

    __tablename__ = "uvse_finance_loan_guarantee_offer"
    __table_args__ = (
        CheckConstraint("state = 'offered'", name="state"),
        CheckConstraint("maximum_liability_minor > 0", name="liability"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint("disclosure_digest ~ '^[a-f0-9]{64}$'", name="disclosure_digest"),
        CheckConstraint("expires_at = offered_at + interval '168 hours'", name="expiry"),
        ForeignKeyConstraint(
            ["guarantor_membership_id", "guarantor_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_finance_guarantee_offer_membership_identity",
        ),
        ForeignKeyConstraint(
            ["guarantor_membership_id", "guarantor_cbo_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            ondelete="RESTRICT",
            name="fk_finance_guarantee_offer_membership_cbo",
        ),
        ForeignKeyConstraint(
            ["guarantor_cbo_id", "guarantor_branch_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_guarantee_offer_cbo_branch",
        ),
        UniqueConstraint("offer_audit_record_id", name="uq_finance_guarantee_offer_audit"),
        Index(
            "ix_finance_guarantee_offer_target",
            "application_id",
            "guarantor_identity_id",
            "expires_at",
        ),
        Index(
            "ix_finance_guarantee_offer_recipient",
            "guarantor_identity_id",
            "guarantor_membership_id",
            "offered_at",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_loan_application.id", ondelete="RESTRICT")
    )
    guarantor_identity_id: Mapped[UUID]
    guarantor_membership_id: Mapped[UUID]
    guarantor_cbo_id: Mapped[UUID]
    guarantor_branch_id: Mapped[UUID]
    maximum_liability_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    disclosure_version: Mapped[int] = mapped_column(Integer)
    disclosure_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(8), default="offered", server_default="offered")
    offered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    offer_audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class FinanceLoanGuaranteeDecision(Base):
    """Immutable response to one exact sandbox risk disclosure."""

    __tablename__ = "uvse_finance_loan_guarantee_decision"
    __table_args__ = (
        CheckConstraint("state IN ('accepted','declined')", name="state"),
        CheckConstraint("disclosure_digest ~ '^[a-f0-9]{64}$'", name="disclosure_digest"),
        UniqueConstraint("decision_audit_record_id", name="uq_finance_guarantee_decision_audit"),
    )

    offer_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_loan_guarantee_offer.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    guarantor_identity_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    disclosure_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(8))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decision_audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class FinanceLoanGuaranteeWithdrawal(Base):
    """Separate immutable cancellation of a previously accepted disclosure."""

    __tablename__ = "uvse_finance_loan_guarantee_withdrawal"
    __table_args__ = (
        UniqueConstraint(
            "withdrawal_audit_record_id", name="uq_finance_guarantee_withdrawal_audit"
        ),
    )

    offer_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_loan_guarantee_decision.offer_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    guarantor_identity_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    withdrawn_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    withdrawal_audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
