"""Versioned, auditable Grow program catalogue records."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

_RECURRING_TERMS_CHECK = r"""
CASE
    WHEN recurring_contribution IS NULL THEN true
    WHEN jsonb_typeof(recurring_contribution) = 'object'
         AND recurring_contribution ?& ARRAY['amount_minor','frequency','first_due_at','installments']
         AND recurring_contribution - ARRAY[
             'amount_minor','frequency','first_due_at','installments',
             'purpose','collection_window_seconds','savings_limit_minor'
         ] = '{}'::jsonb
         AND jsonb_typeof(recurring_contribution -> 'amount_minor') = 'string'
         AND recurring_contribution ->> 'amount_minor' ~ '^[1-9][0-9]{0,18}$'
         AND jsonb_typeof(recurring_contribution -> 'installments') = 'number'
         AND recurring_contribution ->> 'installments' ~ '^[1-9][0-9]{0,9}$'
         AND recurring_contribution ->> 'frequency' IN ('weekly','monthly')
         AND jsonb_typeof(recurring_contribution -> 'first_due_at') = 'string'
         AND recurring_contribution ->> 'first_due_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?\+00:00$'
    THEN
         (recurring_contribution ->> 'installments')::numeric <= 2147483647
         AND (recurring_contribution ->> 'amount_minor')::numeric *
             (recurring_contribution ->> 'installments')::numeric <= 9223372036854775807
         AND (recurring_contribution ->> 'first_due_at')::timestamptz >= enrollment_opens_at
         AND CASE
             WHEN NOT recurring_contribution ?| ARRAY['purpose','collection_window_seconds','savings_limit_minor']
             THEN true
             WHEN recurring_contribution ?& ARRAY['purpose','collection_window_seconds','savings_limit_minor']
                  AND recurring_contribution ->> 'purpose' = 'program_savings'
                  AND jsonb_typeof(recurring_contribution -> 'collection_window_seconds') = 'number'
                  AND recurring_contribution ->> 'collection_window_seconds' ~ '^[1-9][0-9]{0,6}$'
                  AND jsonb_typeof(recurring_contribution -> 'savings_limit_minor') = 'string'
                  AND recurring_contribution ->> 'savings_limit_minor' ~ '^[1-9][0-9]{0,18}$'
             THEN (recurring_contribution ->> 'collection_window_seconds')::integer <=
                      CASE WHEN recurring_contribution ->> 'frequency' = 'weekly' THEN 604800 ELSE 2419200 END
                  AND (recurring_contribution ->> 'savings_limit_minor')::numeric BETWEEN
                      (recurring_contribution ->> 'amount_minor')::numeric *
                      (recurring_contribution ->> 'installments')::numeric AND 9223372036854775807
             ELSE false
         END
    ELSE false
END
"""


class FinanceGrowProgram(Base):
    """Stable catalogue identity owned by one Foundation or Branch."""

    __tablename__ = "uvse_finance_grow_program"
    __table_args__ = (
        CheckConstraint(
            "publisher_organization_kind IN ('foundation','branch')", name="publisher_kind"
        ),
        ForeignKeyConstraint(
            ["publisher_organization_id", "publisher_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_grow_program_publisher",
        ),
        ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_creator",
        ),
        UniqueConstraint(
            "id",
            "publisher_organization_id",
            "publisher_organization_kind",
            name="uq_finance_grow_program_publisher_scope",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    publisher_organization_id: Mapped[UUID]
    publisher_organization_kind: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceGrowProgramVersion(Base):
    """Immutable published content; a new version carries subsequent changes."""

    __tablename__ = "uvse_finance_grow_program_version"
    __table_args__ = (
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("state IN ('draft','published')", name="state"),
        CheckConstraint("capacity IS NULL OR capacity > 0", name="capacity"),
        CheckConstraint("budget_minor IS NULL OR budget_minor >= 0", name="budget"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(_RECURRING_TERMS_CHECK, name="recurring_terms"),
        CheckConstraint(
            "eligibility_rules IS NULL OR ("
            "jsonb_typeof(eligibility_rules) = 'object' AND "
            "eligibility_rules ? 'eligible_organization_ids' AND "
            "eligibility_rules - 'eligible_organization_ids' = '{}'::jsonb AND "
            "jsonb_typeof(eligibility_rules -> 'eligible_organization_ids') = 'array'"
            ")",
            name="eligibility_rules_shape",
        ),
        CheckConstraint(
            "enrollment_mode IN ('open','invitation','approval')", name="enrollment_mode"
        ),
        CheckConstraint("enrollment_opens_at < enrollment_closes_at", name="enrollment_window"),
        CheckConstraint(
            "(state = 'draft' AND published_by IS NULL AND published_at IS NULL AND published_audit_id IS NULL) OR "
            "(state = 'published' AND published_by IS NOT NULL AND published_at IS NOT NULL AND published_audit_id IS NOT NULL)",
            name="publication",
        ),
        ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_grow_program.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_version_program",
        ),
        ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_version_creator",
        ),
        ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_version_created_audit",
        ),
        ForeignKeyConstraint(
            ["published_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_version_publisher",
        ),
        ForeignKeyConstraint(
            ["published_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_grow_program_version_published_audit",
        ),
        UniqueConstraint("program_id", "version", name="uq_finance_grow_program_version"),
        UniqueConstraint("id", "program_id", name="uq_finance_grow_program_version_id_program"),
        Index(
            "uq_finance_grow_program_draft_version",
            "program_id",
            unique=True,
            postgresql_where="state = 'draft'",
        ),
        Index("ix_finance_grow_program_version_public", "state", "program_id", "version"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    version: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(160))
    objective: Mapped[str] = mapped_column(String(2000))
    sponsor: Mapped[str] = mapped_column(String(160))
    eligibility: Mapped[str] = mapped_column(String(2000))
    eligibility_rules: Mapped[dict[str, list[str]] | None] = mapped_column(JSONB(none_as_null=True))
    capacity: Mapped[int | None] = mapped_column(Integer)
    enrollment_mode: Mapped[str] = mapped_column(String(16))
    enrollment_opens_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    enrollment_closes_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    schedule: Mapped[str] = mapped_column(String(1000))
    budget_minor: Mapped[int | None] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    benefits: Mapped[str] = mapped_column(String(2000))
    terms: Mapped[str] = mapped_column(String(4000))
    recurring_contribution: Mapped[dict[str, str | int] | None] = mapped_column(
        JSONB(none_as_null=True)
    )
    state: Mapped[str] = mapped_column(String(16), default="draft", server_default="draft")
    created_by: Mapped[UUID]
    created_audit_id: Mapped[UUID]
    published_by: Mapped[UUID | None]
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    published_audit_id: Mapped[UUID | None]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceGrowProgramEnrollment(Base):
    """One member's version-bound request, invitation or enrollment record."""

    __tablename__ = "uvse_finance_grow_program_enrollment"
    __table_args__ = (
        CheckConstraint("state IN ('requested','invited','enrolled','declined')", name="state"),
        CheckConstraint("state_revision > 0", name="state_revision"),
        CheckConstraint(
            "((invited_by IS NULL AND invited_at IS NULL) OR "
            "(invited_by IS NOT NULL AND invited_at IS NOT NULL)) AND "
            "(state <> 'invited' OR invited_by IS NOT NULL)",
            name="invitation",
        ),
        CheckConstraint(
            "(state = 'enrolled' AND enrolled_at IS NOT NULL) OR "
            "(state <> 'enrolled' AND enrolled_at IS NULL)",
            name="enrolled_time",
        ),
        CheckConstraint(
            "(state = 'declined' AND decided_by IS NOT NULL AND decided_at IS NOT NULL) OR "
            "(state = 'enrolled' AND ((decided_by IS NULL AND decided_at IS NULL) OR "
            "(decided_by IS NOT NULL AND decided_at IS NOT NULL))) OR "
            "(state IN ('requested','invited') AND decided_by IS NULL AND decided_at IS NULL)",
            name="decision",
        ),
        ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_grow_program.id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_program",
        ),
        ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_version_program",
        ),
        ForeignKeyConstraint(
            ["identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_identity",
        ),
        ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_membership",
        ),
        ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_creator",
        ),
        ForeignKeyConstraint(
            ["invited_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_inviter",
        ),
        ForeignKeyConstraint(
            ["decided_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_enrollment_decider",
        ),
        UniqueConstraint(
            "program_id", "identity_id", name="uq_finance_grow_program_enrollment_member"
        ),
        UniqueConstraint(
            "id",
            "program_id",
            "version_id",
            "identity_id",
            "membership_id",
            name="uq_finance_grow_enrollment_terms_scope",
        ),
        Index("ix_finance_grow_program_enrollment_queue", "program_id", "state", "created_at"),
        Index("ix_finance_grow_program_enrollment_member", "identity_id", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    state_revision: Mapped[int] = mapped_column(Integer)
    identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    state: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[UUID]
    invited_by: Mapped[UUID | None]
    invited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[UUID | None]
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class FinanceGrowProgramProposal(Base):
    """Immutable Group/CBO proposal reviewed by its ancestor catalogue publisher."""

    __tablename__ = "uvse_finance_grow_program_proposal"
    __table_args__ = (
        CheckConstraint("proposer_organization_kind IN ('cbo','group')", name="proposer_kind"),
        CheckConstraint(
            "publisher_organization_kind IN ('foundation','branch')", name="publisher_kind"
        ),
        CheckConstraint("capacity IS NULL OR capacity > 0", name="capacity"),
        CheckConstraint("budget_minor IS NULL OR budget_minor >= 0", name="budget"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(_RECURRING_TERMS_CHECK, name="recurring_terms"),
        CheckConstraint(
            "eligibility_rules IS NULL OR ("
            "jsonb_typeof(eligibility_rules) = 'object' AND "
            "eligibility_rules ? 'eligible_organization_ids' AND "
            "eligibility_rules - 'eligible_organization_ids' = '{}'::jsonb AND "
            "jsonb_typeof(eligibility_rules -> 'eligible_organization_ids') = 'array'"
            ")",
            name="eligibility_rules_shape",
        ),
        CheckConstraint(
            "enrollment_mode IN ('open','invitation','approval')", name="enrollment_mode"
        ),
        CheckConstraint("enrollment_opens_at < enrollment_closes_at", name="enrollment_window"),
        CheckConstraint("state IN ('submitted','published','declined')", name="state"),
        CheckConstraint("state_revision > 0", name="state_revision"),
        CheckConstraint(
            "(state = 'submitted' AND reviewed_by IS NULL AND reviewed_at IS NULL "
            "AND decision_audit_id IS NULL AND published_program_id IS NULL "
            "AND decline_reason IS NULL) OR "
            "(state = 'published' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND decision_audit_id IS NOT NULL AND published_program_id IS NOT NULL "
            "AND decline_reason IS NULL) OR "
            "(state = 'declined' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND decision_audit_id IS NOT NULL AND published_program_id IS NULL "
            "AND decline_reason IS NOT NULL)",
            name="review_state",
        ),
        CheckConstraint(
            "decline_reason IS NULL OR length(trim(decline_reason)) BETWEEN 10 AND 500",
            name="decline_reason",
        ),
        ForeignKeyConstraint(
            ["proposer_organization_id", "proposer_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_proposer_organization",
        ),
        ForeignKeyConstraint(
            ["publisher_organization_id", "publisher_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_publisher_organization",
        ),
        ForeignKeyConstraint(
            ["membership_id", "proposer_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_membership_identity",
        ),
        ForeignKeyConstraint(
            ["proposer_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_proposer_identity",
        ),
        ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_created_audit",
        ),
        ForeignKeyConstraint(
            ["reviewed_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_reviewer",
        ),
        ForeignKeyConstraint(
            ["decision_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_decision_audit",
        ),
        ForeignKeyConstraint(
            ["published_program_id"],
            ["uvse_finance_grow_program.id"],
            ondelete="RESTRICT",
            name="fk_grow_proposal_published_program",
        ),
        Index(
            "ix_finance_grow_program_proposal_review",
            "publisher_organization_id",
            "state",
            "created_at",
        ),
        Index(
            "ix_finance_grow_program_proposal_member",
            "membership_id",
            "created_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    proposer_organization_id: Mapped[UUID]
    proposer_organization_kind: Mapped[str] = mapped_column(String(16))
    publisher_organization_id: Mapped[UUID]
    publisher_organization_kind: Mapped[str] = mapped_column(String(16))
    proposer_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    title: Mapped[str] = mapped_column(String(160))
    objective: Mapped[str] = mapped_column(String(2000))
    sponsor: Mapped[str] = mapped_column(String(160))
    eligibility: Mapped[str] = mapped_column(String(2000))
    eligibility_rules: Mapped[dict[str, list[str]] | None] = mapped_column(JSONB(none_as_null=True))
    capacity: Mapped[int | None] = mapped_column(Integer)
    enrollment_mode: Mapped[str] = mapped_column(String(16))
    enrollment_opens_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    enrollment_closes_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    schedule: Mapped[str] = mapped_column(String(1000))
    budget_minor: Mapped[int | None] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    benefits: Mapped[str] = mapped_column(String(2000))
    terms: Mapped[str] = mapped_column(String(4000))
    recurring_contribution: Mapped[dict[str, str | int] | None] = mapped_column(
        JSONB(none_as_null=True)
    )
    state: Mapped[str] = mapped_column(String(16), default="submitted", server_default="submitted")
    state_revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    created_audit_id: Mapped[UUID]
    reviewed_by: Mapped[UUID | None]
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_audit_id: Mapped[UUID | None]
    published_program_id: Mapped[UUID | None]
    decline_reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceGrowProgramTermsAcceptance(Base):
    """Member consent to the exact immutable terms attached to an enrollment."""

    __tablename__ = "uvse_finance_grow_program_terms_acceptance"
    __table_args__ = (
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        UniqueConstraint("enrollment_id", name="uq_finance_grow_terms_enrollment"),
        ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "identity_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            ondelete="RESTRICT",
            name="fk_grow_terms_enrollment_scope",
        ),
        ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_grow_terms_created_audit",
        ),
        Index("ix_finance_grow_terms_acceptance_member", "identity_id", "accepted_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    enrollment_id: Mapped[UUID]
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    terms_sha256: Mapped[str] = mapped_column(String(64))
    created_audit_id: Mapped[UUID]
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
