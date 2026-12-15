"""Program, cycle, participant and escrow command records owned by Finance."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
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


class ContributionProgram(Base):
    __tablename__ = "uvse_finance_contribution_program"
    __table_args__ = (
        CheckConstraint("owner_type IN ('member','organization')", name="owner_type"),
        CheckConstraint(
            "(owner_type = 'member' AND owner_identity_id IS NOT NULL AND owner_organization_id IS NULL) OR "
            "(owner_type = 'organization' AND owner_identity_id IS NULL AND owner_organization_id IS NOT NULL)",
            name="owner",
        ),
        CheckConstraint(
            "program_type IN ('personal_goal','organization_goal','welfare','merry_go_round')",
            name="program_type",
        ),
        CheckConstraint(
            "funding_mode IN ('fixed_total','matched_per_participant','rotation')",
            name="funding_mode",
        ),
        CheckConstraint(
            "state IN ('proposed','pending_admin_approval','approved','active','paused','completed','cancelled','declined')",
            name="state",
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(
            "recurrence IS NULL OR recurrence IN ('weekly','monthly')", name="recurrence"
        ),
        CheckConstraint(
            "proposed_target_minor IS NULL OR proposed_target_minor > 0", name="proposed_target"
        ),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "(state = 'declined' AND declined_by IS NOT NULL AND declined_at IS NOT NULL AND decline_reason IS NOT NULL) OR "
            "(state <> 'declined' AND declined_by IS NULL AND declined_at IS NULL AND decline_reason IS NULL)",
            name="declined_review",
        ),
        CheckConstraint(
            "decline_reason IS NULL OR length(trim(decline_reason)) BETWEEN 10 AND 500",
            name="decline_reason",
        ),
        CheckConstraint("declined_at IS NULL OR declined_at >= created_at", name="declined_time"),
        CheckConstraint(
            "(beneficiary_type = 'member' AND beneficiary_identity_id IS NOT NULL AND beneficiary_organization_id IS NULL) OR "
            "(beneficiary_type = 'organization' AND beneficiary_identity_id IS NULL AND beneficiary_organization_id IS NOT NULL)",
            name="beneficiary",
        ),
        ForeignKeyConstraint(
            ["owner_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["scope_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["beneficiary_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        Index("ix_uvse_contribution_program_scope_state", "scope_organization_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_type: Mapped[str] = mapped_column(String(16))
    owner_identity_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    owner_organization_id: Mapped[UUID | None]
    scope_organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    initiator_identity_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    program_type: Mapped[str] = mapped_column(String(24))
    funding_mode: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(String(2000), default="", server_default="")
    category: Mapped[str] = mapped_column(String(48), default="general", server_default="general")
    beneficiary_type: Mapped[str] = mapped_column(String(16))
    beneficiary_identity_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    beneficiary_organization_id: Mapped[UUID | None]
    recurrence: Mapped[str | None] = mapped_column(String(16))
    proposed_target_minor: Mapped[int | None] = mapped_column(BigInteger)
    proposed_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(32), default="proposed", server_default="proposed")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    approved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    declined_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    declined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decline_reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ContributionCycle(Base):
    __tablename__ = "uvse_finance_contribution_cycle"
    __table_args__ = (
        CheckConstraint("cycle_number > 0", name="cycle_number"),
        CheckConstraint("target_minor > 0", name="target"),
        CheckConstraint(
            "collected_minor >= 0 AND collected_minor <= target_minor", name="collected"
        ),
        CheckConstraint(
            "state IN ('enrolling','scheduled','active','extension_requested','completion_requested','end_requested','release_pending','completed','refund_pending','cancelled','expired')",
            name="state",
        ),
        UniqueConstraint(
            "program_id", "cycle_number", name="uq_uvse_finance_contribution_cycle_number"
        ),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["escrow_account_id"], ["uvse_finance_contribution_escrow.id"], ondelete="RESTRICT"
        ),
        Index("ix_uvse_contribution_cycle_due", "state", "due_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    cycle_number: Mapped[int]
    program_version: Mapped[int]
    target_minor: Mapped[int] = mapped_column(BigInteger)
    collected_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(24), default="enrolling", server_default="enrolling")
    escrow_account_id: Mapped[UUID | None]
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionCycleParticipation(Base):
    """Immutable per-cycle assignment snapshot with a cycle-scoped opt-out."""

    __tablename__ = "uvse_finance_contribution_cycle_participation"
    __table_args__ = (
        UniqueConstraint("cycle_id", "participation_id", name="uq_cycle_participation_member"),
        CheckConstraint("assigned_minor > 0", name="assigned"),
        CheckConstraint("state IN ('enrolled','opted_out')", name="state"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "num_nonnulls(mgr_admitted_at, mgr_admission_audit_id, mgr_admission_membership_id) IN (0, 3)",
            name="mgr_admission",
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        Index("ix_contribution_cycle_participation_state", "cycle_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID]
    participation_id: Mapped[UUID]
    assigned_minor: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16), default="enrolled", server_default="enrolled")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    mgr_admitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mgr_admission_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
    )
    mgr_admission_membership_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT"),
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionCycleReminder(Base):
    """Durable deadline-stage delivery for one enrolled cycle member."""

    __tablename__ = "uvse_finance_contribution_cycle_reminder"
    __table_args__ = (
        CheckConstraint("lead_time_seconds IN (259200,86400,21600,3600)", name="lead_time"),
        CheckConstraint("state IN ('pending','completed','skipped')", name="state"),
        CheckConstraint(
            "(state = 'pending' AND completed_at IS NULL) OR "
            "(state IN ('completed','skipped') AND completed_at IS NOT NULL)",
            name="completion",
        ),
        ForeignKeyConstraint(
            ["cycle_participation_id"],
            ["uvse_finance_contribution_cycle_participation.id"],
            ondelete="RESTRICT",
            name="fk_cycle_reminder_participation",
        ),
        UniqueConstraint(
            "cycle_participation_id",
            "due_at_snapshot",
            "lead_time_seconds",
            name="uq_cycle_reminder_stage",
        ),
        Index(
            "ix_uvse_finance_contribution_cycle_reminder_due",
            "state",
            "scheduled_at",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_participation_id: Mapped[UUID] = mapped_column()
    due_at_snapshot: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lead_time_seconds: Mapped[int] = mapped_column(Integer)
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionExtensionRequest(Base):
    """Auditable request to move a contribution cycle deadline."""

    __tablename__ = "uvse_finance_contribution_extension_request"
    __table_args__ = (
        CheckConstraint("state IN ('pending','approved','declined')", name="state"),
        CheckConstraint("length(trim(reason)) BETWEEN 10 AND 500", name="reason"),
        CheckConstraint("version > 0", name="version"),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["requester_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["reviewed_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["decision_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        Index(
            "uq_uvse_contribution_extension_pending_cycle",
            "cycle_id",
            unique=True,
            postgresql_where="state = 'pending'",
        ),
        Index("ix_uvse_contribution_extension_cycle_created", "cycle_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID]
    requester_identity_id: Mapped[UUID]
    previous_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    requested_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reason: Mapped[str] = mapped_column(String(500))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    reviewed_by: Mapped[UUID | None]
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_audit_id: Mapped[UUID]
    decision_audit_id: Mapped[UUID | None]
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionCloseoutRequest(Base):
    """Auditable initiator request to complete or end a contribution cycle."""

    __tablename__ = "uvse_finance_contribution_closeout_request"
    __table_args__ = (
        CheckConstraint("request_type IN ('completion','end')", name="request_type"),
        CheckConstraint("state IN ('pending','approved','declined')", name="state"),
        CheckConstraint("length(trim(reason)) BETWEEN 10 AND 500", name="reason"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "(state = 'pending' AND reviewed_by IS NULL AND reviewed_at IS NULL AND decision_audit_id IS NULL) OR "
            "(state IN ('approved','declined') AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="review",
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["requester_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["reviewed_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["decision_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        Index(
            "uq_uvse_contribution_closeout_pending_cycle",
            "cycle_id",
            unique=True,
            postgresql_where="state = 'pending'",
        ),
        Index("ix_uvse_contribution_closeout_cycle_created", "cycle_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID]
    requester_identity_id: Mapped[UUID]
    requester_person_key: Mapped[UUID]
    request_type: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(500))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    reviewed_by: Mapped[UUID | None]
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_audit_id: Mapped[UUID]
    decision_audit_id: Mapped[UUID | None]
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionEscrowAccount(Base):
    """Restricted liability account; no wallet means ordinary transfer routes cannot spend it."""

    __tablename__ = "uvse_finance_contribution_escrow"
    __table_args__ = (
        CheckConstraint("state IN ('active','frozen','closed')", name="state"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["ledger_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["goal_program_id"],
            ["uvse_finance_contribution_program.id"],
            name="fk_uvse_contribution_escrow_goal",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_uvse_contribution_escrow_branch_pool",
            "branch_organization_id",
            unique=True,
            postgresql_where="goal_program_id IS NULL",
        ),
        UniqueConstraint("goal_program_id", name="uq_uvse_contribution_escrow_goal"),
        UniqueConstraint("ledger_account_id", name="uq_uvse_contribution_escrow_ledger"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    ledger_account_id: Mapped[UUID]
    goal_program_id: Mapped[UUID | None]
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionParticipation(Base):
    __tablename__ = "uvse_finance_contribution_participation"
    __table_args__ = (
        CheckConstraint("target_type IN ('member','organization')", name="target_type"),
        CheckConstraint(
            "(target_type = 'member' AND identity_id IS NOT NULL AND organization_id IS NULL) OR "
            "(target_type = 'organization' AND identity_id IS NULL AND organization_id IS NOT NULL)",
            name="target",
        ),
        CheckConstraint(
            "state IN ('suggested','invited','accepted','requested','approved','declined','removed')",
            name="state",
        ),
        CheckConstraint("assigned_minor IS NULL OR assigned_minor > 0", name="assigned"),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        Index(
            "uq_uvse_contribution_participant_member",
            "program_id",
            "identity_id",
            unique=True,
            postgresql_where="target_type = 'member'",
        ),
        Index(
            "uq_uvse_contribution_participant_org",
            "program_id",
            "organization_id",
            unique=True,
            postgresql_where="target_type = 'organization'",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    target_type: Mapped[str] = mapped_column(String(16))
    identity_id: Mapped[UUID | None]
    organization_id: Mapped[UUID | None]
    state: Mapped[str] = mapped_column(String(16), default="requested", server_default="requested")
    assigned_minor: Mapped[int | None] = mapped_column(BigInteger)
    approved_by: Mapped[UUID | None]
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionPaymentCommand(Base):
    """Idempotent Client payment intent posted directly to the restricted escrow ledger."""

    __tablename__ = "uvse_finance_contribution_payment_command"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(
            "(funding_basis IN ('owner_wallet','overdue_wallet_recovery','overdue_cbo_guarantee') AND "
            "source_wallet_id IS NOT NULL AND source_savings_account_id IS NULL) OR "
            "(funding_basis = 'overdue_savings_recovery' AND "
            "source_wallet_id IS NULL AND source_savings_account_id IS NOT NULL)",
            name="funding_basis",
        ),
        CheckConstraint("state IN ('pending','posted','cancelled')", name="state"),
        CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'posted' AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["payer_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["source_savings_account_id"], ["uvse_finance_savings_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        UniqueConstraint(
            "payer_identity_id", "idempotency_key", name="uq_uvse_contribution_payment_idempotency"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID]
    participation_id: Mapped[UUID]
    payer_identity_id: Mapped[UUID]
    source_wallet_id: Mapped[UUID | None]
    source_savings_account_id: Mapped[UUID | None]
    idempotency_key: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    funding_basis: Mapped[str] = mapped_column(
        String(32), default="owner_wallet", server_default="owner_wallet"
    )
    journal_batch_id: Mapped[UUID | None]
    audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionPaymentAllocation(Base):
    __tablename__ = "uvse_finance_contribution_payment_allocation"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("refunded_minor >= 0 AND refunded_minor <= amount_minor", name="refunded"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint(
            "(source_wallet_id IS NULL) <> (source_savings_account_id IS NULL)", name="source"
        ),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["payer_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["source_savings_account_id"], ["uvse_finance_savings_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["escrow_account_id"], ["uvse_finance_contribution_escrow.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["payment_command_id"],
            ["uvse_finance_contribution_payment_command.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        UniqueConstraint("payment_command_id", name="uq_uvse_contribution_payment_command"),
        Index(
            "ix_contrib_alloc_payer_cycle",
            "payer_identity_id",
            "cycle_id",
            postgresql_where=text("source_wallet_id IS NOT NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    cycle_id: Mapped[UUID]
    participation_id: Mapped[UUID]
    payer_identity_id: Mapped[UUID]
    source_wallet_id: Mapped[UUID | None]
    source_savings_account_id: Mapped[UUID | None]
    escrow_account_id: Mapped[UUID]
    payment_command_id: Mapped[UUID]
    journal_batch_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    refunded_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class MerryGoRoundObligationAllocation(Base):
    """Immutable ledger split posted only after one MGR obligation is fully funded."""

    __tablename__ = "uvse_finance_merry_go_round_obligation_allocation"
    __table_args__ = (
        CheckConstraint("amount_minor >= 3", name="amount_minimum"),
        CheckConstraint(
            "share_capital_minor > 0 AND cbo_savings_minor > 0 AND cycle_pot_minor > 0",
            name="split_positive",
        ),
        CheckConstraint(
            "share_capital_minor = amount_minor / 2 + CASE WHEN amount_minor % 4 = 1 THEN 1 ELSE 0 END",
            name="share_capital_split",
        ),
        CheckConstraint(
            "cbo_savings_minor = amount_minor / 4 + CASE WHEN amount_minor % 4 = 3 THEN 1 ELSE 0 END",
            name="cbo_savings_split",
        ),
        CheckConstraint(
            "cycle_pot_minor = amount_minor / 4 + CASE WHEN amount_minor % 4 >= 2 THEN 1 ELSE 0 END",
            name="cycle_pot_split",
        ),
        CheckConstraint(
            "amount_minor = share_capital_minor + cbo_savings_minor + cycle_pot_minor",
            name="split_conservation",
        ),
        CheckConstraint(
            "share_capital_account_id <> cbo_savings_account_id AND "
            "share_capital_account_id <> cycle_pot_account_id AND "
            "cbo_savings_account_id <> cycle_pot_account_id",
            name="distinct_accounts",
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["member_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["branch_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["escrow_account_id"], ["uvse_finance_contribution_escrow.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["share_capital_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cbo_savings_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cycle_pot_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        UniqueConstraint(
            "cycle_id",
            "participation_id",
            name="uq_uvse_mgr_obligation_allocation_cycle_participation",
        ),
        Index("ix_uvse_mgr_obligation_allocation_cycle", "cycle_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    cycle_id: Mapped[UUID]
    participation_id: Mapped[UUID]
    member_identity_id: Mapped[UUID]
    branch_organization_id: Mapped[UUID]
    cbo_organization_id: Mapped[UUID]
    escrow_account_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    share_capital_minor: Mapped[int] = mapped_column(BigInteger)
    cbo_savings_minor: Mapped[int] = mapped_column(BigInteger)
    cycle_pot_minor: Mapped[int] = mapped_column(BigInteger)
    share_capital_account_id: Mapped[UUID]
    cbo_savings_account_id: Mapped[UUID]
    cycle_pot_account_id: Mapped[UUID]
    journal_batch_id: Mapped[UUID]
    audit_record_id: Mapped[UUID]
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionPayout(Base):
    __tablename__ = "uvse_finance_contribution_payout"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint(
            "state IN ('pending_approval','approved','posted','rejected','held_for_review')",
            name="state",
        ),
        CheckConstraint(
            "(beneficiary_identity_id IS NOT NULL AND beneficiary_organization_id IS NULL) OR "
            "(beneficiary_identity_id IS NULL AND beneficiary_organization_id IS NOT NULL)",
            name="beneficiary",
        ),
        CheckConstraint(
            "branch_approved_by IS NULL OR owner_approved_by IS NULL OR branch_approved_by <> owner_approved_by",
            name="distinct_approvers",
        ),
        CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'posted' AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        CheckConstraint(
            "destination_wallet_id IS NOT NULL OR state = 'held_for_review' OR "
            "(state = 'rejected' AND recovery_hold_audit_id IS NOT NULL)",
            name="destination_wallet_hold",
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["beneficiary_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["beneficiary_organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        UniqueConstraint("cycle_id", name="uq_uvse_contribution_payout_cycle"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID]
    beneficiary_identity_id: Mapped[UUID | None]
    beneficiary_organization_id: Mapped[UUID | None]
    destination_wallet_id: Mapped[UUID | None]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(
        String(24), default="pending_approval", server_default="pending_approval"
    )
    branch_approved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    owner_approved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    recovery_hold_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    journal_batch_id: Mapped[UUID | None]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContributionRefund(Base):
    __tablename__ = "uvse_finance_contribution_refund"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint(
            "(destination_wallet_id IS NULL) <> (destination_savings_account_id IS NULL)",
            name="destination",
        ),
        CheckConstraint(
            "state IN ('pending_approval','approved','posted','rejected')", name="state"
        ),
        CheckConstraint(
            "branch_approved_by IS NULL OR owner_approved_by IS NULL OR branch_approved_by <> owner_approved_by",
            name="distinct_approvers",
        ),
        CheckConstraint(
            "(state = 'posted' AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'posted' AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        ForeignKeyConstraint(
            ["payment_allocation_id"],
            ["uvse_finance_contribution_payment_allocation.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["destination_savings_account_id"],
            ["uvse_finance_savings_account.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["branch_approval_assignment_id", "branch_approved_by"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            ondelete="RESTRICT",
            name="fk_uvse_contribution_refund_branch_authority",
        ),
        ForeignKeyConstraint(
            ["owner_approval_assignment_id", "owner_approved_by"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            ondelete="RESTRICT",
            name="fk_uvse_contribution_refund_owner_authority",
        ),
        UniqueConstraint("payment_allocation_id", name="uq_uvse_contribution_refund_allocation"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    payment_allocation_id: Mapped[UUID]
    destination_wallet_id: Mapped[UUID | None]
    destination_savings_account_id: Mapped[UUID | None]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(
        String(24), default="pending_approval", server_default="pending_approval"
    )
    branch_approved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    owner_approved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    branch_approval_assignment_id: Mapped[UUID | None]
    owner_approval_assignment_id: Mapped[UUID | None]
    branch_approval_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id",
            ondelete="RESTRICT",
            name="fk_uvse_contribution_refund_branch_audit",
        )
    )
    owner_approval_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id",
            ondelete="RESTRICT",
            name="fk_uvse_contribution_refund_owner_audit",
        )
    )
    journal_batch_id: Mapped[UUID | None]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContributionGoalWithdrawalQuota(Base):
    """Locked member/year counter for successful personal-goal withdrawals."""

    __tablename__ = "uvse_finance_goal_withdrawal_quota"
    __table_args__ = (
        CheckConstraint("calendar_year BETWEEN 1900 AND 9999", name="calendar_year"),
        CheckConstraint("withdrawal_count >= 0", name="withdrawal_count"),
        ForeignKeyConstraint(["member_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
    )

    member_identity_id: Mapped[UUID] = mapped_column(primary_key=True)
    calendar_year: Mapped[int] = mapped_column(Integer, primary_key=True)
    withdrawal_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ContributionGoalException(Base):
    """An exact owner request with one durable independent Branch decision."""

    __tablename__ = "uvse_finance_goal_exception"
    __table_args__ = (
        CheckConstraint("kind IN ('withdrawal','close')", name="kind"),
        CheckConstraint("state IN ('pending','approved','declined')", name="state"),
        CheckConstraint("cycle_version > 0 AND program_version > 0", name="version"),
        CheckConstraint(
            "amount_minor > 0 AND amount_minor <= original_balance_minor", name="amount"
        ),
        CheckConstraint(
            "(kind = 'close' AND amount_minor = original_balance_minor) OR "
            "(kind = 'withdrawal' AND amount_minor < original_balance_minor)",
            name="close_amount",
        ),
        CheckConstraint("calendar_year BETWEEN 1900 AND 9999", name="calendar_year"),
        CheckConstraint("length(trim(timezone_name)) BETWEEN 1 AND 64", name="timezone"),
        CheckConstraint("length(trim(reason)) BETWEEN 1 AND 300", name="reason"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decided_by IS NULL AND "
            "assignment_id IS NULL AND decision_audit_id IS NULL) OR "
            "(state IN ('approved','declined') AND decided_at IS NOT NULL AND "
            "decided_by IS NOT NULL AND assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="decision",
        ),
        CheckConstraint("decided_at IS NULL OR decided_at >= requested_at", name="decision_time"),
        CheckConstraint(
            "decided_by IS NULL OR decided_by <> member_identity_id", name="independent"
        ),
        ForeignKeyConstraint(
            ["membership_id", "member_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_exception_member",
        ),
        ForeignKeyConstraint(
            ["member_identity_id", "calendar_year"],
            [
                "uvse_finance_goal_withdrawal_quota.member_identity_id",
                "uvse_finance_goal_withdrawal_quota.calendar_year",
            ],
            ondelete="RESTRICT",
            name="fk_goal_exception_quota",
        ),
        Index("ix_goal_exception_branch_state", "branch_id", "state", "requested_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    member_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    member_scope_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    escrow_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_escrow.id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    program_version: Mapped[int] = mapped_column(Integer)
    cycle_version: Mapped[int] = mapped_column(Integer)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    original_balance_minor: Mapped[int] = mapped_column(BigInteger)
    calendar_year: Mapped[int] = mapped_column(Integer)
    timezone_name: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(300))
    terms_digest: Mapped[str] = mapped_column(String(64))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    decided_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class ContributionGoalWithdrawal(Base):
    """Immutable ledger record for one successfully posted personal-goal withdrawal."""

    __tablename__ = "uvse_finance_goal_withdrawal"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("calendar_year BETWEEN 1900 AND 9999", name="calendar_year"),
        CheckConstraint("length(trim(timezone_name)) BETWEEN 1 AND 64", name="timezone"),
        CheckConstraint("currency = 'KES'", name="currency"),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["member_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["member_identity_id", "calendar_year"],
            [
                "uvse_finance_goal_withdrawal_quota.member_identity_id",
                "uvse_finance_goal_withdrawal_quota.calendar_year",
            ],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        UniqueConstraint(
            "member_identity_id",
            "idempotency_key",
            name="uq_uvse_goal_withdrawal_member_idempotency",
        ),
        UniqueConstraint("exception_id", name="uq_goal_withdrawal_exception"),
        Index("ix_uvse_goal_withdrawal_cycle_created", "cycle_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    cycle_id: Mapped[UUID]
    member_identity_id: Mapped[UUID]
    destination_wallet_id: Mapped[UUID]
    calendar_year: Mapped[int] = mapped_column(Integer)
    timezone_name: Mapped[str] = mapped_column(String(64))
    idempotency_key: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    journal_batch_id: Mapped[UUID]
    audit_record_id: Mapped[UUID]
    exception_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_goal_exception.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
