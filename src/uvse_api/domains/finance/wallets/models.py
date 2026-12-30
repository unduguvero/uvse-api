"""Personal and organizational KES wallets with ledger-derived projections."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.domains.finance.wallets.identifiers import new_wallet_account_number
from uvse_api.infrastructure.database.base import Base


class FinanceWallet(Base):
    __tablename__ = "uvse_finance_wallet"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_wallet_organization",
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("purpose IN ('personal','general')", name="purpose"),
        CheckConstraint("state IN ('active','frozen','closed')", name="state"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "account_number ~ '^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$'",
            name="account_number_format",
        ),
        CheckConstraint(
            "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR "
            "(identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('foundation','branch','cbo','group') AND purpose = 'general')",
            name="owner",
        ),
        ForeignKeyConstraint(
            ["identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_finance_wallet_identity",
        ),
        ForeignKeyConstraint(
            ["ledger_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name="fk_finance_wallet_ledger_account",
        ),
        UniqueConstraint("ledger_account_id", name="uq_uvse_finance_wallet_account"),
        UniqueConstraint("id", "identity_id", name="uq_finance_wallet_id_identity"),
        Index("uq_finance_wallet_account_number", "account_number", unique=True),
        Index(
            "uq_finance_wallet_personal_owner",
            "identity_id",
            unique=True,
            postgresql_where="identity_id IS NOT NULL",
        ),
        Index(
            "uq_finance_wallet_organization_owner_purpose",
            "organization_id",
            "purpose",
            unique=True,
            postgresql_where="organization_id IS NOT NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    identity_id: Mapped[UUID | None]
    organization_id: Mapped[UUID | None]
    organization_kind: Mapped[str | None] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(16))
    account_number: Mapped[str] = mapped_column(
        String(19), default=new_wallet_account_number, nullable=False
    )
    ledger_account_id: Mapped[UUID]
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    def is_active_personal_for(self, identity_id: UUID) -> bool:
        return (
            self.identity_id == identity_id
            and self.organization_id is None
            and self.purpose == "personal"
            and self.state == "active"
            and self.currency == "KES"
        )


class FinanceWalletBalance(Base):
    __tablename__ = "uvse_finance_wallet_balance"
    __table_args__ = (
        CheckConstraint("posted_minor >= 0", name="posted"),
        CheckConstraint("held_minor >= 0 AND held_minor <= posted_minor", name="held"),
        CheckConstraint("version > 0", name="version"),
    )

    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT"), primary_key=True
    )
    posted_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    held_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class FinanceWithdrawalDestination(Base):
    """A wallet-scoped verification record with append-only revocation evidence."""

    __tablename__ = "uvse_finance_withdrawal_destination"
    __table_args__ = (
        UniqueConstraint("id", "wallet_id", name="uq_finance_withdrawal_destination_wallet"),
        CheckConstraint("phone_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint(
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= verified_at AND revocation_audit_id IS NOT NULL)",
            name="revocation",
        ),
        Index(
            "uq_finance_active_withdrawal_destination",
            "wallet_id",
            "phone_digest",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    phone_digest: Mapped[str] = mapped_column(String(64))
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.clock_timestamp()
    )
    verification_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
