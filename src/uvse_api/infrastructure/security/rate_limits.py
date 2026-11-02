"""Persisted fixed-window budgets with keyed, domain-separated subject identifiers."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from math import ceil

from sqlalchemy import CheckConstraint, DateTime, String, func, select, text
from sqlalchemy.orm import Mapped, Session, mapped_column

from uvse_api.infrastructure.database.base import Base
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.security.proofs import ProofProtector


class RateLimitBucket(Base):
    __tablename__ = "uvse_rate_limit_bucket"
    __table_args__ = (
        CheckConstraint("key_digest ~ '^[0-9a-f]{64}$'", name="key_digest"),
        CheckConstraint("attempts >= 0", name="attempts"),
    )
    key_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempts: Mapped[int]
    reset_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


@dataclass(frozen=True, slots=True)
class Budget:
    allowed: bool
    retry_after_seconds: int


def consume_budget(
    session: Session,
    protector: ProofProtector,
    *,
    operation: str,
    subject: str,
    limit: int,
    window_seconds: int,
) -> Budget:
    require_transaction(session)
    if not operation or not 1 <= limit <= 1000 or not 1 <= window_seconds <= 86400:
        raise ValueError("Invalid rate limit policy")
    digest = protector.digest(subject, context=f"rate-limit:{operation}")
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"uvse.rate:{digest}"},
    )
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    row = session.get(RateLimitBucket, digest, populate_existing=True)
    if row is None:
        row = RateLimitBucket(
            key_digest=digest, attempts=0, reset_at=clock + timedelta(seconds=window_seconds)
        )
        session.add(row)
    elif row.reset_at <= clock:
        row.attempts = 0
        row.reset_at = clock + timedelta(seconds=window_seconds)
    if row.attempts >= limit:
        return Budget(False, max(1, ceil((row.reset_at - clock).total_seconds())))
    row.attempts += 1
    session.flush()
    return Budget(True, 0)


def prune_expired_budgets(session: Session, *, limit: int = 1000) -> int:
    """Operator maintenance; delete only expired windows in a bounded locked batch."""
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= 10000:
        raise ValueError("Invalid rate cleanup bound")
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    rows = list(
        session.scalars(
            select(RateLimitBucket)
            .where(RateLimitBucket.reset_at <= clock)
            .order_by(RateLimitBucket.reset_at, RateLimitBucket.key_digest)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    )
    for row in rows:
        session.delete(row)
    session.flush()
    return len(rows)
