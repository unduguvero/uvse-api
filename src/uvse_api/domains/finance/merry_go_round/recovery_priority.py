"""Shared read-only priority predicate for the two automatic MGR workers."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import ColumnElement, func
from sqlalchemy.orm import InstrumentedAttribute


def has_eligible_overdue_wallet_recovery(
    wallet_id: UUID | ColumnElement[UUID] | InstrumentedAttribute[UUID],
    *,
    now: datetime,
    require_debit_policy: bool,
) -> ColumnElement[bool]:
    return func.uvse_mgr_wallet_recovery_priority(wallet_id, now, require_debit_policy).is_(True)
