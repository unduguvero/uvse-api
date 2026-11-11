"""Trusted owner revocation with caller-owned identity/session locks and transaction."""

from datetime import datetime
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.infrastructure.database.transactions import require_transaction


def revoke_locked_sessions(
    session: Session,
    records: list[IdentitySession],
    *,
    clock: datetime,
    reason: Literal["user_revoked", "security_changed"],
) -> bool:
    """Lock families in UUID order; retain consumed lineage and close historical gaps."""
    require_transaction(session)
    families = list(
        session.scalars(
            select(RefreshFamily)
            .where(RefreshFamily.session_id.in_([row.id for row in records]))
            .order_by(RefreshFamily.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    owners = {record.id: record for record in records}
    for family in families:
        record = owners[family.session_id]
        if (
            family.user_id != record.user_id
            or family.audience != record.audience
            or family.security_version != record.security_version
        ):
            raise PermissionError("session_revocation_denied")
    changed = False
    for record in records:
        if record.revoked_at is None:
            record.revoked_at = clock
            changed = True
    for family in families:
        if family.revoked_at is None:
            family.revoked_at, family.revocation_reason = clock, reason
            changed = True
    session.flush()
    return changed
