"""Transactional read state for recipient-owned security notices."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.database.transactions import require_transaction


@dataclass(frozen=True, slots=True)
class NotificationInboxSnapshot:
    id: UUID
    notice_kind: str
    created_at: datetime
    read_at: datetime | None


@dataclass(frozen=True, slots=True)
class NotificationInboxPage:
    unread_count: int
    items: tuple[NotificationInboxSnapshot, ...]


class NotificationInboxService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list_for(self, actor: AuthenticatedActor, *, limit: int) -> NotificationInboxPage:
        require_transaction(self.session)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("notification_limit_invalid")
        owner_filter = (
            NotificationInboxItem.recipient_id == actor.user_id,
            NotificationInboxItem.audience == actor.audience.value,
        )
        unread_count = self.session.scalar(
            select(func.count())
            .select_from(NotificationInboxItem)
            .where(*owner_filter, NotificationInboxItem.read_at.is_(None))
        )
        rows = self.session.scalars(
            select(NotificationInboxItem)
            .where(*owner_filter)
            .order_by(NotificationInboxItem.created_at.desc(), NotificationInboxItem.id.desc())
            .limit(limit)
        )
        return NotificationInboxPage(
            unread_count=unread_count or 0,
            items=tuple(
                NotificationInboxSnapshot(row.id, row.notice_kind, row.created_at, row.read_at)
                for row in rows
            ),
        )

    def mark_read(self, actor: AuthenticatedActor, *, notification_id: UUID) -> datetime:
        require_transaction(self.session)
        row = self.session.execute(
            update(NotificationInboxItem)
            .where(
                NotificationInboxItem.id == notification_id,
                NotificationInboxItem.recipient_id == actor.user_id,
                NotificationInboxItem.audience == actor.audience.value,
                NotificationInboxItem.read_at.is_(None),
            )
            .values(read_at=func.clock_timestamp())
            .returning(NotificationInboxItem.read_at)
        ).one_or_none()
        if row is not None:
            read_at = row.read_at
            if not isinstance(read_at, datetime):
                raise RuntimeError("notification_read_timestamp_missing")
            return read_at
        read_at = self.session.scalar(
            select(NotificationInboxItem.read_at).where(
                NotificationInboxItem.id == notification_id,
                NotificationInboxItem.recipient_id == actor.user_id,
                NotificationInboxItem.audience == actor.audience.value,
            )
        )
        if not isinstance(read_at, datetime):
            # A foreign ID and a nonexistent ID are intentionally indistinguishable.
            raise LookupError("notification_not_found")
        return read_at

    def mark_all_read(self, actor: AuthenticatedActor) -> int:
        require_transaction(self.session)
        ids = self.session.scalars(
            update(NotificationInboxItem)
            .where(
                NotificationInboxItem.recipient_id == actor.user_id,
                NotificationInboxItem.audience == actor.audience.value,
                NotificationInboxItem.read_at.is_(None),
            )
            .values(read_at=func.clock_timestamp())
            .returning(NotificationInboxItem.id)
        )
        return sum(1 for _ in ids)
