"""Transactional recipient-owned in-app notification state."""

import hashlib
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import ColumnElement, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import audit_matches_resource, get_audit_reference
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.notifications.contracts import (
    MGR_DISCIPLINE_NOTICE_KIND,
    MGR_RECOVERY_NOTICE_KIND,
    MGR_SAVINGS_RECOVERY_NOTICE_KIND,
    NOTIFICATION_COPY,
    NotificationEvent,
)
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.database.transactions import require_transaction


@dataclass(frozen=True, slots=True)
class NotificationInboxSnapshot:
    id: UUID
    notice_kind: str
    category: str
    title: str
    message: str
    severity: str
    created_at: datetime
    read_at: datetime | None
    archived_at: datetime | None


@dataclass(frozen=True, slots=True)
class NotificationInboxPage:
    unread_count: int
    items: tuple[NotificationInboxSnapshot, ...]


def _owner_filter(actor: AuthenticatedActor) -> tuple[ColumnElement[bool], ...]:
    return (
        NotificationInboxItem.recipient_id == actor.user_id,
        NotificationInboxItem.audience == actor.audience.value,
        or_(
            NotificationInboxItem.notice_kind != MGR_DISCIPLINE_NOTICE_KIND,
            func.uvse_mgr_discipline_notice_visible(
                NotificationInboxItem.id,
                actor.user_id,
                actor.session_id,
                actor.credential_generation,
            ),
        ),
        or_(
            NotificationInboxItem.notice_kind != MGR_SAVINGS_RECOVERY_NOTICE_KIND,
            func.uvse_mgr_savings_notice_visible(
                NotificationInboxItem.id,
                actor.user_id,
                actor.session_id,
                actor.credential_generation,
            ),
        ),
        or_(
            NotificationInboxItem.notice_kind != MGR_RECOVERY_NOTICE_KIND,
            func.uvse_mgr_recovery_notice_visible(
                NotificationInboxItem.id,
                actor.user_id,
                actor.session_id,
                actor.credential_generation,
            ),
        ),
    )


class NotificationInboxService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def enqueue(
        self,
        event: NotificationEvent,
        *,
        audit_record_id: UUID,
        require_matching_resource: bool = True,
    ) -> UUID:
        require_transaction(self.session)
        content = NOTIFICATION_COPY.get(event.notice_kind)
        audit_exists = get_audit_reference(self.session, audit_record_id) is not None
        resource_matches = audit_matches_resource(
            self.session,
            audit_record_id=audit_record_id,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            scope_id=event.organization_id,
        )
        if (
            content is None
            or not audit_exists
            or (require_matching_resource and not resource_matches)
        ):
            raise ValueError("notification_event_invalid")
        message = content.message
        if event.notice_kind == MGR_SAVINGS_RECOVERY_NOTICE_KIND:
            if type(event.maximum_minor) is not int or event.maximum_minor <= 0:
                raise ValueError("notification_event_invalid")
            shillings, cents = divmod(event.maximum_minor, 100)
            message = message.format(maximum=f"{shillings}.{cents:02d}")
        elif event.maximum_minor is not None:
            raise ValueError("notification_event_invalid")
        dedupe_key = hashlib.sha256(
            b"uvse.notification.v1\0"
            + event.event_id.bytes
            + event.recipient_id.bytes
            + event.audience.value.encode("ascii")
            + event.notice_kind.encode("ascii")
            + event.resource_type.encode("ascii")
            + event.resource_id.bytes
        ).hexdigest()
        statement = (
            pg_insert(NotificationInboxItem)
            .values(
                recipient_id=event.recipient_id,
                audit_record_id=audit_record_id,
                audience=event.audience.value,
                notice_kind=event.notice_kind,
                category=content.category,
                title=content.title,
                message=message,
                severity=content.severity,
                resource_type=event.resource_type,
                resource_id=event.resource_id,
                organization_id=event.organization_id,
                dedupe_key=dedupe_key,
                **(
                    {"created_at": func.clock_timestamp()}
                    if event.notice_kind
                    in {
                        MGR_RECOVERY_NOTICE_KIND,
                        MGR_DISCIPLINE_NOTICE_KIND,
                        MGR_SAVINGS_RECOVERY_NOTICE_KIND,
                    }
                    else {}
                ),
            )
            .on_conflict_do_nothing(constraint="uq_uvse_notification_inbox_recipient_dedupe")
            .returning(NotificationInboxItem.id)
        )
        notification_id = self.session.scalar(statement)
        if notification_id is not None:
            return notification_id
        existing = self.session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == event.recipient_id,
                NotificationInboxItem.audience == event.audience.value,
                NotificationInboxItem.dedupe_key == dedupe_key,
            )
        )
        if (
            existing is None
            or existing.audit_record_id != audit_record_id
            or existing.resource_id != event.resource_id
            or existing.notice_kind != event.notice_kind
        ):
            raise ValueError("notification_event_idempotency_conflict")
        return existing.id

    def list_for(self, actor: AuthenticatedActor, *, limit: int) -> NotificationInboxPage:
        require_transaction(self.session)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("notification_limit_invalid")
        owner_filter = _owner_filter(actor)
        unread_count = self.session.scalar(
            select(func.count())
            .select_from(NotificationInboxItem)
            .where(
                *owner_filter,
                NotificationInboxItem.read_at.is_(None),
                NotificationInboxItem.archived_at.is_(None),
            )
        )
        rows = self.session.scalars(
            select(NotificationInboxItem)
            .where(*owner_filter, NotificationInboxItem.archived_at.is_(None))
            .order_by(NotificationInboxItem.created_at.desc(), NotificationInboxItem.id.desc())
            .limit(limit)
        )
        return NotificationInboxPage(
            unread_count=unread_count or 0,
            items=tuple(
                NotificationInboxSnapshot(
                    row.id,
                    row.notice_kind,
                    row.category,
                    row.title,
                    row.message,
                    row.severity,
                    row.created_at,
                    row.read_at,
                    row.archived_at,
                )
                for row in rows
            ),
        )

    def mark_read(self, actor: AuthenticatedActor, *, notification_id: UUID) -> datetime:
        require_transaction(self.session)
        row = self.session.execute(
            update(NotificationInboxItem)
            .where(
                NotificationInboxItem.id == notification_id,
                *_owner_filter(actor),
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
                *_owner_filter(actor),
            )
        )
        if not isinstance(read_at, datetime):
            # A foreign ID and a nonexistent ID are intentionally indistinguishable.
            raise LookupError("notification_not_found")
        return read_at

    def mark_all_read(self, actor: AuthenticatedActor) -> int:
        require_transaction(self.session)
        ids = (
            select(NotificationInboxItem.id)
            .where(
                *_owner_filter(actor),
                NotificationInboxItem.read_at.is_(None),
                NotificationInboxItem.archived_at.is_(None),
            )
            .order_by(NotificationInboxItem.created_at, NotificationInboxItem.id)
            .limit(100)
        )
        rows = self.session.scalars(
            update(NotificationInboxItem)
            .where(NotificationInboxItem.id.in_(ids), *_owner_filter(actor))
            .values(read_at=func.clock_timestamp())
            .returning(NotificationInboxItem.id)
        )
        return sum(1 for _ in rows)

    def archive(self, actor: AuthenticatedActor, *, notification_id: UUID) -> datetime:
        require_transaction(self.session)
        row = self.session.execute(
            update(NotificationInboxItem)
            .where(
                NotificationInboxItem.id == notification_id,
                *_owner_filter(actor),
                NotificationInboxItem.archived_at.is_(None),
            )
            .values(archived_at=func.clock_timestamp())
            .returning(NotificationInboxItem.archived_at)
        ).one_or_none()
        if row is not None:
            archived_at = row.archived_at
            if not isinstance(archived_at, datetime):
                raise RuntimeError("notification_archive_timestamp_missing")
            return archived_at
        archived_at = self.session.scalar(
            select(NotificationInboxItem.archived_at).where(
                NotificationInboxItem.id == notification_id,
                *_owner_filter(actor),
            )
        )
        if not isinstance(archived_at, datetime):
            raise LookupError("notification_not_found")
        return archived_at
