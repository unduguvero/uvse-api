"""Own current context discovery and exact locked selection, independent of enrollment."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.organizations.contracts import ContextPage, CurrentContext, ScopedRole
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.domains.organizations.service import _ROLE_KINDS, _clock, _scope
from uvse_api.infrastructure.database.transactions import require_transaction


class SqlOrganizationContextDirectory:
    def __init__(self, session: Session) -> None:
        self.session = session

    def resolve(self, *, user_id: UUID, kind: str, context_id: UUID) -> CurrentContext | None:
        require_transaction(self.session)
        if kind not in {"membership", "admin_assignment"}:
            return None
        if kind == "membership":
            row: Membership | AdminAssignment | None = self.session.scalar(
                select(Membership)
                .where(Membership.id == context_id, Membership.user_id == user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        else:
            row = self.session.scalar(
                select(AdminAssignment)
                .where(AdminAssignment.id == context_id, AdminAssignment.user_id == user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        if row is None:
            return None
        organization_id = (
            row.group_id or row.cbo_id if isinstance(row, Membership) else row.organization_id
        )
        scope = _scope(self.session, organization_id, lock=True)
        clock = _clock(self.session)  # Sample AFTER row and all ancestry lock waits.
        if (
            scope is None
            or row.state != "active"
            or row.revoked_at is not None
            or row.starts_at > clock
            or (row.expires_at is not None and row.expires_at <= clock)
        ):
            return None
        if isinstance(row, Membership):
            if row.cbo_id not in scope.ancestry:
                return None
            role = "member"
        else:
            role = row.role
            if scope.kind != _ROLE_KINDS[ScopedRole(role)]:
                return None
        return CurrentContext(row.id, kind, row.user_id, role, scope)

    def page(
        self, *, user_id: UUID, kind: str, cursor: UUID | None = None, limit: int = 50
    ) -> ContextPage:
        require_transaction(self.session)
        if (
            kind not in {"membership", "admin_assignment"}
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("context_page_invalid")
        model: type[Membership] | type[AdminAssignment] = (
            Membership if kind == "membership" else AdminAssignment
        )
        choices: list[CurrentContext] = []
        scan = cursor
        # Scan bounded candidate batches until enough *eligible* rows are found.
        # Invalid ancestry in an early batch must never hide a later valid page.
        while len(choices) <= limit:
            statement = (
                select(model.id)
                .where(model.user_id == user_id, model.state == "active")
                .order_by(model.id)
                .limit(100)
            )
            if scan is not None:
                statement = statement.where(model.id > scan)
            ids = list(self.session.scalars(statement))
            if not ids:
                break
            for context_id in ids:
                scan = context_id
                choice = self.resolve(user_id=user_id, kind=kind, context_id=context_id)
                if choice is not None:
                    choices.append(choice)
                    if len(choices) > limit:
                        break
            if len(ids) < 100 or len(choices) > limit:
                break
        return ContextPage(
            tuple(choices[:limit]), choices[limit - 1].id if len(choices) > limit else None
        )
