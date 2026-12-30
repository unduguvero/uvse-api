"""Bind duplicate withdrawal corrections to one original journal and success event."""

import sqlalchemy as sa

from alembic import op

revision: str = "0172_duplicate_withdrawal"
down_revision: str | None = "0171_provider_corrections"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_provider_correction"
_ORIGINAL = "duplicate_original_journal_id"
_EVENT = "duplicate_success_event_id"
_ORIGINAL_FK = "fk_finance_correction_duplicate_journal"
_EVENT_FK = "fk_finance_correction_duplicate_event"
_UNIQUE = "uq_finance_provider_correction_duplicate_journal"
_EVIDENCE = "ck_uvse_finance_provider_correction_evidence"
_STATE = "ck_uvse_finance_provider_correction_state"


def _constraints(*, include_duplicate: bool) -> None:
    distinct = f" AND {_ORIGINAL} IS NULL AND {_EVENT} IS NULL" if include_duplicate else ""
    duplicate = (
        f" OR (kind = 'duplicate_internal_posting' AND reversal_event_id IS NULL "
        f"AND reversal_intent_id IS NULL AND status_event_id IS NULL "
        f"AND status_query_id IS NULL AND {_ORIGINAL} IS NOT NULL AND {_EVENT} IS NOT NULL)"
        if include_duplicate
        else ""
    )
    journal_kinds = (
        "kind IN ('payout_reversal','duplicate_internal_posting')"
        if include_duplicate
        else "kind = 'payout_reversal'"
    )
    op.drop_constraint(op.f(_EVIDENCE), _TABLE, type_="check")
    op.drop_constraint(op.f(_STATE), _TABLE, type_="check")
    op.create_check_constraint(
        op.f(_EVIDENCE),
        _TABLE,
        "(kind = 'payout_reversal' AND reversal_event_id IS NOT NULL "
        "AND reversal_intent_id IS NOT NULL AND status_event_id IS NULL "
        f"AND status_query_id IS NULL{distinct}) OR "
        "(kind = 'terminal_failure_hold_release' AND reversal_event_id IS NULL "
        "AND reversal_intent_id IS NULL AND status_event_id IS NOT NULL "
        f"AND status_query_id IS NOT NULL{distinct}){duplicate}",
    )
    op.create_check_constraint(
        op.f(_STATE),
        _TABLE,
        "(state = 'ready' AND version = 1 AND proposal_audit_id IS NULL "
        "AND proposal_grant_id IS NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
        "(state = 'proposed' AND version = 2 AND proposal_audit_id IS NOT NULL "
        "AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
        "(state IN ('applied','rejected') AND version = 3 "
        "AND proposal_audit_id IS NOT NULL AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NOT NULL "
        f"AND ((journal_batch_id IS NOT NULL) = (state = 'applied' AND {journal_kinds})))",
    )


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column(_ORIGINAL, sa.Uuid(), nullable=True))
    op.add_column(_TABLE, sa.Column(_EVENT, sa.Uuid(), nullable=True))
    op.create_foreign_key(
        _ORIGINAL_FK, _TABLE, "uvse_finance_journal_batch", [_ORIGINAL], ["id"], ondelete="RESTRICT"
    )
    op.create_foreign_key(
        _EVENT_FK, _TABLE, "uvse_finance_provider_event", [_EVENT], ["id"], ondelete="RESTRICT"
    )
    op.create_unique_constraint(_UNIQUE, _TABLE, [_ORIGINAL])
    _constraints(include_duplicate=True)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE} WHERE {_ORIGINAL} IS NOT NULL)")
    ):
        raise RuntimeError("Duplicate withdrawal correction evidence must be retained")
    _constraints(include_duplicate=False)
    op.drop_constraint(_UNIQUE, _TABLE, type_="unique")
    op.drop_constraint(_EVENT_FK, _TABLE, type_="foreignkey")
    op.drop_constraint(_ORIGINAL_FK, _TABLE, type_="foreignkey")
    op.drop_column(_TABLE, _EVENT)
    op.drop_column(_TABLE, _ORIGINAL)
