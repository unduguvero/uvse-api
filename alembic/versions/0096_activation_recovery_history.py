"""Index owner-scoped activation fee recovery pagination."""

from collections.abc import Sequence

from alembic import op

revision: str = "0096_activation_recovery_history"
down_revision: str | None = "0095_provider_statement_cases"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_activation_fee_recovery"
_INDEX = "ix_finance_activation_recovery_history"


def upgrade() -> None:
    op.create_index(_INDEX, _TABLE, ["member_user_id", "created_at", "activation_fee_id"])


def downgrade() -> None:
    op.drop_index(_INDEX, table_name=_TABLE)
