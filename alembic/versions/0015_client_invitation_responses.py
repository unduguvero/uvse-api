"""Allow an authenticated invitation recipient to accept or decline.

Revision ID: 0015_client_invitation_responses
Revises: 0014_notification_inbox
"""

import sqlalchemy as sa

from alembic import op

revision = "0015_client_invitation_responses"
down_revision = "0014_notification_inbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_invitation_recipient_audience_state_id",
        "uvse_invitation",
        ["recipient_email", "audience", "target_role", "state", "id"],
    )
    op.add_column("uvse_invitation", sa.Column("declined_by", sa.Uuid(), nullable=True))
    op.add_column(
        "uvse_invitation", sa.Column("declined_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_foreign_key(
        op.f("fk_uvse_invitation_declined_by_uvse_identity"),
        "uvse_invitation",
        "uvse_identity",
        ["declined_by"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.drop_constraint(op.f("ck_uvse_invitation_state"), "uvse_invitation", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_invitation_state"),
        "uvse_invitation",
        "state IN ('pending','accepted','declined','revoked')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_invitation_decline"),
        "uvse_invitation",
        "(state = 'declined' AND declined_by IS NOT NULL AND declined_at IS NOT NULL) OR "
        "(state <> 'declined' AND declined_by IS NULL AND declined_at IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_invitation_decline_time"),
        "uvse_invitation",
        "declined_at IS NULL OR declined_at >= created_at",
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM uvse_invitation WHERE state = 'declined')")
    ):
        raise RuntimeError("declined invitations prevent downgrade")
    op.drop_constraint(op.f("ck_uvse_invitation_decline_time"), "uvse_invitation", type_="check")
    op.drop_constraint(op.f("ck_uvse_invitation_decline"), "uvse_invitation", type_="check")
    op.drop_constraint(op.f("ck_uvse_invitation_state"), "uvse_invitation", type_="check")
    op.drop_index("ix_invitation_recipient_audience_state_id", table_name="uvse_invitation")
    op.create_check_constraint(
        op.f("ck_uvse_invitation_state"),
        "uvse_invitation",
        "state IN ('pending','accepted','revoked')",
    )
    op.drop_constraint(
        op.f("fk_uvse_invitation_declined_by_uvse_identity"), "uvse_invitation", type_="foreignkey"
    )
    op.drop_column("uvse_invitation", "declined_at")
    op.drop_column("uvse_invitation", "declined_by")
