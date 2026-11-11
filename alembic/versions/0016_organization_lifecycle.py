"""Add revisioned organization contacts and safe archive metadata.

Revision ID: 0016_organization_lifecycle
Revises: 0015_client_invitation_responses
"""

import sqlalchemy as sa

from alembic import op

revision = "0016_organization_lifecycle"
down_revision = "0015_client_invitation_responses"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "uvse_organization",
        sa.Column("contact_name", sa.String(length=160), nullable=True),
    )
    op.add_column(
        "uvse_organization",
        sa.Column("contact_email", sa.String(length=254), nullable=True),
    )
    op.add_column(
        "uvse_organization",
        sa.Column("contact_phone", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "uvse_organization",
        sa.Column("contact_public", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "uvse_organization",
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_uvse_organization_version"), "uvse_organization", "version > 0"
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_uvse_organization_version"), "uvse_organization", type_="check")
    op.drop_column("uvse_organization", "version")
    op.drop_column("uvse_organization", "contact_public")
    op.drop_column("uvse_organization", "contact_phone")
    op.drop_column("uvse_organization", "contact_email")
    op.drop_column("uvse_organization", "contact_name")
