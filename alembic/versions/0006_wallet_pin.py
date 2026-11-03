"""FastAPI-owned wallet_pin persistence.

Revision ID: 0006_wallet_pin
Revises: 0005_mfa_security
"""

import sqlalchemy as sa

from alembic import op

revision = "0006_wallet_pin"
down_revision = "0005_mfa_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_wallet_pin",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("pepper_version", sa.String(length=64), nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("failed_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "pepper_version ~ '^[a-zA-Z0-9_.-]{1,64}$'",
            name=op.f("ck_uvse_wallet_pin_pepper_version"),
        ),
        sa.CheckConstraint(
            "(failed_attempts = 5) = (locked_until IS NOT NULL)",
            name=op.f("ck_uvse_wallet_pin_lock_state"),
        ),
        sa.CheckConstraint(
            "failed_attempts BETWEEN 0 AND 5", name=op.f("ck_uvse_wallet_pin_failed_attempts")
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_wallet_pin_revision")),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_wallet_pin_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_wallet_pin")),
    )


def downgrade() -> None:
    op.drop_table("uvse_wallet_pin")
