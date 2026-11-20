"""Add recipient-bound email challenges for password reset.

Revision ID: 0045_password_reset
Revises: 0044_finance_reversal_notices
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0045_password_reset"
down_revision: str | None = "0044_finance_reversal_notices"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EMAIL_TEMPLATES = (
    "'invitation','verify_email','password_reset','security_notice',"
    "'factor_recovery','factor_recovery_reset','notification'"
)


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        f"template IN ({_EMAIL_TEMPLATES})",
    )
    op.create_table(
        "uvse_password_reset_challenge",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("contact_digest", sa.String(length=64), nullable=False),
        sa.Column("code_digest", sa.String(length=64), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "audience IN ('client','admin')",
            name=op.f("ck_uvse_password_reset_challenge_audience"),
        ),
        sa.CheckConstraint(
            "attempts BETWEEN 0 AND 5",
            name=op.f("ck_uvse_password_reset_challenge_attempts"),
        ),
        sa.CheckConstraint(
            "expires_at = created_at + interval '10 minutes'",
            name=op.f("ck_uvse_password_reset_challenge_expiry"),
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR invalidated_at IS NULL",
            name=op.f("ck_uvse_password_reset_challenge_terminal"),
        ),
        sa.CheckConstraint(
            "code_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_password_reset_challenge_code_digest"),
        ),
        sa.CheckConstraint(
            "contact_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_password_reset_challenge_contact_digest"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_password_reset_challenge_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_password_reset_challenge")),
    )
    op.create_index(
        op.f("ix_uvse_password_reset_challenge_user_id"),
        "uvse_password_reset_challenge",
        ["user_id"],
    )
    op.create_index(
        "uq_password_reset_current",
        "uvse_password_reset_challenge",
        ["user_id", "audience"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL AND invalidated_at IS NULL"),
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_password_reset_challenge) "
        "OR EXISTS (SELECT 1 FROM uvse_email_delivery WHERE template = 'password_reset') THEN "
        "RAISE EXCEPTION 'Password reset proof and delivery history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_index("uq_password_reset_current", table_name="uvse_password_reset_challenge")
    op.drop_index(
        op.f("ix_uvse_password_reset_challenge_user_id"),
        table_name="uvse_password_reset_challenge",
    )
    op.drop_table("uvse_password_reset_challenge")
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice','factor_recovery',"
        "'factor_recovery_reset','notification')",
    )
