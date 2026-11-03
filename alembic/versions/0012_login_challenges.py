"""Persist digest-only two-stage login challenges.

Revision ID: 0012_login_challenges
Revises: 0011_completion_recovery
"""

import sqlalchemy as sa

from alembic import op

revision = "0012_login_challenges"
down_revision = "0011_completion_recovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_login_challenge",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("audience", sa.String(16), nullable=False),
        sa.Column("token_digest", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), server_default="pending", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_login_challenge_audience")
        ),
        sa.CheckConstraint(
            "status IN ('pending','proved','consumed')", name=op.f("ck_uvse_login_challenge_status")
        ),
        sa.CheckConstraint(
            "token_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_login_challenge_token_digest")
        ),
        sa.CheckConstraint(
            "attempts BETWEEN 0 AND 5", name=op.f("ck_uvse_login_challenge_attempts")
        ),
        sa.CheckConstraint(
            "security_version > 0 AND factor_revision > 0",
            name=op.f("ck_uvse_login_challenge_versions"),
        ),
        sa.CheckConstraint(
            "expires_at = created_at + interval '300 seconds'",
            name=op.f("ck_uvse_login_challenge_expiry"),
        ),
        sa.CheckConstraint(
            "(status = 'pending' AND verified_at IS NULL AND consumed_at IS NULL) OR (status = 'proved' AND verified_at IS NOT NULL AND consumed_at IS NULL) OR (status = 'consumed' AND verified_at IS NOT NULL AND consumed_at IS NOT NULL)",
            name=op.f("ck_uvse_login_challenge_stage"),
        ),
        sa.CheckConstraint(
            "verified_at IS NULL OR (verified_at >= created_at AND verified_at < expires_at)",
            name=op.f("ck_uvse_login_challenge_verification"),
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= verified_at AND consumed_at < expires_at)",
            name=op.f("ck_uvse_login_challenge_consumption"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_login_challenge_user_id_uvse_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["factor_id"],
            ["uvse_mfa_factor.id"],
            name=op.f("fk_uvse_login_challenge_factor_id_uvse_mfa_factor"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_login_challenge")),
        sa.UniqueConstraint("token_digest", name=op.f("uq_uvse_login_challenge_token_digest")),
    )
    op.create_index(op.f("ix_uvse_login_challenge_user_id"), "uvse_login_challenge", ["user_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_uvse_login_challenge_user_id"), table_name="uvse_login_challenge")
    op.drop_table("uvse_login_challenge")
