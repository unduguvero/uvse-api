"""FastAPI-owned mfa_security persistence.

Revision ID: 0005_mfa_security
Revises: 0004_profile_onboarding
"""

import sqlalchemy as sa

from alembic import op

revision = "0005_mfa_security"
down_revision = "0004_profile_onboarding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_mfa_factor",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_session_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("sealed_secret", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_counter", sa.BigInteger(), server_default="-1", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "(state = 'cancelled') = (sealed_secret IS NULL)",
            name=op.f("ck_uvse_mfa_factor_secret_state"),
        ),
        sa.CheckConstraint(
            "(state = 'verified' AND last_counter >= 0) OR (state <> 'verified' AND last_counter = -1)",
            name=op.f("ck_uvse_mfa_factor_counter_state"),
        ),
        sa.CheckConstraint(
            "(state = 'verified') = (verified_at IS NOT NULL)",
            name=op.f("ck_uvse_mfa_factor_verification"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','verified','cancelled')", name=op.f("ck_uvse_mfa_factor_state")
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name=op.f("ck_uvse_mfa_factor_attempts")),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_uvse_mfa_factor_expiry")),
        sa.CheckConstraint("last_counter >= -1", name=op.f("ck_uvse_mfa_factor_last_counter")),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_mfa_factor_revision")),
        sa.ForeignKeyConstraint(
            ["enrollment_session_id"],
            ["uvse_session.id"],
            name=op.f("fk_uvse_mfa_factor_enrollment_session_id_uvse_session"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["uvse_identity.id"], name=op.f("fk_uvse_mfa_factor_user_id_uvse_identity")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_mfa_factor")),
        sa.UniqueConstraint("enrollment_id", name=op.f("uq_uvse_mfa_factor_enrollment_id")),
        sa.UniqueConstraint("user_id", name=op.f("uq_uvse_mfa_factor_user_id")),
    )
    op.create_table(
        "uvse_mfa_recovery_bundle",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "factor_revision > 0", name=op.f("ck_uvse_mfa_recovery_bundle_factor_revision")
        ),
        sa.ForeignKeyConstraint(
            ["factor_id"],
            ["uvse_mfa_factor.id"],
            name=op.f("fk_uvse_mfa_recovery_bundle_factor_id_uvse_mfa_factor"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_mfa_recovery_bundle_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_mfa_recovery_bundle")),
    )
    op.create_index(
        op.f("ix_uvse_mfa_recovery_bundle_user_id"),
        "uvse_mfa_recovery_bundle",
        ["user_id"],
        unique=False,
    )
    op.create_table(
        "uvse_mfa_recovery_code",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("bundle_id", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_mfa_recovery_code_digest")
        ),
        sa.ForeignKeyConstraint(
            ["bundle_id"],
            ["uvse_mfa_recovery_bundle.id"],
            name=op.f("fk_uvse_mfa_recovery_code_bundle_id_uvse_mfa_recovery_bundle"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_mfa_recovery_code")),
        sa.UniqueConstraint("digest", name=op.f("uq_uvse_mfa_recovery_code_digest")),
    )
    op.create_index(
        op.f("ix_uvse_mfa_recovery_code_bundle_id"),
        "uvse_mfa_recovery_code",
        ["bundle_id"],
        unique=False,
    )
    op.create_table(
        "uvse_mfa_session_proof",
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("recovery_bundle_id", sa.Uuid(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(method = 'recovery') = (recovery_bundle_id IS NOT NULL)",
            name=op.f("ck_uvse_mfa_session_proof_recovery"),
        ),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_mfa_session_proof_audience")
        ),
        sa.CheckConstraint(
            "method IN ('totp','recovery')", name=op.f("ck_uvse_mfa_session_proof_method")
        ),
        sa.CheckConstraint(
            "factor_revision > 0 AND security_version > 0",
            name=op.f("ck_uvse_mfa_session_proof_versions"),
        ),
        sa.ForeignKeyConstraint(
            ["factor_id"],
            ["uvse_mfa_factor.id"],
            name=op.f("fk_uvse_mfa_session_proof_factor_id_uvse_mfa_factor"),
        ),
        sa.ForeignKeyConstraint(
            ["recovery_bundle_id"],
            ["uvse_mfa_recovery_bundle.id"],
            name=op.f("fk_uvse_mfa_session_proof_recovery_bundle_id_uvse_mfa_recovery_bundle"),
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["uvse_session.id"],
            name=op.f("fk_uvse_mfa_session_proof_session_id_uvse_session"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_mfa_session_proof_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("session_id", name=op.f("pk_uvse_mfa_session_proof")),
    )


def downgrade() -> None:
    op.drop_table("uvse_mfa_session_proof")
    op.drop_index(op.f("ix_uvse_mfa_recovery_code_bundle_id"), table_name="uvse_mfa_recovery_code")
    op.drop_table("uvse_mfa_recovery_code")
    op.drop_index(
        op.f("ix_uvse_mfa_recovery_bundle_user_id"), table_name="uvse_mfa_recovery_bundle"
    )
    op.drop_table("uvse_mfa_recovery_bundle")
    op.drop_table("uvse_mfa_factor")
