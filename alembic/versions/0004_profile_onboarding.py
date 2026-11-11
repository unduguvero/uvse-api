"""Own-subject profiles and authoritative onboarding evidence revisions.

Revision ID: 0004_profile_onboarding
Revises: 0003_invitation_signup
"""

import sqlalchemy as sa

from alembic import op

revision = "0004_profile_onboarding"
down_revision = "0003_invitation_signup"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_profile",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("first_name", sa.String(80), nullable=False),
        sa.Column("middle_name", sa.String(80), nullable=True),
        sa.Column("last_name", sa.String(80), nullable=False),
        sa.Column("phone", sa.String(16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "first_name = btrim(first_name) AND length(first_name) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_profile_first_name"),
        ),
        sa.CheckConstraint(
            "last_name = btrim(last_name) AND length(last_name) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_profile_last_name"),
        ),
        sa.CheckConstraint(
            "middle_name IS NULL OR (middle_name = btrim(middle_name) AND length(middle_name) BETWEEN 1 AND 80)",
            name=op.f("ck_uvse_profile_middle_name"),
        ),
        sa.CheckConstraint(r"phone ~ '^\+[1-9][0-9]{7,14}$'", name=op.f("ck_uvse_profile_phone")),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_profile_revision")),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_profile_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_profile")),
    )
    op.create_table(
        "uvse_onboarding_progress",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("state_version", sa.BigInteger(), nullable=False),
        sa.Column("evidence_digest", sa.String(64), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "state_version > 0", name=op.f("ck_uvse_onboarding_progress_state_version")
        ),
        sa.CheckConstraint(
            "evidence_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_onboarding_progress_evidence_digest"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_onboarding_progress_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_onboarding_progress")),
    )


def downgrade() -> None:
    op.drop_table("uvse_onboarding_progress")
    op.drop_table("uvse_profile")
