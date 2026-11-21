"""Add private, revisioned profile avatars independent of KYC retention.

Revision ID: 0048_private_profile_avatars
Revises: 0047_sanity_legal_provenance
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0048_private_profile_avatars"
down_revision: str | None = "0047_sanity_legal_provenance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_profile_avatar",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("thumbnail_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("byte_length", sa.Integer(), nullable=True),
        sa.Column("thumbnail_byte_length", sa.Integer(), nullable=True),
        sa.Column("media_type", sa.String(length=32), nullable=True),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_profile_avatar_version")),
        sa.CheckConstraint(
            "(deleted_at IS NULL AND asset_id IS NOT NULL AND ciphertext IS NOT NULL "
            "AND thumbnail_ciphertext IS NOT NULL AND byte_length BETWEEN 1 AND 4194304 "
            "AND thumbnail_byte_length BETWEEN 1 AND 4194304 "
            "AND media_type IN ('image/jpeg', 'image/png') AND width > 0 AND height > 0 "
            "AND width::bigint * height <= 16000000 AND sha256 ~ '^[0-9a-f]{64}$' "
            "AND octet_length(ciphertext) = byte_length + 28 "
            "AND octet_length(thumbnail_ciphertext) = thumbnail_byte_length + 28) OR "
            "(deleted_at IS NOT NULL AND asset_id IS NULL AND ciphertext IS NULL "
            "AND thumbnail_ciphertext IS NULL AND byte_length IS NULL "
            "AND thumbnail_byte_length IS NULL AND media_type IS NULL AND width IS NULL "
            "AND height IS NULL AND sha256 IS NULL)",
            name=op.f("ck_uvse_profile_avatar_retention"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_profile_avatar_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_profile_avatar")),
        sa.UniqueConstraint("asset_id", name="uq_profile_avatar_asset"),
        sa.UniqueConstraint("user_id", name="uq_profile_avatar_user"),
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_profile_avatar) THEN "
        "RAISE EXCEPTION 'Profile avatar history is retained; migrate it before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_table("uvse_profile_avatar")
