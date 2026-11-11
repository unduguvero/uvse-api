"""FastAPI-owned private_kyc persistence.

Revision ID: 0007_private_kyc
Revises: 0006_wallet_pin
"""

import sqlalchemy as sa

from alembic import op

revision = "0007_private_kyc"
down_revision = "0006_wallet_pin"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_kyc_case",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "state IN ('not_submitted', 'skipped', 'submitted', 'pending_verification', 'verified', 'needs_changes', 'rejected')",
            name=op.f("ck_uvse_kyc_case_state"),
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_kyc_case_revision")),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["uvse_organization.id"],
            name=op.f("fk_uvse_kyc_case_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_kyc_case_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_kyc_case")),
    )
    op.create_table(
        "uvse_kyc_asset",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("document_type", sa.String(length=32), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("byte_length", sa.Integer(), nullable=False),
        sa.Column("media_type", sa.String(length=32), nullable=False),
        sa.Column("width", sa.Integer(), nullable=False),
        sa.Column("height", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("replaced_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "document_type IN ('national_id_front', 'national_id_back', 'passport')",
            name=op.f("ck_uvse_kyc_asset_document_type"),
        ),
        sa.CheckConstraint(
            "media_type IN ('image/jpeg', 'image/png')", name=op.f("ck_uvse_kyc_asset_media_type")
        ),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_kyc_asset_sha256")),
        sa.CheckConstraint(
            "(active AND ciphertext IS NOT NULL AND octet_length(ciphertext) = byte_length + 28 AND replaced_at IS NULL) OR (NOT active AND ciphertext IS NULL AND replaced_at IS NOT NULL)",
            name=op.f("ck_uvse_kyc_asset_retention"),
        ),
        sa.CheckConstraint(
            "byte_length BETWEEN 1 AND 4194304", name=op.f("ck_uvse_kyc_asset_byte_length")
        ),
        sa.CheckConstraint(
            "width > 0 AND height > 0 AND width::bigint * height <= 16000000",
            name=op.f("ck_uvse_kyc_asset_dimensions"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_kyc_case.user_id"],
            name=op.f("fk_uvse_kyc_asset_user_id_uvse_kyc_case"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_kyc_asset")),
    )
    op.create_index(
        "uq_uvse_kyc_asset_active_type",
        "uvse_kyc_asset",
        ["user_id", "document_type"],
        unique=True,
        postgresql_where=sa.text("active"),
    )
    op.create_table(
        "uvse_kyc_review",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("previous_state", sa.String(length=32), nullable=False),
        sa.Column("new_state", sa.String(length=32), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "new_state IN ('verified', 'needs_changes', 'rejected')",
            name=op.f("ck_uvse_kyc_review_new_state"),
        ),
        sa.CheckConstraint(
            "previous_state IN ('not_submitted', 'skipped', 'submitted', 'pending_verification', 'verified', 'needs_changes', 'rejected')",
            name=op.f("ck_uvse_kyc_review_previous_state"),
        ),
        sa.CheckConstraint(
            "reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'", name=op.f("ck_uvse_kyc_review_reason_code")
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_kyc_review_revision")),
        sa.CheckConstraint(
            "user_id <> reviewer_id", name=op.f("ck_uvse_kyc_review_independent_reviewer")
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_kyc_review_reviewer_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_kyc_case.user_id"],
            name=op.f("fk_uvse_kyc_review_user_id_uvse_kyc_case"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_kyc_review")),
        sa.UniqueConstraint("user_id", "revision", name=op.f("uq_uvse_kyc_review_user_id")),
    )
    op.execute(
        "CREATE TRIGGER uvse_kyc_review_immutable BEFORE UPDATE OR DELETE ON uvse_kyc_review FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_kyc_review_no_truncate BEFORE TRUNCATE ON uvse_kyc_review FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    op.drop_table("uvse_kyc_review")
    op.drop_index(
        "uq_uvse_kyc_asset_active_type",
        table_name="uvse_kyc_asset",
        postgresql_where=sa.text("active"),
    )
    op.drop_table("uvse_kyc_asset")
    op.drop_table("uvse_kyc_case")
