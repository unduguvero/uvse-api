"""Support validated private KYC sets and encrypted tax identifiers.

Revision ID: 0049_kyc_tax_review
Revises: 0048_private_profile_avatars
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0049_kyc_tax_review"
down_revision: str | None = "0048_private_profile_avatars"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("uvse_kyc_case", sa.Column("document_set_type", sa.String(length=16)))
    op.add_column(
        "uvse_kyc_case",
        sa.Column(
            "combined_sides_confirmed", sa.Boolean(), server_default=sa.false(), nullable=False
        ),
    )
    op.add_column("uvse_kyc_case", sa.Column("national_id_ciphertext", sa.LargeBinary()))
    op.add_column("uvse_kyc_case", sa.Column("passport_ciphertext", sa.LargeBinary()))
    op.add_column("uvse_kyc_case", sa.Column("kra_pin_ciphertext", sa.LargeBinary()))
    op.add_column(
        "uvse_kyc_case",
        sa.Column(
            "kra_pin_status", sa.String(length=24), server_default="not_provided", nullable=False
        ),
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_document_set_type"),
        "uvse_kyc_case",
        "document_set_type IS NULL OR document_set_type IN ('national_id', 'passport')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_combined_sides_confirmation"),
        "uvse_kyc_case",
        "NOT combined_sides_confirmed OR document_set_type = 'national_id'",
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_kra_pin_status"),
        "uvse_kyc_case",
        "kra_pin_status IN ('not_provided', 'pending_verification', 'verified', 'needs_changes')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_national_id_ciphertext"),
        "uvse_kyc_case",
        "national_id_ciphertext IS NULL OR octet_length(national_id_ciphertext) BETWEEN 29 AND 128",
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_passport_ciphertext"),
        "uvse_kyc_case",
        "passport_ciphertext IS NULL OR octet_length(passport_ciphertext) BETWEEN 29 AND 128",
    )
    op.create_check_constraint(
        op.f("ck_uvse_kyc_case_kra_pin_ciphertext"),
        "uvse_kyc_case",
        "kra_pin_ciphertext IS NULL OR octet_length(kra_pin_ciphertext) BETWEEN 29 AND 128",
    )

    op.add_column("uvse_kyc_asset", sa.Column("page_count", sa.Integer()))
    op.alter_column("uvse_kyc_asset", "width", nullable=True)
    op.alter_column("uvse_kyc_asset", "height", nullable=True)
    op.drop_constraint(op.f("ck_uvse_kyc_asset_document_type"), "uvse_kyc_asset", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_kyc_asset_document_type"),
        "uvse_kyc_asset",
        "document_type IN ('national_id_front', 'national_id_back', 'national_id_combined', 'passport', 'kra_pin_certificate')",
    )
    op.drop_constraint(op.f("ck_uvse_kyc_asset_media_type"), "uvse_kyc_asset", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_kyc_asset_media_type"),
        "uvse_kyc_asset",
        "media_type IN ('image/jpeg', 'image/png', 'application/pdf')",
    )
    op.drop_constraint(op.f("ck_uvse_kyc_asset_byte_length"), "uvse_kyc_asset", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_kyc_asset_byte_length"),
        "uvse_kyc_asset",
        "byte_length BETWEEN 1 AND 10485760",
    )
    op.drop_constraint(op.f("ck_uvse_kyc_asset_dimensions"), "uvse_kyc_asset", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_kyc_asset_dimensions"),
        "uvse_kyc_asset",
        "(media_type IN ('image/jpeg', 'image/png') AND width > 0 AND height > 0 AND width::bigint * height <= 16000000 AND page_count IS NULL) OR "
        "(media_type = 'application/pdf' AND width IS NULL AND height IS NULL AND page_count IS NOT NULL AND page_count BETWEEN 1 AND 10)",
    )

    op.create_table(
        "uvse_kyc_tax_pin_review",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("new_state", sa.String(length=24), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column(
            "verification_source",
            sa.String(length=32),
            server_default="kra_pin_checker",
            nullable=False,
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "new_state IN ('verified', 'needs_changes')",
            name=op.f("ck_uvse_kyc_tax_pin_review_new_state"),
        ),
        sa.CheckConstraint(
            "reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'",
            name=op.f("ck_uvse_kyc_tax_pin_review_reason_code"),
        ),
        sa.CheckConstraint(
            "verification_source = 'kra_pin_checker'",
            name=op.f("ck_uvse_kyc_tax_pin_review_verification_source"),
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_kyc_tax_pin_review_revision")),
        sa.CheckConstraint(
            "user_id <> reviewer_id",
            name=op.f("ck_uvse_kyc_tax_pin_review_independent_reviewer"),
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_kyc_tax_pin_review_reviewer_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_kyc_case.user_id"],
            name=op.f("fk_uvse_kyc_tax_pin_review_user_id_uvse_kyc_case"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_kyc_tax_pin_review")),
        sa.UniqueConstraint("user_id", "revision", name=op.f("uq_uvse_kyc_tax_pin_review_user_id")),
    )
    op.execute(
        "CREATE TRIGGER uvse_kyc_tax_pin_review_immutable BEFORE UPDATE OR DELETE ON uvse_kyc_tax_pin_review FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_kyc_tax_pin_review_no_truncate BEFORE TRUNCATE ON uvse_kyc_tax_pin_review FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_kyc_tax_pin_review) OR EXISTS (SELECT 1 FROM uvse_kyc_case WHERE national_id_ciphertext IS NOT NULL OR passport_ciphertext IS NOT NULL OR kra_pin_ciphertext IS NOT NULL OR kra_pin_status <> 'not_provided') OR EXISTS (SELECT 1 FROM uvse_kyc_asset WHERE media_type = 'application/pdf' OR document_type IN ('national_id_combined', 'kra_pin_certificate')) THEN RAISE EXCEPTION 'KYC document and tax review evidence cannot be discarded' USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_table("uvse_kyc_tax_pin_review")
    op.drop_constraint(op.f("ck_uvse_kyc_asset_dimensions"), "uvse_kyc_asset", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_kyc_asset_dimensions"),
        "uvse_kyc_asset",
        "width > 0 AND height > 0 AND width::bigint * height <= 16000000",
    )
    op.alter_column("uvse_kyc_asset", "width", nullable=False)
    op.alter_column("uvse_kyc_asset", "height", nullable=False)
    op.drop_column("uvse_kyc_asset", "page_count")
    for name, expression in (
        ("byte_length", "byte_length BETWEEN 1 AND 4194304"),
        ("media_type", "media_type IN ('image/jpeg', 'image/png')"),
        (
            "document_type",
            "document_type IN ('national_id_front', 'national_id_back', 'passport')",
        ),
    ):
        op.drop_constraint(op.f(f"ck_uvse_kyc_asset_{name}"), "uvse_kyc_asset", type_="check")
        op.create_check_constraint(op.f(f"ck_uvse_kyc_asset_{name}"), "uvse_kyc_asset", expression)
    for name in (
        "kra_pin_ciphertext",
        "passport_ciphertext",
        "national_id_ciphertext",
        "kra_pin_status",
        "combined_sides_confirmation",
        "document_set_type",
    ):
        op.drop_constraint(op.f(f"ck_uvse_kyc_case_{name}"), "uvse_kyc_case", type_="check")
    op.drop_column("uvse_kyc_case", "kra_pin_ciphertext")
    op.drop_column("uvse_kyc_case", "passport_ciphertext")
    op.drop_column("uvse_kyc_case", "national_id_ciphertext")
    op.drop_column("uvse_kyc_case", "kra_pin_status")
    op.drop_column("uvse_kyc_case", "combined_sides_confirmed")
    op.drop_column("uvse_kyc_case", "document_set_type")
