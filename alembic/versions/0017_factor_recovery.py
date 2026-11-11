"""Persist manual factor recovery requests and encrypted photo ID evidence.

Revision ID: 0017_factor_recovery
Revises: 0016_organization_lifecycle
"""

import sqlalchemy as sa

from alembic import op

revision = "0017_factor_recovery"
down_revision = "0016_organization_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice','factor_recovery','factor_recovery_reset')",
    )
    op.create_table(
        "uvse_factor_recovery_case",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=True),
        sa.Column("assignment_id", sa.Uuid(), nullable=True),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=24), server_default="requested", nullable=False),
        sa.Column("request_token_digest", sa.String(length=64), nullable=False),
        sa.Column("upload_token_digest", sa.String(length=64), nullable=True),
        sa.Column("email_code_digest", sa.String(length=64), nullable=False),
        sa.Column("reset_token_digest", sa.String(length=64), nullable=True),
        sa.Column("reset_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_factor_recovery_case_audience")
        ),
        sa.CheckConstraint(
            "state IN ('requested','under_review','approved','rejected','expired','completed')",
            name=op.f("ck_uvse_factor_recovery_case_state"),
        ),
        sa.CheckConstraint(
            "attempts BETWEEN 0 AND 5", name=op.f("ck_uvse_factor_recovery_case_attempts")
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name=op.f("ck_uvse_factor_recovery_case_expiry")
        ),
        sa.CheckConstraint(
            "version > 0 AND factor_revision > 0 AND security_version > 0",
            name=op.f("ck_uvse_factor_recovery_case_versions"),
        ),
        sa.CheckConstraint(
            "request_token_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_factor_recovery_case_request_digest"),
        ),
        sa.CheckConstraint(
            "upload_token_digest IS NULL OR upload_token_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_factor_recovery_case_upload_digest"),
        ),
        sa.CheckConstraint(
            "email_code_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_factor_recovery_case_email_digest"),
        ),
        sa.CheckConstraint(
            "reset_token_digest IS NULL OR reset_token_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_factor_recovery_case_reset_digest"),
        ),
        sa.CheckConstraint(
            "(audience = 'client' AND membership_id IS NOT NULL AND assignment_id IS NULL) OR "
            "(audience = 'admin' AND assignment_id IS NOT NULL AND membership_id IS NULL)",
            name=op.f("ck_uvse_factor_recovery_case_context"),
        ),
        sa.CheckConstraint(
            "(state = 'requested' AND submitted_at IS NULL) OR "
            "(state IN ('under_review','approved','rejected','completed') AND submitted_at IS NOT NULL) OR "
            "state = 'expired'",
            name=op.f("ck_uvse_factor_recovery_case_submission"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_factor_recovery_case_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["uvse_organization.id"],
            name=op.f("fk_uvse_factor_recovery_case_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            name=op.f("fk_uvse_factor_recovery_case_factor_id_uvse_mfa_factor"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_factor_recovery_case_membership_id_uvse_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            name=op.f("fk_uvse_factor_recovery_case_assignment_id_uvse_admin_assignment"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_factor_recovery_case")),
        sa.UniqueConstraint("id", "user_id", name=op.f("uq_uvse_factor_recovery_case_id_user_id")),
        sa.UniqueConstraint(
            "request_token_digest", name=op.f("uq_uvse_factor_recovery_case_request_token_digest")
        ),
        sa.UniqueConstraint(
            "upload_token_digest", name=op.f("uq_uvse_factor_recovery_case_upload_token_digest")
        ),
    )
    op.create_index(
        "uq_factor_recovery_open_subject",
        "uvse_factor_recovery_case",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('requested','under_review','approved')"),
    )
    op.create_index(
        op.f("ix_factor_recovery_review_queue"),
        "uvse_factor_recovery_case",
        ["organization_id", "state", "created_at"],
    )
    op.create_table(
        "uvse_factor_recovery_evidence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("byte_length", sa.Integer(), nullable=False),
        sa.Column("media_type", sa.String(length=32), nullable=False),
        sa.Column("width", sa.Integer(), nullable=False),
        sa.Column("height", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "byte_length BETWEEN 1 AND 4194304",
            name=op.f("ck_uvse_factor_recovery_evidence_byte_length"),
        ),
        sa.CheckConstraint(
            "media_type IN ('image/jpeg','image/png')",
            name=op.f("ck_uvse_factor_recovery_evidence_media_type"),
        ),
        sa.CheckConstraint(
            "width > 0 AND height > 0 AND width::bigint * height <= 16000000",
            name=op.f("ck_uvse_factor_recovery_evidence_dimensions"),
        ),
        sa.CheckConstraint(
            "sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_factor_recovery_evidence_sha256")
        ),
        sa.CheckConstraint(
            "octet_length(ciphertext) = byte_length + 28",
            name=op.f("ck_uvse_factor_recovery_evidence_ciphertext_length"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["uvse_factor_recovery_case.id"],
            name=op.f("fk_uvse_factor_recovery_evidence_case_id_uvse_factor_recovery_case"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "user_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            name=op.f("fk_uvse_factor_recovery_evidence_case_owner"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_factor_recovery_evidence_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_factor_recovery_evidence")),
        sa.UniqueConstraint("case_id", name=op.f("uq_uvse_factor_recovery_evidence_case_id")),
    )
    op.create_table(
        "uvse_factor_recovery_review",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "decision IN ('approved','rejected')",
            name=op.f("ck_uvse_factor_recovery_review_decision"),
        ),
        sa.CheckConstraint(
            "reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'",
            name=op.f("ck_uvse_factor_recovery_review_reason_code"),
        ),
        sa.CheckConstraint(
            "reviewer_id <> subject_id",
            name=op.f("ck_uvse_factor_recovery_review_independent_reviewer"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_factor_recovery_review_version")),
        sa.ForeignKeyConstraint(
            ["case_id", "subject_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            name=op.f("fk_uvse_factor_recovery_review_case_subject"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_factor_recovery_review_reviewer_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_factor_recovery_review")),
        sa.UniqueConstraint("case_id", name=op.f("uq_uvse_factor_recovery_review_case_id")),
    )
    op.execute(
        "CREATE TRIGGER uvse_factor_recovery_review_immutable BEFORE UPDATE OR DELETE ON uvse_factor_recovery_review FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_factor_recovery_review_no_truncate BEFORE TRUNCATE ON uvse_factor_recovery_review FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.create_table(
        "uvse_factor_recovery_enrollment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_token_digest", sa.String(length=64), nullable=False),
        sa.Column("sealed_secret", sa.Text(), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("recovery_bundle_id", sa.Uuid(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "state IN ('pending','verified','acknowledged','expired')",
            name=op.f("ck_uvse_factor_recovery_enrollment_state"),
        ),
        sa.CheckConstraint(
            "attempts BETWEEN 0 AND 5",
            name=op.f("ck_uvse_factor_recovery_enrollment_attempts"),
        ),
        sa.CheckConstraint(
            "version > 0 AND factor_revision > 0 AND security_version > 0",
            name=op.f("ck_uvse_factor_recovery_enrollment_versions"),
        ),
        sa.CheckConstraint(
            "enrollment_token_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_factor_recovery_enrollment_token_digest"),
        ),
        sa.CheckConstraint(
            "length(sealed_secret) > 0",
            name=op.f("ck_uvse_factor_recovery_enrollment_sealed_secret"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "user_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            name=op.f("fk_uvse_factor_recovery_enrollment_case_owner"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            name=op.f("fk_uvse_factor_recovery_enrollment_factor_owner"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["recovery_bundle_id"],
            ["uvse_mfa_recovery_bundle.id"],
            name=op.f(
                "fk_uvse_factor_recovery_enrollment_recovery_bundle_id_uvse_mfa_recovery_bundle"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_factor_recovery_enrollment")),
        sa.UniqueConstraint("case_id", name=op.f("uq_uvse_factor_recovery_enrollment_case_id")),
        sa.UniqueConstraint(
            "enrollment_id", name=op.f("uq_uvse_factor_recovery_enrollment_enrollment_id")
        ),
        sa.UniqueConstraint(
            "enrollment_token_digest",
            name=op.f("uq_uvse_factor_recovery_enrollment_enrollment_token_digest"),
        ),
    )


def downgrade() -> None:
    op.drop_table("uvse_factor_recovery_enrollment")
    op.execute(
        "DROP TRIGGER uvse_factor_recovery_review_no_truncate ON uvse_factor_recovery_review"
    )
    op.execute("DROP TRIGGER uvse_factor_recovery_review_immutable ON uvse_factor_recovery_review")
    op.drop_table("uvse_factor_recovery_review")
    op.drop_table("uvse_factor_recovery_evidence")
    op.drop_index(op.f("ix_factor_recovery_review_queue"), table_name="uvse_factor_recovery_case")
    op.drop_index("uq_factor_recovery_open_subject", table_name="uvse_factor_recovery_case")
    op.drop_table("uvse_factor_recovery_case")
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice')",
    )
