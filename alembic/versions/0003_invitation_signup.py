"""Invitation-only signup, immutable consent and durable proof delivery.

Revision ID: 0003_invitation_signup
Revises: 0002_organization_identity
"""

import sqlalchemy as sa

from alembic import op

revision = "0003_invitation_signup"
down_revision = "0002_organization_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_legal_document",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("document_type", sa.String(length=32), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column(
            "published_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("operator_id", sa.Uuid(), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "content_hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_legal_document_content_hash")
        ),
        sa.CheckConstraint(
            "document_type IN ('privacy_policy','terms_of_service')",
            name=op.f("ck_uvse_legal_document_document_type"),
        ),
        sa.CheckConstraint(
            "length(btrim(content)) > 0 AND octet_length(content) <= 1048576",
            name=op.f("ck_uvse_legal_document_content"),
        ),
        sa.CheckConstraint(
            "length(reason_code) BETWEEN 1 AND 64", name=op.f("ck_uvse_legal_document_reason_code")
        ),
        sa.CheckConstraint(
            "title = btrim(title) AND length(title) BETWEEN 1 AND 200",
            name=op.f("ck_uvse_legal_document_title"),
        ),
        sa.CheckConstraint(
            "version = btrim(version) AND length(version) BETWEEN 1 AND 64",
            name=op.f("ck_uvse_legal_document_version"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_legal_document")),
        sa.UniqueConstraint("document_type", "version", name="uq_legal_document_type_version"),
        sa.UniqueConstraint(
            "id",
            "document_type",
            "version",
            "content_hash",
            name="uq_legal_document_exact_reference",
        ),
        sa.UniqueConstraint("id", "document_type", name="uq_legal_document_id_type"),
    )
    op.create_table(
        "uvse_rate_limit_bucket",
        sa.Column("key_digest", sa.String(length=64), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("reset_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "key_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_rate_limit_bucket_key_digest")
        ),
        sa.CheckConstraint("attempts >= 0", name=op.f("ck_uvse_rate_limit_bucket_attempts")),
        sa.PrimaryKeyConstraint("key_digest", name=op.f("pk_uvse_rate_limit_bucket")),
    )
    op.create_index("ix_uvse_rate_limit_bucket_reset_at", "uvse_rate_limit_bucket", ["reset_at"])
    op.create_table(
        "uvse_consent_evidence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("document_id", sa.Uuid(), nullable=False),
        sa.Column("document_type", sa.String(length=32), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "accepted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["document_id", "document_type", "version", "content_hash"],
            [
                "uvse_legal_document.id",
                "uvse_legal_document.document_type",
                "uvse_legal_document.version",
                "uvse_legal_document.content_hash",
            ],
            name="fk_consent_exact_legal_reference",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_consent_evidence_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_consent_evidence")),
        sa.UniqueConstraint("user_id", "document_id", name="uq_consent_user_document"),
    )
    op.create_index(
        op.f("ix_uvse_consent_evidence_user_id"), "uvse_consent_evidence", ["user_id"], unique=False
    )
    op.create_table(
        "uvse_current_legal",
        sa.Column("document_type", sa.String(length=32), nullable=False),
        sa.Column("document_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "document_type IN ('privacy_policy','terms_of_service')",
            name=op.f("ck_uvse_current_legal_document_type"),
        ),
        sa.ForeignKeyConstraint(
            ["document_id", "document_type"],
            ["uvse_legal_document.id", "uvse_legal_document.document_type"],
            name="fk_current_legal_document_type",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("document_type", name=op.f("pk_uvse_current_legal")),
    )
    op.create_table(
        "uvse_email_verification_challenge",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("contact_digest", sa.String(length=64), nullable=False),
        sa.Column("code_digest", sa.String(length=64), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "audience IN ('client','admin')",
            name=op.f("ck_uvse_email_verification_challenge_audience"),
        ),
        sa.CheckConstraint(
            "code_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_email_verification_challenge_code_digest"),
        ),
        sa.CheckConstraint(
            "contact_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_email_verification_challenge_contact_digest"),
        ),
        sa.CheckConstraint(
            "attempts BETWEEN 0 AND 5", name=op.f("ck_uvse_email_verification_challenge_attempts")
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR invalidated_at IS NULL",
            name=op.f("ck_uvse_email_verification_challenge_terminal"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name=op.f("ck_uvse_email_verification_challenge_expiry")
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_email_verification_challenge_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_email_verification_challenge")),
    )
    op.create_index(
        op.f("ix_uvse_email_verification_challenge_user_id"),
        "uvse_email_verification_challenge",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "uq_email_verification_current",
        "uvse_email_verification_challenge",
        ["user_id", "audience"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL AND invalidated_at IS NULL"),
    )
    op.create_table(
        "uvse_email_delivery",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("outbox_id", sa.Uuid(), nullable=False),
        sa.Column("resource_type", sa.String(length=80), nullable=False),
        sa.Column("resource_id", sa.Uuid(), nullable=False),
        sa.Column("template", sa.String(length=32), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("sealed_payload", sa.Text(), nullable=True),
        sa.Column("state", sa.String(length=32), server_default="queued", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider_message_id", sa.String(length=160), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "(state = 'queued' AND sealed_payload IS NOT NULL) OR (state <> 'queued' AND sealed_payload IS NULL)",
            name=op.f("ck_uvse_email_delivery_private_payload"),
        ),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_email_delivery_audience")
        ),
        sa.CheckConstraint(
            "state IN ('queued','provider_accepted','local_delivered','dead_letter','cancelled')",
            name=op.f("ck_uvse_email_delivery_state"),
        ),
        sa.CheckConstraint(
            "template IN ('invitation','verify_email')",
            name=op.f("ck_uvse_email_delivery_template"),
        ),
        sa.CheckConstraint("attempts >= 0", name=op.f("ck_uvse_email_delivery_attempts")),
        sa.CheckConstraint(
            "valid_until > created_at", name=op.f("ck_uvse_email_delivery_validity")
        ),
        sa.ForeignKeyConstraint(
            ["outbox_id"],
            ["uvse_outbox.id"],
            name=op.f("fk_uvse_email_delivery_outbox_id_uvse_outbox"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_email_delivery")),
        sa.UniqueConstraint("outbox_id", name=op.f("uq_uvse_email_delivery_outbox_id")),
    )
    op.create_index(
        "ix_email_delivery_resource",
        "uvse_email_delivery",
        ["resource_type", "resource_id"],
        unique=False,
    )
    op.create_table(
        "uvse_invitation",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("recipient_email", sa.String(length=254), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("target_role", sa.String(length=32), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_kind", sa.String(length=16), nullable=False),
        sa.Column("issuer_user_id", sa.Uuid(), nullable=False),
        sa.Column("issuer_assignment_id", sa.Uuid(), nullable=True),
        sa.Column("issuer_platform_grant_id", sa.Uuid(), nullable=True),
        sa.Column("proof_digest", sa.String(length=64), nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_by", sa.Uuid(), nullable=True),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("latest_delivery_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "(state = 'accepted' AND accepted_by IS NOT NULL AND accepted_at IS NOT NULL) OR (state <> 'accepted' AND accepted_by IS NULL AND accepted_at IS NULL)",
            name=op.f("ck_uvse_invitation_acceptance"),
        ),
        sa.CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name=op.f("ck_uvse_invitation_revocation"),
        ),
        sa.CheckConstraint(
            "(target_role = 'member' AND audience = 'client' AND organization_kind IN ('cbo','group')) OR (target_role = 'foundation_admin' AND audience = 'admin' AND organization_kind = 'foundation') OR (target_role = 'branch_admin' AND audience = 'admin' AND organization_kind = 'branch') OR (target_role = 'cbo_admin' AND audience = 'admin' AND organization_kind = 'cbo') OR (target_role = 'group_leader' AND audience = 'admin' AND organization_kind = 'group')",
            name=op.f("ck_uvse_invitation_role_scope_audience"),
        ),
        sa.CheckConstraint(
            "proof_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_invitation_proof_digest")
        ),
        sa.CheckConstraint(
            "state IN ('pending','accepted','revoked')", name=op.f("ck_uvse_invitation_state")
        ),
        sa.CheckConstraint(
            "(issuer_assignment_id IS NOT NULL AND issuer_platform_grant_id IS NULL) OR (issuer_assignment_id IS NULL AND issuer_platform_grant_id IS NOT NULL)",
            name=op.f("ck_uvse_invitation_issuer_authority"),
        ),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_uvse_invitation_expiry")),
        sa.CheckConstraint(
            "recipient_email = lower(btrim(recipient_email)) AND length(recipient_email) BETWEEN 3 AND 254",
            name=op.f("ck_uvse_invitation_recipient_email"),
        ),
        sa.CheckConstraint("revision > 0", name=op.f("ck_uvse_invitation_revision")),
        sa.ForeignKeyConstraint(
            ["accepted_by"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_invitation_accepted_by_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["issuer_assignment_id", "issuer_user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            name=op.f("fk_uvse_invitation_issuer_assignment_id_uvse_admin_assignment"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["issuer_platform_grant_id", "issuer_user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
            name=op.f("fk_uvse_invitation_issuer_platform_grant_id_uvse_platform_grant"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["issuer_user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_invitation_issuer_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["latest_delivery_id"],
            ["uvse_email_delivery.id"],
            name=op.f("fk_uvse_invitation_latest_delivery_id_uvse_email_delivery"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_invitation_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_invitation")),
        sa.UniqueConstraint("proof_digest", name=op.f("uq_uvse_invitation_proof_digest")),
    )
    op.create_index(
        "ix_invitation_organization_created",
        "uvse_invitation",
        ["organization_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "uvse_registration_receipt",
        sa.Column("invitation_id", sa.Uuid(), nullable=False),
        sa.Column("key_digest", sa.String(length=64), nullable=False),
        sa.Column("request_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "key_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_registration_receipt_key_digest")
        ),
        sa.CheckConstraint(
            "request_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_registration_receipt_request_fingerprint"),
        ),
        sa.ForeignKeyConstraint(
            ["invitation_id"],
            ["uvse_invitation.id"],
            name=op.f("fk_uvse_registration_receipt_invitation_id_uvse_invitation"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_registration_receipt_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("invitation_id", name=op.f("pk_uvse_registration_receipt")),
        sa.UniqueConstraint("key_digest", name="uq_registration_key_digest"),
        sa.UniqueConstraint("user_id", name=op.f("uq_uvse_registration_receipt_user_id")),
    )

    for table in ("uvse_legal_document", "uvse_consent_evidence", "uvse_registration_receipt"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
        )


def downgrade() -> None:
    op.drop_table("uvse_registration_receipt")
    op.drop_index("ix_invitation_organization_created", table_name="uvse_invitation")
    op.drop_table("uvse_invitation")
    op.drop_index("ix_email_delivery_resource", table_name="uvse_email_delivery")
    op.drop_table("uvse_email_delivery")
    op.drop_index(
        "uq_email_verification_current",
        table_name="uvse_email_verification_challenge",
        postgresql_where=sa.text("consumed_at IS NULL AND invalidated_at IS NULL"),
    )
    op.drop_index(
        op.f("ix_uvse_email_verification_challenge_user_id"),
        table_name="uvse_email_verification_challenge",
    )
    op.drop_table("uvse_email_verification_challenge")
    op.drop_table("uvse_current_legal")
    op.drop_index(op.f("ix_uvse_consent_evidence_user_id"), table_name="uvse_consent_evidence")
    op.drop_table("uvse_consent_evidence")
    op.drop_table("uvse_rate_limit_bucket")
    op.drop_table("uvse_legal_document")
