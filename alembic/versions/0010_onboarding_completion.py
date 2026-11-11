"""FastAPI-owned onboarding_completion persistence.

Revision ID: 0010_onboarding_completion
Revises: 0009_onboarding_binding
"""

import sqlalchemy as sa

from alembic import op

revision = "0010_onboarding_completion"
down_revision = "0009_onboarding_binding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint("uq_session_id_user", "uvse_session", ["id", "user_id"])
    op.create_table(
        "uvse_onboarding_completion",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("source_type", sa.String(length=16), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("invitation_id", sa.Uuid(), nullable=True),
        sa.Column("binding_id", sa.Uuid(), nullable=True),
        sa.Column("bootstrap_audit_id", sa.Uuid(), nullable=True),
        sa.Column("membership_id", sa.Uuid(), nullable=True),
        sa.Column("assignment_id", sa.Uuid(), nullable=True),
        sa.Column("platform_grant_id", sa.Uuid(), nullable=True),
        sa.Column("target_role", sa.String(length=32), nullable=False),
        sa.Column("invitation_revision", sa.Integer(), nullable=True),
        sa.Column("placement_version", sa.Integer(), nullable=True),
        sa.Column("confirmed_state_version", sa.BigInteger(), nullable=False),
        sa.Column("confirmed_evidence_digest", sa.String(length=64), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("confirmation_session_id", sa.Uuid(), nullable=False),
        sa.Column("key_digest", sa.String(length=64), nullable=False),
        sa.Column("request_fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(source_type='invitation' AND invitation_id IS NOT NULL AND binding_id IS NOT NULL AND bootstrap_audit_id IS NULL AND organization_id IS NOT NULL AND invitation_revision IS NOT NULL AND invitation_revision > 0 AND placement_version IS NOT NULL AND placement_version > 0 AND platform_grant_id IS NULL AND ((audience='client' AND target_role='member' AND membership_id IS NOT NULL AND assignment_id IS NULL) OR (audience='admin' AND target_role IN ('foundation_admin','branch_admin','cbo_admin','group_leader') AND membership_id IS NULL AND assignment_id IS NOT NULL))) OR (source_type='bootstrap' AND audience='admin' AND target_role='platform_admin' AND invitation_id IS NULL AND binding_id IS NULL AND bootstrap_audit_id IS NOT NULL AND organization_id IS NULL AND invitation_revision IS NULL AND placement_version IS NULL AND membership_id IS NULL AND assignment_id IS NULL AND platform_grant_id IS NOT NULL)",
            name=op.f("ck_uvse_onboarding_completion_source_authority"),
        ),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_onboarding_completion_audience")
        ),
        sa.CheckConstraint(
            "confirmed_evidence_digest ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_onboarding_completion_evidence_digest"),
        ),
        sa.CheckConstraint(
            "key_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_onboarding_completion_key_digest")
        ),
        sa.CheckConstraint(
            "request_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_uvse_onboarding_completion_fingerprint"),
        ),
        sa.CheckConstraint(
            "confirmed_state_version > 0 AND security_version > 0",
            name=op.f("ck_uvse_onboarding_completion_versions"),
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            name=op.f("fk_uvse_onboarding_completion_assignment_id_uvse_admin_assignment"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["binding_id"],
            ["uvse_onboarding_binding.id"],
            name=op.f("fk_uvse_onboarding_completion_binding_id_uvse_onboarding_binding"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["bootstrap_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_onboarding_completion_bootstrap_audit_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["confirmation_session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            name=op.f("fk_uvse_onboarding_completion_confirmation_session_id_uvse_session"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["invitation_id", "user_id"],
            ["uvse_registration_receipt.invitation_id", "uvse_registration_receipt.user_id"],
            name=op.f("fk_uvse_onboarding_completion_invitation_id_uvse_registration_receipt"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_onboarding_completion_membership_id_uvse_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["uvse_organization.id"],
            name=op.f("fk_uvse_onboarding_completion_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["platform_grant_id", "user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
            name=op.f("fk_uvse_onboarding_completion_platform_grant_id_uvse_platform_grant"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_onboarding_completion_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_onboarding_completion")),
        sa.UniqueConstraint("id", "user_id", name=op.f("uq_uvse_onboarding_completion_id")),
        sa.UniqueConstraint("key_digest", name=op.f("uq_uvse_onboarding_completion_key_digest")),
        sa.UniqueConstraint("user_id", name=op.f("uq_uvse_onboarding_completion_user_id")),
    )
    op.execute(
        "CREATE TRIGGER uvse_onboarding_completion_immutable BEFORE UPDATE OR DELETE ON uvse_onboarding_completion FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_onboarding_completion_no_truncate BEFORE TRUNCATE ON uvse_onboarding_completion FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    op.drop_table("uvse_onboarding_completion")
    op.drop_constraint("uq_session_id_user", "uvse_session", type_="unique")
