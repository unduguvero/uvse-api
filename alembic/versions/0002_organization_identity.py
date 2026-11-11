"""Owned organization, identity, credentials and session foundations.

Revision ID: 0002_organization_identity
Revises: 0001_foundation
"""

import sqlalchemy as sa

from alembic import op

revision = "0002_organization_identity"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_identity",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("security_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status <> 'active' OR activated_at IS NOT NULL",
            name=op.f("ck_uvse_identity_activation"),
        ),
        sa.CheckConstraint(
            "status IN ('pending','active','suspended','closed')",
            name=op.f("ck_uvse_identity_status"),
        ),
        sa.CheckConstraint(
            "email = lower(btrim(email)) AND length(email) BETWEEN 3 AND 254",
            name=op.f("ck_uvse_identity_email"),
        ),
        sa.CheckConstraint("security_version > 0", name=op.f("ck_uvse_identity_security_version")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_identity")),
        sa.UniqueConstraint("email", name=op.f("uq_uvse_identity_email")),
    )
    op.create_table(
        "uvse_organization",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=True),
        sa.Column("parent_kind", sa.String(length=16), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="active", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(kind = 'foundation' AND parent_id IS NULL AND parent_kind IS NULL) OR (kind = 'branch' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'foundation') OR (kind = 'cbo' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'branch') OR (kind = 'group' AND parent_id IS NOT NULL AND parent_kind IS NOT NULL AND parent_kind = 'cbo')",
            name=op.f("ck_uvse_organization_hierarchy"),
        ),
        sa.CheckConstraint(
            "state IN ('active','inactive')", name=op.f("ck_uvse_organization_state")
        ),
        sa.CheckConstraint("length(trim(name)) > 0", name=op.f("ck_uvse_organization_name")),
        sa.ForeignKeyConstraint(
            ["parent_id", "parent_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_organization_parent_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_organization")),
        sa.UniqueConstraint("id", "kind", name="uq_organization_id_kind"),
        sa.UniqueConstraint("id", "parent_id", name="uq_organization_id_parent"),
    )
    op.create_table(
        "uvse_admin_assignment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("scope_kind", sa.String(length=16), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column(
            "starts_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "(role = 'foundation_admin' AND scope_kind = 'foundation') OR (role = 'branch_admin' AND scope_kind = 'branch') OR (role = 'cbo_admin' AND scope_kind = 'cbo') OR (role = 'group_leader' AND scope_kind = 'group')",
            name=op.f("ck_uvse_admin_assignment_role_scope"),
        ),
        sa.CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name=op.f("ck_uvse_admin_assignment_revocation"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','active','revoked')", name=op.f("ck_uvse_admin_assignment_state")
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > starts_at",
            name=op.f("ck_uvse_admin_assignment_validity"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_admin_assignment_version")),
        sa.ForeignKeyConstraint(
            ["organization_id", "scope_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_admin_assignment_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_admin_assignment_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_admin_assignment")),
        sa.UniqueConstraint("id", "user_id", name=op.f("uq_uvse_admin_assignment_id")),
    )
    op.create_index(
        "uq_admin_assignment_current",
        "uvse_admin_assignment",
        ["user_id", "role", "organization_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('pending','active')"),
    )
    op.create_table(
        "uvse_membership",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_kind", sa.String(length=16), server_default="cbo", nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=True),
        sa.Column("group_parent_id", sa.Uuid(), nullable=True),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column(
            "starts_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "(state = 'revoked') = (revoked_at IS NOT NULL)",
            name=op.f("ck_uvse_membership_revocation"),
        ),
        sa.CheckConstraint("cbo_kind = 'cbo'", name=op.f("ck_uvse_membership_cbo_kind")),
        sa.CheckConstraint(
            "state IN ('pending','active','revoked')", name=op.f("ck_uvse_membership_state")
        ),
        sa.CheckConstraint(
            "(group_id IS NULL AND group_parent_id IS NULL) OR (group_id IS NOT NULL AND group_parent_id IS NOT NULL AND group_parent_id = cbo_id)",
            name=op.f("ck_uvse_membership_group_parent"),
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > starts_at", name=op.f("ck_uvse_membership_validity")
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_membership_version")),
        sa.ForeignKeyConstraint(
            ["cbo_id", "cbo_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_membership_cbo_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["group_id", "group_parent_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_uvse_membership_group_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_membership_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_membership")),
        sa.UniqueConstraint("id", "user_id", name=op.f("uq_uvse_membership_id")),
    )
    op.create_index(
        "uq_membership_current",
        "uvse_membership",
        ["user_id", "cbo_id", "group_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('pending','active')"),
        postgresql_nulls_not_distinct=True,
    )
    op.create_table(
        "uvse_password_credential",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("hash_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "password_hash LIKE '$argon2id$%'",
            name=op.f("ck_uvse_password_credential_hash_algorithm"),
        ),
        sa.CheckConstraint(
            "hash_version = 1", name=op.f("ck_uvse_password_credential_hash_version")
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_password_credential_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_password_credential")),
    )
    op.create_table(
        "uvse_platform_grant",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(), server_default="pending", nullable=False),
        sa.Column(
            "starts_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'revoked') = (revoked_at IS NOT NULL)",
            name=op.f("ck_uvse_platform_grant_revocation"),
        ),
        sa.CheckConstraint(
            "status IN ('pending','active','revoked')", name=op.f("ck_uvse_platform_grant_status")
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > starts_at",
            name=op.f("ck_uvse_platform_grant_expiry"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_platform_grant_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_platform_grant")),
        sa.UniqueConstraint("id", "user_id", name=op.f("uq_uvse_platform_grant_id")),
    )
    op.create_index(
        "uq_uvse_platform_grant_current",
        "uvse_platform_grant",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("status <> 'revoked'"),
    )
    op.create_table(
        "uvse_bootstrap_reservation",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("grant_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("id = 1", name=op.f("ck_uvse_bootstrap_reservation_singleton")),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_bootstrap_reservation_audit_record_id_uvse_audit_record"),
        ),
        sa.ForeignKeyConstraint(
            ["grant_id"],
            ["uvse_platform_grant.id"],
            name=op.f("fk_uvse_bootstrap_reservation_grant_id_uvse_platform_grant"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_bootstrap_reservation_user_id_uvse_identity"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_bootstrap_reservation")),
        sa.UniqueConstraint("grant_id", name=op.f("uq_uvse_bootstrap_reservation_grant_id")),
        sa.UniqueConstraint("user_id", name=op.f("uq_uvse_bootstrap_reservation_user_id")),
    )
    op.create_table(
        "uvse_session",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("assignment_id", sa.Uuid(), nullable=True),
        sa.Column("platform_grant_id", sa.Uuid(), nullable=True),
        sa.Column("membership_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "(purpose = 'onboarding' AND assignment_id IS NULL AND platform_grant_id IS NULL AND membership_id IS NULL) OR (purpose = 'business' AND audience = 'admin' AND membership_id IS NULL AND ((assignment_id IS NOT NULL AND platform_grant_id IS NULL) OR (assignment_id IS NULL AND platform_grant_id IS NOT NULL))) OR (purpose = 'business' AND audience = 'client' AND membership_id IS NOT NULL AND assignment_id IS NULL AND platform_grant_id IS NULL)",
            name=op.f("ck_uvse_session_authority_binding"),
        ),
        sa.CheckConstraint("audience IN ('client','admin')", name=op.f("ck_uvse_session_audience")),
        sa.CheckConstraint(
            "purpose IN ('onboarding','business')", name=op.f("ck_uvse_session_purpose")
        ),
        sa.CheckConstraint(
            "token_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_session_token_digest")
        ),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_uvse_session_expiry")),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name=op.f("ck_uvse_session_revocation_time"),
        ),
        sa.CheckConstraint("security_version > 0", name=op.f("ck_uvse_session_security_version")),
        sa.ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            name=op.f("fk_uvse_session_assignment_id_uvse_admin_assignment"),
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_session_membership_id_uvse_membership"),
        ),
        sa.ForeignKeyConstraint(
            ["platform_grant_id", "user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
            name=op.f("fk_uvse_session_platform_grant_id_uvse_platform_grant"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["uvse_identity.id"], name=op.f("fk_uvse_session_user_id_uvse_identity")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_session")),
        sa.UniqueConstraint("token_digest", name=op.f("uq_uvse_session_token_digest")),
    )
    op.create_index(op.f("ix_uvse_session_user_id"), "uvse_session", ["user_id"], unique=False)

    op.execute("""
        CREATE FUNCTION uvse_reject_bootstrap_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'bootstrap reservation is permanent' USING ERRCODE = '55000';
        END;
        $$
    """)
    op.execute(
        "CREATE TRIGGER uvse_bootstrap_no_mutation BEFORE UPDATE OR DELETE ON uvse_bootstrap_reservation FOR EACH ROW EXECUTE FUNCTION uvse_reject_bootstrap_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_bootstrap_no_truncate BEFORE TRUNCATE ON uvse_bootstrap_reservation FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_bootstrap_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER uvse_bootstrap_no_mutation ON uvse_bootstrap_reservation")
    op.execute("DROP TRIGGER uvse_bootstrap_no_truncate ON uvse_bootstrap_reservation")
    op.execute("DROP FUNCTION uvse_reject_bootstrap_mutation()")
    op.drop_index(op.f("ix_uvse_session_user_id"), table_name="uvse_session")
    op.drop_table("uvse_session")
    op.drop_table("uvse_bootstrap_reservation")
    op.drop_index(
        "uq_uvse_platform_grant_current",
        table_name="uvse_platform_grant",
        postgresql_where=sa.text("status <> 'revoked'"),
    )
    op.drop_table("uvse_platform_grant")
    op.drop_table("uvse_password_credential")
    op.drop_index(
        "uq_membership_current",
        table_name="uvse_membership",
        postgresql_where=sa.text("state IN ('pending','active')"),
        postgresql_nulls_not_distinct=True,
    )
    op.drop_table("uvse_membership")
    op.drop_index(
        "uq_admin_assignment_current",
        table_name="uvse_admin_assignment",
        postgresql_where=sa.text("state IN ('pending','active')"),
    )
    op.drop_table("uvse_admin_assignment")
    op.drop_table("uvse_organization")
    op.drop_table("uvse_identity")
