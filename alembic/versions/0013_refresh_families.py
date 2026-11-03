"""Owned refresh lineage and access credential generations.

Revision ID: 0013_refresh_families
Revises: 0012_login_challenges
"""

import sqlalchemy as sa

from alembic import op

revision = "0013_refresh_families"
down_revision = "0012_login_challenges"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "uvse_session",
        sa.Column("credential_generation", sa.BigInteger(), server_default="1", nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_uvse_session_credential_generation"), "uvse_session", "credential_generation > 0"
    )
    op.create_unique_constraint(
        "uq_session_refresh_owner",
        "uvse_session",
        ["id", "user_id", "audience", "purpose", "security_version"],
    )
    op.create_unique_constraint("uq_mfa_factor_owner", "uvse_mfa_factor", ["id", "user_id"])
    op.create_table(
        "uvse_refresh_family",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(16), nullable=False),
        sa.Column("purpose", sa.String(16), server_default="business", nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("factor_id", sa.Uuid(), nullable=False),
        sa.Column("factor_revision", sa.Integer(), nullable=False),
        sa.Column("authenticated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_refreshed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(32), nullable=True),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("device_label", sa.String(80), nullable=True),
        sa.Column("device_platform", sa.String(16), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_refresh_family")),
        sa.UniqueConstraint("session_id", name=op.f("uq_uvse_refresh_family_session_id")),
        sa.ForeignKeyConstraint(
            ["session_id", "user_id", "audience", "purpose", "security_version"],
            [
                "uvse_session.id",
                "uvse_session.user_id",
                "uvse_session.audience",
                "uvse_session.purpose",
                "uvse_session.security_version",
            ],
            name="fk_refresh_family_session_owner",
        ),
        sa.ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            name="fk_refresh_family_factor_owner",
        ),
        sa.CheckConstraint("purpose = 'business'", name=op.f("ck_uvse_refresh_family_purpose")),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_refresh_family_audience")
        ),
        sa.CheckConstraint(
            "security_version > 0 AND factor_revision > 0 AND version > 0",
            name=op.f("ck_uvse_refresh_family_versions"),
        ),
        sa.CheckConstraint(
            "authenticated_at <= created_at AND created_at < idle_expires_at AND idle_expires_at <= absolute_expires_at",
            name=op.f("ck_uvse_refresh_family_deadlines"),
        ),
        sa.CheckConstraint(
            "last_refreshed_at >= created_at AND last_refreshed_at < idle_expires_at",
            name=op.f("ck_uvse_refresh_family_last_refresh"),
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revocation_reason IS NULL)",
            name=op.f("ck_uvse_refresh_family_revocation"),
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name=op.f("ck_uvse_refresh_family_revocation_time"),
        ),
        sa.CheckConstraint(
            "revocation_reason IS NULL OR revocation_reason IN ('refresh_reused','user_revoked','security_changed')",
            name=op.f("ck_uvse_refresh_family_reason"),
        ),
        sa.CheckConstraint(
            "device_platform IS NULL OR device_platform IN ('android','ios','web')",
            name=op.f("ck_uvse_refresh_family_platform"),
        ),
    )
    op.create_index(
        "ix_refresh_family_user_audience",
        "uvse_refresh_family",
        ["user_id", "audience", "created_at", "id"],
    )
    op.create_table(
        "uvse_refresh_token",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("family_id", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("token_digest", sa.String(64), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=True),
        sa.Column("parent_generation", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_refresh_token")),
        sa.UniqueConstraint("token_digest", name=op.f("uq_uvse_refresh_token_token_digest")),
        sa.UniqueConstraint("parent_id", name=op.f("uq_uvse_refresh_token_parent_id")),
        sa.UniqueConstraint("family_id", "generation", name="uq_refresh_token_generation"),
        sa.UniqueConstraint("id", "family_id", "generation", name="uq_refresh_token_parent_owner"),
        sa.ForeignKeyConstraint(
            ["family_id"],
            ["uvse_refresh_family.id"],
            name=op.f("fk_uvse_refresh_token_family_id_uvse_refresh_family"),
        ),
        sa.ForeignKeyConstraint(
            ["parent_id", "family_id", "parent_generation"],
            [
                "uvse_refresh_token.id",
                "uvse_refresh_token.family_id",
                "uvse_refresh_token.generation",
            ],
            name="fk_refresh_token_parent_owner",
        ),
        sa.CheckConstraint("generation > 0", name=op.f("ck_uvse_refresh_token_generation")),
        sa.CheckConstraint(
            "(generation = 1 AND parent_id IS NULL AND parent_generation IS NULL) OR (generation > 1 AND parent_id IS NOT NULL AND parent_generation IS NOT NULL AND parent_generation = generation - 1)",
            name=op.f("ck_uvse_refresh_token_lineage"),
        ),
        sa.CheckConstraint(
            "token_digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_uvse_refresh_token_digest")
        ),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_uvse_refresh_token_expiry")),
        sa.CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= created_at AND consumed_at < expires_at)",
            name=op.f("ck_uvse_refresh_token_consumption"),
        ),
    )
    op.create_index(
        "uq_refresh_token_current",
        "uvse_refresh_token",
        ["family_id"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL"),
    )

    op.execute("""
        CREATE FUNCTION uvse_guard_refresh_family() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $$
        BEGIN
          IF ROW(NEW.id,NEW.session_id,NEW.user_id,NEW.audience,NEW.purpose,
                 NEW.security_version,NEW.factor_id,NEW.factor_revision,
                 NEW.authenticated_at,NEW.created_at,NEW.absolute_expires_at)
             IS DISTINCT FROM
             ROW(OLD.id,OLD.session_id,OLD.user_id,OLD.audience,OLD.purpose,
                 OLD.security_version,OLD.factor_id,OLD.factor_revision,
                 OLD.authenticated_at,OLD.created_at,OLD.absolute_expires_at) THEN
            RAISE EXCEPTION 'refresh family authentication binding is immutable'
              USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END; $$
    """)
    op.execute(
        "CREATE TRIGGER uvse_refresh_family_immutable BEFORE UPDATE ON uvse_refresh_family FOR EACH ROW EXECUTE FUNCTION uvse_guard_refresh_family()"
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.get_isolation_level() != "READ COMMITTED":
        raise RuntimeError(
            "Refresh downgrade requires READ COMMITTED isolation for its lineage guard"
        )
    # Serialize the guard with attachment; a snapshot taken before a concurrent
    # insert commits must never authorize dropping its replay evidence.
    op.execute("LOCK TABLE uvse_refresh_family IN ACCESS EXCLUSIVE MODE")
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM uvse_refresh_family)")):
        raise RuntimeError("Refresh lineage exists; refusing to discard replay evidence")
    op.drop_index("uq_refresh_token_current", table_name="uvse_refresh_token")
    op.drop_table("uvse_refresh_token")
    op.drop_index("ix_refresh_family_user_audience", table_name="uvse_refresh_family")
    op.drop_table("uvse_refresh_family")
    op.execute("DROP FUNCTION uvse_guard_refresh_family()")
    op.drop_constraint("uq_mfa_factor_owner", "uvse_mfa_factor", type_="unique")
    op.drop_constraint("uq_session_refresh_owner", "uvse_session", type_="unique")
    op.drop_constraint(op.f("ck_uvse_session_credential_generation"), "uvse_session", type_="check")
    op.drop_column("uvse_session", "credential_generation")
