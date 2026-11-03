"""FastAPI-owned completion_recovery persistence.

Revision ID: 0011_completion_recovery
Revises: 0010_onboarding_completion
"""

import sqlalchemy as sa

from alembic import op

revision = "0011_completion_recovery"
down_revision = "0010_onboarding_completion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "uvse_session",
        "purpose",
        existing_type=sa.String(16),
        type_=sa.String(32),
        existing_nullable=False,
    )
    op.drop_constraint(op.f("ck_uvse_session_purpose"), "uvse_session", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_session_purpose"),
        "uvse_session",
        "purpose IN ('onboarding','business','activation_recovery')",
    )
    op.drop_constraint(op.f("ck_uvse_session_authority_binding"), "uvse_session", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_session_authority_binding"),
        "uvse_session",
        "(purpose IN ('onboarding','activation_recovery') AND assignment_id IS NULL AND platform_grant_id IS NULL AND membership_id IS NULL) OR (purpose='business' AND audience='admin' AND membership_id IS NULL AND ((assignment_id IS NOT NULL AND platform_grant_id IS NULL) OR (assignment_id IS NULL AND platform_grant_id IS NOT NULL))) OR (purpose='business' AND audience='client' AND membership_id IS NOT NULL AND assignment_id IS NULL AND platform_grant_id IS NULL)",
    )
    op.create_table(
        "uvse_completion_recovery_challenge",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("completion_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "audience IN ('client','admin')",
            name=op.f("ck_uvse_completion_recovery_challenge_audience"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name=op.f("ck_uvse_completion_recovery_challenge_expiry"),
        ),
        sa.CheckConstraint(
            "cancelled_at IS NULL OR cancelled_at >= created_at",
            name=op.f("ck_uvse_completion_recovery_challenge_cancellation"),
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= created_at AND consumed_at < expires_at)",
            name=op.f("ck_uvse_completion_recovery_challenge_consumption"),
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR cancelled_at IS NULL",
            name=op.f("ck_uvse_completion_recovery_challenge_terminal_state"),
        ),
        sa.CheckConstraint(
            "security_version > 0",
            name=op.f("ck_uvse_completion_recovery_challenge_security_version"),
        ),
        sa.ForeignKeyConstraint(
            ["completion_id", "user_id"],
            ["uvse_onboarding_completion.id", "uvse_onboarding_completion.user_id"],
            name=op.f(
                "fk_uvse_completion_recovery_challenge_completion_id_uvse_onboarding_completion"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            name=op.f("fk_uvse_completion_recovery_challenge_session_id_uvse_session"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_completion_recovery_challenge")),
        sa.UniqueConstraint(
            "session_id", name=op.f("uq_uvse_completion_recovery_challenge_session_id")
        ),
    )
    op.create_index(
        op.f("ix_uvse_completion_recovery_challenge_completion_id"),
        "uvse_completion_recovery_challenge",
        ["completion_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_uvse_completion_recovery_challenge_user_id"),
        "uvse_completion_recovery_challenge",
        ["user_id"],
        unique=False,
    )
    op.create_table(
        "uvse_completion_session_issuance",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("completion_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("replacement_of", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "replacement_of IS NULL OR replacement_of <> session_id",
            name=op.f("ck_uvse_completion_session_issuance_replacement"),
        ),
        sa.ForeignKeyConstraint(
            ["completion_id", "user_id"],
            ["uvse_onboarding_completion.id", "uvse_onboarding_completion.user_id"],
            name=op.f(
                "fk_uvse_completion_session_issuance_completion_id_uvse_onboarding_completion"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["replacement_of", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            name=op.f("fk_uvse_completion_session_issuance_replacement_of_uvse_session"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            name=op.f("fk_uvse_completion_session_issuance_session_id_uvse_session"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_completion_session_issuance")),
        sa.UniqueConstraint(
            "session_id", name=op.f("uq_uvse_completion_session_issuance_session_id")
        ),
    )
    op.create_index(
        op.f("ix_uvse_completion_session_issuance_completion_id"),
        "uvse_completion_session_issuance",
        ["completion_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_uvse_completion_session_issuance_user_id"),
        "uvse_completion_session_issuance",
        ["user_id"],
        unique=False,
    )
    op.execute(
        "CREATE TRIGGER uvse_completion_session_issuance_immutable BEFORE UPDATE OR DELETE ON uvse_completion_session_issuance FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_completion_session_issuance_no_truncate BEFORE TRUNCATE ON uvse_completion_session_issuance FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_session WHERE purpose='activation_recovery') THEN RAISE EXCEPTION 'recovery sessions prevent downgrade'; END IF; END $$"
    )
    op.drop_index(
        op.f("ix_uvse_completion_session_issuance_user_id"),
        table_name="uvse_completion_session_issuance",
    )
    op.drop_index(
        op.f("ix_uvse_completion_session_issuance_completion_id"),
        table_name="uvse_completion_session_issuance",
    )
    op.drop_table("uvse_completion_session_issuance")
    op.drop_index(
        op.f("ix_uvse_completion_recovery_challenge_user_id"),
        table_name="uvse_completion_recovery_challenge",
    )
    op.drop_index(
        op.f("ix_uvse_completion_recovery_challenge_completion_id"),
        table_name="uvse_completion_recovery_challenge",
    )
    op.drop_table("uvse_completion_recovery_challenge")
    op.drop_constraint(op.f("ck_uvse_session_authority_binding"), "uvse_session", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_session_authority_binding"),
        "uvse_session",
        "(purpose='onboarding' AND assignment_id IS NULL AND platform_grant_id IS NULL AND membership_id IS NULL) OR (purpose='business' AND audience='admin' AND membership_id IS NULL AND ((assignment_id IS NOT NULL AND platform_grant_id IS NULL) OR (assignment_id IS NULL AND platform_grant_id IS NOT NULL))) OR (purpose='business' AND audience='client' AND membership_id IS NOT NULL AND assignment_id IS NULL AND platform_grant_id IS NULL)",
    )
    op.drop_constraint(op.f("ck_uvse_session_purpose"), "uvse_session", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_session_purpose"), "uvse_session", "purpose IN ('onboarding','business')"
    )
    op.alter_column(
        "uvse_session",
        "purpose",
        existing_type=sa.String(32),
        type_=sa.String(16),
        existing_nullable=False,
    )
