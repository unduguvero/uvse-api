"""Add mutually confirmed verified-person identity links.

Revision ID: 0025_iam_verified_person_links
Revises: 0024_finance_policy_quotes
"""

import sqlalchemy as sa

from alembic import op

revision = "0025_iam_verified_person_links"
down_revision = "0024_finance_policy_quotes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_verified_person",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("verification_method", sa.String(32), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("state = 'active'", name=op.f("ck_uvse_verified_person_state")),
        sa.CheckConstraint(
            "verification_method = 'manual_photo_id'",
            name=op.f("ck_uvse_verified_person_verification_method"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_verified_person")),
    )
    op.create_table(
        "uvse_identity_person_binding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column(
            "linked_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["person_id"], ["uvse_verified_person.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_identity_person_binding")),
        sa.UniqueConstraint("identity_id", name="uq_identity_person_identity"),
        sa.UniqueConstraint("person_id", "identity_id", name="uq_identity_person_binding"),
    )
    op.create_index("ix_identity_person_person", "uvse_identity_person_binding", ["person_id"])
    op.create_table(
        "uvse_identity_link_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("requester_audience", sa.String(16), nullable=False),
        sa.Column("target_audience", sa.String(16), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('link','unlink')", name=op.f("ck_uvse_identity_link_request_kind")
        ),
        sa.CheckConstraint(
            "state IN ('pending','accepted','declined')",
            name=op.f("ck_uvse_identity_link_request_state"),
        ),
        sa.CheckConstraint(
            "requester_id <> target_id",
            name=op.f("ck_uvse_identity_link_request_different_identities"),
        ),
        sa.CheckConstraint(
            "requester_audience IN ('client','admin')",
            name=op.f("ck_uvse_identity_link_request_requester_audience"),
        ),
        sa.CheckConstraint(
            "target_audience IN ('client','admin')",
            name=op.f("ck_uvse_identity_link_request_target_audience"),
        ),
        sa.CheckConstraint(
            "requester_audience <> target_audience",
            name=op.f("ck_uvse_identity_link_request_different_audiences"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name=op.f("ck_uvse_identity_link_request_expiry")
        ),
        sa.ForeignKeyConstraint(["requester_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["person_id"], ["uvse_verified_person.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_identity_link_request")),
    )
    op.create_index(
        "uq_identity_link_request_pending_pair",
        "uvse_identity_link_request",
        ["kind", "requester_id", "target_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index(
        "ix_identity_link_request_target",
        "uvse_identity_link_request",
        ["target_id", "target_audience", "state"],
    )
    op.create_table(
        "uvse_identity_person_event",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(16), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "event_type IN ('linked','unlinked')",
            name=op.f("ck_uvse_identity_person_event_event_type"),
        ),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name=op.f("ck_uvse_identity_person_event_audience")
        ),
        sa.ForeignKeyConstraint(["person_id"], ["uvse_verified_person.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["request_id"], ["uvse_identity_link_request.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["actor_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_identity_person_event")),
        sa.UniqueConstraint(
            "request_id", "identity_id", name="uq_identity_person_event_request_identity"
        ),
    )
    op.create_index(
        "ix_identity_person_event_timeline",
        "uvse_identity_person_event",
        ["person_id", "created_at"],
    )
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        "notice_kind IN ('sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
        "'sessions.recovered','mfa.verified','mfa.recovery_generated','mfa.recovery_consumed',"
        "'wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
        "'finance.transfer.approval_requested','finance.transfer.request_submitted',"
        "'finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted',"
        "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed',"
        "'finance.withdrawal.reconciliation','finance.policy.changed','finance.wallet.frozen',"
        "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested',"
        "'identity.link.unlinked','identity.link.declined')",
    )
    op.execute("""
        CREATE FUNCTION uvse_reject_identity_person_event_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'identity person event is immutable' USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE TRIGGER uvse_identity_person_event_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON uvse_identity_person_event
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_identity_person_event_mutation()
    """)
    op.execute("""
        CREATE FUNCTION uvse_guard_identity_link_request() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'identity link requests are retained' USING ERRCODE = '55000';
            END IF;
            IF ROW(OLD.id, OLD.kind, OLD.requester_id, OLD.target_id,
                   OLD.requester_audience, OLD.target_audience, OLD.created_at,
                   OLD.expires_at, OLD.audit_record_id)
               IS DISTINCT FROM
               ROW(NEW.id, NEW.kind, NEW.requester_id, NEW.target_id,
                   NEW.requester_audience, NEW.target_audience, NEW.created_at,
                   NEW.expires_at, NEW.audit_record_id)
               OR OLD.state <> 'pending'
               OR NEW.state NOT IN ('accepted','declined')
               OR (NEW.state = 'accepted' AND NEW.accepted_at IS NULL)
               OR (NEW.state = 'declined' AND NEW.accepted_at IS NOT NULL)
               OR (OLD.person_id IS NOT NULL AND NEW.person_id IS DISTINCT FROM OLD.person_id) THEN
                RAISE EXCEPTION 'identity link request transition is invalid' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE TRIGGER uvse_identity_link_request_transition
        BEFORE UPDATE OR DELETE ON uvse_identity_link_request
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_identity_link_request()
    """)
    op.execute("""
        CREATE TRIGGER uvse_identity_link_request_no_truncate
        BEFORE TRUNCATE ON uvse_identity_link_request
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_identity_link_request()
    """)


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_identity_person_event) OR "
            "EXISTS (SELECT 1 FROM uvse_identity_link_request) OR "
            "EXISTS (SELECT 1 FROM uvse_notification_inbox WHERE notice_kind LIKE 'identity.link.%')"
        )
    ):
        raise RuntimeError("Identity link evidence prevents downgrade")
    op.execute("DROP TRIGGER uvse_identity_link_request_no_truncate ON uvse_identity_link_request")
    op.execute("DROP TRIGGER uvse_identity_link_request_transition ON uvse_identity_link_request")
    op.execute("DROP FUNCTION uvse_guard_identity_link_request()")
    op.execute("DROP TRIGGER uvse_identity_person_event_immutable ON uvse_identity_person_event")
    op.execute("DROP FUNCTION uvse_reject_identity_person_event_mutation()")
    op.drop_index("ix_identity_person_event_timeline", table_name="uvse_identity_person_event")
    op.drop_table("uvse_identity_person_event")
    op.drop_index("ix_identity_link_request_target", table_name="uvse_identity_link_request")
    op.drop_index("uq_identity_link_request_pending_pair", table_name="uvse_identity_link_request")
    op.drop_table("uvse_identity_link_request")
    op.drop_index("ix_identity_person_person", table_name="uvse_identity_person_binding")
    op.drop_table("uvse_identity_person_binding")
    op.drop_table("uvse_verified_person")
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        "notice_kind IN ('sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
        "'sessions.recovered','mfa.verified','mfa.recovery_generated','mfa.recovery_consumed',"
        "'wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
        "'finance.transfer.approval_requested','finance.transfer.request_submitted',"
        "'finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted',"
        "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed',"
        "'finance.withdrawal.reconciliation','finance.policy.changed','finance.wallet.frozen')",
    )
