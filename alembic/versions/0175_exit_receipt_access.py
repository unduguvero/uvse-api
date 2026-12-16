"""Record completed member exits and permit restricted Client receipt sessions."""

import sqlalchemy as sa

from alembic import op

revision: str = "0175_exit_receipt_access"
down_revision: str | None = "0174_stk_closed_wallet"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_CASE = "uvse_finance_member_exit_case"
_REVIEW = "uvse_finance_member_exit_review"
_COMPLETION = "uvse_finance_member_exit_completion"
_LOGIN = "uvse_login_challenge"
_SESSION = "uvse_session"
_SESSION_PURPOSE = "ck_uvse_session_purpose"
_SESSION_BINDING = "ck_uvse_session_authority_binding"
_LOGIN_PURPOSE = "ck_uvse_login_challenge_purpose"
_ORIGINAL_BINDING = (
    "(purpose IN ('onboarding','activation_recovery') AND assignment_id IS NULL "
    "AND platform_grant_id IS NULL AND membership_id IS NULL) OR "
    "(purpose = 'business' AND audience = 'admin' AND membership_id IS NULL AND "
    "((assignment_id IS NOT NULL AND platform_grant_id IS NULL) OR "
    "(assignment_id IS NULL AND platform_grant_id IS NOT NULL))) OR "
    "(purpose = 'business' AND audience = 'client' AND membership_id IS NOT NULL "
    "AND assignment_id IS NULL AND platform_grant_id IS NULL)"
)
_FORMER_BINDING = (
    "(purpose = 'former_member' AND audience = 'client' AND assignment_id IS NULL "
    "AND platform_grant_id IS NULL AND membership_id IS NULL)"
)


def _set_session_binding(*, include_former: bool) -> None:
    op.drop_constraint(op.f(_SESSION_BINDING), _SESSION, type_="check")
    op.drop_constraint(op.f(_SESSION_PURPOSE), _SESSION, type_="check")
    purposes = "'onboarding','business','activation_recovery'"
    if include_former:
        purposes += ",'former_member'"
    op.create_check_constraint(op.f(_SESSION_PURPOSE), _SESSION, f"purpose IN ({purposes})")
    expression = (
        _ORIGINAL_BINDING + f" OR {_FORMER_BINDING}" if include_former else _ORIGINAL_BINDING
    )
    op.create_check_constraint(op.f(_SESSION_BINDING), _SESSION, expression)


def upgrade() -> None:
    op.create_table(
        _COMPLETION,
        sa.Column("case_id", sa.Uuid(), primary_key=True),
        sa.Column("review_number", sa.Integer(), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=True),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id", "review_number"],
            [f"{_REVIEW}.case_id", f"{_REVIEW}.number"],
            name="fk_member_exit_completion_review",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["wallet_id", "member_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name="fk_member_exit_completion_wallet_owner",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["member_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("member_id"),
        sa.UniqueConstraint("wallet_id"),
        sa.UniqueConstraint("audit_id"),
    )
    _install_completion_guard()
    op.add_column(
        _LOGIN,
        sa.Column("purpose", sa.String(32), nullable=False, server_default="business"),
    )
    op.create_check_constraint(
        op.f(_LOGIN_PURPOSE),
        _LOGIN,
        "purpose = 'business' OR (purpose = 'former_member' AND audience = 'client')",
    )
    _set_session_binding(include_former=True)


def _install_completion_guard() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_member_exit_completion() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            exit_case {_CASE}%ROWTYPE;
            latest {_REVIEW}%ROWTYPE;
            original_wallet uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Voluntary exit completion evidence is immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Voluntary exit completion requires a current snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_completion_proof';
            END IF;
            PERFORM id FROM uvse_identity
                WHERE id = NEW.member_id AND status = 'closed' FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Voluntary exit completion requires the closed member'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_completion_proof';
            END IF;
            SELECT * INTO exit_case FROM {_CASE}
                WHERE id = NEW.case_id AND member_id = NEW.member_id FOR UPDATE;
            SELECT * INTO latest FROM {_REVIEW} WHERE case_id = exit_case.id
                ORDER BY number DESC LIMIT 1;
            SELECT id INTO original_wallet FROM uvse_finance_wallet
                WHERE identity_id = NEW.member_id AND organization_id IS NULL AND purpose = 'personal'
                FOR SHARE;
            IF exit_case.id IS NULL
                OR latest.number IS DISTINCT FROM NEW.review_number
                OR latest.outcome IS DISTINCT FROM 'reviewed_clear'
                OR NEW.completed_at NOT BETWEEN latest.decided_at AND clock_timestamp()
                OR original_wallet IS DISTINCT FROM NEW.wallet_id
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_membership m WHERE m.id = exit_case.membership_id
                    AND m.user_id = NEW.member_id AND m.state = 'revoked'
                    AND m.version = exit_case.membership_version + 1
                    AND m.revoked_at BETWEEN greatest(latest.decided_at, transaction_timestamp())
                        AND NEW.completed_at FOR SHARE
                )
                OR EXISTS (
                    SELECT 1 FROM uvse_membership m WHERE m.user_id = NEW.member_id
                    AND m.id <> exit_case.membership_id AND m.state IN ('pending','active','suspended')
                    AND (m.expires_at IS NULL OR m.expires_at > NEW.completed_at)
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record a WHERE a.id = NEW.audit_id
                    AND a.actor_type = 'user' AND a.actor_id = NEW.member_id
                    AND a.action = 'finance.member_exit.completed' AND a.outcome = 'success'
                    AND a.resource_type = 'finance_member_exit_case' AND a.resource_id = NEW.case_id
                    AND a.scope_id IS NULL
                    AND a.details->>'terms_sha256' = 'sha256:' || latest.checklist_sha256
                )
            THEN
                RAISE EXCEPTION 'Voluntary exit completion lacks current review or original custody evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_completion_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER member_exit_completion_proof
            BEFORE INSERT OR UPDATE OR DELETE ON {_COMPLETION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_member_exit_completion();
        CREATE TRIGGER member_exit_completion_retention
            BEFORE TRUNCATE ON {_COMPLETION}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_member_exit_completion();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_COMPLETION}, {_LOGIN}, {_SESSION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"""
        SELECT EXISTS (SELECT 1 FROM {_COMPLETION})
            OR EXISTS (SELECT 1 FROM {_LOGIN} WHERE purpose = 'former_member')
            OR EXISTS (SELECT 1 FROM {_SESSION} WHERE purpose = 'former_member')
    """)
    ):
        raise RuntimeError(
            "Retain voluntary exit and former-member authority history before downgrade"
        )
    _set_session_binding(include_former=False)
    op.drop_constraint(op.f(_LOGIN_PURPOSE), _LOGIN, type_="check")
    op.drop_column(_LOGIN, "purpose")
    op.drop_table(_COMPLETION)
    op.execute("DROP FUNCTION uvse_guard_member_exit_completion()")
