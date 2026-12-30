"""Permit a pure membership expiry restriction without the owner admission lock."""

from alembic import op

revision: str = "0179_restrict_membership_expiry"
down_revision: str | None = "0178_former_member_late_payout"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_ADMISSION_COLUMNS = "state, cbo_id, group_id, group_parent_id, starts_at, expires_at"


def _install_guard(*, allow_restriction: bool) -> None:
    restriction = (
        """
            -- A strictly earlier finite expiry removes authority. The row lock
            -- serializes it with other membership changes while a wallet command
            -- may already hold the owner and still need to recheck membership.
            IF NEW.id = OLD.id AND NEW.user_id = OLD.user_id
                AND NEW.state = OLD.state AND NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at
                AND NEW.cbo_id = OLD.cbo_id AND NEW.cbo_kind = OLD.cbo_kind
                AND NEW.group_id IS NOT DISTINCT FROM OLD.group_id
                AND NEW.group_parent_id IS NOT DISTINCT FROM OLD.group_parent_id
                AND NEW.starts_at = OLD.starts_at AND NEW.version >= OLD.version
                AND NEW.expires_at IS NOT NULL AND isfinite(NEW.expires_at)
                AND (OLD.expires_at IS NULL OR NEW.expires_at < OLD.expires_at)
            THEN
                RETURN NEW;
            END IF;
        """
        if allow_restriction
        else ""
    )
    columns = (
        f"id, user_id, cbo_kind, {_ADMISSION_COLUMNS}" if allow_restriction else _ADMISSION_COLUMNS
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_guard_live_membership_owner()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE owner_status text;
        BEGIN
            {restriction}
            -- This UPDATE already locks the membership. Do not wait for an identity
            -- operation that may need the membership lock in the opposite order.
            SELECT status INTO owner_status FROM uvse_identity
                WHERE id = NEW.user_id FOR SHARE NOWAIT;
            IF owner_status = 'closed' THEN
                RAISE EXCEPTION 'Membership owner is unavailable'
                    USING ERRCODE = '23514', CONSTRAINT = 'membership_owner_admission';
            END IF;
            RETURN NEW;
        EXCEPTION WHEN lock_not_available THEN
            RAISE EXCEPTION 'Membership owner admission is busy'
                USING ERRCODE = '55P03', CONSTRAINT = 'membership_owner_admission';
        END;
        $$;

        DROP TRIGGER uvse_membership_live_owner ON uvse_membership;
        CREATE TRIGGER uvse_membership_live_owner
            BEFORE UPDATE OF {columns}
            ON uvse_membership FOR EACH ROW
            WHEN (NEW.state <> 'revoked')
            EXECUTE FUNCTION uvse_guard_live_membership_owner();
    """)


def upgrade() -> None:
    _install_guard(allow_restriction=True)


def downgrade() -> None:
    _install_guard(allow_restriction=False)
