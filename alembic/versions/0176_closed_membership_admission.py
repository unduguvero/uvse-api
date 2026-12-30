"""Prevent current organization memberships from being admitted for closed identities."""

from alembic import op

revision: str = "0176_closed_membership_admission"
down_revision: str | None = "0175_exit_receipt_access"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def _set_audience_guard(*, guard_closed_members: bool) -> None:
    declaration = "DECLARE owner_status text;" if guard_closed_members else ""
    identity_lock = (
        "SELECT status INTO owner_status FROM uvse_identity WHERE id = NEW.user_id FOR UPDATE;"
        if guard_closed_members
        else "PERFORM 1 FROM uvse_identity WHERE id = NEW.user_id FOR UPDATE;"
    )
    admission = (
        """
                IF NEW.state <> 'revoked' AND owner_status = 'closed' THEN
                    RAISE EXCEPTION 'Membership owner is unavailable'
                        USING ERRCODE = '23514', CONSTRAINT = 'membership_owner_admission';
                END IF;
        """
        if guard_closed_members
        else ""
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_enforce_exclusive_account_audience()
        RETURNS trigger LANGUAGE plpgsql AS $$
        {declaration}
        BEGIN
            -- Keep the shared audience lock and read the owner after any insert wait.
            {identity_lock}

            IF TG_TABLE_NAME = 'uvse_membership' THEN
                IF EXISTS (SELECT 1 FROM uvse_admin_assignment WHERE user_id = NEW.user_id)
                   OR EXISTS (SELECT 1 FROM uvse_platform_grant WHERE user_id = NEW.user_id) THEN
                    RAISE EXCEPTION 'account audience conflict: Admin accounts cannot hold Client memberships'
                        USING ERRCODE = '23514', CONSTRAINT = 'ck_uvse_account_audience_exclusive';
                END IF;
                {admission}
            ELSIF EXISTS (SELECT 1 FROM uvse_membership WHERE user_id = NEW.user_id) THEN
                RAISE EXCEPTION 'account audience conflict: Client accounts cannot hold Admin grants'
                    USING ERRCODE = '23514', CONSTRAINT = 'ck_uvse_account_audience_exclusive';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)


def upgrade() -> None:
    _set_audience_guard(guard_closed_members=True)
    op.execute("""
        CREATE FUNCTION uvse_guard_live_membership_owner() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE owner_status text;
        BEGIN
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

        CREATE TRIGGER uvse_membership_live_owner
            BEFORE UPDATE OF state, cbo_id, group_id, group_parent_id, starts_at, expires_at
            ON uvse_membership FOR EACH ROW
            WHEN (NEW.state <> 'revoked')
            EXECUTE FUNCTION uvse_guard_live_membership_owner();
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER uvse_membership_live_owner ON uvse_membership")
    op.execute("DROP FUNCTION uvse_guard_live_membership_owner()")
    _set_audience_guard(guard_closed_members=False)
