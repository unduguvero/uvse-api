"""Prevent one identity from holding both Admin and Client placements.

Revision ID: 0019_exclusive_account_audiences
Revises: 0018_group_placement_requests
"""

import sqlalchemy as sa

from alembic import op

revision = "0019_exclusive_account_audiences"
down_revision = "0018_group_placement_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    mixed_identity_exists = connection.scalar(
        sa.text(
            "SELECT EXISTS ("
            "SELECT user_id FROM uvse_membership "
            "INTERSECT SELECT user_id FROM uvse_admin_assignment "
            "UNION SELECT user_id FROM uvse_membership "
            "INTERSECT SELECT user_id FROM uvse_platform_grant"
            ")"
        )
    )
    if mixed_identity_exists:
        raise RuntimeError(
            "Admin and Client placements share identities; resolve account audience conflicts before migration"
        )

    op.execute(
        """
        CREATE FUNCTION uvse_enforce_exclusive_account_audience()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            -- Serialize opposite-class placement inserts through their shared identity row.
            PERFORM 1 FROM uvse_identity WHERE id = NEW.user_id FOR UPDATE;

            IF TG_TABLE_NAME = 'uvse_membership' THEN
                IF EXISTS (SELECT 1 FROM uvse_admin_assignment WHERE user_id = NEW.user_id)
                   OR EXISTS (SELECT 1 FROM uvse_platform_grant WHERE user_id = NEW.user_id) THEN
                    RAISE EXCEPTION 'account audience conflict: Admin accounts cannot hold Client memberships'
                        USING ERRCODE = '23514', CONSTRAINT = 'ck_uvse_account_audience_exclusive';
                END IF;
            ELSIF EXISTS (SELECT 1 FROM uvse_membership WHERE user_id = NEW.user_id) THEN
                RAISE EXCEPTION 'account audience conflict: Client accounts cannot hold Admin grants'
                    USING ERRCODE = '23514', CONSTRAINT = 'ck_uvse_account_audience_exclusive';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER uvse_membership_exclusive_audience "
        "BEFORE INSERT OR UPDATE OF user_id ON uvse_membership "
        "FOR EACH ROW EXECUTE FUNCTION uvse_enforce_exclusive_account_audience()"
    )
    op.execute(
        "CREATE TRIGGER uvse_assignment_exclusive_audience "
        "BEFORE INSERT OR UPDATE OF user_id ON uvse_admin_assignment "
        "FOR EACH ROW EXECUTE FUNCTION uvse_enforce_exclusive_account_audience()"
    )
    op.execute(
        "CREATE TRIGGER uvse_platform_grant_exclusive_audience "
        "BEFORE INSERT OR UPDATE OF user_id ON uvse_platform_grant "
        "FOR EACH ROW EXECUTE FUNCTION uvse_enforce_exclusive_account_audience()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER uvse_platform_grant_exclusive_audience ON uvse_platform_grant")
    op.execute("DROP TRIGGER uvse_assignment_exclusive_audience ON uvse_admin_assignment")
    op.execute("DROP TRIGGER uvse_membership_exclusive_audience ON uvse_membership")
    op.execute("DROP FUNCTION uvse_enforce_exclusive_account_audience()")
