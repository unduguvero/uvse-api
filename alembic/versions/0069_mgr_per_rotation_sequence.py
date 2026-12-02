"""Persist a new immutable random sequence for each full MGR rotation.

Revision ID: 0069_mgr_per_rotation_sequence
Revises: 0068_mgr_order_immutability
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0069_mgr_per_rotation_sequence"
down_revision: str | None = "0068_mgr_order_immutability"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RECIPIENT_TABLE = "uvse_finance_merry_go_round_recipient"
ROUND_TABLE = "uvse_finance_merry_go_round_round"


def _create_recipient_guard() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_finance_guard_mgr_order_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            program_state text;
            latest_rotation integer;
            base_roster_size bigint;
            completed_latest_rotation bigint;
        BEGIN
            IF TG_OP = 'INSERT' THEN
                SELECT state INTO program_state
                FROM uvse_finance_contribution_program
                WHERE id = NEW.program_id
                FOR UPDATE;

                IF program_state = 'proposed' AND NEW.rotation_number = 1 THEN
                    RETURN NEW;
                END IF;

                IF program_state = 'active' THEN
                    SELECT COALESCE(MAX(rotation_number), 0) INTO latest_rotation
                    FROM uvse_finance_merry_go_round_recipient
                    WHERE program_id = NEW.program_id;

                    SELECT COUNT(*) INTO base_roster_size
                    FROM uvse_finance_merry_go_round_recipient
                    WHERE program_id = NEW.program_id AND rotation_number = 1;

                    IF NEW.rotation_number = latest_rotation THEN
                        IF NOT EXISTS (
                            SELECT 1
                            FROM uvse_finance_merry_go_round_round AS round_row
                            JOIN uvse_finance_merry_go_round_recipient AS recipient
                              ON recipient.id = round_row.recipient_id
                             AND recipient.program_id = round_row.program_id
                            WHERE round_row.program_id = NEW.program_id
                              AND recipient.rotation_number = NEW.rotation_number
                        ) THEN
                            RETURN NEW;
                        END IF;
                    END IF;

                    IF NEW.rotation_number = latest_rotation + 1 AND latest_rotation > 0 THEN
                        SELECT COUNT(*) INTO completed_latest_rotation
                        FROM uvse_finance_merry_go_round_round AS round_row
                        JOIN uvse_finance_merry_go_round_recipient AS recipient
                          ON recipient.id = round_row.recipient_id
                         AND recipient.program_id = round_row.program_id
                        WHERE round_row.program_id = NEW.program_id
                          AND recipient.rotation_number = latest_rotation
                          AND round_row.state = 'completed';

                        IF base_roster_size > 0
                           AND completed_latest_rotation = base_roster_size THEN
                            RETURN NEW;
                        END IF;
                    END IF;
                END IF;
            END IF;

            RAISE EXCEPTION 'Merry-go-round recipient order is immutable'
                USING ERRCODE = '55000';
        END;
        $$
        """
    )


def _create_round_guard() -> None:
    op.execute(
        """
        CREATE FUNCTION uvse_finance_guard_mgr_round_recipient()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            recipient_rotation integer;
            base_roster_size bigint;
            sequence_size bigint;
            missing_base_member boolean;
            unexpected_member boolean;
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF NEW.program_id IS DISTINCT FROM OLD.program_id
                   OR NEW.cycle_id IS DISTINCT FROM OLD.cycle_id
                   OR NEW.recipient_id IS DISTINCT FROM OLD.recipient_id THEN
                    RAISE EXCEPTION 'Merry-go-round round recipient is immutable'
                        USING ERRCODE = '55000';
                END IF;
                RETURN NEW;
            END IF;

            SELECT rotation_number INTO recipient_rotation
            FROM uvse_finance_merry_go_round_recipient
            WHERE id = NEW.recipient_id AND program_id = NEW.program_id;

            IF recipient_rotation IS NULL THEN
                RAISE EXCEPTION 'Merry-go-round round recipient is unavailable'
                    USING ERRCODE = '23503';
            END IF;

            SELECT COUNT(*) INTO base_roster_size
            FROM uvse_finance_merry_go_round_recipient
            WHERE program_id = NEW.program_id AND rotation_number = 1;

            SELECT COUNT(*) INTO sequence_size
            FROM uvse_finance_merry_go_round_recipient
            WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation;

            SELECT EXISTS (
                SELECT membership_id
                FROM uvse_finance_merry_go_round_recipient
                WHERE program_id = NEW.program_id AND rotation_number = 1
                EXCEPT
                SELECT membership_id
                FROM uvse_finance_merry_go_round_recipient
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation
            ) INTO missing_base_member;

            SELECT EXISTS (
                SELECT membership_id
                FROM uvse_finance_merry_go_round_recipient
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation
                EXCEPT
                SELECT membership_id
                FROM uvse_finance_merry_go_round_recipient
                WHERE program_id = NEW.program_id AND rotation_number = 1
            ) INTO unexpected_member;

            IF base_roster_size = 0 OR sequence_size <> base_roster_size
               OR missing_base_member OR unexpected_member THEN
                RAISE EXCEPTION 'Merry-go-round recipient sequence is incomplete'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER trg_uvse_finance_mgr_round_recipient
        BEFORE INSERT OR UPDATE ON {ROUND_TABLE}
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_round_recipient()
        """
    )


def upgrade() -> None:
    op.add_column(
        RECIPIENT_TABLE,
        sa.Column("rotation_number", sa.Integer(), server_default="1", nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_merry_go_round_recipient_rotation_number"),
        RECIPIENT_TABLE,
        "rotation_number > 0",
    )
    op.drop_constraint("uq_mgr_program_position", RECIPIENT_TABLE, type_="unique")
    op.drop_constraint("uq_mgr_program_membership", RECIPIENT_TABLE, type_="unique")
    op.create_unique_constraint(
        "uq_mgr_program_rotation_position",
        RECIPIENT_TABLE,
        ["program_id", "rotation_number", "position"],
    )
    op.create_unique_constraint(
        "uq_mgr_program_rotation_membership",
        RECIPIENT_TABLE,
        ["program_id", "rotation_number", "membership_id"],
    )
    _create_recipient_guard()
    _create_round_guard()


def downgrade() -> None:
    bind = op.get_bind()
    has_later_rotation = bind.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_recipient "
            "WHERE rotation_number > 1)"
        )
    )
    if has_later_rotation:
        raise RuntimeError("Merry-go-round rotation history cannot be safely downgraded")

    op.execute(f"DROP TRIGGER trg_uvse_finance_mgr_round_recipient ON {ROUND_TABLE}")
    op.execute("DROP FUNCTION uvse_finance_guard_mgr_round_recipient()")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION uvse_finance_guard_mgr_order_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            program_state text;
        BEGIN
            IF TG_OP = 'INSERT' THEN
                SELECT state INTO program_state
                FROM uvse_finance_contribution_program
                WHERE id = NEW.program_id
                FOR UPDATE;
                IF program_state IS DISTINCT FROM 'proposed' THEN
                    RAISE EXCEPTION 'Merry-go-round recipient order is immutable'
                        USING ERRCODE = '55000';
                END IF;
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Merry-go-round recipient order is immutable'
                USING ERRCODE = '55000';
        END;
        $$
        """
    )
    op.drop_constraint("uq_mgr_program_rotation_position", RECIPIENT_TABLE, type_="unique")
    op.drop_constraint("uq_mgr_program_rotation_membership", RECIPIENT_TABLE, type_="unique")
    op.create_unique_constraint(
        "uq_mgr_program_position", RECIPIENT_TABLE, ["program_id", "position"]
    )
    op.create_unique_constraint(
        "uq_mgr_program_membership", RECIPIENT_TABLE, ["program_id", "membership_id"]
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_merry_go_round_recipient_rotation_number"),
        RECIPIENT_TABLE,
        type_="check",
    )
    op.drop_column(RECIPIENT_TABLE, "rotation_number")
