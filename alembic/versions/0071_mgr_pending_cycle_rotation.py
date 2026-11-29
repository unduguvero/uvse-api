"""Allow the next MGR sequence after every prior turn is scheduled.

Revision ID: 0071_mgr_pending_cycle_rotation
Revises: 0070_mgr_obligation_allocation
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0071_mgr_pending_cycle_rotation"
down_revision: str | None = "0070_mgr_obligation_allocation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_PENDING_CYCLE_GUARD = """
CREATE OR REPLACE FUNCTION uvse_finance_guard_mgr_order_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    program_state text;
    latest_rotation integer;
    base_roster_size bigint;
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
                IF base_roster_size > 0 AND NOT EXISTS (
                    SELECT 1
                    FROM uvse_finance_merry_go_round_recipient AS prior_recipient
                    WHERE prior_recipient.program_id = NEW.program_id
                      AND prior_recipient.rotation_number = latest_rotation
                      AND NOT EXISTS (
                          SELECT 1
                          FROM uvse_finance_merry_go_round_round AS prior_round
                          WHERE prior_round.program_id = prior_recipient.program_id
                            AND prior_round.recipient_id = prior_recipient.id
                            AND prior_round.state IN (
                                'scheduled', 'collecting', 'release_pending', 'completed'
                            )
                      )
                ) THEN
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


_COMPLETED_CYCLE_GUARD = """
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


def upgrade() -> None:
    op.execute(_PENDING_CYCLE_GUARD)


def downgrade() -> None:
    bind = op.get_bind()
    pending_rotation = bind.scalar(
        sa.text(
            """
            SELECT EXISTS (
                SELECT 1
                FROM uvse_finance_merry_go_round_recipient AS recipient
                JOIN uvse_finance_merry_go_round_recipient AS prior_recipient
                  ON prior_recipient.program_id = recipient.program_id
                 AND prior_recipient.rotation_number = recipient.rotation_number - 1
                WHERE recipient.rotation_number > 1
                  AND NOT EXISTS (
                      SELECT 1
                      FROM uvse_finance_merry_go_round_round AS round_row
                      WHERE round_row.program_id = prior_recipient.program_id
                        AND round_row.recipient_id = prior_recipient.id
                        AND round_row.state = 'completed'
                  )
            )
            """
        )
    )
    if pending_rotation:
        raise RuntimeError("MGR pending cycle rotation guard cannot be safely downgraded")
    op.execute(_COMPLETED_CYCLE_GUARD)
