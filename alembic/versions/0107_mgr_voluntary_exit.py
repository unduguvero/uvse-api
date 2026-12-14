"""Preserve a member's settled MGR exit before sealing a reduced roster."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0107_mgr_voluntary_exit"
down_revision: str | None = "0106_mgr_allocation_reversal"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EXIT = "uvse_finance_merry_go_round_exit"
_ROUND = "uvse_finance_merry_go_round_round"
_RECIPIENT = "uvse_finance_merry_go_round_recipient"
_ROUND_TRIGGER = "trg_uvse_finance_mgr_round_recipient"


def upgrade() -> None:
    op.create_table(
        _EXIT,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("recipient_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "exited_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{_EXIT}")),
        sa.ForeignKeyConstraint(
            ["program_id", "recipient_id"],
            [f"{_RECIPIENT}.program_id", f"{_RECIPIENT}.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("recipient_id", name="uq_mgr_exit_recipient"),
        sa.UniqueConstraint("audit_record_id", name="uq_mgr_exit_audit"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_guard_mgr_voluntary_exit()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            last_rotation integer;
            program_group_id uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Merry-go-round exit history is immutable' USING ERRCODE = '55000';
            END IF;
            SELECT scope_organization_id INTO program_group_id
            FROM uvse_finance_contribution_program
            WHERE id = NEW.program_id AND program_type = 'merry_go_round'
              AND state IN ('active', 'paused')
            FOR UPDATE;
            SELECT MAX(rotation_number) INTO last_rotation
            FROM {_RECIPIENT} WHERE program_id = NEW.program_id;
            IF program_group_id IS NULL OR NOT EXISTS (
                SELECT 1 FROM {_RECIPIENT} recipient
                JOIN uvse_membership membership ON membership.id = recipient.membership_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                WHERE recipient.program_id = NEW.program_id AND recipient.id = NEW.recipient_id
                  AND recipient.rotation_number = last_rotation
                  AND membership.user_id = recipient.identity_id AND membership.group_id = program_group_id
                  AND membership.state = 'active' AND membership.starts_at <= clock_timestamp()
                  AND (membership.expires_at IS NULL OR membership.expires_at > clock_timestamp())
                  AND audit.actor_type = 'user' AND audit.actor_id = recipient.identity_id
                  AND audit.resource_type = 'finance_merry_go_round_exit'
                  AND audit.resource_id = NEW.id AND audit.scope_id = program_group_id
                  AND audit.action = 'finance.contribution.merry_go_round_voluntary_exit'
                  AND audit.outcome = 'success'
                  AND audit.details -> 'rotation_number' = to_jsonb(last_rotation + 1)
            ) OR EXISTS (
                SELECT 1 FROM {_ROUND} AS turn
                WHERE turn.program_id = NEW.program_id
                  AND turn.state IN ('scheduled', 'collecting', 'release_pending')
            ) OR EXISTS (
                SELECT 1 FROM {_RECIPIENT} recipient
                WHERE recipient.program_id = NEW.program_id
                  AND recipient.rotation_number = last_rotation
                  AND NOT EXISTS (
                      SELECT 1 FROM {_ROUND} AS turn
                      WHERE turn.program_id = NEW.program_id AND turn.recipient_id = recipient.id
                        AND turn.state = 'completed'
                  )
            ) THEN
                RAISE EXCEPTION 'Merry-go-round exit evidence does not match the settled rotation'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER trg_mgr_voluntary_exit_row
        BEFORE INSERT OR UPDATE OR DELETE ON {_EXIT}
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_voluntary_exit();
        CREATE TRIGGER trg_mgr_voluntary_exit_truncate
        BEFORE TRUNCATE ON {_EXIT}
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_finance_guard_mgr_voluntary_exit();
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_guard_mgr_departure_roster()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            recipient_rotation integer;
            roster_complete boolean;
        BEGIN
            PERFORM 1 FROM uvse_finance_contribution_program
            WHERE id = NEW.program_id FOR UPDATE;
            SELECT rotation_number INTO recipient_rotation FROM {_RECIPIENT}
            WHERE id = NEW.recipient_id AND program_id = NEW.program_id;
            IF recipient_rotation IS NULL THEN
                RAISE EXCEPTION 'Merry-go-round round recipient is unavailable'
                    USING ERRCODE = '23503';
            END IF;
            WITH expected AS (
                SELECT prior.membership_id, prior.identity_id FROM {_RECIPIENT} prior
                WHERE prior.program_id = NEW.program_id
                  AND prior.rotation_number = GREATEST(recipient_rotation - 1, 1)
                  AND (recipient_rotation = 1 OR NOT EXISTS (
                      SELECT 1 FROM {_EXIT} departure
                      WHERE departure.program_id = NEW.program_id AND departure.recipient_id = prior.id
                  ))
                UNION
                SELECT membership_id, identity_id FROM uvse_finance_mgr_enrollment
                WHERE program_id = NEW.program_id
                  AND rotation_number = recipient_rotation AND state = 'applied'
            ), actual AS (
                SELECT membership_id, identity_id FROM {_RECIPIENT}
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation
            )
            SELECT (SELECT COUNT(*) >= 2 AND COUNT(*) = COUNT(DISTINCT identity_id) FROM actual)
                AND NOT EXISTS (SELECT * FROM expected EXCEPT SELECT * FROM actual)
                AND NOT EXISTS (SELECT * FROM actual EXCEPT SELECT * FROM expected)
            INTO roster_complete;
            IF NOT roster_complete THEN
                RAISE EXCEPTION 'Merry-go-round recipient sequence is incomplete'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(f"DROP TRIGGER {_ROUND_TRIGGER} ON {_ROUND}")
    op.execute(
        f"""
        CREATE TRIGGER {_ROUND_TRIGGER}
        BEFORE UPDATE ON {_ROUND}
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_round_recipient();
        CREATE TRIGGER trg_mgr_departure_roster
        BEFORE INSERT ON {_ROUND}
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_departure_roster();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_EXIT} IN ACCESS EXCLUSIVE MODE")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_EXIT}) THEN
                RAISE EXCEPTION 'Merry-go-round exit evidence prevents downgrade'
                    USING ERRCODE = '55000';
            END IF;
        END;
        $$
        """
    )
    op.execute(f"DROP TRIGGER trg_mgr_departure_roster ON {_ROUND}")
    op.execute(f"DROP TRIGGER {_ROUND_TRIGGER} ON {_ROUND}")
    op.execute(
        f"""
        CREATE TRIGGER {_ROUND_TRIGGER}
        BEFORE INSERT OR UPDATE ON {_ROUND}
        FOR EACH ROW EXECUTE FUNCTION uvse_finance_guard_mgr_round_recipient()
        """
    )
    op.execute("DROP FUNCTION uvse_finance_guard_mgr_departure_roster()")
    op.drop_table(_EXIT)
    op.execute("DROP FUNCTION uvse_finance_guard_mgr_voluntary_exit()")
