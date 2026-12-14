"""Bind consent and approvals to the next immutable MGR roster."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0102_mgr_rotation_enrollment"
down_revision: str | None = "0101_investment_catalogue"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_mgr_enrollment"
_RECIPIENT = "uvse_finance_merry_go_round_recipient"


def _round_guard(*, expand_rosters: bool) -> None:
    prior_rotation = "GREATEST(recipient_rotation - 1, 1)" if expand_rosters else "1"
    approved_members = (
        """
        UNION
        SELECT membership_id, identity_id
        FROM uvse_finance_mgr_enrollment
        WHERE program_id = NEW.program_id
          AND rotation_number = recipient_rotation AND state = 'applied'
        """
        if expand_rosters
        else ""
    )
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION uvse_finance_guard_mgr_round_recipient()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            recipient_rotation integer;
            sequence_complete boolean;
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
            SELECT rotation_number INTO recipient_rotation FROM {_RECIPIENT}
            WHERE id = NEW.recipient_id AND program_id = NEW.program_id;
            IF recipient_rotation IS NULL THEN
                RAISE EXCEPTION 'Merry-go-round round recipient is unavailable'
                    USING ERRCODE = '23503';
            END IF;
            WITH expected AS (
                SELECT membership_id, identity_id FROM {_RECIPIENT}
                WHERE program_id = NEW.program_id AND rotation_number = {prior_rotation}
                {approved_members}
            ), actual AS (
                SELECT membership_id, identity_id FROM {_RECIPIENT}
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation
            )
            SELECT EXISTS (SELECT 1 FROM expected)
                AND (SELECT COUNT(*) = COUNT(DISTINCT identity_id) FROM actual)
                AND NOT EXISTS (SELECT * FROM expected EXCEPT SELECT * FROM actual)
                AND NOT EXISTS (SELECT * FROM actual EXCEPT SELECT * FROM expected)
            INTO sequence_complete;
            IF NOT sequence_complete THEN
                RAISE EXCEPTION 'Merry-go-round recipient sequence is incomplete'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("rotation_number", sa.Integer(), nullable=False),
        sa.Column("terms_cycle_id", sa.Uuid(), nullable=False),
        sa.Column("terms_program_version", sa.Integer(), nullable=False),
        sa.Column("assigned_minor", sa.BigInteger(), nullable=False),
        sa.Column("recurrence", sa.String(16), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consent_audit_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default="requested"),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("reviewer_id", sa.Uuid()),
        sa.Column("reviewer_assignment_id", sa.Uuid()),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("review_audit_id", sa.Uuid()),
        sa.Column("applied_cycle_id", sa.Uuid()),
        sa.Column("resolution_audit_id", sa.Uuid()),
        sa.Column("stale_reason", sa.String(64)),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{_TABLE}")),
        sa.ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_mgr_enrollment_membership",
        ),
        *(
            sa.ForeignKeyConstraint(
                [column],
                [f"{target}.id"],
                ondelete="RESTRICT",
                name=op.f(f"fk_{_TABLE}_{column}_{target}"),
            )
            for column, target in (
                ("program_id", "uvse_finance_contribution_program"),
                ("terms_cycle_id", "uvse_finance_contribution_cycle"),
                ("consent_audit_id", "uvse_audit_record"),
                ("reviewer_id", "uvse_identity"),
                ("reviewer_assignment_id", "uvse_admin_assignment"),
                ("review_audit_id", "uvse_audit_record"),
                ("resolution_audit_id", "uvse_audit_record"),
            )
        ),
        sa.ForeignKeyConstraint(
            ["applied_cycle_id"],
            ["uvse_finance_contribution_cycle.id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name=op.f(f"fk_{_TABLE}_applied_cycle_id_uvse_finance_contribution_cycle"),
        ),
        sa.UniqueConstraint(
            "program_id", "rotation_number", "identity_id", name="uq_mgr_enrollment_member"
        ),
        sa.CheckConstraint(
            "state IN ('requested','approved','declined','applied','stale')",
            name=op.f(f"ck_{_TABLE}_state"),
        ),
        sa.CheckConstraint(
            "rotation_number > 1 AND revision > 0", name=op.f(f"ck_{_TABLE}_version")
        ),
        sa.CheckConstraint(
            "terms_program_version > 0 AND assigned_minor > 0", name=op.f(f"ck_{_TABLE}_terms")
        ),
        sa.CheckConstraint(
            "recurrence IN ('weekly','monthly')", name=op.f(f"ck_{_TABLE}_recurrence")
        ),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'",
            name=op.f(f"ck_{_TABLE}_terms_digest"),
        ),
        sa.CheckConstraint(
            "(state = 'requested' AND reviewer_id IS NULL AND reviewer_assignment_id IS NULL "
            "AND reviewed_at IS NULL AND review_audit_id IS NULL) OR "
            "(state <> 'requested' AND reviewer_id IS NOT NULL AND reviewer_assignment_id IS NOT NULL "
            "AND reviewed_at IS NOT NULL AND reviewed_at >= requested_at "
            "AND review_audit_id IS NOT NULL)",
            name=op.f(f"ck_{_TABLE}_review"),
        ),
        sa.CheckConstraint(
            "(state = 'applied' AND applied_cycle_id IS NOT NULL "
            "AND resolution_audit_id IS NOT NULL AND stale_reason IS NULL) OR "
            "(state = 'stale' AND applied_cycle_id IS NULL "
            "AND resolution_audit_id IS NOT NULL AND stale_reason IS NOT NULL) OR "
            "(state IN ('requested','approved','declined') AND applied_cycle_id IS NULL "
            "AND resolution_audit_id IS NULL AND stale_reason IS NULL)",
            name=op.f(f"ck_{_TABLE}_resolution"),
        ),
    )
    op.create_index("ix_mgr_enrollment_queue", _TABLE, ["program_id", "rotation_number", "state"])
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_mgr_enrollment() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            scheme uvse_finance_contribution_program%ROWTYPE;
            latest integer;
            audit_id uuid;
            audit_actor uuid;
            audit_actor_type text;
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'MGR enrollment history is immutable' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO scheme FROM uvse_finance_contribution_program
            WHERE id = NEW.program_id FOR UPDATE;
            SELECT COALESCE(MAX(rotation_number), 0) INTO latest
            FROM {_RECIPIENT} WHERE program_id = NEW.program_id;
            IF scheme.program_type IS DISTINCT FROM 'merry_go_round'
               OR scheme.state NOT IN ('active', 'paused')
               OR NEW.rotation_number <> latest + 1 THEN
                RAISE EXCEPTION 'MGR enrollment rotation is closed' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'requested' OR NEW.revision <> 1
                   OR scheme.approved_by IS NULL OR scheme.approved_at IS NULL
                   OR scheme.currency IS DISTINCT FROM 'KES'
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle cycle
                       WHERE cycle.id = NEW.terms_cycle_id AND cycle.program_id = NEW.program_id
                         AND cycle.cycle_number = 1
                         AND cycle.program_version = NEW.terms_program_version
                   )
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle_participation snapshot
                       WHERE snapshot.cycle_id = NEW.terms_cycle_id
                         AND snapshot.assigned_minor = NEW.assigned_minor
                   )
                   OR EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle_participation snapshot
                       WHERE snapshot.cycle_id = NEW.terms_cycle_id
                         AND snapshot.assigned_minor IS DISTINCT FROM NEW.assigned_minor
                   )
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_membership membership
                       WHERE membership.id = NEW.membership_id
                         AND membership.user_id = NEW.identity_id
                         AND membership.group_id = scheme.scope_organization_id
                   )
                   OR NEW.assigned_minor IS DISTINCT FROM scheme.proposed_target_minor
                   OR NEW.recurrence IS DISTINCT FROM scheme.recurrence
                   -- Every text value has a restricted representation without spaces.
                   OR NEW.terms_digest IS DISTINCT FROM encode(
                       sha256(convert_to(replace(jsonb_build_array(
                           'uvse-mgr-enrollment-v1', NEW.program_id, scheme.scope_organization_id,
                           NEW.rotation_number, NEW.terms_cycle_id, NEW.terms_program_version,
                           'KES', NEW.assigned_minor, NEW.recurrence
                       )::text, ' ', ''), 'UTF8')), 'hex'
                   ) THEN
                    RAISE EXCEPTION 'MGR enrollment consent is invalid' USING ERRCODE = '23514';
                END IF;
                audit_id = NEW.consent_audit_id;
                audit_actor = NEW.identity_id;
                audit_actor_type = 'user';
            ELSE
                IF NEW.revision <> OLD.revision + 1
                   OR (to_jsonb(NEW) - ARRAY[
                       'state','revision','reviewer_id','reviewer_assignment_id',
                       'reviewed_at','review_audit_id','applied_cycle_id','resolution_audit_id',
                       'stale_reason'
                   ]) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY[
                       'state','revision','reviewer_id','reviewer_assignment_id',
                       'reviewed_at','review_audit_id','applied_cycle_id','resolution_audit_id',
                       'stale_reason'
                   ]) THEN
                    RAISE EXCEPTION 'MGR enrollment consent is immutable' USING ERRCODE = '23514';
                END IF;
                IF OLD.state = 'requested' AND NEW.state IN ('approved', 'declined') THEN
                    IF NEW.reviewer_id = NEW.identity_id OR NOT EXISTS (
                        SELECT 1 FROM uvse_admin_assignment assignment
                        WHERE assignment.id = NEW.reviewer_assignment_id
                          AND assignment.user_id = NEW.reviewer_id
                          AND assignment.organization_id = scheme.scope_organization_id
                          AND assignment.role = 'group_leader' AND assignment.state = 'active'
                          AND assignment.starts_at <= NEW.reviewed_at
                          AND (assignment.expires_at IS NULL OR assignment.expires_at > NEW.reviewed_at)
                    ) THEN
                        RAISE EXCEPTION 'MGR enrollment reviewer is out of scope' USING ERRCODE = '23514';
                    END IF;
                    audit_id = NEW.review_audit_id;
                    audit_actor = NEW.reviewer_id;
                    audit_actor_type = 'user';
                ELSIF OLD.state = 'approved' AND NEW.state IN ('applied', 'stale') THEN
                    IF (NEW.reviewer_id, NEW.reviewer_assignment_id, NEW.reviewed_at, NEW.review_audit_id)
                       IS DISTINCT FROM (OLD.reviewer_id, OLD.reviewer_assignment_id,
                           OLD.reviewed_at, OLD.review_audit_id)
                       OR (NEW.state = 'applied' AND scheme.state <> 'active') THEN
                        RAISE EXCEPTION 'MGR enrollment review is immutable' USING ERRCODE = '23514';
                    END IF;
                    audit_id = NEW.resolution_audit_id;
                    audit_actor = NULL;
                    audit_actor_type = 'system';
                ELSE
                    RAISE EXCEPTION 'MGR enrollment transition is invalid' USING ERRCODE = '23514';
                END IF;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = audit_id
                  AND audit.actor_type = audit_actor_type
                  AND audit.actor_id IS NOT DISTINCT FROM audit_actor
                  AND audit.action = 'finance.contribution.merry_go_round.enrollment.' || NEW.state
                  AND audit.resource_type = 'finance_mgr_enrollment'
                  AND audit.resource_id = NEW.id AND audit.scope_id = scheme.scope_organization_id
                  AND audit.outcome = 'success'
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
                  AND audit.details -> 'version' = to_jsonb(NEW.terms_program_version)
                  AND audit.details -> 'rotation_number' = to_jsonb(NEW.rotation_number)
                  AND audit.details -> 'amount_minor' = to_jsonb(NEW.assigned_minor)
            ) THEN
                RAISE EXCEPTION 'MGR enrollment lacks matching audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_enrollment_change
        BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE}
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_enrollment();
        CREATE TRIGGER trg_mgr_enrollment_truncate BEFORE TRUNCATE ON {_TABLE}
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_enrollment();
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_mgr_recipient_enrollment() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.rotation_number > 1 AND NOT EXISTS (
                SELECT 1 FROM {_RECIPIENT} prior
                WHERE prior.program_id = NEW.program_id
                  AND prior.rotation_number = NEW.rotation_number - 1
                  AND prior.membership_id = NEW.membership_id AND prior.identity_id = NEW.identity_id
            ) AND NOT EXISTS (
                SELECT 1 FROM {_TABLE} enrollment
                WHERE enrollment.program_id = NEW.program_id
                  AND enrollment.rotation_number = NEW.rotation_number
                  AND enrollment.membership_id = NEW.membership_id
                  AND enrollment.identity_id = NEW.identity_id AND enrollment.state = 'applied'
            ) THEN
                RAISE EXCEPTION 'MGR roster addition lacks applied consent' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_recipient_enrollment BEFORE INSERT ON {_RECIPIENT}
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_recipient_enrollment();
        """
    )
    _round_guard(expand_rosters=True)
    op.execute(
        f"""
        CREATE FUNCTION uvse_require_mgr_enrollment_seal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_round round_row
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = round_row.cycle_id
                  AND cycle.program_id = round_row.program_id
                JOIN {_RECIPIENT} first_recipient ON first_recipient.id = round_row.recipient_id
                  AND first_recipient.program_id = round_row.program_id
                JOIN {_RECIPIENT} member ON member.program_id = round_row.program_id
                  AND member.rotation_number = first_recipient.rotation_number
                JOIN uvse_finance_contribution_cycle_participation snapshot
                  ON snapshot.cycle_id = round_row.cycle_id
                JOIN uvse_finance_contribution_participation participation
                  ON participation.id = snapshot.participation_id
                WHERE round_row.program_id = NEW.program_id AND round_row.cycle_id = NEW.applied_cycle_id
                  AND first_recipient.rotation_number = NEW.rotation_number
                  AND first_recipient.position = 1
                  AND member.membership_id = NEW.membership_id AND member.identity_id = NEW.identity_id
                  AND participation.program_id = NEW.program_id
                  AND participation.identity_id = NEW.identity_id
                  AND participation.state = 'approved'
                  AND participation.assigned_minor = NEW.assigned_minor
                  AND participation.approved_by = NEW.reviewer_id
                  AND participation.approved_at = NEW.reviewed_at
                  AND participation.accepted_at = NEW.requested_at
                  AND snapshot.state = 'enrolled'
                  AND snapshot.assigned_minor = NEW.assigned_minor
            ) THEN
                RAISE EXCEPTION 'MGR enrollment must seal with the first cycle' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER trg_mgr_enrollment_seal AFTER UPDATE ON {_TABLE}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state = 'applied')
        EXECUTE FUNCTION uvse_require_mgr_enrollment_seal();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("MGR enrollment history must be retained before downgrade.")
    op.execute(f"DROP TRIGGER trg_mgr_recipient_enrollment ON {_RECIPIENT}")
    op.execute("DROP FUNCTION uvse_guard_mgr_recipient_enrollment()")
    _round_guard(expand_rosters=False)
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_require_mgr_enrollment_seal()")
    op.execute("DROP FUNCTION uvse_guard_mgr_enrollment()")
