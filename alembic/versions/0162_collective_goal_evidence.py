"""Retain verified collective-goal evidence independently of other private assets."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0162_collective_goal_evidence"
down_revision: str | None = "0161_member_exit_review"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EVIDENCE = "uvse_finance_collective_goal_evidence"
_PLAN = "uvse_finance_collective_goal_plan"
_INSTALLMENT = "uvse_finance_collective_installment"


def upgrade() -> None:
    op.create_table(
        _EVIDENCE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "goal_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("plan_id", sa.Uuid(), sa.ForeignKey(f"{_PLAN}.id", ondelete="RESTRICT")),
        sa.Column("uploader_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column(
            "appointment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(16), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "uploader_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_evidence_uploader",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("media_type IN ('image/jpeg', 'image/png')", name="media_type"),
        sa.CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        sa.CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
        sa.UniqueConstraint(
            "goal_id",
            "plan_id",
            "appointment_id",
            "sha256",
            name="uq_collective_evidence_upload",
            postgresql_nulls_not_distinct=True,
        ),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_evidence_audit"),
    )
    op.execute(f"""
        CREATE FUNCTION uvse_guard_collective_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Collective goal evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_program goal
                JOIN uvse_executive_appointment seat ON seat.id = NEW.appointment_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                WHERE goal.id = NEW.goal_id AND goal.program_type = 'organization_goal'
                  AND goal.owner_type = 'organization'
                  AND goal.owner_organization_id = goal.scope_organization_id
                  AND seat.organization_id = goal.scope_organization_id
                  AND seat.member_user_id = NEW.uploader_id AND seat.membership_id = NEW.membership_id
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.uploader_id
                  AND audit.action = 'finance.collective_goal.evidence_uploaded'
                  AND audit.resource_type = 'collective_goal_evidence' AND audit.resource_id = NEW.id
                  AND audit.scope_id = goal.scope_organization_id AND audit.outcome = 'success'
            ) OR (NEW.plan_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM {_PLAN} WHERE id = NEW.plan_id AND goal_id = NEW.goal_id
            )) THEN
                RAISE EXCEPTION 'Collective goal evidence scope mismatch' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER collective_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON {_EVIDENCE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_evidence();
        CREATE TRIGGER collective_evidence_retain BEFORE TRUNCATE ON {_EVIDENCE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_collective_evidence();

        CREATE FUNCTION uvse_guard_collective_evidence_link() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_PLAN}' THEN
                IF EXISTS (
                    SELECT 1 FROM jsonb_array_elements(NEW.evidence_refs) reference
                    WHERE NOT EXISTS (
                        SELECT 1 FROM {_EVIDENCE} evidence
                        WHERE evidence.id = (reference->>'reference_id')::uuid
                          AND evidence.sha256 = reference->>'sha256'
                          AND evidence.goal_id = NEW.goal_id AND evidence.plan_id IS NULL
                          AND evidence.uploader_id = NEW.proposer_id
                          AND evidence.membership_id = NEW.proposer_membership_id
                          AND evidence.appointment_id = NEW.proposer_appointment_id
                    )
                ) THEN
                    RAISE EXCEPTION 'Collective plan evidence unavailable' USING ERRCODE = '23514';
                END IF;
            ELSIF NOT EXISTS (
                SELECT 1 FROM {_EVIDENCE} evidence
                WHERE evidence.id = NEW.evidence_reference_id AND evidence.sha256 = NEW.evidence_sha256
                  AND evidence.goal_id = NEW.goal_id AND evidence.plan_id = NEW.plan_id
                  AND evidence.uploader_id = NEW.requester_id
                  AND evidence.membership_id = NEW.requester_membership_id
                  AND evidence.appointment_id = NEW.requester_appointment_id
            ) THEN
                RAISE EXCEPTION 'Collective installment evidence unavailable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_collective_evidence_link BEFORE INSERT ON {_PLAN}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_evidence_link();
        CREATE TRIGGER uvse_collective_evidence_link BEFORE INSERT ON {_INSTALLMENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_evidence_link();
    """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            LOCK TABLE {_EVIDENCE} IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM {_EVIDENCE}) THEN
                RAISE EXCEPTION 'Verified collective goal evidence requires retention' USING ERRCODE = '23514';
            END IF;
        END $$;
        DROP TRIGGER uvse_collective_evidence_link ON {_INSTALLMENT};
        DROP TRIGGER uvse_collective_evidence_link ON {_PLAN};
        DROP FUNCTION uvse_guard_collective_evidence_link();
    """)
    op.drop_table(_EVIDENCE)
    op.execute("DROP FUNCTION uvse_guard_collective_evidence()")
