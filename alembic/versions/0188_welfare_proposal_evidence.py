"""Keep welfare proposal evidence private and bind each upload once."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0188_welfare_proposal_evidence"
down_revision: str | None = "0187_exit_payout_failure"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EVIDENCE = "uvse_finance_welfare_proposal_evidence"
_PROPOSAL = "uvse_finance_welfare_fund_proposal"
_FUND = "uvse_finance_welfare_fund"


def _fk(name: str, target: str) -> sa.Column[UUID]:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target, ondelete="RESTRICT"), nullable=False)


def upgrade() -> None:
    op.create_table(
        _EVIDENCE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("proposal_id", sa.Uuid(), sa.ForeignKey(f"{_PROPOSAL}.id", ondelete="RESTRICT")),
        _fk("group_id", "uvse_organization.id"),
        _fk("cbo_id", "uvse_organization.id"),
        _fk("branch_id", "uvse_organization.id"),
        sa.Column("beneficiary_id", sa.Uuid(), nullable=False),
        sa.Column("beneficiary_membership_id", sa.Uuid(), nullable=False),
        _fk("uploader_id", "uvse_identity.id"),
        _fk("uploader_assignment_id", "uvse_admin_assignment.id"),
        sa.Column("purpose", sa.String(24), nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("closes_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("allow_partial_before_target", sa.Boolean(), nullable=False),
        sa.Column("allow_residual_beneficiary_payout", sa.Boolean(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(16), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        _fk("audit_id", "uvse_audit_record.id"),
        sa.UniqueConstraint("proposal_id"),
        sa.UniqueConstraint("audit_id"),
        sa.ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_proposal_evidence_beneficiary",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "purpose IN ('medical','bereavement','disaster','education','other')", name="purpose"
        ),
        sa.CheckConstraint("target_minor > 0 AND closes_at > uploaded_at", name="terms"),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("media_type IN ('image/jpeg','image/png')", name="media_type"),
        sa.CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        sa.CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )
    op.execute(f"""
        CREATE FUNCTION uvse_guard_welfare_proposal_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.proposal_id IS NOT NULL OR NEW.uploaded_at > clock_timestamp() OR NOT EXISTS (
                    SELECT 1
                    FROM uvse_organization group_row
                    JOIN uvse_organization cbo ON cbo.id = group_row.parent_id
                    JOIN uvse_membership member ON member.group_id = group_row.id
                    JOIN uvse_identity identity ON identity.id = member.user_id
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                    WHERE group_row.id = NEW.group_id AND cbo.id = NEW.cbo_id
                      AND cbo.parent_id = NEW.branch_id AND member.cbo_id = cbo.id
                      AND member.id = NEW.beneficiary_membership_id
                      AND member.user_id = NEW.beneficiary_id AND member.state = 'active'
                      AND member.starts_at <= NEW.uploaded_at
                      AND (member.expires_at IS NULL OR member.expires_at > NEW.uploaded_at)
                      AND identity.status = 'active' AND identity.activated_at <= NEW.uploaded_at
                      AND uvse_welfare_use_authority(NEW.uploader_assignment_id, NEW.uploader_id,
                              NEW.group_id, 'group', 'group_leader')
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.uploader_id
                      AND audit.action = 'finance.welfare.proposal.evidence_uploaded'
                      AND audit.resource_type = 'finance_welfare_proposal_evidence'
                      AND audit.resource_id = NEW.id AND audit.scope_id = NEW.group_id
                      AND audit.outcome = 'success'
                      AND audit.details ->> 'assignment_id' = NEW.uploader_assignment_id::text
                      AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.sha256
                ) THEN
                    RAISE EXCEPTION 'Welfare proposal evidence scope mismatch' USING ERRCODE = '23514';
                END IF;
            ELSIF TG_OP = 'UPDATE' AND pg_trigger_depth() > 1 AND OLD.proposal_id IS NULL
                  AND NEW.proposal_id IS NOT NULL
                  AND to_jsonb(OLD) - 'proposal_id' = to_jsonb(NEW) - 'proposal_id' THEN
                RETURN NEW;
            ELSE
                RAISE EXCEPTION 'Private welfare proposal evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER welfare_proposal_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON {_EVIDENCE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_proposal_evidence();
        CREATE TRIGGER welfare_proposal_evidence_retain BEFORE TRUNCATE ON {_EVIDENCE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_welfare_proposal_evidence();

        CREATE FUNCTION uvse_bind_welfare_proposal_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE {_EVIDENCE} e SET proposal_id = NEW.id
            WHERE e.id = NEW.evidence_id AND e.sha256 = NEW.evidence_sha256 AND e.proposal_id IS NULL
              AND e.group_id = NEW.group_id AND e.cbo_id = NEW.cbo_id AND e.branch_id = NEW.branch_id
              AND e.beneficiary_id = NEW.beneficiary_id AND e.beneficiary_membership_id = NEW.beneficiary_membership_id
              AND e.uploader_id = NEW.proposer_id AND e.uploader_assignment_id = NEW.proposer_assignment_id
              AND e.purpose = NEW.purpose AND e.target_minor = NEW.target_minor AND e.closes_at = NEW.closes_at
              AND e.allow_partial_before_target = NEW.allow_partial_before_target
              AND e.uploaded_at <= NEW.proposed_at;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Welfare proposal requires exact private evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER welfare_proposal_link_private_evidence AFTER INSERT ON {_PROPOSAL}
            FOR EACH ROW EXECUTE FUNCTION uvse_bind_welfare_proposal_evidence();

        CREATE FUNCTION uvse_guard_welfare_fund_proposal_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_EVIDENCE} e
                WHERE e.proposal_id = NEW.proposal_id
                  AND e.allow_residual_beneficiary_payout = EXISTS (
                    SELECT 1 FROM uvse_finance_welfare_residual_terms r WHERE r.proposal_id = NEW.proposal_id
                  )
            ) THEN
                RAISE EXCEPTION 'New welfare fund requires verified proposal custody' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER welfare_fund_custodied_proposal BEFORE INSERT ON {_FUND}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_fund_proposal_evidence();
    """)


def downgrade() -> None:
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_EVIDENCE}) THEN
                RAISE EXCEPTION 'Private welfare proposal evidence requires retention' USING ERRCODE = '23514';
            END IF;
        END;
        $$;
        DROP TRIGGER welfare_fund_custodied_proposal ON {_FUND};
        DROP FUNCTION uvse_guard_welfare_fund_proposal_evidence();
        DROP TRIGGER welfare_proposal_link_private_evidence ON {_PROPOSAL};
        DROP FUNCTION uvse_bind_welfare_proposal_evidence();
        DROP TRIGGER welfare_proposal_evidence_retain ON {_EVIDENCE};
        DROP TRIGGER welfare_proposal_evidence_guard ON {_EVIDENCE};
        DROP FUNCTION uvse_guard_welfare_proposal_evidence();
    """)
    op.drop_table(_EVIDENCE)
