"""Bind welfare use to private evidence and exact independent reviewer delivery."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0165_welfare_private_evidence"
down_revision: str | None = "0164_grow_matching_claim_files"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FILE = "uvse_finance_welfare_use_evidence"
_READ = "uvse_finance_welfare_use_evidence_read"
_CASE = "uvse_finance_welfare_use_case"
_DECISION = "uvse_finance_welfare_use_decision"
_SETTLEMENT = "uvse_finance_welfare_settlement"


def _fk(name: str, target: str) -> sa.Column[UUID]:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target, ondelete="RESTRICT"), nullable=False)


def upgrade() -> None:
    op.create_table(
        _FILE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("fund_id", "uvse_finance_welfare_fund.proposal_id"),
        _fk("beneficiary_id", "uvse_identity.id"),
        _fk("uploader_id", "uvse_identity.id"),
        _fk("uploader_assignment_id", "uvse_admin_assignment.id"),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(16), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        _fk("audit_id", "uvse_audit_record.id"),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("kind IN ('payout','residual_beneficiary')", name="kind"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("media_type IN ('image/jpeg','image/png')", name="media_type"),
        sa.CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        sa.CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )
    op.create_table(
        _READ,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("case_id", f"{_CASE}.id"),
        _fk("evidence_id", f"{_FILE}.id"),
        _fk("reviewer_id", "uvse_identity.id"),
        _fk("assignment_id", "uvse_admin_assignment.id"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("side", sa.String(12), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        _fk("audit_id", "uvse_audit_record.id"),
        sa.CheckConstraint("side IN ('cbo','branch')", name="side"),
        sa.UniqueConstraint("case_id", "session_id", name="uq_welfare_evidence_read_session"),
        sa.UniqueConstraint("audit_id"),
    )
    op.add_column(
        _DECISION,
        sa.Column("evidence_read_id", sa.Uuid(), sa.ForeignKey(f"{_READ}.id", ondelete="RESTRICT")),
    )
    op.create_index("ix_welfare_use_case_evidence", _CASE, ["evidence_id"])
    _install_evidence_guards()
    _install_command_guards()


def _install_evidence_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_welfare_private_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Private welfare evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_FILE}' THEN
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_finance_welfare_fund_proposal proposal
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                    WHERE proposal.id = NEW.fund_id AND proposal.beneficiary_id = NEW.beneficiary_id
                      AND NEW.uploaded_at <= clock_timestamp()
                      AND uvse_welfare_use_authority(NEW.uploader_assignment_id, NEW.uploader_id,
                          proposal.group_id, 'group', 'group_leader')
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.uploader_id
                      AND audit.action = 'finance.welfare.use.evidence_uploaded'
                      AND audit.resource_type = 'finance_welfare_use_evidence'
                      AND audit.resource_id = NEW.id AND audit.scope_id = proposal.group_id
                      AND audit.outcome = 'success'
                      AND audit.details ->> 'assignment_id' = NEW.uploader_assignment_id::text
                      AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.sha256
                      AND audit.details ->> 'amount_minor' = NEW.amount_minor::text
                      AND audit.details ->> 'purpose' = NEW.kind
                ) THEN
                    RAISE EXCEPTION 'Private welfare evidence scope mismatch' USING ERRCODE = '23514';
                END IF;
            ELSIF NOT EXISTS (
                SELECT 1 FROM {_CASE} case_row
                JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = case_row.fund_id
                JOIN {_FILE} file ON file.id = NEW.evidence_id AND file.id = case_row.evidence_id
                     AND file.sha256 = case_row.evidence_sha256 AND file.fund_id = case_row.fund_id
                     AND file.beneficiary_id = proposal.beneficiary_id
                     AND file.uploader_id = case_row.requester_id
                     AND file.uploader_assignment_id = case_row.requester_assignment_id
                     AND file.kind = case_row.kind AND file.amount_minor = case_row.amount_minor
                JOIN uvse_session session_row ON session_row.id = NEW.session_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                CROSS JOIN LATERAL (
                    SELECT CASE NEW.side WHEN 'cbo' THEN proposal.cbo_id ELSE proposal.branch_id END AS scope_id
                ) review_scope
                WHERE case_row.id = NEW.case_id
                  AND NEW.read_at >= case_row.requested_at AND NEW.read_at <= clock_timestamp()
                  AND session_row.user_id = NEW.reviewer_id AND session_row.assignment_id = NEW.assignment_id
                  AND session_row.audience = 'admin' AND session_row.purpose = 'business'
                  AND session_row.revoked_at IS NULL AND session_row.expires_at > clock_timestamp()
                  AND uvse_welfare_use_authority(NEW.assignment_id, NEW.reviewer_id,
                      review_scope.scope_id, NEW.side, NEW.side || '_admin')
                  AND NOT uvse_welfare_use_same_person(NEW.reviewer_id, case_row.requester_id)
                  AND NOT uvse_welfare_use_same_person(NEW.reviewer_id, proposal.proposer_id)
                  AND NOT uvse_welfare_use_same_person(NEW.reviewer_id, proposal.beneficiary_id)
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.reviewer_id
                  AND audit.action = 'finance.welfare.use.evidence_delivered'
                  AND audit.resource_type = 'finance_welfare_use_case'
                  AND audit.resource_id = NEW.case_id AND audit.scope_id = review_scope.scope_id
                  AND audit.outcome = 'success'
                  AND audit.details ->> 'assignment_id' = NEW.assignment_id::text
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || case_row.case_sha256
                  AND audit.details ->> 'purpose' = NEW.side
            ) THEN
                RAISE EXCEPTION 'Private welfare evidence delivery mismatch' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_FILE, _READ):
        op.execute(f"""
            CREATE TRIGGER welfare_private_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_private_evidence();
            CREATE TRIGGER welfare_private_evidence_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_welfare_private_evidence();
        """)


def _install_command_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_welfare_private_evidence_use() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_CASE}' THEN
                IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                    RAISE EXCEPTION 'Welfare evidence requires current custody visibility' USING ERRCODE = '23514';
                END IF;
                PERFORM proposal_id FROM uvse_finance_welfare_fund WHERE proposal_id = NEW.fund_id FOR UPDATE;
                IF NOT EXISTS (
                    SELECT 1 FROM {_FILE} file
                    JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = NEW.fund_id
                    WHERE file.id = NEW.evidence_id AND file.fund_id = NEW.fund_id
                      AND file.sha256 = NEW.evidence_sha256 AND file.beneficiary_id = proposal.beneficiary_id
                      AND file.uploader_id = NEW.requester_id AND file.uploader_assignment_id = NEW.requester_assignment_id
                      AND file.kind = NEW.kind AND file.amount_minor = NEW.amount_minor
                      AND file.uploaded_at <= NEW.requested_at
                ) OR EXISTS (SELECT 1 FROM {_CASE} prior WHERE prior.evidence_id = NEW.evidence_id)
                THEN
                    RAISE EXCEPTION 'Welfare use requires unused private evidence' USING ERRCODE = '23514';
                END IF;
            ELSIF TG_TABLE_NAME = '{_DECISION}' THEN
                IF NEW.decision = 'approved' AND NOT EXISTS (
                    SELECT 1 FROM {_CASE} case_row
                    JOIN {_READ} delivery ON delivery.id = NEW.evidence_read_id
                        AND delivery.case_id = case_row.id AND delivery.evidence_id = case_row.evidence_id
                    JOIN uvse_session session_row ON session_row.id = delivery.session_id
                    WHERE case_row.id = NEW.case_id AND delivery.reviewer_id = NEW.reviewer_id
                      AND delivery.assignment_id = NEW.reviewer_assignment_id AND delivery.side = NEW.side
                      AND delivery.read_at <= NEW.decided_at
                      AND session_row.revoked_at IS NULL AND session_row.expires_at > clock_timestamp()
                      AND session_row.assignment_id = NEW.reviewer_assignment_id
                ) THEN
                    RAISE EXCEPTION 'Welfare approval requires private evidence delivery' USING ERRCODE = '23514';
                END IF;
            ELSIF 2 <> (
                SELECT count(*) FROM {_CASE} case_row
                JOIN {_DECISION} decision ON decision.case_id = case_row.id
                JOIN {_READ} delivery ON delivery.id = decision.evidence_read_id
                     AND delivery.case_id = case_row.id AND delivery.evidence_id = case_row.evidence_id
                     AND delivery.reviewer_id = decision.reviewer_id
                     AND delivery.assignment_id = decision.reviewer_assignment_id AND delivery.side = decision.side
                WHERE case_row.id = NEW.case_id AND decision.decision = 'approved'
                  AND ((decision.id = NEW.cbo_decision_id AND decision.side = 'cbo')
                    OR (decision.id = NEW.branch_decision_id AND decision.side = 'branch'))
            ) THEN
                RAISE EXCEPTION 'Welfare settlement requires both private evidence deliveries' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_CASE, _DECISION, _SETTLEMENT):
        op.execute(f"""
            CREATE TRIGGER welfare_private_evidence_use BEFORE INSERT ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_private_evidence_use();
        """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            LOCK TABLE {_CASE}, {_DECISION}, {_SETTLEMENT}, {_FILE}, {_READ} IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM {_FILE}) OR EXISTS (
                SELECT 1 FROM {_CASE} pending
                JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = pending.fund_id
                LEFT JOIN {_SETTLEMENT} settled ON settled.case_id = pending.id
                WHERE settled.case_id IS NULL
                  AND (pending.kind = 'residual_beneficiary' OR proposal.closes_at > clock_timestamp())
                  AND NOT EXISTS (SELECT 1 FROM {_DECISION} veto
                      WHERE veto.case_id = pending.id AND veto.decision = 'declined')
            ) THEN
                RAISE EXCEPTION 'Private welfare evidence requires retention' USING ERRCODE = '23514';
            END IF;
        END $$;
    """)
    for table in (_SETTLEMENT, _DECISION, _CASE):
        op.execute(f"DROP TRIGGER welfare_private_evidence_use ON {table}")
    op.execute("DROP FUNCTION uvse_guard_welfare_private_evidence_use()")
    op.drop_index("ix_welfare_use_case_evidence", table_name=_CASE)
    op.drop_column(_DECISION, "evidence_read_id")
    op.drop_table(_READ)
    op.drop_table(_FILE)
    op.execute("DROP FUNCTION uvse_guard_welfare_private_evidence()")
