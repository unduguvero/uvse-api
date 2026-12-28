"""Require verified private files for new matching claims and grant payments."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0164_grow_matching_claim_files"
down_revision: str | None = "0163_mgr_guarantee_agreement"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FILE = "uvse_finance_grow_matching_claim_file"
_CLAIM = "uvse_finance_grow_matching_claim"
_MILESTONE = "uvse_finance_grow_matching_milestone"
_VERIFICATION = "uvse_finance_grow_matching_verification"
_APPROVAL = "uvse_finance_grow_matching_grant_approval"
_POSTING = "uvse_finance_grow_matching_grant_settlement"
_ENROLLMENT = "uvse_finance_grow_program_enrollment"


def upgrade() -> None:
    op.create_table(
        _FILE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("milestone_id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column(
            "review_cbo_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(16), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.ForeignKeyConstraint(
            ["milestone_id", "program_id", "version_id"],
            [f"{_MILESTONE}.id", f"{_MILESTONE}.program_id", f"{_MILESTONE}.version_id"],
            name="fk_matching_claim_file_milestone",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "subject_id", "membership_id"],
            [
                f"{_ENROLLMENT}.id",
                f"{_ENROLLMENT}.program_id",
                f"{_ENROLLMENT}.version_id",
                f"{_ENROLLMENT}.identity_id",
                f"{_ENROLLMENT}.membership_id",
            ],
            name="fk_matching_claim_file_enrollment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "milestone_id", "enrollment_id", "sha256", name="uq_matching_claim_file_upload"
        ),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("media_type IN ('image/jpeg', 'image/png')", name="media_type"),
        sa.CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        sa.CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )
    op.add_column(
        _VERIFICATION,
        sa.Column(
            "evidence_read_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        ),
    )
    op.create_index(
        "ix_grow_matching_claim_evidence_review",
        "uvse_audit_record",
        ["resource_id", "actor_id", "occurred_at"],
        postgresql_where=sa.text("action = 'finance.grow.matching.claim_evidence_reviewed'"),
    )
    op.execute(f"""
        CREATE FUNCTION uvse_guard_grow_matching_claim_file() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow matching claim files are immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM {_ENROLLMENT} enrolled
                JOIN uvse_finance_grow_program_terms_acceptance accepted
                    ON accepted.enrollment_id = enrolled.id
                JOIN uvse_membership member ON member.id = enrolled.membership_id
                JOIN {_MILESTONE} milestone ON milestone.id = NEW.milestone_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                WHERE enrolled.id = NEW.enrollment_id AND enrolled.state = 'enrolled'
                  AND member.id = NEW.membership_id AND member.user_id = NEW.subject_id
                  AND member.cbo_id = NEW.review_cbo_id AND member.state = 'active'
                  AND member.starts_at <= clock_timestamp()
                  AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                  AND NEW.uploaded_at >= milestone.opens_at
                  AND NEW.uploaded_at <= clock_timestamp() AND clock_timestamp() < milestone.closes_at
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.subject_id
                  AND audit.action = 'finance.grow.matching.claim_evidence_uploaded'
                  AND audit.resource_type = 'finance_grow_matching_claim_file'
                  AND audit.resource_id = NEW.id AND audit.scope_id = NEW.review_cbo_id
                  AND audit.outcome = 'success'
                  AND audit.details->>'terms_sha256' = 'sha256:' || NEW.sha256
            ) THEN
                RAISE EXCEPTION 'Grow matching claim file scope mismatch' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER matching_claim_file_guard BEFORE INSERT OR UPDATE OR DELETE ON {_FILE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_claim_file();
        CREATE TRIGGER matching_claim_file_retain BEFORE TRUNCATE ON {_FILE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_matching_claim_file();

        CREATE FUNCTION uvse_guard_grow_matching_custody() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            claim {_CLAIM}%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = '{_CLAIM}' THEN
                claim := NEW;
            ELSE
                SELECT * INTO STRICT claim FROM {_CLAIM} WHERE id = NEW.claim_id;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM {_FILE} attachment
                WHERE attachment.id = claim.evidence_id AND attachment.sha256 = claim.evidence_sha256
                  AND attachment.milestone_id = claim.milestone_id
                  AND attachment.program_id = claim.program_id AND attachment.version_id = claim.version_id
                  AND attachment.enrollment_id = claim.enrollment_id
                  AND attachment.subject_id = claim.subject_id AND attachment.membership_id = claim.membership_id
                  AND attachment.review_cbo_id = claim.review_cbo_id
                  AND attachment.uploaded_at <= claim.submitted_at
            ) THEN
                RAISE EXCEPTION 'Grow matching requires the exact claim file' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_VERIFICATION}' THEN
                IF NEW.evidence_id IS DISTINCT FROM claim.evidence_id
                    OR NEW.evidence_sha256 IS DISTINCT FROM claim.evidence_sha256
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record audit
                        WHERE audit.id = NEW.evidence_read_audit_id
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.verified_by
                          AND audit.action = 'finance.grow.matching.claim_evidence_reviewed'
                          AND audit.resource_type = 'finance_grow_matching_claim'
                          AND audit.resource_id = claim.id AND audit.scope_id = claim.review_cbo_id
                          AND audit.outcome = 'success'
                          AND audit.details->>'assignment_id' = NEW.verified_assignment_id::text
                          AND audit.details->>'terms_sha256' = 'sha256:' || claim.claim_sha256
                          AND audit.occurred_at >= claim.submitted_at
                          AND audit.occurred_at <= NEW.verified_at
                    )
                THEN
                    RAISE EXCEPTION 'Grow matching requires evidence read by its independent reviewer'
                        USING ERRCODE = '23514';
                END IF;
            ELSIF TG_TABLE_NAME IN ('{_APPROVAL}', '{_POSTING}') THEN
                IF NOT EXISTS (
                    SELECT 1 FROM {_VERIFICATION} proof
                    WHERE proof.claim_id = NEW.claim_id AND proof.evidence_read_audit_id IS NOT NULL
                      AND proof.decision = 'verified'
                ) THEN
                    RAISE EXCEPTION 'Grow matching payment requires custodied verification'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_CLAIM, _VERIFICATION, _APPROVAL, _POSTING):
        op.execute(f"""
            CREATE TRIGGER matching_custody_guard BEFORE INSERT ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_custody()
        """)


def downgrade() -> None:
    # Hold legacy rows too. Removing the guards could otherwise enable their first payment.
    for table in (_CLAIM, _VERIFICATION, _APPROVAL, _POSTING, _FILE):
        op.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_FILE}) OR EXISTS (SELECT 1 FROM {_CLAIM})")
    ):
        raise RuntimeError("Grow matching custody and first-payment guards must be retained")
    for table in (_POSTING, _APPROVAL, _VERIFICATION, _CLAIM):
        op.execute(f"DROP TRIGGER matching_custody_guard ON {table}")
    op.execute("DROP FUNCTION uvse_guard_grow_matching_custody()")
    op.drop_index("ix_grow_matching_claim_evidence_review", table_name="uvse_audit_record")
    op.drop_column(_VERIFICATION, "evidence_read_audit_id")
    op.drop_table(_FILE)
    op.execute("DROP FUNCTION uvse_guard_grow_matching_claim_file()")
