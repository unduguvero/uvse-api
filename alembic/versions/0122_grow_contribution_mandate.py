"""Add separately authorized, owner-revocable Grow recurring contribution mandates."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0122_grow_contribution_mandate"
down_revision: str | None = "0121_grow_recurring_terms"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_grow_contribution_mandate"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("acceptance_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("pin_revision", sa.Integer(), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorized_audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_audit_id", sa.Uuid(), nullable=True, unique=True),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.CheckConstraint("security_version > 0 AND pin_revision > 0", name="proof_revision"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= authorized_at AND revoked_audit_id IS NOT NULL)",
            name="revocation",
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "identity_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name="fk_grow_contribution_mandate_enrollment",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["acceptance_id"],
            ["uvse_finance_grow_program_terms_acceptance.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["authorized_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["revoked_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
    )
    op.create_index(
        "ix_grow_contribution_mandate_owner", _TABLE, ["program_id", "identity_id", "authorized_at"]
    )
    op.create_index(
        "uq_grow_contribution_mandate_current",
        _TABLE,
        ["enrollment_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_grow_contribution_mandate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            audit_id uuid;
            action_name text;
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'Grow contribution mandate history must be retained'
                    USING ERRCODE = '23514';
            ELSIF TG_OP = 'INSERT' THEN
                PERFORM id FROM uvse_finance_grow_program WHERE id = NEW.program_id FOR UPDATE;
                IF NEW.revoked_at IS NOT NULL OR NEW.revoked_audit_id IS NOT NULL
                   OR NEW.authorized_at > clock_timestamp()
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_grow_program_terms_acceptance a
                       JOIN uvse_finance_grow_program_enrollment e ON e.id = a.enrollment_id
                       JOIN uvse_finance_grow_program_version v ON v.id = e.version_id
                       JOIN uvse_finance_wallet w ON w.id = NEW.wallet_id
                       JOIN uvse_identity i ON i.id = e.identity_id
                       JOIN uvse_wallet_pin pin ON pin.user_id = i.id
                       WHERE a.id = NEW.acceptance_id AND e.id = NEW.enrollment_id
                         AND e.program_id = NEW.program_id AND e.membership_id = NEW.membership_id
                         AND e.version_id = NEW.version_id AND e.identity_id = NEW.identity_id
                         AND e.state = 'enrolled' AND a.terms_sha256 = NEW.terms_sha256
                         AND a.accepted_at <= NEW.authorized_at AND v.state = 'published'
                         AND v.recurring_contribution IS NOT NULL
                         AND NOT EXISTS (
                             SELECT 1 FROM uvse_finance_grow_program_version newer
                             WHERE newer.program_id = e.program_id AND newer.state = 'published'
                               AND newer.version > v.version
                         )
                         AND w.identity_id = NEW.identity_id AND w.organization_id IS NULL
                         AND w.purpose = 'personal' AND w.state = 'active' AND w.currency = 'KES'
                         AND i.status = 'active' AND i.security_version = NEW.security_version
                         AND pin.revision = NEW.pin_revision
                   ) THEN
                    RAISE EXCEPTION 'Grow contribution mandate requires matching effective owner terms'
                        USING ERRCODE = '23514';
                END IF;
                audit_id := NEW.authorized_audit_id;
                action_name := 'finance.grow.program_contribution_mandate.authorized';
            ELSE
                IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
                   OR NEW.revoked_at > clock_timestamp()
                   OR (to_jsonb(OLD) - ARRAY['revoked_at','revoked_audit_id'])
                      IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['revoked_at','revoked_audit_id']) THEN
                    RAISE EXCEPTION 'Grow contribution mandates only permit a single revocation'
                        USING ERRCODE = '23514';
                END IF;
                audit_id := NEW.revoked_audit_id;
                action_name := 'finance.grow.program_contribution_mandate.revoked';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record r
                WHERE r.id = audit_id AND r.actor_id = NEW.identity_id
                  AND r.actor_type = 'user' AND r.scope_id = NEW.program_id
                  AND r.resource_type = 'finance_grow_contribution_mandate'
                  AND r.resource_id = NEW.id AND r.outcome = 'success' AND r.action = action_name
            ) THEN
                RAISE EXCEPTION 'Grow contribution mandate requires exact owner audit evidence'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_grow_contribution_mandate_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_TABLE} FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_contribution_mandate()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_grow_contribution_mandate_no_truncate BEFORE TRUNCATE "
        f"ON {_TABLE} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_contribution_mandate()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Grow contribution mandate history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_guard_grow_contribution_mandate()")
