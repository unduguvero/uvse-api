"""Record independently approved personal-goal exception cases and receipts."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0111_goal_withdrawal_exception"
down_revision: str | None = "0109_fixed_maturity_notice"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_goal_exception"
_WITHDRAWAL = "uvse_finance_goal_withdrawal"
_WITHDRAWAL_FK = "fk_uvse_finance_goal_withdrawal_exception_id_uvse_finance_goal_exception"


def upgrade() -> None:
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "program_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "cycle_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("member_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column(
            "member_scope_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "branch_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "escrow_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_escrow.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "wallet_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("program_version", sa.Integer(), nullable=False),
        sa.Column("cycle_version", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("original_balance_minor", sa.BigInteger(), nullable=False),
        sa.Column("calendar_year", sa.Integer(), nullable=False),
        sa.Column("timezone_name", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(300), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("decided_by", sa.Uuid(), sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT")),
        sa.Column(
            "assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column(
            "decision_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
        ),
        sa.CheckConstraint("kind IN ('withdrawal','close')", name=op.f(f"ck_{_CASE}_kind")),
        sa.CheckConstraint(
            "state IN ('pending','approved','declined')", name=op.f(f"ck_{_CASE}_state")
        ),
        sa.CheckConstraint(
            "cycle_version > 0 AND program_version > 0", name=op.f(f"ck_{_CASE}_version")
        ),
        sa.CheckConstraint(
            "amount_minor > 0 AND amount_minor <= original_balance_minor",
            name=op.f(f"ck_{_CASE}_amount"),
        ),
        sa.CheckConstraint(
            "(kind = 'close' AND amount_minor = original_balance_minor) OR "
            "(kind = 'withdrawal' AND amount_minor < original_balance_minor)",
            name=op.f(f"ck_{_CASE}_close_amount"),
        ),
        sa.CheckConstraint(
            "calendar_year BETWEEN 1900 AND 9999", name=op.f(f"ck_{_CASE}_calendar_year")
        ),
        sa.CheckConstraint(
            "length(trim(timezone_name)) BETWEEN 1 AND 64", name=op.f(f"ck_{_CASE}_timezone")
        ),
        sa.CheckConstraint(
            "length(trim(reason)) BETWEEN 1 AND 300", name=op.f(f"ck_{_CASE}_reason")
        ),
        sa.CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_CASE}_digest")),
        sa.CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decided_by IS NULL AND "
            "assignment_id IS NULL AND decision_audit_id IS NULL) OR "
            "(state IN ('approved','declined') AND decided_at IS NOT NULL AND "
            "decided_by IS NOT NULL AND assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name=op.f(f"ck_{_CASE}_decision"),
        ),
        sa.CheckConstraint(
            "decided_at IS NULL OR decided_at >= requested_at",
            name=op.f(f"ck_{_CASE}_decision_time"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> member_identity_id",
            name=op.f(f"ck_{_CASE}_independent"),
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_exception_member",
        ),
        sa.ForeignKeyConstraint(
            ["member_identity_id", "calendar_year"],
            [
                "uvse_finance_goal_withdrawal_quota.member_identity_id",
                "uvse_finance_goal_withdrawal_quota.calendar_year",
            ],
            ondelete="RESTRICT",
            name="fk_goal_exception_quota",
        ),
    )
    op.create_index(
        "ix_goal_exception_branch_state", _CASE, ["branch_id", "state", "requested_at", "id"]
    )
    op.add_column(_WITHDRAWAL, sa.Column("exception_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f(_WITHDRAWAL_FK), _WITHDRAWAL, _CASE, ["exception_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_unique_constraint("uq_goal_withdrawal_exception", _WITHDRAWAL, ["exception_id"])
    op.execute(
        """
        CREATE FUNCTION uvse_guard_goal_exception() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'pending' OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record a
                    JOIN uvse_finance_contribution_program p ON p.id = NEW.program_id
                    JOIN uvse_finance_contribution_cycle c ON c.id = NEW.cycle_id
                    JOIN uvse_finance_contribution_escrow e ON e.id = NEW.escrow_id
                    JOIN uvse_finance_wallet w ON w.id = NEW.wallet_id
                    WHERE a.id = NEW.audit_record_id AND a.actor_id = NEW.member_identity_id
                      AND a.actor_type = 'user' AND a.action = 'finance.contribution.goal_exception_requested'
                      AND a.scope_id = NEW.branch_id AND a.resource_id = NEW.id
                      AND a.resource_type = 'contribution_goal_exception' AND a.outcome = 'success'
                      AND a.details->>'terms_sha256' = 'sha256:' || NEW.terms_digest
                      AND p.program_type = 'personal_goal' AND p.owner_type = 'member'
                      AND p.owner_identity_id = NEW.member_identity_id
                      AND p.initiator_identity_id = NEW.member_identity_id
                      AND p.beneficiary_identity_id = NEW.member_identity_id
                      AND p.state = 'active' AND p.version = NEW.program_version
                      AND c.program_id = p.id AND c.program_version = p.version
                      AND (c.state = 'active' OR (NEW.kind = 'close' AND c.state = 'expired'))
                      AND c.version = NEW.cycle_version AND c.collected_minor = NEW.original_balance_minor
                      AND c.collected_minor < c.target_minor AND c.escrow_account_id = e.id
                      AND e.branch_organization_id = NEW.branch_id AND e.state = 'active'
                      AND w.identity_id = NEW.member_identity_id AND w.purpose = 'personal' AND w.state = 'active'
                      AND EXISTS (
                          SELECT 1 FROM uvse_finance_goal_withdrawal_quota q
                          WHERE q.member_identity_id = NEW.member_identity_id
                            AND q.calendar_year = NEW.calendar_year AND q.withdrawal_count >= 3
                      )
                ) THEN
                    RAISE EXCEPTION 'Invalid goal exception request evidence' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.state = 'pending' AND NEW.state = ANY (ARRAY['approved','declined'])
               AND (to_jsonb(OLD) - ARRAY['state','decided_by','assignment_id','decided_at','decision_audit_id'])
                 = (to_jsonb(NEW) - ARRAY['state','decided_by','assignment_id','decided_at','decision_audit_id']) THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Goal exception history is immutable' USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER uvse_goal_exception_history
        BEFORE INSERT OR UPDATE OR DELETE ON {_CASE}
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_goal_exception();
        CREATE TRIGGER uvse_goal_exception_no_truncate
        BEFORE TRUNCATE ON {_CASE}
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation();
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_check_goal_exception_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            proposal uvse_finance_goal_exception%ROWTYPE;
            receipt uvse_finance_goal_withdrawal%ROWTYPE;
            proof_clock timestamptz;
            case_id uuid;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_goal_withdrawal' THEN
                case_id := NEW.exception_id;
            ELSE
                case_id := NEW.id;
            END IF;
            SELECT * INTO proposal FROM uvse_finance_goal_exception e WHERE e.id = case_id;
            SELECT * INTO receipt FROM uvse_finance_goal_withdrawal w WHERE w.exception_id = case_id;
            IF proposal.state = 'pending' THEN
                IF receipt.id IS NOT NULL THEN
                    RAISE EXCEPTION 'Goal exception cannot post before approval' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;

            PERFORM id FROM uvse_identity
            WHERE id IN (proposal.member_identity_id, proposal.decided_by) ORDER BY id FOR SHARE;
            PERFORM id FROM uvse_admin_assignment WHERE id = proposal.assignment_id FOR SHARE;
            PERFORM id FROM uvse_membership WHERE id = proposal.membership_id FOR SHARE;
            proof_clock := clock_timestamp();
            IF NOT EXISTS (
                SELECT 1 FROM uvse_admin_assignment a
                JOIN uvse_identity reviewer ON reviewer.id = a.user_id AND reviewer.status = 'active'
                JOIN uvse_identity owner ON owner.id = proposal.member_identity_id AND owner.status = 'active'
                JOIN uvse_membership m ON m.id = proposal.membership_id AND m.user_id = owner.id
                JOIN uvse_organization cbo ON cbo.id = m.cbo_id AND cbo.kind = 'cbo' AND cbo.state = 'active'
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                     AND branch.kind = 'branch' AND branch.state = 'active'
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                     AND foundation.kind = 'foundation' AND foundation.state = 'active'
                LEFT JOIN uvse_organization grp ON grp.id = m.group_id
                     AND grp.parent_id = cbo.id AND grp.kind = 'group' AND grp.state = 'active'
                JOIN uvse_finance_contribution_program p
                     ON p.id = proposal.program_id AND p.scope_organization_id IN (cbo.id, grp.id)
                JOIN uvse_audit_record proof ON proof.id = proposal.decision_audit_id
                WHERE a.id = proposal.assignment_id AND a.user_id = proposal.decided_by
                  AND a.organization_id = branch.id AND branch.id = proposal.branch_id
                  AND a.role = 'branch_admin' AND a.scope_kind = 'branch' AND a.state = 'active'
                  AND a.starts_at <= proof_clock AND (a.expires_at IS NULL OR a.expires_at > proof_clock)
                  AND m.state = 'active' AND m.starts_at <= proof_clock
                  AND (m.expires_at IS NULL OR m.expires_at > proof_clock)
                  AND (m.group_id IS NULL OR grp.id IS NOT NULL)
                  AND coalesce(grp.id, cbo.id) = proposal.member_scope_id
                  AND proof.actor_id = proposal.decided_by AND proof.actor_type = 'user'
                  AND proof.action = 'finance.contribution.goal_exception_' || proposal.state
                  AND proof.resource_type = 'contribution_goal_exception' AND proof.resource_id = case_id
                  AND proof.scope_id = proposal.branch_id AND proof.outcome = 'success'
                  AND proof.details->>'terms_sha256' = 'sha256:' || proposal.terms_digest
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_binding first
                JOIN uvse_identity_person_binding second ON first.person_id = second.person_id
                WHERE first.identity_id = proposal.member_identity_id AND second.identity_id = proposal.decided_by
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_event first
                JOIN uvse_identity_person_event second ON first.person_id = second.person_id
                WHERE first.identity_id = proposal.member_identity_id AND second.identity_id = proposal.decided_by
                  AND first.event_type = 'linked' AND second.event_type = 'linked'
            ) THEN
                RAISE EXCEPTION 'Invalid goal exception decision authority' USING ERRCODE = '23514';
            END IF;
            IF proposal.state = 'declined' THEN
                IF receipt.id IS NOT NULL THEN
                    RAISE EXCEPTION 'Declined goal exception cannot post' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF receipt.id IS NULL OR receipt.program_id <> proposal.program_id
               OR receipt.cycle_id <> proposal.cycle_id OR receipt.member_identity_id <> proposal.member_identity_id
               OR receipt.destination_wallet_id <> proposal.wallet_id OR receipt.amount_minor <> proposal.amount_minor
               OR receipt.calendar_year <> proposal.calendar_year OR receipt.timezone_name <> proposal.timezone_name
               OR extract(year from (proof_clock AT TIME ZONE proposal.timezone_name)) <> proposal.calendar_year
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_finance_contribution_cycle c
                   JOIN uvse_finance_contribution_program p ON p.id = c.program_id
                   JOIN uvse_finance_contribution_escrow e ON e.id = proposal.escrow_id
                   JOIN uvse_finance_wallet w ON w.id = proposal.wallet_id
                   JOIN uvse_finance_journal_batch batch ON batch.id = receipt.journal_batch_id
                   JOIN uvse_audit_record audit ON audit.id = receipt.audit_record_id
                   WHERE c.id = receipt.cycle_id AND c.program_id = proposal.program_id
                     AND c.escrow_account_id = e.id AND e.branch_organization_id = proposal.branch_id
                     AND w.identity_id = proposal.member_identity_id AND w.purpose = 'personal'
                     AND c.version = proposal.cycle_version + 1
                     AND c.collected_minor = proposal.original_balance_minor - proposal.amount_minor
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                         JOIN uvse_finance_contribution_participation participant ON participant.id = payment.participation_id
                         WHERE payment.cycle_id = c.id AND (
                             payment.program_id <> p.id OR payment.escrow_account_id <> e.id
                             OR payment.payer_identity_id <> proposal.member_identity_id OR payment.source_wallet_id <> w.id
                             OR participant.program_id <> p.id
                             OR participant.identity_id IS DISTINCT FROM proposal.member_identity_id
                         )
                     )
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_goal_withdrawal other
                         WHERE other.cycle_id = c.id AND (
                             other.member_identity_id <> proposal.member_identity_id OR other.destination_wallet_id <> w.id
                         )
                     )
                     AND NOT EXISTS (
                         SELECT 1 FROM uvse_finance_contribution_refund book
                         JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = book.payment_allocation_id
                         WHERE payment.cycle_id = c.id AND book.state IN ('pending_approval','approved')
                     )
                     AND c.collected_minor = (
                         SELECT coalesce(sum(payment.amount_minor), 0)
                         FROM uvse_finance_contribution_payment_allocation payment WHERE payment.cycle_id = c.id
                     ) - (
                         SELECT coalesce(sum(book.amount_minor), 0)
                         FROM uvse_finance_contribution_refund book
                         JOIN uvse_finance_contribution_payment_allocation payment ON payment.id = book.payment_allocation_id
                         WHERE payment.cycle_id = c.id AND book.state = 'posted'
                     ) - (
                         SELECT coalesce(sum(other.amount_minor), 0)
                         FROM uvse_finance_goal_withdrawal other WHERE other.cycle_id = c.id
                     )
                     AND ((
                         proposal.kind = 'withdrawal' AND p.state = 'active' AND c.state = 'active'
                         AND p.version = proposal.program_version
                     ) OR (
                         proposal.kind = 'close' AND p.state = 'cancelled' AND c.state = 'cancelled'
                         AND p.version = proposal.program_version + 1 AND c.ended_at = proposal.decided_at
                         AND NOT EXISTS (
                             SELECT 1 FROM uvse_finance_contribution_participation participant
                             WHERE participant.program_id = p.id AND participant.identity_id IS DISTINCT FROM proposal.member_identity_id
                               AND participant.state NOT IN ('declined','removed')
                         )
                         AND NOT EXISTS (
                             SELECT 1 FROM uvse_finance_contribution_cycle other
                             WHERE other.program_id = p.id AND other.id <> c.id
                               AND (other.collected_minor <> 0 OR other.state NOT IN ('completed','cancelled','expired'))
                         )
                     ))
                     AND audit.actor_id = proposal.decided_by AND audit.actor_type = 'user'
                     AND audit.action = 'finance.contribution.goal_withdrawal_posted'
                     AND audit.resource_type = 'contribution_goal_withdrawal' AND audit.resource_id = receipt.id
                     AND audit.scope_id = p.scope_organization_id AND audit.outcome = 'success'
                     AND batch.audit_record_id = audit.id AND batch.source_id = receipt.id
                     AND batch.source_type = 'finance.contribution.goal_withdrawal'
                     AND (SELECT count(*) FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id) = 2
                     AND EXISTS (
                         SELECT 1 FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id
                           AND j.account_id = e.ledger_account_id AND j.direction = 'debit'
                           AND j.amount_minor = receipt.amount_minor AND j.currency = 'KES'
                     )
                     AND EXISTS (
                         SELECT 1 FROM uvse_finance_journal_entry j WHERE j.journal_batch_id = batch.id
                           AND j.account_id = w.ledger_account_id AND j.direction = 'credit'
                           AND j.amount_minor = receipt.amount_minor AND j.currency = 'KES'
                     )
               ) THEN
                RAISE EXCEPTION 'Goal exception receipt must match exact decision and ledger'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        f"""
        CREATE CONSTRAINT TRIGGER uvse_goal_exception_decision_receipt
        AFTER UPDATE ON {_CASE}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        EXECUTE FUNCTION uvse_check_goal_exception_receipt();
        CREATE CONSTRAINT TRIGGER uvse_goal_withdrawal_exception_receipt
        AFTER INSERT ON {_WITHDRAWAL}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.exception_id IS NOT NULL)
        EXECUTE FUNCTION uvse_check_goal_exception_receipt();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_WITHDRAWAL}, {_CASE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_CASE})")):
        raise RuntimeError("Goal exception history must be retained before downgrade")
    op.execute(f"DROP TRIGGER uvse_goal_withdrawal_exception_receipt ON {_WITHDRAWAL}")
    op.execute(f"DROP TRIGGER uvse_goal_exception_decision_receipt ON {_CASE}")
    op.execute("DROP FUNCTION uvse_check_goal_exception_receipt()")
    op.drop_constraint("uq_goal_withdrawal_exception", _WITHDRAWAL, type_="unique")
    op.drop_constraint(op.f(_WITHDRAWAL_FK), _WITHDRAWAL, type_="foreignkey")
    op.drop_column(_WITHDRAWAL, "exception_id")
    op.drop_table(_CASE)
    op.execute("DROP FUNCTION uvse_guard_goal_exception()")
