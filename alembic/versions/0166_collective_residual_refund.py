"""Require case, live office quorum and exact original-wallet journals for residual refunds."""

from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0166_collective_residual_refund"
down_revision: str | None = "0165_welfare_private_evidence"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_CASE = "uvse_finance_collective_residual_case"
_VOTE = "uvse_finance_collective_residual_vote"
_POSTED = "uvse_finance_collective_residual_settlement"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_SOURCE = "finance.collective_residual.posted"
_INBOX = "uvse_notification_inbox"
_INBOX_CHECK = "ck_uvse_notification_inbox_notice_kind"


def _fk(name: str, target: str, *, pk: bool = False, unique: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        nullable=False,
        primary_key=pk,
        unique=unique,
    )


def upgrade() -> None:
    _replace_notice(f"({_notice_expression()}) OR notice_kind = '{_SOURCE}'")
    op.create_table(
        _CASE,
        _fk("closeout_id", "uvse_finance_contribution_closeout_request.id", pk=True),
        _fk("cycle_id", "uvse_finance_contribution_cycle.id", unique=True),
        sa.Column("cycle_version", sa.Integer(), nullable=False),
        _fk("proposer_id", "uvse_identity.id"),
        _fk("proposer_membership_id", "uvse_membership.id"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("shares", JSONB(), nullable=False),
        _fk("audit_id", "uvse_audit_record.id", unique=True),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("cycle_version > 0", name="version"),
        sa.CheckConstraint("terms_digest ~ '^[0-9a-f]{64}$'", name="digest"),
        sa.CheckConstraint("jsonb_typeof(shares) = 'array'", name="shares"),
    )
    op.create_table(
        _VOTE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("closeout_id", f"{_CASE}.closeout_id"),
        sa.Column("office", sa.String(16), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        _fk("voter_id", "uvse_identity.id"),
        _fk("voter_membership_id", "uvse_membership.id"),
        sa.Column("voter_person_key", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        _fk("appointment_id", "uvse_executive_appointment.id"),
        _fk("audit_id", "uvse_audit_record.id", unique=True),
        sa.CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        sa.CheckConstraint("sequence > 0", name="sequence"),
        sa.UniqueConstraint(
            "closeout_id", "office", "sequence", name="uq_collective_residual_vote"
        ),
    )
    op.create_table(
        _POSTED,
        _fk("closeout_id", f"{_CASE}.closeout_id", pk=True),
        _fk("reviewer_id", "uvse_identity.id"),
        _fk("assignment_id", "uvse_admin_assignment.id"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_ids", JSONB(), nullable=False),
        _fk("audit_id", "uvse_audit_record.id", unique=True),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("jsonb_typeof(journal_batch_ids) = 'array'", name="batches"),
        sa.CheckConstraint("jsonb_array_length(journal_batch_ids) > 0", name="batch_count"),
    )
    _terms_proof()
    _approval_proof()
    _journal_proof()
    for table in (_CASE, _VOTE, _POSTED):
        op.execute(f"""
            CREATE TRIGGER collective_residual_immutable BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION uvse_collective_goal_history_immutable();
            CREATE TRIGGER collective_residual_retain BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_collective_goal_history_immutable();
        """)


def _terms_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_collective_residual_position(ledger_ref uuid)
        RETURNS numeric STABLE LANGUAGE sql AS $$
            SELECT COALESCE(sum(CASE line.direction WHEN 'credit' THEN line.amount_minor
                                 ELSE -line.amount_minor END), 0)
            FROM {_ENTRY} line WHERE line.account_id = ledger_ref
        $$;

        CREATE FUNCTION uvse_collective_residual_terms_valid(terms {_CASE}, target_state text)
        RETURNS boolean LANGUAGE sql STABLE AS $$
          WITH scope AS (
            SELECT cycle.id AS cycle_id, cycle.collected_minor, goal.id AS goal_id,
                   escrow.id AS escrow_id, escrow.ledger_account_id
            FROM uvse_finance_contribution_closeout_request closeout
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = closeout.cycle_id
            JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
            JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
            JOIN uvse_finance_account chart ON chart.id = escrow.ledger_account_id
            WHERE closeout.id = terms.closeout_id AND closeout.cycle_id = terms.cycle_id
              AND closeout.state = 'approved' AND closeout.request_type = 'end'
              AND closeout.decision_audit_id IS NOT NULL
              AND goal.state = 'cancelled' AND goal.program_type = 'organization_goal'
              AND goal.owner_type = 'organization' AND goal.owner_organization_id = goal.scope_organization_id
              AND cycle.state = target_state AND cycle.currency = 'KES'
              AND cycle.version = terms.cycle_version + CASE target_state WHEN 'cancelled' THEN 1 ELSE 0 END
              AND escrow.goal_program_id = goal.id AND escrow.state = 'active' AND escrow.currency = 'KES'
              AND chart.code = 'finance:contribution:escrow:goal:' || goal.id::text
              AND chart.state = 'active' AND chart.account_type = 'liability' AND chart.normal_side = 'credit'
              AND NOT EXISTS (
                  SELECT 1 FROM uvse_finance_contribution_cycle newer
                  WHERE newer.program_id = goal.id AND newer.cycle_number > cycle.cycle_number
              )
              AND NOT EXISTS (
                  SELECT 1 FROM uvse_finance_collective_installment request
                  LEFT JOIN uvse_finance_collective_installment_decision decision ON decision.installment_id = request.id
                  LEFT JOIN uvse_finance_collective_installment_settlement posted ON posted.installment_id = request.id
                  WHERE request.goal_id = goal.id AND posted.installment_id IS NULL
                    AND (decision.installment_id IS NULL OR decision.decision = 'approve')
              )
              AND NOT EXISTS (
                  SELECT 1 FROM uvse_finance_contribution_payment_command command
                  WHERE command.cycle_id = cycle.id AND command.state = 'pending'
              )
          ), amounts AS (
            SELECT scope.collected_minor, scope.ledger_account_id, sum(posted.amount_minor) AS installments
            FROM scope
            JOIN uvse_finance_collective_installment_settlement posted
              ON posted.cycle_id = scope.cycle_id AND posted.escrow_account_id = scope.escrow_id
            GROUP BY scope.collected_minor, scope.ledger_account_id
          ), weights AS (
            SELECT wallet.id AS wallet_id, wallet.ledger_account_id AS ledger_id, wallet.identity_id AS payer_id,
                   sum(payment.amount_minor) AS eligible_minor
            FROM scope
            JOIN uvse_finance_contribution_payment_allocation payment
              ON payment.cycle_id = scope.cycle_id AND payment.escrow_account_id = scope.escrow_id
              AND payment.program_id = scope.goal_id AND payment.refunded_minor = 0
            JOIN uvse_finance_wallet wallet ON wallet.id = payment.source_wallet_id
              AND wallet.identity_id = payment.payer_identity_id AND wallet.purpose = 'personal'
              AND wallet.state = 'active' AND wallet.currency = 'KES'
            JOIN uvse_finance_account chart ON chart.id = wallet.ledger_account_id
              AND chart.code = concat('wallet:identity:', wallet.identity_id, chr(58), 'personal')
              AND chart.state = 'active' AND chart.account_type = 'liability' AND chart.normal_side = 'credit'
            WHERE NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_refund refund WHERE refund.payment_allocation_id = payment.id
            )
            GROUP BY wallet.id, wallet.ledger_account_id, wallet.identity_id
          ), portions AS (
            SELECT *, div(eligible_minor * terms.amount_minor, sum(eligible_minor) OVER ()) AS quotient,
                   mod(eligible_minor * terms.amount_minor, sum(eligible_minor) OVER ()) AS remainder
            FROM weights
          ), ranked AS (
            SELECT *, row_number() OVER (ORDER BY remainder DESC, wallet_id) AS place,
                   sum(quotient) OVER () AS assigned
            FROM portions
          ), manifest AS (
            SELECT jsonb_agg(jsonb_build_object(
                     'wallet_id', wallet_id::text, 'ledger_id', ledger_id::text, 'payer_id', payer_id::text,
                     'eligible_minor', eligible_minor::text,
                     'refund_minor', (quotient + CASE WHEN place <= terms.amount_minor - assigned THEN 1 ELSE 0 END)::text
                   ) ORDER BY wallet_id) AS shares,
                   sum(eligible_minor) AS paid_minor
            FROM ranked
          )
          SELECT EXISTS (
            SELECT 1 FROM amounts CROSS JOIN manifest
            WHERE manifest.shares = terms.shares AND manifest.paid_minor = amounts.collected_minor
              AND amounts.collected_minor - amounts.installments = terms.amount_minor
              AND uvse_collective_residual_position(amounts.ledger_account_id) =
                  CASE target_state WHEN 'cancelled' THEN 0 ELSE terms.amount_minor END
          )
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_case() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            goal uvse_finance_contribution_program%ROWTYPE;
            scope_kind text;
        BEGIN
            SELECT program.* INTO goal FROM uvse_finance_contribution_program program
            JOIN uvse_finance_contribution_cycle cycle ON cycle.program_id = program.id
            WHERE cycle.id = NEW.cycle_id FOR UPDATE OF program;
            SELECT org.kind INTO scope_kind FROM uvse_organization org WHERE org.id = goal.scope_organization_id
              AND org.state = 'active' AND org.kind IN ('group','cbo');
            IF current_setting('transaction_isolation') <> 'read committed'
              OR scope_kind IS NULL OR NOT uvse_collective_residual_terms_valid(NEW, 'refund_pending')
              OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.proposer_id, 'client',
                                                    NEW.proposer_membership_id, clock_timestamp())
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_executive_appointment seat
                  WHERE seat.organization_id = goal.scope_organization_id
                    AND seat.member_user_id = NEW.proposer_id AND seat.membership_id = NEW.proposer_membership_id
                    AND seat.state = 'active' AND seat.appointed_at <= clock_timestamp() AND seat.revoked_at IS NULL
                    AND uvse_collective_goal_member(seat.membership_id, seat.member_user_id,
                          goal.scope_organization_id, scope_kind, clock_timestamp(), false)
              )
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_audit_record audit
                  WHERE audit.id = NEW.audit_id AND audit.actor_type = 'user' AND audit.actor_id = NEW.proposer_id
                    AND audit.action = 'finance.collective_residual.proposed'
                    AND audit.resource_type = 'finance_collective_residual' AND audit.resource_id = NEW.closeout_id
                    AND audit.scope_id = goal.scope_organization_id AND audit.outcome = 'success'
                    AND audit.details ->> 'amount_minor' = NEW.amount_minor::text
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
              ) THEN
                RAISE EXCEPTION 'Residual requires its exact held collective custody and source terms'
                  USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER collective_residual_case_proof BEFORE INSERT ON {_CASE}
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_residual_case();
    """)


def _approval_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_collective_residual_interested(terms {_CASE}, candidate uuid)
        RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_closeout_request closeout
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = closeout.cycle_id
                JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
                WHERE closeout.id = terms.closeout_id AND (
                    uvse_collective_goal_same_person(candidate, terms.proposer_id)
                    OR uvse_collective_goal_same_person(candidate, closeout.requester_identity_id)
                    OR uvse_collective_goal_same_person(candidate, goal.initiator_identity_id)
                    OR uvse_collective_goal_same_person(candidate, goal.beneficiary_identity_id)
                    OR EXISTS (
                        SELECT 1 FROM jsonb_array_elements(terms.shares) share
                        WHERE uvse_collective_goal_same_person(candidate, (share ->> 'payer_id')::uuid)
                    )
                )
            )
        $$;

        CREATE FUNCTION uvse_collective_residual_voter_current(terms {_CASE}, ballot {_VOTE}, checked_at timestamptz)
        RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_cycle cycle
                JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
                JOIN uvse_organization org ON org.id = goal.scope_organization_id
                JOIN uvse_executive_appointment seat ON seat.id = ballot.appointment_id
                CROSS JOIN LATERAL (
                    SELECT seat.member_user_id = ballot.voter_id AND
                           seat.membership_id = ballot.voter_membership_id AS is_incumbent
                ) capacity
                WHERE cycle.id = terms.cycle_id AND org.state = 'active' AND org.kind IN ('group','cbo')
                  AND seat.organization_id = org.id AND seat.office = ballot.office AND seat.state = 'active'
                  AND seat.appointed_at <= checked_at AND seat.revoked_at IS NULL
                  AND uvse_collective_goal_member(seat.membership_id, seat.member_user_id,
                        org.id, org.kind, checked_at, false)
                  AND uvse_collective_goal_member(ballot.voter_membership_id, ballot.voter_id,
                        org.id, org.kind, checked_at, NOT capacity.is_incumbent)
                  AND NOT uvse_collective_residual_interested(terms, ballot.voter_id)
                  AND ballot.voter_person_key = COALESCE(
                      (SELECT person_id FROM uvse_identity_person_binding WHERE identity_id = ballot.voter_id),
                      ballot.voter_id
                  )
                  AND (capacity.is_incumbent OR (
                      uvse_collective_residual_interested(terms, seat.member_user_id)
                      AND NOT EXISTS (
                          SELECT 1 FROM uvse_executive_appointment other
                          WHERE other.organization_id = org.id AND other.id <> seat.id
                            AND other.state = 'active' AND other.appointed_at <= checked_at AND other.revoked_at IS NULL
                            AND uvse_collective_goal_member(other.membership_id, other.member_user_id,
                                  org.id, org.kind, checked_at, false)
                            AND uvse_collective_goal_same_person(ballot.voter_id, other.member_user_id)
                      )
                  ))
            )
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_vote() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            terms {_CASE}%ROWTYPE;
            organization_ref uuid;
        BEGIN
            SELECT * INTO terms FROM {_CASE} WHERE closeout_id = NEW.closeout_id;
            SELECT goal.scope_organization_id INTO organization_ref
            FROM uvse_finance_contribution_program goal
            JOIN uvse_finance_contribution_cycle cycle ON cycle.program_id = goal.id
            WHERE cycle.id = terms.cycle_id AND cycle.state = 'refund_pending' FOR UPDATE OF goal;
            IF organization_ref IS NULL OR NOT uvse_collective_residual_voter_current(terms, NEW, clock_timestamp())
              OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.voter_id, 'client',
                                                    NEW.voter_membership_id, clock_timestamp())
              OR EXISTS (SELECT 1 FROM {_POSTED} WHERE closeout_id = NEW.closeout_id)
              OR NEW.sequence <> 1 + COALESCE((
                  SELECT max(sequence) FROM {_VOTE} WHERE closeout_id = NEW.closeout_id AND office = NEW.office
              ), 0)
              OR EXISTS (
                  SELECT 1 FROM (
                      SELECT DISTINCT ON (office) previous.id FROM {_VOTE} previous
                      WHERE previous.closeout_id = NEW.closeout_id ORDER BY office, sequence DESC
                  ) latest JOIN {_VOTE} prior ON prior.id = latest.id
                  WHERE uvse_collective_residual_voter_current(terms, prior, clock_timestamp())
                    AND (prior.office = NEW.office OR uvse_collective_goal_same_person(prior.voter_id, NEW.voter_id))
              )
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_audit_record audit
                  WHERE audit.id = NEW.audit_id AND audit.actor_type = 'user' AND audit.actor_id = NEW.voter_id
                    AND audit.action = 'finance.collective_residual.office_approved'
                    AND audit.resource_type = 'finance_collective_residual' AND audit.resource_id = NEW.closeout_id
                    AND audit.scope_id = organization_ref AND audit.outcome = 'success'
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || terms.terms_digest
                    AND audit.details ->> 'purpose' = NEW.office
                    AND audit.details ->> 'appointment_id' = NEW.appointment_id::text
              ) THEN
                RAISE EXCEPTION 'Residual approval requires current independent office'
                  USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER collective_residual_vote_proof BEFORE INSERT ON {_VOTE}
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_residual_vote();
    """)


def _journal_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_is_collective_residual_batch(batch_ref uuid)
        RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT EXISTS (SELECT 1 FROM {_BATCH} WHERE id = batch_ref AND source_type = '{_SOURCE}')
        $$;

        CREATE FUNCTION uvse_require_collective_residual_batch(batch_ref uuid, receipt {_POSTED})
        RETURNS void LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} terms
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = terms.cycle_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                CROSS JOIN LATERAL (
                    SELECT item.share, row_number() OVER (ORDER BY item.ord) - 1 AS offset_index
                    FROM jsonb_array_elements(terms.shares) WITH ORDINALITY item(share, ord)
                    WHERE (item.share ->> 'refund_minor')::bigint > 0
                ) original
                JOIN {_BATCH} batch ON batch.id = batch_ref AND batch.source_type = '{_SOURCE}'
                  AND batch.audit_record_id = receipt.audit_id AND batch.posted_at = receipt.posted_at
                  AND batch.source_id = left(encode(sha256(
                        uuid_send(terms.closeout_id) || uuid_send((original.share ->> 'wallet_id')::uuid)
                      ), 'hex'), 32)::uuid
                  AND batch.id::text = receipt.journal_batch_ids ->> original.offset_index::integer
                JOIN {_ENTRY} debit ON debit.journal_batch_id = batch.id
                  AND debit.account_id = escrow.ledger_account_id AND debit.direction = 'debit'
                JOIN {_ENTRY} credit ON credit.journal_batch_id = batch.id
                  AND credit.account_id = (original.share ->> 'ledger_id')::uuid AND credit.direction = 'credit'
                WHERE terms.closeout_id = receipt.closeout_id
                  AND debit.amount_minor::text = original.share ->> 'refund_minor'
                  AND credit.amount_minor = debit.amount_minor
                  AND (SELECT count(*) FROM {_ENTRY} line WHERE line.journal_batch_id = batch.id) = 2
            ) THEN
                RAISE EXCEPTION 'Residual journal must exactly match its approved original payer'
                  USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            terms {_CASE}%ROWTYPE;
            goal uvse_finance_contribution_program%ROWTYPE;
            checked_at timestamptz := clock_timestamp();
            batch_ref uuid;
        BEGIN
            SELECT * INTO terms FROM {_CASE} WHERE closeout_id = NEW.closeout_id;
            SELECT program.* INTO goal FROM uvse_finance_contribution_program program
            JOIN uvse_finance_contribution_cycle cycle ON cycle.program_id = program.id
            WHERE cycle.id = terms.cycle_id FOR UPDATE OF program;
            IF current_setting('transaction_isolation') <> 'read committed'
              OR NOT uvse_collective_residual_terms_valid(terms, 'cancelled')
              OR uvse_collective_residual_interested(terms, NEW.reviewer_id)
              OR NEW.posted_at > checked_at
              OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.reviewer_id, 'admin', NEW.assignment_id, checked_at)
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_admin_assignment grant_row
                  JOIN uvse_organization org ON org.id = grant_row.organization_id
                  WHERE grant_row.id = NEW.assignment_id AND grant_row.user_id = NEW.reviewer_id
                    AND org.id = goal.scope_organization_id AND org.state = 'active'
                    AND grant_row.state = 'active' AND grant_row.starts_at <= checked_at
                    AND (grant_row.expires_at IS NULL OR grant_row.expires_at > checked_at)
                    AND ((org.kind = 'group' AND grant_row.role = 'group_leader')
                      OR (org.kind = 'cbo' AND grant_row.role = 'cbo_admin'))
              )
              OR NOT EXISTS (
                  WITH latest AS (
                      SELECT DISTINCT ON (office) vote.* FROM {_VOTE} vote
                      WHERE vote.closeout_id = NEW.closeout_id ORDER BY office, sequence DESC
                  )
                  SELECT 1 WHERE (SELECT count(*) FROM latest) = 3
                    AND NOT EXISTS (
                       SELECT 1 FROM latest
                       JOIN {_VOTE} ballot ON ballot.id = latest.id
                       WHERE NOT uvse_collective_residual_voter_current(terms, ballot, checked_at)
                            OR uvse_collective_goal_same_person(NEW.reviewer_id, ballot.voter_id)
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM latest first_vote JOIN latest second_vote ON first_vote.office < second_vote.office
                        WHERE uvse_collective_goal_same_person(first_vote.voter_id, second_vote.voter_id)
                    )
              )
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_audit_record audit
                  WHERE audit.id = NEW.audit_id AND audit.actor_type = 'user' AND audit.actor_id = NEW.reviewer_id
                    AND audit.action = '{_SOURCE}' AND audit.resource_type = 'finance_collective_residual'
                    AND audit.resource_id = NEW.closeout_id AND audit.scope_id = goal.scope_organization_id
                    AND audit.outcome = 'success' AND audit.details ->> 'amount_minor' = terms.amount_minor::text
                    AND audit.details ->> 'assignment_id' = NEW.assignment_id::text
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || terms.terms_digest
              )
              OR jsonb_array_length(NEW.journal_batch_ids) <> (
                  SELECT count(*) FROM jsonb_array_elements(terms.shares) share WHERE (share ->> 'refund_minor')::bigint > 0
              )
              OR jsonb_array_length(NEW.journal_batch_ids) <> (
                  SELECT count(DISTINCT value) FROM jsonb_array_elements_text(NEW.journal_batch_ids)
              ) THEN
                RAISE EXCEPTION 'Residual settlement lacks exact independent approval and custody'
                  USING ERRCODE = '23514';
            END IF;
            FOR batch_ref IN SELECT value::uuid FROM jsonb_array_elements_text(NEW.journal_batch_ids) LOOP
                PERFORM uvse_require_collective_residual_batch(batch_ref, NEW);
            END LOOP;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_batch() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch_ref uuid;
            receipt {_POSTED}%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = '{_BATCH}' THEN
                batch_ref := NEW.id;
            ELSE
                batch_ref := NEW.journal_batch_id;
            END IF;
            SELECT posted.* INTO receipt FROM {_POSTED} posted
            JOIN {_BATCH} batch ON batch.audit_record_id = posted.audit_id WHERE batch.id = batch_ref;
            PERFORM uvse_require_collective_residual_batch(batch_ref, receipt);
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER collective_residual_receipt_proof AFTER INSERT ON {_POSTED}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_collective_residual_receipt();
        CREATE CONSTRAINT TRIGGER collective_residual_batch_proof AFTER INSERT ON {_BATCH}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}')
        EXECUTE FUNCTION uvse_guard_collective_residual_batch();
        CREATE CONSTRAINT TRIGGER collective_residual_entry_proof AFTER INSERT ON {_ENTRY}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (uvse_is_collective_residual_batch(NEW.journal_batch_id))
        EXECUTE FUNCTION uvse_guard_collective_residual_batch();
    """)
    _restore_custody_trigger(with_residual=True)


def _restore_custody_trigger(*, with_residual: bool) -> None:
    extra = (
        " AND NOT uvse_is_collective_residual_batch(NEW.journal_batch_id)" if with_residual else ""
    )
    op.execute(f"DROP TRIGGER collective_custody_journal ON {_ENTRY}")
    op.execute(f"""
        CREATE CONSTRAINT TRIGGER collective_custody_journal AFTER INSERT ON {_ENTRY}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (NOT uvse_is_collective_installment_batch(NEW.journal_batch_id){extra})
        EXECUTE FUNCTION uvse_collective_custody_journal_guard()
    """)


def _notice_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conrelid = 'uvse_notification_inbox'::regclass AND conname = :name"
        ),
        {"name": _INBOX_CHECK},
    )
    if not isinstance(expression, str):
        raise RuntimeError("Notification notice-kind constraint is missing")
    return expression


def _replace_notice(expression: str) -> None:
    op.drop_constraint(op.f(_INBOX_CHECK), _INBOX, type_="check")
    op.create_check_constraint(op.f(_INBOX_CHECK), _INBOX, expression)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE uvse_finance_contribution_program, uvse_finance_contribution_cycle,
          uvse_finance_contribution_closeout_request, {_CASE}, {_VOTE}, {_POSTED}, {_INBOX}
        IN ACCESS EXCLUSIVE MODE
    """)
    if op.get_bind().scalar(
        sa.text(f"""
        SELECT EXISTS (SELECT 1 FROM {_CASE}) OR EXISTS (
            SELECT 1 FROM uvse_finance_contribution_closeout_request closeout
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = closeout.cycle_id
            JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
            WHERE closeout.state = 'approved' AND closeout.request_type = 'end'
              AND goal.program_type = 'organization_goal' AND goal.state = 'cancelled'
              AND cycle.state = 'refund_pending'
              AND EXISTS (
                      SELECT 1 FROM uvse_finance_collective_installment_settlement paid
                  WHERE paid.cycle_id = cycle.id
              )
        )
    """)
    ):
        raise RuntimeError("Collective residual case and journal history must be retained")
    previous, operator, terminal = _notice_expression()[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_SOURCE}'::text)":
        raise RuntimeError("Collective residual notification constraint has changed")
    _replace_notice(previous)
    _restore_custody_trigger(with_residual=False)
    op.execute(f"DROP TRIGGER collective_residual_batch_proof ON {_BATCH}")
    op.execute(f"DROP TRIGGER collective_residual_entry_proof ON {_ENTRY}")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_batch()")
    op.execute("DROP FUNCTION uvse_is_collective_residual_batch(uuid)")
    op.execute(f"DROP TRIGGER collective_residual_receipt_proof ON {_POSTED}")
    op.execute(f"DROP TRIGGER collective_residual_vote_proof ON {_VOTE}")
    op.execute(f"DROP TRIGGER collective_residual_case_proof ON {_CASE}")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_receipt()")
    op.execute(f"DROP FUNCTION uvse_require_collective_residual_batch(uuid, {_POSTED})")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_vote()")
    op.execute(
        f"DROP FUNCTION uvse_collective_residual_voter_current({_CASE}, {_VOTE}, timestamptz)"
    )
    op.execute(f"DROP FUNCTION uvse_collective_residual_interested({_CASE}, uuid)")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_case()")
    op.execute(f"DROP FUNCTION uvse_collective_residual_terms_valid({_CASE}, text)")
    op.execute("DROP FUNCTION uvse_collective_residual_position(uuid)")
    for table in (_POSTED, _VOTE, _CASE):
        op.drop_table(table)
