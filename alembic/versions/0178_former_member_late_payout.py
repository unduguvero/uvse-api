"""Retain exact sandbox late-credit requests and independent review evidence."""

from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0178_former_member_late_payout"
down_revision: str | None = "0177_stk_closed_owner"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_CASE = "uvse_finance_exit_payout_case"
_REVIEW = "uvse_finance_exit_payout_review"


def _reference(
    column: str, destination: str, *, primary: bool = False, unique: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        column,
        sa.Uuid(),
        sa.ForeignKey(destination, ondelete="RESTRICT"),
        nullable=False,
        primary_key=primary,
        unique=unique,
    )


def upgrade() -> None:
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("completion_id", "uvse_finance_member_exit_completion.case_id"),
        _reference("credit_entry_id", "uvse_finance_journal_entry.id"),
        sa.Column(
            "replaces_case_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_CASE}.id", ondelete="RESTRICT"),
            unique=True,
            nullable=True,
        ),
        _reference("source_wallet_id", "uvse_finance_wallet.id"),
        _reference("destination_id", "uvse_finance_withdrawal_destination.id"),
        sa.Column("destination_ciphertext", sa.Text(), nullable=False),
        sa.Column("destination_last_four", sa.String(4), nullable=False),
        _reference("fee_policy_id", "uvse_finance_fee_policy.id"),
        _reference("request_session_id", "uvse_session.id"),
        _reference("request_audit_id", "uvse_audit_record.id", unique=True),
        sa.Column("gross_minor", sa.BigInteger(), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("fee_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "principal_minor > 0 AND principal_minor % 100 = 0 AND fee_minor >= 0 "
            "AND gross_minor = principal_minor + fee_minor",
            name="split",
        ),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )
    op.create_index("ix_exit_payout_completion", _CASE, ["completion_id", "requested_at"])
    op.create_index(
        "uq_exit_payout_root_credit",
        _CASE,
        ["credit_entry_id"],
        unique=True,
        postgresql_where=sa.text("replaces_case_id IS NULL"),
    )
    op.create_table(
        _REVIEW,
        _reference("case_id", f"{_CASE}.id", primary=True),
        _reference("reviewer_id", "uvse_identity.id"),
        _reference("reviewer_person_id", "uvse_verified_person.id"),
        _reference("member_person_id", "uvse_verified_person.id"),
        _reference("assignment_id", "uvse_admin_assignment.id"),
        _reference("review_session_id", "uvse_session.id"),
        _reference("review_audit_id", "uvse_audit_record.id", unique=True),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint("reviewer_person_id <> member_person_id", name="independence"),
    )
    op.execute("""
        CREATE FUNCTION uvse_exit_payout_credit(exit_id uuid, credit_id uuid)
        RETURNS bigint LANGUAGE sql STABLE AS $$
            SELECT entry.amount_minor
            FROM uvse_finance_member_exit_completion completed
            JOIN uvse_identity owner ON owner.id = completed.member_id AND owner.status = 'closed'
            JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id
                AND wallet.identity_id = owner.id AND wallet.organization_id IS NULL
                AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
            JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                AND account.code = concat_ws(':', 'wallet', 'identity', owner.id, 'personal')
                AND account.currency = 'KES' AND account.account_type = 'liability'
                AND account.normal_side = 'credit'
            JOIN uvse_finance_journal_entry entry ON entry.account_id = account.id
                AND entry.id = credit_id AND entry.direction = 'credit' AND entry.currency = 'KES'
            JOIN uvse_finance_journal_batch batch ON batch.id = entry.journal_batch_id
                AND batch.posted_at > completed.completed_at AND batch.created_at > completed.completed_at
            WHERE completed.case_id = exit_id AND (
                EXISTS (
                    SELECT 1 FROM uvse_finance_transfer_dispute_settlement settlement
                    JOIN LATERAL uvse_finance_transfer_dispute_provenance(settlement.dispute_id) proof
                        ON proof.source_wallet_id = wallet.id AND proof.source_ledger_id = account.id
                        AND proof.sender_id = owner.id AND proof.settled_at <= completed.completed_at
                    JOIN uvse_finance_journal_batch original ON original.id = proof.original_batch_id
                    WHERE batch.source_type = 'finance.transfer.dispute_compensated'
                        AND batch.source_id = settlement.dispute_id
                        AND settlement.journal_batch_id = batch.id AND settlement.audit_id = batch.audit_record_id
                        AND settlement.amount_minor = entry.amount_minor
                        AND original.created_at <= completed.completed_at
                        AND original.posted_at <= completed.completed_at
                )
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_provider_correction correction
                    JOIN uvse_finance_payout_intent intent ON intent.id = correction.payout_intent_id
                    JOIN uvse_finance_request withdrawal ON withdrawal.id = intent.request_id
                    JOIN uvse_finance_journal_batch original ON original.id = withdrawal.journal_batch_id
                    WHERE correction.kind = 'duplicate_internal_posting' AND correction.state = 'applied'
                        AND correction.journal_batch_id = batch.id AND correction.decision_audit_id = batch.audit_record_id
                        AND batch.source_type = 'finance.withdrawal.duplicate_correction'
                        AND batch.source_id = original.id AND correction.duplicate_original_journal_id = original.id
                        AND withdrawal.operation = 'withdrawal' AND withdrawal.state = 'posted'
                        AND withdrawal.requester_id = owner.id AND withdrawal.source_wallet_id = wallet.id
                        AND withdrawal.total_debit_minor = entry.amount_minor
                        AND original.source_type = 'finance.withdrawal' AND original.source_id = withdrawal.id
                        AND original.audit_record_id = withdrawal.settled_audit_id
                        AND original.created_at <= completed.completed_at
                        AND original.posted_at <= completed.completed_at
                )
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_provider_correction correction
                    JOIN uvse_finance_payout_reversal_intent reversal ON reversal.id = correction.reversal_intent_id
                        AND reversal.state = 'settled' AND reversal.journal_batch_id = batch.id
                        AND reversal.settled_audit_id = batch.audit_record_id
                        AND reversal.source_wallet_id = wallet.id AND reversal.member_id = owner.id
                        AND reversal.total_debit_minor = entry.amount_minor
                    JOIN uvse_finance_payout_reversal_event event ON event.id = correction.reversal_event_id
                        AND event.reversal_intent_id = reversal.id AND event.event_kind = 'result'
                        AND event.provider_receipt_id = reversal.provider_receipt_id
                        AND event.provider_key = reversal.provider_key
                    JOIN uvse_finance_payout_intent intent ON intent.id = reversal.payout_intent_id
                        AND intent.id = correction.payout_intent_id AND intent.state = 'settled'
                        AND intent.settled_at <= completed.completed_at
                    JOIN uvse_finance_request withdrawal ON withdrawal.id = reversal.request_id
                        AND withdrawal.id = intent.request_id AND withdrawal.requester_id = owner.id
                        AND withdrawal.source_wallet_id = wallet.id AND withdrawal.operation = 'withdrawal'
                        AND withdrawal.state = 'posted' AND withdrawal.total_debit_minor = entry.amount_minor
                    JOIN uvse_finance_journal_batch original ON original.id = withdrawal.journal_batch_id
                    JOIN uvse_audit_record approval ON approval.id = correction.decision_audit_id
                        AND approval.action = 'finance.provider_correction.applied'
                        AND approval.outcome = 'success' AND approval.resource_id = correction.id
                    JOIN uvse_audit_record settled ON settled.id = reversal.settled_audit_id
                        AND settled.request_id = approval.request_id AND settled.resource_id = reversal.id
                        AND settled.action = 'finance.withdrawal.reversal.settled'
                        AND settled.outcome = 'success'
                        AND settled.details ->> 'terms_sha256' = 'sha256:' || correction.terms_sha256
                    WHERE correction.kind = 'payout_reversal' AND correction.state = 'applied'
                        AND correction.journal_batch_id = batch.id
                        AND batch.source_type = 'finance.withdrawal.reversal' AND batch.source_id = reversal.id
                        AND original.source_type = 'finance.withdrawal' AND original.source_id = withdrawal.id
                        AND original.audit_record_id = withdrawal.settled_audit_id
                        AND original.created_at <= completed.completed_at AND original.posted_at <= completed.completed_at
                )
            );
        $$;

        CREATE FUNCTION uvse_exit_payout_terms(
            completion_id uuid, credit_id uuid, wallet_id uuid, destination_id uuid, policy_id uuid,
            gross bigint, principal bigint, fee bigint
        ) RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(convert_to(concat_ws(':', 'uvse-exit-payout-v1', completion_id,
                credit_id, wallet_id, destination_id, policy_id, gross, principal, fee), 'UTF8')), 'hex');
        $$;

        CREATE FUNCTION uvse_exit_payout_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Exit payout evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;

        CREATE FUNCTION uvse_exit_payout_request_proof() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Exit payout requests require a current snapshot' USING ERRCODE = '23514';
            END IF;
            IF NEW.replaces_case_id IS NOT NULL THEN
                PERFORM 1 FROM uvse_finance_exit_payout_case predecessor
                    WHERE predecessor.id = NEW.replaces_case_id FOR UPDATE;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_finance_exit_payout_case predecessor
                    JOIN uvse_finance_withdrawal_destination destination ON destination.id = predecessor.destination_id
                    WHERE predecessor.id = NEW.replaces_case_id
                        AND predecessor.completion_id = NEW.completion_id
                        AND predecessor.credit_entry_id = NEW.credit_entry_id
                        AND predecessor.source_wallet_id = NEW.source_wallet_id
                        AND predecessor.terms_sha256 <> NEW.terms_sha256
                        AND predecessor.requested_at <= NEW.requested_at
                        AND (destination.revoked_at IS NOT NULL OR predecessor.fee_policy_id <> NEW.fee_policy_id)
                        AND NOT EXISTS (
                            SELECT 1 FROM uvse_finance_exit_payout_review review
                            WHERE review.case_id = predecessor.id AND review.decision = 'approved'
                        )
                ) THEN
                    RAISE EXCEPTION 'Exit payout supersession requires stale and unapproved original terms'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            IF uvse_exit_payout_credit(NEW.completion_id, NEW.credit_entry_id) IS DISTINCT FROM NEW.gross_minor
                OR NEW.terms_sha256 IS DISTINCT FROM uvse_exit_payout_terms(
                    NEW.completion_id, NEW.credit_entry_id, NEW.source_wallet_id,
                    NEW.destination_id, NEW.fee_policy_id, NEW.gross_minor, NEW.principal_minor, NEW.fee_minor
                )
                OR NEW.destination_last_four !~ '^[0-9]{4}$' OR length(NEW.destination_ciphertext) = 0
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_member_exit_completion completed
                    JOIN uvse_session auth ON auth.id = NEW.request_session_id
                        AND auth.user_id = completed.member_id AND auth.purpose = 'former_member'
                        AND auth.audience = 'client' AND auth.revoked_at IS NULL
                    JOIN uvse_identity owner ON owner.id = completed.member_id
                        AND owner.security_version = auth.security_version
                    JOIN uvse_mfa_session_proof mfa ON mfa.session_id = auth.id AND mfa.user_id = auth.user_id
                        AND mfa.audience = auth.audience AND mfa.method = 'totp'
                        AND mfa.security_version = auth.security_version
                    JOIN uvse_mfa_factor factor ON factor.id = mfa.factor_id AND factor.user_id = auth.user_id
                        AND factor.state = 'verified' AND factor.revision = mfa.factor_revision
                    JOIN uvse_finance_withdrawal_destination destination ON destination.id = NEW.destination_id
                        AND destination.wallet_id = completed.wallet_id AND destination.revoked_at IS NULL
                        AND destination.verified_at <= completed.completed_at
                    JOIN uvse_finance_fee_policy policy ON policy.id = NEW.fee_policy_id
                        AND policy.policy_key = 'kes.withdrawal.platform' AND policy.state = 'published'
                        AND policy.effective_at <= NEW.requested_at
                    JOIN uvse_audit_record audit ON audit.id = NEW.request_audit_id AND audit.actor_id = owner.id
                        AND audit.resource_id = NEW.id AND audit.resource_type = 'finance_exit_payout_case'
                        AND audit.action = 'finance.member_exit.payout_requested' AND audit.outcome = 'success'
                        AND audit.actor_type = 'user' AND audit.scope_id IS NULL
                        AND audit.details ->> 'state' = 'pending_review'
                        AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_sha256
                    WHERE completed.case_id = NEW.completion_id AND completed.wallet_id = NEW.source_wallet_id
                        AND auth.created_at <= NEW.requested_at AND NEW.requested_at < auth.expires_at
                        AND mfa.verified_at <= NEW.requested_at AND NEW.requested_at < mfa.verified_at + interval '5 minutes'
                        AND NOT EXISTS (
                            SELECT 1 FROM uvse_finance_fee_policy current_policy
                            WHERE current_policy.policy_key = policy.policy_key AND current_policy.state = 'published'
                                AND current_policy.version > policy.version AND current_policy.effective_at <= NEW.requested_at
                        )
                        AND NEW.fee_minor = CASE WHEN NEW.principal_minor > policy.threshold_minor
                            THEN floor((NEW.principal_minor::numeric * policy.rate_basis_points + 5000) / 10000)
                            ELSE 0 END
                        AND EXISTS (
                            SELECT 1 FROM uvse_audit_record pin
                            WHERE pin.request_id = audit.request_id AND pin.actor_id = owner.id
                                AND pin.resource_id = owner.id AND pin.resource_type = 'wallet_pin'
                                AND pin.action = 'wallet_pin.verified' AND pin.outcome = 'success'
                        )
                )
            THEN
                RAISE EXCEPTION 'Exit payout request lacks exact owner, authenticated approval or credit evidence'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_exit_payout_review_proof() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Exit payout review requires a current snapshot' USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_finance_exit_payout_case reviewed WHERE reviewed.id = NEW.case_id FOR UPDATE;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_exit_payout_case payout
                JOIN uvse_finance_member_exit_completion completed ON completed.case_id = payout.completion_id
                JOIN uvse_finance_member_exit_case exited ON exited.id = completed.case_id
                JOIN uvse_identity member ON member.id = completed.member_id AND member.status = 'closed'
                JOIN uvse_identity reviewer ON reviewer.id = NEW.reviewer_id AND reviewer.status = 'active'
                JOIN uvse_identity_person_binding reviewer_person ON reviewer_person.identity_id = reviewer.id
                    AND reviewer_person.person_id = NEW.reviewer_person_id
                JOIN uvse_identity_person_binding member_person ON member_person.identity_id = member.id
                    AND member_person.person_id = NEW.member_person_id
                JOIN uvse_admin_assignment assignment ON assignment.id = NEW.assignment_id
                    AND assignment.user_id = reviewer.id AND assignment.organization_id = exited.branch_id
                    AND assignment.role = 'branch_admin' AND assignment.scope_kind = 'branch'
                    AND assignment.state = 'active' AND assignment.revoked_at IS NULL
                JOIN uvse_organization branch ON branch.id = exited.branch_id AND branch.state = 'active'
                    AND branch.parent_id = exited.foundation_id
                JOIN uvse_organization foundation ON foundation.id = exited.foundation_id AND foundation.state = 'active'
                JOIN uvse_session auth ON auth.id = NEW.review_session_id AND auth.user_id = reviewer.id
                    AND auth.audience = 'admin' AND auth.purpose = 'business'
                    AND auth.revoked_at IS NULL AND auth.assignment_id = assignment.id
                    AND auth.security_version = reviewer.security_version
                JOIN uvse_mfa_session_proof mfa ON mfa.session_id = auth.id AND mfa.user_id = auth.user_id
                    AND mfa.audience = auth.audience AND mfa.method = 'totp'
                    AND mfa.security_version = auth.security_version
                JOIN uvse_mfa_factor factor ON factor.id = mfa.factor_id AND factor.user_id = auth.user_id
                    AND factor.state = 'verified' AND factor.revision = mfa.factor_revision
                JOIN uvse_audit_record audit ON audit.id = NEW.review_audit_id AND audit.actor_id = reviewer.id
                    AND audit.resource_id = payout.id AND audit.resource_type = 'finance_exit_payout_case'
                    AND audit.action = 'finance.member_exit.payout_reviewed' AND audit.outcome = 'success'
                    AND audit.actor_type = 'user' AND audit.scope_id IS NULL
                    AND audit.details ->> 'state' = NEW.decision
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || payout.terms_sha256
                WHERE payout.id = NEW.case_id AND reviewer.id <> member.id
                    AND NOT EXISTS (
                        SELECT 1 FROM uvse_finance_exit_payout_case successor WHERE successor.replaces_case_id = payout.id
                    )
                    AND NEW.decided_at >= payout.requested_at
                    AND assignment.starts_at <= NEW.decided_at
                    AND (assignment.expires_at IS NULL OR NEW.decided_at < assignment.expires_at)
                    AND auth.created_at <= NEW.decided_at AND NEW.decided_at < auth.expires_at
                    AND mfa.verified_at <= NEW.decided_at AND NEW.decided_at < mfa.verified_at + interval '5 minutes'
                    AND NOT EXISTS (
                        SELECT 1 FROM uvse_identity_person_event member_event
                        JOIN uvse_identity_person_event reviewer_event ON reviewer_event.person_id = member_event.person_id
                        WHERE member_event.identity_id = member.id AND member_event.event_type = 'linked'
                            AND reviewer_event.identity_id = reviewer.id AND reviewer_event.event_type = 'linked'
                    )
            ) THEN
                RAISE EXCEPTION 'Exit payout review requires exact independent active Branch Admin evidence'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table, suffix in ((_CASE, "request"), (_REVIEW, "review")):
        op.execute(f"""
            CREATE TRIGGER exit_payout_{suffix}_proof BEFORE INSERT ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_exit_payout_{suffix}_proof();
            CREATE TRIGGER exit_payout_{suffix}_immutable BEFORE UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_exit_payout_immutable();
            CREATE TRIGGER exit_payout_{suffix}_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_exit_payout_immutable();
        """)


def downgrade() -> None:
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_exit_payout_case) THEN
                RAISE EXCEPTION 'Cannot downgrade with retained former member payout evidence';
            END IF;
        END; $$;
    """)
    op.drop_table(_REVIEW)
    op.drop_table(_CASE)
    op.execute("""
        DROP FUNCTION uvse_exit_payout_review_proof();
        DROP FUNCTION uvse_exit_payout_request_proof();
        DROP FUNCTION uvse_exit_payout_immutable();
        DROP FUNCTION uvse_exit_payout_terms(uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint);
        DROP FUNCTION uvse_exit_payout_credit(uuid, uuid);
    """)
