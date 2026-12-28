"""Release only a terminally failed late-credit reservation after dual authority."""

import sqlalchemy as sa

from alembic import op

revision: str = "0187_exit_payout_failure"
down_revision: str | None = "0186_exit_payout_attribution"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_exit_payout_failure"


def _source_check(*, allow_failure: bool) -> None:
    name = op.f("ck_uvse_finance_payout_intent_source")
    op.drop_constraint(name, "uvse_finance_payout_intent", type_="check")
    failure = ",'failed'" if allow_failure else ""
    op.create_check_constraint(
        name,
        "uvse_finance_payout_intent",
        "(request_id IS NOT NULL AND exit_payout_case_id IS NULL AND exit_payout_hold_id IS NULL "
        "AND state <> 'prepared') OR (request_id IS NULL AND exit_payout_case_id IS NOT NULL "
        "AND exit_payout_hold_id IS NOT NULL AND ((state = 'prepared' AND revision = 1 "
        "AND originator_conversation_id IS NULL AND conversation_id IS NULL "
        "AND provider_receipt_id IS NULL AND failure_code IS NULL AND settled_audit_id IS NULL) "
        f"OR (state IN ('dispatching','processing','needs_reconciliation','settled'{failure}) "
        "AND revision > 1 AND (state = 'settled' OR (provider_receipt_id IS NULL AND "
        f"settled_audit_id IS NULL)) AND (state NOT IN ('processing','settled'{failure}) OR "
        "(originator_conversation_id IS NOT NULL AND conversation_id IS NOT NULL)))))",
    )


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column(
            "intent_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "evidence_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
            nullable=False,
        ),
        sa.Column("originator_conversation_id", sa.String(80), nullable=False),
        sa.Column("conversation_id", sa.String(80), nullable=False),
        sa.Column("query_originator_conversation_id", sa.String(80), nullable=False, unique=True),
        sa.Column("query_conversation_id", sa.String(80), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("body_digest", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column(
            "proposal_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
        ),
        sa.Column(
            "proposal_session_id", sa.Uuid(), sa.ForeignKey("uvse_session.id", ondelete="RESTRICT")
        ),
        sa.Column(
            "decision_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
        ),
        sa.Column(
            "decision_session_id", sa.Uuid(), sa.ForeignKey("uvse_session.id", ondelete="RESTRICT")
        ),
        sa.Column(
            "proposal_person_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_verified_person.id", ondelete="RESTRICT"),
        ),
        sa.Column(
            "proposal_grant_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_platform_grant.id", ondelete="RESTRICT"),
        ),
        sa.Column(
            "decision_person_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_verified_person.id", ondelete="RESTRICT"),
        ),
        sa.Column(
            "decision_grant_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_platform_grant.id", ondelete="RESTRICT"),
        ),
        sa.Column("posted_before_minor", sa.BigInteger()),
        sa.CheckConstraint(
            "principal_minor > 0 AND body_digest ~ '^[0-9a-f]{64}$' AND terms_sha256 ~ '^[0-9a-f]{64}$'",
            name="evidence",
        ),
        sa.CheckConstraint(
            "(proposal_audit_id IS NULL) = (proposal_session_id IS NULL) AND "
            "(proposal_audit_id IS NULL) = (proposal_person_id IS NULL) AND "
            "(proposal_audit_id IS NULL) = (proposal_grant_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_session_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_person_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_grant_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (posted_before_minor IS NULL) AND "
            "(decision_audit_id IS NULL OR proposal_audit_id IS NOT NULL)",
            name="governance",
        ),
    )
    _source_check(allow_failure=True)
    _custody_evidence()
    _release_guards()


def _custody_evidence() -> None:
    op.execute("""
        CREATE FUNCTION uvse_exit_payout_failure_terms(
            intent_ref uuid, body_digest text, query_origin text, query_conversation text
        ) RETURNS text LANGUAGE sql STABLE STRICT AS $$
            SELECT encode(sha256(convert_to(concat_ws(':','uvse-exit-payout-failure-v1',
                intent.id, payout.id, payout.terms_sha256, intent.exit_payout_hold_id,
                wallet.id, wallet.ledger_account_id, payout.gross_minor, payout.principal_minor,
                payout.fee_minor, intent.originator_conversation_id, intent.conversation_id,
                query_origin, query_conversation, body_digest), 'UTF8')), 'hex')
            FROM uvse_finance_payout_intent intent
            JOIN uvse_finance_exit_payout_case payout ON payout.id = intent.exit_payout_case_id
            JOIN uvse_finance_wallet wallet ON wallet.id = payout.source_wallet_id
            WHERE intent.id = intent_ref;
        $$;

        CREATE FUNCTION uvse_exit_failure_person(identity_ref uuid) RETURNS uuid LANGUAGE sql AS $$
            SELECT person.id FROM uvse_identity_person_binding binding
            JOIN uvse_verified_person person ON person.id = binding.person_id AND person.state = 'active'
            WHERE binding.identity_id = $1
            FOR SHARE OF binding, person NOWAIT;
        $$;

        CREATE FUNCTION uvse_exit_failure_operator(
            session_ref uuid, grant_ref uuid, audit_ref uuid, intent_ref uuid,
            terms text, action_name text, current_session boolean
        ) RETURNS uuid LANGUAGE plpgsql AS $$
        DECLARE actor_ref uuid; checked_at timestamptz := clock_timestamp();
        BEGIN
            SELECT actor.id INTO actor_ref
            FROM uvse_session auth
            JOIN uvse_identity actor ON actor.id = auth.user_id AND actor.status = 'active'
                AND actor.activated_at <= checked_at
            JOIN uvse_platform_grant grant_row ON grant_row.id = grant_ref AND grant_row.id = auth.platform_grant_id
                AND grant_row.user_id = actor.id AND grant_row.status = 'active'
                AND grant_row.revoked_at IS NULL AND grant_row.starts_at <= checked_at
                AND (grant_row.expires_at IS NULL OR checked_at < grant_row.expires_at)
            JOIN uvse_audit_record audit ON audit.id = audit_ref AND audit.actor_id = actor.id
                AND audit.actor_type = 'user' AND audit.scope_id IS NULL AND audit.outcome = 'success'
                AND audit.action = action_name AND audit.resource_type = 'finance_exit_payout_failure'
                AND audit.resource_id = intent_ref
                AND audit.details = jsonb_build_object('terms_sha256', 'sha256:' || terms)
            WHERE auth.id = session_ref AND auth.audience = 'admin' AND auth.purpose = 'business'
                AND (NOT current_session OR (
                    auth.revoked_at IS NULL AND auth.security_version = actor.security_version
                    AND auth.created_at <= checked_at AND checked_at < auth.expires_at
                    AND EXISTS (
                        SELECT 1 FROM uvse_mfa_session_proof mfa
                        JOIN uvse_mfa_factor factor ON factor.id = mfa.factor_id AND factor.user_id = actor.id
                            AND factor.state = 'verified' AND factor.revision = mfa.factor_revision
                        WHERE mfa.session_id = auth.id AND mfa.user_id = actor.id
                            AND mfa.audience = 'admin' AND mfa.method = 'totp' AND mfa.security_version = auth.security_version
                            AND mfa.verified_at <= checked_at AND checked_at < mfa.verified_at + interval '5 minutes'
                        FOR SHARE OF mfa, factor NOWAIT
                    )
                ))
            FOR SHARE OF actor, auth, grant_row NOWAIT;
            RETURN actor_ref;
        END;
        $$;

        CREATE FUNCTION uvse_guard_exit_payout_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE member_ref uuid; branch_reviewer uuid; proposer uuid; approver uuid; posted bigint;
            member_person uuid; branch_person uuid;
        BEGIN
            SELECT completed.member_id, review.reviewer_id, balance.posted_minor,
                review.member_person_id, review.reviewer_person_id
            INTO member_ref, branch_reviewer, posted, member_person, branch_person
            FROM uvse_finance_payout_intent intent
            JOIN uvse_finance_exit_payout_case payout ON payout.id = intent.exit_payout_case_id
            JOIN uvse_finance_exit_payout_review review ON review.case_id = payout.id
                AND review.decision = 'approved' AND review.review_audit_id = intent.created_audit_id
            JOIN uvse_finance_member_exit_completion completed ON completed.case_id = payout.completion_id
                AND completed.wallet_id = payout.source_wallet_id
            JOIN uvse_finance_wallet wallet ON wallet.id = payout.source_wallet_id AND wallet.state = 'active'
            JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                AND balance.held_minor = payout.gross_minor AND balance.posted_minor >= payout.gross_minor
            JOIN uvse_finance_hold reserve ON reserve.id = intent.exit_payout_hold_id
                AND reserve.source_id = payout.id AND reserve.source_type = 'finance_exit_payout_case'
                AND reserve.state = 'active' AND reserve.wallet_id = wallet.id AND reserve.amount_minor = payout.gross_minor
            WHERE intent.id = NEW.intent_id AND intent.state = 'needs_reconciliation'
                AND intent.originator_conversation_id = NEW.originator_conversation_id
                AND intent.conversation_id = NEW.conversation_id AND payout.principal_minor = NEW.principal_minor
                AND NEW.terms_sha256 = uvse_exit_payout_failure_terms(
                    intent.id, NEW.body_digest, NEW.query_originator_conversation_id, NEW.query_conversation_id
                )
                AND uvse_exit_payout_credit(completed.case_id, payout.credit_entry_id) = payout.gross_minor
                AND NOT EXISTS (SELECT 1 FROM uvse_finance_exit_payout_settlement WHERE intent_id = intent.id)
                AND NOT EXISTS (SELECT 1 FROM uvse_finance_provider_event WHERE payout_intent_id = intent.id)
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_journal_batch
                    WHERE source_type = 'finance.exit.payout.settlement' AND source_id = payout.id
                )
            FOR UPDATE OF intent, wallet, balance, reserve NOWAIT;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit failure requires the original reserved, unsettled payout'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_failure_custody';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.proposal_audit_id IS NULL AND NEW.decision_audit_id IS NULL
                    AND NEW.query_originator_conversation_id ~ '^[A-Za-z0-9_-]{1,80}$'
                    AND NEW.query_conversation_id ~ '^[A-Za-z0-9_-]{1,80}$'
                    AND EXISTS (
                        SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.evidence_audit_id
                            AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.scope_id IS NULL
                            AND audit.action = 'finance.member_exit.failure_retained'
                            AND audit.resource_type = 'finance_exit_payout_failure' AND audit.resource_id = NEW.intent_id
                            AND audit.outcome = 'success'
                            AND audit.details = jsonb_build_object('terms_sha256', 'sha256:' || NEW.terms_sha256)
                    ) THEN RETURN NEW;
                END IF;
            ELSIF OLD.decision_audit_id IS NULL AND
                (to_jsonb(OLD) - ARRAY['proposal_audit_id','proposal_session_id','proposal_person_id','proposal_grant_id',
                    'decision_audit_id','decision_session_id','decision_person_id','decision_grant_id','posted_before_minor'])
                = (to_jsonb(NEW) - ARRAY['proposal_audit_id','proposal_session_id','proposal_person_id','proposal_grant_id',
                    'decision_audit_id','decision_session_id','decision_person_id','decision_grant_id','posted_before_minor'])
            THEN
                -- Identity relinking locks these same rows.
                PERFORM id FROM uvse_identity WHERE id IN (
                    member_ref, branch_reviewer,
                    (SELECT user_id FROM uvse_session WHERE id = NEW.proposal_session_id),
                    (SELECT user_id FROM uvse_session WHERE id = NEW.decision_session_id)
                ) ORDER BY id FOR UPDATE NOWAIT;
                proposer := uvse_exit_failure_operator(
                    NEW.proposal_session_id, NEW.proposal_grant_id, NEW.proposal_audit_id, NEW.intent_id,
                    NEW.terms_sha256, 'finance.member_exit.failure_release_proposed', OLD.proposal_audit_id IS NULL
                );
                IF proposer IS NOT NULL
                    AND uvse_exit_failure_person(proposer) = NEW.proposal_person_id
                    AND uvse_exit_failure_person(member_ref) = member_person
                    AND uvse_exit_failure_person(branch_reviewer) = branch_person
                    AND uvse_finance_group_same_person(proposer, member_ref) IS FALSE
                    AND uvse_finance_group_same_person(proposer, branch_reviewer) IS FALSE THEN
                    IF OLD.proposal_audit_id IS NULL AND NEW.decision_audit_id IS NULL THEN RETURN NEW; END IF;
                    IF OLD.proposal_audit_id = NEW.proposal_audit_id
                        AND OLD.proposal_session_id = NEW.proposal_session_id
                        AND OLD.proposal_person_id = NEW.proposal_person_id
                        AND OLD.proposal_grant_id = NEW.proposal_grant_id
                        AND NEW.posted_before_minor = posted THEN
                        approver := uvse_exit_failure_operator(
                            NEW.decision_session_id, NEW.decision_grant_id, NEW.decision_audit_id, NEW.intent_id,
                            NEW.terms_sha256, 'finance.member_exit.failure_release_approved', true
                        );
                        IF approver IS NOT NULL
                            AND uvse_exit_failure_person(approver) = NEW.decision_person_id
                            AND uvse_finance_group_same_person(proposer, approver) IS FALSE
                            AND uvse_finance_group_same_person(approver, member_ref) IS FALSE
                            AND uvse_finance_group_same_person(approver, branch_reviewer) IS FALSE
                        THEN RETURN NEW; END IF;
                    END IF;
                END IF;
            END IF;
            RAISE EXCEPTION 'Late-credit failure evidence and independent decisions are immutable'
                USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_failure_authority';
        END;
        $$;
        CREATE TRIGGER exit_payout_failure_guard BEFORE INSERT OR UPDATE ON uvse_finance_exit_payout_failure
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_failure();
        CREATE TRIGGER exit_payout_failure_no_delete BEFORE DELETE ON uvse_finance_exit_payout_failure
            FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_decision_mutation();
        CREATE TRIGGER exit_payout_failure_no_truncate BEFORE TRUNCATE ON uvse_finance_exit_payout_failure
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_decision_mutation();
    """)


def _release_guards() -> None:
    op.execute("""
        CREATE FUNCTION uvse_exit_payout_may_release(hold_ref uuid, wallet_ref uuid, gross bigint, posted bigint)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_exit_payout_failure failure
                JOIN uvse_finance_payout_intent intent ON intent.id = failure.intent_id
                JOIN uvse_finance_hold reserve ON reserve.id = intent.exit_payout_hold_id
                WHERE intent.state = 'needs_reconciliation' AND failure.decision_audit_id IS NOT NULL
                    AND ($1 IS NULL OR reserve.id = $1) AND ($2 IS NULL OR reserve.wallet_id = $2)
                    AND reserve.amount_minor = $3 AND ($4 IS NULL OR failure.posted_before_minor = $4)
            );
        $$;

        CREATE FUNCTION uvse_guard_failed_exit_payout() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (to_jsonb(OLD) - ARRAY['state','revision','failure_code']) =
                (to_jsonb(NEW) - ARRAY['state','revision','failure_code'])
                AND OLD.state = 'needs_reconciliation' AND NEW.revision = OLD.revision + 1
                AND NEW.failure_code = 'exit_payout_terminal_failure'
                AND EXISTS (
                    SELECT 1 FROM uvse_finance_exit_payout_failure failure
                    JOIN uvse_finance_hold reserve ON reserve.id = OLD.exit_payout_hold_id
                    WHERE failure.intent_id = OLD.id AND failure.decision_audit_id IS NOT NULL
                        AND reserve.state = 'released'
                ) THEN RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Late-credit terminal failure requires independently approved hold release'
                USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_failure_release';
        END;
        $$;
        CREATE TRIGGER exit_payout_failure_transition BEFORE UPDATE ON uvse_finance_payout_intent
            FOR EACH ROW WHEN (OLD.exit_payout_case_id IS NOT NULL AND NEW.state = 'failed')
            EXECUTE FUNCTION uvse_guard_failed_exit_payout();

        CREATE FUNCTION uvse_assert_exit_payout_failure_complete() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent
                JOIN uvse_finance_hold reserve ON reserve.id = intent.exit_payout_hold_id
                    AND reserve.state = 'released'
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = reserve.wallet_id
                    AND balance.posted_minor = NEW.posted_before_minor AND balance.held_minor = 0
                WHERE intent.id = NEW.intent_id AND intent.state = 'failed'
                    AND intent.failure_code = 'exit_payout_terminal_failure'
            ) THEN
                RAISE EXCEPTION 'Late-credit failure must atomically release only its original reservation'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_failure_complete';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER exit_payout_failure_complete AFTER UPDATE ON uvse_finance_exit_payout_failure
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.decision_audit_id IS NOT NULL)
            EXECUTE FUNCTION uvse_assert_exit_payout_failure_complete();
    """)
    _bridge_guards(allow_failure=True)


def _bridge_guards(*, allow_failure: bool) -> None:
    hold_guard = (
        "OR (NEW.state = 'released' AND uvse_exit_payout_may_release(OLD.id, NULL, OLD.amount_minor, NULL))"
        if allow_failure
        else ""
    )
    projection_guard = (
        "OR uvse_exit_payout_may_release(NULL, OLD.wallet_id, OLD.held_minor, OLD.posted_minor)"
        if allow_failure
        else ""
    )
    internal_transition = (
        "CREATE TRIGGER exit_payout_transition_insert BEFORE INSERT ON uvse_finance_payout_intent "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_transition(); "
        "CREATE TRIGGER exit_payout_transition BEFORE UPDATE ON uvse_finance_payout_intent "
        "FOR EACH ROW WHEN (NOT (OLD.exit_payout_case_id IS NOT NULL AND NEW.state = 'failed')) "
        "EXECUTE FUNCTION uvse_guard_exit_payout_transition();"
        if allow_failure
        else "DROP TRIGGER exit_payout_transition_insert ON uvse_finance_payout_intent; "
        "CREATE TRIGGER exit_payout_transition BEFORE INSERT OR UPDATE ON uvse_finance_payout_intent "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_transition();"
    )
    audit_states = "'settled','failed'" if allow_failure else "'settled'"
    op.execute(f"""
        DROP TRIGGER exit_payout_transition ON uvse_finance_payout_intent;
        {internal_transition}
        DROP TRIGGER exit_payout_transition_audit ON uvse_finance_payout_intent;
        CREATE CONSTRAINT TRIGGER exit_payout_transition_audit AFTER UPDATE ON uvse_finance_payout_intent
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.exit_payout_case_id IS NOT NULL AND NEW.state NOT IN ({audit_states}))
            EXECUTE FUNCTION uvse_assert_exit_payout_transition_audit();

        DROP TRIGGER exit_payout_hold_retention_update ON uvse_finance_hold;
        CREATE TRIGGER exit_payout_hold_retention_update BEFORE UPDATE ON uvse_finance_hold
            FOR EACH ROW WHEN (NOT (
                OLD.source_type = 'finance_exit_payout_case' AND OLD.state = 'active'
                AND (to_jsonb(OLD) - ARRAY['state','finalized_at']) =
                    (to_jsonb(NEW) - ARRAY['state','finalized_at'])
                AND ((NEW.state = 'consumed' AND uvse_exit_payout_may_consume(OLD.id)) {hold_guard})
            )) EXECUTE FUNCTION uvse_retain_exit_payout_hold();

        DROP TRIGGER exit_payout_projection_retention_update ON uvse_finance_wallet_balance;
        CREATE TRIGGER exit_payout_projection_retention_update
            BEFORE UPDATE OF wallet_id, held_minor, posted_minor ON uvse_finance_wallet_balance
            FOR EACH ROW WHEN (NOT (
                NEW.wallet_id = OLD.wallet_id AND OLD.held_minor > 0 AND NEW.held_minor = 0
                AND NEW.posted_minor = OLD.posted_minor
                AND (uvse_exit_payout_may_reduce_held(OLD.wallet_id, OLD.held_minor, OLD.posted_minor) {projection_guard})
            )) EXECUTE FUNCTION uvse_retain_exit_payout_projection();
    """)


def downgrade() -> None:
    op.execute("""
        LOCK TABLE uvse_finance_payout_intent, uvse_finance_exit_payout_failure IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_exit_payout_failure) THEN
                RAISE EXCEPTION 'Retain late-credit terminal failure evidence before downgrade';
            END IF;
        END; $$;
    """)
    _bridge_guards(allow_failure=False)
    op.execute("""
        DROP TRIGGER exit_payout_failure_transition ON uvse_finance_payout_intent;
        DROP FUNCTION uvse_guard_failed_exit_payout();
        DROP FUNCTION uvse_exit_payout_may_release(uuid, uuid, bigint, bigint);
        DROP TRIGGER exit_payout_failure_complete ON uvse_finance_exit_payout_failure;
        DROP FUNCTION uvse_assert_exit_payout_failure_complete();
        DROP TRIGGER exit_payout_failure_guard ON uvse_finance_exit_payout_failure;
        DROP FUNCTION uvse_guard_exit_payout_failure();
        DROP FUNCTION uvse_exit_failure_operator(uuid, uuid, uuid, uuid, text, text, boolean);
        DROP FUNCTION uvse_exit_failure_person(uuid);
        DROP FUNCTION uvse_exit_payout_failure_terms(uuid, text, text, text);
    """)
    _source_check(allow_failure=False)
    op.drop_table(_TABLE)
