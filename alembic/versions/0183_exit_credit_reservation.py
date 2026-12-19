"""Reserve the exact approved late credit in the former member's original wallet."""

from alembic import op

revision: str = "0183_exit_credit_reservation"
down_revision: str | None = "0182_exit_credit_origin"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    op.execute("""
        LOCK TABLE uvse_finance_exit_payout_review, uvse_finance_wallet_balance,
            uvse_finance_hold IN SHARE ROW EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_hold WHERE source_type = 'finance_exit_payout_case') THEN
                RAISE EXCEPTION 'Existing late-credit hold source must be resolved before upgrade';
            END IF;
        END; $$;

        CREATE FUNCTION uvse_exit_payout_hold_admission() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.source_type <> 'finance_exit_payout_case' THEN
                PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.wallet_id], false);
                RETURN NEW;
            END IF;

            -- Preserve the closed-wallet fence's lock and snapshot discipline.
            PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.wallet_id], true);
            -- A standalone insert must never activate a historical review.
            IF TG_OP <> 'INSERT' OR pg_trigger_depth() <> 2 OR NEW.expires_at IS NOT NULL OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_exit_payout_case payout
                JOIN uvse_finance_exit_payout_review review
                    ON review.case_id = payout.id AND review.decision = 'approved'
                JOIN uvse_finance_member_exit_completion completed
                    ON completed.case_id = payout.completion_id AND completed.wallet_id = NEW.wallet_id
                JOIN uvse_finance_wallet wallet ON wallet.id = NEW.wallet_id AND wallet.state = 'active'
                JOIN uvse_finance_withdrawal_destination destination
                    ON destination.id = payout.destination_id AND destination.wallet_id = NEW.wallet_id
                    AND destination.revoked_at IS NULL AND destination.verified_at <= completed.completed_at
                WHERE payout.id = NEW.source_id AND payout.source_wallet_id = NEW.wallet_id
                    AND payout.gross_minor = NEW.amount_minor
                    AND uvse_exit_payout_credit(payout.completion_id, payout.credit_entry_id) = NEW.amount_minor
            ) THEN
                RAISE EXCEPTION 'Late-credit reservation requires exact approved wallet evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_admission';
            END IF;
            RETURN NEW;
        END;
        $$;
        DROP TRIGGER member_exit_wallet_hold ON uvse_finance_hold;
        CREATE TRIGGER member_exit_wallet_hold BEFORE INSERT OR UPDATE OF wallet_id, state, amount_minor
            ON uvse_finance_hold FOR EACH ROW WHEN (NEW.state = 'active')
            EXECUTE FUNCTION uvse_exit_payout_hold_admission();

        CREATE FUNCTION uvse_retain_exit_payout_hold() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM uvse_finance_hold WHERE source_type = 'finance_exit_payout_case') THEN
                    RAISE EXCEPTION 'Retain the late-credit reservation'
                        USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_retention';
                END IF;
                RETURN NULL;
            END IF;
            IF (TG_OP <> 'INSERT' AND OLD.source_type = 'finance_exit_payout_case') OR
                (TG_OP <> 'DELETE' AND NEW.source_type = 'finance_exit_payout_case'
                    AND (TG_OP <> 'INSERT' OR NEW.state <> 'active'))
            THEN
                RAISE EXCEPTION 'Retain the late-credit reservation'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_retention';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_hold_retention BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_hold
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_hold();
        CREATE TRIGGER exit_payout_hold_retention_truncate BEFORE TRUNCATE ON uvse_finance_hold
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_retain_exit_payout_hold();

        CREATE FUNCTION uvse_check_exit_payout_hold_projection() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_wallet_balance
                WHERE wallet_id = NEW.wallet_id AND held_minor = NEW.amount_minor
                    AND posted_minor >= NEW.amount_minor
            ) THEN
                RAISE EXCEPTION 'Late-credit reservation requires its exact wallet projection'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_projection';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER exit_payout_hold_projection AFTER INSERT ON uvse_finance_hold
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = 'finance_exit_payout_case')
            EXECUTE FUNCTION uvse_check_exit_payout_hold_projection();

        CREATE FUNCTION uvse_retain_exit_payout_projection() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM uvse_finance_hold WHERE source_type = 'finance_exit_payout_case') THEN
                    RAISE EXCEPTION 'Retain the late-credit balance projection'
                        USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_projection';
                END IF;
                RETURN NULL;
            END IF;
            IF OLD.held_minor > 0 AND (
                TG_OP = 'DELETE' OR NEW.wallet_id <> OLD.wallet_id
                    OR NEW.held_minor <> OLD.held_minor OR NEW.posted_minor < OLD.held_minor
            ) AND EXISTS (
                SELECT 1 FROM uvse_finance_hold
                WHERE wallet_id = OLD.wallet_id AND source_type = 'finance_exit_payout_case'
            ) THEN
                RAISE EXCEPTION 'Retain the late-credit balance projection'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_hold_projection';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_projection_retention
            BEFORE UPDATE OF wallet_id, held_minor, posted_minor OR DELETE ON uvse_finance_wallet_balance
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_projection();
        CREATE TRIGGER exit_payout_projection_retention_truncate BEFORE TRUNCATE ON uvse_finance_wallet_balance
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_retain_exit_payout_projection();

        CREATE FUNCTION uvse_reserve_reviewed_exit_credit() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE payout uvse_finance_exit_payout_case%ROWTYPE; reserved_at timestamptz := clock_timestamp();
        BEGIN
            SELECT * INTO STRICT payout FROM uvse_finance_exit_payout_case WHERE id = NEW.case_id;
            -- Backdated review evidence cannot authorize a reservation after its
            -- assignment, session or MFA proof has lost authority.
            PERFORM 1 FROM uvse_admin_assignment assignment
            JOIN uvse_identity reviewer ON reviewer.id = assignment.user_id AND reviewer.status = 'active'
            JOIN uvse_session auth ON auth.id = NEW.review_session_id AND auth.assignment_id = assignment.id
                AND auth.revoked_at IS NULL AND auth.security_version = reviewer.security_version
            JOIN uvse_mfa_session_proof mfa ON mfa.session_id = auth.id AND mfa.user_id = reviewer.id
                AND mfa.method = 'totp' AND mfa.security_version = auth.security_version
            JOIN uvse_mfa_factor factor ON factor.id = mfa.factor_id
                AND factor.state = 'verified' AND factor.revision = mfa.factor_revision
            WHERE assignment.id = NEW.assignment_id AND reviewer.id = NEW.reviewer_id
                AND assignment.state = 'active' AND assignment.revoked_at IS NULL
                AND assignment.starts_at <= reserved_at
                AND (assignment.expires_at IS NULL OR reserved_at < assignment.expires_at)
                AND auth.created_at <= reserved_at AND reserved_at < auth.expires_at
                AND mfa.verified_at <= reserved_at AND reserved_at < mfa.verified_at + interval '5 minutes'
                AND NEW.decided_at <= reserved_at
            FOR SHARE OF reviewer, assignment, auth, mfa, factor NOWAIT;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit reservation requires current independent review authority'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_reservation_current_reviewer';
            END IF;

            -- The review proof has already locked the case, wallet and balance.
            -- Reserve only this credit. The ordinary wallet and journal fences still apply.
            UPDATE uvse_finance_wallet_balance SET
                held_minor = payout.gross_minor, version = version + 1, updated_at = reserved_at
            WHERE wallet_id = payout.source_wallet_id
                AND held_minor = 0 AND posted_minor >= payout.gross_minor
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_hold
                    WHERE wallet_id = payout.source_wallet_id AND state = 'active'
                );
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit reservation requires unencumbered funds'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_review_current_financial_terms';
            END IF;
            INSERT INTO uvse_finance_hold (id, wallet_id, source_type, source_id, amount_minor, state, created_at)
            VALUES (gen_random_uuid(), payout.source_wallet_id, 'finance_exit_payout_case',
                payout.id, payout.gross_minor, 'active', reserved_at);
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_reservation AFTER INSERT ON uvse_finance_exit_payout_review
            FOR EACH ROW WHEN (NEW.decision = 'approved') EXECUTE FUNCTION uvse_reserve_reviewed_exit_credit();
    """)


def downgrade() -> None:
    op.execute(
        "LOCK TABLE uvse_finance_exit_payout_review, uvse_finance_wallet_balance, "
        "uvse_finance_hold IN ACCESS EXCLUSIVE MODE"
    )
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_hold WHERE source_type = 'finance_exit_payout_case') THEN
                RAISE EXCEPTION 'Retain the late-credit reservation before downgrade';
            END IF;
        END; $$;
        DROP TRIGGER exit_payout_reservation ON uvse_finance_exit_payout_review;
        DROP FUNCTION uvse_reserve_reviewed_exit_credit();
        DROP TRIGGER exit_payout_projection_retention_truncate ON uvse_finance_wallet_balance;
        DROP TRIGGER exit_payout_projection_retention ON uvse_finance_wallet_balance;
        DROP FUNCTION uvse_retain_exit_payout_projection();
        DROP TRIGGER exit_payout_hold_projection ON uvse_finance_hold;
        DROP FUNCTION uvse_check_exit_payout_hold_projection();
        DROP TRIGGER exit_payout_hold_retention_truncate ON uvse_finance_hold;
        DROP TRIGGER exit_payout_hold_retention ON uvse_finance_hold;
        DROP FUNCTION uvse_retain_exit_payout_hold();
        DROP TRIGGER member_exit_wallet_hold ON uvse_finance_hold;
        DROP FUNCTION uvse_exit_payout_hold_admission();
        CREATE TRIGGER member_exit_wallet_hold BEFORE INSERT OR UPDATE OF wallet_id, state, amount_minor
            ON uvse_finance_hold FOR EACH ROW WHEN (NEW.state = 'active')
            EXECUTE FUNCTION uvse_member_exit_wallet_write('hold');
    """)
