"""Serialize permanent exit with personal wallet accounting and ordinary admission."""

from alembic import op

revision: str = "0181_exit_wallet_fence"
down_revision: str | None = "0180_exit_payout_review_terms"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TRIGGERS = (
    (
        "uvse_finance_journal_entry",
        "member_exit_wallet_journal",
        "INSERT",
        "",
        "journal",
    ),
    (
        "uvse_finance_hold",
        "member_exit_wallet_hold",
        "INSERT OR UPDATE OF wallet_id, state, amount_minor",
        "WHEN (NEW.state = 'active')",
        "hold",
    ),
    (
        "uvse_finance_request",
        "member_exit_wallet_request",
        "INSERT OR UPDATE OF state",
        "",
        "request",
    ),
    (
        "uvse_finance_request_allocation",
        "member_exit_wallet_allocation",
        "INSERT",
        "",
        "allocation",
    ),
    (
        "uvse_finance_deposit_intent",
        "member_exit_wallet_deposit",
        "INSERT OR UPDATE OF wallet_id, member_id, state",
        "",
        "deposit",
    ),
)


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION uvse_member_exit_wallet_admission(wallet_ids uuid[], allow_credit boolean)
        RETURNS void LANGUAGE plpgsql VOLATILE AS $$
        BEGIN
            -- Admission takes a shared lock so independent requests to the same
            -- recipient can coexist. Closure takes FOR UPDATE on the same row.
            -- Read completion with a fresh snapshot after acquiring the lock.
            PERFORM id FROM uvse_finance_wallet
                WHERE id = ANY(wallet_ids) AND purpose = 'personal'
                ORDER BY id FOR KEY SHARE;
            IF NOT FOUND THEN
                RETURN;
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Personal wallet admission requires a current snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_admission';
            END IF;
            IF NOT allow_credit AND EXISTS (
                SELECT 1 FROM uvse_finance_member_exit_completion WHERE wallet_id = ANY(wallet_ids)
            ) THEN
                RAISE EXCEPTION 'Ordinary financial admission is closed for this wallet'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_admission';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_member_exit_wallet_write() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
        DECLARE
            wallet_id uuid;
            canonical_account boolean;
        BEGIN
            CASE TG_ARGV[0]
                WHEN 'journal' THEN
                    SELECT wallet.id, account.currency = 'KES' AND account.account_type = 'liability'
                           AND account.normal_side = 'credit' AND wallet.currency = 'KES'
                           AND account.code = concat_ws(':', 'wallet', 'identity', wallet.identity_id, 'personal')
                    INTO wallet_id, canonical_account
                    FROM uvse_finance_wallet wallet
                    JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                    WHERE wallet.ledger_account_id = NEW.account_id AND wallet.purpose = 'personal';
                    IF FOUND THEN
                        -- The existing correction and refund workflows may still credit the
                        -- original wallet. Their own evidence rules determine payout eligibility.
                        PERFORM uvse_member_exit_wallet_admission(
                            ARRAY[wallet_id], NEW.direction = 'credit' AND canonical_account);
                    END IF;
                WHEN 'request' THEN
                    IF TG_OP = 'INSERT' OR (
                        NEW.state IN ('pending_approval','approved','processing')
                        AND NEW.state IS DISTINCT FROM OLD.state
                    ) THEN
                        PERFORM uvse_member_exit_wallet_admission(
                            ARRAY[NEW.source_wallet_id, NEW.destination_wallet_id], false);
                    END IF;
                WHEN 'deposit' THEN
                    IF TG_OP = 'UPDATE' AND (NEW.wallet_id, NEW.member_id) IS DISTINCT FROM (OLD.wallet_id, OLD.member_id) THEN
                        RAISE EXCEPTION 'Deposit wallet and owner evidence is immutable'
                            USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_admission';
                    END IF;
                    IF TG_OP = 'INSERT' OR (
                        NEW.state IN ('ready','dispatching') AND NEW.state IS DISTINCT FROM OLD.state
                    ) THEN
                        PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.wallet_id], false);
                    END IF;
                WHEN 'allocation' THEN
                    PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.destination_wallet_id], false);
                WHEN 'hold' THEN
                    PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.wallet_id], false);
            END CASE;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_member_exit_wallet_clear() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
        BEGIN
            IF NEW.wallet_id IS NULL THEN
                RETURN NEW;
            END IF;
            PERFORM id FROM uvse_finance_wallet WHERE id = NEW.wallet_id FOR UPDATE NOWAIT;
            PERFORM wallet_id FROM uvse_finance_wallet_balance WHERE wallet_id = NEW.wallet_id FOR UPDATE;
            IF NOT FOUND OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_wallet wallet
                JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                WHERE wallet.id = NEW.wallet_id AND wallet.identity_id = NEW.member_id
                  AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                  AND account.currency = 'KES' AND account.account_type = 'liability'
                  AND account.normal_side = 'credit'
                  AND account.code = concat_ws(':', 'wallet', 'identity', NEW.member_id, 'personal')
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_wallet_balance
                WHERE wallet_id = NEW.wallet_id AND (posted_minor <> 0 OR held_minor <> 0)
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_hold WHERE wallet_id = NEW.wallet_id AND state = 'active'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_wallet wallet
                JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                JOIN uvse_finance_journal_entry entry ON entry.account_id = account.id
                WHERE wallet.id = NEW.wallet_id
                HAVING sum(CASE WHEN entry.direction = account.normal_side
                    THEN entry.amount_minor ELSE -entry.amount_minor END) <> 0
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_request request
                WHERE request.state IN ('pending_approval','approved','processing','needs_reconciliation')
                AND (
                    NEW.wallet_id IN (request.source_wallet_id, request.destination_wallet_id)
                    OR EXISTS (
                        SELECT 1 FROM uvse_finance_request_allocation allocation
                        WHERE allocation.request_id = request.id AND allocation.destination_wallet_id = NEW.wallet_id
                    )
                )
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_deposit_intent WHERE wallet_id = NEW.wallet_id
                    AND state IN ('ready','dispatching','processing','needs_reconciliation')
            ) THEN
                RAISE EXCEPTION 'Permanent exit requires cleared wallet accounting and ordinary requests'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_settlement';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION uvse_member_exit_wallet_custody() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
        DECLARE
            owner_status text;
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF (NEW.identity_id, NEW.organization_id, NEW.purpose, NEW.ledger_account_id, NEW.currency)
                    IS NOT DISTINCT FROM
                   (OLD.identity_id, OLD.organization_id, OLD.purpose, OLD.ledger_account_id, OLD.currency) THEN
                    RETURN NEW;
                END IF;
                IF EXISTS (SELECT 1 FROM uvse_finance_member_exit_completion WHERE wallet_id = OLD.id) THEN
                    RAISE EXCEPTION 'Retained wallet custody is immutable'
                        USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_custody';
                END IF;
            END IF;
            IF NEW.identity_id IS NOT NULL THEN
                SELECT status INTO owner_status FROM uvse_identity WHERE id = NEW.identity_id FOR SHARE NOWAIT;
                IF owner_status = 'closed' THEN
                    RAISE EXCEPTION 'Closed identities cannot establish new wallet custody'
                        USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_custody';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER member_exit_wallet_custody AFTER INSERT OR UPDATE OF
            identity_id, organization_id, purpose, ledger_account_id, currency ON uvse_finance_wallet
        FOR EACH ROW EXECUTE FUNCTION uvse_member_exit_wallet_custody();

        CREATE TRIGGER member_exit_wallet_settlement BEFORE INSERT ON uvse_finance_member_exit_completion
        FOR EACH ROW EXECUTE FUNCTION uvse_member_exit_wallet_clear();
    """)
    for table, name, event, condition, target in _TRIGGERS:
        op.execute(
            f"CREATE TRIGGER {name} BEFORE {event} ON {table} FOR EACH ROW {condition} "
            f"EXECUTE FUNCTION uvse_member_exit_wallet_write('{target}')"
        )


def downgrade() -> None:
    # Removing the fence would permit new debits against retained closed wallets.
    op.execute("LOCK TABLE uvse_finance_member_exit_completion IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_member_exit_completion) THEN
                RAISE EXCEPTION 'Retain permanent exit wallet protection before downgrade';
            END IF;
        END;
        $$;
    """)
    for table, name, _, _, _ in _TRIGGERS:
        op.execute(f"DROP TRIGGER {name} ON {table}")
    op.execute("DROP TRIGGER member_exit_wallet_custody ON uvse_finance_wallet")
    op.execute("DROP FUNCTION uvse_member_exit_wallet_custody()")
    op.execute("DROP TRIGGER member_exit_wallet_settlement ON uvse_finance_member_exit_completion")
    op.execute("DROP FUNCTION uvse_member_exit_wallet_clear()")
    op.execute("DROP FUNCTION uvse_member_exit_wallet_write()")
    op.execute("DROP FUNCTION uvse_member_exit_wallet_admission(uuid[], boolean)")
