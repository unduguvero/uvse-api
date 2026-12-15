"""Fund one exact dividend and preserve each beneficiary's independent receipt."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0155_capital_dividend_settlement"
down_revision: str | None = "0154_capital_redemption_payment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DRAFT = "uvse_finance_share_capital_dividend_declaration"
_ENTITLEMENT = "uvse_finance_share_capital_dividend_entitlement"
_FUNDING = "uvse_finance_share_capital_dividend_funding"
_PAYMENT = "uvse_finance_share_capital_dividend_payment"
_ACCOUNT = "uvse_finance_account"
_WALLET = "uvse_finance_wallet"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_AUDIT = "uvse_audit_record"
_TERMS = "uvse_finance_share_capital_issuer_terms"
_APPROVAL_POLICY = "uvse_finance_approval_policy"
_FUND_SOURCE = "finance.share_capital.dividend_funding"
_PAYMENT_SOURCE = "finance.share_capital.dividend_payment"
_PAYABLE_PREFIX = "finance:capital:dividend:payable:"
_WITHHOLDING_PREFIX = "finance:capital:dividend:withholding:"


def _ref(
    name: str,
    table: str,
    *,
    target: str = "id",
    nullable: bool = False,
    unique: bool = False,
    primary: bool = False,
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.{target}", ondelete="RESTRICT"),
        nullable=nullable,
        unique=unique,
        primary_key=primary,
    )


def _minor(name: str) -> sa.Column[int]:
    return sa.Column(name, sa.BigInteger(), nullable=False)


def _posted_at() -> sa.Column[datetime]:
    return sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False)


def upgrade() -> None:
    op.create_table(
        _FUNDING,
        _ref("declaration_id", _DRAFT, primary=True),
        sa.Column("declaration_sha256", sa.String(64), nullable=False),
        _ref("source_wallet_id", _WALLET),
        _ref("source_ledger_id", _ACCOUNT),
        _ref("payable_ledger_id", _ACCOUNT, unique=True),
        _minor("gross_minor"),
        _minor("source_posted_minor"),
        _minor("source_held_minor"),
        _minor("reserve_floor_minor"),
        _ref("debit_policy_id", "uvse_finance_debit_limit_policy", nullable=True),
        _ref("approval_policy_id", _APPROVAL_POLICY),
        _ref("approved_by", "uvse_identity"),
        _ref("assignment_id", "uvse_admin_assignment"),
        _ref("session_id", "uvse_session"),
        _ref("journal_batch_id", _BATCH, unique=True),
        _ref("audit_id", _AUDIT, unique=True),
        _posted_at(),
        sa.CheckConstraint("declaration_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint(
            "gross_minor > 0 AND source_held_minor >= 0 AND reserve_floor_minor >= 0",
            name="funding_amounts",
        ),
        sa.CheckConstraint(
            "source_posted_minor >= source_held_minor "
            "AND source_posted_minor - source_held_minor >= gross_minor "
            "AND source_posted_minor - source_held_minor - gross_minor >= reserve_floor_minor",
            name="unencumbered",
        ),
        sa.CheckConstraint("source_ledger_id <> payable_ledger_id", name="distinct_ledgers"),
    )
    op.create_table(
        _PAYMENT,
        _ref("entitlement_id", _ENTITLEMENT, primary=True),
        _ref("declaration_id", _FUNDING, target="declaration_id"),
        _ref("payable_ledger_id", _ACCOUNT),
        _ref("destination_wallet_id", _WALLET),
        _ref("destination_ledger_id", _ACCOUNT),
        _ref("withholding_ledger_id", _ACCOUNT, nullable=True),
        _minor("gross_minor"),
        _minor("withholding_minor"),
        _minor("net_minor"),
        _ref("posted_by", "uvse_identity"),
        _ref("assignment_id", "uvse_admin_assignment"),
        _ref("session_id", "uvse_session"),
        _ref("journal_batch_id", _BATCH, unique=True),
        _ref("audit_id", _AUDIT, unique=True),
        _posted_at(),
        sa.CheckConstraint(
            "gross_minor > 0 AND withholding_minor >= 0 AND withholding_minor <= gross_minor "
            "AND net_minor = gross_minor - withholding_minor",
            name="payment_amounts",
        ),
        sa.CheckConstraint(
            "(withholding_minor = 0 AND withholding_ledger_id IS NULL) OR "
            "(withholding_minor > 0 AND withholding_ledger_id IS NOT NULL)",
            name="withholding_liability",
        ),
        sa.CheckConstraint(
            "payable_ledger_id <> destination_ledger_id AND "
            "(withholding_ledger_id IS NULL OR withholding_ledger_id NOT IN "
            "(payable_ledger_id, destination_ledger_id))",
            name="distinct_ledgers",
        ),
    )
    _install_funding_proof()
    _install_payment_proof()
    _install_custody_guards()


def _install_funding_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_dividend_staff(
            assignment_ref uuid, identity_ref uuid, session_ref uuid, foundation_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT uvse_share_capital_issuer_staff(
                assignment_ref, identity_ref, foundation_ref, 'foundation_admin', checked_at
            ) AND EXISTS (
                SELECT 1 FROM uvse_session login
                JOIN uvse_identity actor ON actor.id = login.user_id
                JOIN uvse_mfa_session_proof proof ON proof.session_id = login.id
                JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                LEFT JOIN uvse_refresh_family refresh ON refresh.session_id = login.id
                WHERE login.id = session_ref AND login.assignment_id = assignment_ref AND login.user_id = identity_ref
                  AND login.purpose = 'business' AND login.audience = 'admin' AND login.revoked_at IS NULL
                  AND login.created_at <= checked_at AND checked_at < login.expires_at
                  AND login.security_version = actor.security_version
                  AND proof.user_id = identity_ref AND proof.audience = 'admin' AND proof.method = 'totp'
                  AND proof.security_version = actor.security_version
                  AND proof.verified_at <= checked_at AND checked_at < proof.verified_at + interval '300 seconds'
                  AND factor.state = 'verified' AND factor.user_id = actor.id AND factor.revision = proof.factor_revision
                  AND (refresh.id IS NULL OR (refresh.revoked_at IS NULL AND refresh.created_at <= checked_at
                      AND checked_at < least(refresh.idle_expires_at, refresh.absolute_expires_at)
                      AND refresh.version = login.credential_generation))
            )
        $$;

        CREATE FUNCTION uvse_capital_dividend_funding_proven(declaration_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_FUNDING} funded
                JOIN {_DRAFT} draft ON draft.id = funded.declaration_id
                JOIN {_TERMS} terms ON terms.id = draft.issuer_terms_id
                JOIN {_WALLET} treasury ON treasury.id = funded.source_wallet_id
                JOIN {_ACCOUNT} source ON source.id = treasury.ledger_account_id
                JOIN {_ACCOUNT} payable ON payable.id = funded.payable_ledger_id
                JOIN {_APPROVAL_POLICY} policy ON policy.id = funded.approval_policy_id
                JOIN {_AUDIT} audit ON audit.id = funded.audit_id
                JOIN {_BATCH} journal ON journal.id = funded.journal_batch_id
                WHERE draft.id = declaration_ref AND draft.source_wallet_id = treasury.id
                  AND draft.declaration_sha256 = funded.declaration_sha256
                  AND draft.declaration_sha256 = uvse_capital_dividend_recorded_schedule(draft.id)
                  AND draft.gross_budget_minor = funded.gross_minor
                  AND draft.issuer_reserve_floor_minor = funded.reserve_floor_minor
                  AND audit.actor_id = funded.approved_by AND audit.actor_type = 'user' AND audit.outcome = 'success'
                  AND audit.action = 'finance.share_capital.dividend_funded'
                  AND audit.resource_type = 'share_capital_dividend_declaration'
                  AND audit.resource_id = draft.id AND audit.scope_id = terms.custody_branch_id
                  AND audit.details->>'terms_sha256' = 'sha256:' || draft.declaration_sha256
                  AND audit.details->>'debit_limit_policy_id' IS NOT DISTINCT FROM funded.debit_policy_id::text
                  AND audit.details->>'approval_policy_id' = policy.id::text
                  AND audit.details->>'approval_policy_version' = policy.version::text
                  AND treasury.ledger_account_id = funded.source_ledger_id
                  AND treasury.organization_id = terms.issuer_id AND treasury.identity_id IS NULL
                  AND treasury.purpose = 'general' AND treasury.currency = 'KES'
                  AND source.code = concat('wallet:organization:', terms.issuer_id, ':', 'general')
                  AND source.currency = 'KES' AND source.account_type = 'liability' AND source.normal_side = 'credit'
                  AND payable.code = '{_PAYABLE_PREFIX}' || draft.id::text
                  AND payable.currency = 'KES' AND payable.account_type = 'liability' AND payable.normal_side = 'credit'
                  AND NOT EXISTS (SELECT 1 FROM {_WALLET} linked WHERE linked.ledger_account_id = payable.id)
                  AND journal.posted_at = funded.posted_at AND funded.posted_at < draft.payment_expires_at
                  AND uvse_mgr_reversal_journal_pair(
                      journal.id, audit.id, '{_FUND_SOURCE}', draft.id, funded.source_ledger_id,
                      payable.id, funded.gross_minor
                  )
            )
        $$;

        CREATE FUNCTION uvse_capital_dividend_authority_at_close(
            draft_ref uuid, assignment_ref uuid, actor_ref uuid, session_ref uuid,
            approval_policy_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_DRAFT} draft
                JOIN {_TERMS} terms ON terms.id = draft.issuer_terms_id
                JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
                WHERE draft.id = draft_ref AND checked_at < draft.payment_expires_at
                  AND uvse_capital_dividend_custody_current(terms.id)
                  AND uvse_capital_dividend_staff(
                      assignment_ref, actor_ref, session_ref, branch.parent_id, checked_at
                  )
                  AND (approval_policy_ref IS NULL OR (
                      uvse_share_capital_issuer_staff(
                          draft.draft_assignment_id, draft.drafted_by, branch.id, 'branch_admin', checked_at
                      ) AND EXISTS (
                          SELECT 1 FROM (
                              SELECT id, approval_ttl_seconds FROM {_APPROVAL_POLICY}
                              WHERE policy_key = 'finance.organization.source_approval'
                                AND state = 'published' AND effective_at <= checked_at
                              ORDER BY version DESC LIMIT 1
                          ) policy
                          WHERE policy.id = approval_policy_ref
                            AND checked_at < draft.drafted_at + make_interval(secs => policy.approval_ttl_seconds)
                      )
                  ))
            )
        $$;
    """)


def _install_payment_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_dividend_payment_proven(entitlement_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_PAYMENT} paid
                JOIN {_ENTITLEMENT} due ON due.id = paid.entitlement_id
                JOIN {_FUNDING} funded ON funded.declaration_id = paid.declaration_id
                JOIN {_DRAFT} draft ON draft.id = funded.declaration_id
                JOIN {_TERMS} terms ON terms.id = draft.issuer_terms_id
                JOIN {_WALLET} wallet ON wallet.id = paid.destination_wallet_id
                JOIN {_ACCOUNT} destination ON destination.id = paid.destination_ledger_id
                LEFT JOIN {_ACCOUNT} tax ON tax.id = paid.withholding_ledger_id
                JOIN {_AUDIT} audit ON audit.id = paid.audit_id
                JOIN {_BATCH} journal ON journal.id = paid.journal_batch_id
                WHERE paid.entitlement_id = entitlement_ref AND due.declaration_id = paid.declaration_id
                  AND funded.payable_ledger_id = paid.payable_ledger_id
                  AND paid.gross_minor = due.gross_minor AND paid.withholding_minor = due.withholding_minor
                  AND wallet.ledger_account_id = paid.destination_ledger_id AND wallet.identity_id = due.member_id
                  AND wallet.organization_id IS NULL AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                  AND destination.code = concat('wallet:identity:', due.member_id, ':', 'personal')
                  AND destination.currency = 'KES' AND destination.account_type = 'liability'
                  AND destination.normal_side = 'credit'
                  AND (paid.withholding_minor = 0 OR (
                      tax.code = '{_WITHHOLDING_PREFIX}' || terms.issuer_id::text
                      AND tax.currency = 'KES' AND tax.account_type = 'liability' AND tax.normal_side = 'credit'
                      AND NOT EXISTS (SELECT 1 FROM {_WALLET} linked WHERE linked.ledger_account_id = tax.id)
                  ))
                  AND audit.actor_id = paid.posted_by AND audit.actor_type = 'user' AND audit.outcome = 'success'
                  AND audit.action = 'finance.share_capital.dividend_paid'
                  AND audit.resource_type = 'share_capital_dividend_payment'
                  AND audit.resource_id = entitlement_ref AND audit.scope_id = terms.custody_branch_id
                  AND audit.details->>'terms_sha256' = 'sha256:' || draft.declaration_sha256
                  AND journal.source_type = '{_PAYMENT_SOURCE}' AND journal.source_id = entitlement_ref
                  AND journal.state = 'posted' AND journal.audit_record_id = audit.id AND journal.posted_at = paid.posted_at
                  AND paid.posted_at >= funded.posted_at AND paid.posted_at < draft.payment_expires_at
                  AND uvse_capital_dividend_funding_proven(funded.declaration_id)
                  AND (
                      SELECT count(*) FROM {_ENTRY} line WHERE line.journal_batch_id = journal.id
                  ) = 1 + (paid.net_minor > 0)::integer + (paid.withholding_minor > 0)::integer
                  AND EXISTS (
                      SELECT 1 FROM {_ENTRY} line WHERE line.journal_batch_id = journal.id
                        AND (line.account_id,line.direction,line.amount_minor,line.currency)
                            = (paid.payable_ledger_id,'debit',paid.gross_minor,'KES')
                  )
                  AND (paid.net_minor = 0 OR EXISTS (
                      SELECT 1 FROM {_ENTRY} line WHERE line.journal_batch_id = journal.id
                        AND (line.account_id,line.direction,line.amount_minor,line.currency)
                            = (paid.destination_ledger_id,'credit',paid.net_minor,'KES')
                  ))
                  AND (paid.withholding_minor = 0 OR EXISTS (
                      SELECT 1 FROM {_ENTRY} line WHERE line.journal_batch_id = journal.id
                        AND (line.account_id,line.direction,line.amount_minor,line.currency)
                            = (paid.withholding_ledger_id,'credit',paid.withholding_minor,'KES')
                  ))
            )
        $$;
    """)


def _install_custody_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_dividend_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE draft {_DRAFT}%ROWTYPE; terms {_TERMS}%ROWTYPE; foundation_ref uuid;
            organization_policy {_APPROVAL_POLICY}%ROWTYPE;
            existing_gross numeric; surplus_ceiling bigint;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Dividend settlement receipts are immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Dividend settlement requires a current database snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_dividend_settlement_proof';
            END IF;
            SELECT * INTO draft FROM {_DRAFT} WHERE id = NEW.declaration_id;
            SELECT * INTO terms FROM {_TERMS} WHERE id = draft.issuer_terms_id;
            SELECT branch.parent_id INTO foundation_ref FROM uvse_organization branch
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            WHERE branch.id = terms.custody_branch_id AND branch.state = 'active' AND foundation.state = 'active'
            FOR UPDATE OF branch;
            IF foundation_ref IS NULL OR NOT uvse_capital_dividend_custody_current(terms.id)
                OR NEW.posted_at < greatest(transaction_timestamp(), draft.drafted_at)
                OR NEW.posted_at > clock_timestamp() OR NEW.posted_at >= draft.payment_expires_at
            THEN
                RAISE EXCEPTION 'Dividend settlement scope or clock is unavailable' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_dividend_settlement_proof';
            END IF;
            IF TG_TABLE_NAME = '{_FUNDING}' THEN
                PERFORM pg_advisory_xact_lock_shared(438170112);
                PERFORM pg_advisory_xact_lock(hashtextextended('uvse:capital:dividend:issuer:' || terms.issuer_id::text, 0));
                SELECT * INTO organization_policy FROM {_APPROVAL_POLICY}
                WHERE policy_key = 'finance.organization.source_approval'
                  AND state = 'published' AND effective_at <= NEW.posted_at
                ORDER BY version DESC LIMIT 1;
                SELECT coalesce(sum(previous.gross_minor), 0),
                       least(draft.distributable_surplus_minor, min(previous_draft.distributable_surplus_minor))
                INTO existing_gross, surplus_ceiling
                FROM {_FUNDING} previous
                JOIN {_DRAFT} previous_draft ON previous_draft.id = previous.declaration_id
                JOIN {_TERMS} previous_terms ON previous_terms.id = previous_draft.issuer_terms_id
                WHERE previous_terms.issuer_id = terms.issuer_id AND (
                    previous_draft.accounts_evidence_id = draft.accounts_evidence_id
                    OR previous_draft.accounts_sha256 = draft.accounts_sha256
                    OR daterange(previous_draft.period_starts_on, previous_draft.period_ends_on, '[]')
                        && daterange(draft.period_starts_on, draft.period_ends_on, '[]')
                );
                IF NOT uvse_capital_dividend_staff(
                    NEW.assignment_id, NEW.approved_by, NEW.session_id, foundation_ref, NEW.posted_at
                )
                    OR NOT uvse_share_capital_issuer_staff(
                        draft.draft_assignment_id, draft.drafted_by, terms.custody_branch_id, 'branch_admin', NEW.posted_at
                    )
                    OR NOT uvse_capital_dividend_ownership_proven(draft.id)
                    OR NOT uvse_capital_dividend_single_custody(terms.id, draft.record_at)
                    OR organization_policy.id IS DISTINCT FROM NEW.approval_policy_id
                    OR NEW.posted_at >= draft.drafted_at + make_interval(secs => organization_policy.approval_ttl_seconds)
                    OR EXISTS (
                        SELECT 1 FROM uvse_finance_approval_tier tier
                        WHERE tier.policy_id = organization_policy.id AND tier.minimum_amount_minor <= NEW.gross_minor
                          AND tier.additional_approvals > 0
                    )
                    OR existing_gross + NEW.gross_minor > surplus_ceiling
                    OR uvse_finance_group_same_person(NEW.approved_by, draft.drafted_by)
                    OR EXISTS (
                        SELECT 1 FROM {_ENTITLEMENT} holder WHERE holder.declaration_id = draft.id
                          AND (uvse_finance_group_same_person(NEW.approved_by, holder.member_id)
                               OR uvse_finance_group_same_person(draft.drafted_by, holder.member_id))
                    )
                    OR EXISTS (
                        SELECT 1 FROM {_FUNDING} other_funding
                        JOIN {_DRAFT} other_draft ON other_draft.id = other_funding.declaration_id
                        JOIN {_TERMS} other_terms ON other_terms.id = other_draft.issuer_terms_id
                        WHERE other_terms.issuer_id = terms.issuer_id
                          AND other_terms.class_code = terms.class_code
                          AND daterange(other_draft.period_starts_on, other_draft.period_ends_on, '[]')
                              && daterange(draft.period_starts_on, draft.period_ends_on, '[]')
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_wallet_balance position
                        JOIN {_WALLET} treasury ON treasury.id = position.wallet_id
                        WHERE position.wallet_id = NEW.source_wallet_id AND treasury.state = 'active'
                          AND uvse_capital_redemption_wallet_proven(treasury.id)
                          AND position.posted_minor = NEW.source_posted_minor - NEW.gross_minor
                          AND position.held_minor = NEW.source_held_minor
                    )
                THEN
                    RAISE EXCEPTION 'Unproved dividend funding authority or liquid reserve'
                        USING ERRCODE = '23514', CONSTRAINT = 'capital_dividend_settlement_proof';
                END IF;
            ELSE
                IF NOT uvse_capital_dividend_staff(
                    NEW.assignment_id, NEW.posted_by, NEW.session_id, foundation_ref, NEW.posted_at
                ) OR NOT EXISTS (
                    SELECT 1 FROM {_ENTITLEMENT} due JOIN {_WALLET} wallet ON wallet.id = NEW.destination_wallet_id
                    WHERE due.id = NEW.entitlement_id AND due.declaration_id = draft.id AND wallet.state = 'active'
                      AND uvse_capital_redemption_wallet_proven(wallet.id)
                      AND NOT uvse_finance_group_same_person(NEW.posted_by, due.member_id)
                )
                THEN
                    RAISE EXCEPTION 'Dividend payment authority or destination is unavailable'
                        USING ERRCODE = '23514', CONSTRAINT = 'capital_dividend_settlement_proof';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_capital_dividend_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE journal {_BATCH}%ROWTYPE; batch_ref uuid;
        BEGIN
            IF TG_TABLE_NAME = '{_FUNDING}' THEN
                IF NOT uvse_capital_dividend_funding_proven(NEW.declaration_id)
                  OR NOT uvse_capital_dividend_authority_at_close(
                      NEW.declaration_id, NEW.assignment_id, NEW.approved_by, NEW.session_id,
                      NEW.approval_policy_id, clock_timestamp()
                  ) THEN
                    RAISE EXCEPTION 'Dividend funding proof does not reconcile' USING ERRCODE = '23514',
                        CONSTRAINT = 'capital_dividend_funding_proof';
                END IF;
                RETURN NEW;
            ELSIF TG_TABLE_NAME = '{_PAYMENT}' THEN
                IF NOT uvse_capital_dividend_payment_proven(NEW.entitlement_id)
                  OR NOT uvse_capital_dividend_authority_at_close(
                      NEW.declaration_id, NEW.assignment_id, NEW.posted_by, NEW.session_id,
                      NULL, clock_timestamp()
                  ) THEN
                    RAISE EXCEPTION 'Dividend payment proof does not reconcile' USING ERRCODE = '23514',
                        CONSTRAINT = 'capital_dividend_payment_proof';
                END IF;
                RETURN NEW;
            ELSIF TG_TABLE_NAME = '{_BATCH}' THEN
                batch_ref := NEW.id;
            ELSE
                batch_ref := NEW.journal_batch_id;
            END IF;
            SELECT * INTO journal FROM {_BATCH} WHERE id = batch_ref;
            IF journal.state = 'posted' AND (
                journal.source_type IN ('{_FUND_SOURCE}', '{_PAYMENT_SOURCE}')
                OR EXISTS (
                    SELECT 1 FROM {_ENTRY} line JOIN {_ACCOUNT} account ON account.id = line.account_id
                    WHERE line.journal_batch_id = journal.id AND (
                        account.code LIKE '{_PAYABLE_PREFIX}%' OR account.code LIKE '{_WITHHOLDING_PREFIX}%'
                    )
                )
            ) AND NOT (
                (journal.source_type = '{_FUND_SOURCE}' AND EXISTS (
                    SELECT 1 FROM {_FUNDING} funded WHERE funded.journal_batch_id = journal.id
                      AND uvse_capital_dividend_funding_proven(funded.declaration_id)
                )) OR (
                    journal.source_type = '{_PAYMENT_SOURCE}' AND EXISTS (
                        SELECT 1 FROM {_PAYMENT} paid WHERE paid.journal_batch_id = journal.id
                          AND uvse_capital_dividend_payment_proven(paid.entitlement_id)
                    )
                )
            ) THEN
                RAISE EXCEPTION 'Dividend custody journal requires an exact governed receipt'
                    USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER capital_dividend_funding_guard BEFORE INSERT OR UPDATE OR DELETE ON {_FUNDING}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_settlement();
        CREATE TRIGGER capital_dividend_funding_retain BEFORE TRUNCATE ON {_FUNDING}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_dividend_settlement();
        CREATE TRIGGER capital_dividend_payment_guard BEFORE INSERT OR UPDATE OR DELETE ON {_PAYMENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_settlement();
        CREATE TRIGGER capital_dividend_payment_retain BEFORE TRUNCATE ON {_PAYMENT}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_dividend_settlement();
        CREATE CONSTRAINT TRIGGER capital_dividend_funding_proof AFTER INSERT ON {_FUNDING}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_journal();
        CREATE CONSTRAINT TRIGGER capital_dividend_payment_proof AFTER INSERT ON {_PAYMENT}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_journal();
        CREATE CONSTRAINT TRIGGER capital_dividend_batch_proof AFTER INSERT OR UPDATE ON {_BATCH}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type IN ('{_FUND_SOURCE}', '{_PAYMENT_SOURCE}'))
            EXECUTE FUNCTION uvse_guard_capital_dividend_journal();
        CREATE CONSTRAINT TRIGGER capital_dividend_entry_proof AFTER INSERT ON {_ENTRY}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_dividend_journal();
    """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_FUNDING}, {_PAYMENT} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_FUNDING}) THEN
                RAISE EXCEPTION 'Retain funded dividend history before downgrade';
            END IF;
        END $$;
        DROP TRIGGER capital_dividend_entry_proof ON {_ENTRY};
        DROP TRIGGER capital_dividend_batch_proof ON {_BATCH};
        DROP TRIGGER capital_dividend_payment_proof ON {_PAYMENT};
        DROP TRIGGER capital_dividend_funding_proof ON {_FUNDING};
        DROP TRIGGER capital_dividend_payment_retain ON {_PAYMENT};
        DROP TRIGGER capital_dividend_payment_guard ON {_PAYMENT};
        DROP TRIGGER capital_dividend_funding_retain ON {_FUNDING};
        DROP TRIGGER capital_dividend_funding_guard ON {_FUNDING};
        DROP FUNCTION uvse_guard_capital_dividend_journal();
        DROP FUNCTION uvse_guard_capital_dividend_settlement();
        DROP FUNCTION uvse_capital_dividend_payment_proven(uuid);
        DROP FUNCTION uvse_capital_dividend_funding_proven(uuid);
        DROP FUNCTION uvse_capital_dividend_authority_at_close(uuid, uuid, uuid, uuid, uuid, timestamptz);
        DROP FUNCTION uvse_capital_dividend_staff(uuid, uuid, uuid, uuid, timestamptz);
    """)
    op.drop_table(_PAYMENT)
    op.drop_table(_FUNDING)
