"""Bind explicit Grow savings terms to sandbox custody and one exact funding result."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0130_grow_savings_funding"
down_revision: str | None = "0129_collective_installment_post"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VERSION = "uvse_finance_grow_program_version"
_PROPOSAL = "uvse_finance_grow_program_proposal"
_CUSTODY = "uvse_finance_grow_savings_custody"
_FUNDING = "uvse_finance_grow_savings_funding"
_SOURCE = "finance.grow.program_savings_funded"

_LEGACY_TERMS = r"""
CASE
    WHEN recurring_contribution IS NULL THEN true
    WHEN jsonb_typeof(recurring_contribution) = 'object'
         AND recurring_contribution ?& ARRAY['amount_minor','frequency','first_due_at','installments']
         AND recurring_contribution - ARRAY['amount_minor','frequency','first_due_at','installments'] = '{}'::jsonb
         AND jsonb_typeof(recurring_contribution -> 'amount_minor') = 'string'
         AND recurring_contribution ->> 'amount_minor' ~ '^[1-9][0-9]{0,18}$'
         AND jsonb_typeof(recurring_contribution -> 'installments') = 'number'
         AND recurring_contribution ->> 'installments' ~ '^[1-9][0-9]{0,9}$'
         AND recurring_contribution ->> 'frequency' IN ('weekly','monthly')
         AND jsonb_typeof(recurring_contribution -> 'first_due_at') = 'string'
         AND recurring_contribution ->> 'first_due_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?\+00:00$'
    THEN
         (recurring_contribution ->> 'installments')::numeric <= 2147483647
         AND (recurring_contribution ->> 'amount_minor')::numeric *
             (recurring_contribution ->> 'installments')::numeric <= 9223372036854775807
         AND (recurring_contribution ->> 'first_due_at')::timestamptz >= enrollment_opens_at
    ELSE false
END
"""

_SAVINGS_TERMS = r"""
CASE
    WHEN recurring_contribution IS NULL THEN true
    WHEN jsonb_typeof(recurring_contribution) = 'object'
         AND recurring_contribution ?& ARRAY['amount_minor','frequency','first_due_at','installments']
         AND recurring_contribution - ARRAY[
             'amount_minor','frequency','first_due_at','installments',
             'purpose','collection_window_seconds','savings_limit_minor'
         ] = '{}'::jsonb
         AND jsonb_typeof(recurring_contribution -> 'amount_minor') = 'string'
         AND recurring_contribution ->> 'amount_minor' ~ '^[1-9][0-9]{0,18}$'
         AND jsonb_typeof(recurring_contribution -> 'installments') = 'number'
         AND recurring_contribution ->> 'installments' ~ '^[1-9][0-9]{0,9}$'
         AND recurring_contribution ->> 'frequency' IN ('weekly','monthly')
         AND jsonb_typeof(recurring_contribution -> 'first_due_at') = 'string'
         AND recurring_contribution ->> 'first_due_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?\+00:00$'
    THEN
         (recurring_contribution ->> 'installments')::numeric <= 2147483647
         AND (recurring_contribution ->> 'amount_minor')::numeric *
             (recurring_contribution ->> 'installments')::numeric <= 9223372036854775807
         AND (recurring_contribution ->> 'first_due_at')::timestamptz >= enrollment_opens_at
         AND CASE
             WHEN NOT recurring_contribution ?| ARRAY['purpose','collection_window_seconds','savings_limit_minor']
             THEN true
             WHEN recurring_contribution ?& ARRAY['purpose','collection_window_seconds','savings_limit_minor']
                  AND recurring_contribution ->> 'purpose' = 'program_savings'
                  AND jsonb_typeof(recurring_contribution -> 'collection_window_seconds') = 'number'
                  AND recurring_contribution ->> 'collection_window_seconds' ~ '^[1-9][0-9]{0,6}$'
                  AND jsonb_typeof(recurring_contribution -> 'savings_limit_minor') = 'string'
                  AND recurring_contribution ->> 'savings_limit_minor' ~ '^[1-9][0-9]{0,18}$'
             THEN (recurring_contribution ->> 'collection_window_seconds')::integer <=
                      CASE WHEN recurring_contribution ->> 'frequency' = 'weekly' THEN 604800 ELSE 2419200 END
                  AND (recurring_contribution ->> 'savings_limit_minor')::numeric BETWEEN
                      (recurring_contribution ->> 'amount_minor')::numeric *
                      (recurring_contribution ->> 'installments')::numeric AND 9223372036854775807
             ELSE false
         END
    ELSE false
END
"""


def _replace_terms_constraints(definition: str) -> None:
    for table in (_VERSION, _PROPOSAL):
        name = op.f(f"ck_{table}_recurring_terms")
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, definition)


def _acceptance_guard(expression: str) -> None:
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_guard_grow_program_acceptance_digest() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            published_terms text;
            contribution jsonb;
            expected text;
        BEGIN
            SELECT terms, recurring_contribution INTO published_terms, contribution
            FROM uvse_finance_grow_program_version
            WHERE id = NEW.version_id AND program_id = NEW.program_id AND state = 'published';
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Grow program acceptance requires published terms' USING ERRCODE = '23514';
            END IF;
            expected := {expression};
            IF NEW.terms_sha256 IS DISTINCT FROM expected THEN
                RAISE EXCEPTION 'Grow program acceptance digest does not match published terms' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)


def _legacy_digest(plan: str, terms: str) -> str:
    return f"""CASE WHEN {plan} IS NULL THEN encode(sha256(convert_to({terms}, 'UTF8')), 'hex')
        ELSE encode(sha256(convert_to('uvse.grow.program-terms.v2', 'UTF8') || decode('00', 'hex') ||
             convert_to({plan} ->> 'amount_minor', 'UTF8') || decode('00', 'hex') ||
             convert_to({plan} ->> 'frequency', 'UTF8') || decode('00', 'hex') ||
             convert_to({plan} ->> 'first_due_at', 'UTF8') || decode('00', 'hex') ||
             convert_to({plan} ->> 'installments', 'UTF8') || decode('00', 'hex') ||
             convert_to({terms}, 'UTF8')), 'hex') END"""


def upgrade() -> None:
    _replace_terms_constraints(_SAVINGS_TERMS)
    op.execute(f"""
        CREATE FUNCTION uvse_grow_savings_terms_digest(plan jsonb, disclosed text) RETURNS text
        LANGUAGE sql IMMUTABLE AS $$
            SELECT CASE WHEN plan ->> 'purpose' = 'program_savings' THEN encode(sha256(
                convert_to('uvse.grow.program-terms.v3', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'amount_minor', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'frequency', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'first_due_at', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'installments', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'purpose', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'collection_window_seconds', 'UTF8') || decode('00', 'hex') ||
                convert_to(plan ->> 'savings_limit_minor', 'UTF8') || decode('00', 'hex') ||
                convert_to(disclosed, 'UTF8')
            ), 'hex') ELSE {_legacy_digest("plan", "disclosed")} END
        $$
    """)
    _acceptance_guard("uvse_grow_savings_terms_digest(contribution, published_terms)")
    op.create_table(
        _CUSTODY,
        sa.Column("program_id", sa.Uuid(), primary_key=True),
        sa.Column("ledger_account_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_grow_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["ledger_account_id"], ["uvse_finance_account.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
    )
    op.create_table(
        _FUNDING,
        sa.Column("obligation_id", sa.Uuid(), primary_key=True),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("debit_limit_policy_id", sa.Uuid()),
        sa.Column("journal_batch_id", sa.Uuid(), unique=True),
        sa.Column("audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.ForeignKeyConstraint(
            ["obligation_id"], ["uvse_finance_grow_contribution_obligation.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_grow_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["debit_limit_policy_id"], ["uvse_finance_debit_limit_policy.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("(outcome = 'posted') = (journal_batch_id IS NOT NULL)", name="journal"),
        sa.CheckConstraint(
            "outcome IN ('posted','insufficient_funds','debit_limit','authorization_ended',"
            "'window_closed','custody_unavailable','source_unavailable','savings_limit','eligibility_changed')",
            name="outcome",
        ),
    )
    _install_guards()


def _install_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_grow_savings_custody() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow savings custody is immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM id FROM uvse_finance_grow_program WHERE id = NEW.program_id FOR UPDATE;
            PERFORM id FROM uvse_finance_account WHERE id = NEW.ledger_account_id FOR UPDATE;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_account account JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                JOIN LATERAL (
                    SELECT recurring_contribution FROM {_VERSION} v
                    WHERE v.program_id = NEW.program_id AND v.state = 'published' ORDER BY v.version DESC LIMIT 1
                ) terms ON true
                WHERE account.id = NEW.ledger_account_id AND account.state = 'active' AND account.currency = 'KES'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND account.code = concat('finance:grow:', NEW.program_id, ':', 'savings')
                  AND terms.recurring_contribution ->> 'purpose' = 'program_savings'
                  AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                  AND audit.action = 'finance.grow.program_savings_custody_provisioned'
                  AND audit.resource_type = 'finance_grow_savings_custody'
                  AND audit.resource_id = NEW.program_id AND audit.scope_id = NEW.program_id
                  AND NOT EXISTS (SELECT 1 FROM uvse_finance_wallet wallet WHERE wallet.ledger_account_id = account.id)
                  AND NOT EXISTS (SELECT 1 FROM uvse_finance_journal_entry entry WHERE entry.account_id = account.id)
            ) THEN
                RAISE EXCEPTION 'Grow savings custody requires a dedicated empty liability account and approved savings terms'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION uvse_guard_grow_savings_wallet_binding() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_account WHERE id = NEW.ledger_account_id
                       AND code LIKE concat('finance:grow:%', chr(58), 'savings'))
               OR EXISTS (SELECT 1 FROM {_CUSTODY} WHERE ledger_account_id = NEW.ledger_account_id)
            THEN
                RAISE EXCEPTION 'Grow savings custody cannot become a wallet' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION uvse_guard_grow_savings_due_window() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            window_seconds integer;
        BEGIN
            SELECT (version.recurring_contribution ->> 'collection_window_seconds')::integer INTO window_seconds
            FROM uvse_finance_grow_contribution_mandate mandate
            JOIN {_VERSION} version ON version.id = mandate.version_id AND version.program_id = mandate.program_id
            WHERE mandate.id = NEW.mandate_id AND version.recurring_contribution ->> 'purpose' = 'program_savings';
            IF FOUND AND (window_seconds IS NULL
                          OR clock_timestamp() >= NEW.due_at + make_interval(secs => window_seconds))
            THEN
                RAISE EXCEPTION 'Grow savings installment must be recorded in its authorized collection window'
                    USING ERRCODE = '23514', CONSTRAINT = 'grow_savings_due_window';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION uvse_guard_grow_savings_funding() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            grant_ref uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow savings funding decisions are immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM id FROM uvse_finance_grow_program WHERE id = NEW.program_id FOR UPDATE;
            IF NEW.outcome = 'posted' THEN
                -- Fence any concurrent repeatable-read snapshot of the shared savings budget.
                UPDATE uvse_finance_grow_program SET created_at = created_at WHERE id = NEW.program_id;
            END IF;
            SELECT obligation.mandate_id INTO grant_ref FROM uvse_finance_grow_contribution_obligation obligation
            WHERE obligation.id = NEW.obligation_id;
            PERFORM id FROM uvse_finance_grow_contribution_mandate WHERE id = grant_ref FOR UPDATE;
            PERFORM id FROM uvse_finance_grow_contribution_obligation WHERE id = NEW.obligation_id FOR UPDATE;
            IF NEW.decided_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_contribution_obligation obligation
                JOIN uvse_finance_grow_contribution_mandate mandate ON mandate.id = obligation.mandate_id
                JOIN {_VERSION} version ON version.id = mandate.version_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                WHERE obligation.id = NEW.obligation_id AND obligation.amount_minor = NEW.amount_minor
                  AND obligation.recorded_at <= NEW.decided_at AND mandate.program_id = NEW.program_id
                  AND mandate.wallet_id = NEW.wallet_id AND version.program_id = NEW.program_id
                  AND version.recurring_contribution ->> 'purpose' = 'program_savings'
                  AND audit.actor_type = 'system' AND audit.actor_id IS NULL
                  AND audit.outcome = CASE WHEN NEW.outcome = 'posted' THEN 'success' ELSE 'failure' END
                  AND audit.action = 'finance.grow.program_savings_funding_decided'
                  AND audit.resource_type = 'finance_grow_contribution_obligation'
                  AND audit.resource_id = NEW.obligation_id AND audit.scope_id = NEW.program_id
                  AND audit.details = jsonb_strip_nulls(jsonb_build_object('amount_minor', NEW.amount_minor,
                      'source_wallet_id', NEW.wallet_id, 'reason_code', NEW.outcome,
                      'debit_limit_policy_id', NEW.debit_limit_policy_id))
            ) THEN
                RAISE EXCEPTION 'Grow savings decision requires exact installment and audit evidence' USING ERRCODE = '23514';
            END IF;
            IF NEW.outcome = 'posted' AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_contribution_obligation obligation
                JOIN uvse_finance_grow_contribution_mandate mandate ON mandate.id = obligation.mandate_id
                JOIN uvse_finance_grow_program_enrollment enrollment ON enrollment.id = mandate.enrollment_id
                JOIN uvse_finance_grow_program_terms_acceptance acceptance ON acceptance.id = mandate.acceptance_id
                JOIN {_VERSION} version ON version.id = mandate.version_id
                JOIN {_CUSTODY} custody ON custody.program_id = mandate.program_id
                JOIN uvse_finance_account account ON account.id = custody.ledger_account_id
                JOIN uvse_finance_wallet wallet ON wallet.id = NEW.wallet_id
                JOIN uvse_finance_account source ON source.id = wallet.ledger_account_id
                JOIN uvse_identity owner ON owner.id = mandate.identity_id
                JOIN uvse_membership membership ON membership.id = mandate.membership_id AND membership.user_id = owner.id
                JOIN uvse_wallet_pin pin ON pin.user_id = owner.id
                JOIN uvse_finance_journal_batch batch ON batch.id = NEW.journal_batch_id
                WHERE obligation.id = NEW.obligation_id AND version.state = 'published'
                  AND enrollment.state = 'enrolled' AND enrollment.id = acceptance.enrollment_id
                  AND acceptance.version_id = version.id AND acceptance.terms_sha256 = mandate.terms_sha256
                  AND mandate.terms_sha256 = uvse_grow_savings_terms_digest(version.recurring_contribution, version.terms)
                  AND mandate.revoked_at IS NULL AND acceptance.accepted_at <= mandate.authorized_at
                  AND mandate.authorized_at <= obligation.due_at AND obligation.due_at <= NEW.decided_at
                  AND clock_timestamp() < obligation.due_at + make_interval(
                      secs => (version.recurring_contribution ->> 'collection_window_seconds')::integer
                  )
                  AND NOT EXISTS (SELECT 1 FROM {_VERSION} newer WHERE newer.program_id = mandate.program_id
                                  AND newer.state = 'published' AND newer.version > version.version)
                  AND wallet.identity_id = owner.id AND wallet.organization_id IS NULL
                  AND wallet.purpose = 'personal' AND wallet.currency = 'KES' AND wallet.state = 'active'
                  AND source.code = concat('wallet:identity:', owner.id, ':', 'personal')
                  AND source.state = 'active' AND source.currency = 'KES'
                  AND source.account_type = 'liability' AND source.normal_side = 'credit'
                  AND owner.status = 'active' AND owner.security_version = mandate.security_version
                  AND membership.state = 'active' AND membership.starts_at <= clock_timestamp()
                  AND (membership.expires_at IS NULL OR membership.expires_at > clock_timestamp())
                  AND pin.revision = mandate.pin_revision
                  AND account.state = 'active' AND account.currency = 'KES'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND account.code = concat('finance:grow:', custody.program_id, ':', 'savings')
                  AND NOT EXISTS (SELECT 1 FROM uvse_finance_wallet receiver WHERE receiver.ledger_account_id = account.id)
                  AND batch.source_type = '{_SOURCE}' AND batch.source_id = obligation.id AND batch.state = 'posted'
                  AND batch.audit_record_id = NEW.audit_id AND batch.posted_at = NEW.decided_at
                  AND (SELECT count(*) FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch.id) = 2
                  AND EXISTS (SELECT 1 FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch.id
                              AND line.account_id = wallet.ledger_account_id AND line.direction = 'debit'
                              AND line.currency = 'KES' AND line.amount_minor = NEW.amount_minor)
                  AND EXISTS (SELECT 1 FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch.id
                              AND line.account_id = account.id AND line.direction = 'credit'
                              AND line.currency = 'KES' AND line.amount_minor = NEW.amount_minor)
                  AND (SELECT sum(line.amount_minor) FROM uvse_finance_journal_entry line WHERE line.account_id = account.id)
                      <= (version.recurring_contribution ->> 'savings_limit_minor')::numeric
            ) THEN
                RAISE EXCEPTION 'Grow savings posting requires current consent and exact dedicated journal legs'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE FUNCTION uvse_grow_savings_require_funding() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM {_FUNDING} funding WHERE funding.journal_batch_id = NEW.id
                           AND funding.obligation_id = NEW.source_id AND funding.outcome = 'posted') THEN
                RAISE EXCEPTION 'Grow savings journals require the exact immutable funding decision' USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;
        CREATE FUNCTION uvse_grow_savings_guard_custody_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (EXISTS (SELECT 1 FROM {_CUSTODY} WHERE ledger_account_id = NEW.account_id)
                OR EXISTS (SELECT 1 FROM uvse_finance_account WHERE id = NEW.account_id
                           AND code LIKE concat('finance:grow:%', chr(58), 'savings')))
               AND NOT EXISTS (SELECT 1 FROM uvse_finance_journal_batch batch
                               JOIN {_CUSTODY} custody ON custody.ledger_account_id = NEW.account_id
                               WHERE batch.id = NEW.journal_batch_id AND batch.source_type = '{_SOURCE}'
                                 AND NEW.direction = 'credit')
            THEN
                RAISE EXCEPTION 'Grow savings custody requires its designated funding journal' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER uvse_grow_savings_require_funding AFTER INSERT ON uvse_finance_journal_batch
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}')
        EXECUTE FUNCTION uvse_grow_savings_require_funding();
        CREATE TRIGGER uvse_grow_savings_guard_custody_journal BEFORE INSERT ON uvse_finance_journal_entry
        FOR EACH ROW EXECUTE FUNCTION uvse_grow_savings_guard_custody_journal();
        CREATE TRIGGER uvse_grow_savings_wallet_binding BEFORE INSERT OR UPDATE OF ledger_account_id
        ON uvse_finance_wallet FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_savings_wallet_binding();
        CREATE TRIGGER uvse_grow_savings_due_window BEFORE INSERT ON uvse_finance_grow_contribution_obligation
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_savings_due_window();
    """)
    for table, function in (
        (_CUSTODY, "uvse_guard_grow_savings_custody"),
        (_FUNDING, "uvse_guard_grow_savings_funding"),
    ):
        op.execute(
            f"CREATE TRIGGER guard_grow_savings BEFORE INSERT OR UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function}()"
        )
        op.execute(
            f"CREATE TRIGGER retain_grow_savings BEFORE TRUNCATE ON {table} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION {function}()"
        )


def downgrade() -> None:
    op.execute(
        f"LOCK TABLE {_VERSION}, {_PROPOSAL}, {_CUSTODY}, {_FUNDING} IN ACCESS EXCLUSIVE MODE"
    )
    if op.get_bind().scalar(
        sa.text(f"""
        SELECT EXISTS (SELECT 1 FROM {_VERSION} WHERE recurring_contribution ? 'purpose')
            OR EXISTS (SELECT 1 FROM {_PROPOSAL} WHERE recurring_contribution ? 'purpose')
            OR EXISTS (SELECT 1 FROM {_CUSTODY}) OR EXISTS (SELECT 1 FROM {_FUNDING})
    """)
    ):
        raise RuntimeError("Grow program savings terms and funding evidence must be retained")
    op.execute("DROP TRIGGER uvse_grow_savings_guard_custody_journal ON uvse_finance_journal_entry")
    op.execute("DROP TRIGGER uvse_grow_savings_require_funding ON uvse_finance_journal_batch")
    op.execute("DROP TRIGGER uvse_grow_savings_wallet_binding ON uvse_finance_wallet")
    op.execute(
        "DROP TRIGGER uvse_grow_savings_due_window ON uvse_finance_grow_contribution_obligation"
    )
    op.drop_table(_FUNDING)
    op.drop_table(_CUSTODY)
    for function in (
        "uvse_grow_savings_guard_custody_journal",
        "uvse_grow_savings_require_funding",
        "uvse_guard_grow_savings_wallet_binding",
        "uvse_guard_grow_savings_due_window",
        "uvse_guard_grow_savings_funding",
        "uvse_guard_grow_savings_custody",
    ):
        op.execute(f"DROP FUNCTION {function}()")
    _acceptance_guard(_legacy_digest("contribution", "published_terms"))
    op.execute("DROP FUNCTION uvse_grow_savings_terms_digest(jsonb, text)")
    _replace_terms_constraints(_LEGACY_TERMS)
