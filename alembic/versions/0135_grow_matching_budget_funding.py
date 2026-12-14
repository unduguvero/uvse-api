"""Reserve and fund a versioned Grow matching budget from its exact sponsor wallet."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0135_grow_matching_budget_fund"
down_revision: str | None = "0134_org_savings_member_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_BUDGET = "uvse_finance_grow_matching_budget"
_INTENT = "uvse_finance_grow_matching_budget_intent"
_DECISION = "uvse_finance_grow_matching_budget_decision"
_POST = "uvse_finance_grow_matching_budget_posting"
_TABLES = (_BUDGET, _INTENT, _DECISION, _POST)
_HOLD = "uvse_finance_hold"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_ACCOUNT = "uvse_finance_account"
_WALLET = "uvse_finance_wallet"
_HOLD_SOURCE = "finance.grow.matching.budget_funding"
_JOURNAL_SOURCE = "finance.grow.matching.budget_funded"
_CHART_PREFIX = "finance:grow:matching:budget:"


def _ref(name: str, table: str, *, unique: bool = False, primary: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=False,
        unique=unique,
        primary_key=primary,
    )


def upgrade() -> None:
    op.create_table(
        _BUDGET,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("sponsor_id", sa.Uuid(), nullable=False),
        sa.Column("sponsor_kind", sa.String(16), nullable=False),
        _ref("ledger_account_id", _ACCOUNT, unique=True),
        sa.Column("ceiling_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("opened_by", "uvse_identity"),
        _ref("opened_assignment_id", "uvse_admin_assignment"),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.ForeignKeyConstraint(
            ["program_id", "sponsor_id", "sponsor_kind"],
            [
                "uvse_finance_grow_program.id",
                "uvse_finance_grow_program.publisher_organization_id",
                "uvse_finance_grow_program.publisher_organization_kind",
            ],
            name="fk_grow_matching_budget_sponsor",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            name="fk_grow_matching_budget_version",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("sponsor_kind IN ('branch','foundation')", name="sponsor_kind"),
        sa.CheckConstraint("ceiling_minor > 0", name="ceiling"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )
    op.create_table(
        _INTENT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("budget_id", _BUDGET),
        _ref("source_wallet_id", _WALLET),
        _ref("hold_id", _HOLD, unique=True),
        _ref("approval_policy_id", "uvse_finance_approval_policy"),
        sa.Column("approvals_required", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        _ref("requester_id", "uvse_identity"),
        _ref("requester_assignment_id", "uvse_admin_assignment"),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("approvals_required > 0", name="approval_count"),
        sa.CheckConstraint("requested_at < expires_at", name="window"),
        sa.CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="request_digest"),
    )
    op.create_index("ix_grow_matching_budget_intent_expiry", _INTENT, ["budget_id", "expires_at"])
    op.create_table(
        _DECISION,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("intent_id", _INTENT),
        _ref("reviewer_id", "uvse_identity"),
        _ref("reviewer_assignment_id", "uvse_admin_assignment"),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="request_digest"),
        sa.UniqueConstraint(
            "intent_id", "reviewer_id", name="uq_grow_matching_budget_decision_reviewer"
        ),
    )
    op.create_table(
        _POST,
        _ref("intent_id", _INTENT, primary=True),
        _ref("journal_batch_id", _BATCH, unique=True),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
    )
    _install_authority()
    _install_budget_guards()
    _install_posting_guards()


def _install_authority() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_grow_matching_sponsor_grant(
            actor_ref uuid, grant_ref uuid, scope_ref uuid, kind_ref text, checked_at timestamptz
        ) RETURNS boolean LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM id FROM uvse_identity WHERE id = actor_ref FOR SHARE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE id = grant_ref FOR SHARE NOWAIT;
            PERFORM owner.id FROM uvse_organization owner
            WHERE owner.id = scope_ref OR owner.id = (SELECT parent_id FROM uvse_organization WHERE id = scope_ref)
            ORDER BY owner.id FOR SHARE NOWAIT;
            RETURN EXISTS (
                SELECT 1 FROM uvse_admin_assignment g
                JOIN uvse_identity actor ON actor.id = g.user_id
                JOIN uvse_organization scope ON scope.id = g.organization_id
                LEFT JOIN uvse_organization parent ON parent.id = scope.parent_id
                WHERE g.id = grant_ref AND actor.id = actor_ref AND scope.id = scope_ref
                  AND scope.kind = kind_ref AND g.scope_kind = kind_ref
                  AND g.role = kind_ref || '_admin' AND g.state = 'active'
                  AND g.starts_at <= checked_at AND (g.expires_at IS NULL OR g.expires_at > checked_at)
                  AND actor.status = 'active' AND actor.activated_at <= checked_at
                  AND scope.state = 'active'
                  AND ((scope.kind = 'foundation' AND scope.parent_id IS NULL)
                       OR (scope.kind = 'branch' AND parent.kind = 'foundation' AND parent.state = 'active'))
            );
        END;
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_audit(
            audit_ref uuid, action_name text, resource_kind text, resource_ref uuid,
            scope_ref uuid, actor_ref uuid, assignment_ref uuid, digest text
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = audit_ref AND audit.action = action_name AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = actor_ref AND audit.scope_id = scope_ref
                  AND audit.resource_type = resource_kind AND audit.resource_id = resource_ref
                  AND audit.details->>'assignment_id' = assignment_ref::text
                  AND audit.details->>'terms_sha256' = 'sha256:' || digest
            )
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_chart(budget {_BUDGET}) RETURNS boolean
        LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_ACCOUNT} chart
                WHERE chart.id = budget.ledger_account_id
                  AND chart.code = '{_CHART_PREFIX}' || budget.id::text
                  AND chart.account_type = 'liability' AND chart.normal_side = 'credit'
                  AND chart.state = 'active' AND chart.currency = 'KES'
                  AND NOT EXISTS (SELECT 1 FROM {_WALLET} wallet WHERE wallet.ledger_account_id = chart.id)
            )
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_wallet(budget {_BUDGET}, wallet_ref uuid)
        RETURNS uuid LANGUAGE sql STABLE AS $$
            SELECT chart.id FROM {_WALLET} wallet JOIN {_ACCOUNT} chart ON chart.id = wallet.ledger_account_id
            WHERE wallet.id = wallet_ref AND wallet.organization_id = budget.sponsor_id
              AND wallet.organization_kind = budget.sponsor_kind AND wallet.identity_id IS NULL
              AND wallet.purpose = 'general' AND wallet.state = 'active' AND wallet.currency = 'KES'
              AND chart.code = concat_ws(chr(58), 'wallet', 'organization', budget.sponsor_id::text, 'general')
              AND chart.account_type = 'liability' AND chart.normal_side = 'credit'
              AND chart.state = 'active' AND chart.currency = 'KES' AND chart.id <> budget.ledger_account_id
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_policy_matches(intent {_INTENT}, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM (
                    SELECT id, approval_ttl_seconds FROM uvse_finance_approval_policy
                    WHERE policy_key = 'finance.organization.source_approval'
                      AND state = 'published' AND effective_at <= checked_at
                    ORDER BY version DESC LIMIT 1
                ) policy
                WHERE policy.id = intent.approval_policy_id
                  AND intent.expires_at = intent.requested_at + make_interval(secs => policy.approval_ttl_seconds)
                  AND intent.approvals_required = 1 + coalesce((
                      SELECT max(tier.additional_approvals) FROM uvse_finance_approval_tier tier
                      WHERE tier.policy_id = policy.id AND tier.minimum_amount_minor <= intent.amount_minor
                  ), 0)
            )
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_reserved(budget_ref uuid)
        RETURNS numeric LANGUAGE sql STABLE AS $$
            SELECT coalesce(sum(intent.amount_minor), 0) FROM {_INTENT} intent
            JOIN {_HOLD} hold ON hold.id = intent.hold_id
            WHERE intent.budget_id = budget_ref AND
                (hold.state = 'active' OR EXISTS (SELECT 1 FROM {_POST} post WHERE post.intent_id = intent.id))
        $$;
    """)


def _install_budget_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_grow_matching_budget_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Grow matching sponsor budget evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_lock_chart() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_WALLET}' THEN
                IF EXISTS (
                    SELECT 1 FROM {_ACCOUNT} chart
                    WHERE chart.id = NEW.ledger_account_id AND chart.code LIKE '{_CHART_PREFIX}%'
                ) THEN
                    RAISE EXCEPTION 'Grow matching budget custody cannot be a wallet' USING ERRCODE = '23514';
                END IF;
            ELSIF (OLD.code LIKE '{_CHART_PREFIX}%' OR NEW.code LIKE '{_CHART_PREFIX}%')
                AND ROW(OLD.code, OLD.account_type, OLD.normal_side, OLD.currency)
                    IS DISTINCT FROM ROW(NEW.code, NEW.account_type, NEW.normal_side, NEW.currency)
            THEN
                RAISE EXCEPTION 'Grow matching budget chart binding is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_grow_matching_budget_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            checked_at timestamptz;
        BEGIN
            PERFORM 1 FROM uvse_finance_grow_program WHERE id = NEW.program_id FOR UPDATE;
            PERFORM 1 FROM {_ACCOUNT} WHERE id = NEW.ledger_account_id FOR UPDATE NOWAIT;
            checked_at := clock_timestamp();
            IF NEW.opened_at > checked_at OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_grow_program_version version_row
                WHERE version_row.id = NEW.version_id AND version_row.program_id = NEW.program_id
                  AND version_row.state = 'published' AND version_row.published_at <= NEW.opened_at
                  AND (version_row.budget_minor IS NULL OR NEW.ceiling_minor <= version_row.budget_minor)
            ) OR NOT uvse_grow_matching_sponsor_grant(
                NEW.opened_by, NEW.opened_assignment_id, NEW.sponsor_id, NEW.sponsor_kind, checked_at
            ) OR NOT uvse_grow_matching_budget_chart(NEW)
               OR EXISTS (SELECT 1 FROM {_ENTRY} WHERE account_id = NEW.ledger_account_id)
               OR NEW.terms_sha256 IS DISTINCT FROM uvse_grow_matching_digest(ARRAY[
                    'uvse.grow.matching.budget.v1', NEW.program_id::text, NEW.version_id::text,
                    NEW.sponsor_id::text, 'sponsor_general_wallet', NEW.ceiling_minor::text
               ]) OR NOT uvse_grow_matching_budget_audit(
                    NEW.audit_id, 'finance.grow.matching.budget_opened', 'finance_grow_matching_budget',
                    NEW.id, NEW.sponsor_id, NEW.opened_by, NEW.opened_assignment_id, NEW.terms_sha256
               ) THEN
                RAISE EXCEPTION 'Grow matching budget needs exact published sponsor authority and empty custody'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_budget_intent() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            budget {_BUDGET}%ROWTYPE;
            hold_row {_HOLD}%ROWTYPE;
            wallet_chart uuid;
            checked_at timestamptz;
        BEGIN
            IF current_setting('transaction_isolation') <> 'read committed' THEN
                RAISE EXCEPTION 'Grow matching funding requires current budget visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT budget FROM {_BUDGET} WHERE id = NEW.budget_id FOR UPDATE;
            PERFORM pg_advisory_xact_lock_shared(438170112);
            PERFORM id FROM {_WALLET} WHERE id = NEW.source_wallet_id FOR SHARE NOWAIT;
            wallet_chart := uvse_grow_matching_budget_wallet(budget, NEW.source_wallet_id);
            PERFORM id FROM {_ACCOUNT} WHERE id IN (wallet_chart, budget.ledger_account_id)
            ORDER BY id FOR SHARE NOWAIT;
            SELECT * INTO STRICT hold_row FROM {_HOLD} WHERE id = NEW.hold_id FOR SHARE NOWAIT;
            checked_at := clock_timestamp();
            IF wallet_chart IS NULL OR NOT uvse_grow_matching_budget_chart(budget)
               OR uvse_grow_matching_budget_wallet(budget, NEW.source_wallet_id) IS DISTINCT FROM wallet_chart
               OR hold_row.state <> 'active' OR hold_row.source_type <> '{_HOLD_SOURCE}'
               OR hold_row.source_id <> NEW.id OR hold_row.wallet_id <> NEW.source_wallet_id
               OR hold_row.amount_minor <> NEW.amount_minor OR hold_row.expires_at IS DISTINCT FROM NEW.expires_at
               OR hold_row.created_at < NEW.requested_at OR hold_row.created_at > checked_at
               OR NEW.requested_at < budget.opened_at OR NEW.requested_at > checked_at OR NEW.expires_at <= checked_at
               OR NOT uvse_grow_matching_budget_policy_matches(NEW, NEW.requested_at)
               OR NOT uvse_grow_matching_budget_policy_matches(NEW, checked_at)
               OR NOT uvse_grow_matching_sponsor_grant(
                    NEW.requester_id, NEW.requester_assignment_id, budget.sponsor_id, budget.sponsor_kind, checked_at
               ) OR NEW.request_sha256 IS DISTINCT FROM uvse_grow_matching_digest(ARRAY[
                   'uvse.grow.matching.funding.v1', budget.id::text, budget.terms_sha256,
                   NEW.source_wallet_id::text, NEW.hold_id::text, NEW.approval_policy_id::text,
                   NEW.approvals_required::text, NEW.amount_minor::text
               ]) OR NOT uvse_grow_matching_budget_audit(
                    NEW.audit_id, 'finance.grow.matching.budget_funding_requested',
                    'finance_grow_matching_budget_intent', NEW.id, budget.sponsor_id,
                    NEW.requester_id, NEW.requester_assignment_id, NEW.request_sha256
               ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.details->'amount_minor' = to_jsonb(NEW.amount_minor)
                      AND audit.details->>'source_wallet_id' = NEW.source_wallet_id::text
               ) OR uvse_grow_matching_budget_reserved(budget.id) + NEW.amount_minor > budget.ceiling_minor
            THEN
                RAISE EXCEPTION 'Grow matching funding needs the exact active hold, policy and sponsor budget'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_budget_decision() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            budget {_BUDGET}%ROWTYPE;
            intent {_INTENT}%ROWTYPE;
            prior_count bigint;
            checked_at timestamptz;
        BEGIN
            IF current_setting('transaction_isolation') <> 'read committed' THEN
                RAISE EXCEPTION 'Grow matching funding requires current budget visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT intent FROM {_INTENT} WHERE id = NEW.intent_id;
            SELECT * INTO STRICT budget FROM {_BUDGET} WHERE id = intent.budget_id FOR UPDATE;
            PERFORM id FROM uvse_identity
            WHERE id = NEW.reviewer_id OR id = intent.requester_id OR id IN (
                SELECT reviewer_id FROM {_DECISION} WHERE intent_id = intent.id
            ) ORDER BY id FOR SHARE NOWAIT;
            SELECT count(*) INTO prior_count FROM {_DECISION} WHERE intent_id = intent.id;
            IF NEW.decision = 'declined' OR prior_count + 1 = intent.approvals_required THEN
                -- Match request admission before taking the finance policy lock.
                PERFORM pg_advisory_xact_lock(hashtextextended(
                    'finance:wallet-debit:' || intent.source_wallet_id::text, 0
                ));
                PERFORM id FROM {_WALLET} WHERE id = intent.source_wallet_id FOR UPDATE NOWAIT;
                PERFORM id FROM {_ACCOUNT} WHERE id = budget.ledger_account_id OR id = (
                    SELECT ledger_account_id FROM {_WALLET} WHERE id = intent.source_wallet_id
                ) ORDER BY id FOR UPDATE NOWAIT;
                PERFORM pg_advisory_xact_lock_shared(438170113);
            END IF;
            IF NEW.decision IN ('approved','declined') THEN
                PERFORM pg_advisory_xact_lock_shared(438170112);
            END IF;
            checked_at := clock_timestamp();
            IF NEW.decided_at < intent.requested_at OR NEW.decided_at > checked_at
               OR checked_at >= intent.expires_at OR NEW.request_sha256 IS DISTINCT FROM intent.request_sha256
               OR NOT EXISTS (SELECT 1 FROM {_HOLD} WHERE id = intent.hold_id AND state = 'active')
               OR EXISTS (SELECT 1 FROM {_POST} WHERE intent_id = intent.id)
               OR uvse_finance_group_same_person(NEW.reviewer_id, intent.requester_id)
               OR EXISTS (
                    SELECT 1 FROM {_DECISION} prior WHERE prior.intent_id = intent.id
                      AND (prior.decision = 'declined' OR uvse_finance_group_same_person(prior.reviewer_id, NEW.reviewer_id))
               ) OR prior_count >= intent.approvals_required
               OR NOT uvse_grow_matching_sponsor_grant(
                    NEW.reviewer_id, NEW.reviewer_assignment_id, budget.sponsor_id, budget.sponsor_kind, checked_at
               ) OR (NEW.decision = 'approved' AND (
                    NOT uvse_grow_matching_budget_policy_matches(intent, checked_at)
                    OR NOT uvse_grow_matching_sponsor_grant(
                        intent.requester_id, intent.requester_assignment_id,
                        budget.sponsor_id, budget.sponsor_kind, checked_at
                    )
               )) OR NOT uvse_grow_matching_budget_audit(
                    NEW.audit_id, 'finance.grow.matching.budget_funding_decided',
                    'finance_grow_matching_budget_intent', intent.id, budget.sponsor_id,
                    NEW.reviewer_id, NEW.reviewer_assignment_id, NEW.request_sha256
               ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.details->>'state' = NEW.decision
               ) THEN
                RAISE EXCEPTION 'Grow matching funding needs an independent current sponsor decision'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table, name, function in (
        (_BUDGET, "budget", "uvse_grow_matching_budget_guard"),
        (_INTENT, "intent", "uvse_guard_grow_matching_budget_intent"),
        (_DECISION, "decision", "uvse_guard_grow_matching_budget_decision"),
    ):
        op.execute(
            f"CREATE TRIGGER grow_matching_{name}_check BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function}()"
        )
    for table, name in zip(_TABLES, ("budget", "intent", "decision", "posting"), strict=True):
        op.execute(
            f"CREATE TRIGGER grow_matching_{name}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_grow_matching_budget_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER grow_matching_{name}_retained BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_grow_matching_budget_immutable()"
        )
    op.execute(
        f"CREATE TRIGGER grow_matching_budget_no_wallet BEFORE INSERT OR UPDATE OF ledger_account_id ON {_WALLET} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_grow_matching_budget_lock_chart()"
    )
    op.execute(
        f"CREATE TRIGGER grow_matching_budget_chart_fixed BEFORE UPDATE ON {_ACCOUNT} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_grow_matching_budget_lock_chart()"
    )


def _install_posting_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_grow_matching_hold_shape() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.source_type = '{_HOLD_SOURCE}' THEN
                    RAISE EXCEPTION 'Grow matching funding holds are retained' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF (OLD.source_type = '{_HOLD_SOURCE}' OR NEW.source_type = '{_HOLD_SOURCE}')
               AND (ROW(OLD.id, OLD.source_type, OLD.source_id, OLD.wallet_id, OLD.amount_minor,
                        OLD.expires_at, OLD.created_at)
                    IS DISTINCT FROM
                    ROW(NEW.id, NEW.source_type, NEW.source_id, NEW.wallet_id, NEW.amount_minor,
                        NEW.expires_at, NEW.created_at)
                    OR (OLD.state <> 'active' AND OLD IS DISTINCT FROM NEW))
            THEN
                RAISE EXCEPTION 'Grow matching funding hold evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_hold_final() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            intent {_INTENT}%ROWTYPE;
            hold_row {_HOLD}%ROWTYPE;
            budget {_BUDGET}%ROWTYPE;
            projected bigint;
        BEGIN
            SELECT * INTO STRICT hold_row FROM {_HOLD} WHERE id = NEW.id;
            SELECT * INTO intent FROM {_INTENT} WHERE hold_id = hold_row.id;
            IF intent.id IS NULL OR hold_row.source_id <> intent.id
               OR hold_row.wallet_id <> intent.source_wallet_id OR hold_row.amount_minor <> intent.amount_minor
               OR hold_row.expires_at IS DISTINCT FROM intent.expires_at
            THEN
                RAISE EXCEPTION 'Grow matching funding holds require the original exact intent'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT budget FROM {_BUDGET} WHERE id = intent.budget_id;
            SELECT held_minor INTO projected FROM uvse_finance_wallet_balance
            WHERE wallet_id = hold_row.wallet_id FOR SHARE NOWAIT;
            IF projected IS DISTINCT FROM (
                SELECT coalesce(sum(amount_minor), 0) FROM {_HOLD}
                WHERE wallet_id = hold_row.wallet_id AND state = 'active'
            ) OR (hold_row.state <> 'active' AND (
                hold_row.finalized_at < hold_row.created_at OR hold_row.finalized_at > clock_timestamp()
            )) OR (hold_row.state = 'active' AND (
                EXISTS (SELECT 1 FROM {_POST} WHERE intent_id = intent.id)
                OR EXISTS (SELECT 1 FROM {_DECISION} WHERE intent_id = intent.id AND decision = 'declined')
            )) OR (hold_row.state = 'consumed' AND (
                hold_row.finalized_at >= intent.expires_at
                OR NOT EXISTS (SELECT 1 FROM {_POST} WHERE intent_id = intent.id)
            )) OR (hold_row.state = 'released' AND NOT EXISTS (
                SELECT 1 FROM {_DECISION} WHERE intent_id = intent.id AND decision = 'declined'
            )) OR (hold_row.state = 'expired' AND (
                hold_row.finalized_at < intent.expires_at OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    WHERE audit.action = 'finance.grow.matching.budget_funding_expired'
                      AND audit.actor_type = 'system' AND audit.outcome = 'success'
                      AND audit.resource_type = 'finance_grow_matching_budget_intent'
                      AND audit.resource_id = intent.id AND audit.scope_id = budget.sponsor_id
                      AND audit.details->>'state' = 'expired'
                      AND audit.details->>'terms_sha256' = 'sha256:' || intent.request_sha256
                )
            )) THEN
                RAISE EXCEPTION 'Grow matching funding hold finalization requires exact evidence and projection'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_require_grow_matching_budget_posting(batch_ref uuid)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            posting {_POST}%ROWTYPE;
            intent {_INTENT}%ROWTYPE;
            budget {_BUDGET}%ROWTYPE;
            hold_row {_HOLD}%ROWTYPE;
            source_chart uuid;
            checked_at timestamptz;
        BEGIN
            IF current_setting('transaction_isolation') <> 'read committed' THEN
                RAISE EXCEPTION 'Grow matching funding requires current budget visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO posting FROM {_POST} WHERE journal_batch_id = batch_ref;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Grow matching funding journal requires an exact approved posting'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT intent FROM {_INTENT} WHERE id = posting.intent_id;
            SELECT * INTO STRICT budget FROM {_BUDGET} WHERE id = intent.budget_id FOR UPDATE;
            PERFORM pg_advisory_xact_lock_shared(438170112);
            PERFORM id FROM uvse_identity WHERE id = intent.requester_id OR id IN (
                SELECT reviewer_id FROM {_DECISION} WHERE intent_id = intent.id
            ) ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM {_WALLET} WHERE id = intent.source_wallet_id FOR SHARE NOWAIT;
            source_chart := uvse_grow_matching_budget_wallet(budget, intent.source_wallet_id);
            PERFORM id FROM {_ACCOUNT} WHERE id IN (source_chart, budget.ledger_account_id)
            ORDER BY id FOR SHARE NOWAIT;
            SELECT * INTO STRICT hold_row FROM {_HOLD} WHERE id = intent.hold_id FOR SHARE NOWAIT;
            checked_at := clock_timestamp();

            IF source_chart IS NULL
               OR uvse_grow_matching_budget_wallet(budget, intent.source_wallet_id) IS DISTINCT FROM source_chart
               OR NOT uvse_grow_matching_budget_chart(budget)
               OR NOT EXISTS (
                    SELECT 1 FROM {_BATCH} batch
                    JOIN uvse_audit_record audit ON audit.id = posting.audit_id
                    JOIN {_DECISION} final ON final.intent_id = intent.id AND final.reviewer_id = audit.actor_id
                    WHERE batch.id = posting.journal_batch_id AND batch.source_type = '{_JOURNAL_SOURCE}'
                      AND batch.source_id = intent.id AND batch.state = 'posted'
                      AND batch.posted_at = posting.verified_at AND batch.audit_record_id = posting.audit_id
                      AND final.decision = 'approved'
                      AND NOT EXISTS (
                          SELECT 1 FROM {_DECISION} later
                          WHERE later.intent_id = intent.id AND later.decided_at > final.decided_at
                      )
                      AND uvse_grow_matching_budget_audit(
                          posting.audit_id, '{_JOURNAL_SOURCE}', 'finance_grow_matching_budget_intent',
                          intent.id, budget.sponsor_id, final.reviewer_id,
                          final.reviewer_assignment_id, intent.request_sha256
                      )
                      AND audit.details->'amount_minor' = to_jsonb(intent.amount_minor)
                      AND audit.details->>'source_wallet_id' = intent.source_wallet_id::text
                      AND (SELECT count(*) FROM {_ENTRY} WHERE journal_batch_id = batch.id) = 2
                      AND EXISTS (
                          SELECT 1 FROM {_ENTRY} debit WHERE debit.journal_batch_id = batch.id
                            AND debit.account_id = source_chart AND debit.direction = 'debit'
                            AND debit.currency = 'KES' AND debit.amount_minor = intent.amount_minor
                      )
                      AND EXISTS (
                          SELECT 1 FROM {_ENTRY} credit WHERE credit.journal_batch_id = batch.id
                            AND credit.account_id = budget.ledger_account_id AND credit.direction = 'credit'
                            AND credit.currency = 'KES' AND credit.amount_minor = intent.amount_minor
                      )
               ) THEN
                RAISE EXCEPTION 'Grow matching funding requires the exact immutable two-entry journal'
                    USING ERRCODE = '23514';
            END IF;
            IF hold_row.state <> 'consumed' OR hold_row.finalized_at IS NULL
               OR hold_row.finalized_at >= intent.expires_at
               OR hold_row.source_type <> '{_HOLD_SOURCE}' OR hold_row.source_id <> intent.id
               OR hold_row.wallet_id <> intent.source_wallet_id OR hold_row.amount_minor <> intent.amount_minor
               OR hold_row.expires_at IS DISTINCT FROM intent.expires_at
               OR posting.verified_at < intent.requested_at OR posting.verified_at > checked_at
               OR checked_at >= intent.expires_at
               OR NOT uvse_grow_matching_budget_policy_matches(intent, checked_at)
               OR uvse_grow_matching_budget_reserved(budget.id) > budget.ceiling_minor
               OR NOT uvse_grow_matching_sponsor_grant(
                    intent.requester_id, intent.requester_assignment_id,
                    budget.sponsor_id, budget.sponsor_kind, checked_at
               ) OR (SELECT count(*) FROM {_DECISION} WHERE intent_id = intent.id) <> intent.approvals_required
               OR EXISTS (
                    SELECT 1 FROM {_DECISION} choice WHERE choice.intent_id = intent.id AND (
                        choice.decision <> 'approved' OR choice.decided_at > posting.verified_at
                        OR uvse_finance_group_same_person(choice.reviewer_id, intent.requester_id)
                        OR NOT uvse_grow_matching_sponsor_grant(
                            choice.reviewer_id, choice.reviewer_assignment_id,
                            budget.sponsor_id, budget.sponsor_kind, checked_at
                        ) OR EXISTS (
                            SELECT 1 FROM {_DECISION} other
                            WHERE other.intent_id = intent.id AND other.id < choice.id
                              AND uvse_finance_group_same_person(choice.reviewer_id, other.reviewer_id)
                        )
                    )
               ) THEN
                RAISE EXCEPTION 'Grow matching funding needs the consumed hold and current independent quorum'
                    USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_budget_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_BATCH}' THEN
                PERFORM uvse_require_grow_matching_budget_posting(NEW.id);
            ELSIF TG_TABLE_NAME = '{_POST}' THEN
                PERFORM uvse_require_grow_matching_budget_posting(NEW.journal_batch_id);
            ELSIF EXISTS (
                SELECT 1 FROM {_BATCH} batch
                WHERE batch.id = NEW.journal_batch_id AND batch.source_type = '{_JOURNAL_SOURCE}'
            ) THEN
                PERFORM uvse_require_grow_matching_budget_posting(NEW.journal_batch_id);
            ELSIF EXISTS (
                SELECT 1 FROM {_ACCOUNT} chart
                WHERE chart.id = NEW.account_id AND chart.code LIKE '{_CHART_PREFIX}%'
            ) THEN
                RAISE EXCEPTION 'Grow matching budget custody requires a governed journal'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_decision_final() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            intent {_INTENT}%ROWTYPE;
            hold_state text;
            batch_ref uuid;
        BEGIN
            SELECT * INTO STRICT intent FROM {_INTENT} WHERE id = NEW.intent_id;
            SELECT state INTO STRICT hold_state FROM {_HOLD} WHERE id = intent.hold_id;
            SELECT journal_batch_id INTO batch_ref FROM {_POST} WHERE intent_id = intent.id;
            IF NEW.decision = 'declined' THEN
                IF hold_state <> 'released' OR batch_ref IS NOT NULL THEN
                    RAISE EXCEPTION 'Grow matching decline requires the original hold to be released'
                        USING ERRCODE = '23514';
                END IF;
            ELSIF (SELECT count(*) FROM {_DECISION}
                   WHERE intent_id = intent.id AND decision = 'approved') = intent.approvals_required THEN
                IF hold_state <> 'consumed' OR batch_ref IS NULL THEN
                    RAISE EXCEPTION 'Grow matching completed quorum requires the consumed hold and exact posting'
                        USING ERRCODE = '23514';
                END IF;
                PERFORM uvse_require_grow_matching_budget_posting(batch_ref);
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    op.execute(
        f"CREATE TRIGGER grow_matching_hold_shape BEFORE UPDATE OR DELETE ON {_HOLD} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_hold_shape()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER grow_matching_hold_proof AFTER INSERT OR UPDATE ON {_HOLD} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_HOLD_SOURCE}') "
        "EXECUTE FUNCTION uvse_guard_grow_matching_hold_final()"
    )
    op.execute(
        f"CREATE TRIGGER grow_matching_posting_check AFTER INSERT ON {_POST} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_budget_journal()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER grow_matching_decision_proof AFTER INSERT ON {_DECISION} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_grow_matching_decision_final()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER grow_matching_batch_proof AFTER INSERT ON {_BATCH} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_JOURNAL_SOURCE}') "
        "EXECUTE FUNCTION uvse_guard_grow_matching_budget_journal()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER grow_matching_entry_proof AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_grow_matching_budget_journal()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {', '.join(_TABLES)} IN ACCESS EXCLUSIVE MODE")
    retained = " OR ".join(f"EXISTS (SELECT 1 FROM {table})" for table in _TABLES)
    if op.get_bind().scalar(sa.text(f"SELECT {retained}")):
        raise RuntimeError("Grow matching sponsor budget evidence must be retained")
    for trigger, table in (
        ("grow_matching_entry_proof", _ENTRY),
        ("grow_matching_batch_proof", _BATCH),
        ("grow_matching_hold_proof", _HOLD),
        ("grow_matching_hold_shape", _HOLD),
        ("grow_matching_budget_no_wallet", _WALLET),
        ("grow_matching_budget_chart_fixed", _ACCOUNT),
    ):
        op.execute(f"DROP TRIGGER {trigger} ON {table}")
    op.execute(f"DROP FUNCTION uvse_grow_matching_budget_policy_matches({_INTENT}, timestamptz)")
    op.execute(f"DROP FUNCTION uvse_grow_matching_budget_wallet({_BUDGET}, uuid)")
    op.execute(f"DROP FUNCTION uvse_grow_matching_budget_chart({_BUDGET})")
    for table in reversed(_TABLES):
        op.drop_table(table)
    for signature in (
        "uvse_guard_grow_matching_budget_journal()",
        "uvse_guard_grow_matching_decision_final()",
        "uvse_require_grow_matching_budget_posting(uuid)",
        "uvse_guard_grow_matching_hold_final()",
        "uvse_guard_grow_matching_hold_shape()",
        "uvse_guard_grow_matching_budget_decision()",
        "uvse_guard_grow_matching_budget_intent()",
        "uvse_grow_matching_budget_guard()",
        "uvse_grow_matching_budget_lock_chart()",
        "uvse_grow_matching_budget_immutable()",
        "uvse_grow_matching_budget_reserved(uuid)",
        "uvse_grow_matching_budget_audit(uuid, text, text, uuid, uuid, uuid, uuid, text)",
        "uvse_grow_matching_sponsor_grant(uuid, uuid, uuid, text, timestamptz)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
