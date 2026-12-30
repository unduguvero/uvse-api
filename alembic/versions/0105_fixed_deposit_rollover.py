"""Retain exact member instructions and one balanced sandbox renewal per term."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0105_fixed_deposit_rollover"
down_revision: str | None = "0104_grow_eligibility_rules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TERM = "uvse_finance_fixed_deposit"
_ROLLOVER = "uvse_finance_fixed_deposit_rollover"


def _deposit_guard(*, allow_rollover: bool) -> None:
    renewal_evidence = (
        f"""
                    AND NOT EXISTS (
                        SELECT 1 FROM {_TERM} prior
                        JOIN {_ROLLOVER} instruction ON instruction.deposit_id = prior.id
                        JOIN uvse_finance_wallet w ON w.id = NEW.source_wallet_id
                        JOIN uvse_finance_account liability ON liability.id = NEW.liability_account_id
                        WHERE prior.maturity_journal_id = NEW.funding_journal_id
                          AND prior.matured_at = NEW.funded_at
                          AND prior.owner_identity_id = NEW.owner_identity_id
                          AND prior.membership_id = NEW.membership_id
                          AND prior.source_wallet_id = NEW.source_wallet_id
                          AND w.identity_id = NEW.owner_identity_id AND w.purpose = 'personal'
                          AND w.currency = NEW.currency AND w.state = 'active'
                          AND instruction.outcome IS NULL
                          AND NEW.principal_minor = instruction.principal_minor
                          AND NEW.interest_minor = instruction.interest_minor
                          AND NEW.policy_version = instruction.policy_version
                          AND NEW.term_days = instruction.term_days
                          AND NEW.annual_rate_basis_points = instruction.annual_rate_basis_points
                          AND NEW.terms_digest = instruction.terms_digest
                          AND NEW.matures_at = NEW.funded_at + NEW.term_days * interval '24 hours'
                          AND liability.code = 'finance:fixed_deposit:' || NEW.id
                          AND liability.account_type = 'liability' AND liability.normal_side = 'credit'
                          AND uvse_fixed_deposit_ledger_destination(
                              prior.maturity_journal_id, prior.liability_account_id,
                              NEW.liability_account_id, prior.principal_minor, prior.interest_minor
                          )
                    )
        """
        if allow_rollover
        else ""
    )
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION uvse_fixed_deposit_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'Funded fixed deposits are immutable' USING ERRCODE = '23514';
            ELSIF TG_OP = 'INSERT' THEN
                IF NEW.matured_at IS NOT NULL OR NEW.maturity_journal_id IS NOT NULL
                    OR (NOT EXISTS (
                        SELECT 1 FROM uvse_finance_wallet w
                        JOIN uvse_finance_journal_batch b ON b.id = NEW.funding_journal_id
                        WHERE w.id = NEW.source_wallet_id AND w.identity_id = NEW.owner_identity_id
                          AND w.purpose = 'personal'
                          AND b.source_id = NEW.id AND b.source_type = 'finance.savings.fixed_deposit.funding'
                          AND b.posted_at = NEW.funded_at
                    ) {renewal_evidence}) THEN
                    RAISE EXCEPTION 'Fixed deposit must match its original funded wallet' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.matured_at IS NOT NULL OR NEW.matured_at IS NULL
                    OR (to_jsonb(NEW) - ARRAY['matured_at','maturity_journal_id'])
                        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['matured_at','maturity_journal_id'])
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_journal_batch b
                        WHERE b.id = NEW.maturity_journal_id AND b.source_id = NEW.id
                          AND b.source_type = 'finance.savings.fixed_deposit.maturity'
                          AND b.posted_at = NEW.matured_at
                    ) THEN
                    RAISE EXCEPTION 'Only one recorded maturity may settle a fixed deposit' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )


def upgrade() -> None:
    op.create_table(
        _ROLLOVER,
        sa.Column(
            "deposit_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_TERM}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "organization_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "branch_organization_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "authorization_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column("offer_digest", sa.String(64), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("interest_minor", sa.BigInteger(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("term_days", sa.Integer(), nullable=False),
        sa.Column("annual_rate_basis_points", sa.Integer(), nullable=False),
        sa.Column("outcome", sa.String(16)),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column(
            "resolution_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            unique=True,
        ),
        sa.Column(
            "renewed_deposit_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_TERM}.id", ondelete="RESTRICT"),
            unique=True,
        ),
        sa.Column("reason", sa.String(32)),
        sa.CheckConstraint(
            "offer_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_ROLLOVER}_offer_digest")
        ),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_ROLLOVER}_terms_digest")
        ),
        sa.CheckConstraint(
            "policy_version > 0 AND term_days > 0", name=op.f(f"ck_{_ROLLOVER}_terms")
        ),
        sa.CheckConstraint(
            "annual_rate_basis_points BETWEEN 0 AND 10000", name=op.f(f"ck_{_ROLLOVER}_rate")
        ),
        sa.CheckConstraint(
            "principal_minor > 0 AND interest_minor >= 0 AND "
            "interest_minor <= 9223372036854775807 - principal_minor",
            name=op.f(f"ck_{_ROLLOVER}_amounts"),
        ),
        sa.CheckConstraint(
            "(outcome IS NULL AND resolved_at IS NULL AND resolution_audit_id IS NULL "
            " AND renewed_deposit_id IS NULL AND reason IS NULL) OR "
            "(outcome IS NOT NULL AND resolved_at IS NOT NULL AND resolved_at >= authorized_at "
            " AND resolution_audit_id IS NOT NULL AND ("
            "    (outcome = 'revoked' AND renewed_deposit_id IS NULL AND reason IS NULL) OR "
            "    (outcome = 'rolled_over' AND renewed_deposit_id IS NOT NULL AND reason IS NULL) OR "
            "    (outcome = 'wallet' AND renewed_deposit_id IS NULL AND reason IS NOT NULL "
            "      AND reason IN ('terms_changed','scope_changed','eligibility_restricted',"
            "                     'eligibility_unavailable'))))",
            name=op.f(f"ck_{_ROLLOVER}_resolution"),
        ),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_fixed_deposit_ledger_destination(
            batch uuid, old_account uuid, new_account uuid, principal bigint, interest bigint
        ) RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT count(*) = CASE WHEN interest > 0 THEN 3 ELSE 2 END
              AND count(*) FILTER (WHERE entry.account_id = old_account
                    AND entry.direction = 'debit' AND entry.amount_minor = principal) = 1
              AND count(*) FILTER (WHERE entry.account_id = new_account
                    AND entry.direction = 'credit' AND entry.amount_minor = principal + interest) = 1
              AND count(*) FILTER (WHERE account.code = 'finance:fixed_deposit:sandbox_interest'
                    AND account.account_type = 'expense' AND entry.direction = 'debit'
                    AND entry.amount_minor = interest) = CASE WHEN interest > 0 THEN 1 ELSE 0 END
            FROM uvse_finance_journal_entry entry
            JOIN uvse_finance_account account ON account.id = entry.account_id
            WHERE entry.journal_batch_id = batch
        $$;
        """
    )
    _deposit_guard(allow_rollover=True)
    op.execute(
        f"""
        CREATE FUNCTION uvse_fixed_deposit_rollover_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            source {_TERM}%ROWTYPE;
            expected_actor uuid;
            expected_action text;
            evidence_id uuid;
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'Fixed-deposit rollover evidence is immutable' USING ERRCODE = '23514';
            END IF;

            SELECT * INTO source FROM {_TERM} WHERE id = NEW.deposit_id FOR UPDATE;
            IF TG_OP = 'INSERT' THEN
                IF NEW.outcome IS NOT NULL OR source.matured_at IS NOT NULL
                   OR NEW.authorized_at < source.funded_at
                   OR NEW.authorized_at > clock_timestamp()
                   OR NEW.authorized_at >= source.matures_at OR clock_timestamp() >= source.matures_at
                   OR NEW.principal_minor <> source.principal_minor + source.interest_minor
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_membership member
                       JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                       JOIN uvse_finance_journal_batch funding ON funding.id = source.funding_journal_id
                       JOIN uvse_audit_record audit ON audit.id = funding.audit_record_id
                       WHERE member.id = source.membership_id
                         AND member.user_id = source.owner_identity_id
                         AND COALESCE(member.group_id, member.cbo_id) = NEW.organization_id
                         AND cbo.parent_id = NEW.branch_organization_id
                         AND audit.scope_id = NEW.organization_id
                         AND member.state = 'active' AND member.starts_at <= NEW.authorized_at
                         AND (member.expires_at IS NULL OR member.expires_at > NEW.authorized_at)
                   )
                   -- Compact JSON agrees with the restricted UUID, date and product fields.
                   OR NEW.terms_digest <> encode(sha256(convert_to(replace(json_build_object(
                       'annual_rate_basis_points', NEW.annual_rate_basis_points,
                       'currency', source.currency,
                       'early_withdrawal_allowed', false,
                       'interest_minor', NEW.interest_minor,
                       'maturity_amount_minor', NEW.principal_minor + NEW.interest_minor,
                       'maturity_destination', 'source_wallet',
                       'policy_version', NEW.policy_version,
                       'principal_minor', NEW.principal_minor,
                       'term_days', NEW.term_days
                   )::text, ' ', ''), 'UTF8')), 'hex')
                   OR NEW.offer_digest <> encode(sha256(convert_to(replace(json_build_array(
                       'uvse-fixed-deposit-rollover-v1', NEW.deposit_id,
                       to_char(source.matures_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')
                           || '+00:00', NEW.terms_digest
                   )::text, ' ', ''), 'UTF8')), 'hex') THEN
                    RAISE EXCEPTION 'Fixed-deposit rollover does not match the offered term' USING ERRCODE = '23514';
                END IF;
                expected_actor = source.owner_identity_id;
                expected_action = 'finance.savings.fixed_deposit_rollover_authorized';
                evidence_id = NEW.authorization_audit_id;
            ELSE
                IF OLD.outcome IS NOT NULL OR NEW.outcome IS NULL
                   OR (to_jsonb(NEW) - ARRAY[
                        'outcome','resolved_at','resolution_audit_id','renewed_deposit_id','reason'
                   ]) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY[
                        'outcome','resolved_at','resolution_audit_id','renewed_deposit_id','reason'
                   ]) THEN
                    RAISE EXCEPTION 'Fixed-deposit rollover evidence is immutable' USING ERRCODE = '23514';
                END IF;
                evidence_id = NEW.resolution_audit_id;
                CASE NEW.outcome
                    WHEN 'revoked' THEN
                        IF source.matured_at IS NOT NULL THEN
                            RAISE EXCEPTION 'Fixed-deposit maturity is already settled' USING ERRCODE = '23514';
                        END IF;
                        expected_actor = source.owner_identity_id;
                        expected_action = 'finance.savings.fixed_deposit_rollover_revoked';
                    WHEN 'rolled_over' THEN
                        IF source.matured_at IS DISTINCT FROM NEW.resolved_at OR NOT EXISTS (
                            SELECT 1 FROM {_TERM} child
                            WHERE child.id = NEW.renewed_deposit_id AND child.id <> source.id
                              AND child.funding_journal_id = source.maturity_journal_id
                              AND child.funded_at = source.matured_at
                        ) THEN
                            RAISE EXCEPTION 'Rollover must fund one distinct term' USING ERRCODE = '23514';
                        END IF;
                        expected_action = 'finance.savings.fixed_deposit_rollover_applied';
                    WHEN 'wallet' THEN
                        IF source.matured_at IS DISTINCT FROM NEW.resolved_at OR NOT EXISTS (
                            SELECT 1 FROM uvse_finance_wallet w
                            WHERE w.id = source.source_wallet_id AND uvse_fixed_deposit_ledger_destination(
                                source.maturity_journal_id, source.liability_account_id,
                                w.ledger_account_id, source.principal_minor, source.interest_minor
                            )
                        ) THEN
                            RAISE EXCEPTION 'Rollover fallback must credit the original wallet' USING ERRCODE = '23514';
                        END IF;
                        expected_action = 'finance.savings.fixed_deposit_rollover_wallet';
                    ELSE
                        RAISE EXCEPTION 'Fixed-deposit rollover outcome is invalid' USING ERRCODE = '23514';
                END CASE;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = evidence_id AND audit.action = expected_action
                  AND audit.actor_type = CASE WHEN expected_actor IS NULL THEN 'system' ELSE 'user' END
                  AND audit.actor_id IS NOT DISTINCT FROM expected_actor
                  AND audit.resource_type = 'finance_fixed_deposit'
                  AND audit.resource_id = source.id AND audit.scope_id = NEW.organization_id
                  AND audit.outcome = 'success'
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.offer_digest
                  AND audit.details -> 'version' = to_jsonb(NEW.policy_version)
                  AND audit.details -> 'amount_minor' = to_jsonb(NEW.principal_minor)
                  AND audit.details ->> 'reason_code' IS NOT DISTINCT FROM NEW.reason
            ) THEN
                RAISE EXCEPTION 'Fixed-deposit rollover lacks matching audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_fixed_deposit_rollover_change
        BEFORE INSERT OR UPDATE OR DELETE ON {_ROLLOVER}
        FOR EACH ROW EXECUTE FUNCTION uvse_fixed_deposit_rollover_guard();
        CREATE TRIGGER uvse_fixed_deposit_rollover_no_truncate
        BEFORE TRUNCATE ON {_ROLLOVER}
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_fixed_deposit_rollover_guard();
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_fixed_deposit_rollover_complete() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' AND EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch batch WHERE batch.id = NEW.funding_journal_id
                    AND batch.source_type = 'finance.savings.fixed_deposit.maturity'
            ) AND NOT EXISTS (
                SELECT 1 FROM {_ROLLOVER} instruction
                JOIN {_TERM} source ON source.id = instruction.deposit_id
                WHERE instruction.renewed_deposit_id = NEW.id AND instruction.outcome = 'rolled_over'
                  AND source.maturity_journal_id = NEW.funding_journal_id
            ) THEN
                RAISE EXCEPTION 'Renewed deposit must have a settled rollover instruction' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'UPDATE' THEN
                IF EXISTS (
                    SELECT 1 FROM {_ROLLOVER} WHERE deposit_id = NEW.id AND outcome IS NULL
                ) THEN
                    RAISE EXCEPTION 'Fixed-deposit maturity must resolve its rollover' USING ERRCODE = '23514';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM {_ROLLOVER} WHERE deposit_id = NEW.id AND outcome = 'rolled_over'
                ) AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_wallet w
                    WHERE w.id = NEW.source_wallet_id AND w.identity_id = NEW.owner_identity_id
                      AND w.purpose = 'personal' AND w.currency = NEW.currency AND w.state = 'active'
                      AND uvse_fixed_deposit_ledger_destination(
                        NEW.maturity_journal_id, NEW.liability_account_id,
                        w.ledger_account_id, NEW.principal_minor, NEW.interest_minor
                      )
                ) THEN
                    RAISE EXCEPTION 'Fixed-deposit maturity must credit the original wallet' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER uvse_fixed_deposit_rollover_complete
        AFTER INSERT OR UPDATE ON {_TERM}
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION uvse_fixed_deposit_rollover_complete();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TERM}, {_ROLLOVER} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_ROLLOVER} LIMIT 1")):
        raise RuntimeError("Fixed-deposit rollover evidence must be retained before downgrade.")
    op.execute(f"DROP TRIGGER uvse_fixed_deposit_rollover_complete ON {_TERM}")
    op.execute("DROP FUNCTION uvse_fixed_deposit_rollover_complete()")
    _deposit_guard(allow_rollover=False)
    op.drop_table(_ROLLOVER)
    op.execute("DROP FUNCTION uvse_fixed_deposit_rollover_guard()")
    op.execute(
        "DROP FUNCTION uvse_fixed_deposit_ledger_destination(uuid, uuid, uuid, bigint, bigint)"
    )
