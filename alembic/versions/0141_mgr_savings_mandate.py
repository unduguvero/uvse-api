"""Fence private MGR savings fallback notices and separate consent."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0141_mgr_savings_mandate"
down_revision: str | None = "0140_member_transfer_settlement"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE = "uvse_finance_mgr_savings_recovery_notice"
_MANDATE = "uvse_finance_mgr_savings_recovery_mandate"
_INBOX = "uvse_notification_inbox"
_CHECK = "ck_uvse_notification_inbox_notice_kind"
_KIND = "finance.contribution.mgr.savings_recovery_notice"
_NOTICE_RESOURCE = "finance_mgr_savings_recovery_notice"
_MANDATE_RESOURCE = "finance_mgr_savings_recovery_mandate"


def _reference(
    name: str, target: str, *, unique: bool = False, nullable: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        unique=unique,
        nullable=nullable,
    )


def _time(name: str, *, default: bool = False, nullable: bool = False) -> sa.Column[datetime]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.text("clock_timestamp()") if default else None,
    )


def _inbox_expression() -> str:
    value = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conrelid = 'uvse_notification_inbox'::regclass AND conname = :name"
        ),
        {"name": _CHECK},
    )
    if not isinstance(value, str):
        raise RuntimeError("notification notice-kind constraint is missing")
    return value


def _inbox_check(expression: str) -> None:
    op.drop_constraint(op.f(_CHECK), _INBOX, type_="check")
    op.create_check_constraint(op.f(_CHECK), _INBOX, expression)


def upgrade() -> None:
    _inbox_check(f"({_inbox_expression()}) OR notice_kind = '{_KIND}'")
    op.create_table(
        _NOTICE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("obligation_id", "uvse_finance_mgr_recovery_attempt.obligation_id"),
        _reference("member_id", "uvse_identity.id"),
        _reference("membership_id", "uvse_membership.id"),
        _reference("group_id", "uvse_organization.id"),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        _reference("savings_account_id", "uvse_finance_savings_account.id"),
        _reference("savings_ledger_id", "uvse_finance_account.id"),
        _reference("inbox_id", f"{_INBOX}.id", unique=True),
        _reference("audit_id", "uvse_audit_record.id", unique=True),
        sa.Column("maximum_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        _time("expires_at"),
        _time("created_at", default=True),
        sa.Column(
            "publishing_transaction",
            sa.String(20),
            nullable=False,
            server_default=sa.text("pg_current_xact_id()::text"),
        ),
        _time("observed_at", nullable=True),
        sa.CheckConstraint("membership_version > 0", name="version"),
        sa.CheckConstraint("maximum_minor BETWEEN 1 AND 9000000000000000", name="amount"),
        sa.CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("expires_at > created_at", name="expiry"),
        sa.CheckConstraint("observed_at IS NULL OR observed_at >= created_at", name="observation"),
    )
    op.create_index("ix_mgr_savings_recovery_obligation", _NOTICE, ["obligation_id", "expires_at"])
    op.create_table(
        _MANDATE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _reference("notice_id", f"{_NOTICE}.id", unique=True),
        _reference("authorizing_session_id", "uvse_session.id"),
        sa.Column("authorizing_generation", sa.BigInteger(), nullable=False),
        _time("eligible_at"),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        _reference("authorization_audit_id", "uvse_audit_record.id", unique=True),
        _time("authorized_at", default=True),
        _time("revoked_at", nullable=True),
        _reference("revocation_audit_id", "uvse_audit_record.id", unique=True, nullable=True),
        sa.CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint("authorizing_generation > 0", name="session_generation"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= authorized_at AND revocation_audit_id IS NOT NULL)",
            name="revocation",
        ),
    )
    _install_terms_and_principal()
    _install_guards()


def _install_terms_and_principal() -> None:
    op.execute(f"""
        -- The collection and restoration slice may replace these deny-by-default predicates.
        CREATE FUNCTION uvse_mgr_savings_additional_movement_proven(entry_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_mgr_savings_mandate_applied(mandate_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_mgr_savings_fallback_consumed(obligation_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_NOTICE} notice JOIN {_MANDATE} mandate ON mandate.notice_id = notice.id
                WHERE notice.obligation_id = obligation_ref AND uvse_mgr_savings_mandate_applied(mandate.id)
            )
        $$;

        CREATE FUNCTION uvse_mgr_savings_ordinary_principal(savings_ref uuid, member_ref uuid)
        RETURNS numeric LANGUAGE sql STABLE AS $$
            WITH custody AS (
                SELECT savings.ledger_account_id FROM uvse_finance_savings_account savings
                JOIN uvse_finance_account account ON account.id = savings.ledger_account_id
                WHERE savings.id = savings_ref AND savings.owner_type = 'identity'
                  AND savings.owner_identity_id = member_ref AND savings.purpose = 'personal_savings'
                  AND savings.state = 'active' AND savings.currency = 'KES'
                  AND account.code = 'finance:savings:personal:' || member_ref::text
                  AND account.state = 'active' AND account.currency = 'KES'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_wallet wallet WHERE wallet.ledger_account_id = account.id
                  )
            ),
            evidence AS (
                SELECT CASE entry.direction WHEN 'credit' THEN entry.amount_minor ELSE -entry.amount_minor END AS delta,
                   (coalesce(uvse_mgr_savings_additional_movement_proven(entry.id), false) OR EXISTS (
                      SELECT 1 FROM uvse_finance_journal_batch batch
                      JOIN uvse_audit_record audit ON audit.id = batch.audit_record_id
                      JOIN uvse_finance_journal_entry other ON other.journal_batch_id = batch.id
                      JOIN uvse_finance_account wallet ON wallet.id = other.account_id
                      WHERE batch.id = entry.journal_batch_id AND batch.state = 'posted'
                        AND ((entry.direction = 'credit' AND batch.source_type = 'finance.savings.personal.funding'
                                 AND audit.action = 'finance.savings.personal_funded' AND other.direction = 'debit')
                             OR (entry.direction = 'debit' AND batch.source_type = 'finance.savings.personal.withdrawal'
                                 AND audit.action = 'finance.savings.personal_withdrawn' AND other.direction = 'credit'))
                        AND audit.actor_type = 'user' AND audit.actor_id = member_ref AND audit.outcome = 'success'
                        AND audit.resource_type = 'finance_savings_account' AND audit.resource_id = savings_ref
                        AND audit.details->'amount_minor' = to_jsonb(entry.amount_minor)
                        AND other.amount_minor = entry.amount_minor
                        AND wallet.code = concat_ws(chr(58), 'wallet', 'identity', member_ref::text, 'personal')
                        AND wallet.account_type = 'liability' AND wallet.normal_side = 'credit' AND wallet.currency = 'KES'
                        AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = batch.id) = 2
                   )) AS valid
                FROM custody JOIN uvse_finance_journal_entry entry ON entry.account_id = custody.ledger_account_id
            )
            SELECT totals.principal FROM custody
            CROSS JOIN (SELECT coalesce(sum(delta), 0) AS principal, bool_and(valid) AS valid FROM evidence) totals
            WHERE totals.valid IS DISTINCT FROM false AND totals.principal BETWEEN 0 AND 9223372036854775807
        $$;

        CREATE FUNCTION uvse_mgr_savings_fallback_capacity(obligation_ref uuid, savings_ref uuid)
        RETURNS TABLE(member_id uuid, membership_id uuid, group_id uuid, membership_version integer,
                      savings_ledger_id uuid, maximum_minor numeric)
        LANGUAGE sql VOLATILE AS $$
            SELECT actual.member_id, actual.membership_id, actual.group_id, actual.membership_version,
                   savings.ledger_account_id, least(attempt.remaining_minor, actual.outstanding_minor,
                                                    ordinary.principal, 9000000000000000)
            FROM uvse_mgr_recovery_obligation(obligation_ref) actual
            JOIN uvse_finance_mgr_recovery_attempt attempt ON attempt.obligation_id = obligation_ref
            JOIN uvse_finance_mgr_recovery_notice wallet_notice ON wallet_notice.obligation_id = attempt.obligation_id
            JOIN uvse_audit_record proof ON proof.id = attempt.audit_record_id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = actual.cycle_id
            JOIN uvse_finance_contribution_program program ON program.id = actual.program_id
            JOIN uvse_finance_merry_go_round_round turn ON turn.id = actual.round_id
            JOIN uvse_finance_savings_account savings ON savings.id = savings_ref
            CROSS JOIN LATERAL (SELECT uvse_mgr_savings_ordinary_principal(savings.id, actual.member_id)
                AS principal) ordinary
            WHERE ordinary.principal IS NOT NULL AND actual.due_at < clock_timestamp()
              AND attempt.attempted_at < transaction_timestamp() AND attempt.remaining_minor > 0
              AND attempt.member_id = actual.member_id AND attempt.cycle_id = actual.cycle_id
              AND attempt.program_id = actual.program_id
              AND wallet_notice.membership_id = actual.membership_id AND wallet_notice.group_id = actual.group_id
              AND proof.action = 'finance.contribution.mgr.recovery_attempted'
              AND proof.resource_type = 'mgr_recovery_attempt' AND proof.resource_id = obligation_ref
              AND proof.scope_id = actual.group_id AND proof.actor_type = 'system' AND proof.outcome = 'success'
              AND actual.outstanding_minor > 0
              AND cycle.state = 'active' AND cycle.escrow_account_id = actual.escrow_id
              AND program.state = 'active' AND program.program_type = 'merry_go_round'
              AND turn.state = 'collecting' AND turn.cycle_id = cycle.id AND turn.program_id = program.id
              AND uvse_mgr_penalty_group_current(actual.group_id)
              AND uvse_finance_group_member_current(actual.membership_id, actual.member_id, actual.group_id, clock_timestamp())
        $$;

        CREATE FUNCTION uvse_mgr_savings_notice_terms(notice {_NOTICE}) RETURNS text LANGUAGE sql IMMUTABLE AS $$
            SELECT encode(sha256(convert_to(concat_ws('|', 'uvse.mgr.savings-recovery.v1', notice.id::text,
                notice.obligation_id::text, notice.member_id::text, notice.membership_id::text, notice.group_id::text,
                notice.membership_version::text, notice.savings_account_id::text, notice.savings_ledger_id::text,
                notice.maximum_minor::text, ((extract(epoch FROM notice.expires_at) * 1000000)::bigint)::text
            ), 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_mgr_savings_notice_intact(notice {_NOTICE}) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_INBOX} inbox JOIN uvse_audit_record audit ON audit.id = inbox.audit_record_id
                WHERE inbox.id = notice.inbox_id AND inbox.recipient_id = notice.member_id
                  AND inbox.audience = 'client' AND inbox.notice_kind = '{_KIND}'
                  AND inbox.resource_type = '{_NOTICE_RESOURCE}' AND inbox.resource_id = notice.id
                  AND inbox.organization_id = notice.group_id AND inbox.created_at = notice.created_at
                  AND inbox.message = 'Your ordinary personal savings are the source. The maximum is KES '
                    || (notice.maximum_minor / 100)::text || '.' || lpad((notice.maximum_minor % 100)::text, 2, '0')
                    || '. A separate mandate is required. Recovery can start no sooner than 24 hours after this notice is available.'
                  AND audit.id = notice.audit_id AND audit.actor_type = 'user' AND audit.actor_id = notice.member_id
                  AND audit.action = '{_KIND}' AND audit.outcome = 'success'
                  AND audit.resource_type = inbox.resource_type AND audit.resource_id = inbox.resource_id
                  AND audit.scope_id = inbox.organization_id
                  AND audit.details->'amount_minor' = to_jsonb(notice.maximum_minor)
                  AND audit.details->>'terms_sha256' = 'sha256:' || notice.terms_digest
                  AND notice.terms_digest = uvse_mgr_savings_notice_terms(notice)
            )
        $$;

        CREATE FUNCTION uvse_mgr_savings_notice_session(
            notice {_NOTICE}, actor_ref uuid, session_ref uuid, generation bigint
        ) RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_session login JOIN uvse_identity member ON member.id = login.user_id
                JOIN uvse_membership scope ON scope.id = notice.membership_id
                WHERE login.id = session_ref AND member.id = notice.member_id AND member.id = actor_ref
                    AND member.status = 'active' AND member.security_version = login.security_version
                    AND login.audience = 'client' AND login.purpose = 'business' AND login.membership_id = scope.id
                    AND login.revoked_at IS NULL AND login.created_at <= clock_timestamp()
                    AND login.expires_at > clock_timestamp() AND login.credential_generation = generation
                    AND NOT EXISTS (
                        SELECT 1 FROM uvse_refresh_family family WHERE family.session_id = login.id
                          AND (family.revoked_at IS NOT NULL OR family.idle_expires_at <= clock_timestamp()
                          OR family.absolute_expires_at <= clock_timestamp()
                          OR family.version <> login.credential_generation
                          OR family.security_version <> login.security_version)
                    )
                    AND scope.user_id = actor_ref AND scope.version = notice.membership_version
                    AND uvse_mgr_penalty_group_current(notice.group_id)
                    AND uvse_finance_group_member_current(scope.id, actor_ref, notice.group_id, clock_timestamp())
            )
        $$;

        CREATE FUNCTION uvse_mgr_savings_notice_visible(
            inbox_ref uuid, actor_ref uuid, session_ref uuid, generation bigint
        ) RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_NOTICE} notice WHERE notice.inbox_id = inbox_ref
                  AND uvse_mgr_savings_notice_session(notice, actor_ref, session_ref, generation)
                  AND uvse_mgr_savings_notice_intact(notice)
            )
        $$;
    """)


def _install_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_savings_notice() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz;
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF OLD.observed_at IS NOT NULL OR NEW.observed_at IS NULL
                    OR (to_jsonb(NEW) - 'observed_at') IS DISTINCT FROM (to_jsonb(OLD) - 'observed_at')
                    OR OLD.publishing_transaction = pg_current_xact_id()::text
                    OR NOT pg_visible_in_snapshot(OLD.publishing_transaction::xid8, pg_current_snapshot())
                    OR NOT uvse_mgr_savings_notice_intact(OLD)
                    OR NOT uvse_finance_group_member_current(OLD.membership_id, OLD.member_id, OLD.group_id, clock_timestamp())
                    OR NOT uvse_mgr_penalty_group_current(OLD.group_id)
                THEN
                    RAISE EXCEPTION 'MGR savings notice requires a separate observation of committed inbox evidence'
                        USING ERRCODE = '23514';
                END IF;
                NEW.observed_at := clock_timestamp();
                RETURN NEW;
            END IF;

            PERFORM 1 FROM uvse_finance_contribution_cycle_participation
                WHERE id = NEW.obligation_id FOR UPDATE;
            PERFORM 1 FROM uvse_finance_savings_account WHERE id = NEW.savings_account_id FOR SHARE NOWAIT;
            PERFORM 1 FROM uvse_finance_account WHERE id = NEW.savings_ledger_id FOR SHARE NOWAIT;
            checked_at := clock_timestamp();
            NEW.publishing_transaction := pg_current_xact_id()::text;
            SELECT created_at INTO STRICT NEW.created_at FROM {_INBOX} WHERE id = NEW.inbox_id;
            IF NEW.observed_at IS NOT NULL OR NOT NEW.created_at BETWEEN transaction_timestamp() AND checked_at
                OR NEW.expires_at <= checked_at + interval '24 hours'
                OR NOT uvse_mgr_savings_notice_intact(NEW)
                OR uvse_mgr_savings_fallback_consumed(NEW.obligation_id)
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_mgr_savings_fallback_capacity(NEW.obligation_id, NEW.savings_account_id) allowed
                    WHERE (allowed.member_id, allowed.membership_id, allowed.group_id, allowed.membership_version,
                           allowed.savings_ledger_id) =
                          (NEW.member_id, NEW.membership_id, NEW.group_id, NEW.membership_version, NEW.savings_ledger_id)
                      AND NEW.maximum_minor <= allowed.maximum_minor
                )
            THEN
                RAISE EXCEPTION 'MGR savings notice requires exact qualifying wallet shortfall and ordinary custody'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_mandate() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            notice {_NOTICE}%ROWTYPE;
            audit_ref uuid;
            action_name text;
            checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT notice FROM {_NOTICE} WHERE id = NEW.notice_id;
            PERFORM 1 FROM uvse_finance_contribution_cycle_participation
                WHERE id = notice.obligation_id FOR UPDATE;
            SELECT * INTO STRICT notice FROM {_NOTICE} WHERE id = NEW.notice_id FOR SHARE;
            IF TG_OP = 'INSERT' THEN
                PERFORM 1 FROM uvse_finance_savings_account WHERE id = notice.savings_account_id FOR SHARE NOWAIT;
                PERFORM 1 FROM uvse_finance_account WHERE id = notice.savings_ledger_id FOR SHARE NOWAIT;
                checked_at := clock_timestamp();
                NEW.authorized_at := checked_at;
                audit_ref := NEW.authorization_audit_id;
                action_name := 'finance.contribution.mgr.savings_mandate_authorized';
                IF NEW.revoked_at IS NOT NULL OR NEW.revocation_audit_id IS NOT NULL
                    OR notice.observed_at IS NULL OR NEW.eligible_at <> notice.observed_at + interval '24 hours'
                    OR notice.expires_at <= greatest(NEW.eligible_at, checked_at)
                    OR NEW.terms_digest <> notice.terms_digest OR NOT uvse_mgr_savings_notice_intact(notice)
                    OR uvse_mgr_savings_fallback_consumed(notice.obligation_id)
                    OR NOT uvse_mgr_savings_notice_session(
                        notice, notice.member_id, NEW.authorizing_session_id, NEW.authorizing_generation
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_mfa_session_proof proof
                        JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                        JOIN uvse_identity member ON member.id = notice.member_id
                        WHERE proof.session_id = NEW.authorizing_session_id AND proof.user_id = notice.member_id
                          AND proof.audience = 'client' AND proof.method = 'totp'
                          AND proof.security_version = member.security_version
                          AND factor.user_id = member.id AND factor.state = 'verified' AND factor.revision = proof.factor_revision
                          AND proof.verified_at <= checked_at AND proof.verified_at + interval '300 seconds' > checked_at
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_mgr_savings_fallback_capacity(notice.obligation_id, notice.savings_account_id) allowed
                        WHERE (allowed.member_id, allowed.membership_id, allowed.group_id, allowed.membership_version,
                               allowed.savings_ledger_id) =
                              (notice.member_id, notice.membership_id, notice.group_id,
                               notice.membership_version, notice.savings_ledger_id)
                          AND notice.maximum_minor <= allowed.maximum_minor
                    )
                    OR EXISTS (
                        SELECT 1 FROM {_NOTICE} other JOIN {_MANDATE} active ON active.notice_id = other.id
                        WHERE other.obligation_id = notice.obligation_id AND active.revoked_at IS NULL
                          AND other.expires_at > checked_at
                    )
                THEN
                    RAISE EXCEPTION 'MGR savings mandate requires exact committed notice, proof and ordinary custody'
                        USING ERRCODE = '23514';
                END IF;
            ELSE
                checked_at := clock_timestamp();
                IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
                    OR uvse_mgr_savings_mandate_applied(OLD.id)
                    OR (to_jsonb(NEW) - ARRAY['revoked_at','revocation_audit_id']) IS DISTINCT FROM
                       (to_jsonb(OLD) - ARRAY['revoked_at','revocation_audit_id'])
                THEN
                    RAISE EXCEPTION 'MGR savings mandate terms and revocation are immutable' USING ERRCODE = '23514';
                END IF;
                NEW.revoked_at := checked_at;
                audit_ref := NEW.revocation_audit_id;
                action_name := 'finance.contribution.mgr.savings_mandate_revoked';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                JOIN uvse_audit_record pin ON pin.request_id = audit.request_id AND pin.occurred_at = audit.occurred_at
                WHERE audit.id = audit_ref AND audit.action = action_name AND audit.actor_type = 'user'
                  AND audit.actor_id = notice.member_id AND audit.outcome = 'success'
                  AND audit.resource_type = '{_MANDATE_RESOURCE}' AND audit.resource_id = NEW.id
                  AND audit.scope_id = notice.group_id AND audit.occurred_at = transaction_timestamp()
                  AND audit.details->'amount_minor' = to_jsonb(notice.maximum_minor)
                  AND audit.details->>'terms_sha256' = 'sha256:' || notice.terms_digest
                  AND pin.action = 'wallet_pin.verified' AND pin.resource_type = 'wallet_pin'
                  AND pin.resource_id = notice.member_id AND pin.actor_type = 'user'
                  AND pin.actor_id = notice.member_id AND pin.outcome = 'success'
            ) THEN
                RAISE EXCEPTION 'MGR savings mandate requires exact private audit and Wallet PIN proof'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_inbox() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.notice_kind = '{_KIND}' THEN
                    RAISE EXCEPTION 'MGR savings inbox evidence is retained' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF (OLD.notice_kind = '{_KIND}' OR NEW.notice_kind = '{_KIND}') AND
                (to_jsonb(OLD) - ARRAY['read_at','archived_at']) IS DISTINCT FROM
                (to_jsonb(NEW) - ARRAY['read_at','archived_at'])
            THEN
                RAISE EXCEPTION 'MGR savings inbox evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_inbox_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_NOTICE} notice WHERE notice.inbox_id = NEW.id
                    AND uvse_mgr_savings_notice_intact(notice)
            ) THEN
                RAISE EXCEPTION 'MGR savings inbox requires the original exact notice' USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;
    """)
    for table, name in ((_NOTICE, "notice"), (_MANDATE, "mandate")):
        op.execute(
            f"CREATE TRIGGER mgr_savings_recovery_{name}_proof BEFORE INSERT OR UPDATE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_{name}()"
        )
        op.execute(
            f"CREATE TRIGGER mgr_savings_recovery_{name}_retain BEFORE DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history()"
        )
        op.execute(
            f"CREATE TRIGGER mgr_savings_recovery_{name}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history()"
        )
    op.execute(
        f"CREATE TRIGGER mgr_savings_recovery_inbox_keep BEFORE UPDATE OR DELETE ON {_INBOX} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_inbox()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER mgr_savings_recovery_inbox_has_notice AFTER INSERT ON {_INBOX} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.notice_kind = '{_KIND}') "
        "EXECUTE FUNCTION uvse_guard_mgr_savings_inbox_receipt()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_NOTICE}, {_MANDATE}, {_INBOX} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_NOTICE}) OR "
            f"EXISTS (SELECT 1 FROM {_INBOX} WHERE notice_kind = '{_KIND}')"
        )
    ):
        raise RuntimeError("MGR savings recovery history must be retained")
    previous, operator, terminal = _inbox_expression()[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_KIND}'::text)":
        raise RuntimeError("MGR savings inbox notice constraint has changed")
    for table, trigger in (
        (_INBOX, "mgr_savings_recovery_inbox_has_notice"),
        (_INBOX, "mgr_savings_recovery_inbox_keep"),
        (_NOTICE, "mgr_savings_recovery_notice_proof"),
        (_MANDATE, "mgr_savings_recovery_mandate_proof"),
    ):
        op.execute(f"DROP TRIGGER {trigger} ON {table}")
    for function in (
        "uvse_guard_mgr_savings_inbox_receipt()",
        "uvse_guard_mgr_savings_inbox()",
        "uvse_guard_mgr_savings_mandate()",
        "uvse_guard_mgr_savings_notice()",
        "uvse_mgr_savings_notice_visible(uuid, uuid, uuid, bigint)",
        f"uvse_mgr_savings_notice_session({_NOTICE}, uuid, uuid, bigint)",
        f"uvse_mgr_savings_notice_intact({_NOTICE})",
        f"uvse_mgr_savings_notice_terms({_NOTICE})",
        "uvse_mgr_savings_fallback_capacity(uuid, uuid)",
        "uvse_mgr_savings_ordinary_principal(uuid, uuid)",
        "uvse_mgr_savings_fallback_consumed(uuid)",
        "uvse_mgr_savings_additional_movement_proven(uuid)",
        "uvse_mgr_savings_mandate_applied(uuid)",
    ):
        op.execute(f"DROP FUNCTION {function}")
    op.drop_table(_MANDATE)
    op.drop_table(_NOTICE)
    _inbox_check(previous)
