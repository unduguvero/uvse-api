"""Retain private post-deadline notice, observed visibility, and exact recovery consent."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0115_mgr_recovery_notice_mandate"
down_revision: str | None = "0112_group_mgr_penalty_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE = "uvse_finance_mgr_recovery_notice"
_VISIBLE = "uvse_finance_mgr_recovery_visibility"
_MANDATE = "uvse_finance_mgr_recovery_mandate"
_ASSIGNMENT = "uvse_finance_contribution_cycle_participation"
_ASSESSMENT = "uvse_finance_group_penalty_assessment"
_INBOX = "uvse_notification_inbox"
_INBOX_CHECK = "ck_uvse_notification_inbox_notice_kind"
_KIND = "finance.contribution.mgr.recovery_notice"
_NOTICE_RESOURCE = "finance_contribution_cycle_participation"
_MANDATE_RESOURCE = "finance_mgr_recovery_mandate"


def _uuid(
    name: str, target: str | None = None, *, primary: bool = False, nullable: bool = False
) -> sa.Column[UUID]:
    references = [sa.ForeignKey(target, ondelete="RESTRICT")] if target else []
    return sa.Column(name, sa.Uuid(), *references, primary_key=primary, nullable=nullable)


def _time(name: str, *, default: bool = False, nullable: bool = False) -> sa.Column[datetime]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.text("clock_timestamp()") if default else None,
    )


def _check(table: str, name: str, value: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(value, name=op.f(f"ck_{table}_{name}"))


def _inbox_expression() -> str:
    existing = op.get_bind().scalar(
        sa.text("""
        SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint
        WHERE conname = :name AND conrelid = 'uvse_notification_inbox'::regclass
    """),
        {"name": _INBOX_CHECK},
    )
    if not isinstance(existing, str):
        raise RuntimeError("notification notice-kind constraint is missing")
    return existing


def _replace_inbox_check(expression: str) -> None:
    op.drop_constraint(op.f(_INBOX_CHECK), _INBOX, type_="check")
    op.create_check_constraint(op.f(_INBOX_CHECK), _INBOX, expression)


def upgrade() -> None:
    _replace_inbox_check(f"({_inbox_expression()}) OR notice_kind = '{_KIND}'")
    op.create_table(
        _NOTICE,
        _uuid("obligation_id", f"{_ASSESSMENT}.cycle_participation_id", primary=True),
        _uuid("member_id"),
        _uuid("membership_id"),
        _uuid("group_id", "uvse_organization.id"),
        _uuid("program_id", "uvse_finance_contribution_program.id"),
        _uuid("cycle_id", "uvse_finance_contribution_cycle.id"),
        _uuid("participation_id", "uvse_finance_contribution_participation.id"),
        _uuid("round_id", "uvse_finance_merry_go_round_round.id"),
        _uuid("branch_id", "uvse_organization.id"),
        _uuid("escrow_id", "uvse_finance_contribution_escrow.id"),
        _time("due_at"),
        _uuid("inbox_id", f"{_INBOX}.id"),
        _uuid("audit_record_id", "uvse_audit_record.id"),
        _time("inbox_created_at", default=True),
        sa.Column(
            "publishing_transaction",
            sa.String(20),
            server_default=sa.text("pg_current_xact_id()::text"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_recovery_notice_member",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("inbox_id", name="uq_mgr_recovery_notice_inbox"),
        sa.UniqueConstraint("audit_record_id", name="uq_mgr_recovery_notice_audit"),
    )
    op.create_table(
        _VISIBLE,
        _uuid("obligation_id", f"{_NOTICE}.obligation_id", primary=True),
        _time("observed_at", default=True),
    )
    op.create_table(
        _MANDATE,
        _uuid("id", primary=True),
        _uuid("obligation_id", f"{_VISIBLE}.obligation_id"),
        _uuid("wallet_id"),
        _uuid("member_id"),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        sa.Column("assigned_minor", sa.BigInteger(), nullable=False),
        sa.Column("outstanding_minor", sa.BigInteger(), nullable=False),
        sa.Column("maximum_minor", sa.BigInteger(), nullable=False),
        _time("eligible_at"),
        _time("expires_at"),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        _uuid("authorization_audit_id", "uvse_audit_record.id"),
        _time("authorized_at", default=True),
        _time("revoked_at", nullable=True),
        _uuid("revocation_audit_id", "uvse_audit_record.id", nullable=True),
        sa.ForeignKeyConstraint(
            ["wallet_id", "member_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name="fk_mgr_recovery_mandate_wallet_owner",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("authorization_audit_id", name="uq_mgr_recovery_mandate_authorization"),
        sa.UniqueConstraint("revocation_audit_id", name="uq_mgr_recovery_mandate_revocation"),
        _check(_MANDATE, "membership_version", "membership_version > 0"),
        _check(
            _MANDATE,
            "amounts",
            "maximum_minor > 0 AND maximum_minor <= outstanding_minor AND outstanding_minor <= assigned_minor",
        ),
        _check(_MANDATE, "digest", "terms_digest ~ '^[a-f0-9]{64}$'"),
        _check(_MANDATE, "window", "expires_at > greatest(eligible_at, authorized_at)"),
        _check(
            _MANDATE,
            "revocation",
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR (revoked_at >= authorized_at AND revocation_audit_id IS NOT NULL AND revoked_at IS NOT NULL)",
        ),
    )
    _install_scope_and_notice()
    _install_mandate()
    for table in (_NOTICE, _VISIBLE, _MANDATE):
        actions = "DELETE" if table == _MANDATE else "UPDATE OR DELETE"
        op.execute(
            f"CREATE TRIGGER trg_mgr_recovery_immutable BEFORE {actions} ON {table} FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history()"
        )
        op.execute(
            f"CREATE TRIGGER trg_mgr_recovery_no_truncate BEFORE TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history()"
        )


def _install_scope_and_notice() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_recovery_obligation(assignment_ref uuid)
        RETURNS TABLE (program_id uuid, cycle_id uuid, participation_id uuid, round_id uuid,
                       branch_id uuid, escrow_id uuid, membership_id uuid, member_id uuid,
                       group_id uuid, membership_version integer, due_at timestamptz, assigned_minor bigint,
                       outstanding_minor bigint)
        LANGUAGE sql STABLE AS $$
            SELECT program.id, cycle.id, member.id, turn.id, branch.id, escrow.id,
                   recipient.membership_id, recipient.identity_id,
                   program.scope_organization_id, roster_member.version, cycle.due_at, assignment.assigned_minor,
                   (assignment.assigned_minor - payments.total)::bigint
            FROM {_ASSIGNMENT} assignment
            JOIN {_ASSESSMENT} assessment ON assessment.cycle_participation_id = assignment.id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = assignment.cycle_id
            JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
            JOIN uvse_organization group_row ON group_row.id = program.scope_organization_id AND group_row.kind = 'group'
            JOIN uvse_organization cbo ON cbo.id = group_row.parent_id AND cbo.kind = 'cbo'
            JOIN uvse_organization branch ON branch.id = cbo.parent_id AND branch.kind = 'branch'
            JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                AND escrow.branch_organization_id = branch.id AND escrow.branch_organization_kind = 'branch'
                AND escrow.currency = 'KES' AND escrow.state = 'active'
            JOIN uvse_finance_account escrow_ledger ON escrow_ledger.id = escrow.ledger_account_id
                AND escrow_ledger.code = 'finance:contribution:escrow:branch:' || branch.id
                AND escrow_ledger.account_type = 'liability' AND escrow_ledger.normal_side = 'credit'
                AND escrow_ledger.state = 'active' AND escrow_ledger.currency = 'KES'
            JOIN uvse_finance_contribution_participation member ON member.id = assignment.participation_id
                AND member.program_id = program.id AND member.identity_id = assessment.member_id
            JOIN uvse_finance_merry_go_round_round turn ON turn.cycle_id = cycle.id
                AND turn.program_id = program.id AND turn.state = 'collecting'
            JOIN uvse_finance_merry_go_round_recipient assigned ON assigned.program_id = program.id AND assigned.id = turn.recipient_id
            JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.program_id = program.id
                AND recipient.rotation_number = assigned.rotation_number AND recipient.identity_id = member.identity_id
            JOIN uvse_membership roster_member ON roster_member.id = recipient.membership_id
                AND roster_member.user_id = recipient.identity_id AND roster_member.group_id = program.scope_organization_id
            JOIN LATERAL (
                SELECT coalesce(sum(allocation.amount_minor), 0) AS total
                FROM uvse_finance_contribution_payment_allocation allocation
                WHERE allocation.cycle_id = cycle.id AND allocation.participation_id = member.id
            ) payments ON true
            WHERE assignment.id = assignment_ref AND assignment.state = 'enrolled'
                AND member.state = 'approved' AND member.target_type = 'member'
                AND cycle.state IN ('active','expired') AND cycle.escrow_account_id IS NOT NULL
                AND program.program_type = 'merry_go_round' AND program.owner_type = 'organization'
                AND program.owner_organization_id = program.scope_organization_id
                AND program.state IN ('active','paused') AND assignment.assigned_minor > payments.total
                AND assessment.group_id = program.scope_organization_id AND assessment.due_at = cycle.due_at
                AND uvse_mgr_penalty_group_current(program.scope_organization_id)
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.resource_type = 'finance_contribution_cycle'
                      AND audit.resource_id = cycle.id AND audit.scope_id = program.scope_organization_id
                      AND audit.actor_type = 'system' AND audit.action = 'finance.contribution.cycle_expired'
                      AND audit.outcome = 'success'
                ) AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_refund refund
                    JOIN uvse_finance_contribution_payment_allocation allocation ON allocation.id = refund.payment_allocation_id
                    WHERE allocation.cycle_id = cycle.id AND allocation.participation_id = member.id
                )
        $$;

        CREATE FUNCTION uvse_mgr_recovery_inbox_intact(assignment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_NOTICE} notice
                JOIN {_INBOX} inbox ON inbox.id = notice.inbox_id
                JOIN uvse_audit_record proof ON proof.id = notice.audit_record_id
                WHERE notice.obligation_id = assignment_ref AND inbox.recipient_id = notice.member_id
                    AND inbox.audience = 'client' AND inbox.notice_kind = '{_KIND}'
                    AND inbox.resource_type = '{_NOTICE_RESOURCE}' AND inbox.resource_id = notice.obligation_id
                    AND inbox.organization_id = notice.group_id AND inbox.audit_record_id = proof.id
                    AND inbox.created_at = notice.inbox_created_at AND inbox.created_at > notice.due_at
                    AND proof.actor_type = 'system' AND proof.outcome = 'success' AND proof.action = '{_KIND}'
                    AND proof.resource_type = '{_NOTICE_RESOURCE}' AND proof.resource_id = notice.obligation_id
                    AND proof.scope_id = notice.group_id
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_recovery_inbox() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.notice_kind = '{_KIND}' THEN
                    RAISE EXCEPTION 'MGR recovery inbox evidence is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF (OLD.notice_kind = '{_KIND}' OR NEW.notice_kind = '{_KIND}')
                AND (to_jsonb(OLD) - ARRAY['read_at','archived_at']) IS DISTINCT FROM
                    (to_jsonb(NEW) - ARRAY['read_at','archived_at'])
            THEN
                RAISE EXCEPTION 'MGR recovery inbox evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_recovery_inbox_immutable BEFORE UPDATE OR DELETE ON {_INBOX}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_recovery_inbox();

        CREATE FUNCTION uvse_mgr_recovery_notice_visible(inbox_ref uuid, actor_ref uuid, session_ref uuid, generation integer)
        RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_NOTICE} notice
                JOIN uvse_session login ON login.id = session_ref AND login.user_id = notice.member_id
                JOIN uvse_identity account ON account.id = login.user_id
                WHERE notice.inbox_id = inbox_ref AND notice.member_id = actor_ref
                    AND login.audience = 'client' AND login.purpose = 'business'
                    AND login.membership_id = notice.membership_id
                    AND login.credential_generation = generation
                    AND login.security_version = account.security_version AND login.revoked_at IS NULL
                    AND login.expires_at > clock_timestamp()
                    AND uvse_mgr_recovery_inbox_intact(notice.obligation_id)
                    AND uvse_mgr_penalty_group_current(notice.group_id)
                    AND uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, clock_timestamp())
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_recovery_notice() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz := clock_timestamp();
        BEGIN
            NEW.publishing_transaction := pg_current_xact_id()::text;
            SELECT created_at INTO STRICT NEW.inbox_created_at FROM {_INBOX} WHERE id = NEW.inbox_id;
            IF NOT uvse_finance_group_member_current(NEW.membership_id, NEW.member_id, NEW.group_id, checked_at)
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_mgr_recovery_obligation(NEW.obligation_id) obligation
                   JOIN {_INBOX} inbox ON inbox.id = NEW.inbox_id
                   JOIN uvse_audit_record proof ON proof.id = NEW.audit_record_id
                   WHERE obligation.group_id = NEW.group_id AND obligation.member_id = NEW.member_id
                       AND obligation.membership_id = NEW.membership_id AND obligation.due_at = NEW.due_at
                       AND (obligation.program_id, obligation.cycle_id, obligation.participation_id, obligation.round_id,
                            obligation.branch_id, obligation.escrow_id) =
                           (NEW.program_id, NEW.cycle_id, NEW.participation_id, NEW.round_id, NEW.branch_id, NEW.escrow_id)
                       AND inbox.created_at > NEW.due_at AND inbox.created_at <= checked_at
                       AND inbox.audit_record_id = proof.id
                       AND inbox.recipient_id = NEW.member_id AND inbox.organization_id = NEW.group_id
                       AND inbox.audience = 'client' AND inbox.notice_kind = '{_KIND}'
                       AND inbox.resource_type = '{_NOTICE_RESOURCE}' AND inbox.resource_id = NEW.obligation_id
                       AND proof.actor_type = 'system' AND proof.outcome = 'success'
                       AND proof.resource_type = '{_NOTICE_RESOURCE}' AND proof.resource_id = NEW.obligation_id
                       AND proof.scope_id = NEW.group_id AND proof.action = '{_KIND}'
               ) THEN
                RAISE EXCEPTION 'Invalid MGR recovery notice evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_recovery_notice_proof BEFORE INSERT ON {_NOTICE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_recovery_notice();

        CREATE FUNCTION uvse_guard_mgr_recovery_visibility() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.observed_at := clock_timestamp();
            IF NOT EXISTS (
                SELECT 1 FROM {_NOTICE} notice JOIN {_INBOX} inbox ON inbox.id = notice.inbox_id
                WHERE notice.obligation_id = NEW.obligation_id
                    AND notice.publishing_transaction <> pg_current_xact_id()::text
                    AND pg_visible_in_snapshot(notice.publishing_transaction::xid8, pg_current_snapshot())
                    AND NEW.observed_at >= inbox.created_at AND NEW.observed_at > notice.due_at
                    AND uvse_mgr_recovery_inbox_intact(notice.obligation_id)
                    AND uvse_mgr_penalty_group_current(notice.group_id)
                    AND uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, NEW.observed_at)
            ) THEN
                RAISE EXCEPTION 'MGR recovery notice must be available from a committed transaction' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_recovery_visibility_proof BEFORE INSERT ON {_VISIBLE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_recovery_visibility();
        """)


def _install_mandate() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_recovery_mandate() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            notice {_NOTICE};
            checked_at timestamptz;
            evidence uuid;
            event_name text;
        BEGIN
            PERFORM 1 FROM {_ASSIGNMENT} WHERE id = NEW.obligation_id FOR UPDATE;
            SELECT * INTO STRICT notice FROM {_NOTICE} WHERE obligation_id = NEW.obligation_id;
            checked_at := clock_timestamp();
            IF NEW.member_id <> notice.member_id OR NOT uvse_mgr_penalty_group_current(notice.group_id)
                OR NOT uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, checked_at)
            THEN
                RAISE EXCEPTION 'Invalid MGR recovery mandate member' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                NEW.authorized_at := checked_at;
                evidence := NEW.authorization_audit_id;
                event_name := 'authorized';
                IF NEW.revoked_at IS NOT NULL OR NEW.revocation_audit_id IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_mgr_recovery_obligation(NEW.obligation_id) obligation
                        JOIN {_VISIBLE} visibility ON visibility.obligation_id = NEW.obligation_id
                        JOIN uvse_finance_wallet wallet ON wallet.id = NEW.wallet_id
                        JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                        WHERE obligation.due_at = notice.due_at AND obligation.member_id = notice.member_id
                            AND (obligation.program_id, obligation.cycle_id, obligation.participation_id, obligation.round_id,
                                 obligation.branch_id, obligation.escrow_id) =
                                (notice.program_id, notice.cycle_id, notice.participation_id, notice.round_id, notice.branch_id, notice.escrow_id)
                            AND obligation.membership_id = notice.membership_id AND obligation.group_id = notice.group_id
                            AND uvse_mgr_recovery_inbox_intact(notice.obligation_id)
                            AND obligation.membership_version = NEW.membership_version
                            AND obligation.assigned_minor = NEW.assigned_minor
                            AND obligation.outstanding_minor = NEW.outstanding_minor
                            AND NEW.eligible_at = visibility.observed_at + interval '24 hours'
                            AND wallet.identity_id = NEW.member_id AND wallet.purpose = 'personal'
                            AND wallet.currency = 'KES' AND wallet.state = 'active'
                            AND account.code = concat('wallet:identity:', wallet.identity_id, ':', 'personal')
                            AND account.state = 'active' AND account.currency = 'KES'
                            AND account.account_type = 'liability' AND account.normal_side = 'credit'
                    ) OR EXISTS (
                        SELECT 1 FROM {_MANDATE} prior WHERE prior.obligation_id = NEW.obligation_id
                            AND prior.revoked_at IS NULL AND prior.expires_at > checked_at
                    ) OR NEW.terms_digest <> encode(sha256(convert_to(replace(json_build_array(
                        'uvse-mgr-own-wallet-recovery-v1', NEW.obligation_id, notice.group_id,
                        notice.membership_id, notice.member_id, NEW.wallet_id, notice.inbox_id,
                        notice.program_id, notice.cycle_id, notice.participation_id, notice.round_id,
                        notice.branch_id, notice.escrow_id,
                        NEW.membership_version,
                        to_char(notice.due_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00',
                        NEW.assigned_minor, NEW.outstanding_minor, NEW.maximum_minor, 'KES',
                        to_char(NEW.eligible_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00',
                        to_char(NEW.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00'
                    )::text, ' ', ''), 'UTF8')), 'hex') THEN
                    RAISE EXCEPTION 'Invalid exact MGR recovery mandate' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.revoked_at IS NOT NULL OR NEW.revocation_audit_id IS NULL
                    OR (to_jsonb(OLD) - ARRAY['revoked_at','revocation_audit_id'])
                       IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['revoked_at','revocation_audit_id'])
                THEN
                    RAISE EXCEPTION 'MGR recovery mandate is immutable except for one revocation' USING ERRCODE = '23514';
                END IF;
                NEW.revoked_at := checked_at;
                evidence := NEW.revocation_audit_id;
                event_name := 'revoked';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record proof
                WHERE proof.id = evidence AND proof.actor_type = 'user' AND proof.actor_id = NEW.member_id
                    AND proof.resource_type = '{_MANDATE_RESOURCE}' AND proof.resource_id = NEW.id
                    AND proof.scope_id = notice.group_id AND proof.outcome = 'success'
                    AND proof.action = 'finance.contribution.mgr.recovery_mandate_' || event_name
                    AND proof.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
                    AND proof.details -> 'amount_minor' = to_jsonb(NEW.maximum_minor)
            ) THEN
                RAISE EXCEPTION 'Missing MGR recovery mandate audit' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_recovery_mandate_proof BEFORE INSERT OR UPDATE ON {_MANDATE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_recovery_mandate();
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_INBOX}, {_NOTICE}, {_VISIBLE}, {_MANDATE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS(SELECT 1 FROM {_NOTICE}) OR EXISTS(SELECT 1 FROM {_INBOX} WHERE notice_kind = :kind)"
        ),
        {"kind": _KIND},
    ):
        raise RuntimeError("MGR recovery notice and mandate history must be retained")
    op.execute(f"DROP TRIGGER trg_mgr_recovery_inbox_immutable ON {_INBOX}")
    op.drop_table(_MANDATE)
    op.drop_table(_VISIBLE)
    op.drop_table(_NOTICE)
    for signature in (
        "uvse_guard_mgr_recovery_mandate()",
        "uvse_guard_mgr_recovery_visibility()",
        "uvse_guard_mgr_recovery_notice()",
        "uvse_mgr_recovery_notice_visible(uuid, uuid, uuid, integer)",
        "uvse_guard_mgr_recovery_inbox()",
        "uvse_mgr_recovery_inbox_intact(uuid)",
        "uvse_mgr_recovery_obligation(uuid)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
    previous, operator, terminal = _inbox_expression()[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_KIND}'::text)":
        raise RuntimeError("MGR recovery notice constraint has changed")
    _replace_inbox_check(previous)
