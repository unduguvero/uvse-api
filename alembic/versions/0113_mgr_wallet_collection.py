"""Bind one revocable predeadline MGR collection to an exact wallet installment."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0113_mgr_wallet_collection"
down_revision: str | None = "0112_group_mgr_penalty_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MANDATE = "uvse_finance_mgr_wallet_mandate"
_SNAPSHOT = "uvse_finance_contribution_cycle_participation"
_ADMISSION = "uvse_mgr_installment_admission"
_PAYMENT = "uvse_finance_contribution_payment_command"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_GUARD = "uvse_mgr_wallet_mandate_evidence"
_PAYMENT_GUARD = "uvse_mgr_wallet_collection_payment_evidence"
_RETAIN_PAYMENT = "uvse_mgr_wallet_collection_retain_payment"


def _add_installment_admission() -> None:
    op.add_column(_SNAPSHOT, sa.Column("mgr_admitted_at", sa.DateTime(timezone=True)))
    op.add_column(_SNAPSHOT, sa.Column("mgr_admission_audit_id", sa.Uuid()))
    op.add_column(_SNAPSHOT, sa.Column("mgr_admission_membership_id", sa.Uuid()))
    op.create_foreign_key(
        op.f(f"fk_{_SNAPSHOT}_mgr_admission_audit_id_uvse_audit_record"),
        _SNAPSHOT,
        "uvse_audit_record",
        ["mgr_admission_audit_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        op.f(f"fk_{_SNAPSHOT}_mgr_admission_membership_id_uvse_membership"),
        _SNAPSHOT,
        "uvse_membership",
        ["mgr_admission_membership_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "mgr_admission",
        _SNAPSHOT,
        "num_nonnulls(mgr_admitted_at, mgr_admission_audit_id, mgr_admission_membership_id) IN (0, 3)",
    )
    op.execute(f"""
        CREATE FUNCTION {_ADMISSION}_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.mgr_admitted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'MGR installment admission is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            ELSIF TG_OP = 'INSERT' THEN
                IF NEW.mgr_admitted_at IS NOT NULL OR NEW.mgr_admission_audit_id IS NOT NULL
                   OR NEW.mgr_admission_membership_id IS NOT NULL THEN
                    RAISE EXCEPTION 'MGR installment admission requires its source transaction'
                        USING ERRCODE = '23514';
                END IF;
            ELSIF OLD.mgr_admitted_at IS NOT NULL THEN
                IF ROW(NEW.id, NEW.cycle_id, NEW.participation_id, NEW.assigned_minor, NEW.created_at,
                       NEW.mgr_admitted_at, NEW.mgr_admission_audit_id, NEW.mgr_admission_membership_id)
                   IS DISTINCT FROM
                   ROW(OLD.id, OLD.cycle_id, OLD.participation_id, OLD.assigned_minor, OLD.created_at,
                       OLD.mgr_admitted_at, OLD.mgr_admission_audit_id, OLD.mgr_admission_membership_id)
                THEN
                    RAISE EXCEPTION 'MGR installment admission is immutable' USING ERRCODE = '23514';
                END IF;
            ELSIF pg_trigger_depth() = 1 AND (
                NEW.mgr_admitted_at IS NOT NULL OR NEW.mgr_admission_audit_id IS NOT NULL
                OR NEW.mgr_admission_membership_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'MGR installment admission requires its source transaction'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute(f"""
        CREATE TRIGGER {_ADMISSION}_guard BEFORE INSERT OR UPDATE OR DELETE ON {_SNAPSHOT}
        FOR EACH ROW EXECUTE FUNCTION {_ADMISSION}_guard()
    """)
    op.execute(f"""
        CREATE FUNCTION {_ADMISSION}_capture() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE proof_id uuid;
        DECLARE member_id uuid;
        BEGIN
            SELECT audit.id, roster.membership_id INTO proof_id, member_id
            FROM {_SNAPSHOT} snapshot
            JOIN uvse_finance_contribution_participation participant
              ON participant.id = snapshot.participation_id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = snapshot.cycle_id
            JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
            JOIN uvse_finance_merry_go_round_round round
              ON round.cycle_id = cycle.id AND round.program_id = program.id
            JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.id = round.recipient_id
            JOIN uvse_finance_merry_go_round_recipient roster
              ON roster.program_id = program.id AND roster.rotation_number = recipient.rotation_number
             AND roster.identity_id = participant.identity_id
            JOIN uvse_membership membership ON membership.id = roster.membership_id
              AND membership.user_id = roster.identity_id
            JOIN uvse_audit_record audit ON audit.scope_id = program.scope_organization_id
              AND audit.outcome = 'success' AND audit.occurred_at = snapshot.created_at
              AND audit.xmin = snapshot.xmin
            WHERE snapshot.id = NEW.id AND participant.program_id = program.id
              AND participant.state = 'approved' AND NEW.state = 'enrolled'
              AND program.program_type = 'merry_go_round'
              AND membership.group_id = program.scope_organization_id
              AND (
                (round.round_number = 1 AND audit.actor_type = 'user'
                 AND audit.actor_id = roster.approved_by
                 AND audit.action = 'finance.contribution.merry_go_round_approved'
                 AND audit.resource_type = 'finance_merry_go_round_round'
                 AND audit.resource_id = round.id)
                OR
                (audit.actor_type = 'system'
                 AND audit.action = 'finance.contribution.cycle_prepared'
                 AND audit.resource_type = 'finance_contribution_cycle'
                 AND audit.resource_id = cycle.id)
              )
            ORDER BY audit.id LIMIT 1;
            IF proof_id IS NOT NULL THEN
                UPDATE {_SNAPSHOT}
                SET mgr_admitted_at = clock_timestamp(), mgr_admission_audit_id = proof_id,
                    mgr_admission_membership_id = member_id
                WHERE id = NEW.id AND cycle_id = NEW.cycle_id
                  AND participation_id = NEW.participation_id AND assigned_minor = NEW.assigned_minor
                  AND state = 'enrolled' AND mgr_admitted_at IS NULL;
            END IF;
            RETURN NULL;
        END;
        $$
    """)
    op.execute(f"""
        CREATE CONSTRAINT TRIGGER {_ADMISSION}_capture AFTER INSERT ON {_SNAPSHOT}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {_ADMISSION}_capture()
    """)


def upgrade() -> None:
    _add_installment_admission()
    op.create_table(
        _MANDATE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("cycle_id", sa.Uuid(), nullable=False),
        sa.Column("participation_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("consent_version", sa.Integer(), nullable=False),
        sa.Column("program_version", sa.Integer(), nullable=False),
        sa.Column("security_version", sa.Integer(), nullable=False),
        sa.Column("consent_digest", sa.String(64), nullable=False),
        sa.Column("assigned_minor", sa.BigInteger(), nullable=False),
        sa.Column("maximum_minor", sa.BigInteger(), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorization_audit_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column("resolution_audit_id", sa.Uuid()),
        sa.Column("reason_code", sa.String(32)),
        sa.Column("allocation_id", sa.Uuid()),
        sa.Column("debit_limit_policy_id", sa.Uuid()),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("authorization_audit_id"),
        sa.UniqueConstraint("resolution_audit_id"),
        sa.UniqueConstraint("allocation_id"),
        sa.ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_wallet_mandate_membership",
            ondelete="RESTRICT",
        ),
        *[
            sa.ForeignKeyConstraint([column], [f"{table}.id"], ondelete="RESTRICT")
            for column, table in (
                ("id", "uvse_finance_contribution_cycle_participation"),
                ("group_id", "uvse_organization"),
                ("program_id", "uvse_finance_contribution_program"),
                ("cycle_id", "uvse_finance_contribution_cycle"),
                ("participation_id", "uvse_finance_contribution_participation"),
                ("wallet_id", "uvse_finance_wallet"),
                ("authorization_audit_id", "uvse_audit_record"),
                ("resolution_audit_id", "uvse_audit_record"),
                ("allocation_id", "uvse_finance_contribution_payment_allocation"),
                ("debit_limit_policy_id", "uvse_finance_debit_limit_policy"),
            )
        ],
        sa.CheckConstraint("maximum_minor > 0 AND maximum_minor <= assigned_minor", name="amount"),
        sa.CheckConstraint(
            "consent_version = 1 AND program_version > 0 AND security_version > 0 "
            "AND consent_digest ~ '^[a-f0-9]{64}$'",
            name="terms",
        ),
        sa.CheckConstraint("starts_at < due_at AND authorized_at < due_at", name="window"),
        sa.CheckConstraint(
            "(state = 'authorized' AND resolved_at IS NULL AND resolution_audit_id IS NULL "
            "AND reason_code IS NULL) OR "
            "(state IN ('collected','revoked','skipped') AND resolved_at >= authorized_at "
            "AND resolved_at IS NOT NULL AND resolution_audit_id IS NOT NULL "
            "AND ((state = 'skipped' AND reason_code IS NOT NULL AND reason_code IN "
            "('window_closed','scope_changed','terms_changed','already_funded',"
            "'wallet_unavailable','no_available_funds','debit_limit_unavailable','member_restricted')) OR "
            "(state <> 'skipped' AND reason_code IS NULL)))",
            name="resolution",
        ),
        sa.CheckConstraint(
            "(state = 'collected' AND allocation_id IS NOT NULL AND resolved_at < due_at "
            "AND resolved_at >= greatest(starts_at, due_at - interval '6 hours')) OR "
            "(state <> 'collected' AND allocation_id IS NULL AND debit_limit_policy_id IS NULL)",
            name="collection",
        ),
    )
    op.create_index("ix_uvse_mgr_wallet_mandate_owner", _MANDATE, ["cycle_id", "identity_id"])
    op.create_index(
        "ix_uvse_mgr_wallet_mandate_priority",
        _MANDATE,
        ["wallet_id", "due_at", "id"],
        postgresql_where=sa.text("state = 'authorized'"),
    )
    op.execute(
        f"""
        CREATE FUNCTION {_GUARD}() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz := clock_timestamp();
        BEGIN
            IF TG_OP IN ('DELETE','TRUNCATE') THEN
                RAISE EXCEPTION 'MGR wallet mandate history is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'authorized' OR NEW.authorized_at > checked_at OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    WHERE audit.id = NEW.authorization_audit_id AND audit.actor_type = 'user'
                      AND audit.actor_id = NEW.identity_id AND audit.outcome = 'success'
                      AND audit.action = 'finance.contribution.mgr.wallet_mandate_authorized'
                      AND audit.resource_type = 'merry_go_round_wallet_mandate'
                      AND audit.resource_id = NEW.id AND audit.scope_id = NEW.group_id
                      AND audit.details->>'terms_sha256' = 'sha256:' || NEW.consent_digest
                      AND audit.details->>'source_wallet_id' = NEW.wallet_id::text
                      AND audit.details->>'amount_minor' = NEW.maximum_minor::text
                      AND audit.details->>'version' = NEW.consent_version::text
                ) THEN
                    RAISE EXCEPTION 'MGR wallet mandate lacks consent evidence' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.state <> 'authorized' OR NEW.state = 'authorized'
                   OR ROW(OLD.id, OLD.group_id, OLD.program_id, OLD.cycle_id, OLD.participation_id,
                          OLD.identity_id, OLD.membership_id, OLD.wallet_id, OLD.consent_version,
                          OLD.program_version, OLD.security_version, OLD.consent_digest,
                          OLD.assigned_minor, OLD.maximum_minor, OLD.starts_at, OLD.due_at,
                          OLD.authorized_at, OLD.authorization_audit_id)
                   IS DISTINCT FROM
                      ROW(NEW.id, NEW.group_id, NEW.program_id, NEW.cycle_id, NEW.participation_id,
                          NEW.identity_id, NEW.membership_id, NEW.wallet_id, NEW.consent_version,
                          NEW.program_version, NEW.security_version, NEW.consent_digest,
                          NEW.assigned_minor, NEW.maximum_minor, NEW.starts_at, NEW.due_at,
                          NEW.authorized_at, NEW.authorization_audit_id)
                   OR NEW.resolved_at > checked_at THEN
                    RAISE EXCEPTION 'MGR wallet mandate history is immutable' USING ERRCODE = '23514';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    LEFT JOIN uvse_durable_job job ON job.id = audit.request_id
                    WHERE audit.id = NEW.resolution_audit_id AND audit.outcome = 'success'
                      AND audit.resource_type = 'merry_go_round_wallet_mandate'
                      AND audit.resource_id = NEW.id AND audit.scope_id = NEW.group_id
                      AND (
                          (NEW.state = 'revoked' AND audit.actor_type = 'user'
                           AND audit.actor_id = NEW.identity_id
                           AND audit.action = 'finance.contribution.mgr.wallet_mandate_revoked'
                           AND audit.details->>'terms_sha256' = 'sha256:' || NEW.consent_digest)
                          OR
                          (NEW.state IN ('collected','skipped') AND audit.actor_type = 'system'
                           AND audit.actor_id IS NULL
                           AND audit.action = 'finance.contribution.mgr.wallet_collection_resolved'
                           AND audit.details->>'state' = NEW.state
                           AND audit.details->>'reason_code' IS NOT DISTINCT FROM NEW.reason_code
                           AND job.job_type = 'finance.mgr.wallet_collection'
                           AND job.subject_type = 'merry_go_round_wallet_mandate'
                           AND job.subject_id = NEW.id AND job.scope_id = NEW.group_id
                           AND job.generation = NEW.consent_version
                           AND job.status = 'leased' AND job.leased_until > checked_at)
                      )
                ) THEN
                    RAISE EXCEPTION 'MGR wallet mandate lacks resolution evidence'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            IF NEW.state IN ('authorized','collected') AND (
                checked_at >= NEW.due_at OR NOT EXISTS (
                    SELECT 1
                    FROM uvse_finance_contribution_cycle_participation snapshot
                    JOIN uvse_finance_contribution_participation member
                      ON member.id = snapshot.participation_id
                    JOIN uvse_finance_contribution_cycle cycle ON cycle.id = snapshot.cycle_id
                    JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                    JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                    JOIN uvse_organization mgr_group ON mgr_group.id = program.scope_organization_id
                    JOIN uvse_organization cbo ON cbo.id = mgr_group.parent_id
                    JOIN uvse_organization branch ON branch.id = cbo.parent_id
                    JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                    JOIN uvse_finance_merry_go_round_round round ON round.cycle_id = cycle.id
                    JOIN uvse_finance_merry_go_round_recipient scheduled ON scheduled.id = round.recipient_id
                    JOIN uvse_finance_merry_go_round_recipient roster
                      ON roster.program_id = program.id
                     AND roster.rotation_number = scheduled.rotation_number
                     AND roster.membership_id = NEW.membership_id AND roster.identity_id = NEW.identity_id
                    JOIN uvse_membership membership ON membership.id = roster.membership_id
                    JOIN uvse_identity identity ON identity.id = membership.user_id
                    JOIN uvse_finance_wallet wallet ON wallet.id = NEW.wallet_id
                    WHERE snapshot.id = NEW.id AND snapshot.state = 'enrolled'
                      AND snapshot.assigned_minor = NEW.assigned_minor
                      AND member.id = NEW.participation_id AND member.program_id = program.id
                      AND member.identity_id = NEW.identity_id AND member.target_type = 'member'
                      AND member.state = 'approved' AND cycle.id = NEW.cycle_id
                      AND cycle.state = 'active' AND cycle.starts_at = NEW.starts_at
                      AND escrow.state = 'active' AND escrow.currency = 'KES'
                      AND escrow.branch_organization_id = branch.id
                      AND mgr_group.kind = 'group' AND mgr_group.state = 'active'
                      AND cbo.kind = 'cbo' AND cbo.state = 'active' AND cbo.id = membership.cbo_id
                      AND branch.kind = 'branch' AND branch.state = 'active'
                      AND foundation.kind = 'foundation' AND foundation.state = 'active'
                      AND cycle.starts_at <= checked_at AND cycle.due_at = NEW.due_at
                      AND cycle.program_version = NEW.program_version
                      AND round.program_id = program.id AND round.state = 'collecting'
                      AND program.id = NEW.program_id AND program.version = NEW.program_version
                      AND program.scope_organization_id = NEW.group_id
                      AND program.state = 'active' AND program.program_type = 'merry_go_round'
                      AND membership.group_id = NEW.group_id AND membership.state = 'active'
                      AND membership.starts_at <= checked_at
                      AND (membership.expires_at IS NULL OR membership.expires_at > checked_at)
                      AND identity.id = NEW.identity_id AND identity.status = 'active'
                      AND identity.security_version = NEW.security_version
                      AND wallet.identity_id = NEW.identity_id AND wallet.organization_id IS NULL
                      AND wallet.currency = 'KES' AND wallet.state = 'active' AND wallet.purpose = 'personal'
                      AND NOT EXISTS (
                          SELECT 1 FROM uvse_finance_merry_go_round_exit exit
                          WHERE exit.recipient_id = roster.id
                      )
                )
            ) THEN
                RAISE EXCEPTION 'MGR wallet mandate scope or window has changed' USING ERRCODE = '23514';
            END IF;
            IF NEW.state = 'collected' AND NOT EXISTS (
                SELECT 1
                FROM uvse_finance_contribution_payment_allocation installment
                JOIN uvse_finance_contribution_payment_command payment ON payment.id = installment.payment_command_id
                JOIN uvse_audit_record audit ON audit.id = payment.audit_record_id
                JOIN uvse_audit_record resolution ON resolution.id = NEW.resolution_audit_id
                JOIN uvse_finance_journal_batch journal ON journal.id = installment.journal_batch_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = installment.cycle_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                  AND escrow.id = installment.escrow_account_id
                JOIN uvse_finance_wallet wallet ON wallet.id = installment.source_wallet_id
                WHERE installment.id = NEW.allocation_id AND installment.cycle_id = NEW.cycle_id
                  AND installment.participation_id = NEW.participation_id
                  AND installment.program_id = NEW.program_id
                  AND installment.payer_identity_id = NEW.identity_id
                  AND installment.source_wallet_id = NEW.wallet_id
                  AND installment.amount_minor <= NEW.maximum_minor
                  AND installment.amount_minor = payment.amount_minor
                  AND installment.amount_minor::text = resolution.details->>'amount_minor'
                  AND NEW.debit_limit_policy_id::text IS NOT DISTINCT FROM resolution.details->>'debit_limit_policy_id'
                  AND payment.idempotency_key = NEW.id AND payment.state = 'posted'
                  AND payment.cycle_id = NEW.cycle_id AND payment.participation_id = NEW.participation_id
                  AND payment.payer_identity_id = NEW.identity_id AND payment.source_wallet_id = NEW.wallet_id
                  AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                  AND audit.action = 'finance.contribution.payment_posted'
                  AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = NEW.cycle_id
                  AND audit.scope_id = NEW.group_id AND audit.request_id = resolution.request_id
                  AND audit.details->>'purpose' = 'merry_go_round_wallet_collection'
                  AND journal.id = payment.journal_batch_id AND journal.audit_record_id = audit.id
                  AND journal.source_type = 'finance.contribution.payment' AND journal.source_id = payment.id
                  AND journal.posted_at >= greatest(NEW.starts_at, NEW.due_at - interval '6 hours', NEW.authorized_at)
                  AND journal.posted_at <= NEW.resolved_at
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) = 2
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry
                      WHERE journal_batch_id = journal.id AND account_id = wallet.ledger_account_id
                        AND direction = 'debit' AND amount_minor = installment.amount_minor
                  )
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry
                      WHERE journal_batch_id = journal.id AND account_id = escrow.ledger_account_id
                        AND direction = 'credit' AND amount_minor = installment.amount_minor
                  )
            ) THEN
                RAISE EXCEPTION 'MGR wallet mandate lacks its exact posted payment' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER {_GUARD} BEFORE INSERT OR UPDATE OR DELETE ON {_MANDATE} "
        f"FOR EACH ROW EXECUTE FUNCTION {_GUARD}()"
    )
    op.execute(
        f"CREATE TRIGGER {_GUARD}_truncate BEFORE TRUNCATE ON {_MANDATE} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION {_GUARD}()"
    )
    op.execute(
        f"""
        CREATE FUNCTION {_PAYMENT_GUARD}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = NEW.audit_record_id AND audit.actor_type = 'system'
                  AND audit.details->>'purpose' = 'merry_go_round_wallet_collection'
            ) AND NOT EXISTS (
                SELECT 1 FROM {_MANDATE} mandate
                JOIN uvse_finance_contribution_payment_allocation allocation
                  ON allocation.id = mandate.allocation_id
                WHERE mandate.id = NEW.idempotency_key AND mandate.state = 'collected'
                  AND allocation.payment_command_id = NEW.id
            ) THEN
                RAISE EXCEPTION 'Automatic MGR payment lacks consumed authorization'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER {_PAYMENT_GUARD} AFTER INSERT OR UPDATE ON {_PAYMENT} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {_PAYMENT_GUARD}()"
    )

    op.execute(
        f"""
        CREATE FUNCTION {_RETAIN_PAYMENT}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = '{_PAYMENT}' THEN
                IF NEW IS DISTINCT FROM OLD AND EXISTS (
                    SELECT 1 FROM {_MANDATE} mandate
                    JOIN {_ALLOCATION} allocation ON allocation.id = mandate.allocation_id
                    WHERE allocation.payment_command_id = OLD.id
                ) THEN
                    RAISE EXCEPTION 'Posted MGR wallet payment evidence is immutable'
                        USING ERRCODE = '23514';
                END IF;
            ELSIF (to_jsonb(NEW) - 'refunded_minor') IS DISTINCT FROM
                  (to_jsonb(OLD) - 'refunded_minor') AND EXISTS (
                SELECT 1 FROM {_MANDATE} mandate WHERE mandate.allocation_id = OLD.id
            ) THEN
                RAISE EXCEPTION 'MGR wallet allocation evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    for table in (_PAYMENT, _ALLOCATION):
        op.execute(
            f"CREATE TRIGGER {_RETAIN_PAYMENT} BEFORE UPDATE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {_RETAIN_PAYMENT}()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_MANDATE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_MANDATE})")):
        raise RuntimeError("MGR wallet mandate history prevents downgrade")
    for table in (_PAYMENT, _ALLOCATION):
        op.execute(f"DROP TRIGGER {_RETAIN_PAYMENT} ON {table}")
    op.execute(f"DROP FUNCTION {_RETAIN_PAYMENT}()")
    op.execute(f"DROP TRIGGER {_PAYMENT_GUARD} ON {_PAYMENT}")
    op.execute(f"DROP FUNCTION {_PAYMENT_GUARD}()")
    op.execute(f"DROP TRIGGER {_GUARD}_truncate ON {_MANDATE}")
    op.execute(f"DROP TRIGGER {_GUARD} ON {_MANDATE}")
    op.execute(f"DROP FUNCTION {_GUARD}()")
    op.drop_table(_MANDATE)
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_SNAPSHOT} WHERE mgr_admitted_at IS NOT NULL)")
    ):
        raise RuntimeError("MGR installment admission history prevents downgrade")
    op.execute(f"DROP TRIGGER {_ADMISSION}_capture ON {_SNAPSHOT}")
    op.execute(f"DROP FUNCTION {_ADMISSION}_capture()")
    op.execute(f"DROP TRIGGER {_ADMISSION}_guard ON {_SNAPSHOT}")
    op.execute(f"DROP FUNCTION {_ADMISSION}_guard()")
    for column in ("mgr_admitted_at", "mgr_admission_audit_id", "mgr_admission_membership_id"):
        op.drop_column(_SNAPSHOT, column)
