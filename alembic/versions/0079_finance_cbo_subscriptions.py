"""Add durable CBO subscription cursors and immutable obligation snapshots."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0079_finance_cbo_subscriptions"
down_revision: str | None = "0078_cbo_sub_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NOTICE_KIND = "finance.cbo_subscription.obligation_due"


def _notice_constraint_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'ck_uvse_notification_inbox_notice_kind' "
            "AND conrelid = 'uvse_notification_inbox'::regclass"
        )
    )
    if not isinstance(expression, str) or not expression.startswith("CHECK ("):
        raise RuntimeError("notification notice-kind constraint is missing or malformed")
    return expression[7:-1]


def _replace_notice_constraint(expression: str) -> None:
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        expression,
    )


def _without_last_or_condition(expression: str) -> str:
    value = expression.strip()
    while value.startswith("(") and value.endswith(")"):
        depth = 0
        quoted = False
        encloses_all = True
        index = 0
        while index < len(value):
            character = value[index]
            if character == "'":
                if quoted and index + 1 < len(value) and value[index + 1] == "'":
                    index += 2
                    continue
                quoted = not quoted
            elif not quoted and character == "(":
                depth += 1
            elif not quoted and character == ")":
                depth -= 1
                if depth == 0 and index != len(value) - 1:
                    encloses_all = False
                    break
            index += 1
        if not encloses_all:
            break
        value = value[1:-1].strip()

    depth = 0
    quoted = False
    last_or = -1
    index = 0
    while index < len(value):
        character = value[index]
        if character == "'":
            if quoted and index + 1 < len(value) and value[index + 1] == "'":
                index += 2
                continue
            quoted = not quoted
        elif not quoted and character == "(":
            depth += 1
        elif not quoted and character == ")":
            depth -= 1
        elif not quoted and depth == 0 and value.startswith(" OR ", index):
            last_or = index
        index += 1
    if last_or < 0:
        raise RuntimeError("CBO subscription notice constraint extension is missing")
    return value[:last_or].strip()


def upgrade() -> None:
    op.create_table(
        "uvse_finance_cbo_subscription",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "cbo_organization_kind", sa.String(length=16), server_default="cbo", nullable=False
        ),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("foundation_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "foundation_organization_kind",
            sa.String(length=16),
            server_default="foundation",
            nullable=False,
        ),
        sa.Column("anchor_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("anchor_policy_id", sa.Uuid(), nullable=False),
        sa.Column("anchor_policy_scope_id", sa.Uuid(), nullable=True),
        sa.Column("anchor_policy_version", sa.Integer(), nullable=False),
        sa.Column("next_period_number", sa.Integer(), nullable=False),
        sa.Column("next_period_start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cadence_anchor_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cadence_period_number", sa.Integer(), nullable=False),
        sa.Column("cadence_period_months", sa.Integer(), nullable=False),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "cbo_organization_kind = 'cbo'", name=op.f("ck_uvse_finance_cbo_subscription_cbo_kind")
        ),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_cbo_subscription_branch_kind"),
        ),
        sa.CheckConstraint(
            "foundation_organization_kind = 'foundation'",
            name=op.f("ck_uvse_finance_cbo_subscription_foundation_kind"),
        ),
        sa.CheckConstraint(
            "anchor_policy_version > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_anchor_policy_version"),
        ),
        sa.CheckConstraint(
            "anchor_policy_scope_id IS NULL OR anchor_policy_scope_id = foundation_organization_id",
            name=op.f("ck_uvse_finance_cbo_subscription_anchor_policy_scope"),
        ),
        sa.CheckConstraint(
            "next_period_number > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_next_period_number"),
        ),
        sa.CheckConstraint(
            "cadence_period_number > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_cadence_period_number"),
        ),
        sa.CheckConstraint(
            "cadence_period_months > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_cadence_period_months"),
        ),
        sa.CheckConstraint(
            "cursor_version > 0", name=op.f("ck_uvse_finance_cbo_subscription_cursor_version")
        ),
        sa.CheckConstraint(
            "next_period_start_at >= anchor_at",
            name=op.f("ck_uvse_finance_cbo_subscription_next_period_start"),
        ),
        sa.CheckConstraint(
            "cadence_anchor_at >= anchor_at AND cadence_anchor_at <= next_period_start_at",
            name=op.f("ck_uvse_finance_cbo_subscription_cadence_anchor"),
        ),
        sa.CheckConstraint(
            "next_due_at > next_period_start_at",
            name=op.f("ck_uvse_finance_cbo_subscription_next_due"),
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_cbo"),
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_branch_parent"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_branch"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_foundation_parent"),
        ),
        sa.ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_foundation"),
        ),
        sa.ForeignKeyConstraint(
            ["anchor_policy_id"],
            ["uvse_finance_cbo_subscription_policy.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_anchor_policy_id"),
        ),
        sa.ForeignKeyConstraint(
            ["anchor_policy_id", "anchor_policy_scope_id"],
            [
                "uvse_finance_cbo_subscription_policy.id",
                "uvse_finance_cbo_subscription_policy.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_anchor_policy_scope"),
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_created_audit"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_cbo_subscription")),
        sa.UniqueConstraint("cbo_organization_id", name=op.f("uq_finance_cbo_subscription_cbo")),
        sa.UniqueConstraint(
            "id",
            "cbo_organization_id",
            "foundation_organization_id",
            name=op.f("uq_finance_cbo_subscription_scope"),
        ),
    )
    op.create_index(
        "ix_finance_cbo_subscription_due",
        "uvse_finance_cbo_subscription",
        ["next_due_at", "last_scanned_at", "cbo_organization_id"],
    )
    op.create_table(
        "uvse_finance_cbo_subscription_obligation",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("subscription_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column("foundation_organization_id", sa.Uuid(), nullable=False),
        sa.Column("period_number", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("policy_scope_id", sa.Uuid(), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("period_months", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("period_start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "period_number > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_obligation_period_number"),
        ),
        sa.CheckConstraint(
            "policy_version > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_obligation_policy_version"),
        ),
        sa.CheckConstraint(
            "policy_scope_id IS NULL OR policy_scope_id = foundation_organization_id",
            name=op.f("ck_uvse_finance_cbo_subscription_obligation_policy_scope"),
        ),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_cbo_subscription_obligation_amount")
        ),
        sa.CheckConstraint(
            "period_months > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_obligation_period_months"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_cbo_subscription_obligation_currency")
        ),
        sa.CheckConstraint(
            "due_at > period_start_at",
            name=op.f("ck_uvse_finance_cbo_subscription_obligation_period_window"),
        ),
        sa.ForeignKeyConstraint(
            ["subscription_id", "cbo_organization_id", "foundation_organization_id"],
            [
                "uvse_finance_cbo_subscription.id",
                "uvse_finance_cbo_subscription.cbo_organization_id",
                "uvse_finance_cbo_subscription.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_sub_obligation_subscription_scope"),
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["uvse_finance_cbo_subscription_policy.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_sub_obligation_policy_id"),
        ),
        sa.ForeignKeyConstraint(
            ["policy_id", "policy_scope_id"],
            [
                "uvse_finance_cbo_subscription_policy.id",
                "uvse_finance_cbo_subscription_policy.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_sub_obligation_policy_scope"),
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_sub_obligation_created_audit"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_cbo_subscription_obligation")),
        sa.UniqueConstraint(
            "subscription_id",
            "period_number",
            name=op.f("uq_finance_cbo_sub_obligation_period"),
        ),
    )
    op.create_index(
        "ix_finance_cbo_sub_obligation_due",
        "uvse_finance_cbo_subscription_obligation",
        ["cbo_organization_id", "due_at", "period_number"],
    )
    op.execute(
        """CREATE FUNCTION uvse_finance_cbo_subscription_cursor_guard()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP IN ('TRUNCATE','DELETE') THEN
                RAISE EXCEPTION 'CBO subscription cursor history must be retained'
                  USING ERRCODE = '55000';
            END IF;
            IF (NEW.id, NEW.cbo_organization_id, NEW.cbo_organization_kind,
                NEW.branch_organization_id, NEW.branch_organization_kind,
                NEW.foundation_organization_id, NEW.foundation_organization_kind,
                NEW.anchor_at, NEW.anchor_policy_id, NEW.anchor_policy_scope_id,
                NEW.anchor_policy_version, NEW.created_audit_record_id, NEW.created_at)
               IS DISTINCT FROM
               (OLD.id, OLD.cbo_organization_id, OLD.cbo_organization_kind,
                OLD.branch_organization_id, OLD.branch_organization_kind,
                OLD.foundation_organization_id, OLD.foundation_organization_kind,
                OLD.anchor_at, OLD.anchor_policy_id, OLD.anchor_policy_scope_id,
                OLD.anchor_policy_version, OLD.created_audit_record_id, OLD.created_at)
               OR NEW.cursor_version <> OLD.cursor_version + 1
            THEN
                RAISE EXCEPTION 'CBO subscription cursor identity is immutable'
                  USING ERRCODE = '55000';
            END IF;
            IF NEW.next_period_number = OLD.next_period_number THEN
                IF NEW.next_period_start_at <> OLD.next_period_start_at THEN
                    RAISE EXCEPTION 'CBO subscription cursor cannot skip a period'
                      USING ERRCODE = '55000';
                END IF;
                IF (NEW.cadence_anchor_at, NEW.cadence_period_number,
                    NEW.cadence_period_months) IS DISTINCT FROM
                   (OLD.cadence_anchor_at, OLD.cadence_period_number,
                    OLD.cadence_period_months) THEN
                    IF NEW.cadence_anchor_at <> NEW.next_period_start_at OR
                       NEW.cadence_period_number <> 1 OR
                       NEW.cadence_period_months <= 0 OR
                       NEW.next_due_at <= NEW.next_period_start_at THEN
                        RAISE EXCEPTION 'CBO subscription cadence reset is invalid'
                          USING ERRCODE = '55000';
                    END IF;
                ELSIF NEW.next_due_at <> OLD.next_due_at THEN
                    RAISE EXCEPTION 'CBO subscription due date cannot change without a cadence reset'
                      USING ERRCODE = '55000';
                END IF;
            ELSIF NEW.next_period_number = OLD.next_period_number + 1 THEN
                IF NEW.next_period_start_at <> OLD.next_due_at OR
                   NEW.next_due_at <= NEW.next_period_start_at THEN
                    RAISE EXCEPTION 'CBO subscription cursor period sequence is invalid'
                      USING ERRCODE = '55000';
                END IF;
                IF NEW.cadence_period_months = OLD.cadence_period_months THEN
                    IF NEW.cadence_anchor_at <> OLD.cadence_anchor_at OR
                       NEW.cadence_period_number <> OLD.cadence_period_number + 1 THEN
                        RAISE EXCEPTION 'CBO subscription cadence sequence is invalid'
                          USING ERRCODE = '55000';
                    END IF;
                ELSIF NEW.cadence_anchor_at <> OLD.next_due_at OR
                      NEW.cadence_period_number <> 1 THEN
                    RAISE EXCEPTION 'CBO subscription cadence reset is invalid'
                      USING ERRCODE = '55000';
                END IF;
            ELSE
                RAISE EXCEPTION 'CBO subscription cursor cannot skip a period'
                  USING ERRCODE = '55000';
            END IF;
            IF OLD.last_scanned_at IS NOT NULL AND
               (NEW.last_scanned_at IS NULL OR NEW.last_scanned_at < OLD.last_scanned_at) THEN
                RAISE EXCEPTION 'CBO subscription scan time must be monotonic'
                  USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_cbo_subscription_cursor_immutable "
        "BEFORE UPDATE OR DELETE ON uvse_finance_cbo_subscription "
        "FOR EACH ROW EXECUTE FUNCTION uvse_finance_cbo_subscription_cursor_guard()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_cbo_subscription_cursor_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_cbo_subscription FOR EACH STATEMENT "
        "EXECUTE FUNCTION uvse_finance_cbo_subscription_cursor_guard()"
    )
    op.execute(
        """CREATE FUNCTION uvse_finance_cbo_subscription_obligation_guard()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'CBO subscription obligations are immutable and must be retained'
              USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_cbo_subscription_obligation_immutable "
        "BEFORE UPDATE OR DELETE ON uvse_finance_cbo_subscription_obligation "
        "FOR EACH ROW EXECUTE FUNCTION uvse_finance_cbo_subscription_obligation_guard()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_cbo_subscription_obligation_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_cbo_subscription_obligation FOR EACH STATEMENT "
        "EXECUTE FUNCTION uvse_finance_cbo_subscription_obligation_guard()"
    )
    previous = _notice_constraint_expression()
    _replace_notice_constraint(f"({previous}) OR notice_kind = '{_NOTICE_KIND}'")


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM uvse_finance_cbo_subscription) OR
           EXISTS (SELECT 1 FROM uvse_finance_cbo_subscription_obligation) THEN
            RAISE EXCEPTION 'CBO subscription history must be retained before downgrade'
              USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT 1 FROM uvse_notification_inbox
                   WHERE notice_kind = 'finance.cbo_subscription.obligation_due') THEN
            RAISE EXCEPTION 'CBO subscription notice history must be retained before downgrade'
              USING ERRCODE = '23514';
        END IF;
        END $$"""
    )
    _replace_notice_constraint(_without_last_or_condition(_notice_constraint_expression()))
    op.execute(
        "DROP TRIGGER uvse_finance_cbo_subscription_obligation_no_truncate "
        "ON uvse_finance_cbo_subscription_obligation"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_cbo_subscription_obligation_immutable "
        "ON uvse_finance_cbo_subscription_obligation"
    )
    op.execute("DROP FUNCTION uvse_finance_cbo_subscription_obligation_guard()")
    op.execute(
        "DROP TRIGGER uvse_finance_cbo_subscription_cursor_no_truncate "
        "ON uvse_finance_cbo_subscription"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_cbo_subscription_cursor_immutable "
        "ON uvse_finance_cbo_subscription"
    )
    op.execute("DROP FUNCTION uvse_finance_cbo_subscription_cursor_guard()")
    op.drop_index(
        "ix_finance_cbo_sub_obligation_due", table_name="uvse_finance_cbo_subscription_obligation"
    )
    op.drop_table("uvse_finance_cbo_subscription_obligation")
    op.drop_index("ix_finance_cbo_subscription_due", table_name="uvse_finance_cbo_subscription")
    op.drop_table("uvse_finance_cbo_subscription")
