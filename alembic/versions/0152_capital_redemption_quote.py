"""Reserve proved issued lots and retain independent redemption decisions."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0152_capital_redemption_quote"
down_revision: str | None = "0151_share_capital_issuance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_QUOTE = "uvse_finance_capital_redemption_quote"
_LOT = "uvse_finance_capital_redemption_lot"
_DECISION = "uvse_finance_capital_redemption_decision"
_TERMS = "uvse_finance_share_capital_issuer_terms"
_TERMS_APPROVAL = "uvse_finance_share_capital_issuer_approval"
_PURCHASE = "uvse_finance_share_capital_purchase"
_ISSUANCE = "uvse_finance_share_capital_issuance"
_CONFIRMATION = "uvse_finance_share_capital_issuance_confirmation"


def _ref(
    name: str, target: str, *, primary: bool = False, optional: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        primary_key=primary,
        nullable=optional,
    )


def upgrade() -> None:
    op.create_table(
        _QUOTE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("issuer_terms_id", f"{_TERMS_APPROVAL}.terms_id"),
        _ref("branch_id", "uvse_organization.id"),
        _ref("custody_foundation_id", "uvse_organization.id"),
        _ref("holder_id", "uvse_identity.id"),
        _ref("membership_id", "uvse_membership.id"),
        _ref("wallet_id", "uvse_finance_wallet.id"),
        sa.Column("units", sa.BigInteger(), nullable=False),
        sa.Column("price_minor", sa.BigInteger(), nullable=False),
        sa.Column("gross_minor", sa.BigInteger(), nullable=False),
        sa.Column("net_minor", sa.BigInteger(), nullable=False),
        sa.Column("quote_sha256", sa.String(64), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("units > 0", name="units"),
        sa.CheckConstraint(
            "price_minor > 0 AND gross_minor = price_minor * units AND net_minor = gross_minor",
            name="amounts",
        ),
        sa.CheckConstraint("expires_at > opened_at", name="window"),
        sa.CheckConstraint("quote_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )
    op.create_index("ix_capital_redemption_holder", _QUOTE, ["holder_id", "id"])
    op.create_index("ix_capital_redemption_branch", _QUOTE, ["branch_id", "id"])
    op.create_table(
        _LOT,
        _ref("quote_id", f"{_QUOTE}.id", primary=True),
        _ref("purchase_id", f"{_CONFIRMATION}.purchase_id", primary=True),
        sa.Column("units", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("units > 0", name="units"),
    )
    op.create_index("ix_capital_redemption_purchase", _LOT, ["purchase_id", "quote_id"])
    op.create_table(
        _DECISION,
        _ref("quote_id", f"{_QUOTE}.id", primary=True),
        sa.Column("lane", sa.String(12), primary_key=True),
        sa.Column("disposition", sa.String(12), nullable=False),
        _ref("actor_id", "uvse_identity.id"),
        _ref("session_id", "uvse_session.id"),
        _ref("assignment_id", "uvse_admin_assignment.id", optional=True),
        sa.Column("quote_sha256", sa.String(64), nullable=False),
        _ref("pin_audit_id", "uvse_audit_record.id", optional=True),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("pin_audit_id"),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint(
            "(lane = 'holder' AND disposition = 'accepted' AND assignment_id IS NULL "
            "AND pin_audit_id IS NOT NULL) OR (lane IN ('branch','foundation') "
            "AND disposition IN ('approved','rejected') AND assignment_id IS NOT NULL AND pin_audit_id IS NULL)",
            name="lane",
        ),
        sa.CheckConstraint("quote_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )
    _install_entitlement_functions()
    _install_proof_functions()
    _install_guards()


def _install_entitlement_functions() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_redemption_lock(policy_ref uuid) RETURNS void LANGUAGE sql AS $$
            SELECT pg_advisory_xact_lock(hashtextextended(
                'uvse:capital:redemption:' || terms.issuer_id::text || ':' || terms.class_code, 0))
            FROM {_TERMS} terms WHERE terms.id = policy_ref
        $$;

        CREATE FUNCTION uvse_capital_redemption_expiry(opened_at timestamptz) RETURNS timestamptz
        LANGUAGE sql STABLE AS $$
            SELECT least(opened_at + interval '72 hours',
                (date_trunc('year', opened_at AT TIME ZONE 'Africa/Nairobi') + interval '1 year')
                    AT TIME ZONE 'Africa/Nairobi')
        $$;

        CREATE FUNCTION uvse_capital_redeemed_units(purchase_ref uuid, record_at timestamptz) RETURNS bigint
        LANGUAGE sql STABLE AS $$ SELECT 0::bigint $$;

        CREATE FUNCTION uvse_capital_redemption_posted(quote_ref uuid, record_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_capital_redemption_settled_in_year(
            policy_ref uuid, holder_ref uuid, excluded_quote uuid, checked_at timestamptz
        ) RETURNS bigint LANGUAGE sql STABLE AS $$ SELECT 0::bigint $$;

        CREATE FUNCTION uvse_capital_redemption_capital_debit(entry_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_capital_redemption_open(quote_ref uuid, record_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_QUOTE} quote WHERE quote.id = quote_ref
                  AND quote.opened_at <= record_at AND quote.expires_at > record_at
                  AND NOT uvse_capital_redemption_posted(quote.id, record_at)
                  AND NOT EXISTS (
                      SELECT 1 FROM {_DECISION} decision WHERE decision.quote_id = quote.id
                        AND decision.disposition = 'rejected' AND decision.decided_at <= record_at
                  )
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_lot_available(
            purchase_ref uuid, excluded_quote uuid, checked_at timestamptz
        ) RETURNS bigint LANGUAGE sql STABLE AS $$
            SELECT payment.units - uvse_capital_redeemed_units(payment.id, checked_at)
                - coalesce((
                    SELECT sum(lot.units) FROM {_LOT} lot WHERE lot.purchase_id = payment.id
                      AND lot.quote_id IS DISTINCT FROM excluded_quote
                      AND uvse_capital_redemption_open(lot.quote_id, checked_at)
                ), 0)::bigint
            FROM {_PURCHASE} payment WHERE payment.id = purchase_ref
        $$;

        CREATE FUNCTION uvse_capital_redemption_unavailable_in_year(
            policy_ref uuid, holder_ref uuid, excluded_quote uuid, checked_at timestamptz
        ) RETURNS bigint LANGUAGE sql STABLE AS $$
            SELECT coalesce(sum(quote.units), 0)::bigint
                + uvse_capital_redemption_settled_in_year(policy_ref, holder_ref, excluded_quote, checked_at)
            FROM {_TERMS} policy
            JOIN {_TERMS} historical ON historical.issuer_id = policy.issuer_id
              AND historical.class_code = policy.class_code
            JOIN {_QUOTE} quote ON quote.issuer_terms_id = historical.id
            WHERE policy.id = policy_ref AND quote.id IS DISTINCT FROM excluded_quote
              AND uvse_finance_group_same_person(quote.holder_id, holder_ref)
              AND uvse_capital_redemption_open(quote.id, checked_at)
        $$;

        CREATE FUNCTION uvse_capital_redemption_proved_lots(
            policy_ref uuid, holder_ref uuid, wallet_ref uuid, checked_at timestamptz
        ) RETURNS TABLE (purchase_id uuid, issued_at timestamptz) LANGUAGE sql STABLE AS $$
            SELECT purchase.id, issuance.issued_at
            FROM {_TERMS} terms
            JOIN {_TERMS} issued_terms ON issued_terms.issuer_id = terms.issuer_id
              AND issued_terms.custody_branch_id = terms.custody_branch_id
              AND issued_terms.class_code = terms.class_code
            JOIN {_TERMS_APPROVAL} issued_approval ON issued_approval.terms_id = issued_terms.id
            JOIN uvse_admin_assignment issued_approver ON issued_approver.id = issued_approval.assignment_id
              AND issued_approver.user_id = issued_approval.approved_by
              AND issued_approver.role = 'foundation_admin'
            JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
              AND branch.parent_id = issued_approver.organization_id
            JOIN {_ISSUANCE} issuance ON issuance.issuer_terms_id = issued_terms.id
            JOIN {_CONFIRMATION} confirmed ON confirmed.purchase_id = issuance.purchase_id
              AND confirmed.proposal_revision = issuance.proposal_revision
            JOIN {_PURCHASE} purchase ON purchase.id = issuance.purchase_id
            JOIN uvse_finance_wallet wallet ON wallet.id = purchase.source_wallet_id
            JOIN uvse_finance_account original ON original.code = 'finance:mgr:share:' ||
                 terms.custody_branch_id::text || ':' || purchase.member_identity_id::text
            WHERE terms.id = policy_ref AND purchase.member_identity_id = holder_ref
              AND purchase.source_wallet_id = wallet_ref AND wallet.state = 'active'
              AND original.state = 'active'
              AND purchase.branch_organization_id = terms.custody_branch_id
              AND issued_terms.issuer_classification = 'documented_redeemable'
              AND issued_terms.redemption_price_minor IS NOT NULL
              AND confirmed.confirmed_at <= checked_at AND issuance.issued_at <= checked_at
              AND confirmed.terms_sha256 = issuance.terms_sha256
              AND confirmed.terms_sha256 = uvse_capital_issuance_digest(
                  purchase.id, issuance.proposal_revision, issued_terms.id, issuance.register_evidence_id,
                  issuance.register_evidence_sha256, issuance.issued_at, confirmed.confirmed_at)
        $$;
    """)


def _install_proof_functions() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_redemption_quote_digest(
            quote_ref uuid, policy_ref uuid, branch_ref uuid, holder_ref uuid,
            foundation_ref uuid, member_ref uuid, wallet_ref uuid, units_ref bigint, price_ref bigint,
            gross_ref bigint, net_ref bigint, opened_ref timestamptz, expires_ref timestamptz, lot_refs jsonb
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.share_capital.redemption.quote.v1', quote_ref, terms.id, terms.terms_sha256,
                branch_ref, foundation_ref, holder_ref, member_ref, wallet_ref, units_ref, price_ref, gross_ref, net_ref,
                extract(epoch FROM opened_ref), extract(epoch FROM expires_ref), lot_refs
            )::text, 'UTF8')), 'hex') FROM {_TERMS} terms WHERE terms.id = policy_ref
        $$;

        CREATE FUNCTION uvse_capital_redemption_policy_live(policy_ref uuid, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_TERMS} terms
                JOIN {_TERMS_APPROVAL} approval ON approval.terms_id = terms.id
                JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                JOIN uvse_admin_assignment approver ON approver.id = approval.assignment_id
                  AND approver.user_id = approval.approved_by AND approver.role = 'foundation_admin'
                  AND approver.organization_id = foundation.id
                WHERE terms.id = policy_ref AND terms.terms_sha256 = approval.terms_sha256
                  AND terms.issuer_classification = 'documented_redeemable'
                  AND terms.redemption_price_minor = terms.unit_price_minor
                  AND terms.unit_price_minor = 50000 AND terms.annual_redemption_units IS NOT NULL
                  AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND terms.issuer_id IN (branch.id, foundation.id)
                  AND terms.effective_at <= checked_at AND approval.approved_at <= checked_at
                  AND NOT EXISTS (
                      SELECT 1 FROM {_TERMS} later
                      JOIN {_TERMS_APPROVAL} governed ON governed.terms_id = later.id
                      WHERE later.custody_branch_id = terms.custody_branch_id
                        AND later.class_code = terms.class_code AND later.version > terms.version
                        AND later.effective_at <= checked_at AND governed.approved_at <= checked_at
                  )
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_holder_current(
            holder_ref uuid, member_ref uuid, branch_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership member
                JOIN uvse_identity holder ON holder.id = member.user_id
                JOIN uvse_organization cbo ON cbo.id = member.cbo_id AND cbo.state = 'active'
                JOIN uvse_organization member_branch
                  ON member_branch.id = cbo.parent_id AND member_branch.state = 'active'
                JOIN uvse_organization branch ON branch.id = branch_ref AND branch.state = 'active'
                JOIN uvse_organization foundation
                  ON foundation.id = branch.parent_id AND foundation.state = 'active'
                LEFT JOIN uvse_organization member_group
                  ON member_group.id = member.group_id AND member_group.state = 'active'
                WHERE member.id = member_ref AND holder.id = holder_ref AND holder.status = 'active'
                  AND holder.activated_at <= checked_at AND member.state = 'active'
                  AND member.starts_at <= checked_at AND (member.expires_at IS NULL OR member.expires_at > checked_at)
                  AND member_branch.parent_id = foundation.id
                  AND (member.group_id IS NULL OR member_group.id IS NOT NULL)
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_lots_valid(quote_ref uuid, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_QUOTE} quote JOIN {_TERMS} terms ON terms.id = quote.issuer_terms_id
                JOIN uvse_finance_account original ON original.code = 'finance:mgr:share:' ||
                    quote.branch_id::text || ':' || quote.holder_id::text
                WHERE quote.id = quote_ref AND quote.expires_at > checked_at
                  AND uvse_capital_redemption_policy_live(terms.id, checked_at)
                  AND terms.custody_branch_id = quote.branch_id
                  AND quote.custody_foundation_id = (
                      SELECT parent_id FROM uvse_organization WHERE id = quote.branch_id
                  )
                  AND quote.price_minor = terms.redemption_price_minor
                  AND quote.units + uvse_capital_redemption_unavailable_in_year(
                      terms.id, quote.holder_id, quote.id, checked_at) <= terms.annual_redemption_units
                  AND original.state = 'active' AND original.currency = 'KES'
                  AND original.account_type = 'liability' AND original.normal_side = 'credit'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry movement
                      WHERE movement.account_id = original.id AND movement.direction = 'debit'
                        AND NOT uvse_capital_redemption_capital_debit(movement.id)
                        AND NOT EXISTS (
                            SELECT 1 FROM uvse_finance_mgr_allocation_reversal inverse
                            JOIN uvse_finance_mgr_reversal_case settled ON settled.id = inverse.case_id
                            JOIN uvse_finance_merry_go_round_obligation_allocation allocation
                              ON allocation.id = inverse.allocation_id
                            WHERE inverse.journal_batch_id = movement.journal_batch_id
                              AND settled.state = 'posted' AND allocation.share_capital_account_id = original.id
                              AND movement.amount_minor = allocation.share_capital_minor
                        )
                  )
                  AND (SELECT sum(lot.units) FROM {_LOT} lot WHERE lot.quote_id = quote.id) = quote.units
                  AND NOT EXISTS (
                      SELECT 1 FROM {_LOT} lot WHERE lot.quote_id = quote.id AND (
                          NOT EXISTS (
                              SELECT 1 FROM uvse_capital_redemption_proved_lots(
                                  terms.id, quote.holder_id, quote.wallet_id, checked_at) proved
                              WHERE proved.purchase_id = lot.purchase_id
                          ) OR lot.units > uvse_capital_redemption_lot_available(lot.purchase_id, quote.id, checked_at)
                      )
                  )
                  AND (
                      SELECT sum(uvse_capital_redemption_lot_available(proved.purchase_id, quote.id, checked_at))
                      FROM uvse_capital_redemption_proved_lots(
                          terms.id, quote.holder_id, quote.wallet_id, checked_at) proved
                  ) >= quote.units + terms.minimum_retained_units
                  AND quote.quote_sha256 = uvse_capital_redemption_quote_digest(
                      quote.id, terms.id, quote.branch_id, quote.holder_id, quote.custody_foundation_id,
                      quote.membership_id, quote.wallet_id,
                      quote.units, quote.price_minor, quote.gross_minor, quote.net_minor, quote.opened_at, quote.expires_at,
                      (SELECT jsonb_agg(jsonb_build_array(lot.purchase_id, lot.units) ORDER BY lot.purchase_id)
                       FROM {_LOT} lot WHERE lot.quote_id = quote.id)
                  )
            )
        $$;
    """)


def _install_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_redemption_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Share redemption evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;

        CREATE FUNCTION uvse_guard_capital_redemption_quote() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE quote {_QUOTE}%ROWTYPE; checked_at timestamptz; foundation_ref uuid;
        BEGIN
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Share redemption requires a current database snapshot' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_redemption_quote_proof';
            END IF;
            IF TG_TABLE_NAME = '{_QUOTE}' THEN quote := NEW;
            ELSE SELECT * INTO quote FROM {_QUOTE} WHERE id = NEW.quote_id; END IF;
            PERFORM uvse_capital_redemption_lock(quote.issuer_terms_id);
            SELECT parent_id INTO foundation_ref FROM uvse_organization
            WHERE id = quote.branch_id FOR SHARE;
            checked_at := clock_timestamp();
            IF foundation_ref IS NULL OR quote.custody_foundation_id IS DISTINCT FROM foundation_ref
                OR quote.opened_at < transaction_timestamp() OR quote.opened_at > checked_at
                OR quote.expires_at <> uvse_capital_redemption_expiry(quote.opened_at)
                OR NOT uvse_capital_redemption_holder_current(
                    quote.holder_id, quote.membership_id, quote.branch_id, checked_at)
                OR NOT uvse_capital_redemption_lots_valid(quote.id, checked_at)
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = quote.audit_id
                      AND audit.action = 'finance.share_capital.redemption_quoted'
                      AND audit.resource_type = 'share_capital_redemption'
                      AND audit.resource_id = quote.id AND audit.scope_id = quote.branch_id
                      AND audit.actor_type = 'user' AND audit.actor_id = quote.holder_id
                      AND audit.outcome = 'success'
                      AND audit.details->>'terms_sha256' = 'sha256:' || quote.quote_sha256
                )
            THEN
                RAISE EXCEPTION 'Unproved share redemption quote or lot reservation' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_redemption_quote_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_capital_redemption_decision() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE quote {_QUOTE}%ROWTYPE; foundation_ref uuid; expected_action text;
            prior {_DECISION}%ROWTYPE; branch_vote {_DECISION}%ROWTYPE; checked_at timestamptz;
        BEGIN
            SELECT * INTO quote FROM {_QUOTE} WHERE id = NEW.quote_id;
            PERFORM uvse_capital_redemption_lock(quote.issuer_terms_id);
            SELECT * INTO branch_vote FROM {_DECISION} WHERE quote_id = quote.id AND lane = 'branch';
            PERFORM id FROM uvse_identity WHERE id IN (quote.holder_id, NEW.actor_id, branch_vote.actor_id)
            ORDER BY id FOR UPDATE;
            SELECT * INTO quote FROM {_QUOTE} WHERE id = NEW.quote_id FOR UPDATE;
            SELECT parent_id INTO foundation_ref FROM uvse_organization
            WHERE id = quote.branch_id FOR SHARE;
            SELECT * INTO prior FROM {_DECISION} WHERE quote_id = quote.id AND lane = 'holder';
            checked_at := clock_timestamp();
            expected_action := CASE WHEN NEW.lane = 'holder' THEN 'finance.share_capital.redemption_accepted'
                WHEN NEW.disposition = 'rejected' THEN 'finance.share_capital.redemption_rejected'
                ELSE 'finance.share_capital.redemption_approved' END;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted')
                OR foundation_ref IS NULL
                OR quote.custody_foundation_id IS DISTINCT FROM foundation_ref
                OR NEW.quote_sha256 IS DISTINCT FROM quote.quote_sha256
                OR NEW.decided_at < greatest(quote.opened_at, transaction_timestamp())
                OR NEW.decided_at > checked_at
                OR NOT uvse_capital_redemption_open(quote.id, checked_at)
                OR (NEW.disposition <> 'rejected' AND NOT uvse_capital_redemption_lots_valid(quote.id, checked_at))
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.action = expected_action AND audit.actor_type = 'user'
                      AND audit.actor_id = NEW.actor_id AND audit.outcome = 'success'
                      AND audit.resource_type = 'share_capital_redemption'
                      AND audit.resource_id = quote.id AND audit.scope_id = quote.branch_id
                      AND audit.details->>'terms_sha256' = 'sha256:' || quote.quote_sha256
                      AND (NEW.disposition <> 'approved'
                           OR audit.details->>'purpose' = 'capital_redemption_unencumbered_review')
                      AND CASE WHEN NEW.lane = 'holder' THEN EXISTS (
                          SELECT 1 FROM uvse_audit_record pin WHERE pin.id = NEW.pin_audit_id
                            AND pin.action = 'wallet_pin.verified' AND pin.actor_id = quote.holder_id
                            AND pin.actor_type = 'user' AND pin.outcome = 'success'
                            AND pin.request_id = audit.request_id
                            AND pin.occurred_at >= transaction_timestamp()
                      ) ELSE audit.details->>'assignment_id' = NEW.assignment_id::text END
                )
                OR (CASE WHEN NEW.lane = 'holder' THEN (
                    NEW.actor_id <> quote.holder_id
                    OR NOT uvse_capital_redemption_holder_current(
                        quote.holder_id, quote.membership_id, quote.branch_id, checked_at)
                    OR NOT uvse_mgr_cbo_guarantee_step_up(
                        NEW.session_id, NEW.actor_id, 'client', quote.membership_id, checked_at)
                ) ELSE (
                    prior.disposition IS DISTINCT FROM 'accepted'
                    OR uvse_finance_group_same_person(NEW.actor_id, quote.holder_id)
                    OR NOT uvse_mgr_cbo_guarantee_step_up(
                        NEW.session_id, NEW.actor_id, 'admin', NEW.assignment_id, checked_at)
                    OR NOT uvse_share_capital_issuer_staff(
                        NEW.assignment_id, NEW.actor_id,
                        CASE WHEN NEW.lane = 'branch' THEN quote.branch_id ELSE foundation_ref END,
                        CASE WHEN NEW.lane = 'branch' THEN 'branch_admin' ELSE 'foundation_admin' END,
                        checked_at)
                    OR (NEW.lane = 'foundation' AND (
                        branch_vote.disposition IS DISTINCT FROM 'approved'
                        OR uvse_finance_group_same_person(NEW.actor_id, branch_vote.actor_id)
                        OR uvse_finance_group_same_person(branch_vote.actor_id, quote.holder_id)
                        OR NOT uvse_share_capital_issuer_staff(
                            branch_vote.assignment_id, branch_vote.actor_id, quote.branch_id, 'branch_admin', checked_at)
                    ))
                ) END)
            THEN
                RAISE EXCEPTION 'Unproved independent share redemption decision' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_redemption_decision_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE CONSTRAINT TRIGGER capital_redemption_quote_proof AFTER INSERT ON {_QUOTE}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_quote();
        CREATE CONSTRAINT TRIGGER capital_redemption_lot_proof AFTER INSERT ON {_LOT}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_quote();
        CREATE TRIGGER capital_redemption_decision_proof BEFORE INSERT ON {_DECISION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_decision();
    """)
    for table in (_QUOTE, _LOT, _DECISION):
        op.execute(f"""
            CREATE TRIGGER capital_redemption_immutable BEFORE UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_immutable();
            CREATE TRIGGER capital_redemption_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_redemption_immutable();
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_QUOTE}, {_LOT}, {_DECISION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_QUOTE})")):
        raise RuntimeError("Share redemption evidence must be retained before downgrade.")
    op.drop_table(_DECISION)
    op.drop_table(_LOT)
    op.drop_table(_QUOTE)
    for signature in (
        "uvse_guard_capital_redemption_decision()",
        "uvse_guard_capital_redemption_quote()",
        "uvse_guard_capital_redemption_immutable()",
        "uvse_capital_redemption_lots_valid(uuid,timestamptz)",
        "uvse_capital_redemption_holder_current(uuid,uuid,uuid,timestamptz)",
        "uvse_capital_redemption_policy_live(uuid,timestamptz)",
        "uvse_capital_redemption_quote_digest(uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,bigint,bigint,bigint,timestamptz,timestamptz,jsonb)",
        "uvse_capital_redemption_proved_lots(uuid,uuid,uuid,timestamptz)",
        "uvse_capital_redemption_unavailable_in_year(uuid,uuid,uuid,timestamptz)",
        "uvse_capital_redemption_lot_available(uuid,uuid,timestamptz)",
        "uvse_capital_redemption_open(uuid,timestamptz)",
        "uvse_capital_redemption_capital_debit(uuid)",
        "uvse_capital_redemption_settled_in_year(uuid,uuid,uuid,timestamptz)",
        "uvse_capital_redemption_posted(uuid,timestamptz)",
        "uvse_capital_redeemed_units(uuid,timestamptz)",
        "uvse_capital_redemption_expiry(timestamptz)",
        "uvse_capital_redemption_lock(uuid)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
