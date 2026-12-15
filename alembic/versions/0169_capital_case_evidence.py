"""Require current immutable private evidence for new sandbox issuer decisions."""

from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0169_capital_case_evidence"
down_revision: str | None = "0168_collective_residual_gates"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_DOC = "uvse_finance_capital_case_evidence"
_READ = "uvse_finance_capital_case_evidence_read"
_TERMS = "uvse_finance_share_capital_issuer_terms"
_APPROVAL = "uvse_finance_share_capital_issuer_approval"
_QUOTE = "uvse_finance_capital_redemption_quote"
_INTENT = "uvse_finance_capital_redemption_funding"
_VOTE = "uvse_finance_capital_redemption_fund_vote"
_REDEMPTION = "uvse_finance_capital_redemption_posting"
_DRAFT = "uvse_finance_share_capital_dividend_declaration"
_ENTITLEMENT = "uvse_finance_share_capital_dividend_entitlement"
_FUND = "uvse_finance_share_capital_dividend_funding"
_PAY = "uvse_finance_share_capital_dividend_payment"
_RESOURCE = "finance_capital_case_evidence"


def _fk(name: str, target: str, *, unique: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name, sa.Uuid(), sa.ForeignKey(target, ondelete="RESTRICT"), nullable=False, unique=unique
    )


def upgrade() -> None:
    op.create_table(
        _DOC,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("purpose", sa.String(24), nullable=False),
        _fk("issuer_terms_id", f"{_TERMS}.id"),
        _fk("issuer_id", "uvse_organization.id"),
        _fk("custody_branch_id", "uvse_organization.id"),
        _fk("custody_foundation_id", "uvse_organization.id"),
        _fk("uploader_id", "uvse_identity.id"),
        _fk("assignment_id", "uvse_admin_assignment.id"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(16), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("page_count", sa.Integer()),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        _fk("audit_id", "uvse_audit_record.id", unique=True),
        sa.CheckConstraint(
            "purpose IN ('redemption_funding','dividend_accounts','dividend_resolution','dividend_withholding')",
            name="purpose",
        ),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="sha256"),
        sa.CheckConstraint(
            "media_type IN ('application/pdf','image/jpeg','image/png')", name="media_type"
        ),
        sa.CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="size"),
        sa.CheckConstraint(
            "(media_type = 'application/pdf' AND page_count IS NOT NULL AND page_count BETWEEN 1 AND 10) OR "
            "(media_type <> 'application/pdf' AND page_count IS NULL)",
            name="pages",
        ),
        sa.CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="ciphertext"),
        sa.UniqueConstraint(
            "case_id",
            "issuer_terms_id",
            "purpose",
            "uploader_id",
            "assignment_id",
            "sha256",
            name="uq_capital_case_evidence_owner_digest",
        ),
    )
    op.create_index(
        "ix_capital_case_evidence_catalog",
        _DOC,
        ["case_id", "issuer_terms_id", "purpose", "uploaded_at", "id"],
    )
    op.create_table(
        _READ,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("evidence_id", f"{_DOC}.id"),
        _fk("reader_id", "uvse_identity.id"),
        _fk("assignment_id", "uvse_admin_assignment.id"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=False),
        _fk("audit_id", "uvse_audit_record.id", unique=True),
        sa.UniqueConstraint(
            "evidence_id", "session_id", name="uq_capital_case_evidence_read_session"
        ),
    )
    _install_custody()
    _install_binding_checks()


def _install_custody() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_case_scope_current(document {_DOC}) RETURNS boolean
        LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_TERMS} terms
                JOIN {_APPROVAL} approved ON approved.terms_id = terms.id
                JOIN uvse_admin_assignment original ON original.id = approved.assignment_id
                JOIN uvse_organization branch ON branch.id = terms.custody_branch_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                WHERE terms.id = document.issuer_terms_id AND terms.issuer_id = document.issuer_id
                  AND branch.id = document.custody_branch_id AND foundation.id = document.custody_foundation_id
                  AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND terms.issuer_id IN (branch.id, foundation.id)
                  AND original.organization_id = foundation.id AND original.role = 'foundation_admin'
            )
        $$;

        CREATE FUNCTION uvse_capital_case_audit(
            document {_DOC}, audit_ref uuid, actor_ref uuid, assignment_ref uuid, action_ref text
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = audit_ref AND audit.action = action_ref
                  AND audit.actor_type = 'user' AND audit.actor_id = actor_ref
                  AND audit.resource_type = '{_RESOURCE}' AND audit.resource_id = document.id
                  AND audit.scope_id = document.custody_branch_id AND audit.outcome = 'success'
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || document.sha256
                  AND audit.details ->> 'purpose' = document.purpose
                  AND audit.details ->> 'assignment_id' = assignment_ref::text
            )
        $$;

        CREATE FUNCTION uvse_guard_capital_case_document() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz := clock_timestamp(); scope_ref uuid; role_ref text;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Capital source evidence is immutable' USING ERRCODE = '23514';
            END IF;
            scope_ref := CASE WHEN NEW.purpose = 'redemption_funding' THEN NEW.issuer_id ELSE NEW.custody_branch_id END;
            role_ref := CASE WHEN scope_ref = NEW.custody_foundation_id THEN 'foundation_admin' ELSE 'branch_admin' END;
            IF NOT uvse_capital_case_scope_current(NEW)
              OR NEW.uploaded_at NOT BETWEEN transaction_timestamp() AND checked_at
              OR NOT uvse_share_capital_issuer_staff(NEW.assignment_id, NEW.uploader_id, scope_ref, role_ref, checked_at)
              OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.uploader_id, 'admin', NEW.assignment_id, checked_at)
              OR NOT uvse_capital_case_audit(NEW, NEW.audit_id, NEW.uploader_id, NEW.assignment_id, 'finance.capital.evidence_uploaded')
              OR (NEW.purpose = 'redemption_funding' AND (
                  NOT EXISTS (
                      SELECT 1 FROM {_QUOTE} quote
                      WHERE quote.id = NEW.case_id AND quote.issuer_terms_id = NEW.issuer_terms_id
                        AND quote.branch_id = NEW.custody_branch_id AND quote.custody_foundation_id = NEW.custody_foundation_id
                        AND quote.expires_at > checked_at
                        AND NOT uvse_finance_group_same_person(quote.holder_id, NEW.uploader_id)
                  ) OR EXISTS (SELECT 1 FROM {_INTENT} WHERE quote_id = NEW.case_id)
              )) OR (NEW.purpose <> 'redemption_funding' AND (
                  NOT EXISTS (
                       SELECT 1 FROM {_TERMS} terms
                       WHERE terms.id = NEW.issuer_terms_id AND terms.dividends_eligible
                         AND terms.issuer_classification <> 'unverified'
                  ) OR EXISTS (SELECT 1 FROM {_DRAFT} WHERE id = NEW.case_id)
              )) THEN
                RAISE EXCEPTION 'Capital case evidence lacks current scoped source provenance'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_case_evidence_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_capital_dividend_attaches(draft {_DRAFT}, document {_DOC})
        RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
            SELECT draft.id = document.case_id AND draft.issuer_terms_id = document.issuer_terms_id
              AND draft.drafted_by = document.uploader_id AND draft.draft_assignment_id = document.assignment_id
              AND CASE document.purpose
                  WHEN 'dividend_accounts' THEN draft.accounts_evidence_id = document.id AND draft.accounts_sha256 = document.sha256
                  WHEN 'dividend_resolution' THEN draft.resolution_evidence_id = document.id AND draft.resolution_sha256 = document.sha256
                  WHEN 'dividend_withholding' THEN draft.withholding_evidence_id = document.id AND draft.withholding_sha256 = document.sha256
                  ELSE false END
        $$;

        CREATE FUNCTION uvse_guard_capital_case_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE document {_DOC}%ROWTYPE; checked_at timestamptz := clock_timestamp();
            branch_staff boolean; foundation_staff boolean; eligible boolean;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Capital source evidence delivery is immutable' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO document FROM {_DOC} WHERE id = NEW.evidence_id;
            branch_staff := uvse_share_capital_issuer_staff(
                NEW.assignment_id, NEW.reader_id, document.custody_branch_id, 'branch_admin', checked_at
            );
            foundation_staff := uvse_share_capital_issuer_staff(
                NEW.assignment_id, NEW.reader_id, document.custody_foundation_id, 'foundation_admin', checked_at
            );
            IF NEW.reader_id = document.uploader_id AND NEW.assignment_id = document.assignment_id THEN
                eligible := branch_staff OR (foundation_staff AND document.purpose = 'redemption_funding');
            ELSIF document.purpose = 'redemption_funding' THEN
                eligible := (branch_staff OR foundation_staff)
                    AND NOT uvse_finance_group_same_person(NEW.reader_id, document.uploader_id)
                    AND EXISTS (
                        SELECT 1 FROM {_QUOTE} quote
                        JOIN {_INTENT} intent ON intent.quote_id = quote.id
                        WHERE quote.id = document.case_id AND quote.issuer_terms_id = document.issuer_terms_id
                          AND quote.branch_id = document.custody_branch_id
                          AND quote.custody_foundation_id = document.custody_foundation_id
                          AND intent.evidence_id = document.id AND intent.evidence_sha256 = document.sha256
                          AND intent.requester_id = document.uploader_id AND intent.requester_assignment_id = document.assignment_id
                          AND NOT uvse_finance_group_same_person(NEW.reader_id, quote.holder_id)
                          AND NOT EXISTS (
                              SELECT 1 FROM {_VOTE} prior WHERE prior.quote_id = quote.id
                                AND prior.side <> CASE WHEN branch_staff THEN 'branch' ELSE 'foundation' END
                                AND uvse_finance_group_same_person(NEW.reader_id, prior.reviewer_id)
                          )
                    );
            ELSE
                eligible := foundation_staff AND NOT uvse_finance_group_same_person(NEW.reader_id, document.uploader_id)
                    AND EXISTS (
                        SELECT 1 FROM {_DRAFT} draft
                        WHERE draft.id = document.case_id AND uvse_capital_dividend_attaches(draft, document)
                          AND NOT EXISTS (
                              SELECT 1 FROM {_ENTITLEMENT} due WHERE due.declaration_id = draft.id
                                AND uvse_finance_group_same_person(NEW.reader_id, due.member_id)
                          )
                    );
            END IF;
            IF document.id IS NULL OR NOT coalesce(eligible, false)
              OR NOT uvse_capital_case_scope_current(document)
              OR NEW.delivered_at NOT BETWEEN greatest(document.uploaded_at, transaction_timestamp()) AND checked_at
              OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.reader_id, 'admin', NEW.assignment_id, checked_at)
              OR NOT uvse_capital_case_audit(document, NEW.audit_id, NEW.reader_id, NEW.assignment_id, 'finance.capital.evidence_delivered')
            THEN
                RAISE EXCEPTION 'Capital case delivery lacks exact current review authority'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_case_evidence_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table, function in ((_DOC, "document"), (_READ, "delivery")):
        op.execute(f"""
            CREATE TRIGGER capital_case_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_case_{function}();
            CREATE TRIGGER capital_case_evidence_retain BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_case_{function}();
        """)


def _install_binding_checks() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_case_evidence_delivered(
            document_ref uuid, reader_ref uuid, assignment_ref uuid, session_ref uuid
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_READ} delivery WHERE delivery.evidence_id = document_ref
                  AND delivery.reader_id = reader_ref AND delivery.assignment_id = assignment_ref
                  AND delivery.session_id = session_ref
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_evidence_matches(intent {_INTENT})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_DOC} document
                JOIN {_QUOTE} quote ON quote.id = intent.quote_id
                WHERE document.id = intent.evidence_id AND document.sha256 = intent.evidence_sha256
                  AND document.purpose = 'redemption_funding' AND document.case_id = quote.id
                  AND document.issuer_terms_id = quote.issuer_terms_id
                  AND document.custody_branch_id = quote.branch_id
                  AND document.custody_foundation_id = quote.custody_foundation_id
                  AND document.uploader_id = intent.requester_id AND document.assignment_id = intent.requester_assignment_id
                  AND uvse_capital_case_scope_current(document)
            )
        $$;

        CREATE FUNCTION uvse_capital_dividend_evidence_matches(
            draft {_DRAFT}, reader_ref uuid, assignment_ref uuid, session_ref uuid
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT EXISTS (
                SELECT 1 FROM (VALUES
                    ('dividend_accounts', draft.accounts_evidence_id),
                    ('dividend_resolution', draft.resolution_evidence_id),
                    ('dividend_withholding', draft.withholding_evidence_id)
                ) required(purpose, id)
                WHERE NOT EXISTS (
                    SELECT 1 FROM {_DOC} document WHERE document.id = required.id
                      AND document.purpose = required.purpose
                      AND uvse_capital_dividend_attaches(draft, document)
                      AND uvse_capital_case_scope_current(document)
                      AND (reader_ref IS NULL OR uvse_capital_case_evidence_delivered(
                          document.id, reader_ref, assignment_ref, session_ref
                      ))
                )
            )
        $$;

        CREATE FUNCTION uvse_guard_capital_case_redemption() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE intent {_INTENT}%ROWTYPE; matches boolean;
        BEGIN
            IF TG_TABLE_NAME = '{_INTENT}' THEN
                intent := NEW;
            ELSE
                SELECT * INTO intent FROM {_INTENT} WHERE quote_id = NEW.quote_id;
            END IF;
            matches := intent.quote_id IS NOT NULL AND uvse_capital_redemption_evidence_matches(intent);
            IF TG_TABLE_NAME = '{_VOTE}' THEN
                IF NEW.decision <> 'approved' THEN
                    RETURN NEW;
                END IF;
                matches := matches AND uvse_capital_case_evidence_delivered(
                    intent.evidence_id, NEW.reviewer_id, NEW.assignment_id, NEW.session_id
                );
            ELSIF TG_TABLE_NAME = '{_REDEMPTION}' THEN
                matches := matches AND (
                    SELECT count(*) FROM {_VOTE} vote WHERE vote.quote_id = intent.quote_id
                      AND vote.decision = 'approved' AND uvse_capital_case_evidence_delivered(
                          intent.evidence_id, vote.reviewer_id, vote.assignment_id, vote.session_id
                      )
                ) = 2;
            END IF;
            IF NOT coalesce(matches, false) THEN
                RAISE EXCEPTION 'Redemption requires exact issuer funding evidence and review delivery'
                  USING ERRCODE = '23514', CONSTRAINT = 'capital_case_evidence_proof';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_capital_case_dividend() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE draft {_DRAFT}%ROWTYPE; funding {_FUND}%ROWTYPE; matches boolean;
        BEGIN
            IF TG_TABLE_NAME = '{_DRAFT}' THEN
                matches := uvse_capital_dividend_evidence_matches(NEW, NULL, NULL, NULL);
            ELSE
                SELECT * INTO draft FROM {_DRAFT} WHERE id = NEW.declaration_id;
                IF TG_TABLE_NAME = '{_FUND}' THEN
                    funding := NEW;
                ELSE
                    SELECT * INTO funding FROM {_FUND} WHERE declaration_id = NEW.declaration_id;
                END IF;
                matches := draft.id IS NOT NULL AND funding.declaration_id IS NOT NULL
                  AND uvse_capital_dividend_evidence_matches(
                      draft, funding.approved_by, funding.assignment_id, funding.session_id
                  );
            END IF;
            IF NOT coalesce(matches, false) THEN
                RAISE EXCEPTION 'Dividend requires exact issuer declaration evidence and review delivery'
                  USING ERRCODE = '23514', CONSTRAINT = 'capital_case_evidence_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_INTENT, _VOTE, _REDEMPTION, _DRAFT, _FUND, _PAY):
        function = "redemption" if table in (_INTENT, _VOTE, _REDEMPTION) else "dividend"
        op.execute(f"""
            CREATE TRIGGER capital_case_evidence_proof BEFORE INSERT ON {table}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_case_{function}();
        """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            LOCK TABLE {_INTENT}, {_VOTE}, {_REDEMPTION}, {_DRAFT}, {_ENTITLEMENT},
                {_FUND}, {_PAY}, {_DOC}, {_READ} IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM {_DOC}) THEN
                RAISE EXCEPTION 'Retain private capital evidence before downgrade'
                    USING ERRCODE = '23514';
            END IF;
            IF EXISTS (
                SELECT 1 FROM {_INTENT} intent
                WHERE intent.expires_at > clock_timestamp()
                  AND NOT EXISTS (SELECT 1 FROM {_REDEMPTION} posted WHERE posted.quote_id = intent.quote_id)
                  AND NOT EXISTS (SELECT 1 FROM {_VOTE} veto
                                  WHERE veto.quote_id = intent.quote_id AND veto.decision = 'rejected')
            ) THEN
                RAISE EXCEPTION 'Unresolved legacy redemption funding requires private evidence guards'
                    USING ERRCODE = '23514';
            END IF;
            IF EXISTS (
                SELECT 1 FROM {_DRAFT} draft
                JOIN {_ENTITLEMENT} entitlement ON entitlement.declaration_id = draft.id
                WHERE entitlement.gross_minor > 0
                  AND (draft.payment_expires_at > clock_timestamp()
                       OR EXISTS (SELECT 1 FROM {_FUND} funded WHERE funded.declaration_id = draft.id))
                  AND NOT EXISTS (SELECT 1 FROM {_PAY} paid WHERE paid.entitlement_id = entitlement.id)
            ) THEN
                RAISE EXCEPTION 'Unresolved legacy dividend payments require private evidence guards'
                    USING ERRCODE = '23514';
            END IF;
        END $$;
    """)
    for table in (_INTENT, _VOTE, _REDEMPTION, _DRAFT, _FUND, _PAY):
        op.execute(f"DROP TRIGGER capital_case_evidence_proof ON {table}")
    for table in (_DOC, _READ):
        op.execute(f"DROP TRIGGER capital_case_evidence_guard ON {table}")
        op.execute(f"DROP TRIGGER capital_case_evidence_retain ON {table}")
    op.execute("DROP FUNCTION uvse_guard_capital_case_redemption()")
    op.execute("DROP FUNCTION uvse_guard_capital_case_dividend()")
    op.execute(f"DROP FUNCTION uvse_capital_redemption_evidence_matches({_INTENT})")
    op.execute(f"DROP FUNCTION uvse_capital_dividend_evidence_matches({_DRAFT}, uuid, uuid, uuid)")
    op.execute("DROP FUNCTION uvse_capital_case_evidence_delivered(uuid, uuid, uuid, uuid)")
    op.execute("DROP FUNCTION uvse_guard_capital_case_delivery()")
    op.execute(f"DROP FUNCTION uvse_capital_dividend_attaches({_DRAFT}, {_DOC})")
    op.execute("DROP FUNCTION uvse_guard_capital_case_document()")
    op.execute(f"DROP FUNCTION uvse_capital_case_audit({_DOC}, uuid, uuid, uuid, text)")
    op.execute(f"DROP FUNCTION uvse_capital_case_scope_current({_DOC})")
    op.drop_table(_READ)
    op.drop_table(_DOC)
