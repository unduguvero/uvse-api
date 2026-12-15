"""Require a delivered immutable written agreement for first use of a CBO guarantee."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0163_mgr_guarantee_agreement"
down_revision: str | None = "0162_collective_goal_evidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COMMITMENT = "uvse_finance_mgr_cbo_guarantee_commitment"
_ASSENT = "uvse_finance_mgr_cbo_guarantee_assent"
_DELIVERY = "uvse_finance_mgr_cbo_guarantee_delivery"
_VOTE = "uvse_finance_mgr_cbo_guarantee_vote"


def _install_readiness(*, require_agreement: bool) -> None:
    # The original payment trigger uses this same function before inserting a pending use.
    agreement_guard = (
        f"""
        AND uvse_mgr_cbo_guarantee_written_agreement(agreement) IS NOT NULL
        AND EXISTS (
            SELECT 1 FROM {_ASSENT} assent
            JOIN {_DELIVERY} delivery ON delivery.commitment_id = assent.commitment_id
                 AND delivery.session_id = assent.session_id
            JOIN uvse_audit_record audit ON audit.id = assent.audit_id
            WHERE assent.audit_id = approved.assent_audit_id AND delivery.member_id = assent.member_id
              AND delivery.agreement_sha256 = agreement.agreement_sha256
              AND delivery.delivered_at <= assent.decided_at
              AND audit.details->>'agreement_sha256' = 'sha256:' || agreement.agreement_sha256
        )
        """
        if require_agreement
        else ""
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_mgr_cbo_guarantee_ready(commitment_ref uuid)
        RETURNS TABLE (commitment_id uuid, obligation_id uuid, program_id uuid, cycle_id uuid,
            participation_id uuid, branch_id uuid, escrow_id uuid, member_id uuid, membership_id uuid,
            membership_version integer, group_id uuid, cbo_id uuid, source_wallet_id uuid, source_ledger_id uuid,
            outstanding_minor bigint, principal_minor bigint, terms_sha256 text, proposer_id uuid,
            chairperson_id uuid, secretary_id uuid, treasurer_id uuid, assent_audit_id uuid, installments jsonb)
        LANGUAGE sql VOLATILE AS $$
            SELECT approved.*
            FROM uvse_mgr_cbo_guarantee_authorized(commitment_ref) approved
            JOIN {_COMMITMENT} agreement ON agreement.id = approved.commitment_id
            WHERE uvse_mgr_cbo_guarantee_current(agreement) {agreement_guard}
        $$;
    """)


def upgrade() -> None:
    op.create_table(
        _DELIVERY,
        sa.Column(
            "commitment_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_COMMITMENT}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "session_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_session.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "member_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("agreement_sha256", sa.String(64), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.CheckConstraint("agreement_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )
    op.execute(f"""
        -- Retain the v1 bytes by rendering the same immutable terms on every read.
        CREATE FUNCTION uvse_mgr_cbo_guarantee_agreement_v1(
            commitment_ref uuid, obligation_ref uuid, cbo_ref uuid, revision_ref integer,
            principal bigint, schedule jsonb
        ) RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT concat_ws(chr(10),
                'MGR CBO guarantee repayment agreement (v1)',
                'Commitment reference: ' || commitment_ref || ' (revision ' || revision_ref || ')',
                'Contribution obligation: ' || obligation_ref,
                'Sponsoring CBO reference: ' || cbo_ref,
                'Principal: KES ' || (principal / 100) || '.' || lpad((principal % 100)::text, 2, '0'),
                'Installments due on the dates below (Africa/Nairobi):',
                (SELECT string_agg(
                    (item->>'due_date') || ' - KES ' || ((item->>'amount_minor')::bigint / 100) ||
                    '.' || lpad(((item->>'amount_minor')::bigint % 100)::text, 2, '0'),
                    chr(10) ORDER BY installment.ordinal)
                 FROM jsonb_array_elements(schedule) WITH ORDINALITY AS installment(item, ordinal)),
                'Interest: KES 0.00.',
                'Fees: KES 0.00.',
                'If the CBO pays under this guarantee, repay the listed installments manually from your own wallet to the sponsoring CBO general wallet.',
                'Your wallet will not be debited automatically.'
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_written_agreement(agreement {_COMMITMENT})
        RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT rendered.document FROM uvse_mgr_cbo_guarantee_agreement_v1(
                agreement.id, agreement.obligation_id, agreement.cbo_id,
                agreement.revision, agreement.principal_minor, agreement.installments
            ) AS rendered(document)
            WHERE agreement.agreement_evidence_id = agreement.id
              AND agreement.agreement_sha256 = encode(sha256(convert_to(rendered.document, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_agreement()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF uvse_mgr_cbo_guarantee_written_agreement(NEW) IS NULL THEN
                RAISE EXCEPTION 'MGR CBO guarantee requires an exact written agreement' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_written_agreement
            BEFORE INSERT ON {_COMMITMENT} FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_agreement();

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_delivery()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            agreement {_COMMITMENT}%ROWTYPE;
            checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT agreement FROM {_COMMITMENT} WHERE id = NEW.commitment_id;
            PERFORM uvse_mgr_cbo_guarantee_lock_stage(agreement.obligation_id, NEW.member_id);
            checked_at := clock_timestamp();
            IF NEW.member_id <> agreement.member_id OR NEW.agreement_sha256 <> agreement.agreement_sha256
               OR NEW.delivered_at NOT BETWEEN transaction_timestamp() AND checked_at
               OR NEW.delivered_at < (SELECT max(voted_at) FROM {_VOTE}
                                      WHERE commitment_id = agreement.id)
               OR NOT uvse_mgr_cbo_guarantee_current(agreement)
               OR NOT uvse_mgr_cbo_guarantee_quorum(agreement, checked_at)
               OR NOT uvse_mgr_cbo_guarantee_step_up(
                    NEW.session_id, NEW.member_id, 'client', agreement.membership_id, checked_at)
               OR uvse_mgr_cbo_guarantee_written_agreement(agreement) IS NULL
               OR NOT uvse_mgr_cbo_guarantee_audit(
                    NEW.audit_id, agreement.id, NEW.member_id, agreement.cbo_id,
                    'finance.contribution.mgr.cbo_guarantee_agreement_delivered', 'delivered',
                    agreement.terms_sha256, agreement.principal_minor)
               OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.occurred_at = transaction_timestamp()
                      AND audit.details->>'agreement_sha256' = 'sha256:' || NEW.agreement_sha256
               )
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee delivery requires the original member and approved written agreement'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_delivery_proof BEFORE INSERT ON {_DELIVERY}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_delivery();
        CREATE TRIGGER mgr_cbo_guarantee_delivery_immutable BEFORE UPDATE OR DELETE ON {_DELIVERY}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retention();
        CREATE TRIGGER mgr_cbo_guarantee_delivery_retain BEFORE TRUNCATE ON {_DELIVERY}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retention();

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_assent_delivery()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.decision = 'accepted' AND NOT EXISTS (
                SELECT 1 FROM {_COMMITMENT} agreement
                JOIN {_DELIVERY} delivery ON delivery.commitment_id = agreement.id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                WHERE agreement.id = NEW.commitment_id AND NEW.member_id = delivery.member_id
                  AND NEW.session_id = delivery.session_id AND delivery.delivered_at <= NEW.decided_at
                  AND delivery.agreement_sha256 = agreement.agreement_sha256
                  AND audit.details->>'agreement_sha256' = 'sha256:' || agreement.agreement_sha256
            ) THEN
                RAISE EXCEPTION 'MGR CBO guarantee assent requires delivery of the exact written agreement'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_assent_delivery BEFORE INSERT ON {_ASSENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_assent_delivery();
    """)
    _install_readiness(require_agreement=True)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            LOCK TABLE {_COMMITMENT}, {_DELIVERY} IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM {_DELIVERY}) OR EXISTS (
                SELECT 1 FROM {_COMMITMENT} WHERE agreement_evidence_id = id
            ) THEN
                RAISE EXCEPTION 'MGR CBO guarantee written agreements require retention' USING ERRCODE = '23514';
            END IF;
            IF EXISTS (
                SELECT 1 FROM {_COMMITMENT} agreement
                WHERE uvse_mgr_cbo_guarantee_latest(agreement)
                  AND NOT uvse_mgr_cbo_guarantee_has_use(agreement.id)
                  AND NOT EXISTS (SELECT 1 FROM {_ASSENT} assent
                      WHERE assent.commitment_id = agreement.id AND assent.decision = 'declined')
                  AND NOT EXISTS (SELECT 1 FROM {_VOTE} vote
                      WHERE vote.commitment_id = agreement.id AND vote.decision = 'declined')
            ) THEN
                RAISE EXCEPTION 'Unposted MGR CBO guarantees require the written agreement policy'
                    USING ERRCODE = '23514';
            END IF;
        END $$;
    """)
    _install_readiness(require_agreement=False)
    op.execute(f"""
        DROP TRIGGER mgr_cbo_guarantee_assent_delivery ON {_ASSENT};
        DROP TRIGGER mgr_cbo_guarantee_written_agreement ON {_COMMITMENT};
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_assent_delivery();
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_agreement();
    """)
    op.drop_table(_DELIVERY)
    op.execute(f"""
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_delivery();
        DROP FUNCTION uvse_mgr_cbo_guarantee_written_agreement({_COMMITMENT});
        DROP FUNCTION uvse_mgr_cbo_guarantee_agreement_v1(uuid, uuid, uuid, integer, bigint, jsonb);
    """)
