"""Enforce independent provider-correction decisions when persisting history."""

from alembic import op

revision: str = "0173_correction_independence"
down_revision: str | None = "0172_duplicate_withdrawal"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION uvse_require_independent_provider_correction() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            reviewer_id uuid;
            excluded_ids uuid[];
            locked_ids uuid[];
        BEGIN
            IF NEW.state NOT IN ('applied', 'rejected') THEN
                RETURN NEW;
            END IF;

            -- Serialize with original decisions and verified-person link mutations.
            SELECT decision.actor_id,
                   ARRAY[proposal.actor_id, payment.requester_id, reversal.member_id,
                         status_query.initiated_by]
            INTO reviewer_id, excluded_ids
            FROM uvse_finance_payout_intent payout
            JOIN uvse_finance_request payment ON payment.id = payout.request_id
            JOIN uvse_audit_record decision ON decision.id = NEW.decision_audit_id
            JOIN uvse_audit_record proposal ON proposal.id = OLD.proposal_audit_id
            LEFT JOIN uvse_finance_payout_reversal_intent reversal
              ON reversal.id = NEW.reversal_intent_id
            LEFT JOIN uvse_finance_status_query status_query
              ON status_query.id = NEW.status_query_id
            WHERE payout.id = NEW.payout_intent_id
            FOR UPDATE OF payment NOWAIT;

            IF reviewer_id IS NULL OR excluded_ids[1] IS NULL THEN
                RAISE EXCEPTION 'provider correction requires an independent decision'
                    USING ERRCODE = '23514';
            END IF;

            excluded_ids := array_remove(excluded_ids, NULL) || ARRAY(
                SELECT approval.approver_id
                FROM uvse_finance_approval_decision approval
                JOIN uvse_finance_payout_intent payout ON payout.request_id = approval.request_id
                WHERE payout.id = NEW.payout_intent_id
            );

            locked_ids := ARRAY(
                SELECT identity.id FROM uvse_identity identity
                WHERE identity.id = reviewer_id OR identity.id = ANY(excluded_ids)
                ORDER BY identity.id FOR UPDATE NOWAIT
            );

            IF NOT (reviewer_id = ANY(locked_ids) AND excluded_ids <@ locked_ids) OR EXISTS (
                SELECT 1 FROM unnest(excluded_ids) AS excluded(actor_id)
                WHERE uvse_finance_group_same_person(reviewer_id, excluded.actor_id) IS NOT FALSE
            ) THEN
                RAISE EXCEPTION 'provider correction requires an independent decision'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER provider_correction_independent_decision
            BEFORE UPDATE OF state ON uvse_finance_provider_correction
            FOR EACH ROW EXECUTE FUNCTION uvse_require_independent_provider_correction();
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER provider_correction_independent_decision ON uvse_finance_provider_correction"
    )
    op.execute("DROP FUNCTION uvse_require_independent_provider_correction()")
