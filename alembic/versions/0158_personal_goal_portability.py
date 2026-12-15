"""Keep a member's own personal goal in its original custody after a governed move."""

from alembic import op

revision: str = "0158_personal_goal_portability"
down_revision: str | None = "0157_sandbox_succession_intake"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_QUALIFIED_CUSTODY = """
                   AND escrow.state = 'active'
"""
_DIRECT_CUSTODY = """
                   AND escrow.branch_organization_id = branch.id
                   AND (
                       (member.group_id IS NULL AND program.scope_organization_id = cbo.id)
                       OR (
                           own_group.kind = 'group' AND own_group.state = 'active'
                           AND own_group.parent_id = cbo.id
                           AND (
                               program.scope_organization_id = own_group.id
                               OR (
                                   program.scope_organization_id = cbo.id AND EXISTS (
                                       SELECT 1 FROM uvse_finance_contribution_participation participant
                                       WHERE participant.program_id = program.id
                                         AND participant.target_type = 'organization'
                                         AND participant.organization_id = own_group.id
                                         AND participant.state = 'accepted'
                                   )
                               )
                           )
                       )
                   )
"""


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION uvse_member_portable_goal_branch(goal_ref uuid, membership_ref uuid, owner_ref uuid)
        RETURNS uuid LANGUAGE sql STABLE AS $$
            WITH RECURSIVE transfer_lineage AS (
                SELECT move.* FROM uvse_membership_transfer move
                JOIN uvse_membership selected ON selected.id = move.destination_membership_id
                JOIN uvse_organization current_cbo ON current_cbo.id = selected.cbo_id
                JOIN uvse_organization current_branch ON current_branch.id = current_cbo.parent_id
                JOIN uvse_organization current_foundation ON current_foundation.id = current_branch.parent_id
                WHERE move.state = 'approved' AND move.member_id = owner_ref AND selected.id = membership_ref
                  AND selected.user_id = owner_ref AND selected.state = 'active'
                  AND selected.starts_at <= clock_timestamp()
                  AND (selected.expires_at IS NULL OR selected.expires_at > clock_timestamp())
                  AND current_cbo.kind = 'cbo' AND current_cbo.state = 'active'
                  AND current_branch.kind = 'branch' AND current_branch.state = 'active'
                  AND current_foundation.kind = 'foundation' AND current_foundation.state = 'active'
                  AND current_foundation.id = move.foundation_id
                UNION
                SELECT earlier.* FROM uvse_membership_transfer earlier
                JOIN transfer_lineage later ON earlier.destination_membership_id = later.source_membership_id
                WHERE earlier.state = 'approved' AND earlier.member_id = later.member_id
                  AND earlier.foundation_id = later.foundation_id AND earlier.decided_at <= later.decided_at
            ),
            candidates AS (
                SELECT DISTINCT move.source_branch_id FROM transfer_lineage move
                JOIN uvse_finance_contribution_program goal ON goal.id = goal_ref
                JOIN uvse_membership historical ON historical.id = move.source_membership_id
                JOIN uvse_organization original_scope ON original_scope.id = goal.scope_organization_id
                JOIN uvse_organization original_cbo ON original_cbo.id = move.source_cbo_id
                JOIN uvse_organization original_branch ON original_branch.id = move.source_branch_id
                WHERE goal.program_type = 'personal_goal' AND goal.owner_type = 'member'
                  AND goal.beneficiary_type = 'member' AND goal.beneficiary_identity_id = owner_ref
                  AND goal.owner_identity_id = owner_ref AND goal.initiator_identity_id = owner_ref
                  AND historical.user_id = owner_ref AND historical.state = 'revoked'
                  AND historical.revoked_at = move.decided_at
                  AND goal.created_at BETWEEN historical.starts_at AND move.decided_at
                  AND original_scope.state = 'active' AND original_cbo.state = 'active'
                  AND original_branch.kind = 'branch' AND original_branch.state = 'active'
                  AND original_cbo.kind = 'cbo' AND original_cbo.parent_id = original_branch.id
                  AND original_branch.parent_id = move.foundation_id
                  AND ((original_scope.kind = 'cbo' AND original_scope.id = move.source_cbo_id)
                    OR (original_scope.kind = 'group' AND original_scope.id = move.source_group_id
                        AND original_scope.parent_id = move.source_cbo_id))
            )
            SELECT source_branch_id FROM candidates WHERE (SELECT count(*) FROM candidates) = 1
        $$;
    """)
    _continuation_guard(portable=True)


def _continuation_guard(*, portable: bool) -> None:
    custody = _DIRECT_CUSTODY.strip().removeprefix("AND ")
    if portable:
        custody = (
            f"(({custody}) OR escrow.branch_organization_id = "
            "uvse_member_portable_goal_branch(program.id, member.id, NEW.owner_id))"
        )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_guard_goal_continuation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Personal goal continuation history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1
                  FROM uvse_finance_contribution_cycle cycle
                  JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                  JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                  JOIN uvse_membership member ON member.id = NEW.membership_id
                  JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                  JOIN uvse_organization branch ON branch.id = cbo.parent_id
                  JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                  LEFT JOIN uvse_organization own_group ON own_group.id = member.group_id
                  JOIN uvse_identity identity ON identity.id = member.user_id
                  JOIN uvse_finance_contribution_participation owner
                    ON owner.program_id = program.id AND owner.identity_id = NEW.owner_id
                  JOIN uvse_finance_contribution_cycle_participation assignment
                    ON assignment.cycle_id = cycle.id AND assignment.participation_id = owner.id
                  JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                 WHERE cycle.id = NEW.cycle_id AND cycle.state = 'active'
                   AND cycle.version = NEW.previous_version
                   AND cycle.target_minor = NEW.retained_minor AND cycle.due_at = NEW.previous_due_at
                   AND cycle.collected_minor = NEW.retained_minor
                   AND program.state = 'active' AND program.version = cycle.program_version
                   AND program.program_type = 'personal_goal' AND program.owner_type = 'member'
                   AND program.beneficiary_type = 'member' AND program.owner_identity_id = NEW.owner_id
                   AND program.initiator_identity_id = NEW.owner_id
                   AND program.beneficiary_identity_id = NEW.owner_id
                   AND member.user_id = NEW.owner_id AND member.state = 'active'
                   AND member.starts_at <= clock_timestamp()
                   AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                   AND identity.status = 'active'
                   AND cbo.kind = 'cbo' AND cbo.state = 'active'
                   AND branch.kind = 'branch' AND branch.state = 'active'
                   AND foundation.kind = 'foundation' AND foundation.state = 'active'
                   {_QUALIFIED_CUSTODY}
                   AND {custody}
                   AND owner.target_type = 'member' AND owner.state = 'approved'
                   AND owner.assigned_minor = NEW.retained_minor
                   AND assignment.state = 'enrolled' AND assignment.assigned_minor = NEW.retained_minor
                   AND audit.actor_type = 'user' AND audit.actor_id = NEW.owner_id
                   AND audit.action = 'finance.contribution.goal_continued'
                   AND audit.resource_type = 'contribution_goal_continuation'
                   AND audit.resource_id = NEW.id AND audit.scope_id = program.scope_organization_id
                   AND audit.outcome = 'success' AND audit.details->>'purpose' = NEW.action
                   AND audit.details->>'amount_minor' = NEW.target_minor::text
                   AND audit.details->>'version' = (cycle.version + 1)::text
                   AND NEW.approved_at <= clock_timestamp() AND NEW.due_at > clock_timestamp()
            ) THEN
                RAISE EXCEPTION 'Personal goal continuation lacks bound evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)


def downgrade() -> None:
    _continuation_guard(portable=False)
    op.execute("DROP FUNCTION uvse_member_portable_goal_branch(uuid, uuid, uuid)")
