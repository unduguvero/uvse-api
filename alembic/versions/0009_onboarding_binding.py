"""Freeze exact original onboarding placements from immutable acceptance evidence.

Revision ID: 0009_onboarding_binding
Revises: 0008_security_notices
"""

from collections import defaultdict
from uuid import uuid4

import sqlalchemy as sa

from alembic import op

revision = "0009_onboarding_binding"
down_revision = "0008_security_notices"
branch_labels = None
depends_on = None

# Historical SQL is frozen in this revision; never import live domain implementation.
_CANDIDATES = "\nWITH accepted AS (\n    SELECT a.*, count(*) OVER (PARTITION BY request_id) AS chain_count\n    FROM uvse_audit_record a\n    WHERE action = 'invitation.accepted' AND outcome = 'success'\n), placed AS (\n    SELECT a.*, count(*) OVER (PARTITION BY request_id) AS chain_count\n    FROM uvse_audit_record a\n    WHERE action = 'invitation.placement_created' AND outcome = 'success'\n)\nSELECT r.user_id, i.id AS invitation_id, i.audience,\n       CASE WHEN p.resource_type = 'membership' THEN p.resource_id END AS membership_id,\n       CASE WHEN p.resource_type = 'admin_assignment' THEN p.resource_id END AS assignment_id,\n       i.organization_id, i.organization_kind, i.target_role, r.created_at\nFROM uvse_registration_receipt r\nJOIN uvse_identity u ON u.id = r.user_id\nJOIN uvse_invitation i ON i.id = r.invitation_id\nJOIN accepted a ON a.resource_id = i.id\nJOIN placed p ON p.request_id = a.request_id\nLEFT JOIN uvse_membership m ON p.resource_type = 'membership' AND m.id = p.resource_id\nLEFT JOIN uvse_admin_assignment d ON p.resource_type = 'admin_assignment' AND d.id = p.resource_id\nWHERE a.chain_count = 1 AND p.chain_count = 1\n  AND a.actor_type = 'user' AND p.actor_type = 'user'\n  AND a.actor_id = r.user_id AND p.actor_id = r.user_id\n  AND a.resource_type = 'invitation'\n  AND a.scope_id = i.organization_id AND p.scope_id = i.organization_id\n  AND a.details->>'state' = 'accepted' AND p.details->>'state' = 'pending'\n  AND a.details->>'audience' = i.audience\n  AND a.details->>'version' = i.revision::text\n  AND i.state = 'accepted' AND i.accepted_by = r.user_id\n  AND i.recipient_email = u.email\n  AND (\n    (i.audience = 'client' AND i.target_role = 'member' AND m.user_id = r.user_id\n     AND ((i.organization_kind = 'cbo' AND m.cbo_id = i.organization_id AND m.group_id IS NULL)\n       OR (i.organization_kind = 'group' AND m.group_id = i.organization_id)))\n    OR\n    (i.audience = 'admin' AND d.user_id = r.user_id AND d.role = i.target_role\n     AND d.organization_id = i.organization_id AND d.scope_kind = i.organization_kind)\n  )\n"


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_registration_invitation_user", "uvse_registration_receipt", ["invitation_id", "user_id"]
    )
    op.create_table(
        "uvse_onboarding_binding",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("invitation_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(length=16), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=True),
        sa.Column("assignment_id", sa.Uuid(), nullable=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_kind", sa.String(length=16), nullable=False),
        sa.Column("target_role", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(audience = 'client' AND membership_id IS NOT NULL AND assignment_id IS NULL) OR (audience = 'admin' AND membership_id IS NULL AND assignment_id IS NOT NULL)",
            name=op.f("ck_uvse_onboarding_binding_placement_audience"),
        ),
        sa.CheckConstraint(
            "(target_role = 'member' AND audience = 'client' AND organization_kind IN ('cbo','group')) OR (target_role = 'foundation_admin' AND audience = 'admin' AND organization_kind = 'foundation') OR (target_role = 'branch_admin' AND audience = 'admin' AND organization_kind = 'branch') OR (target_role = 'cbo_admin' AND audience = 'admin' AND organization_kind = 'cbo') OR (target_role = 'group_leader' AND audience = 'admin' AND organization_kind = 'group')",
            name=op.f("ck_uvse_onboarding_binding_role_scope_audience"),
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            name=op.f("fk_uvse_onboarding_binding_assignment_id_uvse_admin_assignment"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["invitation_id", "user_id"],
            ["uvse_registration_receipt.invitation_id", "uvse_registration_receipt.user_id"],
            name=op.f("fk_uvse_onboarding_binding_invitation_id_uvse_registration_receipt"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_uvse_onboarding_binding_membership_id_uvse_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_uvse_onboarding_binding_organization_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_onboarding_binding_user_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_uvse_onboarding_binding")),
        sa.UniqueConstraint("id", name=op.f("uq_uvse_onboarding_binding_id")),
        sa.UniqueConstraint("invitation_id", name=op.f("uq_uvse_onboarding_binding_invitation_id")),
    )
    candidates = defaultdict(list)
    connection = op.get_bind()
    for row in connection.execute(sa.text(_CANDIDATES)).mappings():
        candidates[row["user_id"]].append(dict(row))
    for matches in candidates.values():
        if len(matches) == 1:
            values = matches[0]
            values["id"] = uuid4()
            connection.execute(
                sa.text(
                    "INSERT INTO uvse_onboarding_binding (user_id,id,invitation_id,audience,membership_id,assignment_id,organization_id,organization_kind,target_role,created_at) VALUES (:user_id,:id,:invitation_id,:audience,:membership_id,:assignment_id,:organization_id,:organization_kind,:target_role,:created_at)"
                ),
                values,
            )
    # Missing/ambiguous chains deliberately remain unbound and fail closed at runtime.
    op.execute(
        "CREATE TRIGGER uvse_onboarding_binding_immutable BEFORE UPDATE OR DELETE ON uvse_onboarding_binding FOR EACH ROW EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_onboarding_binding_no_truncate BEFORE TRUNCATE ON uvse_onboarding_binding FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )


def downgrade() -> None:
    op.drop_table("uvse_onboarding_binding")
    op.drop_constraint(
        "uq_registration_invitation_user", "uvse_registration_receipt", type_="unique"
    )
