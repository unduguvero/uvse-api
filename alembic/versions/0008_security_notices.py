"""Durable allowlisted security notices with no credential payload.

Revision ID: 0008_security_notices
Revises: 0007_private_kyc
"""

from alembic import op

revision = "0008_security_notices"
down_revision = "0007_private_kyc"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice')",
    )


def downgrade() -> None:
    # Existing notice evidence cannot satisfy the old schema; never erase it silently.
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_email_delivery WHERE template='security_notice') THEN RAISE EXCEPTION 'security notices prevent downgrade'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email')",
    )
