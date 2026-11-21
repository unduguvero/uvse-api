"""Track effective dates and Sanity publication provenance.

Revision ID: 0047_sanity_legal_provenance
Revises: 0046_identity_wallet_identifiers
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0047_sanity_legal_provenance"
down_revision: str | None = "0046_identity_wallet_identifiers"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "uvse_legal_document",
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
    )
    # Published legal documents are append-only. This migration derives the new
    # effective_at metadata from their existing immutable published_at value, so
    # hold an exclusive table lock and temporarily remove only the row mutation
    # guard inside this transactional migration. Restore the guard before commit;
    # any migration failure rolls the trigger change and backfill back together.
    op.execute("LOCK TABLE uvse_legal_document IN ACCESS EXCLUSIVE MODE")
    op.execute("DROP TRIGGER uvse_legal_document_immutable ON uvse_legal_document")
    op.execute(
        "UPDATE uvse_legal_document SET effective_at = published_at WHERE effective_at IS NULL"
    )
    op.execute(
        "CREATE TRIGGER uvse_legal_document_immutable BEFORE UPDATE OR DELETE "
        "ON uvse_legal_document FOR EACH ROW "
        "EXECUTE FUNCTION uvse_reject_audit_mutation()"
    )
    op.alter_column("uvse_legal_document", "effective_at", nullable=False)
    op.add_column(
        "uvse_legal_document", sa.Column("source_system", sa.String(length=16), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_project_id", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_dataset", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_document_id", sa.String(length=128), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_revision", sa.String(length=128), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_content_hash", sa.String(length=71), nullable=True)
    )
    op.add_column(
        "uvse_legal_document", sa.Column("source_reviewer_id", sa.String(length=200), nullable=True)
    )
    op.add_column(
        "uvse_legal_document",
        sa.Column("source_approval_reason", sa.String(length=500), nullable=True),
    )
    op.add_column(
        "uvse_legal_document",
        sa.Column("source_approved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "uvse_legal_document",
        sa.Column("source_renderer_version", sa.String(length=64), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_uvse_legal_document_effective_at"),
        "uvse_legal_document",
        "effective_at <= published_at",
    )
    op.create_check_constraint(
        op.f("ck_uvse_legal_document_source_provenance"),
        "uvse_legal_document",
        "(source_system IS NULL AND source_project_id IS NULL AND source_dataset IS NULL "
        "AND source_document_id IS NULL AND source_revision IS NULL "
        "AND source_content_hash IS NULL AND source_reviewer_id IS NULL "
        "AND source_approval_reason IS NULL AND source_approved_at IS NULL "
        "AND source_renderer_version IS NULL) OR "
        "(source_system = 'sanity' AND source_project_id IS NOT NULL "
        "AND source_dataset IS NOT NULL AND source_document_id IS NOT NULL "
        "AND source_revision IS NOT NULL AND source_content_hash IS NOT NULL "
        "AND source_reviewer_id IS NOT NULL AND source_approval_reason IS NOT NULL "
        "AND source_approved_at IS NOT NULL AND source_renderer_version IS NOT NULL "
        "AND source_document_id NOT LIKE 'drafts.%' "
        "AND source_document_id NOT LIKE 'versions.%' "
        "AND source_content_hash ~ '^sha256:[0-9a-f]{64}$' "
        "AND source_renderer_version = 'uvse-legal-markdown-v1')",
    )
    op.create_unique_constraint(
        "uq_legal_document_sanity_source",
        "uvse_legal_document",
        ["source_project_id", "source_dataset", "source_document_id"],
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_legal_document) THEN "
        "RAISE EXCEPTION 'Published legal documents and their provenance are immutable' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint("uq_legal_document_sanity_source", "uvse_legal_document", type_="unique")
    op.drop_constraint(
        op.f("ck_uvse_legal_document_source_provenance"), "uvse_legal_document", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_legal_document_effective_at"), "uvse_legal_document", type_="check"
    )
    op.drop_column("uvse_legal_document", "source_renderer_version")
    op.drop_column("uvse_legal_document", "source_approved_at")
    op.drop_column("uvse_legal_document", "source_approval_reason")
    op.drop_column("uvse_legal_document", "source_reviewer_id")
    op.drop_column("uvse_legal_document", "source_content_hash")
    op.drop_column("uvse_legal_document", "source_revision")
    op.drop_column("uvse_legal_document", "source_document_id")
    op.drop_column("uvse_legal_document", "source_dataset")
    op.drop_column("uvse_legal_document", "source_project_id")
    op.drop_column("uvse_legal_document", "source_system")
    op.drop_column("uvse_legal_document", "effective_at")
