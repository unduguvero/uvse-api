"""Autogeneration must ignore Django tables and reject accidental model ownership."""

import pytest
from sqlalchemy import Column, Integer, MetaData, Table

from uvse_api.infrastructure.database.ownership import (
    owned_table_names,
    table_name_in_scope,
    validate_owned_metadata,
)


def test_default_manifest_owns_no_tables() -> None:
    assert owned_table_names() == frozenset()
    assert not table_name_in_scope("helpdesk_ticketcategory", "table", frozenset())
    assert not table_name_in_scope("users_customuser", "table", frozenset())


def test_metadata_must_be_approved_explicitly() -> None:
    metadata = MetaData()
    Table("helpdesk_ticketcategory", metadata, Column("id", Integer, primary_key=True))
    with pytest.raises(RuntimeError, match="unapproved tables"):
        validate_owned_metadata(metadata, frozenset())


def test_new_owned_table_allowed_after_manifest_review() -> None:
    m = {
        "schema_version": 1,
        "new_table_prefix": "uvse_",
        "fastapi_owned_tables": ["uvse_outbox"],
        "legacy_handoffs": [],
    }
    approved = owned_table_names(m)
    metadata = MetaData()
    Table("uvse_outbox", metadata, Column("id", Integer, primary_key=True))
    validate_owned_metadata(metadata, approved)
    assert table_name_in_scope("uvse_outbox", "table", approved)


def test_new_table_cannot_claim_legacy_prefix() -> None:
    with pytest.raises(RuntimeError, match="uvse_ prefix"):
        owned_table_names(
            {
                "schema_version": 1,
                "new_table_prefix": "uvse_",
                "fastapi_owned_tables": ["users_customuser"],
                "legacy_handoffs": [],
            }
        )


def test_legacy_handoffs_require_explicit_approval_reference() -> None:
    with pytest.raises(RuntimeError, match="Legacy handoff missing"):
        owned_table_names(
            {
                "schema_version": 1,
                "new_table_prefix": "uvse_",
                "fastapi_owned_tables": [],
                "legacy_handoffs": [{"table": "helpdesk_ticketcategory"}],
            }
        )


def test_non_table_types_remain_in_scope_for_owned_tables() -> None:
    assert table_name_in_scope("id", "column", frozenset())


def test_valid_legacy_handover_needs_approval_metadata() -> None:
    approved = owned_table_names(
        {
            "schema_version": 1,
            "new_table_prefix": "uvse_",
            "fastapi_owned_tables": [],
            "legacy_handoffs": [
                {
                    "table": "helpdesk_ticketcategory",
                    "source_commit": "f7a75894be4cee5af13aa905bd059ba791878ff3",
                    "approval_ref": "UVSE-MIG-EXAMPLE-001",
                }
            ],
        }
    )
    assert approved == frozenset({"helpdesk_ticketcategory"})
