"""Explicit table ownership gate for Alembic autogeneration."""

import json
import re
from pathlib import Path
from typing import Any

from sqlalchemy import MetaData

_MANIFEST = Path(__file__).with_name("ownership.json")


def owned_table_names(manifest: dict[str, Any] | None = None) -> frozenset[str]:
    """Reject unapproved legacy mappings and malformed ownership declarations."""
    document = manifest if manifest is not None else json.loads(_MANIFEST.read_text())
    if document.get("schema_version") != 1:
        raise RuntimeError("Unsupported schema-ownership manifest version")

    new_tables = document.get("fastapi_owned_tables")
    handoffs = document.get("legacy_handoffs")
    if not isinstance(new_tables, list) or not isinstance(handoffs, list):
        raise RuntimeError("Schema ownership lists must be explicit")

    prefix = document.get("new_table_prefix")
    if prefix != "uvse_":
        raise RuntimeError("New tables must use the uvse_ prefix")

    approved: set[str] = set()
    valid_name = re.compile(r"^[a-z][a-z0-9_]*$")
    for name in new_tables:
        if (
            not isinstance(name, str)
            or not name.startswith(prefix)
            or not valid_name.fullmatch(name)
        ):
            raise RuntimeError("New table does not use the uvse_ prefix")
        if name in approved:
            raise RuntimeError("Duplicate owned table")
        approved.add(name)

    for handoff in handoffs:
        if not isinstance(handoff, dict):
            raise RuntimeError("Legacy handoff requires an approval record")
        name = handoff.get("table")
        source_sha = handoff.get("source_commit")
        approval_ref = handoff.get("approval_ref")
        if not all(
            isinstance(value, str) and value.strip()
            for value in (name, source_sha, approval_ref)
        ):
            raise RuntimeError("Legacy handoff missing approved source and review reference")
        if not valid_name.fullmatch(name):
            raise RuntimeError("Legacy handoff table name must be a safe identifier")
        if name in approved:
            raise RuntimeError("Duplicate owned table")
        approved.add(name)

    return frozenset(approved)


def validate_owned_metadata(metadata: MetaData, approved: frozenset[str]) -> None:
    """Prevent Alembic from creating/modifying any table without formal ownership."""
    unexpected = set(metadata.tables) - approved
    if unexpected:
        joined = ", ".join(sorted(unexpected))
        raise RuntimeError(f"SQLAlchemy models include unapproved tables: {joined}")


def table_name_in_scope(
    name: str | None, type_: str, approved: frozenset[str]
) -> bool:
    """Exclude *all* non-owned reflected tables from Alembic comparisons."""
    if type_ == "table":
        return name is not None and name in approved
    return True
