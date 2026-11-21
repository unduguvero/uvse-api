"""Validated import boundary for approved Sanity legal-document bundles.

The exporter never publishes. This module validates an operator-reviewed bundle
before routing it through the existing transaction-bound publication policy.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, ValidationError
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import (
    LegalDocumentType,
    LegalSourceProvenance,
    PublishedLegalDocument,
)
from uvse_api.domains.compliance.service import _clock, publish_document
from uvse_api.infrastructure.database.transactions import require_transaction

type JsonValue = None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]

_MAX_CONTENT_BYTES = 1_048_576
_MAX_PORTABLE_TEXT_BYTES = 2_097_152
_RENDERER_VERSION = "uvse-legal-markdown-v1"


class _SanitySource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    system: Literal["sanity"]
    project_id: Annotated[str, Field(min_length=1, max_length=64)]
    dataset: Annotated[str, Field(min_length=1, max_length=64)]
    document_id: Annotated[str, Field(min_length=1, max_length=128)]
    revision: Annotated[str, Field(min_length=1, max_length=128)]
    kind: Literal["privacy", "terms"]
    version: Annotated[str, Field(min_length=1, max_length=64)]
    title: Annotated[str, Field(min_length=1, max_length=200)]
    effective_at: AwareDatetime
    approved_for_use: StrictBool
    approved_at: AwareDatetime
    reviewer_id: Annotated[str, Field(min_length=1, max_length=200)]
    approval_reason: Annotated[str, Field(min_length=1, max_length=500)]
    portable_text: Annotated[list[JsonValue], Field(min_length=1)]
    portable_text_sha256: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    renderer_version: Literal["uvse-legal-markdown-v1"]


class _SanityLegalBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["uvse.sanity-legal-publication.v1"] = Field(alias="schema")
    source: _SanitySource
    content: Annotated[str, Field(min_length=1)]
    content_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


@dataclass(frozen=True, slots=True)
class ValidatedSanityBundle:
    document_type: LegalDocumentType
    version: str
    title: str
    content: str
    content_hash: str
    effective_at: datetime
    source: LegalSourceProvenance


def _canonicalize(value: JsonValue) -> JsonValue:
    if isinstance(value, list):
        return [_canonicalize(child) for child in value]
    if isinstance(value, dict):
        return {key: _canonicalize(value[key]) for key in sorted(value)}
    return value


def _canonical_json(value: JsonValue) -> bytes:
    return json.dumps(
        _canonicalize(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def validate_sanity_bundle(
    bundle: object,
    *,
    expected_project_id: str,
    expected_dataset: str,
    authorized_reviewer_ids: frozenset[str],
    now: datetime,
) -> ValidatedSanityBundle:
    """Validate dataset, approval, effective date and both independently defined hashes."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("invalid_clock")
    try:
        parsed = _SanityLegalBundle.model_validate(bundle)
    except ValidationError as error:
        locations = {tuple(failure["loc"]) for failure in error.errors()}
        if ("source", "kind") in locations:
            raise ValueError("invalid_sanity_document") from None
        if ("source", "reviewer_id") in locations or (
            "source",
            "approval_reason",
        ) in locations:
            raise ValueError("invalid_sanity_approval") from None
        raise ValueError("invalid_sanity_bundle") from None

    source = parsed.source
    if (
        not expected_project_id
        or not expected_dataset
        or source.project_id != expected_project_id
        or source.dataset != expected_dataset
    ):
        raise ValueError("sanity_source_mismatch")
    if source.document_id.startswith(("drafts.", "versions.")):
        raise ValueError("sanity_draft_not_publishable")
    if not source.approved_for_use:
        raise ValueError("sanity_document_unapproved")
    if not source.reviewer_id.strip() or not source.approval_reason.strip():
        raise ValueError("invalid_sanity_approval")
    if source.reviewer_id.strip() not in authorized_reviewer_ids:
        raise ValueError("sanity_reviewer_unauthorized")
    if source.approved_at > now or source.approved_at > source.effective_at:
        raise ValueError("sanity_document_unapproved")
    if source.effective_at > now:
        raise ValueError("sanity_document_not_effective")

    source_bytes = _canonical_json(source.portable_text)
    if len(source_bytes) > _MAX_PORTABLE_TEXT_BYTES:
        raise ValueError("invalid_sanity_bundle")
    source_hash = f"sha256:{hashlib.sha256(source_bytes).hexdigest()}"
    if source_hash != source.portable_text_sha256:
        raise ValueError("sanity_source_hash_mismatch")

    try:
        content_bytes = parsed.content.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid_sanity_bundle") from None
    if not parsed.content.strip() or len(content_bytes) > _MAX_CONTENT_BYTES:
        raise ValueError("invalid_sanity_bundle")
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    if content_hash != parsed.content_sha256:
        raise ValueError("sanity_render_hash_mismatch")

    document_type = (
        LegalDocumentType.PRIVACY_POLICY
        if source.kind == "privacy"
        else LegalDocumentType.TERMS_OF_SERVICE
    )
    return ValidatedSanityBundle(
        document_type=document_type,
        version=source.version.strip(),
        title=source.title.strip(),
        content=parsed.content,
        content_hash=content_hash,
        effective_at=source.effective_at,
        source=LegalSourceProvenance(
            project_id=source.project_id,
            dataset=source.dataset,
            document_id=source.document_id,
            revision=source.revision,
            portable_text_hash=source_hash,
            reviewer_id=source.reviewer_id.strip(),
            approval_reason=source.approval_reason.strip(),
            approved_at=source.approved_at,
            renderer_version=source.renderer_version,
        ),
    )


def publish_sanity_bundle(
    session: Session,
    bundle: object,
    *,
    expected_project_id: str,
    expected_dataset: str,
    authorized_reviewer_ids: frozenset[str],
    operator_id: UUID,
    reason_code: str,
    request_id: UUID,
) -> PublishedLegalDocument:
    """Publish a validated bundle through the shared legal transaction and audit policy."""
    require_transaction(session)
    validated = validate_sanity_bundle(
        bundle,
        expected_project_id=expected_project_id,
        expected_dataset=expected_dataset,
        authorized_reviewer_ids=authorized_reviewer_ids,
        now=_clock(session),
    )
    return publish_document(
        session,
        document_type=validated.document_type,
        version=validated.version,
        title=validated.title,
        content=validated.content,
        operator_id=operator_id,
        reason_code=reason_code,
        request_id=request_id,
        effective_at=validated.effective_at,
        source=validated.source,
    )
