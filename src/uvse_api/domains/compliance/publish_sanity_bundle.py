"""Dry-run or explicitly publish an approved Sanity legal bundle via FastAPI policy."""

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.domains.compliance.sanity_publication import (
    publish_sanity_bundle,
    validate_sanity_bundle,
)
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import unit_of_work

_MAX_BUNDLE_BYTES = 4_194_304
_PUBLISH_CONFIRMATION = "PUBLISH_APPROVED_LEGAL"


def _reviewer_allowlist(parser: argparse.ArgumentParser) -> frozenset[str]:
    reviewer_ids = frozenset(
        reviewer_id.strip()
        for reviewer_id in os.environ.get("UVSE_SANITY_LEGAL_REVIEWER_IDS", "").split(",")
        if reviewer_id.strip()
    )
    if not reviewer_ids:
        parser.error("sanity_legal_reviewer_allowlist_required")
    return reviewer_ids


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--operator-id", type=UUID, required=True)
    parser.add_argument("--reason-code", required=True)
    parser.add_argument("--request-id", type=UUID, default=None)
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Persist the approved publication. Without this flag the command is validation-only.",
    )
    parser.add_argument("--confirm-publication", default=None)
    args = parser.parse_args()

    if args.publish and args.confirm_publication != _PUBLISH_CONFIRMATION:
        parser.error("explicit_publish_confirmation_required")
    if not args.publish and args.confirm_publication is not None:
        parser.error("publish_flag_required_for_confirmation")
    project_id = os.environ.get("UVSE_EXPECTED_SANITY_PROJECT_ID", "")
    dataset = os.environ.get("UVSE_EXPECTED_SANITY_DATASET", "")
    reviewer_ids = _reviewer_allowlist(parser)

    try:
        if args.bundle.stat().st_size > _MAX_BUNDLE_BYTES:
            raise ValueError("invalid_sanity_bundle")
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        validated = validate_sanity_bundle(
            bundle,
            expected_project_id=project_id,
            expected_dataset=dataset,
            authorized_reviewer_ids=reviewer_ids,
            now=datetime.now(UTC),
        )
        publication = None
        if args.publish:
            with unit_of_work(get_engine()) as session:
                publication = publish_sanity_bundle(
                    session,
                    bundle,
                    expected_project_id=project_id,
                    expected_dataset=dataset,
                    authorized_reviewer_ids=reviewer_ids,
                    operator_id=args.operator_id,
                    reason_code=args.reason_code,
                    request_id=args.request_id or uuid4(),
                )
    except (OSError, UnicodeError, json.JSONDecodeError):
        parser.error("sanity_legal_bundle_unreadable")
    except ValueError as error:
        parser.error(str(error))
    except (SQLAlchemyError, RuntimeError):
        parser.error("legal_database_unavailable")

    summary = {
        "result": "published" if publication is not None else "dry_run_validated",
        "document_type": validated.document_type.value,
        "version": validated.version,
        "title": validated.title,
        "source_project_id": validated.source.project_id,
        "source_dataset": validated.source.dataset,
        "source_document_id": validated.source.document_id,
        "source_revision": validated.source.revision,
        "reviewer_id": validated.source.reviewer_id,
        "source_portable_text_sha256": validated.source.portable_text_hash,
        "fastapi_content_sha256": validated.content_hash,
        "effective_at": validated.effective_at.isoformat(),
    }
    if publication is not None:
        summary["publication_id"] = str(publication.id)
        summary["published_at"] = publication.published_at.isoformat()
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
