"""Publish an operator-supplied approved legal file without a first-admin cycle."""

import argparse
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import unit_of_work


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--document-type", choices=[kind.value for kind in LegalDocumentType], required=True
    )
    parser.add_argument("--version", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--content-file", type=Path, required=True)
    parser.add_argument("--operator-id", type=UUID, required=True)
    parser.add_argument("--reason-code", required=True)
    parser.add_argument("--request-id", type=UUID, default=None)
    args = parser.parse_args()
    try:
        if args.content_file.stat().st_size > 1048576:
            raise ValueError("invalid_legal_document")
        content = args.content_file.read_text(encoding="utf-8")
        with unit_of_work(get_engine()) as session:
            document = publish_document(
                session,
                document_type=LegalDocumentType(args.document_type),
                version=args.version,
                title=args.title,
                content=content,
                operator_id=args.operator_id,
                reason_code=args.reason_code,
                request_id=args.request_id or uuid4(),
            )
    except (OSError, UnicodeError):
        parser.error("legal_file_unreadable")
    except ValueError as error:
        parser.error(str(error))
    except (SQLAlchemyError, RuntimeError):
        parser.error("legal_database_unavailable")
    print(
        f"Published legal document: {document.id}; type: {document.document_type}; version: {document.version}"
    )
    print(f"Content SHA-256: {document.content_hash}")


if __name__ == "__main__":
    main()
