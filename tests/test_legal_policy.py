"""Current legal publication and immutable explicit acceptance share one authority."""

from uuid import uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import AcceptedLegalReference, LegalDocumentType
from uvse_api.domains.compliance.service import SqlLegalPolicy, publish_document


def test_publication_requires_explicit_caller_transaction() -> None:
    with Session() as session, pytest.raises(RuntimeError, match="explicit caller-owned"):
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="test-v1",
            title="DEVELOPMENT TEST FIXTURE Privacy Policy",
            content="DEVELOPMENT TEST FIXTURE ONLY",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )


def test_current_documents_require_both_effective_types(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        policy = SqlLegalPolicy(session)
        with pytest.raises(ValueError, match="legal_unavailable"):
            policy.current_documents()
        _publish(session, LegalDocumentType.PRIVACY_POLICY)
        with pytest.raises(ValueError, match="legal_unavailable"):
            policy.current_documents()


def _publish(session: Session, kind: LegalDocumentType, version: str = "test-v1"):
    return publish_document(
        session,
        document_type=kind,
        version=version,
        title=f"DEVELOPMENT TEST FIXTURE {kind}",
        content=f"DEVELOPMENT TEST FIXTURE ONLY\n{kind}\n{version}\n",
        operator_id=uuid4(),
        reason_code="test_fixture",
        request_id=uuid4(),
    )


def test_explicit_acceptance_is_idempotent_and_current_policy_changes_are_visible(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.identities.models import Identity

    with Session(pg_engine) as session, session.begin():
        identity = Identity(email=f"legal-{uuid4().hex}@example.test", status="pending")
        session.add(identity)
        session.flush()
        for kind in LegalDocumentType:
            _publish(session, kind)
        policy = SqlLegalPolicy(session)
        documents = policy.current_documents()
        references = tuple(
            AcceptedLegalReference(doc.id, doc.document_type, doc.version, doc.content_hash, True)
            for doc in documents
        )
        assert not policy.has_current_consent(identity.id)
        first = policy.record_consents(identity.id, references, uuid4())
        again = policy.record_consents(identity.id, references, uuid4())
        assert again == first
        assert all(row.accepted_at.tzinfo is not None for row in first)
        assert policy.has_current_consent(identity.id)
        _publish(session, LegalDocumentType.PRIVACY_POLICY, "test-v2")
        assert not policy.has_current_consent(identity.id)
        before = session.scalar(text("SELECT count(*) FROM uvse_consent_evidence"))
        with pytest.raises(ValueError, match="legal_outdated"):
            policy.record_consents(identity.id, references, uuid4())
        assert session.scalar(text("SELECT count(*) FROM uvse_consent_evidence")) == before


def test_publication_cli_does_not_print_database_error_content(
    tmp_path, monkeypatch, capsys
) -> None:
    import sys

    from sqlalchemy.exc import OperationalError

    from uvse_api.domains.compliance import publish_file

    content = tmp_path / "approved-test.txt"
    content.write_text("TEST content only", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "uvse-publish-legal",
            "--document-type",
            "privacy_policy",
            "--version",
            "test-1",
            "--title",
            "TEST",
            "--content-file",
            str(content),
            "--operator-id",
            str(uuid4()),
            "--reason-code",
            "test_fixture",
        ],
    )

    def unavailable():
        raise OperationalError(
            "INSERT private legal content", {}, Exception("private connection details")
        )

    monkeypatch.setattr(publish_file, "get_engine", unavailable)
    with pytest.raises(SystemExit) as error:
        publish_file.main()
    assert error.value.code == 2
    stderr = capsys.readouterr().err
    assert "legal_database_unavailable" in stderr
    assert "private legal content" not in stderr and "private connection details" not in stderr
