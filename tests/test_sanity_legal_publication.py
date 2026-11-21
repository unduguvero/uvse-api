"""Synthetic acceptance for the trusted Sanity-to-PostgreSQL legal bridge."""

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.models import LegalDocument
from uvse_api.domains.compliance.sanity_publication import (
    ValidatedSanityBundle,
    publish_sanity_bundle,
    validate_sanity_bundle,
)

_NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical_json(value: object) -> str:
    def canonicalize(item: object) -> object:
        if isinstance(item, list):
            return [canonicalize(child) for child in item]
        if isinstance(item, dict):
            return {key: canonicalize(item[key]) for key in sorted(item)}
        return item

    return json.dumps(canonicalize(value), ensure_ascii=False, separators=(",", ":"))


def _bundle(**overrides: object) -> dict[str, object]:
    body: list[dict[str, object]] = [
        {
            "_key": "block-1",
            "_type": "block",
            "style": "normal",
            "markDefs": [],
            "children": [
                {"_key": "span-1", "_type": "span", "marks": [], "text": "Synthetic legal fixture."}
            ],
        }
    ]
    content = "Synthetic legal fixture."
    source: dict[str, object] = {
        "system": "sanity",
        "project_id": "synthetic-project",
        "dataset": "synthetic-dataset",
        "document_id": "legalDocument-privacy-v1",
        "revision": "synthetic-revision-1",
        "kind": "privacy",
        "version": "test-v1",
        "title": "DEVELOPMENT TEST FIXTURE Privacy Notice",
        "effective_at": "2026-11-20T10:00:00Z",
        "approved_for_use": True,
        "approved_at": "2026-11-20T09:00:00Z",
        "reviewer_id": "synthetic-legal-reviewer",
        "approval_reason": "Synthetic fixture only",
        "portable_text": body,
        "portable_text_sha256": f"sha256:{_sha256(_canonical_json(body).encode('utf-8'))}",
        "renderer_version": "uvse-legal-markdown-v1",
    }
    result: dict[str, object] = {
        "schema": "uvse.sanity-legal-publication.v1",
        "source": source,
        "content": content,
        "content_sha256": _sha256(content.encode("utf-8")),
    }
    for dotted, value in overrides.items():
        if dotted.startswith("source."):
            source[dotted.removeprefix("source.")] = value
        else:
            result[dotted] = value
    return result


def _source(bundle: dict[str, object]) -> dict[str, object]:
    source = bundle.get("source")
    assert isinstance(source, dict)
    return source


def _validate(bundle: dict[str, object]) -> ValidatedSanityBundle:
    return validate_sanity_bundle(
        bundle,
        expected_project_id="synthetic-project",
        expected_dataset="synthetic-dataset",
        authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
        now=_NOW,
    )


def test_sanity_bundle_validates_independent_source_and_render_hashes() -> None:
    validated = _validate(_bundle())

    assert validated.document_type.value == "privacy_policy"
    assert validated.source.portable_text_hash.startswith("sha256:")
    assert validated.content_hash == _sha256(b"Synthetic legal fixture.")
    assert validated.source.document_id == "legalDocument-privacy-v1"


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("source.project_id", "another-project", "sanity_source_mismatch"),
        ("source.dataset", "staging", "sanity_source_mismatch"),
        ("source.kind", "userConsent", "invalid_sanity_document"),
        ("source.document_id", "drafts.legalDocument-privacy-v1", "sanity_draft_not_publishable"),
        ("source.approved_for_use", False, "sanity_document_unapproved"),
        ("source.effective_at", "2099-01-01T00:00:00Z", "sanity_document_not_effective"),
        ("source.approved_at", "2099-01-01T00:00:00Z", "sanity_document_unapproved"),
        ("source.reviewer_id", "", "invalid_sanity_approval"),
        ("source.approval_reason", "", "invalid_sanity_approval"),
        ("source.portable_text_sha256", "sha256:" + "0" * 64, "sanity_source_hash_mismatch"),
        ("content_sha256", "0" * 64, "sanity_render_hash_mismatch"),
    ],
)
def test_sanity_bundle_fails_closed_on_invalid_approval_or_content(
    field: str, value: object, error: str
) -> None:
    bundle = _bundle(**{field: value})

    with pytest.raises(ValueError, match=error):
        _validate(bundle)


def test_sanity_bundle_rejects_unknown_schema_and_renderer() -> None:
    with pytest.raises(ValueError, match="invalid_sanity_bundle"):
        _validate(_bundle(schema="uvse.sanity-legal-publication.v0"))
    with pytest.raises(ValueError, match="invalid_sanity_bundle"):
        _validate(_bundle(**{"source.renderer_version": "unknown"}))


def test_sanity_bundle_rejects_reviewer_outside_allowlist() -> None:
    with pytest.raises(ValueError, match="sanity_reviewer_unauthorized"):
        validate_sanity_bundle(
            _bundle(**{"source.reviewer_id": "different-reviewer"}),
            expected_project_id="synthetic-project",
            expected_dataset="synthetic-dataset",
            authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
            now=_NOW,
        )


def test_publication_requires_explicit_transaction_and_expected_source() -> None:
    with Session() as session, pytest.raises(RuntimeError, match="explicit caller-owned"):
        publish_sanity_bundle(
            session,
            _bundle(),
            expected_project_id="synthetic-project",
            expected_dataset="synthetic-dataset",
            authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )


def test_sanity_publication_records_hash_provenance_and_effective_date(pg_engine: Engine) -> None:
    operator_id = uuid4()
    request_id = uuid4()
    bundle = _bundle()
    with Session(pg_engine) as session, session.begin():
        published = publish_sanity_bundle(
            session,
            bundle,
            expected_project_id="synthetic-project",
            expected_dataset="synthetic-dataset",
            authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
            operator_id=operator_id,
            reason_code="synthetic_legal_acceptance",
            request_id=request_id,
        )
        row = session.scalar(select(LegalDocument).where(LegalDocument.id == published.id))
        assert row is not None
        assert row.source_system == "sanity"
        assert row.source_project_id == "synthetic-project"
        assert row.source_dataset == "synthetic-dataset"
        assert row.source_document_id == "legalDocument-privacy-v1"
        assert row.source_revision == "synthetic-revision-1"
        assert row.source_content_hash == _source(bundle)["portable_text_sha256"]
        assert row.source_reviewer_id == "synthetic-legal-reviewer"
        assert row.effective_at == datetime(2026, 11, 20, 10, 0, tzinfo=UTC)
        assert row.content_hash == bundle["content_sha256"]
        assert row.operator_id == operator_id
        assert row.request_id == request_id
        audit_details = session.execute(
            text(
                "SELECT details FROM uvse_audit_record "
                "WHERE resource_type = 'legal_document' AND resource_id = :resource_id"
            ),
            {"resource_id": str(published.id)},
        ).scalar_one()
        portable_text_hash = _source(bundle)["portable_text_sha256"]
        assert isinstance(portable_text_hash, str)
        assert audit_details["source_system"] == "sanity"
        assert (
            audit_details["source_document_hash"] == f"h{_sha256(b'legalDocument-privacy-v1')[:63]}"
        )
        assert (
            audit_details["source_content_hash"]
            == f"h{portable_text_hash.removeprefix('sha256:')[:63]}"
        )

        audit_count = session.scalar(
            text(
                "SELECT count(*) FROM uvse_audit_record "
                "WHERE resource_type = 'legal_document' AND resource_id = :resource_id"
            ),
            {"resource_id": str(published.id)},
        )
        repeated = publish_sanity_bundle(
            session,
            bundle,
            expected_project_id="synthetic-project",
            expected_dataset="synthetic-dataset",
            authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
            operator_id=operator_id,
            reason_code="synthetic_legal_acceptance",
            request_id=uuid4(),
        )
        assert repeated.id == published.id
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM uvse_audit_record "
                    "WHERE resource_type = 'legal_document' AND resource_id = :resource_id"
                ),
                {"resource_id": str(published.id)},
            )
            == audit_count
        )
        with pytest.raises(ValueError, match="legal_version_conflict"):
            publish_sanity_bundle(
                session,
                _bundle(**{"source.revision": "changed-synthetic-revision"}),
                expected_project_id="synthetic-project",
                expected_dataset="synthetic-dataset",
                authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
                operator_id=operator_id,
                reason_code="synthetic_legal_acceptance",
                request_id=uuid4(),
            )


def test_sanity_publication_rejects_future_document_before_writes(pg_engine: Engine) -> None:
    bundle = _bundle(**{"source.effective_at": "2099-01-01T00:00:00Z"})
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(ValueError, match="sanity_document_not_effective"):
            publish_sanity_bundle(
                session,
                bundle,
                expected_project_id="synthetic-project",
                expected_dataset="synthetic-dataset",
                authorized_reviewer_ids=frozenset({"synthetic-legal-reviewer"}),
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        assert session.scalar(select(LegalDocument.id)) is None


def test_publication_cli_dry_run_never_opens_database(tmp_path, monkeypatch, capsys) -> None:
    import sys

    from uvse_api.domains.compliance import publish_sanity_bundle as command

    bundle_file = tmp_path / "synthetic-legal.json"
    bundle_file.write_text(json.dumps(_bundle()), encoding="utf-8")
    monkeypatch.setenv("UVSE_EXPECTED_SANITY_PROJECT_ID", "synthetic-project")
    monkeypatch.setenv("UVSE_EXPECTED_SANITY_DATASET", "synthetic-dataset")
    monkeypatch.setenv("UVSE_SANITY_LEGAL_REVIEWER_IDS", "synthetic-legal-reviewer")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "uvse-publish-sanity-legal",
            "--bundle",
            str(bundle_file),
            "--operator-id",
            str(uuid4()),
            "--reason-code",
            "test_fixture",
        ],
    )
    monkeypatch.setattr(command, "get_engine", lambda: pytest.fail("dry-run opened the database"))

    command.main()

    summary = json.loads(capsys.readouterr().out)
    assert summary["result"] == "dry_run_validated"
    assert summary["source_portable_text_sha256"].startswith("sha256:")
    assert summary["fastapi_content_sha256"] == _sha256(b"Synthetic legal fixture.")
    assert "Synthetic legal fixture." not in summary.values()


def test_publication_cli_requires_explicit_publish_confirmation(tmp_path, monkeypatch) -> None:
    import sys

    from uvse_api.domains.compliance import publish_sanity_bundle as command

    bundle_file = tmp_path / "synthetic-legal.json"
    bundle_file.write_text(json.dumps(_bundle()), encoding="utf-8")
    monkeypatch.setenv("UVSE_EXPECTED_SANITY_PROJECT_ID", "synthetic-project")
    monkeypatch.setenv("UVSE_EXPECTED_SANITY_DATASET", "synthetic-dataset")
    monkeypatch.setenv("UVSE_SANITY_LEGAL_REVIEWER_IDS", "synthetic-legal-reviewer")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "uvse-publish-sanity-legal",
            "--bundle",
            str(bundle_file),
            "--operator-id",
            str(uuid4()),
            "--reason-code",
            "test_fixture",
            "--publish",
        ],
    )

    with pytest.raises(SystemExit) as error:
        command.main()

    assert error.value.code == 2
