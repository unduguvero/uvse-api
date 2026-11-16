"""Source-backed action catalog entries for cross-domain audit review."""

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).parents[1]
TEST_KYC_DENIED_DOWNLOAD = (
    "tests/test_signup_http.py::"
    "test_actual_kyc_http_denies_other_member_group_leader_and_other_foundation"
)


@dataclass(frozen=True, slots=True)
class ActionPolicy:
    action: str
    actor: str
    resource: str
    scope: str
    outcome: str
    channels: tuple[str, ...]
    source: str
    test: str


CATALOG = (
    ActionPolicy(
        action="compliance.kyc.document_access_denied",
        actor="authenticated user in Client or Admin audience",
        resource="attempted KYC asset UUID; resource state is not disclosed",
        scope="none; target organization is withheld on denial",
        outcome="denied",
        channels=("audit",),
        source="src/uvse_api/api/journeys/kyc.py",
        test=TEST_KYC_DENIED_DOWNLOAD,
    ),
)


def test_catalog_entries_have_unique_actions_and_explicit_delivery_policy() -> None:
    actions = [entry.action for entry in CATALOG]
    assert len(actions) == len(set(actions))
    for entry in CATALOG:
        assert entry.actor
        assert entry.resource
        assert entry.scope
        assert entry.outcome in {"success", "denied", "failure"}
        assert entry.channels
        assert entry.test.startswith("tests/")


def test_catalog_source_and_named_test_exist() -> None:
    for entry in CATALOG:
        source_path = ROOT / entry.source
        test_reference, test_name = entry.test.split("::", maxsplit=1)
        test_path = ROOT / test_reference
        assert source_path.is_file()
        assert test_path.is_file()
        assert entry.action in source_path.read_text()
        assert f"def {test_name}(" in test_path.read_text()
