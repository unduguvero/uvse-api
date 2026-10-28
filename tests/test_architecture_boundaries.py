"""Cross-domain coupling is rejected except via stable public contracts."""

from pathlib import Path

from uvse_api.architecture import check_imports, check_source_tree


def test_contract_dependency_is_allowed() -> None:
    source = "from uvse_api.domains.iam.contracts import AuthenticatedActor"
    assert check_imports(source, module_name="uvse_api.domains.finance.wallets.service") == []


def test_private_repository_import_is_rejected() -> None:
    source = "from uvse_api.domains.iam.identities.repository import get_user"
    violations = check_imports(
        source, module_name="uvse_api.domains.finance.wallets.service"
    )
    assert any("cross-domain" in item for item in violations)


def test_relative_private_import_is_rejected() -> None:
    source = "from ...iam.identities.repository import get_user"
    violations = check_imports(
        source, module_name="uvse_api.domains.finance.wallets.service"
    )
    assert any("cross-domain" in item for item in violations)


def test_django_and_ninja_imports_are_banned() -> None:
    source = "import django\nfrom ninja import Router"
    violations = check_imports(source, module_name="uvse_api.domains.support.tickets.router")
    assert len(violations) == 2


def test_existing_app_source_has_no_import_violations() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "uvse_api"
    assert check_source_tree(root) == []
