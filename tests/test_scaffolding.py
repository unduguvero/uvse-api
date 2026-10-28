"""Generator should reject unknown features, traversal and overwrites."""

import json
from pathlib import Path

import pytest

from uvse_api.scaffolding import plan_feature, write_feature


@pytest.fixture
def catalog(tmp_path: Path) -> Path:
    path = tmp_path / "planned.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "domains": [
                    {
                        "slug": "finance",
                        "features": [{"id": "wallets"}, {"id": "loans"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_preview_does_not_create_files(tmp_path: Path, catalog: Path) -> None:
    files = plan_feature("finance", "wallets", repo_root=tmp_path, catalog_path=catalog)
    assert any(path.name == "schemas.py" for path in files)
    assert any(path.name == "README.md" for path in files)
    assert not (tmp_path / "src").exists()


def test_explicit_write_only_creates_selected_layers(tmp_path: Path, catalog: Path) -> None:
    files = plan_feature(
        "finance",
        "wallets",
        ("schemas", "service", "policies"),
        repo_root=tmp_path,
        catalog_path=catalog,
    )
    write_feature(files)
    feature = tmp_path / "src/uvse_api/domains/finance/wallets"
    assert (feature / "schemas.py").exists()
    assert (feature / "policies.py").exists()
    assert not (feature / "models.py").exists()
    assert not (feature / "router.py").exists()
    assert not (feature / "tasks.py").exists()
    with pytest.raises(FileExistsError, match="already exists"):
        plan_feature("finance", "wallets", repo_root=tmp_path, catalog_path=catalog)


@pytest.mark.parametrize(
    ("domain", "feature"),
    [("../finance", "wallets"), ("finance", "../../wallets"), ("iam", "wallets")],
)
def test_unknown_or_unsafe_feature_rejected(
    tmp_path: Path, catalog: Path, domain: str, feature: str
) -> None:
    with pytest.raises(ValueError):
        plan_feature(domain, feature, repo_root=tmp_path, catalog_path=catalog)


def test_duplicate_layers_rejected(tmp_path: Path, catalog: Path) -> None:
    with pytest.raises(ValueError, match="unique"):
        plan_feature(
            "finance", "wallets", ("service", "service"),
            repo_root=tmp_path, catalog_path=catalog
        )


def test_manual_file_collision_is_not_overwritten(
    tmp_path: Path, catalog: Path
) -> None:
    files = plan_feature("finance", "loans", repo_root=tmp_path, catalog_path=catalog)
    target = next(path for path in files if path.name == "schemas.py")
    target.parent.mkdir(parents=True)
    target.write_text("keep me", encoding="utf-8")
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        write_feature(files)
    assert target.read_text(encoding="utf-8") == "keep me"
