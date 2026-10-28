"""Enforce domain import boundaries as part of CI."""

from uvse_api.architecture import check_source_tree
from uvse_api.scaffolding import REPO_ROOT


def main() -> int:
    errors = check_source_tree(REPO_ROOT / "src" / "uvse_api")
    if errors:
        for error in errors:
            print(error)
        return 1
    print("Architecture import boundaries passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
