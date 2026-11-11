"""Static guard against Django imports and cross-domain implementation coupling."""

import ast
from pathlib import Path


def _import_target(node: ast.ImportFrom, module_name: str) -> str:
    if not node.level:
        return node.module or ""
    parts = module_name.split(".")[:-1]
    if node.level > len(parts):
        return ""
    prefix = parts[: len(parts) - node.level + 1]
    if node.module:
        prefix.extend(node.module.split("."))
    return ".".join(prefix)


def check_imports(source: str, *, module_name: str) -> list[str]:
    """Check source without executing it; cross-domain calls use contracts only."""
    parts = module_name.split(".")
    current_domain = parts[2] if len(parts) > 3 and parts[:2] == ["uvse_api", "domains"] else None
    errors: list[str] = []
    for node in ast.walk(ast.parse(source)):
        imported: list[str] = []
        if isinstance(node, ast.Import):
            imported = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            target = _import_target(node, module_name)
            imported = [target]
            if target == "uvse_api.domains":
                imported.extend(f"{target}.{alias.name}" for alias in node.names)
            elif target.startswith("uvse_api.domains."):
                imported.extend(f"{target}.{alias.name}" for alias in node.names)
        else:
            continue

        for target in imported:
            if target == "django" or target.startswith("django."):
                errors.append(f"line {node.lineno}: forbidden Django runtime import")
            if target == "ninja" or target.startswith("ninja."):
                errors.append(f"line {node.lineno}: forbidden Django Ninja runtime import")

            sections = target.split(".")
            if (
                current_domain is not None
                and len(sections) >= 3
                and sections[:2] == ["uvse_api", "domains"]
                and sections[2] != current_domain
                and sections[2] != "registry"
            ):
                if not (len(sections) >= 4 and sections[3] == "contracts"):
                    errors.append(
                        f"line {node.lineno}: cross-domain implementation import {target}"
                    )

    return sorted(set(errors))


def check_source_tree(root: Path) -> list[str]:
    """Report path-prefixed violations for CI; never modify source files."""
    errors: list[str] = []
    for path in sorted(root.rglob("*.py")):
        module = "uvse_api." + ".".join(path.relative_to(root).with_suffix("").parts)
        for error in check_imports(path.read_text(encoding="utf-8"), module_name=module):
            errors.append(f"{path.relative_to(root)}: {error}")
    return errors
