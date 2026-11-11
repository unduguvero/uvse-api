"""Safe, opt-in creation of planned domain feature skeletons.

This is a developer tool only; it never edits the runtime module registry,
claims a database table, registers an API route, or invents authorization.
"""

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG_PATH = REPO_ROOT / "docs/architecture/planned-domains.json"
_ALLOWED_LAYERS = frozenset(
    {
        "router",
        "schemas",
        "models",
        "service",
        "repository",
        "contracts",
        "policies",
        "events",
        "handlers",
        "tasks",
        "workflows",
        "rules",
        "validators",
        "exceptions",
    }
)
_SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")


def load_catalog(path: Path = CATALOG_PATH) -> dict[str, object]:
    value: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("Unsupported or missing planned-domain catalog")
    return value


def approved_feature(catalog: dict[str, object], domain: str, feature: str) -> None:
    if not _SLUG_PATTERN.fullmatch(domain) or not _SLUG_PATTERN.fullmatch(feature):
        raise ValueError("Domain and feature must be lowercase Python identifiers")
    raw = catalog.get("domains")
    if not isinstance(raw, list):
        raise ValueError("Malformed planned-domain catalog")
    for entry in raw:
        if not isinstance(entry, dict) or entry.get("slug") != domain:
            continue
        candidates = entry.get("features", [])
        if isinstance(candidates, list) and any(
            isinstance(item, dict) and item.get("id") == feature for item in candidates
        ):
            return
    raise ValueError(f"Unknown planned feature: {domain}/{feature}")


def plan_feature(
    domain: str,
    feature: str,
    layers: tuple[str, ...] = ("schemas", "service"),
    *,
    repo_root: Path = REPO_ROOT,
    catalog_path: Path = CATALOG_PATH,
) -> dict[Path, str]:
    """Create a deterministic plan, not files. Reject all existing feature paths."""
    approved_feature(load_catalog(catalog_path), domain, feature)
    if not layers or len(layers) != len(set(layers)):
        raise ValueError("Select unique, nonempty layers")
    invalid = sorted(set(layers) - _ALLOWED_LAYERS)
    if invalid:
        raise ValueError("Unknown file layers: " + ", ".join(invalid))

    domain_path = repo_root / "src" / "uvse_api" / "domains" / domain
    feature_path = domain_path / feature
    if feature_path.exists():
        raise FileExistsError(f"Feature already exists: {domain}/{feature}")

    files: dict[Path, str] = {}
    if not domain_path.exists():
        files[domain_path / "__init__.py"] = (
            f'"""Domain {domain}: planned; not registered for HTTP access."""\n'
        )
    files[feature_path / "__init__.py"] = (
        f'"""Feature {domain}/{feature}: skeleton only, no active operations."""\n'
    )
    files[feature_path / "README.md"] = (
        f"# {domain}/{feature}\n\n"
        "Status: **planned / not implemented**. This independent FastAPI feature "
        "owns its new persistence and migrations; historical runtime bridges are prohibited.\n\n"
        "Before activation: define authenticated audience, resource-scoped "
        "permissions, behavioral and denial tests, DB ownership, API contract "
        "and recovery. No endpoint is automatically registered.\n"
    )
    for layer in layers:
        files[feature_path / f"{layer}.py"] = (
            f'"""Planned {domain}/{feature} {layer} layer.\n\n'
            "Add implementation and tests before activating the feature.\n"
            '"""\n'
        )
    return files


def write_feature(files: dict[Path, str]) -> None:
    """Never overwrite existing files; reject collisions before any changes."""
    collisions = [path for path in files if path.exists()]
    if collisions:
        raise FileExistsError("Refusing to overwrite: " + ", ".join(str(p) for p in collisions))
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive mode provides an additional last-moment collision guard.
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content)
