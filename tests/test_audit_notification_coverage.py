"""Conformance tests for the source-backed API audit action inventory."""

import ast
import json
from pathlib import Path
from typing import NotRequired, TypedDict, cast

ROOT = Path(__file__).parents[1]
CATALOG_PATH = ROOT / "docs/implementation/audit-notification-catalog.json"


class AuditCallSite(TypedDict):
    source: str
    function: str
    line: int
    actor_type: str | None
    actor_id: str | None
    resource_type: str | None
    resource_id: str | None
    scope_id: str | None
    outcome: str | None
    action_expression: NotRequired[str | None]


class AuditPolicy(TypedDict):
    action: str
    test_references: list[str]
    recipient_channel_policy: str


class CatalogEntry(AuditPolicy):
    call_sites: list[AuditCallSite]


class DynamicPolicyReview(TypedDict):
    source: str
    function: str
    action_expression: str
    action_policies: list[AuditPolicy]


class AuditCatalog(TypedDict):
    catalog_version: int
    status: str
    literal_action_count: int
    literal_call_site_count: int
    dynamic_call_site_count: int
    recipient_channel_policy_complete: bool
    entries: list[CatalogEntry]
    dynamic_call_sites: list[AuditCallSite]
    dynamic_policy_reviews: list[DynamicPolicyReview]


def _source_inventory() -> tuple[dict[str, list[AuditCallSite]], list[AuditCallSite]]:
    actions: dict[str, list[AuditCallSite]] = {}
    dynamic: list[AuditCallSite] = []

    class Visitor(ast.NodeVisitor):
        def __init__(self, path: Path) -> None:
            self.path = path
            self.functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

        def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            self.functions.append(node)
            self.generic_visit(node)
            self.functions.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._visit_function(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._visit_function(node)

        def visit_Call(self, node: ast.Call) -> None:
            name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else ""
            )
            if name == "append_audit":
                keywords = {item.arg: item.value for item in node.keywords if item.arg}
                record: AuditCallSite = {
                    "source": str(self.path.relative_to(ROOT)),
                    "function": self.functions[-1].name if self.functions else "<module>",
                    "line": node.lineno,
                    "actor_type": ast.unparse(keywords["actor_type"])
                    if "actor_type" in keywords
                    else None,
                    "actor_id": ast.unparse(keywords["actor_id"])
                    if "actor_id" in keywords
                    else None,
                    "resource_type": ast.unparse(keywords["resource_type"])
                    if "resource_type" in keywords
                    else None,
                    "resource_id": ast.unparse(keywords["resource_id"])
                    if "resource_id" in keywords
                    else None,
                    "scope_id": ast.unparse(keywords["scope_id"])
                    if "scope_id" in keywords
                    else None,
                    "outcome": ast.unparse(keywords["outcome"]) if "outcome" in keywords else None,
                }
                action = keywords.get("action")
                if isinstance(action, ast.Constant) and isinstance(action.value, str):
                    actions.setdefault(action.value, []).append(record)
                else:
                    record["action_expression"] = ast.unparse(action) if action else None
                    dynamic.append(record)
            self.generic_visit(node)

    for path in sorted((ROOT / "src/uvse_api").rglob("*.py")):
        Visitor(path).visit(ast.parse(path.read_text()))
    return actions, dynamic


def _catalog() -> AuditCatalog:
    return cast(AuditCatalog, json.loads(CATALOG_PATH.read_text()))


def test_catalog_covers_literal_and_dynamic_audit_writer_calls() -> None:
    catalog = _catalog()
    source_actions, source_dynamic = _source_inventory()
    entries = {entry["action"]: entry for entry in catalog["entries"]}

    assert set(entries) == set(source_actions)
    assert {action: entry["call_sites"] for action, entry in entries.items()} == source_actions
    assert catalog["dynamic_call_sites"] == source_dynamic
    assert catalog["literal_action_count"] == len(source_actions)
    assert catalog["literal_call_site_count"] == sum(
        len(call_sites) for call_sites in source_actions.values()
    )
    assert catalog["dynamic_call_site_count"] == len(source_dynamic)


def test_catalog_named_tests_and_policy_status_are_explicit() -> None:
    catalog = _catalog()
    dynamic_sites = {
        (site["source"], site["function"], site.get("action_expression"))
        for site in catalog["dynamic_call_sites"]
    }
    reviewed_sites: set[tuple[str, str, str]] = set()
    reviewed_actions: list[AuditPolicy] = []
    for review in catalog["dynamic_policy_reviews"]:
        target = (review["source"], review["function"], review["action_expression"])
        assert target in dynamic_sites and target not in reviewed_sites
        reviewed_sites.add(target)
        actions = review["action_policies"]
        assert actions and len({entry["action"] for entry in actions}) == len(actions)
        assert all(entry["test_references"] for entry in actions)
        reviewed_actions.extend(actions)
    entries: list[AuditPolicy] = [*catalog["entries"], *reviewed_actions]
    for entry in entries:
        assert entry["recipient_channel_policy"]
        for reference in entry["test_references"]:
            path_text, test_name = reference.split("::", maxsplit=1)
            test_path = ROOT / path_text
            assert test_path.is_file()
            test_tree = ast.parse(test_path.read_text())
            assert any(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == test_name
                for node in ast.walk(test_tree)
            )

    # Keep the inventory honest until audience, recipient and channel policies
    # have been reviewed and tested for every consequential action.
    assert catalog["recipient_channel_policy_complete"] is False
