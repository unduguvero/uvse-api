<!-- code-review-graph MCP tools -->
# MCP Tools: code-review-graph

**This project has a knowledge graph. Start with the code-review-graph
MCP tools to narrow scope, then read the source.** The graph is cheaper than scanning files and
gives you structural context (callers, dependents, test coverage) that file search cannot.

## When to use graph tools FIRST

- **Exploring code**: `semantic_search_nodes_tool` or `query_graph_tool` instead of Grep
- **Understanding impact**: `get_impact_radius_tool` instead of manually tracing imports
- **Code review**: `detect_changes_tool` + `get_review_context_tool` instead of reading entire files
- **Finding relationships**: `query_graph_tool` with callers_of/callees_of/imports_of/tests_for
- **Architecture questions**: `get_architecture_overview_tool` + `list_communities_tool`

### Verify in the source

- Narrow scope with the graph, then read the source. Do not change code from graph output alone.
- For any non-trivial change, read the implementation and the relevant tests before concluding.
- Verify the exact source when touching behavior, database logic, migrations, retries, fallbacks,
  recovery, or compatibility code.
- When the graph and the source disagree, the source wins. The graph may be stale or may not
  model that relationship.
- An empty graph result can mean "not indexed" or "not statically visible", not "does not exist".

### Key Tools

| Tool | Use when |
| ------ | ---------- |
| `detect_changes_tool` | Reviewing code changes — gives risk-scored analysis |
| `get_review_context_tool` | Need source snippets for review — token-efficient |
| `get_impact_radius_tool` | Understanding blast radius of a change |
| `get_affected_flows_tool` | Finding which execution paths are impacted |
| `query_graph_tool` | Tracing callers, callees, imports, tests, dependencies |
| `semantic_search_nodes_tool` | Finding functions/classes by name or keyword |
| `get_architecture_overview_tool` | Understanding high-level codebase structure |
| `refactor_tool` | Planning renames, finding dead code |

### Workflow

1. Automatic graph hooks are disabled. Run `code-review-graph update` after source changes and before graph-assisted reviews.
2. Use `detect_changes_tool` for code review.
3. Use `get_affected_flows_tool` to understand impact.
4. Use `query_graph_tool` pattern="tests_for" to check coverage.
<!-- /code-review-graph MCP tools -->

# Python modernization and deprecation policy

## Toolchain and typing

- Target Python 3.13 or newer and the repository's `.python-version`. Use `uv sync --locked --group dev`; review dependency and lockfile changes together.
- Use built-in containers (`list[T]`, `dict[K, V]`), `T | None`, `collections.abc` protocols, and Python 3.13 type aliases/type parameters where appropriate. Avoid deprecated `typing` aliases and unnecessary `Any` or casts.
- Annotate `@contextmanager` functions with `Generator[T]` and `@asynccontextmanager` functions with `AsyncGenerator[T]` from `collections.abc`. Python 3.13 supplies the default send/return parameters; specify them explicitly when a generator needs different semantics.
- Do not replace `Iterator[T]` or `AsyncIterator[T]` indiscriminately. They remain valid for plain iterators, FastAPI yield dependencies, and pytest yield fixtures that are not decorated context managers.
- Ruff's UP052 is selected explicitly with lint-only preview and `explicit-preview-rules = true`. Keep formatter preview off and do not enable unrelated preview rules through category selection. Use the compatible Ruff range in `pyproject.toml`, including in the editor.
- Keep mypy strict. Pyright additionally checks application, migration, script and test code with deprecated APIs reported as errors. Editor diagnostics must agree with the project configuration.

## Framework and persistence conventions

- Verify suspected deprecations against the installed dependency version and its official documentation. A method name alone is not evidence: an HTTP response's `.json()` is valid, while Pydantic v1 model serialization APIs are deprecated.
- Use supported FastAPI dependencies and `Annotated` contracts. For new startup/shutdown behavior use a lifespan context manager instead of deprecated `on_event` handlers. Preserve sync/async and transaction behavior during modernization.
- Use Pydantic v2 `ConfigDict`, `model_validate`, `model_dump`/`model_dump_json`, `field_validator` and `model_validator` where needed. Do not introduce v1 `Config`, `parse_obj`, `from_orm`, `.dict()`, model `.json()`, `validator` or `root_validator` compatibility code.
- Use SQLAlchemy 2.x `DeclarativeBase`, `Mapped`, `mapped_column`, `select`, and Session scalar/result APIs. Avoid legacy `Session.query()` and deprecated Query methods. Use timezone-aware UTC timestamps; avoid deprecated `datetime.utcnow()` and `utcfromtimestamp()`.
- Keep caller-owned transaction boundaries. Modernization must not introduce implicit commits, change locking, weaken lease fencing, or separate mandatory audit/outbox writes from their command.
- Alembic revisions must use explicit operations over FastAPI-owned tables. Register models deliberately, enforce the ownership manifest, review generated revisions, and test upgrade/metadata drift and relevant constraints on disposable PostgreSQL. Never use production or historical databases for tests.

## Security and review

- Independently review changes touching authentication, sessions, role/scope/tenant checks, Wallet PIN, KYC access, audit, idempotency, retries or migrations. Verify real implementation and negative/concurrency tests; graph output alone is insufficient.
- Preserve fail-closed behavior, current audience/session-purpose checks, scoped authorization, audit immutability, secret redaction and replay protection. Do not add Django, legacy authentication/table readers, proxies or compatibility wrappers.
- Do not silence actionable diagnostics with blanket `noqa`, type ignores, disabled rules or warning filters. Fix the verified use or compatible dependency; if an upstream issue cannot be safely corrected, report the exact limitation. Do not apply unsafe automated fixes without reading the affected code.
- Treat dependency upgrades as behavior changes requiring relevant tests. Pyright recognizes APIs marked deprecated in available stubs; pytest warnings-as-errors catches exercised runtime deprecations. Neither replaces source/security review.

## Required checks before completion

Run these in `uvse-api` after the final edit:

```sh
uv lock --check
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run pyright
uv run python scripts/check_architecture.py
uv run pytest -q
git diff --check
```

- Pytest promotes DeprecationWarning, PendingDeprecationWarning, FutureWarning and StarletteDeprecationWarning to errors. Do not weaken this policy to make a test pass.
- Supply the guarded `UVSE_TEST_DATABASE_URL` and run real PostgreSQL tests for persistence/security changes. Skipped integration tests must be reported as skipped, not passing. `alembic check` requires a migrated disposable/owned database; migration tests also check metadata drift.
- CI runs Ruff (including UP052), formatting, strict mypy, Pyright, architecture checks and the full warning-strict suite. Policy tests exercise rejection of deprecated code and acceptance of valid iterators using the real configured tools.
- Preserve unrelated working-tree changes. Report the dedicated files/fixes, commands and results, skipped checks, upstream compatibility limits and any remaining security risks. Do not claim completion from unexecuted checks, and do not push, merge or deploy without explicit authorization.

## Workspace and database execution

- The workspace is `/home/mianni/Projects/unduguvero`; repositories remain independent. Use `gh-unduguvero` for authenticated GitHub CLI operations and verify the `unduguvero` account. Git remotes use SSH identity `github-unduguvero`.
- The API uses its checked-in Python 3.13 pin and `uv`. Other JS workspace repositories use Node.js 24.22.3/pnpm 12.21.0 via `fnm exec --using=24.22.3 -- corepack pnpm ...`; do not change global defaults.
- Never reset, reseed, migrate, or run mutating test flows against reusable `uvse_e2e`. Verification there must use read-only SQL transactions. Persistence and migration tests belong only on the guarded disposable database.
- Keep `_local` runtime data private and untracked. Preserve the mobile-only launch scope and documented NO-GO decision unless owner-approved evidence changes them.
