PYTHON_RUN := uv run --frozen python

.PHONY: check-fast test-unit test-affected test-failed test-postgres test-migrations test-full benchmark-tests verify-release

check-fast:
	uv lock --check
	uv run --frozen ruff check .
	uv run --frozen ruff format --check .
	uv run --frozen mypy src/
	uv run --frozen pyright
	uv run --frozen python scripts/check_architecture.py
	uv run --frozen python scripts/check_local_prod_compose.py
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-unit

test-unit:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-unit

test-affected:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-affected $(if $(BASE),--base $(BASE),) $(if $(HEAD),--head $(HEAD),)

test-failed:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-failed

test-postgres:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-postgres

test-migrations:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-migrations

test-full:
	$(PYTHON_RUN) scripts/ci_test_selection.py local test-full

benchmark-tests:
	$(PYTHON_RUN) scripts/ci_test_selection.py local benchmark-tests

verify-release:
	$(PYTHON_RUN) scripts/ci_test_selection.py local verify-release
