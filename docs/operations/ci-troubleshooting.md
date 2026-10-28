# GitHub Actions diagnostic — BuildFailed/startup_failure

Observed on 2026-10-28: `miannilisso/uvse-api` workflow runs terminate with:
- `conclusion=startup_failure`
- `path=BuildFailed`, empty workflow name
- zero jobs, no runner and no logs

Representative run: https://github.com/miannilisso/uvse-api/actions/runs/40614518395

These failures occur **before** any Ruff, mypy, pytest or database steps run. The current `.github/workflows/ci.yml` was parsed successfully by an independent YAML 1.2 parser in isolation. This does **not** prove GitHub Actions processed the workflow or that its jobs would pass.

## Account/repository checks

1. Open GitHub **Settings → Billing and licensing** for the repository owner, review payment authorization, usage budget/limits and account restrictions.
2. In the repository, open **Settings → Actions → General** and check whether workflows and GitHub-hosted actions are allowed.
3. Open the Actions run details and inspect annotations or check-suite errors, if available. If there are no jobs/logs, do not interpret it as a Python build/test failure.
4. If billing/permissions are healthy and no jobs start, send GitHub Support the exact run IDs, empty name, `BuildFailed` path, `startup_failure` conclusion and zero-job evidence. Avoid repeatedly changing valid YAML without evidence.
5. After the account issue is resolved, confirm a new run launches actual jobs, then address any Ruff/mypy/pytest failures based on their logs.

A [GitHub Community discussion](https://github.com/orgs/community/discussions/208287) reports this exact failure signature caused by an account-level billing lock. That is **one possible explanation**, not proof of the owner's account status. See also [GitHub Actions troubleshooting](https://docs.github.com/en/actions/how-tos/troubleshoot-workflows).

## Local fallback

```bash
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run python scripts/check_architecture.py
uv run pytest -q
```

Use a disposable PostgreSQL test database only when running the opt-in database integration tests. **Do not merge the draft PR until these checks actually pass**, and keep IAM routes inactive.
