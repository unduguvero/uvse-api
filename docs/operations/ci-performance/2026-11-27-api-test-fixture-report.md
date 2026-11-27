# UVSE API PostgreSQL Fixture Performance Report

**Date:** 2026-11-27

**Feature branch:** `feat/p0-api-test-architecture-2026-11-27` (local only)

**Base:** `origin/develop` at `a7611f01071166708239a778cd6180f6501854eb`

**Fixture implementation commit:** `1a8ee6bce92957457ce27a15db3c0ae7cd5b0bb1`

## Change

The test fixture now migrates one template database per pytest-xdist worker and clones a fresh database for every test using `pg_engine`. Tests still receive a `NullPool` SQLAlchemy engine, and each test’s committed rows, trigger/function DDL, migration changes, and concurrent transactions disappear when its generated database is dropped. The root URL guard still accepts only local PostgreSQL `uvse_foundation_test` without routing overrides. Generated names are restricted to the `uvse_foundation_{template|test}_{worker}_{random}` namespace; cleanup never targets the root URL, `uvse_e2e`, or an existing application database.

In-place truncation was rejected because migration-installed immutable audit triggers intentionally block `TRUNCATE`, and several tests install their own PostgreSQL functions and triggers. Disabling those triggers for cleanup would reduce what the tests prove. Per-test database cloning keeps the prior isolation model while avoiding a full Alembic migration for every test.

## Local baseline and results

Runs used Python 3.13.18, uv 0.13.6, pytest-xdist, a 12-CPU workstation, and fresh volume-free Docker PostgreSQL containers. The test environment variable was set only on each pytest command. No external service, reusable E2E database, development database, or production endpoint was used.

| Run | PostgreSQL | Workers / distribution | Result | Pytest time | Wall time | Peak RSS |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Baseline, `origin/develop` | 17.11 | 4 / load | 1,029 passed, 0 failed, 0 skipped | 553.98s | 554.58s | 561,272 KB |
| Fixture optimization profile | 17.11 | 4 / load | 1,030 passed, 0 failed, 0 skipped | 261.63s | 262.18s | 395,860 KB |
| Current fixture tree | 17.11 | 4 / load | 1,031 passed, 0 failed, 0 skipped | 254.63s | Not captured | Not captured |
| Fixture optimization | 16.16 | 4 / load | 1,031 passed, 0 failed, 0 skipped | 252.93s | 253.46s | 392,504 KB |

The four-worker current-tree PG17 run includes both fixture tests. Against the 1,029-test baseline at the same worker count, its pytest time is 54.0% lower despite two additional tests. The preceding timed PG17 profile, with one fewer pure-Python guard test, recorded 29.5% lower peak RSS. These are workstation timings, not GitHub Actions job or billing measurements.

## Tiered verification and final command integration

The API feature branch adds conservative `fast`, `affected`, `integration`,
`full-regression`, and `release-candidate` modes plus local Make targets. The
only automatically narrowed runtime selection is the isolated health endpoint
and its smoke test. Documentation-only changes select fast checks; shared,
security, IAM, finance, database, migration, worker, and unknown paths select
full regression. An empty or failed diff also selects full regression. The
release-candidate mode requires distinct guarded PostgreSQL 16 and 17 URLs and
runs the full suite on both.

The final API local command and workflow implementation was exercised with
these bounded complete-suite runs:

| Final regression run | PostgreSQL | Workers / distribution | Result | Pytest time | Wall time | Peak RSS |
| --- | --- | --- | --- | ---: | ---: | ---: |
| P0 final tree | 17.11 | 2 / load | 1,051 passed, 0 failed, 0 skipped | 479.46s | 480.23s | 437,180 KB |
| P0 final tree | 16.16 | 2 / load | 1,051 passed, 0 failed, 0 skipped | 485.15s | 485.89s | 426,880 KB |

The PostgreSQL 16 and 17 final runs overlapped in time, so their resource and
elapsed figures are contended and are not used as an isolated speed comparison.
They confirm complete test outcomes on both supported versions after the tiered
selector and workflow changes. The faster four-worker measurements above are
the clean fixture comparison; local worker defaults remain configurable rather
than hardcoded.

The final CI has a cheap deterministic stage, a health-only affected stage,
conditional PostgreSQL compatibility coverage, a PostgreSQL 17 full regression
stage, and PostgreSQL 16/17 exact-candidate regression. A stable `verify`
aggregate fails if any selected check is skipped or unsuccessful. Permissions
remain read-only, pull-request jobs cancel superseded runs, job timeouts are
bounded, and failure-only JUnit artifacts retain for three days. GitHub Actions
were pinned to immutable SHAs. No hosted workflow was triggered from this local
branch; exact-release HOSTAFRICA verification remains a separate gate.

The API’s hosted baseline is separate evidence: [run 45888234354](https://github.com/unduguvero/uvse-api/actions/runs/45888234354) spent 1,336 seconds in the full verify job, including 1,282 seconds in pytest; [run 45869194167](https://github.com/unduguvero/uvse-api/actions/runs/45869194167) spent 2,185 seconds in verify and 2,113 seconds in pytest. No hosted run was triggered for this fixture change.

## Bounded benchmark

The compatibility slice ran `tests/test_foundation_migrations.py` and `tests/test_signup_http.py` with `-m postgres` (27 passed, 62 deselected). Results include startup and worker costs from `/usr/bin/time -v`.

| Fixture | Workers | Distribution | Wall time | Aggregate test setup time |
| --- | ---: | --- | ---: | ---: |
| Before | 0 | serial | 40.94s | 17.91s |
| Before | 2 | load | 25.70s | Not captured |
| Before | 4 | load | 22.35s | Not captured |
| After | 0 | serial | 20.77s | 2.41s |
| After | 2 | load | 15.20s | 3.35s |
| After | 4 | load | 14.73s | 6.18s |
| After | 4 | worksteal | 15.02s | Not captured |
| After | 4 | loadscope | 15.86s | Not captured |

`load` was the fastest of the measured four-worker distributions. Four workers were only 0.47 seconds faster than two on this slice, while consuming more local CPU time. The existing four-worker setting will be made configurable in the next API workflow/local-command step; this small-slice result alone does not select a release-wide worker count.

The serial compatibility slice’s aggregate setup phase fell by 86.5%, from 17.91s to 2.41s. Setup timings include fixture work observed by pytest; they are not a database-only profiler.

An isolated Argon2 test took 0.54s in its call phase. Production hash settings were not changed. The full-suite slowest calls were real deadline/lock/concurrency tests, so they remain enabled.

## Verification and limits

- Full regression passed on disposable PostgreSQL 17.11 and 16.16 with four xdist workers.
- The targeted PostgreSQL 16/17 compatibility slice passed 27/27 on each major version.
- The new fixture architecture test passed under serial execution and xdist; it verifies a per-worker disposable database name, a migrated `alembic_version`, the `public` schema, and an empty audit table.
- Existing URL guard tests remained in the full suite; an overlong worker-name rejection test also passed.
- After both full runs, the only `uvse_foundation_*` database in each disposable server was the original `uvse_foundation_test`; worker templates and per-test clones were removed.
- Database connections remain `NullPool`; concurrency tests continue to use multiple connections and their full original transactions.
- No result here is HOSTAFRICA acceptance. A release candidate still needs exact-SHA verification against the approved PostgreSQL 16 target and the existing independent release approvals.
- The local wall-time reduction does not establish GitHub billing savings. Hosted runs must report job durations, per-job rounded runner-minutes, failed/cancelled work, and the billing API or dated operator snapshot separately.
