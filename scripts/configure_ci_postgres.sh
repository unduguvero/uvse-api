#!/usr/bin/env bash
set -euo pipefail

container="${UVSE_CI_POSTGRES_CONTAINER:-}"
if [[ "${GITHUB_ACTIONS:-}" != true || ! "$container" =~ ^[a-f0-9]{64}$ ]]; then
    echo "A disposable GitHub Actions PostgreSQL service is required." >&2
    exit 1
fi

image="$(docker inspect --type container --format '{{.Config.Image}}' "$container")"
if [[ ! "$image" =~ ^postgres:(16|17)-alpine$ ]]; then
    echo "The PostgreSQL service image does not match the test matrix." >&2
    exit 1
fi

database=uvse_foundation_test
user=uvse_test_admin
sql=(docker exec "$container" psql -X --no-password --host /var/run/postgresql
    --dbname "$database" --username "$user" --no-align --tuples-only --set ON_ERROR_STOP=1)
test "$("${sql[@]}" -c 'SELECT current_database()')" = "$database"

# Parallel test databases exercise long downgrade/upgrade transactions in one service.
if [[ "$("${sql[@]}" -c 'SHOW max_locks_per_transaction')" -lt 512 ]]; then
    "${sql[@]}" -c 'ALTER SYSTEM SET max_locks_per_transaction = 512'
    docker restart "$container" >/dev/null
    for attempt in {1..40}; do
        if "${sql[@]}" -c 'SELECT 1' >/dev/null 2>&1; then
            break
        fi
        sleep 0.25
    done
fi
test "$("${sql[@]}" -c 'SHOW max_locks_per_transaction')" -ge 512
