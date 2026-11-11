#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"
env_file="$repo_root/scripts/e2e/.env"
if [[ ! -f "$env_file" ]]; then
  bash scripts/e2e/start-db.sh
fi

set -a
. "$env_file"
set +a
if [[ "${DATABASE_URL:-}" != *"127.0.0.1:5546/uvse_e2e"* || "${ENVIRONMENT:-}" != "local" ]]; then
  echo "Refusing to start E2E API: expected the local uvse_e2e database." >&2
  exit 2
fi

docker compose --env-file "$env_file" -f compose.e2e.yaml up -d --wait
uv run alembic upgrade head
uv run python scripts/e2e/seed_database.py
exec uv run uvicorn uvse_api.main:app --host 0.0.0.0 --port 8100
