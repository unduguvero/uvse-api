#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="$repo_root/scripts/e2e/.env"

if [[ ! -f "$env_file" ]]; then
  cd "$repo_root"
  uv run python scripts/e2e/create_local_env.py
fi

docker compose --env-file "$env_file" -f "$repo_root/compose.e2e.yaml" up -d --wait
printf 'Reusable E2E database is ready on 127.0.0.1:5546/uvse_e2e.\n'
printf 'Data persists in the uvse_e2e_pg_data Docker volume.\n'
