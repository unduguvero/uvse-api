from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = ROOT / "compose.local-prod.yaml"
FINANCE_SANDBOX_FILE = ROOT / "compose.finance-sandbox.yaml"
TEST_ENVIRONMENT = {
    "UVSE_LOCAL_PROD_DB_PASSWORD": "local-compose-test-only",
    "UVSE_LOCAL_PROD_POSTGRES_PORT": "5746",
    "UVSE_LOCAL_PROD_API_PORT": "8500",
    "UVSE_LOCAL_PROD_API_TAG": "policy-test",
}

SANDBOX_TEST_ENVIRONMENT = {
    "UVSE_FINANCE_SANDBOX_CONSUMER_KEY": "fixture-key",
    "UVSE_FINANCE_SANDBOX_CONSUMER_SECRET": "fixture-secret",
    "UVSE_FINANCE_SANDBOX_STK_SHORTCODE": "174379",
    "UVSE_FINANCE_SANDBOX_STK_PASSKEY": "fixture-passkey",
    "UVSE_FINANCE_SANDBOX_CALLBACK_BASE_URL": "https://callback.example.invalid",
    "UVSE_FINANCE_SANDBOX_PROOF_ENCRYPTION_KEY": "fixture-proof",
    "UVSE_FINANCE_SANDBOX_PROOF_INTEGRITY_KEY": "fixture-integrity",
    "UVSE_FINANCE_SANDBOX_PRIVATE_ASSET_ENCRYPTION_KEY": "",
    "UVSE_FINANCE_SANDBOX_WALLET_PIN_PEPPERS": '{"v1":"fixture-pepper"}',
    "UVSE_FINANCE_SANDBOX_POSTGRES_PORT": "5747",
    "UVSE_FINANCE_SANDBOX_API_PORT": "8501",
    "UVSE_FINANCE_SANDBOX_MAXIMUM_AMOUNT_MINOR": "500000",
    "UVSE_FINANCE_SANDBOX_CALENDAR_TIMEZONE": "Africa/Nairobi",
    "UVSE_FINANCE_SANDBOX_STATE_DIR": "/tmp/uvse-sandbox-state-fixture",
    "UVSE_FINANCE_SANDBOX_B2C_INITIATOR": "",
    "UVSE_FINANCE_SANDBOX_B2C_SECURITY_CREDENTIAL": "",
    "UVSE_FINANCE_SANDBOX_B2C_SHORTCODE": "",
}


def load_compose_config(*, finance_sandbox: bool = False) -> dict[str, Any]:
    environment = os.environ.copy()
    environment.pop("UVSE_COMPOSE_PROJECT_NAME", None)
    environment.update(TEST_ENVIRONMENT)
    files = ["--file", str(COMPOSE_FILE)]
    profiles = ["--profile", "application", "--profile", "migration"]
    if finance_sandbox:
        files.extend(["--file", str(FINANCE_SANDBOX_FILE)])
        profiles.extend(["--profile", "fixtures", "--profile", "workers"])
        environment.update(SANDBOX_TEST_ENVIRONMENT)
    result = subprocess.run(
        [
            "docker",
            "compose",
            *files,
            *profiles,
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Compose configuration is invalid")
    configuration = json.loads(result.stdout)
    if not isinstance(configuration, dict):
        raise ValueError("Compose configuration must be a JSON object")
    return configuration


def validate_compose_config(configuration: dict[str, Any]) -> None:
    if configuration.get("name") != "uvse-localprod":
        raise ValueError("local production Compose project name is not isolated")

    services = configuration.get("services")
    if not isinstance(services, dict) or set(services) != {
        "api",
        "migrate",
        "postgres",
        "redis",
    }:
        raise ValueError("local production Compose services do not match the reviewed set")

    postgres = services["postgres"]
    redis = services["redis"]
    api = services["api"]
    migration = services["migrate"]
    validate_local_api_image(api.get("image"), migration.get("image"))
    postgres_digest = "sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
    if not postgres["image"].endswith(f"@{postgres_digest}"):
        raise ValueError("PostgreSQL image must use the reviewed immutable digest")
    redis_digest = "sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
    if not redis["image"].endswith(f"@{redis_digest}"):
        raise ValueError("Redis image must use the reviewed immutable digest")

    published_ports = {
        int(port["published"]) for service in services.values() for port in service.get("ports", [])
    }
    if published_ports != {5746, 8500}:
        raise ValueError("local production ports must be isolated on 5746 and 8500")
    if any(
        port["host_ip"] != "127.0.0.1"
        for service in services.values()
        for port in service.get("ports", [])
    ):
        raise ValueError("local production ports must bind to loopback only")

    api_environment = api["environment"]
    if (
        api_environment.get("ENVIRONMENT") != "production"
        or "@postgres:" not in api_environment.get("DATABASE_URL", "")
        or api_environment.get("REDIS_URL") != "redis://redis:6379/0"
        or api_environment.get("DARAJA_SANDBOX_ENABLED") != "false"
        or api_environment.get("DARAJA_STK_ENABLED") != "false"
    ):
        raise ValueError("API must use local services with external payment providers disabled")
    if "application" not in api.get("profiles", []):
        raise ValueError("API must require its explicit application profile")
    if "migration" not in migration.get("profiles", []):
        raise ValueError("database migrations must require their explicit profile")
    if migration.get("command") != ["alembic", "upgrade", "head"]:
        raise ValueError("migration service must run the explicit Alembic upgrade command")
    localprod_network = configuration.get("networks", {}).get("localprod", {})
    if (
        localprod_network.get("driver") != "bridge"
        or localprod_network.get("driver_opts", {}).get(
            "com.docker.network.bridge.enable_ip_masquerade"
        )
        != "false"
    ):
        raise ValueError("local production bridge must disable outbound IP masquerading")

    volume_names = {
        volume.get("name", name) for name, volume in configuration.get("volumes", {}).items()
    }
    if any("e2e" in name or "uvse-api_" in name for name in volume_names):
        raise ValueError("local production storage must not reuse protected E2E volumes")


def validate_finance_sandbox_config(configuration: dict[str, Any]) -> None:
    project = "uvse-finance-sandbox"
    if configuration.get("name") != project:
        raise ValueError("Finance sandbox must use its own Compose project")
    services = configuration["services"]
    if set(services) != {"api", "migrate", "postgres", "redis", "seed", "worker"}:
        raise ValueError("Unexpected Finance sandbox services")
    api = services["api"]
    migrate = services["migrate"]
    validate_local_api_image(api["image"], migrate["image"])
    api_environment = api["environment"]
    migrate_environment = migrate["environment"]
    if (
        api_environment.get("ENVIRONMENT") != "staging"
        or api_environment.get("DARAJA_SANDBOX_ENABLED") != "true"
        or api_environment.get("DARAJA_STK_ENABLED") != "true"
        or migrate_environment.get("DARAJA_SANDBOX_ENABLED") != "false"
        or migrate_environment.get("DARAJA_STK_ENABLED") != "false"
        or any(
            key.startswith("DARAJA_")
            and key not in {"DARAJA_SANDBOX_ENABLED", "DARAJA_STK_ENABLED"}
            for key in migrate_environment
        )
    ):
        raise ValueError("Daraja must be enabled only on the local staging runtime")
    if api.get("command") != ["python", "-m", "uvse_api.server"]:
        raise ValueError("Daraja callback paths must be kept out of access logs")

    sandbox_database = services["postgres"]["environment"].get("POSTGRES_DB")
    database_url = api_environment.get("DATABASE_URL", "")
    if (
        sandbox_database != "uvse_finance_sandbox"
        or not database_url.endswith("@postgres:5432/uvse_finance_sandbox")
        or migrate_environment.get("DATABASE_URL") != database_url
        or api_environment.get("REDIS_URL") != "redis://redis:6379/0"
        or configuration["volumes"]["postgres_data"].get("name") != f"{project}_postgres_data"
        or configuration["volumes"]["postgres_data"].get("external")
    ):
        raise ValueError("Finance sandbox must use its dedicated local sandbox database and cache")
    seed = services["seed"]
    seed_environment = seed["environment"]
    if (
        seed.get("profiles") != ["fixtures"]
        or seed["build"].get("target") != "finance-fixture-tools"
        or seed_environment.get("UVSE_FINANCE_SANDBOX_SEED") != "1"
        or seed_environment.get("ENVIRONMENT") != "staging"
        or seed_environment.get("DATABASE_URL") != database_url
        or any(key.startswith("DARAJA_") for key in seed_environment)
        or seed.get("ports")
    ):
        raise ValueError(
            "Finance fixture service must use the opt-in local sandbox without providers"
        )
    worker = services["worker"]
    worker_environment = worker["environment"]
    if (
        worker.get("profiles") != ["workers"]
        or worker.get("image") != api["image"]
        or worker_environment.get("ENVIRONMENT") != "staging"
        or worker_environment.get("DATABASE_URL") != database_url
        or any(key.startswith("DARAJA_") for key in worker_environment)
        or worker.get("ports")
    ):
        raise ValueError("Finance worker must use the opt-in local sandbox without providers")
    ports = [port for service in services.values() for port in service.get("ports", [])]
    if {(int(port["published"]), port["target"]) for port in ports} != {
        (5747, 5432),
        (8501, 8000),
    } or any(port.get("host_ip") != "127.0.0.1" for port in ports):
        raise ValueError("Finance sandbox services must bind only their reviewed loopback ports")

    egress = "daraja_egress"
    if (
        set(api["networks"]) != {"localprod", egress}
        or api["networks"][egress].get("gw_priority") != 1
        or any(
            set(services[service]["networks"]) != {"localprod"}
            for service in ("postgres", "redis", "migrate", "seed", "worker")
        )
    ):
        raise ValueError("Only the sandbox API may use the Daraja egress network")


def validate_local_api_image(api_image: Any, migration_image: Any) -> None:
    if (
        not isinstance(api_image, str)
        or re.fullmatch(r"uvse-api-localprod:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", api_image) is None
        or migration_image != api_image
    ):
        raise ValueError("API and migration services must share a local, worktree-tagged image")


def main() -> int:
    try:
        validate_compose_config(load_compose_config())
        validate_finance_sandbox_config(load_compose_config(finance_sandbox=True))
    except (
        OSError,
        RuntimeError,
        ValueError,
        json.JSONDecodeError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"FAIL local production Compose policy: {error}", file=sys.stderr)
        return 1
    print("PASS local production and Finance sandbox Compose isolation and provider policy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
