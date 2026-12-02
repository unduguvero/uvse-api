from __future__ import annotations

import runpy
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
validate_local_api_image: Callable[[Any, Any], None] = runpy.run_path(
    str(ROOT / "scripts" / "check_local_prod_compose.py")
)["validate_local_api_image"]


class LocalProductionImagePolicyTests(unittest.TestCase):
    def test_api_and_migration_share_a_local_commit_tag(self) -> None:
        image = "uvse-api-localprod:policy-test"
        validate_local_api_image(image, image)

    def test_external_registry_and_mismatched_images_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "share a local"):
            validate_local_api_image("ghcr.io/example/uvse-api:latest", "uvse-api-localprod:local")

        with self.assertRaisesRegex(ValueError, "share a local"):
            validate_local_api_image("uvse-api-localprod:api", "uvse-api-localprod:migration")

    def test_finance_sandbox_uses_a_dedicated_database(self) -> None:
        policy = runpy.run_path(str(ROOT / "scripts" / "check_local_prod_compose.py"))
        configuration = policy["load_compose_config"](finance_sandbox=True)
        validate_config = policy["validate_finance_sandbox_config"]
        validate_config(configuration)
        configuration["services"]["api"]["environment"]["DATABASE_URL"] = (
            "postgresql+psycopg://uvse_localprod:fixture@postgres:5432/uvse_localprod"
        )
        with self.assertRaisesRegex(ValueError, "sandbox database"):
            validate_config(configuration)

    def test_finance_sandbox_seeder_requires_fixture_profile_and_has_no_provider_keys(self) -> None:
        policy = runpy.run_path(str(ROOT / "scripts" / "check_local_prod_compose.py"))
        configuration = policy["load_compose_config"](finance_sandbox=True)
        validate_config = policy["validate_finance_sandbox_config"]
        seed = configuration["services"]["seed"]
        assert seed["profiles"] == ["fixtures"]
        assert seed["build"]["target"] == "finance-fixture-tools"
        seed["environment"]["DARAJA_CONSUMER_KEY"] = "unexpected"
        with self.assertRaisesRegex(ValueError, "fixture service"):
            validate_config(configuration)

    def test_finance_sandbox_rejects_public_api_ports_or_migration_egress(self) -> None:
        policy = runpy.run_path(str(ROOT / "scripts" / "check_local_prod_compose.py"))
        configuration = policy["load_compose_config"](finance_sandbox=True)
        validate_config = policy["validate_finance_sandbox_config"]
        api_port = configuration["services"]["api"]["ports"][0]
        api_port["host_ip"] = "0.0.0.0"
        with self.assertRaisesRegex(ValueError, "loopback"):
            validate_config(configuration)
        api_port["host_ip"] = "127.0.0.1"
        configuration["services"]["migrate"]["networks"]["daraja_egress"] = None
        with self.assertRaisesRegex(ValueError, "Only the sandbox API"):
            validate_config(configuration)

    def test_finance_sandbox_rejects_production_mode_or_unredacted_access_logs(self) -> None:
        policy = runpy.run_path(str(ROOT / "scripts" / "check_local_prod_compose.py"))
        configuration = policy["load_compose_config"](finance_sandbox=True)
        validate_config = policy["validate_finance_sandbox_config"]
        api = configuration["services"]["api"]
        api["environment"]["ENVIRONMENT"] = "production"
        with self.assertRaisesRegex(ValueError, "staging runtime"):
            validate_config(configuration)
        api["environment"]["ENVIRONMENT"] = "staging"
        api["command"] = ["uvicorn", "uvse_api.main:app"]
        with self.assertRaisesRegex(ValueError, "callback paths"):
            validate_config(configuration)


if __name__ == "__main__":
    unittest.main()
