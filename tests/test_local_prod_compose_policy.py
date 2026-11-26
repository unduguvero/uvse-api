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


if __name__ == "__main__":
    unittest.main()
