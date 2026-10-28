"""Compare two JSON captures without printing IDs, names, or descriptions."""

import argparse
import json
from pathlib import Path

from uvse_api.domains.support.categories.parity import compare_captured_responses


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare Django and FastAPI support category response JSON."
    )
    parser.add_argument("django", type=Path, help="Authorized Django response JSON")
    parser.add_argument("fastapi", type=Path, help="Internal FastAPI response JSON")
    args = parser.parse_args()
    try:
        django_payload = json.loads(args.django.read_text(encoding="utf-8"))
        fastapi_payload = json.loads(args.fastapi.read_text(encoding="utf-8"))
        match, reason = compare_captured_responses(django_payload, fastapi_payload)
    except (OSError, ValueError, json.JSONDecodeError):
        print("Comparison failed: invalid or unreadable response file")
        return 2
    print(reason)
    return 0 if match else 1


if __name__ == "__main__":
    raise SystemExit(main())
