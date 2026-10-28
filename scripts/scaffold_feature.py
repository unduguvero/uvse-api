"""Print or explicitly create a planned feature's source skeleton."""

import argparse
from pathlib import Path

from uvse_api.scaffolding import plan_feature, write_feature


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Dry-run by default; no registry or Alembic changes."
    )
    parser.add_argument("domain", help="One of the approved planned domain slugs")
    parser.add_argument("feature", help="One of the domain's approved feature slugs")
    parser.add_argument(
        "--layers",
        default="schemas,service",
        help="Comma-separated file layers (default: schemas,service)",
    )
    parser.add_argument(
        "--write", action="store_true", help="Actually write files (default: preview only)"
    )
    args = parser.parse_args()
    layers = tuple(layer.strip() for layer in args.layers.split(","))
    try:
        planned = plan_feature(args.domain, args.feature, layers)
        print(("Writing" if args.write else "Preview") + " planned files:")
        for path in planned:
            print("  " + str(Path(path)))
        if args.write:
            write_feature(planned)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
