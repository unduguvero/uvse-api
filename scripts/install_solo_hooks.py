#!/usr/bin/env python3
"""Inspect by default; --install opts in. Preserve existing hooks and worktrees."""

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

DISPATCHER = """#!/usr/bin/env sh
# solo-governance-v5-managed-dispatcher
set -eu
root=$(git rev-parse --show-toplevel)
tool=\"$root/scripts/solo_governance.py\"
if [ ! -f \"$tool\" ]; then
  echo 'Solo governance tool is absent in this worktree; preserve the checkout and' \
    'reconcile the kit before pushing.' >&2
  exit 1
fi
exec python3 \"$tool\" pre-push \"$@\"
"""


def git(*args, check=True):
    p = subprocess.run(["git", *args], text=True, capture_output=True)
    if check and p.returncode:
        raise RuntimeError(p.stderr.strip())
    return p


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    try:
        if git("rev-parse", "--is-bare-repository").stdout.strip() == "true":
            raise RuntimeError(
                "Install only from a normal/linked working tree, not a bare repository."
            )
        existing = git("config", "--show-origin", "--get", "core.hooksPath", check=False)
        if existing.returncode == 0:
            raise RuntimeError(
                "Existing core.hooksPath is preserved. "
                "Review and manually compose with that hook manager:\n" + existing.stdout.strip()
            )
        if existing.returncode != 1:
            raise RuntimeError("Unable to determine existing hooksPath; no changes made.")
        common = Path(
            git("rev-parse", "--path-format=absolute", "--git-common-dir").stdout.strip()
        ).resolve()
        hooks = common / "hooks"
        target = hooks / "pre-push"
        if hooks.is_symlink() or target.is_symlink():
            raise RuntimeError(
                "Symlinked hook directory/file preserved; explicit integration is required."
            )
        content = DISPATCHER.encode()
        if args.uninstall:
            if not target.exists():
                print("No installed pre-push hook.")
                return 0
            if target.read_bytes() != content:
                raise RuntimeError(
                    "Existing hook differs from this managed dispatcher; refusing removal."
                )
            target.unlink()
            print(
                "Removed only this kit's exact managed dispatcher. "
                "Other hooks/configuration unchanged."
            )
            return 0
        if target.exists():
            if target.read_bytes() == content:
                if not os.access(target, os.X_OK):
                    if not args.install:
                        raise RuntimeError(
                            "The exact managed dispatcher exists but is not executable, "
                            "so Git ignores it. Use --install to repair only its "
                            "owner-execute mode."
                        )
                    target.chmod(stat.S_IMODE(target.stat().st_mode) | stat.S_IXUSR)
                    if not os.access(target, os.X_OK):
                        raise RuntimeError(
                            "Managed hook mode could not be made executable for this user."
                        )
                    print(
                        "Repaired owner-execute permission on the exact managed dispatcher; "
                        "content and other hooks unchanged."
                    )
                    return 0
                print("Exact v5 dispatcher already installed; no changes.")
                return 0
            raise RuntimeError(
                "Existing pre-push hook preserved. Review/compose it manually; "
                "no automatic overwrite or rename."
            )
        print(f"Plan: create {target}")
        print("This common Git hooks directory affects every linked worktree of this repository.")
        print(
            "Other hooks and core.hooksPath remain unchanged; "
            "no prepare-commit-msg hook is installed."
        )
        if not args.install:
            print("Dry run only. Configure/commit the kit and policy; use --install to opt in.")
            return 0
        root = Path(git("rev-parse", "--show-toplevel").stdout.strip())
        if (
            not (root / "scripts/solo_governance.py").is_file()
            or not (root / ".github/solo-governance.json").is_file()
        ):
            raise RuntimeError(
                "Commit the tool and configured .github/solo-governance.json before installation."
            )
        tracked = git(
            "ls-files",
            "--error-unmatch",
            "scripts/solo_governance.py",
            ".github/solo-governance.json",
            check=False,
        )
        if tracked.returncode:
            raise RuntimeError("Tool/policy must be tracked before installation.")
        if git(
            "diff", "HEAD", "--", "scripts/solo_governance.py", ".github/solo-governance.json"
        ).stdout:
            raise RuntimeError("Commit reviewed tool/policy changes before installing.")
        hooks.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o755)
        with os.fdopen(descriptor, "wb") as f:
            f.write(content)
        print(
            "Installed local advisory pre-push guard. "
            "It does not create server-side branch protection."
        )
        return 0
    except (OSError, RuntimeError) as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
