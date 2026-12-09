#!/usr/bin/env python3
"""Opt-in local safeguards and read-only owner preflight; not server protection."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shlex
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlparse

VERSION = "5.0.0"
POLICY_PATH = ".github/solo-governance.json"
LIFECYCLE = {"develop", "staging", "main"}
WORKING_PREFIXES = (
    "feature/",
    "feat/",
    "fix/",
    "chore/",
    "docs/",
    "refactor/",
    "test/",
    "ci/",
    "build/",
    "perf/",
    "hotfix/",
    "integration/",
    "reconcile/",
    "copilot/",
    "codex/",
    "audit/",
    "dependabot/",
)
BACKMERGES = {("main", "develop"), ("staging", "develop")}
BACKMERGE_LABEL = "lifecycle:backmerge"
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class GovernanceError(Exception):
    pass


def run(argv, cwd=None, check=True):
    p = subprocess.run(argv, cwd=cwd, text=True, capture_output=True)
    if check and p.returncode:
        raise GovernanceError(
            f"Command failed ({p.returncode}): {shlex.join(argv)}\n{p.stderr.strip()}"
        )
    return p


def git(*args, cwd=None):
    return run(["git", *args], cwd=cwd).stdout.strip()


def now():
    return datetime.now(UTC)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def route(head, base, same_repository, labels=()):
    if not same_repository:
        return (
            False,
            "This solo kit requires a same-repository PR; "
            "fork routes need a separately reviewed policy.",
        )
    if (head, base) in {("develop", "staging"), ("staging", "main")}:
        return True, "normal lifecycle promotion"
    if (head, base) in BACKMERGES:
        return (
            BACKMERGE_LABEL in labels,
            "backmerge requires the lifecycle:backmerge label and owner review",
        )
    if base == "develop" and any(
        head.startswith(p) and len(head) > len(p) for p in WORKING_PREFIXES
    ):
        return True, "working branch into develop"
    return False, f"Unsupported route: {head} -> {base}"


def load_policy_bytes(data):
    try:
        policy = json.loads(data)
    except (ValueError, TypeError) as e:
        raise GovernanceError(f"Invalid policy JSON: {e}") from e
    if not isinstance(policy, dict) or policy.get("schema_version") != 1:
        raise GovernanceError("Policy schema_version must be 1.")
    return policy


def commit_policy(sha, cwd=None):
    if not OID.fullmatch(sha):
        raise GovernanceError("Expected a full commit object ID.")
    data = run(["git", "show", f"{sha}:{POLICY_PATH}"], cwd=cwd).stdout.encode()
    return load_policy_bytes(data), sha256(data)


def local_settings(policy):
    local = policy.get("local_verification", {})
    commands = local.get("commands", [])
    if not commands or not isinstance(commands, list):
        raise GovernanceError(
            "Configure nonempty real local verification commands; no checks means NOT VERIFIED."
        )
    for command in commands:
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(x, str) and x for x in command)
        ):
            raise GovernanceError("Each command must be a nonempty argv array, not a shell string.")
    age = local.get("max_age_hours", 24)
    if not isinstance(age, (int, float)) or isinstance(age, bool) or not 0 < age <= 168:
        raise GovernanceError("local_verification.max_age_hours must be >0 and <=168.")
    return commands, age


def common_dir(cwd=None):
    return Path(git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=cwd)).resolve()


def clean_state(cwd=None):
    flagged = git("ls-files", "-v", "-z", cwd=cwd).split("\0")
    if any(item and (item[0].islower() or item[0] == "S") for item in flagged):
        raise GovernanceError(
            "Assume-unchanged/skip-worktree index flags can hide source changes. "
            "Preserve the work and verify in a normal full checkout with those flags resolved."
        )
    staged = git("ls-files", "--stage", "-z", cwd=cwd).split("\0")
    if any(item.startswith("160000 ") for item in staged):
        raise GovernanceError(
            "Submodule source verification is not implemented by this kit. "
            "Declare and verify submodules through a reviewed extension before issuing a receipt."
        )
    dirty = git(
        "-c",
        "core.fsmonitor=false",
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=none",
        cwd=cwd,
    )
    if dirty:
        raise GovernanceError(
            "Current worktree/index has tracked or untracked changes. "
            "Preserve them; verify in a clean isolated worktree."
        )


def receipt_path(sha, cwd=None):
    return common_dir(cwd) / "solo-governance" / "receipts" / f"{sha}.json"


def verify_local(cwd=None):
    root = Path(git("rev-parse", "--show-toplevel", cwd=cwd))
    clean_state(root)
    head = git("rev-parse", "HEAD", cwd=root)
    tree = git("rev-parse", "HEAD^{tree}", cwd=root)
    policy, digest = commit_policy(head, root)
    commands, _ = local_settings(policy)
    receipt = receipt_path(head, root)
    receipt.unlink(missing_ok=True)
    started = now()
    for command in commands:
        print("Running configured check:", shlex.join(command), flush=True)
        try:
            result = subprocess.run(command, cwd=root, check=False)
        except OSError as e:
            raise GovernanceError(f"Unable to execute configured command: {e}") from e
        if result.returncode:
            raise GovernanceError(
                f"Configured check failed with exit {result.returncode}; no receipt issued."
            )
        if git("rev-parse", "HEAD", cwd=root) != head:
            raise GovernanceError("HEAD changed during verification; no receipt issued.")
        clean_state(root)
    if git("rev-parse", "HEAD^{tree}", cwd=root) != tree:
        raise GovernanceError("Source tree changed during verification; no receipt issued.")
    record = {
        "schema_version": 1,
        "kit_version": VERSION,
        "result": "success",
        "head_sha": head,
        "tree_sha": tree,
        "policy_sha256": digest,
        "repository_identity": sha256(str(common_dir(root)).encode()),
        "commands": commands,
        "started_at": started.isoformat(),
        "completed_at": now().isoformat(),
        "claim_scope": (
            "Owner-controlled local command result; not signed independent proof "
            "or production acceptance."
        ),
    }
    receipt.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=receipt.parent, prefix=".receipt-", delete=False
    ) as f:
        json.dump(record, f, indent=2)
        f.write("\n")
        temporary = Path(f.name)
    temporary.replace(receipt)
    print(
        json.dumps(
            {"result": "LOCAL_CHECKS_PASSED", "head_sha": head, "receipt": str(receipt)}, indent=2
        )
    )
    return record


def validate_receipt(sha, cwd=None, current_time=None):
    policy, digest = commit_policy(sha, cwd)
    commands, max_age = local_settings(policy)
    try:
        record = json.loads(receipt_path(sha, cwd).read_text())
    except (OSError, ValueError) as e:
        raise GovernanceError(
            f"No readable successful local receipt for pushed SHA {sha}. "
            "Run verify at that exact commit."
        ) from e
    expected = {
        "schema_version": 1,
        "kit_version": VERSION,
        "result": "success",
        "head_sha": sha,
        "tree_sha": git("rev-parse", f"{sha}^{{tree}}", cwd=cwd),
        "policy_sha256": digest,
        "commands": commands,
        "repository_identity": sha256(str(common_dir(cwd)).encode()),
    }
    if any(record.get(k) != v for k, v in expected.items()):
        raise GovernanceError(
            f"Receipt does not match commit/tree/policy/commands/repository for {sha}."
        )
    try:
        finished = datetime.fromisoformat(record["completed_at"])
        started = datetime.fromisoformat(record["started_at"])
        current = current_time or now()
        if not finished.tzinfo or not started.tzinfo or started > finished or finished > current:
            raise ValueError("invalid or future receipt time")
        if current - finished > timedelta(hours=max_age):
            raise ValueError("expired receipt")
    except (KeyError, TypeError, ValueError) as e:
        raise GovernanceError(f"Receipt timing invalid: {e}") from e
    return record


def pre_push(lines, cwd=None):
    updates = []
    for line in lines:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 4:
            raise GovernanceError("Malformed pre-push ref input; refusing an ambiguous update.")
        local_ref, local_sha, remote_ref, remote_sha = fields
        if not OID.fullmatch(local_sha) or not OID.fullmatch(remote_sha):
            raise GovernanceError("Malformed pre-push object ID.")
        if local_sha == remote_sha:
            continue
        if not remote_ref.startswith("refs/heads/"):
            raise GovernanceError(
                "Tag/non-branch pushes use the separate reviewed release process."
            )
        branch = remote_ref.removeprefix("refs/heads/")
        if branch in LIFECYCLE:
            raise GovernanceError(
                f"Direct update/deletion of {branch} rejected locally. Use an owner-reviewed PR."
            )
        if set(local_sha) == {"0"}:
            updates.append(
                {
                    "ref": remote_ref,
                    "result": (
                        "explicit feature deletion; preserve-work review remains "
                        "the owner's responsibility"
                    ),
                }
            )
            continue
        clean_state(cwd)
        git("cat-file", "-e", f"{local_sha}^{{commit}}", cwd=cwd)
        if set(remote_sha) != {"0"}:
            git("cat-file", "-e", f"{remote_sha}^{{commit}}", cwd=cwd)
            ancestor = run(
                ["git", "merge-base", "--is-ancestor", remote_sha, local_sha], cwd=cwd, check=False
            )
            if ancestor.returncode != 0:
                raise GovernanceError(
                    "Non-fast-forward or unverifiable feature update rejected. "
                    "Fetch/inspect; preserve shared history."
                )
        validate_receipt(local_sha, cwd)
        updates.append(
            {"ref": remote_ref, "sha": local_sha, "result": "exact-commit local receipt valid"}
        )
    print(
        json.dumps(
            {"local_guard": "passed", "updates": updates, "server_enforcement": False}, indent=2
        )
    )
    return updates


class GitHubReadAPI:
    """Only authenticated GET calls through the user's existing gh setup."""

    def get(self, endpoint):
        result = run(
            ["gh", "api", "--method", "GET", "-H", "Accept: application/vnd.github+json", endpoint]
        )
        try:
            return json.loads(result.stdout)
        except ValueError as e:
            raise GovernanceError("GitHub returned invalid JSON; status is UNKNOWN.") from e

    def pages(self, endpoint, key):
        items, expected = [], None
        for page in range(1, 101):
            joiner = "&" if "?" in endpoint else "?"
            data = self.get(f"{endpoint}{joiner}per_page=100&page={page}")
            if not isinstance(data, dict) or not isinstance(data.get(key), list):
                raise GovernanceError("Malformed paginated evidence; status is UNKNOWN.")
            total = data.get("total_count")
            if not isinstance(total, int) or total < 0:
                raise GovernanceError("Missing pagination count; status is UNKNOWN.")
            if expected is None:
                expected = total
            elif expected != total:
                raise GovernanceError(
                    "Evidence changed during pagination; rerun the read-only preflight."
                )
            batch = data[key]
            items.extend(batch)
            if len(batch) < 100:
                if len(items) != expected or len({x.get("id") for x in items}) != len(items):
                    raise GovernanceError(
                        "Incomplete/duplicate paginated evidence; status is UNKNOWN."
                    )
                return items
        raise GovernanceError("Pagination safety limit reached; status is UNKNOWN.")


def required_specs(policy, base):
    specs = policy.get("required_checks", {}).get(base)
    if not isinstance(specs, list) or not specs:
        raise GovernanceError(
            f"No declared product checks for {base}; an empty requirement set cannot pass."
        )
    seen = set()
    for spec in specs:
        if not isinstance(spec, dict):
            raise GovernanceError("Malformed required-check policy.")
        keys = ("name", "workflow_path", "event", "ref")
        if not all(isinstance(spec.get(k), str) and spec[k] for k in keys):
            raise GovernanceError("Every required check needs name, workflow_path, event and ref.")
        path = spec["workflow_path"]
        if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml", path):
            raise GovernanceError("Use an exact .github/workflows/*.yml or *.yaml path.")
        if spec["event"] not in {"pull_request", "push"} or spec["ref"] not in {"head", "merge"}:
            raise GovernanceError(
                "This kit supports explicit push/pull_request check evidence "
                "on head/merge refs only."
            )
        identity = tuple(spec[k] for k in keys)
        if identity in seen:
            raise GovernanceError("Duplicate declared required check.")
        seen.add(identity)
    if all(x["workflow_path"].endswith("/solo-governance.yml") for x in specs):
        raise GovernanceError("Metadata governance alone is not a product-check policy.")
    return specs


def check_latest_product_evidence(api, repo, pr, specs):
    results, checks_cache, runs_cache, jobs_cache = [], {}, {}, {}
    for spec in specs:
        sha = pr["head"]["sha"] if spec["ref"] == "head" else pr.get("merge_commit_sha")
        if not isinstance(sha, str) or not OID.fullmatch(sha):
            results.append({**spec, "status": "UNKNOWN", "reason": "No current test-merge SHA."})
            continue
        run_head = pr["head"]["sha"] if spec["event"] == "pull_request" else sha
        run_key = (spec["workflow_path"], spec["event"], run_head)
        if run_key not in runs_cache:
            filename = quote(spec["workflow_path"].split("/")[-1], safe="")
            endpoint = (
                f"repos/{repo}/actions/workflows/{filename}/runs?"
                f"head_sha={run_head}&event={spec['event']}"
            )
            runs_cache[run_key] = api.pages(endpoint, "workflow_runs")
        candidates = [
            r
            for r in runs_cache[run_key]
            if r.get("head_sha") == run_head
            and r.get("event") == spec["event"]
            and r.get("path", "").split("@", 1)[0] == spec["workflow_path"]
            and (
                spec["event"] != "pull_request"
                or any(p.get("number") == pr["number"] for p in r.get("pull_requests", []))
            )
        ]
        if not candidates:
            results.append(
                {
                    **spec,
                    "status": "MISSING",
                    "reason": "No matching current-head workflow/PR/event evidence.",
                }
            )
            continue
        latest = max(
            candidates, key=lambda r: (r.get("run_number", 0), r.get("run_attempt", 0), r["id"])
        )
        evidence = {
            **spec,
            "sha": sha,
            "run_id": latest["id"],
            "run_attempt": latest.get("run_attempt"),
            "run_url": latest.get("html_url"),
        }
        if latest.get("status") != "completed" or latest.get("conclusion") != "success":
            results.append(
                {
                    **evidence,
                    "status": "PENDING" if latest.get("status") != "completed" else "FAILED",
                    "reason": (
                        f"Latest matching run: {latest.get('status')}/{latest.get('conclusion')}."
                    ),
                }
            )
            continue
        attempt = latest.get("run_attempt")
        if not isinstance(attempt, int) or attempt < 1:
            results.append(
                {
                    **evidence,
                    "status": "UNKNOWN",
                    "reason": "Latest workflow attempt is not identifiable.",
                }
            )
            continue
        job_key = (latest["id"], attempt)
        if job_key not in jobs_cache:
            jobs_cache[job_key] = api.pages(
                f"repos/{repo}/actions/runs/{latest['id']}/attempts/{attempt}/jobs", "jobs"
            )
        jobs = [
            j
            for j in jobs_cache[job_key]
            if j.get("name") == spec["name"]
            and j.get("run_id") == latest["id"]
            and j.get("run_attempt") == attempt
            and j.get("head_sha") == run_head
        ]
        if not jobs:
            results.append(
                {
                    **evidence,
                    "status": "MISSING",
                    "reason": (
                        "Required job absent from the current attempt; no implicit "
                        "borrowing of earlier attempts."
                    ),
                }
            )
            continue
        job = max(jobs, key=lambda j: j["id"])
        evidence.update(job_id=job["id"], job_run_attempt=job["run_attempt"])
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            results.append(
                {
                    **evidence,
                    "status": "FAILED",
                    "reason": "Required current-attempt job did not complete successfully.",
                }
            )
            continue
        if sha not in checks_cache:
            checks_cache[sha] = api.pages(
                f"repos/{repo}/commits/{sha}/check-runs?filter=all", "check_runs"
            )
        matches = []
        for c in checks_cache[sha]:
            if (
                c.get("head_sha") != sha
                or c.get("name") != spec["name"]
                or c.get("app", {}).get("slug") != "github-actions"
            ):
                continue
            url = urlparse(c.get("details_url") or "")
            expected_path = f"/{repo}/actions/runs/{latest['id']}/job/{job['id']}"
            if url.scheme != "https" or url.netloc != "github.com" or url.path != expected_path:
                continue
            matches.append(c)
        if not matches:
            results.append(
                {
                    **evidence,
                    "status": "MISSING",
                    "reason": (
                        "Required named check absent on the declared SHA and latest workflow run."
                    ),
                }
            )
            continue
        check = max(matches, key=lambda c: c["id"])
        ok = check.get("status") == "completed" and check.get("conclusion") == "success"
        results.append(
            {
                **evidence,
                "status": "PASSED" if ok else "FAILED",
                "check_run_id": check["id"],
                "check_url": check.get("details_url"),
                "conclusion": check.get("conclusion"),
            }
        )
    return results


def owner_preflight(api, repo, number, owner_reviewed=None):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or number < 1:
        raise GovernanceError("Supply OWNER/REPO and a positive PR number.")
    pr = api.get(f"repos/{repo}/pulls/{number}")
    if not isinstance(pr, dict) or pr.get("state") != "open" or pr.get("draft"):
        raise GovernanceError("PR must be open and ready for owner review.")
    labels = [x.get("name") for x in pr.get("labels", [])]
    same_repo = (pr.get("head", {}).get("repo") or {}).get("full_name", "").lower() == repo.lower()
    permitted, reason = route(pr["head"]["ref"], pr["base"]["ref"], same_repo, labels)
    if not permitted:
        raise GovernanceError(reason)
    if pr.get("mergeable") is not True:
        raise GovernanceError("Mergeability is false or unknown; do not assume a merge is safe.")
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    base_ref = quote(pr["base"]["ref"], safe="")
    observed_base = api.get(f"repos/{repo}/git/ref/heads/{base_ref}")["object"]["sha"]
    if observed_base != base:
        raise GovernanceError("Base moved or PR metadata is stale; rerun preflight.")
    policy_file = api.get(f"repos/{repo}/contents/{POLICY_PATH}?ref={base}")
    if policy_file.get("type") != "file" or policy_file.get("encoding") != "base64":
        raise GovernanceError(
            "No readable policy file on the exact base commit; "
            "bootstrap remains an explicit owner review."
        )
    try:
        policy_bytes = base64.b64decode(policy_file["content"], validate=False)
    except (KeyError, ValueError) as e:
        raise GovernanceError("Malformed base policy encoding.") from e
    policy = load_policy_bytes(policy_bytes)
    specs = required_specs(policy, pr["base"]["ref"])
    if any(s["ref"] == "head" for s in specs):
        comparison = api.get(f"repos/{repo}/compare/{base}...{head}")
        if comparison.get("status") not in {"ahead", "identical"}:
            raise GovernanceError(
                "Head-only checks do not cover the current base. "
                "Integrate base through the approved route or require checks "
                "on the current PR merge SHA."
            )
    checks = check_latest_product_evidence(api, repo, pr, specs)
    again = api.get(f"repos/{repo}/pulls/{number}")
    base_again = api.get(f"repos/{repo}/git/ref/heads/{base_ref}")["object"]["sha"]
    route_again, _ = route(
        again.get("head", {}).get("ref", ""),
        again.get("base", {}).get("ref", ""),
        (again.get("head", {}).get("repo") or {}).get("full_name", "").lower() == repo.lower(),
        [x.get("name") for x in again.get("labels", [])],
    )
    if (
        again.get("state") != "open"
        or again.get("draft")
        or again.get("mergeable") is not True
        or not route_again
        or again.get("head", {}).get("sha") != head
        or again.get("base", {}).get("sha") != base
        or again.get("base", {}).get("ref") != pr["base"]["ref"]
        or base_again != base
        or (
            any(s["ref"] == "merge" for s in specs)
            and again.get("merge_commit_sha") != pr.get("merge_commit_sha")
        )
    ):
        raise GovernanceError(
            "Head/base/merge state changed during preflight; rerun against the new snapshot."
        )
    all_pass = bool(checks) and all(x["status"] == "PASSED" for x in checks)
    reviewed = owner_reviewed == head
    status = (
        "READY_FOR_OWNER_MERGE"
        if all_pass and reviewed
        else "OWNER_REVIEW_PENDING"
        if all_pass
        else "BLOCKED"
    )
    report = {
        "schema_version": 1,
        "kit_version": VERSION,
        "observed_at": now().isoformat(),
        "status": status,
        "repository": repo,
        "pr": number,
        "head_sha": head,
        "base_sha": base,
        "base_ref": pr["base"]["ref"],
        "test_merge_sha": pr.get("merge_commit_sha"),
        "route": reason,
        "policy_source": f"{repo}@{base}:{POLICY_PATH}",
        "policy_sha256": sha256(policy_bytes),
        "checks": checks,
        "owner_reviewed_exact_head": reviewed,
        "server_enforcement": False,
        "external_reviewer_required_by_this_kit": False,
        "production_acceptance": "not_granted",
        "race_limit": (
            "Read-only snapshot, not an atomic merge transaction. The printed CLI "
            "pins head only; recheck base and verify the resulting merge. "
            "No --admin or deletion is used."
        ),
    }
    if status == "READY_FOR_OWNER_MERGE":
        report["suggested_command_not_executed"] = shlex.join(
            [
                "gh",
                "pr",
                "merge",
                str(number),
                "--repo",
                repo,
                "--merge",
                "--match-head-commit",
                head,
            ]
        )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "verify",
        help=(
            "Run declared real checks on a clean committed source; "
            "write local receipt only on success."
        ),
    )
    push = sub.add_parser(
        "pre-push", help="Git hook entry point; reads all ref updates from stdin."
    )
    push.add_argument("remote", nargs="?")
    push.add_argument("url", nargs="?")
    pre = sub.add_parser(
        "preflight", help="Read-only GitHub checks; never merges or changes remote state."
    )
    pre.add_argument("--repo", required=True)
    pre.add_argument("--pr", required=True, type=int)
    pre.add_argument("--owner-reviewed", metavar="FULL_HEAD_SHA")
    args = parser.parse_args()
    try:
        if args.command == "verify":
            verify_local()
        elif args.command == "pre-push":
            pre_push(sys.stdin)
        else:
            result = owner_preflight(GitHubReadAPI(), args.repo, args.pr, args.owner_reviewed)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] == "READY_FOR_OWNER_MERGE" else 2
    except (GovernanceError, OSError, ValueError, KeyError, TypeError) as e:
        print(
            json.dumps(
                {"status": "BLOCKED_OR_UNKNOWN", "reason": str(e), "server_enforcement": False},
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
