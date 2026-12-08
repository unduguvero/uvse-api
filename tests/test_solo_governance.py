"""Offline fixtures only. No GitHub calls, pushes, production data or credentials."""

import base64
import contextlib
import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
KIT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("solo", KIT / "scripts/solo_governance.py")
if spec is None or spec.loader is None:
    raise RuntimeError("Unable to load the local governance module fixture.")
solo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(solo)
H, B, M, Z = "a" * 40, "b" * 40, "c" * 40, "0" * 40
CHECK = {
    "name": "quality",
    "workflow_path": ".github/workflows/product-ci.yml",
    "event": "pull_request",
    "ref": "head",
}


class FakeAPI:
    def __init__(self):
        self.pr = {
            "number": 7,
            "state": "open",
            "draft": False,
            "mergeable": True,
            "head": {"sha": H, "ref": "feat/work", "repo": {"full_name": "owner/repo"}},
            "base": {"sha": B, "ref": "develop", "repo": {"full_name": "owner/repo"}},
            "merge_commit_sha": M,
            "labels": [],
        }
        self.policy = {"schema_version": 1, "required_checks": {"develop": [copy.deepcopy(CHECK)]}}
        self.runs = [
            {
                "id": 77,
                "head_sha": H,
                "event": "pull_request",
                "path": ".github/workflows/product-ci.yml",
                "pull_requests": [{"number": 7}],
                "run_number": 6,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
            }
        ]
        self.checks = [
            {
                "id": 101,
                "name": "quality",
                "head_sha": H,
                "status": "completed",
                "conclusion": "success",
                "app": {"slug": "github-actions"},
                "details_url": "https://github.com/owner/repo/actions/runs/77/job/101",
            }
        ]
        self.jobs = [
            {
                "id": 101,
                "name": "quality",
                "head_sha": H,
                "run_id": 77,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
            }
        ]
        self.comparison = "ahead"
        self.pr_reads = 0
        self.change_head = False
        self.change_base = False
        self.requests = []

    def get(self, endpoint):
        self.requests.append(endpoint)
        if "/pulls/" in endpoint:
            self.pr_reads += 1
            p = copy.deepcopy(self.pr)
            if self.change_head and self.pr_reads > 1:
                p["head"]["sha"] = "d" * 40
            return p
        if "/git/ref/" in endpoint:
            return {"object": {"sha": "e" * 40 if self.change_base and self.pr_reads > 1 else B}}
        if "/contents/" in endpoint:
            assert endpoint.endswith("?ref=" + B)
            return {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(json.dumps(self.policy).encode()).decode(),
            }
        if "/compare/" in endpoint:
            return {"status": self.comparison}
        raise AssertionError("Unexpected API read " + endpoint)

    def pages(self, endpoint, key):
        self.requests.append(endpoint)
        if key == "workflow_runs":
            return copy.deepcopy(self.runs)
        if key == "check_runs":
            return copy.deepcopy(self.checks)
        if key == "jobs":
            return copy.deepcopy(self.jobs)
        raise AssertionError("Unexpected collection")


class PreflightTests(unittest.TestCase):
    def result(self, api=None, reviewed: str | None = H):
        return solo.owner_preflight(api or FakeAPI(), "owner/repo", 7, reviewed)

    def test_complete_evidence_requires_explicit_owner_head_ack(self):
        self.assertEqual(self.result(reviewed=None)["status"], "OWNER_REVIEW_PENDING")
        r = self.result()
        self.assertEqual(r["status"], "READY_FOR_OWNER_MERGE")
        self.assertIn("--match-head-commit " + H, r["suggested_command_not_executed"])
        self.assertNotIn("--admin", r["suggested_command_not_executed"])
        self.assertNotIn("--delete-branch", r["suggested_command_not_executed"])
        self.assertFalse(r["external_reviewer_required_by_this_kit"])

    def test_empty_expected_set_is_not_success(self):
        api = FakeAPI()
        api.policy["required_checks"]["develop"] = []
        with self.assertRaises(solo.GovernanceError):
            self.result(api)

    def test_metadata_job_alone_is_not_product_evidence(self):
        api = FakeAPI()
        api.policy["required_checks"]["develop"][0]["workflow_path"] = (
            ".github/workflows/solo-governance.yml"
        )
        with self.assertRaises(solo.GovernanceError):
            self.result(api)

    def test_missing_required_job(self):
        api = FakeAPI()
        api.checks = []
        r = self.result(api)
        self.assertEqual(r["status"], "BLOCKED")
        self.assertEqual(r["checks"][0]["status"], "MISSING")

    def test_skipped_job_does_not_pass(self):
        api = FakeAPI()
        api.checks[0]["conclusion"] = "skipped"
        self.assertEqual(self.result(api)["checks"][0]["status"], "FAILED")

    def test_old_head_or_wrong_event_does_not_pass(self):
        for key, value in [
            ("head_sha", "d" * 40),
            ("event", "push"),
            ("path", ".github/workflows/other.yml"),
        ]:
            with self.subTest(key=key):
                api = FakeAPI()
                api.runs[0][key] = value
                self.assertEqual(self.result(api)["checks"][0]["status"], "MISSING")

    def test_wrong_app_or_run_url_does_not_pass(self):
        for field, value in [
            ("app", {"slug": "untrusted"}),
            ("details_url", "https://github.com/other/repo/actions/runs/77/job/101"),
        ]:
            with self.subTest(field=field):
                api = FakeAPI()
                api.checks[0][field] = value
                self.assertEqual(self.result(api)["checks"][0]["status"], "MISSING")

    def test_latest_queued_run_blocks_older_success_even_without_new_check(self):
        api = FakeAPI()
        later = copy.deepcopy(api.runs[0])
        later.update(id=78, run_number=7, status="queued", conclusion=None)
        api.runs.append(later)
        self.assertEqual(self.result(api)["checks"][0]["status"], "PENDING")

    def test_latest_failed_run_blocks_older_success(self):
        api = FakeAPI()
        later = copy.deepcopy(api.runs[0])
        later.update(id=78, run_number=7, conclusion="failure")
        api.runs.append(later)
        self.assertEqual(self.result(api)["checks"][0]["status"], "FAILED")

    def test_latest_attempt_reported(self):
        api = FakeAPI()
        api.runs[0]["run_attempt"] = 2
        api.jobs[0]["run_attempt"] = 2
        self.assertEqual(self.result(api)["checks"][0]["job_run_attempt"], 2)

    def test_old_job_cannot_be_borrowed_for_new_attempt(self):
        api = FakeAPI()
        api.runs[0]["run_attempt"] = 2
        self.assertEqual(self.result(api)["checks"][0]["status"], "MISSING")

    def test_head_only_evidence_requires_current_base_ancestry(self):
        api = FakeAPI()
        api.comparison = "diverged"
        with self.assertRaises(solo.GovernanceError):
            self.result(api)

    def test_exact_current_merge_check_can_cover_diverged_head(self):
        api = FakeAPI()
        api.comparison = "diverged"
        api.policy["required_checks"]["develop"][0]["ref"] = "merge"
        api.checks[0]["head_sha"] = M
        self.assertEqual(self.result(api)["status"], "READY_FOR_OWNER_MERGE")

    def test_head_or_base_race_is_not_ready(self):
        for change in ["change_head", "change_base"]:
            with self.subTest(change=change):
                api = FakeAPI()
                setattr(api, change, True)
                with self.assertRaises(solo.GovernanceError):
                    self.result(api)

    def test_unknown_mergeability_and_fork_routes_block(self):
        api = FakeAPI()
        api.pr["mergeable"] = None
        with self.assertRaises(solo.GovernanceError):
            self.result(api)
        api = FakeAPI()
        api.pr["head"]["repo"]["full_name"] = "elsewhere/repo"
        with self.assertRaises(solo.GovernanceError):
            self.result(api)

    def test_policy_is_read_from_exact_base(self):
        api = FakeAPI()
        self.result(api)
        self.assertIn(
            "repos/owner/repo/contents/.github/solo-governance.json?ref=" + B, api.requests
        )


class PaginationTests(unittest.TestCase):
    def test_paginated_evidence_complete(self):
        class API(solo.GitHubReadAPI):
            def get(self, endpoint):
                batch = [{"id": i} for i in (range(100) if endpoint.endswith("page=1") else [100])]
                return {"total_count": 101, "check_runs": batch}

        self.assertEqual(len(API().pages("fixture", "check_runs")), 101)

    def test_incomplete_or_duplicate_evidence_blocks(self):
        class API(solo.GitHubReadAPI):
            def get(self, endpoint):
                return {"total_count": 3, "check_runs": [{"id": 1}, {"id": 1}]}

        with self.assertRaises(solo.GovernanceError):
            API().pages("fixture", "check_runs")


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="solo-kit-test-")
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.repo = self.parent / "repo"
        self.repo.mkdir()
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        self.env_patch = patch.dict(os.environ, env)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.git("init", "-b", "feat/work")
        self.git("config", "user.name", "Isolated Governance Test")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "scripts").mkdir()
        (self.repo / ".github").mkdir()
        shutil.copy2(KIT / "scripts/solo_governance.py", self.repo / "scripts/solo_governance.py")
        (self.repo / "source.txt").write_text("source\n")
        self.policy = {
            "schema_version": 1,
            "local_verification": {
                "commands": [[sys.executable, "-c", "pass"]],
                "max_age_hours": 24,
            },
        }
        self.commit_policy()

    def git(self, *args):
        p = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", *args],
            cwd=self.repo,
            text=True,
            capture_output=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def commit_policy(self):
        (self.repo / ".github/solo-governance.json").write_text(json.dumps(self.policy) + "\n")
        self.git("add", ".")
        self.git("commit", "-m", "test: fixture policy")
        self.head = self.git("rev-parse", "HEAD")

    def verify(self, cwd=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return solo.verify_local(cwd or self.repo)

    def push(self, lines, cwd=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return solo.pre_push(lines, cwd or self.repo)

    def test_valid_receipt_matches_pushed_commit(self):
        r = self.verify()
        self.assertEqual(r["head_sha"], self.head)
        self.assertEqual(
            len(self.push([f"refs/heads/feat/work {self.head} refs/heads/feat/work {Z}\n"])), 1
        )
        self.assertFalse((self.repo / ".git/hooks/prepare-commit-msg").exists())

    def test_unverified_other_ref_does_not_borrow_head_receipt(self):
        old = self.head
        (self.repo / "source.txt").write_text("new source\n")
        self.git("add", ".")
        self.git("commit", "-m", "test: next source")
        self.head = self.git("rev-parse", "HEAD")
        self.verify()
        with self.assertRaises(solo.GovernanceError):
            self.push([f"refs/heads/feat/old {old} refs/heads/feat/old {Z}\n"])

    def test_every_ref_in_multi_push_is_checked(self):
        old = self.head
        (self.repo / "source.txt").write_text("new source\n")
        self.git("add", ".")
        self.git("commit", "-m", "test: next source")
        self.head = self.git("rev-parse", "HEAD")
        self.verify()
        with self.assertRaises(solo.GovernanceError):
            self.push(
                [
                    f"refs/heads/feat/a {self.head} refs/heads/feat/a {Z}\n",
                    f"refs/heads/feat/b {old} refs/heads/feat/b {Z}\n",
                ]
            )

    def test_direct_lifecycle_update_and_deletion_block(self):
        self.verify()
        for branch in ("main", "develop", "staging"):
            for new, old in [(self.head, Z), (Z, self.head)]:
                with self.subTest(branch=branch, new=new):
                    with self.assertRaises(solo.GovernanceError):
                        self.push([f"refs/heads/feat/work {new} refs/heads/{branch} {old}\n"])

    def test_dirty_state_blocks_verify_and_push(self):
        self.verify()
        (self.repo / "source.txt").write_text("dirty preserved\n")
        with self.assertRaises(solo.GovernanceError):
            self.verify()
        with self.assertRaises(solo.GovernanceError):
            self.push([f"refs/heads/feat/work {self.head} refs/heads/feat/work {Z}\n"])
        self.assertEqual((self.repo / "source.txt").read_text(), "dirty preserved\n")

    def test_assume_unchanged_and_skip_worktree_cannot_hide_bad_source(self):
        for flag, undo in [
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ]:
            with self.subTest(flag=flag):
                self.git("update-index", flag, "source.txt")
                (self.repo / "source.txt").write_text("hidden changed content\n")
                self.assertEqual(self.git("status", "--porcelain"), "")
                with self.assertRaises(solo.GovernanceError):
                    self.verify()
                self.assertFalse(solo.receipt_path(self.head, self.repo).exists())
                self.git("update-index", undo, "source.txt")
                (self.repo / "source.txt").write_text("source\n")

    def test_submodule_gitlink_refuses_unverified_receipt(self):
        self.git("update-index", "--add", "--cacheinfo", "160000", self.head, "vendor/submodule")
        self.git("commit", "-m", "test: gitlink fixture without execution")
        self.head = self.git("rev-parse", "HEAD")
        with self.assertRaises(solo.GovernanceError):
            self.verify()
        self.assertFalse(solo.receipt_path(self.head, self.repo).exists())

    def test_changed_worktree_during_test_has_no_receipt(self):
        self.policy["local_verification"]["commands"] = [
            [
                sys.executable,
                "-c",
                "from pathlib import Path; Path('source.txt').write_text('changed')",
            ]
        ]
        self.commit_policy()
        with self.assertRaises(solo.GovernanceError):
            self.verify()
        self.assertFalse(solo.receipt_path(self.head, self.repo).exists())

    def test_failed_new_execution_revokes_old_receipt(self):
        self.policy["local_verification"]["commands"] = [
            [
                sys.executable,
                "-c",
                "import os,sys; sys.exit(int(os.environ.get('FIXTURE_CHECK_FAIL','0')))",
            ]
        ]
        self.commit_policy()
        self.verify()
        self.assertTrue(solo.receipt_path(self.head, self.repo).exists())
        with patch.dict(os.environ, {"FIXTURE_CHECK_FAIL": "1"}):
            with self.assertRaises(solo.GovernanceError):
                self.verify()
        self.assertFalse(solo.receipt_path(self.head, self.repo).exists())

    def test_empty_commands_do_not_verify(self):
        self.policy["local_verification"]["commands"] = []
        self.commit_policy()
        with self.assertRaises(solo.GovernanceError):
            self.verify()

    def test_receipt_wrong_tree_future_or_stale_blocks(self):
        original = self.verify()
        path = solo.receipt_path(self.head, self.repo)
        for field, value in [
            ("tree_sha", "f" * 40),
            ("completed_at", (solo.now() + timedelta(hours=1)).isoformat()),
            ("completed_at", (solo.now() - timedelta(hours=30)).isoformat()),
        ]:
            with self.subTest(field=field, value=value):
                data = copy.deepcopy(original)
                data[field] = value
                if field == "completed_at":
                    data["started_at"] = (solo.now() - timedelta(hours=31)).isoformat()
                path.write_text(json.dumps(data))
                with self.assertRaises(solo.GovernanceError):
                    solo.validate_receipt(self.head, self.repo)

    def installer(self, *args, cwd=None):
        return subprocess.run(
            [sys.executable, str(KIT / "scripts/install_solo_hooks.py"), *args],
            cwd=cwd or self.repo,
            text=True,
            capture_output=True,
        )

    def test_installer_dry_run_then_opt_in_and_idempotence(self):
        hook = self.repo / ".git/hooks/pre-push"
        self.assertEqual(self.installer().returncode, 0)
        self.assertFalse(hook.exists())
        self.assertEqual(self.installer("--install").returncode, 0)
        original = hook.read_bytes()
        self.assertEqual(self.installer("--install").returncode, 0)
        self.assertEqual(hook.read_bytes(), original)
        self.assertEqual(self.installer("--uninstall").returncode, 0)
        self.assertFalse(hook.exists())

    def test_existing_hook_and_core_hooks_path_are_preserved(self):
        hook = self.repo / ".git/hooks/pre-push"
        hook.write_text("#!/bin/sh\n# existing owner's hook\n")
        self.assertNotEqual(self.installer("--install").returncode, 0)
        self.assertIn("existing owner's hook", hook.read_text())
        hook.unlink()
        self.git("config", "core.hooksPath", ".custom-hooks")
        self.assertNotEqual(self.installer("--install").returncode, 0)
        self.assertEqual(self.git("config", "--local", "--get", "core.hooksPath"), ".custom-hooks")

    def test_nonexecutable_managed_hook_is_not_silently_reported_installed(self):
        hook = self.repo / ".git/hooks/pre-push"
        self.assertEqual(self.installer("--install").returncode, 0)
        content = hook.read_bytes()
        hook.chmod(0o644)
        self.assertNotEqual(self.installer().returncode, 0)
        self.assertFalse(os.access(hook, os.X_OK))
        self.assertEqual(self.installer("--install").returncode, 0)
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertEqual(hook.read_bytes(), content)

    def test_linked_worktree_uses_common_hook_and_its_own_root(self):
        linked = self.parent / "linked"
        self.git("worktree", "add", "--detach", str(linked), "HEAD")
        result = self.installer("--install", cwd=linked)
        self.assertEqual(result.returncode, 0, result.stderr)
        hook = self.repo / ".git/hooks/pre-push"
        self.assertTrue(hook.exists())
        self.verify(linked)
        result = subprocess.run(
            [str(hook), "origin", "unused"],
            cwd=linked,
            input=f"refs/heads/feat/work {self.head} refs/heads/feat/work {Z}\n",
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class WorkflowTests(unittest.TestCase):
    def workflow(self, head, base, labels=(), same=True):
        raw = (KIT / "tests/fixtures/solo-governance.yml").read_text()
        code = textwrap.dedent(raw.split("python3 - <<'PY'\n", 1)[1].split("          PY", 1)[0])
        with tempfile.TemporaryDirectory(prefix="workflow-metadata-") as tmp:
            root = Path(tmp)
            event = root / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "head": {
                                "ref": head,
                                "sha": H,
                                "repo": {"full_name": "owner/repo" if same else "elsewhere/repo"},
                            },
                            "base": {"ref": base, "sha": B, "repo": {"full_name": "owner/repo"}},
                            "labels": [{"name": x} for x in labels],
                        }
                    }
                )
            )
            result = subprocess.run(
                [sys.executable, "-c", code],
                cwd=root,
                env=dict(os.environ, GITHUB_EVENT_PATH=str(event)),
                text=True,
                capture_output=True,
            )
            self.assertFalse((root / "injected").exists())
            return result.returncode == 0

    def test_metadata_and_preflight_routes_agree(self):
        cases = [
            ("feat/test", "develop", [], True),
            ("feature/test", "develop", [], True),
            ("codex/test", "develop", [], True),
            ("copilot/test", "develop", [], True),
            ("audit/test", "develop", [], True),
            ("develop", "staging", [], True),
            ("staging", "main", [], True),
            ("main", "develop", [], True),
            ("main", "develop", ["lifecycle:backmerge"], True),
            ("staging", "develop", ["lifecycle:backmerge"], True),
            ("feat/test", "main", [], True),
            ("staging", "main", [], False),
        ]
        for head, base, labels, same in cases:
            with self.subTest(head=head, base=base, labels=labels, same=same):
                self.assertEqual(
                    self.workflow(head, base, labels, same), solo.route(head, base, same, labels)[0]
                )

    def test_untrusted_branch_text_remains_data(self):
        branch = "feat/$(touch" + "$" + "{IFS}injected)"
        self.assertTrue(self.workflow(branch, "develop"))

    def test_no_write_permissions_checkout_or_pr_target(self):
        text = (KIT / "tests/fixtures/solo-governance.yml").read_text()
        self.assertIn("permissions: {}", text)
        self.assertNotIn("uses:", text)
        self.assertNotIn("pull_request_target:", text)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("contents: write", text)


if __name__ == "__main__":
    unittest.main()
