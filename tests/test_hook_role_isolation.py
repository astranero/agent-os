"""Behavioral tests for A11b: per-worktree role isolation, S1 roles, services/ prefix, and bundled fallback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import hook_policy, hook_runtime  # noqa: E402


def _init_git_repo(target: Path, *, with_ai: bool = True) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if with_ai:
        shutil.copytree(PROJECT_ROOT / ".ai", target / ".ai")
    else:
        (target / "README.md").write_text("# demo\n", encoding="utf-8")
    for cmd in (
        ["init", "-b", "main"],
        ["config", "maintenance.auto", "false"],
        ["config", "gc.auto", "0"],
        ["config", "user.email", "dev@example.com"],
        ["config", "user.name", "Test"],
        ["add", "."],
        ["commit", "-m", "init"],
    ):
        subprocess.run(["git", *cmd], cwd=str(target), capture_output=True, check=True)


class HookRoleIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self._orig_role = os.environ.pop("AGENT_OS_ROLE", None)

    def tearDown(self) -> None:
        if self._orig_role is not None:
            os.environ["AGENT_OS_ROLE"] = self._orig_role
        else:
            os.environ.pop("AGENT_OS_ROLE", None)
        self._tmp.cleanup()

    def test_role_precedence_and_concurrent_worktree_isolation(self) -> None:
        repo = self.tmp_root / "repo"
        _init_git_repo(repo, with_ai=True)
        wt_a, wt_b, wt_c = self.tmp_root / "wt-a", self.tmp_root / "wt-b", self.tmp_root / "wt-c"
        for branch, wt in (("card/a", wt_a), ("card/b", wt_b), ("card/c", wt_c)):
            subprocess.run(["git", "worktree", "add", "-b", branch, str(wt), "HEAD"], cwd=str(repo), capture_output=True, check=True)

        (repo / ".agent-os").mkdir()
        (repo / ".agent-os" / "active-run.json").write_text(json.dumps({"role": "architect"}), encoding="utf-8")
        (wt_a / ".agent-os").mkdir()
        (wt_a / ".agent-os" / "run.json").write_text(json.dumps({"role": "service-coder"}), encoding="utf-8")
        (wt_b / ".agent-os").mkdir()
        (wt_b / ".agent-os" / "run.json").write_text(json.dumps({"role": "service-verifier"}), encoding="utf-8")

        # Precedence: AGENT_OS_ROLE > <worktree>/.agent-os/run.json > <repo>/.agent-os/active-run.json
        self.assertEqual(hook_policy.detect_active_role(wt_a), "service-coder")
        self.assertEqual(hook_policy.detect_active_role(wt_b), "service-verifier")
        self.assertEqual(hook_policy.detect_active_role(wt_c), "architect")
        self.assertEqual(hook_policy.detect_active_role(repo, worktree_root=wt_a), "service-coder")
        with mock.patch.dict(os.environ, {"AGENT_OS_ROLE": "contract-retriever"}):
            self.assertEqual(hook_policy.detect_active_role(wt_a), "contract-retriever")

        # Concurrent hook evaluations across parallel worktrees never clobber each other
        results: dict[str, list[str | None]] = {"a": [], "b": []}
        barrier = threading.Barrier(2)

        def eval_wt(key: str, wt: Path) -> None:
            barrier.wait()
            payload = {"toolCall": {"name": "write_file", "args": {"Path": str(wt / "services" / "billing" / "app.py")}}}
            for _ in range(10):
                results[key].append(hook_runtime.evaluate_pre_tool(payload, wt))

        t1 = threading.Thread(target=eval_wt, args=("a", wt_a))
        t2 = threading.Thread(target=eval_wt, args=("b", wt_b))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertTrue(all(r is None for r in results["a"]), results["a"])
        self.assertTrue(all(r is not None and "read-only" in r for r in results["b"]), results["b"])

    def test_services_prefix_and_read_only_role_enforcement(self) -> None:
        repo = self.tmp_root / "ai-repo"
        repo.mkdir()
        shutil.copytree(PROJECT_ROOT / ".ai", repo / ".ai")
        self.assertIn("services/", hook_policy.PROD_CODE_PREFIXES)
        self.assertIn(".agent-os/run.json", hook_policy.ALWAYS_PROTECTED_FILES)

        for role in ("service-coder", "backend-developer"):
            self.assertIsNone(hook_policy.evaluate_role_write(role, "services/billing/main.py", repo))
            self.assertIsNotNone(hook_policy.evaluate_role_write(role, "requirements.txt", repo))
            self.assertIsNotNone(hook_policy.evaluate_role_write(role, ".agent-os/run.json", repo))

        for role in ("reviewer", "service-verifier", "contract-retriever"):
            deny_svc = hook_policy.evaluate_role_write(role, "services/billing/main.py", repo)
            deny_doc = hook_policy.evaluate_role_write(role, "README.md", repo)
            self.assertIsNotNone(deny_svc, role)
            self.assertIn("read-only", deny_svc or "")
            self.assertIsNotNone(deny_doc, role)
            self.assertIn("read-only", deny_doc or "")

        # Non-coding roles lacking implement_feature_code are blocked from services/
        deny_arch = hook_policy.evaluate_role_write("architect", "services/billing/main.py", repo)
        self.assertIsNotNone(deny_arch)
        self.assertIn("implement_feature_code", deny_arch or "")

    def test_non_ai_catalog_repo_bundled_fallback_and_fail_closed_boundaries(self) -> None:
        catalog_repo = self.tmp_root / "catalog-repo"
        catalog_repo.mkdir()
        (catalog_repo / "catalog-info.yaml").write_text("apiVersion: backstage.io/v1alpha1\nkind: System\n", encoding="utf-8")

        # Non-.ai catalog repo allows service-coder via bundled fallback and denies service-verifier
        with mock.patch.dict(os.environ, {"AGENT_OS_ROLE": "service-coder"}):
            self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", catalog_repo))
            self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", "requirements.txt", catalog_repo))
        with mock.patch.dict(os.environ, {"AGENT_OS_ROLE": "service-verifier"}):
            denied = hook_policy.evaluate_role_write("service-verifier", "services/orders/app.py", catalog_repo)
            self.assertIsNotNone(denied)
            self.assertIn("read-only", denied or "")

        # Catalog repo with per-worktree run.json (without AGENT_OS_ROLE) also falls back cleanly
        (catalog_repo / ".agent-os").mkdir()
        (catalog_repo / ".agent-os" / "run.json").write_text(json.dumps({"role": "service-coder"}), encoding="utf-8")
        self.assertEqual(hook_policy.detect_active_role(catalog_repo), "service-coder")
        self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", catalog_repo))

        # Plain non-.ai repo: AGENT_OS_ROLE falls back; without AGENT_OS_ROLE fails closed
        plain = self.tmp_root / "plain-repo"
        plain.mkdir()
        with mock.patch.dict(os.environ, {"AGENT_OS_ROLE": "service-coder"}):
            self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", plain))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", plain))

        # Repo with .ai/ dir missing role-permissions.yaml still fails closed
        broken_ai = self.tmp_root / "broken-ai"
        (broken_ai / ".ai").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"AGENT_OS_ROLE": "service-coder"}):
            self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", broken_ai))

        # Tampered hook-policy.json in catalog repo still fails closed
        (catalog_repo / ".agents").mkdir()
        (catalog_repo / ".agents" / "hook-policy.json").write_text('{"schema_version": 1, "digest": "bad"}', encoding="utf-8")
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", catalog_repo))

    def test_blocks_symlink_escapes_cross_worktree_control_writes_and_handles_binary_git(self) -> None:
        repo = self.tmp_root / "sec-repo"
        _init_git_repo(repo, with_ai=True)
        wt_a, wt_b = self.tmp_root / "sec-wt-a", self.tmp_root / "sec-wt-b"
        for branch, wt in (("card/sec-a", wt_a), ("card/sec-b", wt_b)):
            subprocess.run(["git", "worktree", "add", "-b", branch, str(wt), "HEAD"], cwd=str(repo), capture_output=True, check=True)
        (wt_b / ".agent-os").mkdir()
        (wt_b / ".agent-os" / "run.json").write_text(json.dumps({"role": "service-verifier"}), encoding="utf-8")

        # Symlink inside services/ escaping to outside file or main repo policy must be denied
        (wt_a / "services" / "billing").mkdir(parents=True)
        outside = self.tmp_root / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        sym_out = wt_a / "services" / "billing" / "escape_out.py"
        sym_out.symlink_to(outside)
        sym_pol = wt_a / "services" / "billing" / "escape_pol.py"
        sym_pol.symlink_to(repo / ".ai" / "policies" / "role-permissions.yaml")

        self.assertIn("symlink-escape", hook_policy.evaluate_role_write("service-coder", str(sym_out), wt_a) or "")
        self.assertIn("symlink-escape", hook_policy.evaluate_role_write("service-coder", "services/billing/escape_pol.py", wt_a) or "")

        # Direct writes from wt_a to main repo protected files / dependencies or sibling wt_b run.json must be denied
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(repo / ".ai" / "policies" / "role-permissions.yaml"), wt_a))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(repo / ".agent-os" / "active-run.json"), wt_a))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(repo / "requirements.txt"), wt_a))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(wt_b / ".agent-os" / "run.json"), wt_a))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", "   ", wt_a))

        # Non-UTF-8 .git and run.json files never crash detect_active_role
        bad_dir = self.tmp_root / "bad-utf8"
        (bad_dir / ".agent-os").mkdir(parents=True)
        (bad_dir / ".git").write_bytes(b"\xff\xfe\x00not-utf8")
        (bad_dir / ".agent-os" / "run.json").write_bytes(b"\xff\xfe\x00not-json")
        self.assertIsNone(hook_policy.detect_active_role(bad_dir))

    def test_blocks_git_config_hooks_outside_repo_and_enforces_file_leases(self) -> None:
        repo = self.tmp_root / "lease-repo"
        _init_git_repo(repo, with_ai=True)
        wt = self.tmp_root / "lease-wt"
        subprocess.run(["git", "worktree", "add", "-b", "card/lease-1", str(wt), "HEAD"], cwd=str(repo), capture_output=True, check=True)
        (wt / ".agent-os").mkdir(exist_ok=True)
        (wt / ".agent-os" / "run.json").write_text(
            json.dumps({
                "card_id": "BILL-1",
                "role": "service-coder",
                "service": "billing",
                "touches": ["services/billing/app.py", "services/billing/tests/**"],
            }),
            encoding="utf-8",
        )

        # CVE-2026-55607: .git/config and .git/hooks/* writes are always blocked
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", ".git/config", repo))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", ".git/hooks/pre-commit", repo))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(repo / ".git" / "config"), wt))
        self.assertIsNotNone(hook_policy.evaluate_role_write("service-coder", str(repo / ".git" / "hooks" / "post-checkout"), wt))

        # Outside-repo write is hard-denied even for service-coder
        outside_file = self.tmp_root / "unrelated_outside.py"
        outside_err = hook_policy.evaluate_role_write("service-coder", str(outside_file), wt)
        self.assertIsNotNone(outside_err)
        self.assertIn("outside", (outside_err or "").lower())

        # In-lease writes are allowed; out-of-lease writes (sibling service or non-leased file) are hard-denied
        self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/billing/app.py", wt))
        self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/billing/tests/test_app.py", wt))
        deny_sibling = hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", wt)
        self.assertIsNotNone(deny_sibling)
        self.assertIn("lease", (deny_sibling or "").lower())
        deny_other = hook_policy.evaluate_role_write("service-coder", "services/billing/other.py", wt)
        self.assertIsNotNone(deny_other)

        # When touches is omitted, active run pointer `service` confines writes to services/<svc>/
        (wt / ".agent-os" / "run.json").write_text(
            json.dumps({"card_id": "BILL-2", "role": "service-coder", "service": "billing", "touches": []}),
            encoding="utf-8",
        )
        self.assertIsNone(hook_policy.evaluate_role_write("service-coder", "services/billing/other.py", wt))
        deny_cross_svc = hook_policy.evaluate_role_write("service-coder", "services/orders/app.py", wt)
        self.assertIsNotNone(deny_cross_svc)
        self.assertIn("services/billing/", deny_cross_svc or "")


if __name__ == "__main__":
    unittest.main()
