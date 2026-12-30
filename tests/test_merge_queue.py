"""Behavioral tests for `agent_os.merge_queue` trust-handoff git flags and file-lease enforcement."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import merge_queue, telemetry  # noqa: E402


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)


def _init_service_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Test Dev")
    (repo / "services" / "billing").mkdir(parents=True)
    (repo / "services" / "orders").mkdir(parents=True)
    (repo / "services" / "billing" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "services" / "orders" / "app.py").write_text("y = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")


class MergeQueueHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._env = mock.patch.dict(
            os.environ,
            {
                "AGENT_OS_STATE_DIR": str(self.tmp / "state"),
                "AGENT_OS_TELEMETRY_DIR": str(self.tmp / "telemetry"),
                "AGENT_OS_TELEMETRY": "1",
            },
        )
        self._env.start()
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_merge_queue_runs_git_with_trust_handoff_safe_config_flags(self) -> None:
        repo = self.tmp / "repo"
        _init_service_repo(repo)
        wt = self.tmp / "wt-safe"
        _git(repo, "worktree", "add", "-b", "card/safe", str(wt), "HEAD")
        (wt / "services" / "billing" / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(wt, "add", ".")
        _git(wt, "commit", "-m", "update billing")

        seen_cmds: list[list[str]] = []
        real_run = subprocess.run

        def spy_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(cmd))
            return real_run(cmd, *args, **kwargs)

        with mock.patch("agent_os.merge_queue.subprocess.run", side_effect=spy_run):
            res = merge_queue.MergeQueue(repo, base_branch="main").merge(
                wt, card_id="BILL-1", service="billing", touches=("services/billing/app.py",),
            )
        self.assertTrue(res.merged, res)
        self.assertTrue(seen_cmds)
        for cmd in seen_cmds:
            joined = " ".join(cmd)
            self.assertIn("core.fsmonitor=false", joined)
            self.assertIn("core.hooksPath=/dev/null", joined)
            self.assertIn("protocol.ext.allow=never", joined)

    def test_merge_queue_blocks_out_of_lease_and_cross_service_changes_with_boundary_category(self) -> None:
        repo = self.tmp / "repo"
        _init_service_repo(repo)
        wt_bad = self.tmp / "wt-bad"
        _git(repo, "worktree", "add", "-b", "card/bad", str(wt_bad), "HEAD")
        (wt_bad / "services" / "orders" / "app.py").write_text("y = 999\n", encoding="utf-8")
        _git(wt_bad, "add", ".")
        _git(wt_bad, "commit", "-m", "cross service touch")

        # 1. Explicit touches lease blocks out-of-lease commit
        res = merge_queue.MergeQueue(repo, base_branch="main").merge(
            wt_bad, card_id="BILL-BAD", service="billing", touches=("services/billing/app.py",),
        )
        self.assertFalse(res.merged)
        self.assertEqual(res.failure_category, "boundary")
        self.assertIn("services/orders/app.py", res.detail)
        self.assertEqual((repo / "services" / "orders" / "app.py").read_text(encoding="utf-8"), "y = 1\n")

        spans = [s for s in telemetry.read_spans() if s["attributes"].get("agent_os.stage") == "scheduler.merge"]
        self.assertEqual(spans[-1]["attributes"]["agent_os.failure_category"], "boundary")

        # 2. Without explicit touches, service dir confines changes to services/<svc>/
        res2 = merge_queue.MergeQueue(repo, base_branch="main").merge(
            wt_bad, card_id="BILL-BAD2", service="billing",
        )
        self.assertFalse(res2.merged)
        self.assertEqual(res2.failure_category, "boundary")

        # 3. Untracked file outside lease in worktree is also rejected
        wt_untracked = self.tmp / "wt-untracked"
        _git(repo, "worktree", "add", "-b", "card/untracked", str(wt_untracked), "HEAD")
        (wt_untracked / "services" / "billing" / "app.py").write_text("x = 3\n", encoding="utf-8")
        _git(wt_untracked, "add", ".")
        _git(wt_untracked, "commit", "-m", "in lease commit")
        (wt_untracked / "services" / "orders" / "stray.py").write_text("stray\n", encoding="utf-8")
        res3 = merge_queue.MergeQueue(repo, base_branch="main").merge(
            wt_untracked, card_id="BILL-UNTRACKED", service="billing", touches=("services/billing/app.py",),
        )
        self.assertFalse(res3.merged)
        self.assertEqual(res3.failure_category, "boundary")
        self.assertIn("services/orders/stray.py", res3.detail)


if __name__ == "__main__":
    unittest.main()
