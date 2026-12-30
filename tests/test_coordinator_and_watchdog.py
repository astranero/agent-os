"""Behavioral tests for `tools/coordinator.py` and `tools/watchdog.py`."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import coordinator  # noqa: E402
import watchdog  # noqa: E402

READY_CARD = PROJECT_ROOT / ".ai" / "templates" / "examples" / "pilot-create-account.md"


def _setup_git_repo(target: Path) -> None:
    """Create a temp git repo populated with canonical `.ai/` governance."""
    shutil.copytree(PROJECT_ROOT / ".ai", target / ".ai")
    subprocess.run(["git", "init", "-b", "main"], cwd=str(target), capture_output=True, check=True)
    subprocess.run(["git", "config", "maintenance.auto", "false"], cwd=str(target), check=True)
    subprocess.run(["git", "config", "gc.auto", "0"], cwd=str(target), check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(target), check=True)
    subprocess.run(["git", "config", "user.name", "Test Dev"], cwd=str(target), check=True)
    subprocess.run(["git", "add", "."], cwd=str(target), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(target), capture_output=True, check=True)


class CoordinatorAndWatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.wt_base = Path(self.tmp.name) / "worktrees"
        self._env = mock.patch.dict(
            os.environ,
            {
                "AGENT_OS_STATE_DIR": str(Path(self.tmp.name) / "state"),
                "AGENT_OS_TELEMETRY_DIR": str(Path(self.tmp.name) / "telemetry"),
            },
        )
        self._env.start()
        _setup_git_repo(self.root)
        self.card_path = self.root / ".ai" / "templates" / "examples" / "pilot-create-account.md"

    def tearDown(self) -> None:
        self._env.stop()
        self.tmp.cleanup()

    def test_claim_validates_role_and_enforces_single_active_owner(self) -> None:
        with self.assertRaisesRegex(coordinator.CoordinatorError, "claim_ready_card"):
            coordinator.claim_card(self.root, str(self.card_path), "reviewer")

        run = coordinator.claim_card(self.root, str(self.card_path), "backend-developer")
        self.assertEqual(run["status"], "in_progress")
        self.assertEqual(run["role"], "backend-developer")
        self.assertTrue((self.root / ".agent-os" / "active-run.json").is_file())

        with self.assertRaisesRegex(coordinator.CoordinatorError, "already claimed"):
            coordinator.claim_card(self.root, str(self.card_path), "frontend-developer")

    def test_claim_rejects_unready_card(self) -> None:
        bad_card = self.root / "bad-card.md"
        bad_card.write_text("# BAD-01\n\n## User story\nTBD\n", encoding="utf-8")
        with self.assertRaisesRegex(coordinator.CoordinatorError, "Ready validation"):
            coordinator.claim_card(self.root, str(bad_card), "backend-developer")

    def test_worktree_lifecycle_protects_dirty_changes_until_forced(self) -> None:
        opts = coordinator.ClaimOptions(use_worktree=True, branch="feat/pilot", worktree_base=self.wt_base)
        run = coordinator.claim_card(self.root, str(self.card_path), "backend-developer", opts)
        wt_path = Path(run["worktree_path"])
        self.assertTrue(wt_path.is_dir())

        listed = coordinator.list_worktrees(self.root)
        self.assertGreaterEqual(len(listed), 2)

        (wt_path / "dirty.txt").write_text("uncommitted work\n", encoding="utf-8")
        with self.assertRaisesRegex(coordinator.CoordinatorError, "uncommitted changes"):
            coordinator.clean_worktree(self.root, "feat/pilot")

        coordinator.clean_worktree(self.root, "feat/pilot", force=True)
        self.assertFalse(wt_path.exists())

    def test_three_strike_retry_cap_and_complete_abort_transitions(self) -> None:
        run = coordinator.claim_card(self.root, str(self.card_path), "backend-developer")
        card_id = run["card_id"]
        coordinator.record_heartbeat(self.root, card_id, "running tests")
        coordinator.record_attempt(self.root, card_id, "hyp 1", "fail", "AssertionError: A")
        coordinator.record_attempt(self.root, card_id, "hyp 2", "fail", "AssertionError: B")
        with self.assertRaises(coordinator.RetryCapError):
            coordinator.record_attempt(self.root, card_id, "hyp 3", "fail", "AssertionError: C")

        escalated = coordinator.get_status(self.root, card_id)[0]
        self.assertEqual(escalated["status"], "escalated")
        self.assertFalse((self.root / ".agent-os" / "active-run.json").exists())

        # Aborting escalated run allows fresh re-claim and clean completion with receipt
        coordinator.abort_run(self.root, card_id, "escalated and replanned")
        reclaimed = coordinator.claim_card(self.root, str(self.card_path), "backend-developer")
        receipt = self.root / "receipt.md"
        receipt.write_text("### Verification Receipt — PASS\n", encoding="utf-8")
        completed = coordinator.complete_run(self.root, reclaimed["card_id"], receipt)
        self.assertEqual(completed["status"], "completed")

    def test_watchdog_classifies_all_five_verdicts_and_builds_escalation_packet(self) -> None:
        t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
        base_run = {
            "card_id": "pilot-create-account",
            "role": "backend-developer",
            "status": "in_progress",
            "branch": "card/pilot-create-account",
            "worktree_path": None,
            "started_at": t0.isoformat(),
            "last_heartbeat_at": t0.isoformat(),
            "max_attempts": 3,
            "attempts": [],
        }

        healthy = watchdog.evaluate_run(base_run, now=t0 + timedelta(seconds=60), root=self.root)
        self.assertEqual(healthy["verdict"], "HEALTHY")
        self.assertIsNone(healthy["escalation_packet"])

        stalled = watchdog.evaluate_run(base_run, now=t0 + timedelta(seconds=300), root=self.root)
        self.assertEqual(stalled["verdict"], "STALLED_SILENT")
        self.assertIn("STALLED_SILENT", watchdog.render_escalation_packet(stalled))

        budget = watchdog.evaluate_run(
            {**base_run, "last_heartbeat_at": (t0 + timedelta(seconds=650)).isoformat()},
            now=t0 + timedelta(seconds=660),
            root=self.root,
        )
        self.assertEqual(budget["verdict"], "BUDGET_EXCEEDED")

        loop_run = {
            **base_run,
            "max_attempts": 5,
            "attempts": [
                {"number": 1, "timestamp": t0.isoformat(), "hypothesis": "h1", "outcome": "fail", "error": "ImportError: foo"},
                {"number": 2, "timestamp": t0.isoformat(), "hypothesis": "h2", "outcome": "fail", "error": "ImportError: foo"},
                {"number": 3, "timestamp": t0.isoformat(), "hypothesis": "h3", "outcome": "fail", "error": "ImportError: foo"},
            ],
        }
        error_loop = watchdog.evaluate_run(
            loop_run, now=t0 + timedelta(seconds=30), thresholds=watchdog.WatchdogThresholds(max_attempts=5), root=self.root
        )
        self.assertEqual(error_loop["verdict"], "ERROR_LOOP")
        self.assertEqual(error_loop["escalation_packet"]["last_error"], "ImportError: foo")

        cap_run = {
            **base_run,
            "status": "escalated",
            "attempts": [
                {"number": 1, "timestamp": t0.isoformat(), "hypothesis": "h1", "outcome": "fail", "error": "E1"},
                {"number": 2, "timestamp": t0.isoformat(), "hypothesis": "h2", "outcome": "fail", "error": "E2"},
                {"number": 3, "timestamp": t0.isoformat(), "hypothesis": "h3", "outcome": "fail", "error": "E3"},
            ],
        }
        retry_cap = watchdog.evaluate_run(cap_run, now=t0 + timedelta(seconds=30), root=self.root)
        self.assertEqual(retry_cap["verdict"], "RETRY_CAP_EXCEEDED")
        packet_md = watchdog.render_escalation_packet(retry_cap)
        self.assertIn("git diff --stat", packet_md)
        self.assertIn("h3", packet_md)

    def test_watchdog_treats_quota_pause_as_healthy_paused_never_stalled(self) -> None:
        t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
        paused_run = {
            "card_id": "pilot-create-account",
            "role": "service-coder",
            "status": "quota_pause",
            "reset_at": "2026-12-26T22:00:00Z",
            "branch": "card/pilot-create-account",
            "worktree_path": None,
            "started_at": t0.isoformat(),
            "last_heartbeat_at": t0.isoformat(),
            "max_attempts": 3,
            "attempts": [],
        }
        ev = watchdog.evaluate_run(paused_run, now=t0 + timedelta(hours=10), root=self.root)
        self.assertEqual(ev["verdict"], "PAUSED_QUOTA")
        self.assertIsNone(ev["escalation_packet"])
        rendered = watchdog.render_escalation_packet(ev)
        self.assertIn("PAUSED_QUOTA", rendered)
        self.assertIn("2026-12-26T22:00:00Z", rendered)

        # CLI exits 0 when only quota-paused runs exist
        run = coordinator.claim_card(self.root, str(self.card_path), "service-coder")
        from agent_os import run_ledger
        run_ledger.pause_run(self.root, run["card_id"], "2026-12-26T22:00:00Z")
        rc = watchdog.main(["--root", str(self.root), "--now", (t0 + timedelta(hours=10)).isoformat()])
        self.assertEqual(rc, 0)

        # After resuming from a 2-hour quota pause, active wall time excludes pause duration
        resumed_run = {
            "card_id": "pilot-create-account",
            "role": "service-coder",
            "status": "in_progress",
            "started_at": t0.isoformat(),
            "paused_at": (t0 + timedelta(minutes=2)).isoformat(),
            "resumed_at": (t0 + timedelta(hours=2, minutes=2)).isoformat(),
            "last_heartbeat_at": (t0 + timedelta(hours=2, minutes=2)).isoformat(),
            "max_attempts": 3,
            "attempts": [],
        }
        ev_resumed = watchdog.evaluate_run(resumed_run, now=t0 + timedelta(hours=2, minutes=3), root=self.root)
        self.assertEqual(ev_resumed["verdict"], "HEALTHY")
        self.assertEqual(ev_resumed["elapsed_wall_seconds"], 180)

    def test_coordinator_safe_git_flags_worktree_cleanup_orphan_reclaim_and_exclude_lock(self) -> None:
        import threading

        # 1. Host git commands include trust-handoff safe flags
        seen: list[list[str]] = []
        real_run = subprocess.run

        def spy(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen.append(list(cmd))
            return real_run(cmd, *args, **kwargs)

        with mock.patch("agent_os.coordinator.subprocess.run", side_effect=spy):
            coordinator.list_worktrees(self.root)
        self.assertTrue(seen)
        joined = " ".join(seen[-1])
        self.assertIn("core.fsmonitor=false", joined)
        self.assertIn("core.hooksPath=/dev/null", joined)
        self.assertIn("protocol.ext.allow=never", joined)

        # 2. complete_run removes worktree cleanly
        opts = coordinator.ClaimOptions(use_worktree=True, branch="card/clean-complete", worktree_base=self.wt_base)
        run = coordinator.claim_card(self.root, str(self.card_path), "backend-developer", opts)
        wt1 = Path(run["worktree_path"])
        self.assertTrue(wt1.is_dir())
        receipt = self.root / "receipt_ok.md"
        receipt.write_text("# PASS\n", encoding="utf-8")
        coordinator.complete_run(self.root, run["card_id"], receipt)
        self.assertFalse(wt1.exists())

        # 3. abort_run removes dirty worktree cleanly
        opts2 = coordinator.ClaimOptions(use_worktree=True, branch="card/clean-abort", worktree_base=self.wt_base)
        run2 = coordinator.claim_card(self.root, str(self.card_path), "backend-developer", opts2)
        wt2 = Path(run2["worktree_path"])
        (wt2 / "dirty_abort.txt").write_text("dirty\n", encoding="utf-8")
        coordinator.abort_run(self.root, run2["card_id"], "aborted")
        self.assertFalse(wt2.exists())

        # 4. Orphaned worktree path left on disk is cleaned before re-claim
        orphan_wt = coordinator.create_worktree(self.root, "card/orphan-reclaim", worktree_base=self.wt_base)
        self.assertTrue(orphan_wt.is_dir())
        opts3 = coordinator.ClaimOptions(use_worktree=True, branch="card/orphan-reclaim", worktree_base=self.wt_base)
        run3 = coordinator.claim_card(self.root, str(self.card_path), "backend-developer", opts3)
        self.assertTrue(Path(run3["worktree_path"]).is_dir())
        coordinator.abort_run(self.root, run3["card_id"], "cleanup")

        # 5. Concurrent create_worktree calls lock shared .git/info/exclude cleanly
        (self.root / "node_modules" / "pkg").mkdir(parents=True)
        barrier = threading.Barrier(3)
        wts: list[Path] = []
        lock = threading.Lock()

        def mk_wt(idx: int) -> None:
            barrier.wait()
            w = coordinator.create_worktree(self.root, f"card/conc-{idx}", worktree_base=self.wt_base)
            with lock:
                wts.append(w)

        threads = [threading.Thread(target=mk_wt, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(wts), 3)
        excl = (self.root / ".git" / "info" / "exclude").read_text(encoding="utf-8").splitlines()
        self.assertEqual(excl.count("/node_modules"), 1)

    def test_cleanup_orphaned_worktree_removes_unregistered_dir_under_root_and_refuses_outside(self) -> None:
        # 1. Unregistered stale directory at expected worktree path (NOT in git worktree list)
        stale_dir = coordinator.worktree_target_path(self.root, "card/unregistered-orphan", worktree_base=self.wt_base)
        stale_dir.mkdir(parents=True)
        (stale_dir / "leftover.txt").write_text("stale\n", encoding="utf-8")
        self.assertTrue(stale_dir.is_dir())
        coordinator.cleanup_orphaned_worktree(self.root, stale_dir, worktree_base=self.wt_base)
        self.assertFalse(stale_dir.exists())

        # 2. Re-claiming a card whose worktree dir is an unregistered orphan succeeds cleanly
        stale_claim = coordinator.worktree_target_path(self.root, "card/orphan-dir-claim", worktree_base=self.wt_base)
        stale_claim.mkdir(parents=True)
        (stale_claim / "junk.txt").write_text("junk\n", encoding="utf-8")
        opts = coordinator.ClaimOptions(use_worktree=True, branch="card/orphan-dir-claim", worktree_base=self.wt_base)
        run = coordinator.claim_card(self.root, str(self.card_path), "backend-developer", opts)
        self.assertTrue(Path(run["worktree_path"]).is_dir())
        self.assertFalse((Path(run["worktree_path"]) / "junk.txt").exists())
        coordinator.abort_run(self.root, run["card_id"], "done")

        # 3. Safety: refuses to remove directories outside worktree_base, worktree_base itself, or symlinks
        outside = Path(self.tmp.name) / "precious_outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep\n", encoding="utf-8")
        coordinator.cleanup_orphaned_worktree(self.root, outside, worktree_base=self.wt_base)
        self.assertTrue((outside / "keep.txt").is_file())

        coordinator.cleanup_orphaned_worktree(self.root, self.wt_base, worktree_base=self.wt_base)
        self.assertTrue(self.wt_base.is_dir())

        sym_target = self.wt_base / "sym-orphan"
        sym_target.symlink_to(outside)
        coordinator.cleanup_orphaned_worktree(self.root, sym_target, worktree_base=self.wt_base)
        self.assertTrue((outside / "keep.txt").is_file())


if __name__ == "__main__":
    unittest.main()
