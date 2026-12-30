"""Behavioral tests for A11a: atomic local-disk run ledger, concurrency, telemetry, and dispatch."""

from __future__ import annotations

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

from agent_os import coordinator, run_ledger, telemetry, workflow_dispatch  # noqa: E402


def _init_repo(target: Path) -> Path:
    shutil.copytree(PROJECT_ROOT / ".ai", target / ".ai")
    for cmd in (["init", "-b", "main"], ["config", "user.email", "dev@example.com"], ["config", "user.name", "Test"], ["add", "."], ["commit", "-m", "init"]):
        subprocess.run(["git", *cmd], cwd=str(target), capture_output=True, check=True)
    return target / ".ai" / "templates" / "examples" / "pilot-create-account.md"


class RunLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.state_dir, self.telemetry_dir = self.tmp_root / "state", self.tmp_root / "telemetry"
        self.repo = self.tmp_root / "repo"
        self.card = _init_repo(self.repo)
        self._env = mock.patch.dict(os.environ, {
            "AGENT_OS_STATE_DIR": str(self.state_dir), "AGENT_OS_TELEMETRY_DIR": str(self.telemetry_dir), "AGENT_OS_TELEMETRY": "1",
        })
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_state_and_worktree_defaults_avoid_tmp_and_support_env_override(self) -> None:
        self.assertEqual(run_ledger.state_dir(), self.state_dir.resolve())
        self.assertEqual(run_ledger.default_worktree_root(), (self.state_dir / "worktrees").resolve())
        fake_home = Path("/opt/agent-os-test-home")
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(Path, "home", return_value=fake_home):
            os.environ.pop("AGENT_OS_STATE_DIR", None)
            os.environ.pop("XDG_STATE_HOME", None)
            expected = (fake_home / ".local" / "state" / "agent-os").resolve()
            self.assertEqual(run_ledger.state_dir(), expected)
            self.assertEqual(run_ledger.default_worktree_root(), expected / "worktrees")
            self.assertFalse(str(run_ledger.default_worktree_root()).startswith(("/tmp/", "/private/tmp/")))

    def test_workflow_dispatch_exposes_all_coordinator_lifecycle_commands(self) -> None:
        for cmd in ("claim", "worktree", "status", "attempt", "complete", "heartbeat", "abort"):
            self.assertIn(cmd, workflow_dispatch.WORKFLOW_HANDLERS)
        wt_root = self.tmp_root / "custom-wt"
        handlers = workflow_dispatch.WORKFLOW_HANDLERS
        self.assertEqual(handlers["claim"]([str(self.card), "--role", "backend-developer", "--worktree", "--worktree-root", str(wt_root), "--root", str(self.repo)]), 0)
        run = coordinator.get_status(self.repo, "pilot-create-account")[0]
        self.assertTrue(Path(run["worktree_path"]).is_relative_to(wt_root.resolve()))
        self.assertTrue((Path(run["worktree_path"]) / ".agent-os" / "run.json").is_file())
        self.assertFalse((self.repo / ".agent-os" / "active-run.json").exists())

        self.assertEqual(handlers["heartbeat"](["pilot-create-account", "--note", "alive", "--root", str(self.repo)]), 0)
        self.assertEqual(handlers["attempt"](["pilot-create-account", "--hypothesis", "fix", "--outcome", "pass", "--request-model", "gemini-4-neon-medium", "--initial-context-tokens", "18000", "--root", str(self.repo)]), 0)
        receipt = self.tmp_root / "receipt.md"
        receipt.write_text("PASS\n", encoding="utf-8")
        self.assertEqual(handlers["complete"](["pilot-create-account", "--receipt", str(receipt), "--root", str(self.repo)]), 0)
        self.assertEqual(coordinator.get_status(self.repo, "pilot-create-account")[0]["status"], "completed")

        self.assertEqual(handlers["claim"]([str(self.card), "--role", "backend-developer", "--root", str(self.repo)]), 0)
        self.assertEqual(handlers["abort"](["pilot-create-account", "--reason", "replanned", "--root", str(self.repo)]), 0)
        self.assertEqual(coordinator.get_status(self.repo, "pilot-create-account")[0]["status"], "aborted")

    def test_concurrent_claims_never_double_claim_and_claim_id_is_idempotent(self) -> None:
        barrier = threading.Barrier(6)
        successes, errors, lock = [], [], threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                res = coordinator.claim_card(self.repo, str(self.card), "backend-developer")
                with lock:
                    successes.append(res)
            except coordinator.CoordinatorError as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual((len(successes), len(errors)), (1, 5))
        self.assertFalse((self.repo / ".agent-os" / "runs").exists())

        coordinator.abort_run(self.repo, "pilot-create-account", "reset")
        opts = coordinator.ClaimOptions(claim_id="req-abc-1")
        first = coordinator.claim_card(self.repo, str(self.card), "backend-developer", opts)
        second = coordinator.claim_card(self.repo, str(self.card), "backend-developer", opts)
        self.assertEqual((first["started_at"], second["claim_id"]), (second["started_at"], "req-abc-1"))
        with self.assertRaisesRegex(coordinator.CoordinatorError, "already claimed"):
            coordinator.claim_card(self.repo, str(self.card), "frontend-developer", opts)

    def test_attempt_telemetry_fields_pause_and_ledger_record_spans(self) -> None:
        coordinator.claim_card(self.repo, str(self.card), "backend-developer")
        metrics = run_ledger.AttemptTelemetry(
            initial_context_tokens=22000, peak_context_tokens=48000, cache_read_tokens=15000, cache_write_tokens=3000,
            request_model="gemini-4-neon-medium", response_model="gemini-4-neon-medium-2026",
            levers=("static_first_prompt_layout", "gate_digest_with_full_log_pointer"), failure_category="test_fail",
        )
        run = coordinator.record_attempt(self.repo, "pilot-create-account", "try fix", "fail", "AssertionError: 1 != 2", metrics=metrics)
        att = run["attempts"][0]
        self.assertEqual((att["initial_context_tokens"], att["peak_context_tokens"], att["cache_read_tokens"], att["cache_write_tokens"]), (22000, 48000, 15000, 3000))
        self.assertEqual((att["request_model"], att["response_model"], att["failure_category"]), ("gemini-4-neon-medium", "gemini-4-neon-medium-2026", "test_fail"))
        self.assertEqual(att["levers"], ["static_first_prompt_layout", "gate_digest_with_full_log_pointer"])

        paused = run_ledger.pause_run(self.repo, "pilot-create-account", "2026-12-30T00:54:00Z")
        self.assertEqual((paused["status"], paused["reset_at"]), ("quota_pause", "2026-12-30T00:54:00Z"))
        with self.assertRaises(run_ledger.LedgerError):
            run_ledger.pause_run(self.repo, "pilot-create-account", "2026-12-30T01:00:00Z")
        self.assertEqual(list(run_ledger.runs_dir(self.repo).glob("*.tmp")), [])

        spans = telemetry.read_spans()
        attempt_spans = [s for s in spans if s["attributes"]["agent_os.stage"] == "ledger.record" and s["attributes"].get("agent_os.ledger_action") == "attempt"]
        self.assertEqual(len(attempt_spans), 1)
        asp = attempt_spans[0]
        self.assertEqual((asp["status"], asp["attributes"]["agent_os.failure_category"]), ("error", "test_fail"))
        self.assertEqual((asp["attributes"]["agent_os.initial_context_tokens"], asp["attributes"]["gen_ai.request.model"]), (22000, "gemini-4-neon-medium"))
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_multiprocess_flock_claim_race_and_linked_worktree_ledger_sharing(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(PROJECT_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
        procs = [
            subprocess.Popen(
                [sys.executable, "-m", "agent_os.coordinator", "claim", str(self.card), "--role", "service-coder", "--worktree", "--root", str(self.repo)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            for _ in range(6)
        ]
        results = []
        for proc in procs:
            out, err = proc.communicate()
            results.append((proc.returncode, out, err))
        self.assertEqual(sum(1 for rc, _, _ in results if rc == 0), 1, results)
        self.assertEqual(sum(1 for rc, _, err in results if rc == 1 and "already claimed" in err), 5, results)

        run = coordinator.get_status(self.repo, "pilot-create-account")[0]
        wt = Path(run["worktree_path"])
        # Linked worktree resolves to the exact same repo ledger and lockfile
        self.assertEqual(run_ledger.repo_key(wt), run_ledger.repo_key(self.repo))
        self.assertEqual(coordinator.get_status(wt, "pilot-create-account")[0]["status"], "in_progress")
        self.assertEqual(coordinator.record_heartbeat(wt, "pilot-create-account", "from wt")["heartbeats"][-1]["note"], "from wt")
        with self.assertRaisesRegex(coordinator.CoordinatorError, "already claimed"):
            coordinator.claim_card(wt, str(wt / ".ai/templates/examples/pilot-create-account.md"), "backend-developer")

    def test_quota_pause_blocks_clobber_resumes_cleanly_and_partial_claim_rolls_back(self) -> None:
        coordinator.claim_card(self.repo, str(self.card), "service-coder")
        coordinator.record_attempt(self.repo, "pilot-create-account", "h1", "fail", "err1")
        paused = run_ledger.pause_run(self.repo, "pilot-create-account", "2026-12-30T00:54:00Z")
        self.assertEqual(paused["status"], "quota_pause")

        with self.assertRaisesRegex(coordinator.CoordinatorError, "paused"):
            coordinator.claim_card(self.repo, str(self.card), "frontend-developer")
        resumed = run_ledger.resume_run(self.repo, "pilot-create-account")
        self.assertEqual((resumed["status"], len(resumed["attempts"])), ("in_progress", 1))
        self.assertIsNone(resumed["reset_at"])
        resume_spans = [
            s for s in telemetry.read_spans()
            if s["attributes"].get("agent_os.stage") == "ledger.record"
            and s["attributes"].get("agent_os.ledger_action") == "resume"
        ]
        self.assertEqual(len(resume_spans), 1)
        self.assertEqual(telemetry.validate_span(resume_spans[0]), [])
        coordinator.abort_run(self.repo, "pilot-create-account", "cleanup")

        # Partial claim failure rolls back worktree, newly created branch, and ledger
        wt_root = self.tmp_root / "rollback-wt"
        with mock.patch("agent_os.run_ledger.write_run_pointer", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                coordinator.claim_card(
                    self.repo, str(self.card), "service-coder",
                    coordinator.ClaimOptions(use_worktree=True, branch="card/rollback-test", worktree_base=wt_root),
                )
        self.assertFalse(any(wt_root.iterdir()) if wt_root.exists() else False)
        branch_chk = subprocess.run(["git", "rev-parse", "--verify", "refs/heads/card/rollback-test"], cwd=str(self.repo), capture_output=True)
        self.assertNotEqual(branch_chk.returncode, 0)
        self.assertEqual(coordinator.get_status(self.repo, "pilot-create-account")[0]["status"], "aborted")

    def test_validation_corrupt_ledger_handling_and_catalog_repo_claim_fallback(self) -> None:
        coordinator.claim_card(self.repo, str(self.card), "service-coder")
        with self.assertRaisesRegex(coordinator.CoordinatorError, "invalid attempt outcome"):
            coordinator.record_attempt(self.repo, "pilot-create-account", "h", "FAILED_TYPO", "err")
        with self.assertRaisesRegex(coordinator.CoordinatorError, "non-negative int"):
            coordinator.record_attempt(self.repo, "pilot-create-account", "h", "fail", metrics={"initial_context_tokens": -5})
        with self.assertRaisesRegex(coordinator.CoordinatorError, "positive integer"):
            coordinator.claim_card(self.repo, str(self.card), "service-coder", coordinator.ClaimOptions(max_attempts=0))
        self.assertEqual(coordinator.main(["status", "--card", "   ", "--root", str(self.repo)]), 1)

        corrupt = run_ledger.runs_dir(self.repo) / "broken.json"
        corrupt.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(coordinator.CoordinatorError):
            coordinator.get_status(self.repo)
        self.assertEqual(coordinator.main(["status", "--root", str(self.repo)]), 1)

        # Non-.ai catalog repo can claim a Ready card as service-coder via bundled fallback
        cat_repo = self.tmp_root / "cat-repo"
        cat_repo.mkdir()
        (cat_repo / "catalog-info.yaml").write_text("apiVersion: backstage.io/v1alpha1\nkind: System\n", encoding="utf-8")
        cat_card = cat_repo / "pilot-create-account.md"
        cat_card.write_text(self.card.read_text(encoding="utf-8"), encoding="utf-8")
        claimed = coordinator.claim_card(cat_repo, str(cat_card), "service-coder")
        self.assertEqual(claimed["role"], "service-coder")

    def test_owner_pid_metadata_pause_clears_pointers_and_pointer_persists_leases(self) -> None:
        import json
        import socket

        opts = coordinator.ClaimOptions(
            use_worktree=True,
            service="billing",
            touches=("services/billing/app.py", "services/billing/tests/**"),
        )
        run = coordinator.claim_card(self.repo, str(self.card), "service-coder", opts)
        self.assertEqual(run["owner_pid"], os.getpid())
        self.assertEqual(run["owner_host"], socket.gethostname())
        self.assertTrue(run.get("claimed_at"))

        wt = Path(run["worktree_path"])
        pointer_path = wt / ".agent-os" / "run.json"
        self.assertTrue(pointer_path.is_file())
        ptr = json.loads(pointer_path.read_text(encoding="utf-8"))
        self.assertEqual(ptr["service"], "billing")
        self.assertEqual(ptr["touches"], ["services/billing/app.py", "services/billing/tests/**"])

        # Same PID is not a cross-process hijack; another live PID on same host IS active; dead PID is not
        self.assertTrue(run_ledger.is_pid_alive(os.getpid()))
        self.assertFalse(run_ledger.is_pid_alive(99999999))
        self.assertFalse(run_ledger.is_owner_active(run, current_pid=os.getpid()))
        other_live = dict(run, owner_pid=os.getppid(), owner_host=socket.gethostname())
        self.assertTrue(run_ledger.is_owner_active(other_live, current_pid=os.getpid()))
        dead_owner = dict(run, owner_pid=99999999, owner_host=socket.gethostname())
        self.assertFalse(run_ledger.is_owner_active(dead_owner, current_pid=os.getpid()))

        # pause_run clears per-worktree run.json AND repo active-run.json; resume_run restores pointer
        run_ledger.pause_run(self.repo, run["card_id"], "2026-12-30T22:00:00Z")
        self.assertFalse(pointer_path.exists())
        run_ledger.resume_run(self.repo, run["card_id"])
        self.assertTrue(pointer_path.is_file())
        coordinator.abort_run(self.repo, run["card_id"], "done")

        # Non-worktree run also clears .agent-os/active-run.json on pause_run
        run2 = coordinator.claim_card(self.repo, str(self.card), "service-coder")
        active_ptr = self.repo / ".agent-os" / "active-run.json"
        self.assertTrue(active_ptr.is_file())
        run_ledger.pause_run(self.repo, run2["card_id"], "2026-12-30T23:00:00Z")
        self.assertFalse(active_ptr.exists())


if __name__ == "__main__":
    unittest.main()
