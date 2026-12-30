"""Behavioral tests for T0c/T0d telemetry span wiring across core Agent OS commands."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    compile_providers,
    coordinator,
    repo_guard_bridge,
    run_ledger,
    telemetry,
    validate_card,
    verify_harness,
)


class TelemetryWiringTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = self.root / "telemetry"
        self.state_dir = self.root / "state"
        env = {
            "AGENT_OS_TELEMETRY_DIR": str(self.store),
            "AGENT_OS_STATE_DIR": str(self.state_dir),
            "AGENT_OS_TELEMETRY": "1",
        }
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        os.environ.pop("AGENT_OS_OTLP_ENDPOINT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()


class VerifyAndRepoGuardSpanTests(TelemetryWiringTestBase):
    def test_verify_emits_nested_spans_and_records_test_fail_category(self) -> None:
        repo = self.root / "demo"
        (repo / "tests").mkdir(parents=True)
        (repo / "tests" / "test_fail.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_bad(self): self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        report = verify_harness.build_verification_report(repo, no_repo_guard=True)
        self.assertEqual(report["overall_status"], "FAIL")

        spans = telemetry.read_spans()
        by_stage = {s["attributes"]["agent_os.stage"]: s for s in spans}
        self.assertIn("verify", by_stage)
        self.assertIn("gate.tests", by_stage)
        self.assertIn("gate.diff_audit", by_stage)
        self.assertIn("gate.repo_guard", by_stage)

        root_sp = by_stage["verify"]
        test_sp = by_stage["gate.tests"]
        self.assertEqual(test_sp["trace_id"], root_sp["trace_id"])
        self.assertEqual(test_sp["parent_span_id"], root_sp["span_id"])
        self.assertEqual(test_sp["status"], "error")
        self.assertEqual(test_sp["attributes"]["agent_os.failure_category"], "test_fail")
        self.assertEqual(root_sp["status"], "error")
        self.assertEqual(root_sp["attributes"]["agent_os.failure_category"], "test_fail")
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])

    def test_repo_guard_bridge_emits_span_propagates_traceparent_and_categorizes_failure(self) -> None:
        seen_env: dict[str, str] = {}
        fake_json = json.dumps({
            "passed": False,
            "scores": {"quality": 80},
            "findings": [{"severity": "high", "category": "contract_drift", "file": "api.yaml", "line": 1, "message": "breaking"}],
        })

        def fake_run(cmd: list[str], **kwargs: object) -> mock.MagicMock:
            env = kwargs.get("env")
            if isinstance(env, dict):
                seen_env.update(env)
            proc = mock.MagicMock(returncode=1, stdout=fake_json, stderr="")
            return proc

        with mock.patch("agent_os.repo_guard_bridge.shutil.which", return_value="/usr/local/bin/repo-guard"):
            with mock.patch("agent_os.repo_guard_bridge.subprocess.run", side_effect=fake_run):
                res = repo_guard_bridge.run_repo_guard_check(self.root, include_value_stream=False)

        self.assertEqual(res["status"], "FAIL")
        self.assertIn("TRACEPARENT", seen_env)
        spans = telemetry.read_spans()
        self.assertEqual(len(spans), 1)
        rg_sp = spans[0]
        self.assertEqual(rg_sp["attributes"]["agent_os.stage"], "gate.repo_guard")
        self.assertEqual(rg_sp["status"], "error")
        self.assertEqual(rg_sp["attributes"]["agent_os.failure_category"], "contract_break")
        self.assertEqual(seen_env["TRACEPARENT"], f"00-{rg_sp['trace_id']}-{rg_sp['span_id']}-01")
        self.assertEqual(telemetry.validate_span(rg_sp), [])

    def test_verify_succeeds_fail_open_with_read_only_telemetry_dir(self) -> None:
        repo = self.root / "clean"
        repo.mkdir()
        self.store.mkdir(parents=True)
        self.store.chmod(0o500)
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                report = verify_harness.build_verification_report(repo, no_repo_guard=True)
        finally:
            self.store.chmod(0o700)
        self.assertEqual(report["overall_status"], "PASS")
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)

    def test_verify_strict_batch_and_jittest_tampering_and_subprocess_traceparent(self) -> None:
        from agent_os import verify_diff_audit

        repo = self.root / "strict-repo"
        repo.mkdir()
        fake_audit = {
            "available": True, "range": "HEAD..WORKTREE", "files_changed": 1, "code_files_changed": 1,
            "net_loc": 500, "soft_limit_exceeded": True, "hard_limit_exceeded": True,
            "hazards": [], "advisories": [],
        }
        fake_jit = {
            "passed": False, "mutants_killed": 1, "mutants_tested": 1,
            "shortcut_findings": ["tautological test"], "duration_ms": 5,
        }
        with mock.patch("agent_os.verify_harness.audit_git_diff", return_value=fake_audit):
            with mock.patch("agent_os.jittest_gate.run_jittest_gate", return_value=fake_jit):
                report = verify_harness.build_verification_report(
                    repo, no_repo_guard=True, strict_batch=True, run_jittest=True
                )
        self.assertEqual(report["overall_status"], "FAIL")
        by_stage = {s["attributes"]["agent_os.stage"]: s for s in telemetry.read_spans()}
        self.assertEqual(by_stage["gate.diff_audit"]["status"], "error")
        self.assertEqual(by_stage["gate.diff_audit"]["attributes"]["error.type"], "BatchLimitExceeded")
        self.assertEqual(by_stage["gate.mutation"]["attributes"]["agent_os.failure_category"], "tampering")
        self.assertEqual(by_stage["verify"]["attributes"]["agent_os.failure_category"], "tampering")

        # Verify verify_diff_audit.run_subprocess propagates active span TRACEPARENT via child_env
        with telemetry.span("gate.tests") as sp:
            code, out, _, _ = verify_diff_audit.run_subprocess(
                [sys.executable, "-c", "import os; print(os.environ.get('TRACEPARENT', ''))"], repo
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, sp.traceparent())


class CommandSpanWiringTests(TelemetryWiringTestBase):
    def test_compile_check_card_validate_and_claim_emit_valid_spans(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc_ok = compile_providers.main(["--check", "--root", str(PROJECT_ROOT)])
            rc_card = validate_card.main([str(PROJECT_ROOT / ".ai/templates/examples/pilot-create-account.md")])
            rc_bad = validate_card.main([str(PROJECT_ROOT / ".ai/templates/implementation-card.md")])
        self.assertEqual(rc_ok, 0)
        self.assertEqual(rc_card, 0)
        self.assertEqual(rc_bad, 1)

        spans = telemetry.read_spans()
        stages = [s["attributes"]["agent_os.stage"] for s in spans]
        self.assertIn("compile.check", stages)
        self.assertEqual(stages.count("card.validate"), 2)
        card_spans = [s for s in spans if s["attributes"]["agent_os.stage"] == "card.validate"]
        self.assertEqual(card_spans[0]["status"], "ok")
        self.assertEqual(card_spans[0]["attributes"]["agent_os.card_id"], "pilot-create-account")
        self.assertEqual(card_spans[1]["status"], "error")
        self.assertEqual(card_spans[1]["attributes"]["agent_os.failure_category"], "infra")
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])

    def test_claim_card_emits_span_and_classifies_role_boundary_and_fail_open(self) -> None:
        repo = self.root / "coord-repo"
        (repo / ".ai" / "policies").mkdir(parents=True)
        (repo / ".ai" / "policies" / "role-permissions.yaml").write_text(
            (PROJECT_ROOT / ".ai/policies/role-permissions.yaml").read_text(encoding="utf-8"), encoding="utf-8"
        )
        card = repo / "pilot-create-account.md"
        card.write_text((PROJECT_ROOT / ".ai/templates/examples/pilot-create-account.md").read_text(encoding="utf-8"), encoding="utf-8")

        with self.assertRaises(coordinator.CoordinatorError):
            coordinator.claim_card(repo, str(card), "reviewer")
        run = coordinator.claim_card(repo, str(card), "backend-developer")
        self.assertEqual(run["card_id"], "pilot-create-account")
        self.assertEqual(run_ledger.state_dir(), self.state_dir.resolve())

        claim_spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "card.claim"]
        self.assertEqual(len(claim_spans), 2)
        self.assertEqual(claim_spans[0]["status"], "error")
        self.assertEqual(claim_spans[0]["attributes"]["agent_os.failure_category"], "boundary")
        self.assertEqual(claim_spans[0]["attributes"]["agent_os.role"], "reviewer")
        self.assertEqual(claim_spans[1]["status"], "ok")
        self.assertEqual(claim_spans[1]["attributes"]["agent_os.card_id"], "pilot-create-account")
        for sp in claim_spans:
            self.assertEqual(telemetry.validate_span(sp), [])

        ro_store = self.root / "ro-telemetry"
        ro_store.mkdir(parents=True)
        ro_store.chmod(0o500)
        stderr = io.StringIO()
        try:
            with mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(ro_store)}):
                with redirect_stderr(stderr), mock.patch("sys.stdout", io.StringIO()):
                    rc = validate_card.main([str(card)])
        finally:
            ro_store.chmod(0o700)
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)


if __name__ == "__main__":
    unittest.main()
