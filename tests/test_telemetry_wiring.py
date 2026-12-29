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

from agent_os import repo_guard_bridge, telemetry, verify_harness  # noqa: E402


class TelemetryWiringTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = self.root / "telemetry"
        env = {"AGENT_OS_TELEMETRY_DIR": str(self.store), "AGENT_OS_TELEMETRY": "1"}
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


if __name__ == "__main__":
    unittest.main()
