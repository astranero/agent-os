"""Behavioral tests for T1a: `hook_runtime` `execute_tool` spans and fail-open guarantees."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import hook_runtime, telemetry  # noqa: E402


class HookTelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.store = self.root / "telemetry"
        env = {"AGENT_OS_TELEMETRY_DIR": str(self.store), "AGENT_OS_TELEMETRY": "1"}
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        os.environ.pop("AGENT_OS_OTLP_ENDPOINT", None)
        os.environ.pop("AGENT_OS_ROLE", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_pre_tool_allowed_and_blocked_emit_execute_tool_spans_with_traceparent(self) -> None:
        parent = "00-" + "c" * 32 + "-" + "d" * 16 + "-01"
        os.environ["TRACEPARENT"] = parent
        ok_payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}
        bad_payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "git push --force origin main"}}}

        code_ok, out_ok, _ = hook_runtime.run_hook("pre-tool", "antigravity", ok_payload, self.repo)
        code_bad, out_bad, _ = hook_runtime.run_hook("pre-tool", "antigravity", bad_payload, self.repo)

        self.assertEqual(code_ok, 0)
        self.assertEqual(out_ok, {"decision": "allow"})
        self.assertEqual(code_bad, 0)
        self.assertIsNotNone(out_bad)
        assert out_bad is not None
        self.assertEqual(out_bad["decision"], "deny")

        spans = telemetry.read_spans()
        self.assertEqual(len(spans), 2)
        allow_sp, deny_sp = spans[0], spans[1]
        for sp in spans:
            self.assertEqual(sp["trace_id"], "c" * 32)
            self.assertEqual(sp["parent_span_id"], "d" * 16)
            self.assertEqual(sp["attributes"]["agent_os.stage"], "execute_tool")
            self.assertEqual(sp["attributes"]["gen_ai.operation.name"], "execute_tool")
            self.assertEqual(sp["attributes"]["gen_ai.tool.name"], "run_command")
            self.assertEqual(sp["attributes"]["agent_os.hook_event"], "pre-tool")
            self.assertGreaterEqual(sp["duration_ms"], 0.0)
            self.assertEqual(telemetry.validate_span(sp), [])

        self.assertEqual(allow_sp["status"], "ok")
        self.assertEqual(allow_sp["attributes"]["agent_os.tool_decision"], "allowed")
        self.assertEqual(deny_sp["status"], "error")
        self.assertEqual(deny_sp["attributes"]["agent_os.tool_decision"], "blocked")
        self.assertEqual(deny_sp["attributes"]["agent_os.failure_category"], "tool_blocked")

    def test_post_tool_emits_execute_tool_span_for_ok_and_error_tool_results(self) -> None:
        target = self.repo / "app.py"
        target.write_text("x = 1\n", encoding="utf-8")
        ok_post = {"toolCall": {"name": "write_file", "args": {"Path": str(target)}}}
        err_post = {
            "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest"}},
            "tool_response": {"exit_code": 1},
        }
        code1, _, _ = hook_runtime.run_hook("post-tool", "antigravity", ok_post, self.repo)
        code2, _, _ = hook_runtime.run_hook("post-tool", "antigravity", err_post, self.repo)
        self.assertEqual((code1, code2), (0, 0))

        spans = telemetry.read_spans()
        self.assertEqual(len(spans), 2)
        self.assertEqual(spans[0]["status"], "ok")
        self.assertEqual(spans[0]["attributes"]["agent_os.hook_event"], "post-tool")
        self.assertEqual(spans[0]["attributes"]["gen_ai.tool.name"], "write_file")
        self.assertEqual(spans[0]["attributes"]["agent_os.tool_decision"], "allowed")
        self.assertEqual(spans[1]["status"], "error")
        self.assertEqual(spans[1]["attributes"]["agent_os.tool_decision"], "error")
        self.assertEqual(spans[1]["attributes"]["agent_os.failure_category"], "infra")
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])

    def test_read_only_telemetry_dir_never_breaks_pre_or_post_tool_hooks(self) -> None:
        self.store.mkdir(parents=True)
        self.store.chmod(0o500)
        ok_payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}
        bad_payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "git push --force origin main"}}}
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                code_ok, out_ok, _ = hook_runtime.run_hook("pre-tool", "antigravity", ok_payload, self.repo)
                code_bad, out_bad, _ = hook_runtime.run_hook("pre-tool", "antigravity", bad_payload, self.repo)
                code_post, _, _ = hook_runtime.run_hook("post-tool", "antigravity", ok_payload, self.repo)
        finally:
            self.store.chmod(0o700)

        self.assertEqual(code_ok, 0)
        self.assertEqual(out_ok, {"decision": "allow"})
        self.assertEqual(code_bad, 0)
        assert out_bad is not None
        self.assertEqual(out_bad["decision"], "deny")
        self.assertEqual(code_post, 0)
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)

    def test_hook_stays_fail_open_when_role_detection_inside_span_emission_raises(self) -> None:
        payload = {"toolCall": {"name": "read_file", "args": {"Path": "README.md"}}}
        stderr = io.StringIO()
        with mock.patch("agent_os.hook_runtime.detect_active_role", side_effect=OSError("disk unavailable")):
            with redirect_stderr(stderr):
                code_pre, out_pre, _ = hook_runtime.run_hook("pre-tool", "antigravity", payload, self.repo)
                code_post, _, _ = hook_runtime.run_hook("post-tool", "antigravity", payload, self.repo)
        self.assertEqual((code_pre, code_post), (0, 0))
        self.assertEqual(out_pre, {"decision": "allow"})
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)


if __name__ == "__main__":
    unittest.main()
