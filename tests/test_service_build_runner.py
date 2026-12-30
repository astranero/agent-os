"""Behavioral tests for `agent_os.service_build_runner` (Spike S1 headless adapter + workflow emitter)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import parallel_scheduler, telemetry  # noqa: E402
from agent_os import service_build_runner as runner_mod  # noqa: E402


class ServiceBuildRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_env = dict(os.environ)
        os.environ["AGENT_OS_TELEMETRY_DIR"] = str(self.tmp / "telemetry")

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_schemas_enforce_terse_required_fields_and_roundtrip_to_disk(self) -> None:
        coder_path, verifier_path = runner_mod.write_return_schemas(self.tmp / "schemas")
        coder = json.loads(coder_path.read_text(encoding="utf-8"))
        verifier = json.loads(verifier_path.read_text(encoding="utf-8"))
        for field in ("status", "diff_stat", "tests", "receipt", "needs_human", "summary"):
            self.assertIn(field, coder["required"])
            self.assertIn(field, coder["properties"])
        self.assertEqual(coder["additionalProperties"], False)
        self.assertLessEqual(coder["properties"]["summary"]["maxLength"], 1000)

        for field in ("verdict", "issues", "tampering_checked", "summary"):
            self.assertIn(field, verifier["required"])
            self.assertIn(field, verifier["properties"])
        self.assertEqual(verifier["additionalProperties"], False)
        self.assertEqual(verifier["properties"]["verdict"]["enum"], ["PASS", "REJECT"])

    def test_build_coder_and_verifier_commands_match_s1_exact_flags(self) -> None:
        coder_schema = self.tmp / "coder.schema.json"
        verifier_schema = self.tmp / "verifier.schema.json"
        coder_log = self.tmp / "coder_attempt1.log"
        verifier_log = self.tmp / "verifier.log"

        coder_cmd = runner_mod.build_coder_command(
            "Implement BILL-1",
            model="gemini-4-neon-medium",
            schema_path=coder_schema,
            log_path=coder_log,
            options=runner_mod.CommandOptions(timeout_s=600),
        )
        self.assertEqual(coder_cmd[:4], ["agy", "--no-server", "-p", "Implement BILL-1"])
        self.assertIn("--agent", coder_cmd)
        self.assertEqual(coder_cmd[coder_cmd.index("--agent") + 1], "service-coder")
        self.assertEqual(coder_cmd[coder_cmd.index("--model") + 1], "gemini-4-neon-medium")
        self.assertEqual(coder_cmd[coder_cmd.index("--mode") + 1], "auto")
        self.assertEqual(coder_cmd[coder_cmd.index("--output-format") + 1], "stream-json")
        self.assertEqual(coder_cmd[coder_cmd.index("--json-schema") + 1], str(coder_schema))
        self.assertEqual(coder_cmd[coder_cmd.index("--print-timeout") + 1], "600s")
        self.assertEqual(coder_cmd[coder_cmd.index("--log-file") + 1], str(coder_log))
        settings_val = json.loads(coder_cmd[coder_cmd.index("--settings") + 1])
        self.assertIn("command(pytest)", settings_val["permissions"]["allow"])
        self.assertIn("command(repo-guard)", settings_val["permissions"]["allow"])
        self.assertNotIn("--dangerously-skip-permissions", coder_cmd)

        verifier_cmd = runner_mod.build_verifier_command(
            "Verify diff + logs",
            model="claude-sonnet-5-5-medium",
            schema_path=verifier_schema,
            log_path=verifier_log,
            options=runner_mod.CommandOptions(timeout_s=300),
        )
        self.assertEqual(verifier_cmd[:4], ["agy", "--no-server", "-p", "Verify diff + logs"])
        self.assertEqual(verifier_cmd[verifier_cmd.index("--agent") + 1], "service-verifier")
        self.assertEqual(verifier_cmd[verifier_cmd.index("--model") + 1], "claude-sonnet-5-5-medium")
        self.assertEqual(verifier_cmd[verifier_cmd.index("--mode") + 1], "accept-edits")
        self.assertEqual(verifier_cmd[verifier_cmd.index("--output-format") + 1], "json")
        self.assertEqual(verifier_cmd[verifier_cmd.index("--json-schema") + 1], str(verifier_schema))
        self.assertEqual(verifier_cmd[verifier_cmd.index("--print-timeout") + 1], "300s")
        self.assertEqual(verifier_cmd[verifier_cmd.index("--log-file") + 1], str(verifier_log))
        verifier_settings = json.loads(verifier_cmd[verifier_cmd.index("--settings") + 1])
        self.assertEqual(verifier_settings["permissions"]["allow"], ["read_file(*)"])

    def test_runner_env_preserves_real_home_sets_role_and_propagates_traceparent(self) -> None:
        real_home = os.environ.get("HOME", str(Path.home()))
        with telemetry.span("build.attempt", card_id="BILL-1") as sp:
            env = runner_mod.build_runner_env("service-coder")
            self.assertEqual(env["HOME"], real_home)
            self.assertEqual(env["AGENT_OS_ROLE"], "service-coder")
            self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(env["TRACEPARENT"], sp.traceparent())

    def test_headless_runner_parses_stream_json_and_ingests_transcript(self) -> None:
        conv_id = "11111111-2222-3333-4444-555555555555"
        conv_dir = self.tmp / "conversations" / conv_id
        conv_dir.mkdir(parents=True)
        transcript = conv_dir / "transcript_full.jsonl"
        transcript.write_text(
            json.dumps({
                "type": "PLANNER_RESPONSE",
                "step_index": 0,
                "created_at": "2026-12-29T10:00:00Z",
                "completed_at": "2026-12-29T10:00:02Z",
                "model": "gemini-4-neon-medium",
                "input_tokens": 4000,
                "cache_read_tokens": 12000,
                "output_tokens": 350,
            }) + "\n",
            encoding="utf-8",
        )

        captured: dict[str, Any] = {}

        def fake_subproc(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["cwd"] = cwd
            captured["env"] = env
            lines = [
                json.dumps({"type": "status", "conversation_id": conv_id}),
                json.dumps({
                    "type": "result",
                    "conversation_id": conv_id,
                    "usage": {"input_tokens": 4000, "cache_read_tokens": 12000, "output_tokens": 350},
                    "structured_output": {
                        "status": "done",
                        "diff_stat": "1 file changed",
                        "tests": ["pytest: passed"],
                        "receipt": "all green",
                        "needs_human": False,
                        "summary": "Implemented late fee endpoint.",
                    },
                }),
            ]
            return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")

        wt = self.tmp / "wt"
        wt.mkdir()
        adapter = runner_mod.AgyHeadlessRunner(
            schema_dir=self.tmp / "schemas",
            conversations_dir=self.tmp / "conversations",
            subprocess_runner=fake_subproc,
        )
        req = runner_mod.RunnerRequest(
            role="service-coder",
            agent_name="service-coder",
            model="gemini-4-neon-medium",
            model_family="gemini",
            prompt="Implement BILL-1",
            cwd=wt,
            log_path=self.tmp / "coder.log",
            timeout_s=120,
            attempt=1,
            card_id="BILL-1",
            service="billing",
        )
        with telemetry.span("invoke_agent", card_id="BILL-1", service="billing", attempt=1) as sp:
            resp = adapter.run_coder(req)
            self.assertTrue(resp.ok)
            self.assertEqual(captured["cwd"], wt)
            self.assertEqual(captured["env"]["AGENT_OS_ROLE"], "service-coder")
            self.assertEqual(captured["env"]["TRACEPARENT"], sp.traceparent())
            self.assertEqual(resp.structured_output["status"], "done")
            self.assertEqual(resp.conversation_id, conv_id)
            self.assertEqual(resp.usage["input_tokens"], 4000)
            self.assertEqual(resp.usage["cache_read_tokens"], 12000)
            self.assertEqual(resp.usage["peak_context_tokens"], 16000)
            self.assertIsNone(resp.usage["cache_write_tokens"])

        spans = telemetry.read_spans(self.tmp / "telemetry")
        chat_spans = [s for s in spans if s["attributes"].get("agent_os.stage") == "chat"]
        self.assertEqual(len(chat_spans), 1)
        self.assertEqual(chat_spans[0]["attributes"]["agent_os.card_id"], "BILL-1")
        self.assertEqual(chat_spans[0]["attributes"]["gen_ai.usage.cache_read_input_tokens"], 12000)

    def test_headless_runner_handles_verifier_json_and_timeouts(self) -> None:
        def fake_verifier(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            payload = {
                "structured_output": {
                    "verdict": "REJECT",
                    "issues": ["Missing sibling validation in refund handler."],
                    "tampering_checked": True,
                    "summary": "Found cross-file validation bug.",
                },
                "usage": {"input_tokens": 2500, "output_tokens": 200},
            }
            return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

        wt = self.tmp / "wt"
        wt.mkdir()
        adapter = runner_mod.AgyHeadlessRunner(schema_dir=self.tmp / "schemas", subprocess_runner=fake_verifier)
        req = runner_mod.RunnerRequest(
            role="service-verifier",
            agent_name="service-verifier",
            model="claude-sonnet-5-5-medium",
            model_family="claude",
            prompt="Inspect diff",
            cwd=wt,
            log_path=self.tmp / "verifier.log",
            timeout_s=60,
            attempt=1,
            card_id="BILL-1",
            service="billing",
        )
        resp = adapter.run_verifier(req)
        self.assertTrue(resp.ok)
        self.assertEqual(resp.structured_output["verdict"], "REJECT")
        self.assertTrue(resp.structured_output["tampering_checked"])

        def timeout_subproc(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, timeout_s)

        timeout_adapter = runner_mod.AgyHeadlessRunner(schema_dir=self.tmp / "schemas", subprocess_runner=timeout_subproc)
        to_resp = timeout_adapter.run_coder(req)
        self.assertFalse(to_resp.ok)
        self.assertTrue(to_resp.timed_out)
        self.assertEqual(to_resp.returncode, 124)

    def test_check_disabled_mcp_warning_flags_stdio_and_ignores_http_or_enabled(self) -> None:
        cfg_path = self.tmp / "mcp_config.json"
        cfg_path.write_text(
            json.dumps({
                "mcpServers": {
                    "higgsfield": {"command": "npx", "args": ["higgsfield-mcp"], "disabled": True},
                    "remote-ok": {"serverUrl": "https://example.invalid/mcp", "disabled": True},
                    "repo-guard": {"command": "repo-guard", "args": ["mcp"], "disabled": False},
                }
            }),
            encoding="utf-8",
        )
        warnings = runner_mod.check_disabled_mcp_warning(cfg_path)
        self.assertEqual(len(warnings), 1)
        self.assertIn("higgsfield", warnings[0])
        self.assertIn("inheritMcp: false", warnings[0])
        self.assertEqual(runner_mod.check_disabled_mcp_warning(self.tmp / "missing.json"), [])

    def test_emit_run_workflow_script_is_valid_python_with_millions_budget_and_needs_human(self) -> None:
        cards = [
            parallel_scheduler.CardSpec(card_id="ACC-1", service="accounts", touches=("services/accounts/app.py",)),
            parallel_scheduler.CardSpec(card_id="BILL-1", service="billing", depends_on=("ACC-1",), touches=("services/billing/app.py",)),
        ]
        plan = parallel_scheduler.plan_schedule(cards, max_parallel=2)
        script = runner_mod.emit_run_workflow_script(plan, max_tokens=4_000_000, max_seconds=3600, max_agents=4)
        ast.parse(script)
        self.assertIn("with_budget", script)
        self.assertIn("4000000", script)
        self.assertIn("3600", script)
        self.assertIn("needs_human", script)
        self.assertIn("service-coder", script)
        self.assertIn("service-verifier", script)
        self.assertIn("ACC-1", script)
        self.assertIn("BILL-1", script)

    def test_stream_json_unwraps_agy_165_envelopes_rejects_empty_handles_braces_and_brain_path(self) -> None:
        conv_id = "23c1c456-41db-4eed-a182-2a7bf7833ee3"
        brain_logs = self.tmp / "brain" / conv_id / ".system_generated" / "logs"
        brain_logs.mkdir(parents=True)
        (brain_logs / "transcript_full.jsonl").write_text(
            json.dumps({
                "type": "PLANNER_RESPONSE", "step_index": 0, "created_at": "2026-12-29T10:00:00Z",
                "completed_at": "2026-12-29T10:00:01Z", "model": "gemini-helium-low",
                "input_tokens": 5000, "cache_read_tokens": 10000, "output_tokens": 100,
            }) + "\n",
            encoding="utf-8",
        )

        def agy_165_stream(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            lines = [
                json.dumps({"event": "init", "conversation_id": conv_id, "init": {"model": "gemini-helium-low"}}),
                json.dumps({
                    "event": "result",
                    "result": {
                        "conversation_id": conv_id,
                        "status": "SUCCESS",
                        "usage": {"input_tokens": 5000, "cache_read_tokens": 10000, "output_tokens": 100},
                        "structured_output": {
                            "status": "done", "diff_stat": "1 file", "tests": ["ok"],
                            "receipt": "green", "needs_human": False, "summary": "stream envelope ok",
                        },
                    },
                }),
            ]
            return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")

        wt = self.tmp / "wt"
        wt.mkdir()
        adapter = runner_mod.AgyHeadlessRunner(
            schema_dir=self.tmp / "schemas",
            conversations_dir=self.tmp / "brain",
            subprocess_runner=agy_165_stream,
        )
        req = runner_mod.RunnerRequest(
            role="service-coder", agent_name="service-coder", model="gemini-4-neon-medium", model_family="gemini",
            prompt="Implement", cwd=wt, log_path=self.tmp / "c.log", card_id="BILL-9", service="billing",
            levers=("fresh_card_context", "static_first_prompt_layout"),
        )
        resp = adapter.run_coder(req)
        self.assertTrue(resp.ok)
        self.assertEqual(resp.structured_output["summary"], "stream envelope ok")
        self.assertEqual(resp.usage["response_model"], "gemini-helium-low")
        self.assertEqual(resp.usage["peak_context_tokens"], 15000)

        chat_spans = [s for s in telemetry.read_spans(self.tmp / "telemetry") if s["attributes"].get("agent_os.stage") == "chat"]
        self.assertEqual(len(chat_spans), 1)
        self.assertEqual(chat_spans[0]["attributes"]["agent_os.levers"], ["fresh_card_context", "static_first_prompt_layout"])

        # Empty structured_output is rejected; preamble with {braces} before verifier JSON still parses
        empty_adapter = runner_mod.AgyHeadlessRunner(
            schema_dir=self.tmp / "schemas",
            subprocess_runner=lambda cmd, cwd, env, t: subprocess.CompletedProcess(cmd, 0, '{"structured_output": {}}\n', ""),
        )
        self.assertFalse(empty_adapter.run_coder(req).ok)

        brace_out = '[warn] loaded cfg {mode=strict}\n{"structured_output": {"verdict": "PASS", "issues": [], "tampering_checked": true, "summary": "clean"}}'
        brace_adapter = runner_mod.AgyHeadlessRunner(
            schema_dir=self.tmp / "schemas",
            subprocess_runner=lambda cmd, cwd, env, t: subprocess.CompletedProcess(cmd, 0, brace_out, ""),
        )
        v_resp = brace_adapter.run_verifier(req)
        self.assertTrue(v_resp.ok)
        self.assertEqual(v_resp.structured_output["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
