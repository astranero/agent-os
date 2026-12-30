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
        self.assertNotIn("read_file(*)", verifier_settings["permissions"]["allow"])
        self.assertTrue(any(p.startswith("read_file(") for p in verifier_settings["permissions"]["allow"]))
        self.assertIn("deny", verifier_settings["permissions"])
        self.assertTrue(any("coder" in d for d in verifier_settings["permissions"]["deny"]))
        self.assertTrue(any("holdout" in d for d in verifier_settings["permissions"]["deny"]))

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

    def test_subagent_markdown_prompts_declare_every_required_schema_key(self) -> None:
        import re

        pairs = (
            (runner_mod.CODER_RETURN_SCHEMA, "service-coder.md"),
            (runner_mod.VERIFIER_RETURN_SCHEMA, "service-verifier.md"),
        )
        roots = (
            PROJECT_ROOT / ".ai" / "subagents",
            PROJECT_ROOT / "plugins" / "agent-os" / "agents",
            PROJECT_ROOT / "src" / "agent_os" / "data" / "ai" / "subagents",
        )
        for schema, filename in pairs:
            required = set(schema["required"])
            allowed = set(schema["properties"])
            for folder in roots:
                md_path = folder / filename
                self.assertTrue(md_path.is_file(), f"missing {md_path}")
                text = md_path.read_text(encoding="utf-8")
                blocks = re.findall(r"```json\s*\n(.*?)```", text, re.DOTALL)
                self.assertTrue(blocks, f"no json block in {md_path}")
                parsed = json.loads(blocks[-1])
                self.assertTrue(required.issubset(parsed.keys()), f"{md_path} missing {required - set(parsed.keys())}")
                self.assertTrue(set(parsed.keys()).issubset(allowed), f"{md_path} extra keys {set(parsed.keys()) - allowed}")

    def test_verifier_command_scopes_read_file_and_runner_sanitizes_env_and_kills_timeout_tree(self) -> None:
        wt = self.tmp / "wt"
        (wt / "services" / "billing").mkdir(parents=True)
        gate_log = self.tmp / "logs" / "attempt1_gate_tests.log"
        coder_log = self.tmp / "logs" / "attempt1_coder.log"
        holdout_log = self.tmp / "holdout" / "test_secret.py"
        for p in (gate_log, coder_log, holdout_log):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n", encoding="utf-8")

        v_cmd = runner_mod.build_verifier_command(
            "Verify",
            model="claude-sonnet-5-5-medium",
            schema_path=self.tmp / "v.json",
            log_path=self.tmp / "v.log",
            options=runner_mod.CommandOptions(
                timeout_s=120,
                worktree=wt,
                service="billing",
                gate_log_paths=(str(gate_log), str(coder_log), str(holdout_log)),
            ),
        )
        v_settings = json.loads(v_cmd[v_cmd.index("--settings") + 1])["permissions"]
        allow_str = "\n".join(v_settings["allow"])
        self.assertNotIn("read_file(*)", v_settings["allow"])
        self.assertIn("services/billing/**", allow_str)
        self.assertIn(str(gate_log.resolve()), allow_str)
        self.assertNotIn("attempt1_coder.log", allow_str)
        self.assertNotIn("holdout", allow_str)

        # Runner env strips host secrets
        env = runner_mod.build_runner_env(
            "service-coder",
            base_env={
                "HOME": str(Path.home()),
                "PATH": os.environ.get("PATH", ""),
                "AWS_SECRET_ACCESS_KEY": "must-strip",
                "GITHUB_TOKEN": "ghp_" + ("X" * 36),
            },
        )
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("GITHUB_TOKEN", env)

        # _default_subprocess terminates child process group on timeout
        marker = self.tmp / "timeout_orphan.txt"
        child_script = self.tmp / "spawn_child.py"
        child_script.write_text(
            "import pathlib, subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, '-c', \"import pathlib, time; time.sleep(0.4); pathlib.Path({str(marker)!r}).write_text('LEAK')\"])\n"
            "time.sleep(2.0)\n",
            encoding="utf-8",
        )
        with self.assertRaises(subprocess.TimeoutExpired):
            runner_mod._default_subprocess([sys.executable, str(child_script)], wt, dict(os.environ), 0.15)
        import time
        time.sleep(0.5)
        self.assertFalse(marker.exists(), "timed-out runner leaked child process")

    def test_claude_headless_runner_flags_env_parsing_and_resolve_runner(self) -> None:
        captured: dict[str, Any] = {}

        def fake_claude(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["cwd"] = cwd
            captured["env"] = env
            payload = {
                "session_id": "claude-sess-1",
                "total_cost_usd": 0.42,
                "usage": {
                    "input_tokens": 2000,
                    "cache_read_input_tokens": 6000,
                    "cache_creation_input_tokens": 500,
                    "output_tokens": 300,
                },
                "structured_output": {
                    "status": "done",
                    "diff_stat": "1 file changed",
                    "tests": ["unittest: ok"],
                    "receipt": "passed",
                    "needs_human": False,
                    "summary": "Claude implemented card.",
                },
            }
            return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

        wt = self.tmp / "claude-wt"
        wt.mkdir()
        runner = runner_mod.ClaudeHeadlessRunner(
            max_turns=18, max_budget_usd=1.5, unsafe_no_sandbox=True, subprocess_runner=fake_claude,
        )
        req = runner_mod.RunnerRequest(
            role="service-coder", agent_name="service-coder", model="claude-sonnet-5-5-medium",
            model_family="claude", prompt="Implement card", cwd=wt, log_path=self.tmp / "claude_coder.log",
            card_id="BILL-CL1", service="billing",
        )
        resp = runner.run_coder(req)
        self.assertTrue(resp.ok)
        self.assertEqual(resp.structured_output["summary"], "Claude implemented card.")
        self.assertEqual(resp.usage["cache_read_tokens"], 6000)
        self.assertEqual(resp.usage["cache_write_tokens"], 500)
        self.assertEqual(resp.usage["cost_usd"], 0.42)
        self.assertTrue(resp.unverified_surfaces)
        cmd = captured["cmd"]
        self.assertEqual(cmd[:2], ["claude", "-p"])
        for flag in ("--bare", "--strict-mcp-config", "--output-format", "json", "--json-schema", "--max-turns", "18", "--max-budget-usd", "1.5"):
            self.assertIn(flag, cmd)
        self.assertEqual(captured["env"]["ENABLE_CLAUDEAI_MCP_SERVERS"], "false")
        self.assertEqual(captured["env"]["CLAUDE_CODE_ENABLE_TELEMETRY"], "1")
        self.assertIsInstance(runner_mod.resolve_runner("claude"), runner_mod.ClaudeHeadlessRunner)
        self.assertIsInstance(runner_mod.resolve_runner("agy"), runner_mod.AgyHeadlessRunner)

    def test_execute_sandboxed_runner_isolates_verifier_protects_configs_and_copies_scratch_log(self) -> None:
        import shutil
        from unittest import mock
        from agent_os import service_build_claude, service_build_sandbox

        state_root = self.tmp / "state"
        runs_logs = state_root / "runs" / "card1" / "logs"
        runs_logs.mkdir(parents=True)
        coder_log = runs_logs / "attempt1_coder.log"
        coder_log.write_text("SECRET_CODER_TRANSCRIPT\n", encoding="utf-8")
        gate_log = runs_logs / "attempt1_gate_tests.log"
        gate_log.write_text("Ran 5 tests OK\n", encoding="utf-8")
        verifier_log = runs_logs / "verifier" / "attempt1_verifier.log"

        wt = self.tmp / "wt"
        (wt / ".git").mkdir(parents=True)
        (wt / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (wt / "app.py").write_text("X = 1\n", encoding="utf-8")

        # 1) Inspect sandboxed_command kwargs for verifier and coder
        captured_kw: list[dict[str, Any]] = []
        real_sb = service_build_sandbox.sandboxed_command

        def spy_sb(*args: Any, **kwargs: Any):
            captured_kw.append(dict(kwargs))
            return real_sb(*args, **kwargs)

        with (
            mock.patch.dict(os.environ, {"AGENT_OS_STATE_DIR": str(state_root)}),
            mock.patch.object(service_build_sandbox, "sandboxed_command", side_effect=spy_sb),
        ):
            # Verifier: readonly_workspace=True, no log_path.parent in allow_writes, denies config writes
            v_script = (
                "import pathlib, sys\n"
                "idx = sys.argv.index('--log-file') + 1\n"
                "pathlib.Path(sys.argv[idx]).write_text('VERIFIER_SCRATCH_LOG\\n', encoding='utf-8')\n"
                f"print(open({str(gate_log)!r}).read().strip())\n"
            )
            proc_v, _ = service_build_claude.execute_sandboxed_runner_proc(
                [sys.executable, "-c", v_script, "--log-file", str(verifier_log)],
                wt, dict(os.environ), 15.0,
                label="test-verifier", service=None, log_path=verifier_log,
                is_coder=False, gate_log_paths=(str(gate_log),),
            )
            self.assertEqual(proc_v.returncode, 0, proc_v.stderr)
            self.assertEqual(proc_v.stdout.strip(), "Ran 5 tests OK")
            self.assertEqual(verifier_log.read_text(encoding="utf-8"), "VERIFIER_SCRATCH_LOG\n")

            v_kw = captured_kw[-1]
            self.assertTrue(v_kw["readonly_workspace"])
            allow_w = [Path(p).resolve() for p in v_kw["extra_allow_writes"]]
            self.assertNotIn(verifier_log.parent.resolve(), allow_w)
            self.assertNotIn(runs_logs.resolve(), allow_w)
            deny_w = {Path(p).resolve() for p in v_kw["extra_deny_writes"]}
            for rel in (
                ".claude/settings.json", ".claude/settings.local.json",
                ".gemini/config/plugins", ".gemini/config/mcp_config.json", ".agent-os/hooks",
            ):
                self.assertIn((Path.home() / rel).resolve(), deny_w)

            # Live macOS Seatbelt: verifier cannot write worktree or read coder log; coder cannot write .git
            if sys.platform == "darwin" and shutil.which("sandbox-exec"):
                p_v_wt = service_build_claude.execute_sandboxed_runner_proc(
                    [sys.executable, "-c", f"open({str(wt / 'pwn.py')!r}, 'w').write('x')"],
                    wt, dict(os.environ), 15.0,
                    label="test-verifier-w", service=None, log_path=verifier_log,
                    is_coder=False, gate_log_paths=(str(gate_log),),
                )[0]
                self.assertNotEqual(p_v_wt.returncode, 0)
                self.assertFalse((wt / "pwn.py").exists())

                p_v_coder = service_build_claude.execute_sandboxed_runner_proc(
                    [sys.executable, "-c", f"print(open({str(coder_log)!r}).read())"],
                    wt, dict(os.environ), 15.0,
                    label="test-verifier-r", service=None, log_path=verifier_log,
                    is_coder=False, gate_log_paths=(str(gate_log),),
                )[0]
                self.assertNotEqual(p_v_coder.returncode, 0)
                self.assertNotIn("SECRET_CODER_TRANSCRIPT", p_v_coder.stdout)

                coder_out_log = runs_logs / "attempt2_coder.log"
                p_c_git = service_build_claude.execute_sandboxed_runner_proc(
                    [sys.executable, "-c", f"open({str(wt / '.git' / 'config')!r}, 'a').write('pwn')"],
                    wt, dict(os.environ), 15.0,
                    label="test-coder-git", service=None, log_path=coder_out_log,
                    is_coder=True,
                )[0]
                self.assertNotEqual(p_c_git.returncode, 0)
                self.assertEqual((wt / ".git" / "config").read_text(encoding="utf-8"), "[core]\n")
                self.assertIn((wt / ".git").resolve(), {Path(p).resolve() for p in captured_kw[-1]["extra_deny_writes"]})
                self.assertNotIn(runs_logs.resolve(), [Path(p).resolve() for p in captured_kw[-1]["extra_allow_writes"]])


if __name__ == "__main__":
    unittest.main()
