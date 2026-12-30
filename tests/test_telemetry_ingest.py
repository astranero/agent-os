"""Behavioral tests for T1b: Antigravity `transcript_full.jsonl` ingester."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import cli, telemetry, telemetry_ingest  # noqa: E402


class TelemetryIngestTests(unittest.TestCase):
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

    def _write_fixture(self, rel: str = "687a8c86-275a-41a4-b326-0c0aa22b1e35/.system_generated/logs/transcript_full.jsonl") -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "secret prompt body", "created_at": "2026-12-29T18:40:10Z"}),
            json.dumps({
                "step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE",
                "created_at": "2026-12-29T18:40:14Z", "model": "gemini-4-neon-xhigh",
                "input_tokens": 18609, "cache_read_tokens": 0, "output_tokens": 485,
                "thinking": "private chain of thought must never leak",
            }),
            "malformed json line {{{",
            json.dumps({
                "step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE",
                "created_at": "2026-12-29T18:40:25Z", "model": "claude-sonnet-4-6",
                "input_tokens": 4000, "cache_read_tokens": 22000, "output_tokens": 900,
            }),
            json.dumps({
                "step_index": 4, "type": "PLANNER_RESPONSE", "status": "ERROR",
                "created_at": "2026-12-29T18:40:35Z", "model": "claude-sonnet-4-6",
                "error": "5-hour quota exceeded",
            }),
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_ingest_maps_planner_steps_leaves_missing_fields_null_and_is_idempotent(self) -> None:
        transcript = self._write_fixture()
        trace_id = "a" * 32
        parent_id = "b" * 16
        res = telemetry_ingest.ingest_transcript(
            transcript, trace_id=trace_id, parent_span_id=parent_id,
            run_attrs={"service": "billing", "card_id": "BILL-12", "role": "coder", "attempt": 1},
        )
        self.assertEqual(res["trace_id"], trace_id)
        self.assertEqual(res["ingested"], 3)
        self.assertEqual(res["skipped"], 0)
        self.assertTrue(res["written"])

        spans = telemetry.read_spans()
        self.assertEqual(len(spans), 3)
        first, second, third = spans
        for sp in spans:
            self.assertEqual(sp["trace_id"], trace_id)
            self.assertEqual(sp["parent_span_id"], parent_id)
            self.assertEqual(sp["attributes"]["agent_os.stage"], "chat")
            self.assertEqual(sp["attributes"]["gen_ai.operation.name"], "chat")
            self.assertEqual(sp["attributes"]["agent_os.service"], "billing")
            self.assertEqual(sp["attributes"]["agent_os.card_id"], "BILL-12")
            self.assertIsNone(sp["attributes"]["gen_ai.usage.cache_write_input_tokens"])
            self.assertIsNone(sp["attributes"]["gen_ai.response.model"])
            self.assertIsNone(sp["attributes"]["gen_ai.usage.reasoning_output_tokens"])
            self.assertNotIn("private chain of thought", json.dumps(sp))
            self.assertEqual(telemetry.validate_span(sp), [])

        self.assertEqual(first["attributes"]["gen_ai.request.model"], "gemini-4-neon-xhigh")
        self.assertEqual(first["attributes"]["gen_ai.provider.name"], "gemini")
        self.assertEqual(first["attributes"]["gen_ai.system"], "gemini")
        self.assertEqual(first["attributes"]["agent_os.model_family"], "gemini")
        self.assertEqual(first["attributes"]["gen_ai.usage.input_tokens"], 18609)
        self.assertEqual(first["attributes"]["gen_ai.usage.cache_read_input_tokens"], 0)
        self.assertEqual(first["attributes"]["gen_ai.usage.output_tokens"], 485)
        self.assertEqual(first["attributes"]["agent_os.initial_context_tokens"], 18609)
        self.assertEqual(first["attributes"]["agent_os.peak_context_tokens"], 18609)

        self.assertEqual(second["attributes"]["gen_ai.provider.name"], "anthropic")
        self.assertEqual(second["attributes"]["agent_os.model_family"], "claude")
        self.assertEqual(second["attributes"]["agent_os.initial_context_tokens"], 18609)
        self.assertEqual(second["attributes"]["agent_os.peak_context_tokens"], 26000)

        self.assertEqual(third["status"], "error")
        self.assertEqual(third["attributes"]["agent_os.failure_category"], "quota_pause")
        self.assertIsNone(third["attributes"]["gen_ai.usage.input_tokens"])

        # Re-ingesting the exact same transcript skips all 3 already-stored spans.
        res2 = telemetry_ingest.ingest_transcript(transcript, trace_id=trace_id, parent_span_id=parent_id)
        self.assertEqual(res2["ingested"], 0)
        self.assertEqual(res2["skipped"], 3)
        self.assertEqual(len(telemetry.read_spans()), 3)

    def test_cli_ingest_links_via_conversation_uuid_and_fails_open_on_read_only_store(self) -> None:
        transcript = self._write_fixture()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["telemetry", "ingest", str(transcript), "--card", "BILL-99", "--json"])
        self.assertEqual(code, 0, err.getvalue())
        data = json.loads(out.getvalue())
        self.assertEqual(data["trace_id"], "687a8c86275a41a4b3260c0aa22b1e35")
        self.assertEqual(data["ingested"], 3)

        ro_store = self.root / "ro-telemetry"
        ro_store.mkdir(parents=True)
        ro_store.chmod(0o500)
        stderr = io.StringIO()
        try:
            with mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(ro_store)}), redirect_stderr(stderr):
                res = telemetry_ingest.ingest_transcript(transcript)
        finally:
            ro_store.chmod(0o700)
        self.assertFalse(res["written"])
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)

    def test_ingest_handles_duplicate_step_index_string_tokens_missing_timestamps_and_zero_uuid(self) -> None:
        tr = self.root / "00000000-0000-0000-0000-000000000000" / "transcript_full.jsonl"
        tr.parent.mkdir(parents=True)
        lines = [
            json.dumps({
                "step_index": 1, "type": "PLANNER_RESPONSE", "model": "opus-4-6",
                "input_tokens": "1000", "cache_read_tokens": 500.0, "output_tokens": 50.0,
                "created_at": "2026-01-01T00:00:00Z", "completed_at": "2026-01-01T00:00:02Z",
            }),
            json.dumps({
                "step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-4-neon",
                "input_tokens": 2000, "output_tokens": 12.5, "created_at": "2026-01-01T00:00:00Z",
            }),
            json.dumps({
                "type": "PLANNER_RESPONSE", "model": "gemini-4-neon",
                "input_tokens": "bad", "output_tokens": 70,
            }),
        ]
        tr.write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = telemetry_ingest.ingest_transcript(tr)
        self.assertEqual(res["ingested"], 3)
        self.assertEqual(res["skipped"], 0)
        self.assertNotEqual(res["trace_id"], "0" * 32)
        spans = telemetry.read_spans()
        self.assertEqual(len(spans), 3)
        # Step 1 (string/float tokens, opus family, real duration)
        self.assertEqual(spans[0]["attributes"]["gen_ai.provider.name"], "anthropic")
        self.assertEqual(spans[0]["attributes"]["gen_ai.usage.input_tokens"], 1000)
        self.assertEqual(spans[0]["attributes"]["gen_ai.usage.cache_read_input_tokens"], 500)
        self.assertEqual(spans[0]["attributes"]["gen_ai.usage.output_tokens"], 50)
        self.assertAlmostEqual(spans[0]["duration_ms"], 2000.0, delta=1.0)
        # Step 2 (duplicate step_index preserved, fractional output_tokens rejected as None)
        self.assertEqual(spans[1]["attributes"]["gen_ai.usage.input_tokens"], 2000)
        self.assertIsNone(spans[1]["attributes"]["gen_ai.usage.output_tokens"])
        # Step 3 (missing created_at carries prior timestamp rather than jumping to now; invalid str rejected)
        self.assertEqual(spans[2]["start_ns"], spans[1]["end_ns"])
        self.assertIsNone(spans[2]["attributes"]["gen_ai.usage.input_tokens"])
        self.assertEqual(spans[2]["attributes"]["gen_ai.usage.output_tokens"], 70)
        # Re-ingest remains strictly idempotent
        res2 = telemetry_ingest.ingest_transcript(tr)
        self.assertEqual((res2["ingested"], res2["skipped"]), (0, 3))

    def test_ingest_response_model_and_claude_code_otlp_events(self) -> None:
        tr = self.root / "served-model" / "transcript_full.jsonl"
        tr.parent.mkdir(parents=True)
        tr.write_text(
            json.dumps({
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-12-30T10:00:00Z",
                "model": "claude-sonnet-4-6",
                "served_model": "claude-haiku-4-5",
                "input_tokens": 1200,
                "output_tokens": 300,
            }) + "\n",
            encoding="utf-8",
        )
        res = telemetry_ingest.ingest_transcript(tr, trace_id="c" * 32)
        self.assertEqual(res["ingested"], 1)
        sp = telemetry.read_spans()[0]
        self.assertEqual(sp["attributes"]["gen_ai.request.model"], "claude-sonnet-4-6")
        self.assertEqual(sp["attributes"]["gen_ai.response.model"], "claude-haiku-4-5")

        # Claude Code OTLP JSONL + stream-json assistant events
        claude_log = self.root / "claude-events.jsonl"
        claude_lines = [
            json.dumps({
                "resourceSpans": [{
                    "scopeSpans": [{
                        "spans": [{
                            "traceId": "d" * 32,
                            "spanId": "1" * 16,
                            "name": "claude_code.api_request",
                            "startTimeUnixNano": "1798624800000000000",
                            "endTimeUnixNano": "1798624802000000000",
                            "attributes": [
                                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-sonnet-4-6"}},
                                {"key": "gen_ai.response.model", "value": {"stringValue": "claude-sonnet-4-6-20260514"}},
                                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "8000"}},
                                {"key": "gen_ai.usage.cache_read_input_tokens", "value": {"intValue": "5000"}},
                                {"key": "gen_ai.usage.cache_creation_input_tokens", "value": {"intValue": "1000"}},
                                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "400"}},
                            ],
                        }]
                    }]
                }]
            }),
            json.dumps({
                "type": "assistant",
                "timestamp": "2026-12-30T10:01:00Z",
                "message": {
                    "id": "msg_abc123",
                    "model": "claude-opus-4-6",
                    "content": [{"type": "text", "text": "SECRET PROMPT RESPONSE MUST NOT LEAK"}],
                    "usage": {
                        "input_tokens": 1500,
                        "cache_creation_input_tokens": 500,
                        "cache_read_input_tokens": 10000,
                        "output_tokens": 250,
                    },
                },
            }),
            json.dumps({
                "resourceLogs": [{
                    "scopeLogs": [{
                        "logRecords": [{
                            "timeUnixNano": "1798624900000000000",
                            "body": {"stringValue": "claude_code.api_request"},
                            "attributes": [
                                {"key": "model", "value": {"stringValue": "claude-sonnet-4-6"}},
                                {"key": "input_tokens", "value": {"intValue": "900"}},
                                {"key": "cache_read_tokens", "value": {"intValue": "3000"}},
                                {"key": "cache_creation_tokens", "value": {"intValue": "200"}},
                                {"key": "output_tokens", "value": {"intValue": "120"}},
                                {"key": "duration_ms", "value": {"intValue": "1500"}},
                            ],
                        }]
                    }]
                }]
            }),
        ]
        claude_log.write_text("\n".join(claude_lines) + "\n", encoding="utf-8")
        c_res = telemetry_ingest.ingest_claude_otlp(
            claude_log, trace_id="e" * 32, run_attrs={"card_id": "CL-1", "service": "api"}
        )
        self.assertEqual(c_res["ingested"], 3)
        self.assertEqual(c_res["skipped"], 0)
        c_spans = [s for s in telemetry.read_spans() if s["trace_id"] == "e" * 32]
        self.assertEqual(len(c_spans), 3)
        for csp in c_spans:
            self.assertEqual(telemetry.validate_span(csp), [])
            self.assertEqual(csp["attributes"]["gen_ai.provider.name"], "anthropic")
            self.assertEqual(csp["attributes"]["agent_os.card_id"], "CL-1")
            self.assertNotIn("SECRET PROMPT RESPONSE", json.dumps(csp))
        models = [s["attributes"]["gen_ai.request.model"] for s in c_spans]
        self.assertIn("claude-sonnet-4-6", models)
        self.assertIn("claude-opus-4-6", models)
        # Re-ingesting is strictly idempotent
        c_res2 = telemetry_ingest.ingest_claude_otlp(claude_log, trace_id="e" * 32)
        self.assertEqual((c_res2["ingested"], c_res2["skipped"]), (0, 3))


if __name__ == "__main__":
    unittest.main()
