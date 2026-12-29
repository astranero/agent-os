"""T0a: stdlib OTLP-JSON span core (`agent_os.telemetry`).

Importing this module points `AGENT_OS_TELEMETRY_DIR` at a throwaway directory (unless already
set) so a full `unittest discover` run never appends test spans to the real
`~/.local/state/agent-os/telemetry/` store (discovery imports every module before running).
"""

from __future__ import annotations

import atexit
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

if not os.environ.get("AGENT_OS_TELEMETRY_DIR"):
    _SUITE_DIR = tempfile.mkdtemp(prefix="aos-telemetry-suite-")
    os.environ["AGENT_OS_TELEMETRY_DIR"] = _SUITE_DIR
    atexit.register(shutil.rmtree, _SUITE_DIR, True)

from agent_os import telemetry  # noqa: E402


class TelemetryTestCase(unittest.TestCase):
    """Isolate every test in its own telemetry dir with no inherited TRACEPARENT."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Path(self._tmp.name) / "telemetry"
        env = {"AGENT_OS_TELEMETRY_DIR": str(self.store), "AGENT_OS_TELEMETRY": "1"}
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        os.environ.pop("AGENT_OS_OTLP_ENDPOINT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()


class SpanCoreTests(TelemetryTestCase):
    def test_nested_spans_share_trace_have_fixed_schema_and_otlp_lines(self) -> None:
        with telemetry.span("run", role="coder") as root:
            with telemetry.span("gate.tests", card_id="BILL-12", attempt=1) as child:
                child.set("gen_ai.usage.input_tokens", 1200)
        lines = [json.loads(line) for f in self.store.glob("spans-*.jsonl") for line in f.read_text().splitlines()]
        self.assertEqual(len(lines), 2)
        otlp_span = lines[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(otlp_span["name"], "gate.tests")
        self.assertEqual(len(otlp_span["traceId"]), 32)
        spans = {s["attributes"]["agent_os.stage"]: s for s in telemetry.read_spans()}
        self.assertEqual(set(spans), {"run", "gate.tests"})
        gate = spans["gate.tests"]
        self.assertEqual(gate["trace_id"], root.trace_id)
        self.assertEqual(gate["parent_span_id"], root.span_id)
        self.assertEqual(gate["status"], "ok")
        self.assertEqual(gate["attributes"]["agent_os.card_id"], "BILL-12")
        self.assertEqual(gate["attributes"]["agent_os.attempt"], 1)
        self.assertEqual(gate["attributes"]["gen_ai.usage.input_tokens"], 1200)
        self.assertEqual(gate["attributes"]["gen_ai.usage.prompt_tokens"], 1200)
        for key in telemetry.SCHEMA_KEYS:
            self.assertIn(key, gate["attributes"])
        self.assertIn("agent_os.levers", gate["attributes"])
        self.assertIn("gen_ai.usage.non_cached_input_tokens", gate["attributes"])
        self.assertIn("gen_ai.usage.reasoning_output_tokens", gate["attributes"])
        self.assertIsNone(gate["attributes"]["agent_os.peak_context_tokens"])
        self.assertIsNone(gate["attributes"]["gen_ai.usage.reasoning_output_tokens"])
        self.assertEqual(telemetry.validate_span(gate), [])
        self.assertGreaterEqual(gate["duration_ms"], 0)
        self.assertEqual(child.span_id, gate["span_id"])

    def test_failure_categories_errors_and_semconv_aliases(self) -> None:
        self.assertEqual(
            telemetry.FAILURE_CATEGORIES,
            ("test_fail", "tampering", "fit_red", "contract_break", "boundary", "mutation_survived",
             "holdout_fail", "verifier_reject", "tool_blocked", "timeout", "quota_pause", "infra"),
        )
        with telemetry.span("gate.contract_drift") as sp:
            sp.set("gen_ai.system", "gemini")
            sp.fail("contract_break", error_type="BreakingChange", message="removed field")
        with self.assertRaises(RuntimeError):
            with telemetry.span("verify"):
                raise RuntimeError("boom")
        with self.assertRaises(TimeoutError):
            with telemetry.span("gate.mutation"):
                raise TimeoutError
        with self.assertRaises(SystemExit):
            with telemetry.span("compile.check"):
                raise SystemExit(0)
        with telemetry.span("gate.holdout") as bad:
            bad.fail("not-a-category")
        spans = {s["attributes"]["agent_os.stage"]: s for s in telemetry.read_spans()}
        drift = spans["gate.contract_drift"]
        self.assertEqual(drift["status"], "error")
        self.assertEqual(drift["attributes"]["agent_os.failure_category"], "contract_break")
        self.assertEqual(drift["attributes"]["error.type"], "BreakingChange")
        self.assertEqual(drift["attributes"]["gen_ai.provider.name"], "gemini")
        self.assertEqual(drift["attributes"]["gen_ai.system"], "gemini")
        self.assertEqual(spans["verify"]["attributes"]["agent_os.failure_category"], "infra")
        self.assertEqual(spans["verify"]["attributes"]["error.type"], "RuntimeError")
        self.assertEqual(spans["gate.mutation"]["attributes"]["agent_os.failure_category"], "timeout")
        self.assertEqual(spans["compile.check"]["status"], "ok")
        self.assertEqual(spans["gate.holdout"]["attributes"]["agent_os.failure_category"], "infra")
        self.assertEqual(telemetry.validate_span(drift), [])
        broken = dict(drift, attributes={k: v for k, v in drift["attributes"].items() if k != "agent_os.stage"})
        self.assertTrue(telemetry.validate_span(broken))

    def test_decorator_form_emits_one_span_per_call(self) -> None:
        @telemetry.span("card.validate")
        def validate(value: int) -> int:
            return value * 2

        self.assertEqual(validate(2), 4)
        self.assertEqual(validate(3), 6)
        stages = [s["attributes"]["agent_os.stage"] for s in telemetry.read_spans()]
        self.assertEqual(stages, ["card.validate", "card.validate"])


class PropagationTests(TelemetryTestCase):
    def test_inherited_traceparent_joins_trace_and_child_processes_see_current_span(self) -> None:
        parent = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
        os.environ["TRACEPARENT"] = parent
        script = "import os; print(os.environ.get('TRACEPARENT', ''))"
        with telemetry.span("repo_guard.check") as sp:
            child_seen = subprocess.run(
                [sys.executable, "-c", script], capture_output=True, text=True, check=True
            ).stdout.strip()
            explicit = telemetry.child_env({"PATH": "/bin"})
        self.assertEqual(sp.trace_id, "a" * 32)
        self.assertEqual(sp.parent_span_id, "b" * 16)
        self.assertEqual(child_seen, f"00-{'a' * 32}-{sp.span_id}-01")
        self.assertEqual(explicit, {"PATH": "/bin", "TRACEPARENT": child_seen})
        self.assertEqual(os.environ["TRACEPARENT"], parent)

    def test_malformed_traceparent_starts_a_new_trace(self) -> None:
        os.environ["TRACEPARENT"] = "00-" + "0" * 32 + "-" + "0" * 16 + "-01"
        with telemetry.span("verify") as sp:
            pass
        self.assertNotEqual(sp.trace_id, "0" * 32)
        self.assertEqual(sp.parent_span_id, "")
        self.assertIsNone(telemetry.parse_traceparent("garbage"))


class FailOpenTests(TelemetryTestCase):
    def test_read_only_store_never_raises_and_warns_once(self) -> None:
        self.store.mkdir(parents=True)
        self.store.chmod(0o500)
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                with telemetry.span("verify") as sp:
                    sp.set("agent_os.service", "billing")
                with telemetry.span("verify"):
                    pass
            self.assertEqual(list(self.store.iterdir()), [])
        finally:
            self.store.chmod(0o700)
        self.assertEqual(stderr.getvalue().count("agent-os telemetry"), 1)

    def test_disabled_telemetry_writes_nothing(self) -> None:
        with mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY": "0"}):
            with telemetry.span("verify"):
                pass
        self.assertFalse(self.store.exists())

    def test_malformed_jsonl_lines_are_skipped_by_read_spans(self) -> None:
        self.store.mkdir(parents=True)
        path = self.store / "spans-20260101.jsonl"
        path.write_text(
            "not-json\n"
            "{\"resourceSpans\": null}\n"
            "{\"resourceSpans\": [{\"scopeSpans\": [{\"spans\": [{\"traceId\": \"x\", \"startTimeUnixNano\": \"bad\", \"attributes\": [\"bad\"]}]}]}]}\n",
            encoding="utf-8",
        )
        with telemetry.span("verify"):
            pass
        spans = telemetry.read_spans()
        self.assertGreaterEqual(len(spans), 1)
        self.assertIn("verify", [s["attributes"]["agent_os.stage"] for s in spans])


class OtlpHttpExportTests(TelemetryTestCase):
    def test_live_and_explicit_otlp_http_export_posts_valid_json(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        received: list[dict[str, object]] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8")
                received.append({"path": self.path, "payload": json.loads(body)})
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{port}/v1/traces"
            with mock.patch.dict(os.environ, {"AGENT_OS_OTLP_ENDPOINT": endpoint}):
                with telemetry.span("verify", service="billing"):
                    pass
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["path"], "/v1/traces")
            raw_spans = telemetry.read_raw_otlp_spans()
            self.assertEqual(len(raw_spans), 1)
            self.assertTrue(telemetry.export_otlp_http(raw_spans, endpoint))
            self.assertEqual(len(received), 2)
        finally:
            server.shutdown()
            server.server_close()

    def test_otlp_http_export_rejects_non_http_and_fails_open_on_unreachable(self) -> None:
        sp = telemetry.Span("verify", "verify", None).set_timing(100, 200, span_id="1" * 16)
        self.assertEqual(sp.span_id, "1" * 16)
        self.assertEqual(sp.end_ns - sp.start_ns, 100)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertFalse(telemetry.export_otlp_http([sp.to_otlp()], "file:///etc/passwd"))
            telemetry.reset_warning_state()
            with mock.patch.dict(os.environ, {"AGENT_OS_OTLP_ENDPOINT": "http://127.0.0.1:1/v1/traces"}):
                with telemetry.span("verify"):
                    pass
        self.assertEqual(len(telemetry.read_spans()), 1)
        self.assertIn("agent-os telemetry", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
