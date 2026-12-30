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
            self.assertEqual(os.environ["TRACEPARENT"], parent)
            child_seen = subprocess.run(
                [sys.executable, "-c", script],
                env=telemetry.child_env(),
                capture_output=True,
                text=True,
                check=True,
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

    def test_concurrent_threads_do_not_cross_parent_or_leak_traceparent(self) -> None:
        import threading

        e_t1_in, e_t2_in, e_t1_out = threading.Event(), threading.Event(), threading.Event()
        seen: dict[str, tuple[str, str, str, str]] = {}

        def worker1() -> None:
            with telemetry.span("worker1") as sp:
                seen["t1"] = (sp.trace_id, sp.span_id, sp.parent_span_id, telemetry.child_env()["TRACEPARENT"])
                e_t1_in.set()
                e_t2_in.wait(timeout=3)
            e_t1_out.set()

        def worker2() -> None:
            e_t1_in.wait(timeout=3)
            with telemetry.span("worker2") as sp:
                seen["t2"] = (sp.trace_id, sp.span_id, sp.parent_span_id, telemetry.child_env()["TRACEPARENT"])
                e_t2_in.set()
                e_t1_out.wait(timeout=3)

        t1, t2 = threading.Thread(target=worker1), threading.Thread(target=worker2)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertEqual(seen["t1"][2], "")
        self.assertEqual(seen["t2"][2], "")
        self.assertNotEqual(seen["t1"][0], seen["t2"][0])
        self.assertEqual(seen["t1"][3], f"00-{seen['t1'][0]}-{seen['t1'][1]}-01")
        self.assertEqual(seen["t2"][3], f"00-{seen['t2'][0]}-{seen['t2'][1]}-01")
        self.assertNotIn("TRACEPARENT", os.environ)

    def test_concurrent_threads_preserve_external_traceparent_on_exit(self) -> None:
        import threading

        external = "00-" + "e" * 32 + "-" + "f" * 16 + "-01"
        os.environ["TRACEPARENT"] = external
        barrier = threading.Barrier(2)
        parents: list[tuple[str, str]] = []

        def worker(name: str) -> None:
            with telemetry.span(name) as sp:
                barrier.wait(timeout=3)
                parents.append((sp.trace_id, sp.parent_span_id))

        threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(2)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5)
        self.assertEqual(parents, [("e" * 32, "f" * 16), ("e" * 32, "f" * 16)])
        self.assertEqual(os.environ.get("TRACEPARENT"), external)

    def test_four_parallel_threads_produce_disjoint_traces_without_env_mutation(self) -> None:
        import threading

        barrier = threading.Barrier(4)
        results: dict[int, tuple[str, str, str, str, str, str | None]] = {}
        lock = threading.Lock()

        def worker(idx: int) -> None:
            with telemetry.span(f"root-{idx}") as root:
                barrier.wait(timeout=5)
                env_during_root = os.environ.get("TRACEPARENT")
                with telemetry.span(f"child-{idx}") as child:
                    barrier.wait(timeout=5)
                    child_tp = telemetry.child_env()["TRACEPARENT"]
                with lock:
                    results[idx] = (
                        root.trace_id,
                        root.parent_span_id,
                        child.trace_id,
                        child.parent_span_id,
                        child_tp,
                        env_during_root,
                    )

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5)

        self.assertEqual(len(results), 4)
        trace_ids = {row[0] for row in results.values()}
        self.assertEqual(len(trace_ids), 4)
        for idx, (r_tid, r_pid, c_tid, c_pid, child_tp, env_during) in results.items():
            self.assertEqual(r_pid, "", f"thread {idx} root must have no parent")
            self.assertEqual(c_tid, r_tid, f"thread {idx} child must inherit own root trace")
            self.assertTrue(c_pid, f"thread {idx} child must point to own root span")
            self.assertTrue(child_tp.startswith(f"00-{r_tid}-"), f"thread {idx} child_env mismatch")
            self.assertIsNone(env_during, "os.environ['TRACEPARENT'] must never be mutated")
        self.assertNotIn("TRACEPARENT", os.environ)

    def test_to_otlp_omits_null_and_nan_attributes_while_reader_preserves_schema_defaults(self) -> None:
        with telemetry.span("verify", service="billing") as sp:
            sp.set("agent_os.score", float("nan"))
            sp.set("agent_os.empty", None)
        raw_spans = telemetry.read_raw_otlp_spans()
        self.assertEqual(len(raw_spans), 1)
        otlp_attrs = raw_spans[0]["attributes"]
        self.assertTrue(otlp_attrs)
        for item in otlp_attrs:
            self.assertTrue(item["value"], f"empty AnyValue emitted for key {item['key']!r}")
        raw_keys = {item["key"] for item in otlp_attrs}
        self.assertNotIn("agent_os.score", raw_keys)
        self.assertNotIn("agent_os.empty", raw_keys)
        self.assertNotIn("agent_os.peak_context_tokens", raw_keys)
        flat = telemetry.read_spans()[0]
        for key in telemetry.SCHEMA_KEYS:
            self.assertIn(key, flat["attributes"])
        self.assertIsNone(flat["attributes"]["agent_os.peak_context_tokens"])
        self.assertEqual(telemetry.validate_span(flat), [])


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
        corrupt_anyvalue = json.dumps({
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "a" * 32, "spanId": "b" * 16, "name": "corrupt",
                        "attributes": [
                            {"key": "bad_int", "value": {"intValue": "not-an-int"}},
                            {"key": "bad_arr", "value": {"arrayValue": None}},
                            {"key": "gen_ai.system", "value": {"stringValue": "anthropic"}},
                            {"key": "gen_ai.usage.prompt_tokens", "value": {"intValue": "420"}},
                            {"key": "gen_ai.usage.cache_creation_input_tokens", "value": {"intValue": "75"}},
                        ],
                    }]
                }]
            }]
        })
        path.write_text(
            "not-json\n"
            "{\"resourceSpans\": null}\n"
            "{\"resourceSpans\": 123}\n"
            "{\"resourceSpans\": [{\"scopeSpans\": \"bad\"}]}\n"
            "{\"resourceSpans\": [{\"scopeSpans\": [{\"spans\": \"bad\"}]}]}\n"
            + corrupt_anyvalue + "\n",
            encoding="utf-8",
        )
        with telemetry.span("verify") as sp:
            sp.set("agent_os.score", float("nan"))
        spans = telemetry.read_spans()
        by_name = {s["name"]: s for s in spans}
        self.assertIn("verify", by_name)
        self.assertIn("corrupt", by_name)
        self.assertIsNone(by_name["corrupt"]["attributes"]["bad_int"])
        self.assertIsNone(by_name["corrupt"]["attributes"]["bad_arr"])
        self.assertEqual(by_name["corrupt"]["attributes"]["gen_ai.provider.name"], "anthropic")
        self.assertEqual(by_name["corrupt"]["attributes"]["gen_ai.usage.input_tokens"], 420)
        self.assertEqual(by_name["corrupt"]["attributes"]["gen_ai.usage.cache_write_input_tokens"], 75)
        self.assertIsNone(by_name["verify"]["attributes"].get("agent_os.score"))
        for file_path in self.store.glob("spans-*.jsonl"):
            self.assertNotIn("NaN", file_path.read_text(encoding="utf-8"))

    def test_multiprocess_large_batch_writes_do_not_interleave(self) -> None:
        worker_code = (
            "import os, sys; "
            "from agent_os import telemetry; "
            "wid = sys.argv[1]; "
            "batch = [telemetry.Span('chat', f'chat-{wid}-{i}', None).update({'agent_os.service': 's'*200}).to_otlp() for i in range(15)]; "
            "assert telemetry.write_otlp_spans(batch, file_date='20261229')"
        )
        env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        procs = [subprocess.Popen([sys.executable, "-c", worker_code, str(i)], env=env) for i in range(4)]
        for proc in procs:
            self.assertEqual(proc.wait(timeout=15), 0)
        raw_lines = (self.store / "spans-20261229.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(raw_lines), 4)
        for line in raw_lines:
            self.assertGreater(len(line), 8192)
            self.assertIn("resourceSpans", json.loads(line))
        self.assertEqual(len(telemetry.read_spans()), 60)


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
        import ssl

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
            telemetry.reset_warning_state()
            with mock.patch("agent_os.telemetry.http.client.HTTPSConnection") as https_cls:
                https_cls.return_value.getresponse.return_value = mock.MagicMock(status=200, read=lambda: b"")
                self.assertTrue(telemetry.export_otlp_http([sp.to_otlp()], "https://otel.local:4318/v1/traces"))
                https_cls.return_value.getresponse.return_value = mock.MagicMock(status=503, read=lambda: b"err")
                self.assertFalse(telemetry.export_otlp_http([sp.to_otlp()], "https://otel.local:4318/v1/traces"))
                https_cls.return_value.request.side_effect = ssl.SSLError("cert verify failed")
                self.assertFalse(telemetry.export_otlp_http([sp.to_otlp()], "https://otel.local:4318/v1/traces"))
        self.assertEqual(len(telemetry.read_spans()), 1)
        self.assertIn("agent-os telemetry", stderr.getvalue())

    def test_parse_iso_ns_handles_valid_and_invalid_inputs(self) -> None:
        expected_ns = 1_798_606_800_000_000_000  # 2026-12-30T05:00:00Z
        self.assertEqual(telemetry.parse_iso_ns("2026-12-30T05:00:00Z"), expected_ns)
        self.assertEqual(telemetry.parse_iso_ns("2026-12-30T05:00:00+00:00"), expected_ns)
        self.assertEqual(telemetry.parse_iso_ns("2026-12-30T07:00:00+02:00"), expected_ns)
        self.assertEqual(telemetry.parse_iso_ns("  2026-12-30T05:00:00  "), expected_ns)
        for bad in (None, "", "   ", 12345, "not-a-timestamp", "2026-13-45T99:00:00Z"):
            self.assertIsNone(telemetry.parse_iso_ns(bad))

    def test_otlp_headers_parsed_sent_and_redacted_in_errors(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        seen_headers: list[dict[str, str]] = []
        secret_tok = "Bearer secret_mlflow_token_xyz123456"

        class HeaderHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        parsed_hdrs = telemetry.parse_otlp_headers(
            f"x-mlflow-experiment-id=7, Authorization={secret_tok}, bad\r\nkey=x, noequals"
        )
        self.assertEqual(parsed_hdrs, {"x-mlflow-experiment-id": "7", "Authorization": secret_tok})

        server = ThreadingHTTPServer(("127.0.0.1", 0), HeaderHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            endpoint = f"http://127.0.0.1:{port}/v1/traces"
            env = {
                "AGENT_OS_OTLP_ENDPOINT": endpoint,
                "AGENT_OS_OTLP_HEADERS": f"x-mlflow-experiment-id=7,Authorization={secret_tok}",
            }
            with mock.patch.dict(os.environ, env):
                with telemetry.span("verify", service="billing"):
                    pass
            self.assertEqual(len(seen_headers), 1)
            self.assertEqual(seen_headers[0].get("x-mlflow-experiment-id"), "7")
            self.assertEqual(seen_headers[0].get("authorization"), secret_tok)
        finally:
            server.shutdown()
            server.server_close()

        stderr = io.StringIO()
        telemetry.reset_warning_state()
        sp = telemetry.Span("verify", "verify", None).to_otlp()
        with mock.patch.dict(os.environ, {"AGENT_OS_OTLP_HEADERS": f"Authorization={secret_tok}"}):
            with mock.patch("agent_os.telemetry.http.client.HTTPSConnection") as https_cls:
                https_cls.return_value.request.side_effect = OSError(f"upstream rejected {secret_tok}")
                with redirect_stderr(stderr):
                    self.assertFalse(telemetry.export_otlp_http([sp], "https://otel.local:4318/v1/traces"))
        self.assertIn("[REDACTED]", stderr.getvalue())
        self.assertNotIn("secret_mlflow_token_xyz123456", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
