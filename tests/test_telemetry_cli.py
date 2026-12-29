"""Behavioral tests for `agent-os telemetry` CLI (`trace` waterfall and `export`)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import cli, telemetry  # noqa: E402


class TelemetryCliTests(unittest.TestCase):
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

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_trace_waterfall_by_id_prefix_card_and_latest_highlights_first_failure(self) -> None:
        with telemetry.span("run", service="billing", card_id="BILL-12") as root:
            with telemetry.span("gate.tests", card_id="BILL-12") as g1:
                g1.fail("test_fail", error_type="AssertionError", message="2 failed")
            with telemetry.span("gate.contract_drift", card_id="BILL-12") as g2:
                g2.fail("contract_break", error_type="BreakingChange", message="removed field")
            root.fail("test_fail", error_type="CardFailed", message="gates failed")

        code, out, err = self._run_cli(["telemetry", "trace", root.trace_id[:8]])
        self.assertEqual(code, 0, err)
        self.assertIn(root.trace_id, out)
        self.assertIn("gate.tests", out)
        self.assertIn("<< FIRST FAILURE", out)
        self.assertEqual(out.count("<< FIRST FAILURE"), 1)
        first_line = next(line for line in out.splitlines() if "<< FIRST FAILURE" in line)
        self.assertIn("gate.tests", first_line)
        self.assertIn("cat=test_fail", first_line)

        code_card, out_card, _ = self._run_cli(["telemetry", "trace", "BILL-12", "--json"])
        self.assertEqual(code_card, 0)
        payload = json.loads(out_card)
        self.assertEqual(payload["trace_id"], root.trace_id)
        self.assertEqual(payload["first_failure"]["attributes"]["agent_os.stage"], "gate.tests")
        self.assertEqual(len(payload["spans"]), 3)

        code_latest, out_latest, _ = self._run_cli(["telemetry", "trace", "latest"])
        self.assertEqual(code_latest, 0)
        self.assertIn(root.trace_id, out_latest)

        code_miss, _, err_miss = self._run_cli(["telemetry", "trace", "does-not-exist"])
        self.assertEqual(code_miss, 1)
        self.assertIn("no trace found", err_miss.lower())

    def test_export_posts_spans_to_otlp_endpoint_and_reports_failure(self) -> None:
        with telemetry.span("verify", service="accounts") as sp:
            sp.set("gen_ai.usage.input_tokens", 500)
        received: list[dict[str, object]] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(n).decode("utf-8")))
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/traces"
            code, out, err = self._run_cli(["telemetry", "export", "--otlp-endpoint", url, "--trace", sp.trace_id[:8]])
            self.assertEqual(code, 0, err)
            self.assertIn("exported 1 span(s)", out.lower())
            self.assertEqual(len(received), 1)
        finally:
            server.shutdown()
            server.server_close()

        bad_code, _, bad_err = self._run_cli(["telemetry", "export", "--otlp-endpoint", "file:///tmp/nope"])
        self.assertEqual(bad_code, 1)
        self.assertIn("export failed", bad_err.lower())


if __name__ == "__main__":
    unittest.main()
