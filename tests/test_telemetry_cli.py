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

    def _seed_where_spans(self) -> None:
        now_ns = telemetry.time.time_ns()
        old_ns = now_ns - 15 * 86400 * 1_000_000_000  # 15 days ago (outside default 7d)
        raw: list[dict[str, object]] = []

        def add(
            trace_id: str, span_id: str, parent_id: str, stage: str, *,
            start_ns: int = now_ns, dur_ms: float = 10.0, fail_cat: str | None = None,
            attrs: dict[str, object] | None = None,
        ) -> None:
            sp = telemetry.Span(stage, stage, (trace_id, parent_id)).set_timing(
                start_ns, start_ns + int(dur_ms * 1_000_000), span_id=span_id
            )
            sp.update(attrs or {})
            if fail_cat:
                sp.fail(fail_cat, error_type="SeededError", message=fail_cat)
            raw.append(sp.to_otlp())

        # Trace 1: parent verify + leaf gate.contract_drift error (parent must NOT double-count)
        add("1" * 32, "a" * 16, "", "verify", dur_ms=120.0, fail_cat="contract_break", attrs={"agent_os.service": "billing", "agent_os.levers": ["strict"]})
        add("1" * 32, "b" * 16, "a" * 16, "gate.contract_drift", dur_ms=80.0, fail_cat="contract_break", attrs={"agent_os.service": "billing", "agent_os.levers": ["strict"], "agent_os.lock_wait_ms": 25})
        # Trace 2: another contract_break in billing + parent invoke_agent (must NOT double-count child chat tokens)
        add("2" * 32, "c" * 16, "", "gate.contract_drift", dur_ms=60.0, fail_cat="contract_break", attrs={"agent_os.service": "billing", "agent_os.levers": ["strict"], "gen_ai.usage.input_tokens": 99999})
        add("2" * 32, "d" * 16, "c" * 16, "chat", dur_ms=40.0, attrs={"gen_ai.operation.name": "chat", "gen_ai.request.model": "gemini-4-neon", "gen_ai.usage.input_tokens": 5000, "gen_ai.usage.cache_read_input_tokens": 12000, "gen_ai.usage.output_tokens": 400, "agent_os.levers": ["strict"]})
        # Trace 3: test_fail in accounts under different lever
        add("3" * 32, "e" * 16, "", "gate.tests", dur_ms=200.0, fail_cat="test_fail", attrs={"agent_os.service": "accounts", "agent_os.levers": ["exp_a"], "agent_os.quota_wait_ms": 50})
        # Trace 4: passing gate.tests in accounts
        add("4" * 32, "f" * 16, "", "gate.tests", dur_ms=50.0, attrs={"agent_os.service": "accounts", "agent_os.levers": ["exp_a"]})
        # Trace 5: old failure (15d ago) — excluded by --since 7d, included by --since 30d
        add("5" * 32, "9" * 16, "", "gate.holdout", start_ns=old_ns, dur_ms=30.0, fail_cat="holdout_fail", attrs={"agent_os.service": "legacy"})
        telemetry.write_otlp_spans(raw)

    def test_where_funnel_groups_by_stage_category_service_lever_and_since(self) -> None:
        self._seed_where_spans()
        code, out, err = self._run_cli(["telemetry", "where", "--since", "7d", "--by", "stage", "--json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["total_failures"], 3)  # parent verify excluded; 15d old excluded
        self.assertEqual(data["funnel"][0]["key"], "gate.contract_drift")
        self.assertEqual(data["funnel"][0]["failures"], 2)
        self.assertEqual(data["funnel"][1]["key"], "gate.tests")
        self.assertEqual(data["funnel"][1]["failures"], 1)
        self.assertEqual(data["waits_ms"]["lock_wait_ms"], 25)
        self.assertEqual(data["waits_ms"]["quota_wait_ms"], 50)
        self.assertEqual(data["tokens"]["total_input_tokens"], 5000)
        self.assertEqual(data["tokens"]["total_cache_read_tokens"], 12000)

        code_cat, out_cat, _ = self._run_cli(["telemetry", "where", "--since", "7d", "--by", "category", "--json"])
        self.assertEqual(code_cat, 0)
        self.assertEqual(json.loads(out_cat)["funnel"][0]["key"], "contract_break")

        code_svc, out_svc, _ = self._run_cli(["telemetry", "where", "--since", "7d", "--by", "service", "--json"])
        self.assertEqual(code_svc, 0)
        self.assertEqual(json.loads(out_svc)["funnel"][0]["key"], "billing")

        code_lev, out_lev, _ = self._run_cli(["telemetry", "where", "--since", "7d", "--by", "lever", "--json"])
        self.assertEqual(code_lev, 0)
        levers = {row["key"]: row for row in json.loads(out_lev)["funnel"]}
        self.assertIn("strict", levers)
        self.assertIn("exp_a", levers)
        self.assertEqual(levers["strict"]["failures"], 2)
        self.assertEqual(levers["exp_a"]["failures"], 1)

        code_30d, out_30d, _ = self._run_cli(["telemetry", "where", "--since", "30d", "--by", "stage", "--json"])
        self.assertEqual(code_30d, 0)
        self.assertEqual(json.loads(out_30d)["total_failures"], 4)

        code_txt, out_txt, _ = self._run_cli(["telemetry", "where", "--since", "7d"])
        self.assertEqual(code_txt, 0)
        self.assertIn("gate.contract_drift", out_txt)
        self.assertIn("contract_break", out_txt)
        self.assertIn("Slowest stages:", out_txt)
        self.assertIn("gemini-4-neon", out_txt)

        bad_code, _, bad_err = self._run_cli(["telemetry", "where", "--since", "notaduration"])
        self.assertEqual(bad_code, 2)
        self.assertIn("invalid --since", bad_err.lower())

        bad_top, _, bad_top_err = self._run_cli(["telemetry", "where", "--top", "0"])
        self.assertEqual(bad_top, 2)
        self.assertIn("invalid --top", bad_top_err.lower())

    def test_where_handles_empty_store_and_all_ok_spans_cleanly(self) -> None:
        code, out, err = self._run_cli(["telemetry", "where"])
        self.assertEqual(code, 0, err)
        self.assertIn("0 span", out.lower())
        with telemetry.span("verify"):
            pass
        code2, out2, err2 = self._run_cli(["telemetry", "where", "--since", "all"])
        self.assertEqual(code2, 0, err2)
        self.assertIn("0 failures", out2.lower())
        code_zero, out_zero, _ = self._run_cli(["telemetry", "where", "--since", "0s"])
        self.assertEqual(code_zero, 0)
        self.assertIn("0 span", out_zero.lower())

    def test_multilevel_ancestors_inheritance_zero_failure_levers_midnight_and_coercion(self) -> None:
        now = telemetry.time.time_ns()
        # Trace 1 spans across two daily JSONL files (midnight rollover) with 3-level nesting:
        # run (service=billing, levers=[strict], error, tokens=5000) -> attempt (ok) -> gate.tests (error) + chat (tokens=5000)
        t1 = "a" * 32
        s_run = telemetry.Span("run", "run", (t1, "")).set_timing(now - 500, now - 100, span_id="1" * 16)
        s_run.update({"agent_os.service": "billing", "agent_os.levers": ["strict"], "gen_ai.usage.input_tokens": 5000, "agent_os.lock_wait_ms": "12.5"})
        s_run.fail("test_fail", error_type="RunFailed")
        s_att = telemetry.Span("attempt", "attempt", (t1, "1" * 16)).set_timing(now - 450, now - 150, span_id="2" * 16)
        s_gate = telemetry.Span("gate.tests", "gate.tests", (t1, "2" * 16)).set_timing(now - 400, now - 100, span_id="3" * 16)
        s_gate.fail("test_fail", error_type="AssertionError")
        s_chat = telemetry.Span("chat", "chat", (t1, "2" * 16)).set_timing(now - 350, now - 200, span_id="4" * 16)
        s_chat.update({"gen_ai.operation.name": "chat", "gen_ai.request.model": "gemini-4-neon", "gen_ai.usage.input_tokens": 5000, "gen_ai.usage.output_tokens": 300})
        telemetry.write_otlp_spans([s_run.to_otlp(), s_att.to_otlp()], file_date="20261228")
        telemetry.write_otlp_spans([s_gate.to_otlp(), s_chat.to_otlp()], file_date="20261229")

        # Trace 2: passing run with 0 failures under lever "baseline" + card_id matching prefix of t1 ("aaaa")
        t2 = "b" * 32
        s_ok = telemetry.Span("gate.tests", "gate.tests", (t2, "")).set_timing(now - 50, now, span_id="5" * 16)
        s_ok.update({"agent_os.service": "accounts", "agent_os.card_id": "aaaa", "agent_os.levers": ["baseline"]})
        telemetry.write_otlp_spans([s_ok.to_otlp()], file_date="20261229")

        # Trace across midnight renders completely and picks deepest leaf failure even with equal end_ns
        code_tr, out_tr, err_tr = self._run_cli(["telemetry", "trace", t1, "--json"])
        self.assertEqual(code_tr, 0, err_tr)
        tr_data = json.loads(out_tr)
        self.assertEqual(len(tr_data["spans"]), 4)
        self.assertEqual(tr_data["first_failure"]["name"], "gate.tests")
        code_tr_txt, out_tr_txt, _ = self._run_cli(["telemetry", "trace", t1])
        self.assertEqual(code_tr_txt, 0)
        self.assertIn("wait=12ms", out_tr_txt)

        # Exact card_id ("aaaa") beats coincidental trace_id prefix of t1
        code_cid, out_cid, _ = self._run_cli(["telemetry", "trace", "aaaa", "--json"])
        self.assertEqual(code_cid, 0)
        self.assertEqual(json.loads(out_cid)["trace_id"], t2)

        # Multi-level ancestor errors & tokens are NOT double-counted; service & levers inherit from ancestor
        code_svc, out_svc, _ = self._run_cli(["telemetry", "where", "--since", "all", "--by", "service", "--json"])
        self.assertEqual(code_svc, 0)
        svc_data = json.loads(out_svc)
        self.assertEqual(svc_data["total_failures"], 1)
        self.assertEqual(svc_data["funnel"][0]["key"], "billing")
        self.assertEqual(svc_data["tokens"]["leaf_calls"], 1)
        self.assertEqual(svc_data["tokens"]["total_input_tokens"], 5000)
        self.assertEqual(svc_data["waits_ms"]["lock_wait_ms"], 12)

        # --by lever retains 0-failure levers with pass_rate_pct=100.0 and attributes leaf tokens per lever
        code_lev, out_lev, _ = self._run_cli(["telemetry", "where", "--since", "all", "--by", "lever", "--json"])
        self.assertEqual(code_lev, 0)
        lev_rows = {r["key"]: r for r in json.loads(out_lev)["funnel"]}
        self.assertIn("strict", lev_rows)
        self.assertIn("baseline", lev_rows)
        self.assertEqual(lev_rows["baseline"]["failures"], 0)
        self.assertEqual(lev_rows["baseline"]["pass_rate_pct"], 100.0)
        self.assertEqual(lev_rows["strict"]["tokens"]["total"], 5300)

        code_lev_txt, out_lev_txt, _ = self._run_cli(["telemetry", "where", "--since", "all", "--by", "lever"])
        self.assertEqual(code_lev_txt, 0)
        self.assertIn("baseline", out_lev_txt)
        self.assertIn("pass=100.0%", out_lev_txt)

    def test_where_inclusive_input_tokens_no_double_count_and_effective_input(self) -> None:
        now = telemetry.time.time_ns()
        sp = telemetry.Span("chat", "chat", ("f" * 32, "")).set_timing(now - 100, now, span_id="7" * 16)
        sp.update({
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": "claude-sonnet-4-6",
            # OTel-inclusive input_tokens (non_cached_input_tokens omitted)
            "gen_ai.usage.input_tokens": 10000,
            "gen_ai.usage.cache_read_input_tokens": 7000,
            "gen_ai.usage.cache_write_input_tokens": 1000,
            "gen_ai.usage.output_tokens": 500,
        })
        telemetry.write_otlp_spans([sp.to_otlp()])
        code, out, err = self._run_cli(["telemetry", "where", "--since", "all", "--json"])
        self.assertEqual(code, 0, err)
        tok = json.loads(out)["tokens"]
        self.assertEqual(tok["total_input_tokens"], 2000)
        self.assertEqual(tok["total_cache_read_tokens"], 7000)
        self.assertEqual(tok["total_cache_write_tokens"], 1000)
        self.assertEqual(tok["effective_input_tokens"], 3950.0)
        self.assertEqual(tok["top"][0]["total"], 10500)

    def test_telemetry_prune_keep_days_and_dry_run(self) -> None:
        today = telemetry.time.strftime("%Y%m%d")
        s_old = telemetry.Span("verify", "verify", ("1" * 32, "")).to_otlp()
        s_new = telemetry.Span("verify", "verify", ("2" * 32, "")).to_otlp()
        telemetry.write_otlp_spans([s_old], file_date="20200101")
        telemetry.write_otlp_spans([s_old], file_date="20250101")
        telemetry.write_otlp_spans([s_new], file_date=today)
        keep_other = self.store / "notes.txt"
        keep_other.write_text("keep", encoding="utf-8")

        code_dry, out_dry, err_dry = self._run_cli(["telemetry", "prune", "--keep-days", "30", "--dry-run", "--json"])
        self.assertEqual(code_dry, 0, err_dry)
        dry_data = json.loads(out_dry)
        self.assertEqual(len(dry_data["pruned_files"]), 2)
        self.assertTrue((self.store / "spans-20200101.jsonl").is_file())

        code_run, out_run, err_run = self._run_cli(["telemetry", "prune", "--keep-days", "30", "--json"])
        self.assertEqual(code_run, 0, err_run)
        run_data = json.loads(out_run)
        self.assertEqual(len(run_data["pruned_files"]), 2)
        self.assertEqual(run_data["kept_files"], 1)
        self.assertGreater(run_data["freed_bytes"], 0)
        self.assertFalse((self.store / "spans-20200101.jsonl").exists())
        self.assertFalse((self.store / "spans-20250101.jsonl").exists())
        self.assertTrue((self.store / f"spans-{today}.jsonl").is_file())
        self.assertTrue(keep_other.is_file())
        self.assertEqual(len(telemetry.read_spans()), 1)

        bad_code, _, bad_err = self._run_cli(["telemetry", "prune", "--keep-days", "-5"])
        self.assertEqual(bad_code, 2)
        self.assertIn("keep-days", bad_err.lower())


if __name__ == "__main__":
    unittest.main()
