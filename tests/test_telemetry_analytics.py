"""Behavioral & statistical tests for T2 calibrated telemetry analytics."""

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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_os import cli, telemetry, telemetry_analytics  # noqa: E402


class TelemetryAnalyticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store, self.runs = self.root / "telemetry", self.root / "runs"
        self._env = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.store), "AGENT_OS_TELEMETRY": "1"})
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._env.stop)

    def _seed(self, cid: str, init_t: int, peak_t: int, *, passed: bool, quota: float = 2.5) -> None:
        now, tid = telemetry.time.time_ns(), f"{abs(hash(cid)):032x}"[:32]
        parent = telemetry.Span("invoke_agent", "invoke_agent", (tid, "")).set_timing(now - 500, now, span_id="a" * 16).update({"agent_os.card_id": cid, "agent_os.attempt": 1, "gen_ai.usage.input_tokens": 999999})
        leaf = telemetry.Span("chat", "chat", (tid, "a" * 16)).set_timing(now - 400, now - 100, span_id="b" * 16).update({"agent_os.card_id": cid, "agent_os.attempt": 1, "gen_ai.operation.name": "chat", "agent_os.initial_context_tokens": init_t, "agent_os.peak_context_tokens": peak_t, "gen_ai.usage.non_cached_input_tokens": 2000, "gen_ai.usage.cache_read_input_tokens": 8000, "gen_ai.usage.output_tokens": 500, "agent_os.quota_pct": quota})
        if not passed:
            leaf.fail("test_fail", error_type="AssertionError", message="failed")
        telemetry.write_otlp_spans([parent.to_otlp(), leaf.to_otlp()], directory=self.store)
        self.runs.mkdir(parents=True, exist_ok=True)
        (self.runs / f"{cid}.json").write_text(json.dumps({"card_id": cid, "status": "completed" if passed else "escalated", "net_loc": 80, "files_touched": 2, "attempts": [{"number": 1, "outcome": "pass" if passed else "fail", "quota_pct_used": quota}]}), encoding="utf-8")

    def test_wilson_ci_formula_and_validation(self) -> None:
        self.assertEqual(telemetry_analytics.compute_wilson_ci(0, 0), (0.0, 0.0))
        lo, hi = telemetry_analytics.compute_wilson_ci(50, 100)
        self.assertTrue(0.40 < lo < 0.41 and 0.59 < hi < 0.60 and telemetry_analytics.compute_wilson_ci(0, 10)[0] == 0.0 and telemetry_analytics.compute_wilson_ci(10, 10)[1] == 1.0)
        for bad in ((-1, 5), (6, 5), (0, -1)):
            with self.assertRaises(ValueError):
                telemetry_analytics.compute_wilson_ci(*bad)

    def test_join_metrics_confounding_safety_and_cli_output(self) -> None:
        for i in range(15):
            self._seed(f"C-{i}", 18000, 140000 if i < 5 else 24000, passed=(i >= 5))
        out, err, txt = io.StringIO(), io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cli.main(["telemetry", "context", "--since", "30d", "--dir", str(self.store), "--runs-dir", str(self.runs), "--json"]), 0, err.getvalue())
        rep = json.loads(out.getvalue())
        self.assertEqual((rep["attempts_count"], rep["finished_cards"], rep["recommendations"], rep["thrashing_diagnostics"]["high_growth_attempts"]), (15, 10, [], 5))
        self.assertEqual((rep["overall"]["cache_hit_rate"], rep["overall"]["tokens_per_finished_card"], rep["overall"]["quota_per_finished_card"]), (0.8, 15750.0, 3.75))
        self.assertEqual((rep["buckets"][0]["initial_context_bucket"], rep["buckets"][0]["complexity"], rep["buckets"][0]["n"], rep["buckets"][0]["recommendation_tier"]), ("0-25k", "low", 15, "suppressed"))
        with redirect_stdout(txt):
            self.assertEqual(cli.main(["telemetry", "context", "--since", "30d", "--dir", str(self.store), "--runs-dir", str(self.runs)]), 0)
        self.assertTrue("Wilson 95% CI" in txt.getvalue() and "n=15" in txt.getvalue())

    def test_sample_floors_directional_calibrated_and_duckdb_path(self) -> None:
        mk = lambda n: [{"card_id": f"{p}-{i}", "status": "completed" if i < int(n * r) else "escalated", "net_loc": 160, "files_touched": 3, "attempts": [{"number": 1, "outcome": "pass" if i < int(n * r) else "fail", "initial_context_tokens": it, "peak_context_tokens": it + 12000, "non_cached_input_tokens": 2000, "cache_read_tokens": 8000, "output_tokens": 500}]} for i in range(n) for p, r, it in (("B", 0.9, 18000), ("H", 0.4, 60000))]
        self.assertEqual([r["tier"] for r in telemetry_analytics.build_calibration_report([], mk(40), since="all", use_duckdb=False)["recommendations"]], ["directional_warning"])
        self.assertEqual([r["tier"] for r in telemetry_analytics.build_calibration_report([], mk(85), since="all", use_duckdb=False)["recommendations"]], ["calibrated_recommendation"])
        class FakeConn:
            def execute(self, sql: str, params: list[object] | None = None) -> FakeConn:
                self._r = [("0-25k", "medium", 40, 36, 18000.0, 30000.0, 1.67, 80000.0, 320000.0)] if "GROUP BY" in sql else []
                return self
            fetchall = lambda self: self._r
            close = lambda self: None
        with mock.patch.dict(sys.modules, {"duckdb": mock.MagicMock(connect=mock.MagicMock(return_value=FakeConn()))}):
            rep_db = telemetry_analytics.build_calibration_report([], mk(40), since="all", use_duckdb=True)
        self.assertEqual((rep_db["engine"], rep_db["buckets"][0]["n"]), ("duckdb", 40))

    def test_leaf_accounting_inherited_attrs_non_card_exclusion_and_nested_ledgers(self) -> None:
        now = telemetry.time.time_ns()
        spans = [
            {"trace_id": "t-cli", "span_id": "cli1", "parent_span_id": "", "start_ns": now - 900, "end_ns": now - 800, "status": "ok", "attributes": {"agent_os.stage": "compile.check"}},
            {"trace_id": "t1", "span_id": "s1", "parent_span_id": "", "start_ns": now - 500, "end_ns": now, "status": "ok", "attributes": {"agent_os.stage": "invoke_agent", "agent_os.card_id": "CARD-1", "agent_os.attempt": 2, "gen_ai.usage.input_tokens": 99999}},
            {"trace_id": "t1", "span_id": "s2", "parent_span_id": "s1", "start_ns": now - 450, "end_ns": now - 50, "status": "ok", "attributes": {"agent_os.stage": "execute_step"}},
            {"trace_id": "t1", "span_id": "s4", "parent_span_id": "s2", "start_ns": now - 200, "end_ns": now - 100, "status": "ok", "attributes": {"agent_os.stage": "chat", "gen_ai.operation.name": "chat", "gen_ai.usage.non_cached_input_tokens": 1000, "gen_ai.usage.cache_read_input_tokens": 4000, "gen_ai.usage.output_tokens": 200, "gen_ai.usage.reasoning_output_tokens": 300}},
            {"trace_id": "t1", "span_id": "s3", "parent_span_id": "s2", "start_ns": now - 400, "end_ns": now - 300, "status": "ok", "attributes": {"agent_os.stage": "chat", "gen_ai.operation.name": "chat", "gen_ai.usage.non_cached_input_tokens": 500, "gen_ai.usage.cache_read_input_tokens": 1500, "gen_ai.usage.output_tokens": 100}},
            {"trace_id": "t1", "span_id": "s5", "parent_span_id": "s1", "start_ns": now - 60, "end_ns": now - 50, "status": "ok", "attributes": {"agent_os.stage": "ledger.record", "gen_ai.usage.cache_read_input_tokens": 5500}},
        ]
        nested = self.runs / "repo-abc123"
        nested.mkdir(parents=True)
        (nested / "CARD-1.json").write_text(json.dumps({"card_id": "CARD-1", "status": "completed", "net_loc": 60, "files_touched": 1, "attempts": [{"number": 2, "outcome": "pass", "timestamp": "2026-12-29T20:00:00Z"}]}), encoding="utf-8")
        (nested / "OLD-1.json").write_text(json.dumps({"card_id": "OLD-1", "status": "completed", "started_at": "2020-01-01T00:00:00Z", "attempts": [{"number": 1, "outcome": "pass", "timestamp": "2020-01-01T00:30:00Z", "initial_context_tokens": 12000, "peak_context_tokens": 15000}]}), encoding="utf-8")
        rep = telemetry_analytics.build_calibration_report(spans, None, since="7d", runs_dir=self.runs, use_duckdb=False, now_ns=now)
        self.assertEqual((rep["attempts_count"], rep["finished_cards"]), (1, 1))
        self.assertEqual((rep["overall"]["cache_hit_rate"], rep["overall"]["tokens_per_finished_card"]), (round(5500 / 7000, 4), 7600.0))
        self.assertEqual((rep["buckets"][0]["median_initial_tokens"], rep["buckets"][0]["median_peak_tokens"]), (2000.0, 5000.0))

    def test_render_none_zero_custom_floors_and_duckdb_decimal_nan_safety(self) -> None:
        from decimal import Decimal
        pol = self.root / "pol" / ".ai" / "policies" / "context-budget.yaml"
        pol.parent.mkdir(parents=True)
        pol.write_text("calibration:\n  min_samples_warn: 12\n  min_samples_recalibrate: 40\n", encoding="utf-8")
        rep_empty = telemetry_analytics.build_calibration_report([], [], since="all", policy_root=self.root / "pol", use_duckdb=False)
        rendered = telemetry_analytics.render_calibration_report(rep_empty)
        self.assertNotIn("n/ax", rendered)
        self.assertIn("n>=12", rendered)
        self.assertIn("n>=40", rendered)
        class DecimalNanConn:
            def execute(self, sql: str, params: list[object] | None = None) -> DecimalNanConn:
                self._r = [("unknown", "unknown", Decimal(2), Decimal(1), float("nan"), None, None, Decimal(0), Decimal(0))] if "GROUP BY" in sql else []
                return self
            fetchall = lambda self: self._r
            close = lambda self: None
        fake_ledger = [{"card_id": "Z-1", "status": "completed", "attempts": [{"number": 1, "outcome": "pass"}]}]
        with mock.patch.dict(sys.modules, {"duckdb": mock.MagicMock(connect=mock.MagicMock(return_value=DecimalNanConn()))}):
            rep_dec = telemetry_analytics.build_calibration_report([], fake_ledger, since="all", use_duckdb=True)
        self.assertIsNone(rep_dec["buckets"][0]["median_initial_tokens"])
        json.dumps(rep_dec, allow_nan=False)
        txt = telemetry_analytics.render_calibration_report(rep_dec)
        self.assertNotIn("n/ax", txt)
        self.assertIn("tokens/card=0.0", txt)

    def test_inclusive_input_tokens_cache_weighted_cost_and_ttl_pricing(self) -> None:
        now = telemetry.time.time_ns()
        spans = [
            {
                "trace_id": "t-otel",
                "span_id": "s-otel",
                "parent_span_id": "",
                "start_ns": now - 200,
                "end_ns": now - 100,
                "status": "ok",
                "attributes": {
                    "agent_os.stage": "chat",
                    "agent_os.card_id": "OTEL-1",
                    "agent_os.attempt": 1,
                    "gen_ai.operation.name": "chat",
                    "gen_ai.provider.name": "anthropic",
                    "gen_ai.request.model": "claude-sonnet-4-6",
                    "gen_ai.response.model": "claude-sonnet-4-6",
                    # OTel inclusive input_tokens (non_cached_input_tokens absent)
                    "gen_ai.usage.input_tokens": 10000,
                    "gen_ai.usage.cache_read_input_tokens": 7000,
                    "gen_ai.usage.cache_write_input_tokens": 1000,
                    "gen_ai.usage.output_tokens": 500,
                },
            }
        ]
        ledgers = [{"card_id": "OTEL-1", "status": "completed", "net_loc": 50, "files_touched": 1, "attempts": [{"number": 1, "outcome": "pass"}]}]
        rep_5m = telemetry_analytics.build_calibration_report(spans, ledgers, since="all", use_duckdb=False)
        self.assertEqual(rep_5m["overall"]["cache_hit_rate"], 0.7)
        self.assertEqual(rep_5m["overall"]["tokens_per_finished_card"], 10500.0)
        self.assertEqual(rep_5m["overall"]["effective_input_tokens"], 3950.0)
        self.assertEqual(rep_5m["buckets"][0]["median_initial_tokens"], 10000.0)
        self.assertEqual(rep_5m["buckets"][0]["cache_hit_rate"], 0.7)
        self.assertEqual(rep_5m["buckets"][0]["effective_input_tokens"], 3950.0)

        rep_1h = telemetry_analytics.build_calibration_report(spans, ledgers, since="all", use_duckdb=False, cache_ttl="1h")
        self.assertEqual(rep_1h["overall"]["effective_input_tokens"], 4700.0)

        rep_custom = telemetry_analytics.build_calibration_report(
            spans,
            ledgers,
            since="all",
            use_duckdb=False,
            cache_pricing={"anthropic": {"write_5m": 1.0, "write_1h": 1.5, "read": 0.25}},
        )
        self.assertEqual(rep_custom["overall"]["effective_input_tokens"], 4750.0)

    def test_model_drift_alerts_and_duckdb_runtime_error_fallback(self) -> None:
        now = telemetry.time.time_ns()
        spans = [
            {
                "trace_id": "t-drift",
                "span_id": "s-drift",
                "parent_span_id": "",
                "start_ns": now - 200,
                "end_ns": now - 100,
                "status": "ok",
                "attributes": {
                    "agent_os.stage": "chat",
                    "agent_os.card_id": "DRIFT-1",
                    "agent_os.attempt": 1,
                    "gen_ai.operation.name": "chat",
                    "gen_ai.request.model": "claude-sonnet-4-6",
                    "gen_ai.response.model": "claude-haiku-4-5",
                    "gen_ai.usage.non_cached_input_tokens": 1000,
                    "gen_ai.usage.output_tokens": 200,
                },
            }
        ]
        class FakeDuckError(Exception):
            pass

        fake_duck = mock.MagicMock()
        fake_duck.Error = FakeDuckError
        fake_duck.connect.side_effect = FakeDuckError("duckdb runtime failure")
        with mock.patch.dict(sys.modules, {"duckdb": fake_duck}):
            rep = telemetry_analytics.build_calibration_report(spans, [], since="all", use_duckdb=True)
        self.assertEqual(rep["engine"], "stdlib")
        self.assertEqual(rep["attempts_count"], 1)
        self.assertEqual(len(rep["model_drift"]), 1)
        self.assertEqual(rep["model_drift"][0]["request_model"], "claude-sonnet-4-6")
        self.assertEqual(rep["model_drift"][0]["response_model"], "claude-haiku-4-5")
        self.assertEqual(rep["model_drift"][0]["count"], 1)
        rendered = telemetry_analytics.render_calibration_report(rep)
        self.assertIn("model_drift", rendered)
        self.assertIn("claude-haiku-4-5", rendered)

        fake_duck_os = mock.MagicMock()
        fake_duck_os.Error = FakeDuckError
        fake_duck_os.connect.side_effect = OSError("shared lib load failed")
        with mock.patch.dict(sys.modules, {"duckdb": fake_duck_os}):
            rep_os = telemetry_analytics.build_calibration_report(spans, [], since="all", use_duckdb=True)
        self.assertEqual(rep_os["engine"], "stdlib")


if __name__ == "__main__":
    unittest.main()
