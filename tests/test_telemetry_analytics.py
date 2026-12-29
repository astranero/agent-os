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


if __name__ == "__main__":
    unittest.main()
