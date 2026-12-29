"""Behavioral tests for B1: 20-card benchmark fixture, parallel arms, Wilson CIs, and calibration."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import paths, service_catalog, telemetry  # noqa: E402


class BenchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.telemetry_dir = self.root / "telemetry"
        self._env = mock.patch.dict(
            os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.telemetry_dir), "AGENT_OS_TELEMETRY": "1"}
        )
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_generate_benchmark_fixture_deterministic_valid_catalog_and_hidden_tests(self) -> None:
        from agent_os import bench

        f1 = bench.generate_benchmark_fixture(self.root / "fx1")
        f2 = bench.generate_benchmark_fixture(self.root / "fx2")

        self.assertEqual(len(f1.cards), 20)
        self.assertEqual(service_catalog.validate_catalog(f1.workspace_dir), [])
        idx = service_catalog.build_index(f1.workspace_dir)
        self.assertEqual(set(idx.services), {"accounts", "billing"})
        self.assertIn("accounts-http", idx.services["billing"].consumes_apis)

        services = {c.service for c in f1.cards}
        self.assertEqual(services, {"accounts", "billing"})
        self.assertTrue(any(c.depends_on for c in f1.cards))
        for c1, c2 in zip(f1.cards, f2.cards, strict=True):
            self.assertEqual((c1.card_id, c1.depends_on, c1.touches), (c2.card_id, c2.depends_on, c2.touches))
            self.assertTrue(c1.card_path.is_file())
            self.assertTrue(c1.hidden_test_path.is_file())
            self.assertFalse(paths.is_within_root(c1.hidden_test_path, f1.workspace_dir))
            card_text = c1.card_path.read_text(encoding="utf-8")
            self.assertIn("```gherkin", card_text)
            self.assertIn("@failure", card_text)
            self.assertEqual(card_text, c2.card_path.read_text(encoding="utf-8"))
            self.assertEqual(
                c1.hidden_test_path.read_text(encoding="utf-8"),
                c2.hidden_test_path.read_text(encoding="utf-8"),
            )

    def test_run_benchmark_parallel_arms_and_telemetry_tree(self) -> None:
        from agent_os import bench

        fx = bench.generate_benchmark_fixture(self.root / "fx")
        barrier = threading.Barrier(2, timeout=3.0)
        first_seen = threading.Event()
        lock = threading.Lock()
        barrier_used = {"A": False, "B": False}

        def runner_a(card: bench.BenchmarkCard, ws: Path, hidden: Path) -> dict[str, object]:
            with lock:
                wait_now = not barrier_used["A"]
                barrier_used["A"] = True
            if wait_now:
                barrier.wait()
                first_seen.set()
            if card.card_id == "ACC-01":
                raise RuntimeError("simulated runner crash")
            passed = int(card.card_id.split("-")[1]) <= 6
            return {
                "passed": passed, "strikes": 2 if not passed else 1,
                "tokens": 120000, "quota_pct": 4.0, "wall_s": 12.5,
                "verifier_verdict": "pass" if passed else "reject",
            }

        def runner_b(card: bench.BenchmarkCard, ws: Path, hidden: Path) -> dict[str, object]:
            with lock:
                wait_now = not barrier_used["B"]
                barrier_used["B"] = True
            if wait_now:
                barrier.wait()
            passed = int(card.card_id.split("-")[1]) <= 9
            return {
                "passed": passed, "strikes": 0 if passed else 2,
                "tokens": 45000, "quota_pct": 1.5, "wall_s": 6.0,
                "verifier_verdict": "pass" if passed else "reject",
            }

        result = bench.run_benchmark(fx.root, runner_a, runner_b, max_workers=4)
        self.assertTrue(first_seen.is_set())
        self.assertEqual(len(result.outcomes), 40)
        crashed = next(o for o in result.outcomes if o.arm == "A" and o.card_id == "ACC-01")
        self.assertEqual((crashed.passed, crashed.failure_category), (False, "infra"))

        spans = [s for s in telemetry.read_spans() if str(s["attributes"]["agent_os.stage"]).startswith("bench.")]
        run_spans = [s for s in spans if s["attributes"]["agent_os.stage"] == "bench.run"]
        card_spans = [s for s in spans if s["attributes"]["agent_os.stage"] == "bench.card"]
        self.assertEqual((len(run_spans), len(card_spans)), (1, 40))
        root_sp = run_spans[0]
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)
            self.assertEqual(sp["trace_id"], root_sp["trace_id"])
            if sp is not root_sp:
                self.assertEqual(sp["parent_span_id"], root_sp["span_id"])

    def test_report_wilson_ci_calibration_and_cli_roundtrip(self) -> None:
        from agent_os import bench

        # Wilson CI boundary checks
        self.assertEqual(bench.wilson_ci(0, 0), (0.0, 0.0))
        lo0, hi0 = bench.wilson_ci(0, 20)
        lo1, hi1 = bench.wilson_ci(20, 20)
        lom, him = bench.wilson_ci(10, 20)
        self.assertEqual(lo0, 0.0)
        self.assertGreater(hi0, 0.1)
        self.assertLess(lo1, 0.9)
        self.assertEqual(hi1, 1.0)
        self.assertAlmostEqual(lom + him, 1.0, places=6)

        # CLI run -> label -> report roundtrip
        fx_dir = self.root / "cli_fx"
        res_path = self.root / "results.json"
        lbl_path = self.root / "labels.json"

        def ok_a(card: bench.BenchmarkCard, ws: Path, hidden: Path) -> dict[str, object]:
            return {
                "passed": False, "strikes": 3, "tokens": 50000,
                "quota_pct": 2.0, "wall_s": 5.0, "verifier_verdict": "reject",
            }

        def ok_b(card: bench.BenchmarkCard, ws: Path, hidden: Path) -> dict[str, object]:
            return {
                "passed": True, "strikes": 0, "tokens": 20000,
                "quota_pct": 0.5, "wall_s": 2.0, "verifier_verdict": "pass",
            }

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = bench.main(
                [
                    "run", "--fixture", str(fx_dir), "--generate",
                    "--output", str(res_path), "--max-workers", "4", "--json",
                ],
                runner_a=ok_a, runner_b=ok_b,
            )
        self.assertEqual(rc, 0)
        self.assertTrue(res_path.is_file())

        # Label 4 verifier verdicts (2 agree, 2 false_pass -> agreement=0.5, leniency_bias=+0.5)
        for cid, verdict, hlbl in (
            ("ACC-01", "pass", "agree"), ("ACC-02", "pass", "false_pass"),
            ("BILL-01", "pass", "agree"), ("BILL-02", "pass", "false_pass"),
        ):
            with redirect_stdout(io.StringIO()):
                rc = bench.main([
                    "label", "--labels", str(lbl_path), "--card-id", cid,
                    "--verdict", verdict, "--label", hlbl, "--json",
                ])
                self.assertEqual(rc, 0)

        # Also prove generated hidden tests execute cleanly via public run_hidden_test helper
        fx = bench.load_benchmark_fixture(fx_dir)
        real_outcome = bench.run_hidden_test(fx.cards[0], fx.workspace_dir, fx.cards[0].hidden_test_path)
        self.assertTrue(real_outcome.passed)

        with self.assertRaises(bench.BenchError):
            bench.label_verifier_verdict(lbl_path, "ACC-03", "reject", "false_pass")

        rep_buf = io.StringIO()
        with redirect_stdout(rep_buf):
            rc = bench.main(["report", "--results", str(res_path), "--labels", str(lbl_path), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(rep_buf.getvalue())
        self.assertIsNone(report["arms"]["A"]["tokens_per_finished_card"])
        self.assertEqual(report["arms"]["B"]["pass_rate"], 1.0)
        self.assertEqual(report["arms"]["B"]["tokens_per_finished_card"], 20000.0)
        self.assertEqual(report["calibration"]["agreement_rate"], 0.5)
        self.assertEqual(report["calibration"]["leniency_bias"], 0.5)
        self.assertEqual(len(report["calibration"]["sampled_verdicts"]), 4)
        rep_spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "bench.report"]
        self.assertEqual(len(rep_spans), 1)
        self.assertEqual(telemetry.validate_span(rep_spans[0]), [])


if __name__ == "__main__":
    unittest.main()
