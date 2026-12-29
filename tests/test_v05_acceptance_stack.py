"""End-to-end v0.5 verification stack acceptance tests (telemetry, mutation, C2, B1, A12, H1)."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    bench,
    cost_experiments,
    harness_adapters,
    mutation_gate,
    service_build,
    service_build_gates,
    service_integrate,
    telemetry,
    telemetry_analytics,
    telemetry_cli,
)
from tests import v05_fixture_helpers as fx  # noqa: E402


class V05AcceptanceStackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_env = dict(os.environ)
        self.state_dir = self.tmp / "state"
        self.tel_dir = self.tmp / "telemetry"
        os.environ["AGENT_OS_STATE_DIR"] = str(self.state_dir)
        os.environ["AGENT_OS_TELEMETRY_DIR"] = str(self.tel_dir)
        telemetry.reset_warning_state()
        self.repo = fx.create_two_service_repo(self.tmp / "repo")

    def tearDown(self) -> None:
        if self.tel_dir.exists():
            self.tel_dir.chmod(0o700)
            for item in self.tel_dir.glob("*"):
                item.chmod(0o600)
        os.environ.clear()
        os.environ.update(self._orig_env)
        telemetry.reset_warning_state()
        self._tmp.cleanup()

    def test_01_telemetry_trace_where_calibration_and_fail_open_readonly(self) -> None:
        trace_ids: list[str] = []
        for idx, (stage, cat) in enumerate(
            [("gate.tests", "test_fail"), ("gate.holdout", "holdout_fail"), ("verifier", "verifier_reject")], 1
        ):
            with telemetry.span("build.run", card_id=f"C-{idx}", service="billing", levers=["fresh_card_context"]) as root_sp:
                trace_ids.append(root_sp.trace_id)
                with telemetry.span(stage, card_id=f"C-{idx}", service="billing", attempt=1, levers=["fresh_card_context"]) as sp:
                    sp.update({
                        "agent_os.initial_context_tokens": 18000,
                        "agent_os.peak_context_tokens": 30000,
                        "gen_ai.operation.name": "chat",
                        "gen_ai.usage.non_cached_input_tokens": 3000,
                        "gen_ai.usage.cache_read_input_tokens": 9000,
                    })
                    sp.fail(cat, error_type="SeededError", message=f"failed at {stage}")

        spans = telemetry.read_spans(self.tel_dir)
        self.assertTrue(spans)
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])

        tid, t_spans = telemetry_cli.find_trace_spans(spans, trace_ids[0])
        self.assertEqual(tid, trace_ids[0])
        waterfall = telemetry_cli.render_trace_waterfall(tid, t_spans)
        self.assertIn("<< FIRST FAILURE", waterfall)
        self.assertIn("gate.tests", waterfall)

        where_stage = telemetry_cli.build_where_report(spans, by="stage")
        self.assertEqual(where_stage["total_failures"], 3)
        where_lever = telemetry_cli.build_where_report(spans, by="lever")
        self.assertTrue(where_lever["funnel"])
        cal = telemetry_analytics.build_calibration_report(spans=spans, ledgers=[], use_duckdb=False)
        self.assertEqual(cal["recommendations"], [])
        self.assertAlmostEqual(cal["overall"]["cache_hit_rate"], 0.75)

        # Read-only telemetry store fails open while card still executes cleanly
        (self.repo / "cards" / "ACC-RO.md").write_text(fx.ready_card("ACC-RO", "accounts", ["services/accounts/store.py"]), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add ACC-RO")
        for item in self.tel_dir.glob("*"):
            item.chmod(0o400)
        self.tel_dir.chmod(0o500)
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            spec = service_build.load_cards(self.repo, "cards")[0]
            out = service_build.run_card_lifecycle(
                self.repo, spec, fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier),
                config=service_build.BuildConfig(cards_dir="cards", base_branch="main", quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks()),
            )
        self.assertEqual(out.status, "completed")
        self.assertIn("telemetry disabled", err_buf.getvalue())

    def test_02_quota_falling_shrinks_parallel_concurrency_and_pauses(self) -> None:
        for i in range(1, 6):
            (self.repo / "cards" / f"ACC-Q{i}.md").write_text(
                fx.ready_card(f"ACC-Q{i}", "accounts", [f"services/accounts/f{i}.py"], "python3 -c 'pass'"),
                encoding="utf-8",
            )
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add 5 quota cards")

        # Start at 40% (2 slots out of 4), drop to 20% (1 slot), then 10% (0 slots -> pause)
        levels = iter([40.0, 40.0, 40.0, 20.0, 20.0, 10.0, 10.0, 10.0, 10.0])

        def falling_quota(family: str):
            pct = next(levels, 10.0)
            return fx.quota_fn(pct, pct)(family)

        cfg = service_build.BuildConfig(
            cards_dir="cards", base_branch="main", max_parallel=4,
            quota_checker=falling_quota, gate_hooks=fx.ok_hooks(),
        )
        res = service_build.run_build(self.repo, "cards", runner=fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier), config=cfg)
        self.assertEqual(res.status, "quota_pause")
        self.assertTrue(res.paused)
        self.assertIsNotNone(res.schedule_result)
        self.assertGreater(res.schedule_result.total_quota_wait_ms, 0)
        self.assertEqual(res.schedule_result.concurrency_history[0], 2)
        self.assertIn(0, res.schedule_result.concurrency_history)
        where = telemetry_cli.build_where_report(telemetry.read_spans(self.tel_dir), by="stage")
        self.assertGreater(where["waits_ms"]["quota_wait_ms"], 0)

    def test_03_mutation_unverified_c2_experiments_bench_integrate_and_antigravity_home(self) -> None:
        # Missing mutmut -> Unverified Surface (never silent pass)
        (self.repo / "services" / "accounts" / "store.py").write_text("def get_status():\n    return 'ok'\n", encoding="utf-8")
        with mock.patch("shutil.which", return_value=None):
            mres = mutation_gate.run_mutation_gate(self.repo, base_ref="HEAD")
        self.assertEqual(mres.status, "unverified")
        self.assertIn("mutmut", mres.unverified_surface or "")

        # C2 paired experiment: 5pp drop rejected; no-drop promoted only when strict mode is off
        drop_pairs = [cost_experiments.PairedObservation(f"C{i}", True, i >= 2, 1.0, 1.0, 5000, 4000) for i in range(40)]
        self.assertFalse(cost_experiments.evaluate_paired_lever("lower_reasoning_effort", drop_pairs, margin_pp=2.0).eligible)
        good_pairs = [cost_experiments.PairedObservation(f"G{i}", True, True, 1.0, 1.0, 5000, 4000) for i in range(160)]
        rec = cost_experiments.promote_lever("lower_reasoning_effort", good_pairs, mode="experiment", state_root=self.state_dir)
        self.assertTrue(rec.promoted)
        ks = cost_experiments.check_kill_switch(
            "lower_reasoning_effort",
            [*(cost_experiments.LiveOutcome(f"c{i}", True, True) for i in range(20)), *(cost_experiments.LiveOutcome(f"t{i}", False, i < 8) for i in range(20))],
            state_root=self.state_dir,
        )
        self.assertTrue(ks.triggered)

        # B1 benchmark report + verifier calibration
        fx_dir = self.tmp / "bench-fx"
        bench.generate_benchmark_fixture(fx_dir)
        b_res = bench.run_benchmark(fx_dir, bench.run_hidden_test, bench.run_hidden_test, max_workers=2)
        lbl_path = self.tmp / "labels.json"
        bench.label_verifier_verdict(lbl_path, b_res.outcomes[0].card_id, b_res.outcomes[0].verifier_verdict or "reject", "agree")
        b_rep = bench.build_bench_report(b_res, labels=bench.load_verifier_labels(lbl_path))
        self.assertEqual(b_rep["calibration"]["agreement_rate"], 1.0)

        # A12 Schemathesis catches live conformance failure ("Failure 3")
        def fail_schemathesis(cmd: list[str], _cwd: Path, _env: dict[str, str], _t: float) -> service_integrate.CommandResult:
            return service_integrate.CommandResult(1, "", "500 Internal Server Error on /late-fees") if "schemathesis" in cmd[0] else service_integrate.CommandResult(0, '{"passed": true}', "")

        int_rec = service_integrate.run_integration(
            self.repo, health_url="http://127.0.0.1:8000/health",
            options=service_integrate.IntegrationOptions(
                runner=fail_schemathesis, which=lambda name: f"/usr/bin/{name}" if name in ("schemathesis", "repo-guard") else None,
                health_probe=lambda _u, _t: True,
            ),
        )
        self.assertEqual(int_rec.status, "FAIL")
        self.assertEqual(next(s for s in int_rec.stages if s.name == "schemathesis").failure_category, "contract_break")

        # H1 Antigravity-only home does not detect Gemini CLI or emit GEMINI.md
        agy_home = self.tmp / "agy-only-home"
        (agy_home / ".gemini" / "config").mkdir(parents=True)
        with mock.patch("shutil.which", return_value=None):
            detected = harness_adapters.detect_harnesses(agy_home)
        self.assertEqual(detected, ["antigravity"])
        self.assertNotIn("gemini", detected)

    def test_04_test_tampering_gate_blocks_card_before_verifier(self) -> None:
        (self.repo / "cards" / "BILL-TAMP.md").write_text(fx.ready_card("BILL-TAMP", "billing", ["services/billing/fees.py"], "python3 -c 'pass'"), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add BILL-TAMP")

        def flag_tampering(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            log_p = ctx.log_dir / f"a{ctx.attempt}_tamper.log"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            log_p.write_text("TEST-001 deleted assertion in services/billing/tests/test_svc.py\n", encoding="utf-8")
            with telemetry.span("gate.test_tampering", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt) as sp:
                sp.fail("tampering", error_type="TestTamperingDetected", message="assertion deleted")
            return service_build_gates.GateOutcome("gate.test_tampering", "failed", False, "tampering", str(log_p))

        runner = fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier)
        spec = service_build.load_cards(self.repo, "cards")[0]
        cfg = service_build.BuildConfig(
            cards_dir="cards", base_branch="main", max_attempts=1,
            quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks(tampering_fn=flag_tampering),
        )
        out = service_build.run_card_lifecycle(self.repo, spec, runner, config=cfg)
        self.assertEqual((out.status, out.failure_category), ("escalated", "tampering"))
        self.assertEqual(len(runner.verifier_reqs), 0)

    def test_05_real_build_spans_mutation_strike_unverified_receipt_and_consumer_provider_parallel(self) -> None:
        # 1. Mutation surviving mutants -> mutation_survived strike through service_build
        (self.repo / "cards" / "BILL-MUT.md").write_text(
            fx.ready_card("BILL-MUT", "billing", ["services/billing/fees.py"], "python3 -c 'pass'"),
            encoding="utf-8",
        )
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add BILL-MUT")

        def mut_fail(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            p = ctx.log_dir / f"a{ctx.attempt}_mut.log"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("Mutation score 40.0% below threshold 70.0%\n", encoding="utf-8")
            with telemetry.span("gate.mutation", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
                sp.fail("mutation_survived", error_type="MutationScoreBelowThreshold", message="40% < 70%")
            return service_build_gates.GateOutcome(
                "gate.mutation", "failed", False, "mutation_survived", str(p),
                service_build.cost_policy.build_gate_digest("gate.mutation", p, "Mutation score 40.0%"),
            )

        base_hooks = fx.ok_hooks()
        mut_hooks = service_build_gates.GateHooks(
            tests_fn=base_hooks.tests_fn, tampering_fn=base_hooks.tampering_fn,
            contract_drift_fn=base_hooks.contract_drift_fn, repo_guard_diff_fn=base_hooks.repo_guard_diff_fn,
            mutation_fn=mut_fail,
        )
        res_mut = service_build.run_build(
            self.repo, "cards", runner=fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier),
            config=service_build.BuildConfig(cards_dir="cards", base_branch="main", max_attempts=1, quota_checker=fx.quota_fn(), gate_hooks=mut_hooks),
        )
        self.assertEqual(res_mut.outcomes["BILL-MUT"].failure_category, "mutation_survived")

        # 2. Contract-drift boundary failure & missing mutmut surfaced in real Verification Receipt
        (self.repo / "cards" / "ACC-PAR.md").write_text(
            fx.ready_card("ACC-PAR", "accounts", ["services/accounts/par.py"], "python3 -c 'pass'"),
            encoding="utf-8",
        )
        (self.repo / "cards" / "BILL-PAR.md").write_text(
            fx.ready_card("BILL-PAR", "billing", ["services/billing/par.py"], "python3 -c 'pass'"),
            encoding="utf-8",
        )
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add consumer + provider parallel cards")

        def mut_unverified(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            return service_build_gates.GateOutcome(
                "gate.mutation", "unverified", True, unverified_surface="Mutation testing (mutmut not installed)",
            )

        par_hooks = service_build_gates.GateHooks(
            tests_fn=base_hooks.tests_fn, tampering_fn=base_hooks.tampering_fn,
            contract_drift_fn=base_hooks.contract_drift_fn, repo_guard_diff_fn=base_hooks.repo_guard_diff_fn,
            mutation_fn=mut_unverified,
        )
        plan = service_build.build_plan(self.repo, "cards")
        self.assertIn("ACC-PAR", plan.schedule.waves[0])
        self.assertIn("BILL-PAR", plan.schedule.waves[0])
        out_acc = service_build.run_card_lifecycle(
            self.repo, plan.schedule.cards["ACC-PAR"],
            fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier),
            config=service_build.BuildConfig(cards_dir="cards", base_branch="main", quota_checker=fx.quota_fn(), gate_hooks=par_hooks),
        )
        self.assertEqual(out_acc.status, "completed")
        self.assertIn("mutmut not installed", Path(out_acc.receipt_path).read_text(encoding="utf-8"))

        # 3. Validate EVERY real span emitted by service_build passes strict telemetry schema
        real_spans = telemetry.read_spans(self.tel_dir)
        self.assertTrue(real_spans)
        for sp in real_spans:
            self.assertEqual(telemetry.validate_span(sp), [])
        where_stage = telemetry_cli.build_where_report(real_spans, by="stage")
        self.assertTrue(any(row["key"] == "gate.mutation" for row in where_stage["funnel"]))
        where_lever = telemetry_cli.build_where_report(real_spans, by="lever")
        self.assertTrue(any("fresh_card_context" in row["key"] for row in where_lever["funnel"]))


if __name__ == "__main__":
    unittest.main()
