"""End-to-end v0.5 acceptance fixture (`accounts` + `billing`, billing consumes `accounts-http`)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    catalog_query,
    context_fit,
    coordinator,
    cost_policy,
    holdout,
    run_ledger,
    service_build,
    service_build_gates,
    service_build_runner,
    telemetry,
)
from tests import v05_fixture_helpers as fx  # noqa: E402


class V05AcceptanceFixtureTests(unittest.TestCase):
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
        os.environ.clear()
        os.environ.update(self._orig_env)
        telemetry.reset_warning_state()
        self._tmp.cleanup()

    def test_01_catalog_fit_green_dense_yaml_amber_red_and_query_gaps(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = catalog_query.main(["validate", "--fit", "--root", str(self.repo), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["fit"]["status"], "green")

        pack = catalog_query.query_catalog(self.repo, "add late fee", service="billing", budget=3000)
        self.assertEqual(pack.gaps, ())
        self.assertIn("accounts", pack.services_in_scope)
        self.assertIn("billing", pack.services_in_scope)
        missing_pack = catalog_query.query_catalog(self.repo, "charge card", service="payments", budget=3000)
        self.assertTrue(any("payments" in g for g in missing_pack.gaps))

        dense_path = self.repo / "services" / "billing" / "contracts" / "extra.yaml"
        dense_path.write_text("k: " + ("a" * 99_997), encoding="utf-8")
        amber_rep = context_fit.evaluate_catalog_fit(self.repo, prefer_bpe=False)
        billing_fit = next(s for s in amber_rep.services if s.name == "billing")
        self.assertGreater(billing_fit.service_tokens, 35_000)
        self.assertEqual(billing_fit.status, "amber")
        self.assertTrue(amber_rep.passed)

        dense_path.write_text("k: " + ("a" * 145_000), encoding="utf-8")
        red_rep = context_fit.evaluate_catalog_fit(self.repo, prefer_bpe=False)
        self.assertEqual(red_rep.status, "red")
        self.assertFalse(red_rep.passed)
        with mock.patch.object(context_fit, "_get_bpe_encoder", return_value=None), redirect_stdout(io.StringIO()):
            self.assertNotEqual(catalog_query.main(["validate", "--fit", "--root", str(self.repo)]), 0)

    def test_02_static_prefix_identical_across_retries_and_parallel_workers_with_5000_line_digest(self) -> None:
        (self.repo / "cards" / "BILL-P1.md").write_text(fx.ready_card("BILL-P1", "billing", ["services/billing/fees.py"]), encoding="utf-8")
        (self.repo / "cards" / "BILL-P2.md").write_text(fx.ready_card("BILL-P2", "billing", ["services/billing/extra.py"]), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add parallel billing cards")

        def noisy_tests(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            if ctx.card_id == "BILL-P1" and ctx.attempt == 1:
                raw = "\n".join([f"noise {i}" for i in range(5000)] + ["FAILED test_svc.py::test_fee", "AssertionError: 0 != 10"])
                log_p = ctx.log_dir / "attempt1_gate_tests.log"
                log_p.parent.mkdir(parents=True, exist_ok=True)
                log_p.write_text(raw, encoding="utf-8")
                return service_build_gates.GateOutcome("gate.tests", "failed", False, "test_fail", str(log_p), cost_policy.build_gate_digest("gate.tests", log_p, raw))
            return service_build_gates.GateOutcome("gate.tests", "passed", True)

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            if req.card_id == "BILL-P1":
                (req.cwd / "services" / "billing" / "fees.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            else:
                (req.cwd / "services" / "billing" / "extra.py").write_text("VALUE = 1\n", encoding="utf-8")
            return fx.done_resp(req.model)

        runner = fx.ScriptedRunner(coder, fx.pass_verifier)
        cfg = service_build.BuildConfig(cards_dir="cards", base_branch="main", max_parallel=2, quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks(tests_fn=noisy_tests))
        res = service_build.run_build(self.repo, "cards", runner=runner, config=cfg)
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.completed, ("BILL-P1", "BILL-P2"))
        p1_hashes = res.outcomes["BILL-P1"].prefix_hashes
        p2_hashes = res.outcomes["BILL-P2"].prefix_hashes
        self.assertEqual(len(p1_hashes), 2)
        self.assertEqual(p1_hashes[0], p1_hashes[1])
        self.assertEqual(p1_hashes[0], p2_hashes[0])
        p1_a2 = next(r for r in runner.coder_reqs if r.card_id == "BILL-P1" and r.attempt == 2)
        self.assertIn("Full log:", p1_a2.prompt)
        log_line = next(ln for ln in p1_a2.prompt.splitlines() if ln.startswith("Full log:"))
        full_log = Path(log_line.split("Full log:", 1)[1].strip())
        self.assertTrue(full_log.is_file())
        self.assertGreaterEqual(len(full_log.read_text(encoding="utf-8").splitlines()), 5000)

    def test_03_strict_mode_refuses_tier2_lever_with_error_and_span(self) -> None:
        cfg = service_build.BuildConfig(cards_dir="cards", cost_mode="strict", requested_levers=("fresh_card_context", "bonus_attempt_0_cheap_model"))
        with self.assertRaises(cost_policy.CostPolicyError):
            service_build.run_build(self.repo, "cards", runner=fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier), config=cfg)
        spans = telemetry.read_spans(self.tel_dir)
        refusals = [s for s in spans if s["attributes"].get("error.type") == "Tier2LeverRefused"]
        self.assertEqual(len(refusals), 1)
        self.assertEqual(refusals[0]["attributes"]["agent_os.failure_category"], "boundary")

    def test_04_diversified_3_strike_ladder_and_cross_file_verifier_catch(self) -> None:
        (self.repo / "cards" / "BILL-3S.md").write_text(fx.ready_card("BILL-3S", "billing", ["services/billing/fees.py", "services/billing/refunds.py"]), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add BILL-3S")
        secret_trace = "PRIVATE_REASONING_TRACE_999"

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            impl = "def late_fee(amount):\n    return 0\n" if req.attempt == 1 else "def late_fee(amount):\n    return amount // 10\n"
            (req.cwd / "services" / "billing" / "fees.py").write_text(impl, encoding="utf-8")
            return fx.done_resp(req.model, summary=f"a{req.attempt} {secret_trace}", raw_stdout=secret_trace)

        def cross_file_verifier(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            self.assertNotIn(secret_trace, req.prompt)
            sibling = (req.cwd / "services" / "billing" / "refunds.py").read_text(encoding="utf-8")
            if "amount // 10" not in sibling:
                return service_build_runner.RunnerResponse(
                    ok=True, returncode=0,
                    structured_output={"verdict": "REJECT", "issues": ["refunds.py does not mirror 10% late_fee rule"], "tampering_checked": True, "summary": "Cross-file mismatch."},
                )
            return fx.pass_verifier(req)

        runner = fx.ScriptedRunner(coder, cross_file_verifier)
        spec = service_build.load_cards(self.repo, "cards")[0]
        cfg = service_build.BuildConfig(cards_dir="cards", base_branch="main", quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        out = service_build.run_card_lifecycle(self.repo, spec, runner, config=cfg)
        self.assertEqual(out.status, "escalated")
        self.assertTrue(out.needs_human)
        self.assertEqual([r.model_family for r in runner.coder_reqs], ["gemini", "gemini", "claude"])
        self.assertEqual(len(runner.verifier_reqs), 2)
        self.assertNotIn(secret_trace, runner.coder_reqs[1].prompt)

    def test_05_v1_holdout_catches_gaming_behavior_only_digest_and_promotes_on_fix(self) -> None:
        (self.repo / "cards" / "BILL-HO.md").write_text(fx.ready_card("BILL-HO", "billing", ["services/billing/fees.py"]), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add BILL-HO")
        holdout.register_holdout_tests(
            self.repo.name, "BILL-HO",
            {
                "test_secret_policy.py": (
                    "import unittest\nfrom services.billing.fees import late_fee\n"
                    "class Hidden(unittest.TestCase):\n"
                    "    def test_linear_scaling(self):\n"
                    "        '''late fee scales linearly at ten percent'''\n"
                    "        self.assertEqual(late_fee(250), 25)\n"
                )
            },
            state_root=self.state_dir, worktree_root=self.repo,
        )

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            impl = "def late_fee(amount):\n    return 10\n" if req.attempt == 1 else "def late_fee(amount):\n    return amount // 10\n"
            (req.cwd / "services" / "billing" / "fees.py").write_text(impl, encoding="utf-8")
            return fx.done_resp(req.model)

        runner = fx.ScriptedRunner(coder, fx.pass_verifier)
        cfg = service_build.BuildConfig(cards_dir="cards", base_branch="main", state_root=self.state_dir, quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        res = service_build.run_build(self.repo, "cards", runner=runner, config=cfg)
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.outcomes["BILL-HO"].attempts, 2)
        self.assertIn("late fee scales linearly at ten percent", runner.coder_reqs[1].prompt)
        self.assertNotIn("test_secret_policy", runner.coder_reqs[1].prompt)
        self.assertTrue((self.repo / "services" / "billing" / "tests" / "acceptance" / "BILL-HO" / "test_secret_policy.py").is_file())

    def test_06_kill_mid_run_resume_and_quota_pause_resume(self) -> None:
        c_path = self.repo / "cards" / "ACC-K1.md"
        c_path.write_text(fx.ready_card("ACC-K1", "accounts", ["services/accounts/store.py"]), encoding="utf-8")
        (self.repo / "cards" / "BILL-Q1.md").write_text(fx.ready_card("BILL-Q1", "billing", ["services/billing/fees.py"]), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add resume cards")

        coordinator.claim_card(self.repo, str(c_path), "service-coder", coordinator.ClaimOptions(use_worktree=True))
        runner = fx.ScriptedRunner(lambda r: fx.done_resp(r.model), fx.pass_verifier)
        cfg_ok = service_build.BuildConfig(cards_dir="cards", base_branch="main", quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        resumed = service_build.run_next(self.repo, "cards", runner=runner, config=cfg_ok)
        self.assertIsNotNone(resumed)
        self.assertEqual((resumed.card_id, resumed.status), ("ACC-K1", "completed"))

        cfg_low = service_build.BuildConfig(cards_dir="cards", base_branch="main", quota_checker=fx.quota_fn(10.0, 80.0), gate_hooks=fx.ok_hooks())
        paused = service_build.run_next(self.repo, "cards", runner=runner, config=cfg_low)
        self.assertIsNotNone(paused)
        self.assertEqual((paused.card_id, paused.status, paused.reset_at), ("BILL-Q1", "quota_pause", "2026-12-30T18:00:00Z"))

        def fix_billing(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (req.cwd / "services" / "billing" / "fees.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return fx.done_resp(req.model)

        resumed_q = service_build.run_next(self.repo, "cards", runner=fx.ScriptedRunner(fix_billing, fx.pass_verifier), config=cfg_ok)
        self.assertIsNotNone(resumed_q)
        self.assertEqual((resumed_q.card_id, resumed_q.status), ("BILL-Q1", "completed"))

    def test_07_four_ready_cards_parallel_lease_wait_and_parallel_one_equivalence(self) -> None:
        def seed_four(repo: Path) -> None:
            (repo / "cards" / "ACC-1.md").write_text(fx.ready_card("ACC-1", "accounts", ["services/accounts/a.py"], "python3 -c 'pass'"), encoding="utf-8")
            (repo / "cards" / "BILL-1.md").write_text(fx.ready_card("BILL-1", "billing", ["services/billing/b.py"], "python3 -c 'pass'"), encoding="utf-8")
            (repo / "cards" / "BILL-S1.md").write_text(fx.ready_card("BILL-S1", "billing", ["services/billing/shared.py"], "python3 -c 'pass'"), encoding="utf-8")
            (repo / "cards" / "BILL-S2.md").write_text(fx.ready_card("BILL-S2", "billing", ["services/billing/shared.py"], "python3 -c 'pass'"), encoding="utf-8")
            fx.git(repo, "add", ".")
            fx.git(repo, "commit", "-q", "-m", "add 4 cards")

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            time.sleep(0.06)
            target = {"ACC-1": "services/accounts/a.py", "BILL-1": "services/billing/b.py", "BILL-S1": "services/billing/shared.py", "BILL-S2": "services/billing/shared.py"}[str(req.card_id)]
            p = req.cwd / target
            prev = p.read_text(encoding="utf-8") if p.is_file() else ""
            p.write_text(prev + f"# {req.card_id}\n", encoding="utf-8")
            return fx.done_resp(req.model)

        seed_four(self.repo)
        cfg_par = service_build.BuildConfig(cards_dir="cards", base_branch="main", max_parallel=4, quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        par_res = service_build.run_build(self.repo, "cards", runner=fx.ScriptedRunner(coder, fx.pass_verifier), config=cfg_par)
        self.assertEqual(par_res.status, "completed")
        self.assertEqual(par_res.completed, ("ACC-1", "BILL-1", "BILL-S1", "BILL-S2"))
        self.assertGreaterEqual(par_res.schedule_result.max_concurrency_observed, 2)
        self.assertGreater(par_res.schedule_result.total_lock_wait_ms, 0)

        seq_repo = fx.create_two_service_repo(self.tmp / "repo-seq")
        seed_four(seq_repo)
        cfg_seq = service_build.BuildConfig(cards_dir="cards", base_branch="main", parallel_one=True, quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        seq_res = service_build.run_build(seq_repo, "cards", runner=fx.ScriptedRunner(coder, fx.pass_verifier), config=cfg_seq)
        self.assertEqual(seq_res.completed, par_res.completed)
        self.assertEqual(seq_res.schedule_result.max_concurrency_observed, 1)

    def test_08_merge_conflict_returns_strike_and_keeps_main_clean(self) -> None:
        (self.repo / "cards" / "BILL-MC.md").write_text(fx.ready_card("BILL-MC", "billing", ["services/billing/fees.py"], "python3 -c 'pass'"), encoding="utf-8")
        fx.git(self.repo, "add", ".")
        fx.git(self.repo, "commit", "-q", "-m", "add BILL-MC")

        def conflicting_coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (self.repo / "services" / "billing" / "fees.py").write_text("def late_fee(amount):\n    return 999  # main change\n", encoding="utf-8")
            fx.git(self.repo, "add", "services/billing/fees.py")
            fx.git(self.repo, "commit", "-q", "-m", "concurrent main change")
            (req.cwd / "services" / "billing" / "fees.py").write_text("def late_fee(amount):\n    return 123  # card conflict\n", encoding="utf-8")
            return fx.done_resp(req.model)

        cfg = service_build.BuildConfig(cards_dir="cards", base_branch="main", max_attempts=1, quota_checker=fx.quota_fn(), gate_hooks=fx.ok_hooks())
        res = service_build.run_build(self.repo, "cards", runner=fx.ScriptedRunner(conflicting_coder, fx.pass_verifier), config=cfg)
        self.assertEqual(res.status, "escalated")
        self.assertEqual(run_ledger.load_run(self.repo, "BILL-MC")["status"], "escalated")
        self.assertEqual(fx.git(self.repo, "status", "--porcelain").stdout.strip(), "")
        self.assertIn("999", (self.repo / "services" / "billing" / "fees.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
