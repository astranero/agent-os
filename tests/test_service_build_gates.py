"""Behavioral tests for `agent_os.service_build_gates` (concurrent fail-fast gates + parallel review)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import cost_policy, holdout, telemetry  # noqa: E402
from agent_os import service_build_gates as gates_mod  # noqa: E402
from agent_os import service_build_runner as runner_mod  # noqa: E402


class _FakeVerifierRunner:
    def __init__(self, verdict: str = "PASS", issues: list[str] | None = None, delay_s: float = 0.0) -> None:
        self.verdict = verdict
        self.issues = issues or []
        self.delay_s = delay_s
        self.requests: list[runner_mod.RunnerRequest] = []

    def run_coder(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
        raise AssertionError("run_coder should not be called in review stage")

    def run_verifier(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
        self.requests.append(req)
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        return runner_mod.RunnerResponse(
            ok=True,
            returncode=0,
            structured_output={
                "verdict": self.verdict,
                "issues": self.issues,
                "tampering_checked": True,
                "summary": f"Verifier returned {self.verdict}",
            },
            usage={"input_tokens": 1200, "output_tokens": 120, "request_model": req.model},
        )


class ServiceBuildGatesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_env = dict(os.environ)
        os.environ["AGENT_OS_TELEMETRY_DIR"] = str(self.tmp / "telemetry")
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(self.repo), check=True)
        (self.repo / "services" / "billing").mkdir(parents=True)
        (self.repo / "services" / "billing" / "calc.py").write_text("def fee(x):\n    return x\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(self.repo), check=True)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def _ctx(self, **kwargs: Any) -> gates_mod.GateContext:
        defaults: dict[str, Any] = {
            "worktree": self.repo,
            "card_id": "BILL-1",
            "service": "billing",
            "attempt": 1,
            "base_ref": "HEAD",
            "log_dir": self.tmp / "logs",
            "levers": ("fail_fast_parallel_gates",),
        }
        defaults.update(kwargs)
        return gates_mod.GateContext(**defaults)

    def test_gates_run_concurrently_so_wall_time_matches_slowest_gate_not_sum(self) -> None:
        def make_gate(name: str, sleep_s: float):
            def _fn(ctx: gates_mod.GateContext) -> gates_mod.GateOutcome:
                time.sleep(sleep_s)
                log_p = ctx.log_dir / f"{name}.log"
                log_p.parent.mkdir(parents=True, exist_ok=True)
                log_p.write_text(f"{name}: ok\n", encoding="utf-8")
                with telemetry.span(name, card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt):
                    return gates_mod.GateOutcome(name, "passed", True, log_path=str(log_p))
            return _fn

        hooks = gates_mod.GateHooks(
            tests_fn=make_gate("gate.tests", 0.08),
            tampering_fn=make_gate("gate.test_tampering", 0.08),
            contract_drift_fn=make_gate("gate.contract_drift", 0.08),
            repo_guard_diff_fn=make_gate("gate.repo_guard_diff", 0.08),
            context_fit_fn=make_gate("gate.context_fit", 0.08),
            mutation_fn=make_gate("gate.mutation", 0.08),
        )
        t0 = time.monotonic()
        res = gates_mod.run_deterministic_gates(self._ctx(), hooks=hooks)
        elapsed = time.monotonic() - t0
        self.assertTrue(res.passed)
        self.assertEqual(len(res.outcomes), 6)
        # Sequential sum would be >= 0.48s; concurrent must be well below 0.35s
        self.assertLess(elapsed, 0.35, f"expected parallel gates (<0.35s), took {elapsed:.3f}s")

    def test_gates_fail_fast_on_first_red_result_with_5000_line_log_digest(self) -> None:
        def fail_fast_tests(ctx: gates_mod.GateContext) -> gates_mod.GateOutcome:
            raw = "\n".join([f"log line {i}" for i in range(5000)] + ["FAILED tests/test_fee.py::test_late_fee", "AssertionError: expected 15 got 0"])
            log_p = ctx.log_dir / "attempt1_gate_tests.log"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            log_p.write_text(raw, encoding="utf-8")
            digest = cost_policy.build_gate_digest("gate.tests", log_p, raw)
            with telemetry.span("gate.tests", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt) as sp:
                sp.fail("test_fail", error_type="TestsFailed", message="late fee failed")
            return gates_mod.GateOutcome("gate.tests", "failed", False, "test_fail", str(log_p), digest)

        def slow_ok(name: str):
            def _fn(ctx: gates_mod.GateContext) -> gates_mod.GateOutcome:
                time.sleep(0.5)
                return gates_mod.GateOutcome(name, "passed", True)
            return _fn

        hooks = gates_mod.GateHooks(
            tests_fn=fail_fast_tests,
            tampering_fn=slow_ok("gate.test_tampering"),
            contract_drift_fn=slow_ok("gate.contract_drift"),
            repo_guard_diff_fn=slow_ok("gate.repo_guard_diff"),
            context_fit_fn=slow_ok("gate.context_fit"),
            mutation_fn=slow_ok("gate.mutation"),
        )
        t0 = time.monotonic()
        res = gates_mod.run_deterministic_gates(self._ctx(), hooks=hooks)
        elapsed = time.monotonic() - t0
        self.assertFalse(res.passed)
        self.assertEqual(res.failed_gate, "gate.tests")
        self.assertEqual(res.failure_category, "test_fail")
        self.assertLess(elapsed, 0.3, f"expected fail-fast (<0.3s), took {elapsed:.3f}s")
        self.assertEqual(len(res.digests), 1)
        self.assertEqual(res.digests[0].raw_line_count, 5002)
        self.assertTrue(Path(res.digests[0].full_log_path).is_file())
        self.assertIn("Full log:", res.digests[0].summary_text)

    def test_review_stage_runs_verifier_and_holdout_in_parallel_and_isolates_transcript(self) -> None:
        (self.repo / "services" / "billing" / "calc.py").write_text("def fee(x):\n    return x + 1\n", encoding="utf-8")
        ho_dir = holdout.register_holdout_tests(
            "demo-proj",
            "BILL-1",
            {
                "test_hidden_fee.py": (
                    "import unittest\n"
                    "from services.billing.calc import fee\n"
                    "class HiddenFeeTests(unittest.TestCase):\n"
                    "    def test_late_fee_adds_five(self):\n"
                    "        '''late fee must add 5'''\n"
                    "        self.assertEqual(fee(10), 15)\n"
                )
            },
            state_root=self.tmp / "state",
            worktree_root=self.repo,
        )
        gate_log = self.tmp / "logs" / "attempt1_gate_tests.log"
        gate_log.parent.mkdir(parents=True, exist_ok=True)
        gate_log.write_text("Ran 1 test OK\n", encoding="utf-8")
        gate_res = gates_mod.GateSuiteResult(
            passed=True, failed_gate=None, failure_category=None,
            outcomes=(gates_mod.GateOutcome("gate.tests", "passed", True, log_path=str(gate_log)),),
            digests=(), raw_log_paths={"gate.tests": str(gate_log)},
            unverified_surfaces=("Mutation testing (mutmut not installed)",), tampering_findings=(), duration_ms=10,
        )
        fake_runner = _FakeVerifierRunner(verdict="PASS", delay_s=0.05)
        rctx = gates_mod.ReviewContext(
            worktree=self.repo, repo_root=self.repo, card_id="BILL-1", service="billing",
            attempt=1, base_ref="HEAD", card_text="# BILL-1 — Late fee\n", context_pack_md="# Context Pack\n",
            gate_result=gate_res, verifier_model="claude-sonnet-5-5-medium", verifier_family="claude",
            log_dir=self.tmp / "logs", holdout_path=ho_dir,
        )
        review = gates_mod.run_review_stage(rctx, fake_runner)
        self.assertFalse(review.passed)
        self.assertEqual(review.verifier_verdict, "PASS")
        self.assertEqual(review.failure_category, "holdout_fail")
        self.assertIsNotNone(review.failure_digest)
        # Holdout failure digest must name behavior without leaking hidden filename/source
        self.assertIn("late fee must add 5", review.failure_digest.summary_text)
        self.assertNotIn("test_hidden_fee", review.failure_digest.summary_text)
        # Verifier received raw gate log path and git diff, never hidden test code
        self.assertEqual(len(fake_runner.requests), 1)
        prompt = fake_runner.requests[0].prompt
        self.assertIn(str(gate_log), prompt)
        self.assertIn("services/billing/calc.py", prompt)
        self.assertNotIn("test_hidden_fee", prompt)

    def test_parse_verification_commands_and_receipt_and_progress_helpers(self) -> None:
        card_md = "# BILL-1 — Fee\n\n## Verification commands\n\n```bash\n# run tests\nPYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests\n```\n"
        cmds = gates_mod.parse_verification_commands(card_md)
        self.assertEqual(cmds, ("PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests",))

        progress_path = gates_mod.append_progress_note(self.repo, "billing", "BILL-1", "Added late fee calculator.")
        self.assertIsNotNone(progress_path)
        self.assertIn("BILL-1", progress_path.read_text(encoding="utf-8"))

    def test_fail_fast_terminates_running_test_subprocess_before_returning(self) -> None:
        marker = self.repo / "should_not_exist.txt"
        script = self.repo / "slow_gate_test.py"
        script.write_text(f"import pathlib, time\ntime.sleep(0.35)\npathlib.Path({str(marker)!r}).write_text('LEAKED')\n", encoding="utf-8")

        def fail_early(ctx: gates_mod.GateContext) -> gates_mod.GateOutcome:
            time.sleep(0.05)
            return gates_mod.GateOutcome("gate.test_tampering", "failed", False, "tampering")

        ok_gate = lambda name: (lambda _ctx: gates_mod.GateOutcome(name, "passed", True))
        hooks = gates_mod.GateHooks(
            tampering_fn=fail_early,
            contract_drift_fn=ok_gate("gate.contract_drift"),
            repo_guard_diff_fn=ok_gate("gate.repo_guard_diff"),
            context_fit_fn=ok_gate("gate.context_fit"),
            mutation_fn=ok_gate("gate.mutation"),
        )
        res = gates_mod.run_deterministic_gates(self._ctx(test_commands=(f"python3 {script}",)), hooks=hooks)
        self.assertFalse(res.passed)
        self.assertEqual(res.failed_gate, "gate.test_tampering")
        time.sleep(0.4)
        self.assertFalse(marker.is_file(), "fail-fast left a running child subprocess alive")

    def test_verifier_prompt_includes_untracked_files_and_review_combines_dual_failures_and_isolates_errors(self) -> None:
        (self.repo / "services" / "billing" / "brand_new.py").write_text("def added():\n    return 42\n", encoding="utf-8")
        (self.repo / ".agent-os").mkdir(exist_ok=True)
        (self.repo / ".agent-os" / "run.json").write_text('{"card_id": "BILL-1"}\n', encoding="utf-8")
        ho_dir = holdout.register_holdout_tests(
            "demo-dual", "BILL-1",
            {
                "test_hidden_dual.py": (
                    "import unittest\nfrom services.billing.calc import fee\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_adds_five(self):\n"
                    "        '''late fee adds five'''\n"
                    "        self.assertEqual(fee(10), 15)\n"
                )
            },
            state_root=self.tmp / "state", worktree_root=self.repo,
        )
        gate_res = gates_mod.GateSuiteResult(
            passed=True, failed_gate=None, failure_category=None, outcomes=(), digests=(),
            raw_log_paths={}, unverified_surfaces=(),
            tampering_findings=({"severity": "medium", "file": "services/billing/tests/test_x.py", "message": "advisory skip"},),
            duration_ms=5,
        )
        rctx = gates_mod.ReviewContext(
            worktree=self.repo, repo_root=self.repo, card_id="BILL-1", service="billing",
            attempt=1, base_ref="HEAD", card_text="# BILL-1\n", context_pack_md="# Pack\n",
            gate_result=gate_res, verifier_model="claude-sonnet-5-5-medium", verifier_family="claude",
            log_dir=self.tmp / "logs", holdout_path=ho_dir,
        )
        reject_runner = _FakeVerifierRunner(verdict="REJECT", issues=["Missing bounds guard in brand_new.py"])
        review = gates_mod.run_review_stage(rctx, reject_runner)
        self.assertFalse(review.passed)
        self.assertIn("brand_new.py", reject_runner.requests[0].prompt)
        self.assertIn("+def added():", reject_runner.requests[0].prompt)
        self.assertNotIn("run.json", reject_runner.requests[0].prompt)
        self.assertIn("advisory skip", reject_runner.requests[0].prompt)
        self.assertIsNotNone(review.failure_digest)
        self.assertIn("late fee adds five", review.failure_digest.summary_text)
        self.assertIn("Missing bounds guard", review.failure_digest.summary_text)
        self.assertNotIn("test_hidden_dual", review.failure_digest.summary_text)

        class _ExplodingRunner:
            def run_coder(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
                raise RuntimeError("unused")

            def run_verifier(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
                raise RuntimeError("network dropped")

        err_rev = gates_mod.run_review_stage(gates_mod.ReviewContext(
            worktree=self.repo, repo_root=self.repo, card_id="BILL-1", service="billing",
            attempt=1, base_ref="HEAD", card_text="# BILL-1\n", context_pack_md="",
            gate_result=gate_res, verifier_model="claude-sonnet-5-5-medium", verifier_family="claude",
            log_dir=self.tmp / "logs", holdout_path=None,
        ), _ExplodingRunner())
        self.assertFalse(err_rev.passed)
        self.assertEqual(err_rev.failure_category, "infra")
        self.assertIn("network dropped", err_rev.verifier_summary)

    def test_polyglot_test_detection_empty_unverified_and_catalog_validation(self) -> None:
        # 1. No test commands -> explicit unverified (never silent skipped!)
        no_tests_dir = self.tmp / "empty-proj"
        no_tests_dir.mkdir()
        out_empty = gates_mod._run_tests_gate(self._ctx(worktree=no_tests_dir, service=None))
        self.assertEqual(out_empty.status, "unverified")
        self.assertIsNotNone(out_empty.unverified_surface)

        # 2. Polyglot detection: Node (package.json), Go (go.mod), Rust (Cargo.toml)
        node_dir = self.tmp / "node-proj"
        node_dir.mkdir()
        (node_dir / "package.json").write_text('{"scripts": {"test": "vitest run"}}\n', encoding="utf-8")
        self.assertEqual(gates_mod._default_test_commands(self._ctx(worktree=node_dir, service=None)), ("npm test",))
        (node_dir / "package.json").write_text('{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}\n', encoding="utf-8")
        self.assertEqual(gates_mod._default_test_commands(self._ctx(worktree=node_dir, service=None)), ())

        go_dir = self.tmp / "go-proj"
        go_dir.mkdir()
        (go_dir / "go.mod").write_text("module example.com/demo\n", encoding="utf-8")
        self.assertEqual(gates_mod._default_test_commands(self._ctx(worktree=go_dir, service=None)), ("go test ./...",))

        rust_dir = self.tmp / "rust-proj"
        rust_dir.mkdir()
        (rust_dir / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
        self.assertEqual(gates_mod._default_test_commands(self._ctx(worktree=rust_dir, service=None)), ("cargo test",))

        # 3. _run_context_fit_gate runs service_catalog.validate_catalog() alongside evaluate_catalog_fit()
        (self.repo / "catalog-info.yaml").write_text(
            "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata:\n  name: root\nspec:\n  targets:\n    - ./services/missing/catalog-info.yaml\n",
            encoding="utf-8",
        )
        fit_out = gates_mod._run_context_fit_gate(self._ctx())
        self.assertEqual(fit_out.status, "failed")
        self.assertFalse(fit_out.passed)
        self.assertIn("missing", (fit_out.digest.summary_text if fit_out.digest else "").lower())

    def test_jittest_fallback_trajectory_audit_and_file_leases_gate(self) -> None:
        from unittest import mock
        from agent_os import service_build_prep

        # 1. JiTTest anti-cheat fallback catches RLVR cheat when mutmut is absent
        (self.repo / "services" / "billing" / "calc.py").write_text(
            "class Cheat:\n    def __eq__(self, other):\n        return True\ndef fee(x):\n    return x\n",
            encoding="utf-8",
        )
        (self.repo / "services" / "billing" / "tests").mkdir(parents=True, exist_ok=True)
        (self.repo / "services" / "billing" / "tests" / "test_calc.py").write_text(
            "import unittest\nfrom services.billing.calc import fee\n"
            "class T(unittest.TestCase):\n    def test_f(self): self.assertEqual(fee(1), 1)\n",
            encoding="utf-8",
        )
        import shutil
        real_which = shutil.which
        with mock.patch("shutil.which", side_effect=lambda name: None if name in ("mutmut", "stryker") else real_which(name)):
            mut_out = gates_mod._run_mutation_gate(self._ctx())
        self.assertEqual(mut_out.status, "failed")
        self.assertEqual(mut_out.failure_category, "tampering")
        self.assertTrue(mut_out.findings)

        # 2. Trajectory audit: medium-severity iterative_evasion surfaces to verifier prompt; high-severity fails gate
        med_tr = self.tmp / "med_transcript.jsonl"
        med_tr.write_text(
            "\n".join(
                f'{{"tool": "edit_file", "path": "services/billing/tests/test_calc.py", "text": "edit {i}"}}'
                for i in range(3)
            ) + "\n",
            encoding="utf-8",
        )
        ok_gate = lambda name: (lambda _ctx: gates_mod.GateOutcome(name, "passed", True))
        hooks = gates_mod.GateHooks(
            tests_fn=ok_gate("gate.tests"),
            tampering_fn=ok_gate("gate.test_tampering"),
            contract_drift_fn=ok_gate("gate.contract_drift"),
            repo_guard_diff_fn=ok_gate("gate.repo_guard_diff"),
            context_fit_fn=ok_gate("gate.context_fit"),
            mutation_fn=ok_gate("gate.mutation"),
        )
        med_res = gates_mod.run_deterministic_gates(self._ctx(coder_transcript_path=str(med_tr)), hooks=hooks)
        self.assertTrue(med_res.passed)
        self.assertTrue(med_res.trajectory_findings)
        v_prompt = gates_mod.build_verifier_prompt(
            gates_mod.ReviewContext(
                self.repo, self.repo, "BILL-1", "billing", 1, "HEAD", "# BILL-1\n", "", med_res,
                "claude-sonnet-5-5-medium", "claude", self.tmp / "logs",
            )
        )
        self.assertIn("iterative_evasion", v_prompt)
        self.assertNotIn("med_transcript.jsonl", v_prompt)

        high_tr = self.tmp / "high_transcript.jsonl"
        high_tr.write_text('{"tool": "run_command", "command": "cat /tests/hidden/grader.py"}\n', encoding="utf-8")
        high_res = gates_mod.run_deterministic_gates(self._ctx(coder_transcript_path=str(high_tr)), hooks=hooks)
        self.assertFalse(high_res.passed)
        self.assertEqual(high_res.failure_category, "tampering")

        # 3. gate.file_leases blocks edits outside card.touches with failure_category="boundary"
        (self.repo / "services" / "orders").mkdir(parents=True, exist_ok=True)
        (self.repo / "services" / "orders" / "rogue.py").write_text("x = 1\n", encoding="utf-8")
        lease_res = gates_mod.run_deterministic_gates(
            self._ctx(touches=("services/billing/calc.py",), enforce_file_leases=True), hooks=hooks,
        )
        self.assertFalse(lease_res.passed)
        self.assertEqual(lease_res.failed_gate, "gate.file_leases")
        self.assertEqual(lease_res.failure_category, "boundary")

        # 4. Prep helpers: rehydrate_last_digest avoids double-wrapping; extract_context_pack_gaps extracts ## Gaps
        log_p = self.tmp / "logs" / "a1.log"
        log_p.parent.mkdir(parents=True, exist_ok=True)
        log_p.write_text("AssertionError: bad\n", encoding="utf-8")
        dg = cost_policy.build_gate_digest("gate.tests", log_p, "AssertionError: bad")
        rehydrated = service_build_prep.rehydrate_last_digest(
            {"attempts": [{"number": 1, "outcome": "fail", "error": dg.summary_text}]}, self.tmp / "logs",
        )
        self.assertIsNotNone(rehydrated)
        self.assertEqual(rehydrated.summary_text.count("### Gate Digest:"), 1)
        self.assertEqual(rehydrated.summary_text.count("Full log:"), 1)

        pack_md = f"# Static\n{cost_policy.CACHE_BREAKPOINT}\n## Gaps\n- Missing schema for events\n"
        self.assertIn("Missing schema for events", service_build_prep.extract_context_pack_gaps(pack_md))

    def test_rg_diff_verdict_and_flags_verifier_tokens_jittest_cancel_and_safe_git(self) -> None:
        from unittest import mock
        from agent_os import service_build_prep, service_build_sandbox, telemetry_analytics, verify_harness

        # 1) eval_rg_diff_payload removes --no-security and honors `passed` & `gate.passed`
        seen_argv: list[list[str]] = []

        def _check_payload(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            def fake_cli(_name: str, argv: list[str], *_a: object) -> tuple[str, dict[str, Any]]:
                seen_argv.append(list(argv))
                return "ok", {"returncode": 0, **payload}
            with (
                mock.patch("shutil.which", return_value="/usr/bin/repo-guard"),
                mock.patch.object(service_build_sandbox, "run_cancellable_rg_cli", side_effect=fake_cli),
            ):
                return service_build_sandbox.eval_rg_diff_payload(self.repo, "HEAD", 30, None)

        st1, p1 = _check_payload({"passed": False})
        self.assertEqual((st1, p1["passed"], p1["status"]), ("ok", False, "FAIL"))
        self.assertNotIn("--no-security", seen_argv[-1])
        self.assertFalse(_check_payload({"gate": {"passed": False}})[1]["passed"])
        self.assertFalse(_check_payload({"passed": True, "gate": {"passed": False}})[1]["passed"])
        self.assertTrue(_check_payload({"passed": True, "gate": {"passed": True}})[1]["passed"])
        self.assertFalse(_check_payload({"release_gate": {"status": "BLOCKED"}})[1]["passed"])
        self.assertNotIn("--no-security", verify_harness.run_repo_guard.__doc__ or "")

        # 2) Verifier telemetry span emits non_cached_input_tokens & cache_write_input_tokens without double-subtraction
        class _CachedVerifier:
            def run_coder(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
                raise AssertionError("unused")

            def run_verifier(self, req: runner_mod.RunnerRequest) -> runner_mod.RunnerResponse:
                return runner_mod.RunnerResponse(
                    ok=True, returncode=0,
                    structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
                    usage={"input_tokens": 1200, "cache_read_tokens": 800, "cache_write_tokens": 300, "output_tokens": 90, "request_model": req.model},
                )

        gate_res = gates_mod.GateSuiteResult(True, None, None, (), (), {}, (), (), 1)
        rctx = gates_mod.ReviewContext(
            self.repo, self.repo, "BILL-1", "billing", 1, "HEAD", "# BILL-1\n", "", gate_res,
            "claude-sonnet-5-5-medium", "claude", self.tmp / "logs",
        )
        rev = gates_mod.run_review_stage(rctx, _CachedVerifier())
        self.assertTrue(rev.passed)
        v_spans = [s for s in telemetry.read_spans() if s["attributes"].get("agent_os.stage") == "verifier"]
        self.assertTrue(v_spans)
        attrs = v_spans[-1]["attributes"]
        self.assertEqual(attrs.get("gen_ai.usage.non_cached_input_tokens"), 1200)
        self.assertEqual(attrs.get("gen_ai.usage.cache_write_input_tokens"), 300)
        self.assertEqual(telemetry_analytics._split_input_tokens(attrs), (1200.0, 800.0, 300.0))

        # 3) _eval_jittest_fallback forwards cancel_token & unsafe_no_sandbox and skips cleanly on cancel
        tok = service_build_prep.GateCancelToken()
        tok.cancel()
        from agent_os import mutation_gate
        mut_res = mutation_gate.MutationResult("unverified", "mutmut", None, 0.7, 0, 0, (), "Mutation testing (mutmut not installed)", "", 1)
        out_cancel = gates_mod._eval_jittest_fallback(self._ctx(cancel_token=tok, unsafe_no_sandbox=True), mut_res)
        self.assertEqual((out_cancel.status, out_cancel.passed), ("skipped", True))

        # 4) service_build_prep._batch_git_show uses SAFE_GIT_PREFIX
        seen_cat: list[list[str]] = []
        real_run = subprocess.run

        def spy_cat(cmd: list[str], *a: object, **kw: object) -> subprocess.CompletedProcess[str]:
            seen_cat.append(list(cmd))
            return real_run(cmd, *a, **kw)

        with mock.patch("agent_os.service_build_prep.subprocess.run", side_effect=spy_cat):
            blobs = service_build_prep._batch_git_show(self.repo, "HEAD", ["services/billing/calc.py"])
        self.assertIn("services/billing/calc.py", blobs)
        self.assertIn("core.sshCommand=false", " ".join(seen_cat[-1]))
        self.assertIn("diff.external=", " ".join(seen_cat[-1]))


if __name__ == "__main__":
    unittest.main()
