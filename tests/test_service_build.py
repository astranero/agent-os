"""Behavioral tests for `agent_os.service_build` (deterministic state machine, 3-strike ladder, CLI)."""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    context_fit,
    coordinator,
    cost_policy,
    holdout,
    quota_scheduler,
    run_ledger,
    service_build,
    service_build_gates,
    service_build_runner,
    service_scaffold,
    telemetry,
)


def _make_ready_card(card_id: str, service: str, touches: list[str], depends_on: list[str] | None = None, verify_cmd: str = "") -> str:
    deps = ", ".join(depends_on or [])
    touch_s = ", ".join(touches)
    cmd = verify_cmd or f"PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s services/{service}/tests"
    return (
        f"# {card_id} — Implement {card_id}\n\n"
        "## User story\n\nAs a billing operator, I want deterministic feature behavior, so that accounts stay accurate.\n\n"
        f"## Scope\n\nImplement {card_id} inside `services/{service}/`.\n\n"
        "## Non-goals\n\nUnrelated services.\n\n"
        "## Acceptance criteria\n\n```gherkin\nFeature: Service capability\n\n"
        f"  Scenario: {card_id} succeeds\n    Given valid input\n    When the operation runs\n    Then the expected result is returned\n\n"
        f"  @failure\n  Scenario: {card_id} rejects invalid input\n    Given invalid input\n    When the operation runs\n    Then an error is returned\n```\n\n"
        f"## Contract\n\n`services/{service}/contracts/openapi.yaml`\n\n"
        "## Test plan\n\nUnit and contract tests.\n\n"
        "## Security impact\n\nNone; input validated.\n\n"
        f"## Dependencies\n\nNone.\n\ndepends_on: [{deps}]\ntouches: [{touch_s}]\n\n"
        "## Reuse and cost\n\nDecision: existing\nAlternatives checked: stdlib only.\n\n"
        f"## Verification commands\n\n```bash\n{cmd}\n```\n\n"
        "## Traceability\n\n| Acceptance criterion | Test | Result |\n|---|---|---|\n"
        f"| {card_id} succeeds | services/{service}/tests/test_app.py:1 | Pending |\n"
        f"| {card_id} rejects invalid input | services/{service}/tests/test_app.py:10 | Pending |\n"
    )


def _init_catalog_repo(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), check=True)
    service_scaffold.scaffold_service(
        root, service_scaffold.ServiceSpec(name="billing", kind="http", lang="py", topology="modular-monolith", system="fin-sys")
    )
    (root / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return 0\n", encoding="utf-8")
    (root / "services" / "billing" / "tests" / "test_app.py").write_text(
        "import unittest\nfrom services.billing.app import late_fee\n"
        "class AppTests(unittest.TestCase):\n"
        "    def test_late_fee(self):\n        self.assertEqual(late_fee(100), 10)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=str(root), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial scaffold"], cwd=str(root), check=True)


def _passing_gate_hooks(tests_fn: Any = None) -> service_build_gates.GateHooks:
    def _ok(name: str):
        def _fn(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            log_p = ctx.log_dir / f"attempt{ctx.attempt}_{name.replace('.', '_')}.log"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            log_p.write_text(f"{name}: ok\n", encoding="utf-8")
            with telemetry.span(name, card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt):
                return service_build_gates.GateOutcome(name, "passed", True, log_path=str(log_p))
        return _fn

    return service_build_gates.GateHooks(
        tests_fn=tests_fn,
        tampering_fn=_ok("gate.test_tampering"),
        contract_drift_fn=_ok("gate.contract_drift"),
        repo_guard_diff_fn=_ok("gate.repo_guard_diff"),
        mutation_fn=_ok("gate.mutation"),
    )


class _ScriptedRunner:
    def __init__(self, coder_fn: Any, verifier_fn: Any) -> None:
        self._coder_fn = coder_fn
        self._verifier_fn = verifier_fn
        self.coder_requests: list[service_build_runner.RunnerRequest] = []
        self.verifier_requests: list[service_build_runner.RunnerRequest] = []

    def run_coder(self, req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
        self.coder_requests.append(req)
        return self._coder_fn(req)

    def run_verifier(self, req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
        self.verifier_requests.append(req)
        return self._verifier_fn(req)


class ServiceBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_env = dict(os.environ)
        os.environ["AGENT_OS_STATE_DIR"] = str(self.tmp / "state")
        os.environ["AGENT_OS_TELEMETRY_DIR"] = str(self.tmp / "telemetry")
        self.repo = self.tmp / "repo"
        _init_catalog_repo(self.repo)
        self.cards_dir = self.repo / "cards"
        self.cards_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def _healthy_quota(self, family: str) -> quota_scheduler.QuotaDecision:
        snap = quota_scheduler.parse_agy_usage(
            "Gemini  Five hour limit remaining  80%  2026-12-30 12:00 UTC\n"
            "Claude  Five hour limit remaining  75%  2026-12-30 12:00 UTC\n"
        )
        return quota_scheduler.check_quota(family, snapshot=snap)

    def test_strict_mode_refuses_tier2_lever_before_running_card(self) -> None:
        card_path = self.cards_dir / "BILL-1.md"
        card_path.write_text(_make_ready_card("BILL-1", "billing", ["services/billing/app.py"]), encoding="utf-8")
        spec = service_build.load_cards(self.repo, self.cards_dir)[0]
        runner = _ScriptedRunner(lambda r: None, lambda r: None)
        cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir,
            base_branch="main",
            cost_mode="strict",
            requested_levers=("fresh_card_context", "lower_reasoning_effort"),
            quota_checker=self._healthy_quota,
            gate_hooks=_passing_gate_hooks(),
        )
        with self.assertRaises(cost_policy.CostPolicyError):
            service_build.run_card_lifecycle(self.repo, spec, runner, config=cfg)
        self.assertEqual(len(runner.coder_requests), 0)

    def test_happy_path_merges_promotes_holdout_updates_progress_and_writes_receipt(self) -> None:
        card_path = self.cards_dir / "BILL-1.md"
        card_path.write_text(_make_ready_card("BILL-1", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add card"], cwd=str(self.repo), check=True)

        holdout.register_holdout_tests(
            self.repo.name,
            "BILL-1",
            {
                "test_hidden_late_fee.py": (
                    "import unittest\nfrom services.billing.app import late_fee\n"
                    "class HiddenTests(unittest.TestCase):\n"
                    "    def test_ten_percent(self):\n        self.assertEqual(late_fee(200), 20)\n"
                )
            },
            state_root=self.tmp / "state",
            worktree_root=self.repo,
        )

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (req.cwd / "services" / "billing" / "app.py").write_text(
                "def late_fee(amount):\n    return amount // 10\n", encoding="utf-8"
            )
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={
                    "status": "done", "diff_stat": "1 file changed", "tests": ["unittest: ok"],
                    "receipt": "passed", "needs_human": False, "summary": "Implemented 10% late fee.",
                },
                usage={"input_tokens": 3000, "cache_read_tokens": 9000, "output_tokens": 250, "request_model": req.model},
            )

        def verifier(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "Clean."},
            )

        runner = _ScriptedRunner(coder, verifier)
        cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", state_root=self.tmp / "state",
            quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
        )
        res = service_build.run_build(self.repo, self.cards_dir, runner=runner, config=cfg)
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.completed, ("BILL-1",))
        self.assertIn("return amount // 10", (self.repo / "services" / "billing" / "app.py").read_text(encoding="utf-8"))
        self.assertIn("BILL-1", (self.repo / "services" / "billing" / "PROGRESS.md").read_text(encoding="utf-8"))
        promoted = list((self.repo / "services" / "billing" / "tests" / "acceptance").rglob("test_hidden_late_fee.py"))
        self.assertEqual(len(promoted), 1)
        ledger = run_ledger.load_run(self.repo, "BILL-1")
        self.assertIsNotNone(ledger)
        self.assertEqual(ledger["status"], "completed")
        self.assertTrue(Path(ledger["receipt_path"]).is_file())

    def test_diversified_3_strike_ladder_skips_verifier_on_red_gate_switches_family_and_escalates(self) -> None:
        card_path = self.cards_dir / "BILL-2.md"
        card_path.write_text(_make_ready_card("BILL-2", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-2"], cwd=str(self.repo), check=True)

        coder_secret_trace = "SECRET_CODER_CHAIN_OF_THOUGHT_DO_NOT_LEAK"

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            if req.attempt == 1:
                # Attempt 1 leaves broken code so gate.tests fails (verifier must NOT run!)
                (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return 0\n", encoding="utf-8")
            else:
                # Attempt 2 & 3 pass tests, but verifier will reject
                (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                raw_stdout=coder_secret_trace,
                structured_output={
                    "status": "done", "diff_stat": "1 file changed", "tests": [],
                    "receipt": "attempted", "needs_human": False, "summary": f"Attempt {req.attempt} {coder_secret_trace}",
                },
            )

        def verifier(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            # Verifier must NEVER see coder reasoning trace
            self.assertNotIn(coder_secret_trace, req.prompt)
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={
                    "verdict": "REJECT", "issues": ["Missing negative amount guard."],
                    "tampering_checked": True, "summary": "Rejecting due to missing guard.",
                },
            )

        runner = _ScriptedRunner(coder, verifier)
        cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main",
            quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
        )
        spec = service_build.load_cards(self.repo, self.cards_dir)[0]
        outcome = service_build.run_card_lifecycle(self.repo, spec, runner, config=cfg)
        self.assertEqual(outcome.status, "escalated")
        self.assertTrue(outcome.needs_human)
        self.assertIsNotNone(outcome.escalation_packet)
        self.assertEqual(len(runner.coder_requests), 3)
        # Verifier ran ONLY on Attempt 2 and Attempt 3 (skipped when Attempt 1 failed deterministic gates!)
        self.assertEqual(len(runner.verifier_requests), 2)
        # Attempt 2 received stripped failure digest & contrarian prompt, ZERO coder reasoning trace
        p1_head = runner.coder_requests[0].prompt.split(cost_policy.CACHE_BREAKPOINT, 1)[0]
        p2_head = runner.coder_requests[1].prompt.split(cost_policy.CACHE_BREAKPOINT, 1)[0]
        p3_head = runner.coder_requests[2].prompt.split(cost_policy.CACHE_BREAKPOINT, 1)[0]
        self.assertEqual(p1_head, p2_head)
        self.assertEqual(p2_head, p3_head)
        self.assertIn("Full log:", runner.coder_requests[1].prompt)
        self.assertNotIn(coder_secret_trace, runner.coder_requests[1].prompt)
        # Attempt 3 switched model family (gemini -> claude)
        self.assertEqual(runner.coder_requests[0].model_family, "gemini")
        self.assertEqual(runner.coder_requests[1].model_family, "gemini")
        self.assertEqual(runner.coder_requests[2].model_family, "claude")
        # Verifier stayed strictly opposite of coder family
        self.assertEqual(runner.verifier_requests[0].model_family, "claude")
        self.assertEqual(runner.verifier_requests[1].model_family, "gemini")
        ledger = run_ledger.load_run(self.repo, "BILL-2")
        self.assertEqual(ledger["status"], "escalated")

    def test_quota_pause_and_resume_via_build_next_and_kill_recovery(self) -> None:
        card_path = self.cards_dir / "BILL-3.md"
        card_path.write_text(_make_ready_card("BILL-3", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-3"], cwd=str(self.repo), check=True)

        low_snap = quota_scheduler.parse_agy_usage(
            "Gemini  Five hour limit remaining  10%  2026-12-30 14:00 UTC\n"
            "Claude  Five hour limit remaining  80%  2026-12-30 14:00 UTC\n"
        )
        low_quota = lambda fam: quota_scheduler.check_quota(fam, snapshot=low_snap)

        def coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "1 file", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "done"},
            )

        verifier = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0,
            structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        runner = _ScriptedRunner(coder, verifier)
        paused_cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", quota_checker=low_quota, gate_hooks=_passing_gate_hooks(),
        )
        out1 = service_build.run_next(self.repo, self.cards_dir, runner=runner, config=paused_cfg)
        self.assertIsNotNone(out1)
        self.assertEqual(out1.status, "quota_pause")
        self.assertEqual(out1.reset_at, "2026-12-30T14:00:00Z")
        self.assertEqual(run_ledger.load_run(self.repo, "BILL-3")["status"], "quota_pause")

        # After quota resets, `build next` resumes same card cleanly without duplicate claim
        resumed_cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
        )
        out2 = service_build.run_next(self.repo, self.cards_dir, runner=runner, config=resumed_cfg)
        self.assertIsNotNone(out2)
        self.assertEqual(out2.status, "completed")
        self.assertEqual(run_ledger.load_run(self.repo, "BILL-3")["status"], "completed")

    def test_cli_plan_status_report_and_emit_workflow(self) -> None:
        (self.cards_dir / "BILL-1.md").write_text(_make_ready_card("BILL-1", "billing", ["services/billing/app.py"]), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = service_build.main(["plan", "--root", str(self.repo), "--cards-dir", str(self.cards_dir), "--json"])
        self.assertEqual(rc, 0)
        plan_json = json.loads(buf.getvalue())
        self.assertEqual(plan_json["waves"], [["BILL-1"]])

        wf_buf = io.StringIO()
        with redirect_stdout(wf_buf):
            rc_wf = service_build.main(["emit-workflow", "--root", str(self.repo), "--cards-dir", str(self.cards_dir)])
        self.assertEqual(rc_wf, 0)
        ast.parse(wf_buf.getvalue())

        rep_buf = io.StringIO()
        with redirect_stdout(rep_buf):
            rc_rep = service_build.main(["report", "--root", str(self.repo), "--dir", str(self.tmp / "telemetry"), "--json"])
        self.assertEqual(rc_rep, 0)
        self.assertIn("buckets", json.loads(rep_buf.getvalue()))

    def test_filename_id_mismatch_needs_human_escalation_and_escalated_build_next_guard(self) -> None:
        # Card filename stem differs from heading card_id -> completes cleanly without ledger key mismatch
        (self.cards_dir / "01-late-fee.md").write_text(
            _make_ready_card("BILL-12", "billing", ["services/billing/app.py"], verify_cmd="python3 -c 'pass'"),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add mismatched card"], cwd=str(self.repo), check=True)
        ok_coder = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0,
            structured_output={"status": "done", "diff_stat": "0", "tests": [], "receipt": "ok", "needs_human": False, "summary": "done"},
        )
        ok_ver = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0, structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        cfg = service_build.BuildConfig(cards_dir=self.cards_dir, base_branch="main", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks())
        res = service_build.run_build(self.repo, self.cards_dir, runner=_ScriptedRunner(ok_coder, ok_ver), config=cfg)
        self.assertEqual((res.status, res.completed), ("completed", ("BILL-12",)))

        # Coder needs_human transitions ledger to escalated AND subsequent build next does not crash or re-claim
        (self.cards_dir / "BILL-NH.md").write_text(_make_ready_card("BILL-NH", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-NH"], cwd=str(self.repo), check=True)
        nh_coder = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0,
            structured_output={"status": "needs_human", "diff_stat": "", "tests": [], "receipt": "", "needs_human": True, "summary": "spec conflict"},
        )
        nh_out = service_build.run_next(self.repo, self.cards_dir, runner=_ScriptedRunner(nh_coder, ok_ver), config=cfg)
        self.assertEqual((nh_out.status, nh_out.needs_human), ("escalated", True))
        self.assertEqual(run_ledger.load_run(self.repo, "BILL-NH")["status"], "escalated")
        again = service_build.run_next(self.repo, self.cards_dir, runner=_ScriptedRunner(ok_coder, ok_ver), config=cfg)
        self.assertEqual((again.status, again.needs_human), ("escalated", True))

    def test_attempt3_claude_weekly_pause_reset_at_and_resume_rehydrates_digest_and_primary_family(self) -> None:
        (self.cards_dir / "BILL-A3.md").write_text(_make_ready_card("BILL-A3", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-A3"], cwd=str(self.repo), check=True)
        snap = quota_scheduler.parse_agy_usage(
            "Gemini  Five hour limit remaining  80%  2026-12-30 14:00 UTC\n"
            "Claude  Weekly limit remaining     0%   2027-01-05 00:00 UTC\n"
            "Claude  Five hour limit remaining  disabled\n"
        )
        fail_coder = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0,
            structured_output={"status": "done", "diff_stat": "0", "tests": [], "receipt": "", "needs_human": False, "summary": "unchanged"},
        )
        ok_ver = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0, structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        cfg_pause = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main",
            quota_checker=lambda fam: quota_scheduler.check_quota(fam, snapshot=snap), gate_hooks=_passing_gate_hooks(),
        )
        out1 = service_build.run_next(self.repo, self.cards_dir, runner=_ScriptedRunner(fail_coder, ok_ver), config=cfg_pause)
        self.assertEqual((out1.status, out1.reset_at), ("quota_pause", "2027-01-05T00:00:00Z"))

        def fix_a3(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return fail_coder(req)

        runner2 = _ScriptedRunner(fix_a3, ok_ver)
        cfg_ok = service_build.BuildConfig(cards_dir=self.cards_dir, base_branch="main", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks())
        out2 = service_build.run_next(self.repo, self.cards_dir, runner=runner2, config=cfg_ok)
        self.assertEqual((out2.status, out2.attempts), ("completed", 3))
        self.assertEqual(runner2.coder_requests[0].model_family, "claude")
        self.assertIn("Full log:", runner2.coder_requests[0].prompt)
        self.assertIn("cross-family", runner2.coder_requests[0].prompt.lower())

        # Routing policy primary family (`claude`) is respected by `run_build`'s scheduler quota callback
        pol_path = self.repo / ".ai" / "policies" / "model-routing.yaml"
        pol_path.parent.mkdir(parents=True, exist_ok=True)
        pol_path.write_text(
            "version: 0.1.0\nthresholds: {five_hour_pause_pct: 15, max_parallel_default: 4}\n"
            "roles:\n  service-coder:\n    primary: {model: claude-sonnet-5-5-medium, family: claude}\n"
            "    attempt_3_fallback: {model: gemini-4-neon-medium, family: gemini}\n"
            "  service-verifier:\n    by_coder_family:\n"
            "      claude: {model: gemini-4-neon-medium, family: gemini}\n"
            "      gemini: {model: claude-sonnet-5-5-medium, family: claude}\n",
            encoding="utf-8",
        )
        seen_fams: list[str] = []
        def track_q(fam: str) -> quota_scheduler.QuotaDecision:
            seen_fams.append(fam)
            return self._healthy_quota(fam)
        (self.cards_dir / "BILL-CL.md").write_text(_make_ready_card("BILL-CL", "billing", ["services/billing/x.py"], verify_cmd="python3 -c 'pass'"), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "claude primary"], cwd=str(self.repo), check=True)
        res_cl = service_build.run_build(
            self.repo, self.cards_dir, runner=_ScriptedRunner(fail_coder, ok_ver),
            config=service_build.BuildConfig(cards_dir=self.cards_dir, base_branch="main", quota_checker=track_q, gate_hooks=_passing_gate_hooks()),
        )
        self.assertEqual(res_cl.status, "completed")
        self.assertTrue(seen_fams and all(f == "claude" for f in seen_fams))

    def test_post_rebase_red_gate_blocks_merge_without_holdout_leak_and_cli_error_paths(self) -> None:
        (self.cards_dir / "BILL-RB.md").write_text(_make_ready_card("BILL-RB", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-RB"], cwd=str(self.repo), check=True)
        holdout.register_holdout_tests(
            self.repo.name, "BILL-RB",
            {"test_secret_rb.py": "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n"},
            state_root=self.tmp / "state", worktree_root=self.repo,
        )

        def post_rebase_break_coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (self.repo / "services" / "billing" / "tests" / "test_main_extra.py").write_text(
                "import unittest\nfrom services.billing.app import late_fee\n"
                "class MainT(unittest.TestCase):\n    def test_20(self): self.assertEqual(late_fee(100), 20)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "services/billing/tests/test_main_extra.py"], cwd=str(self.repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "sibling card merged"], cwd=str(self.repo), check=True)
            (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "1", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "done"},
            )

        ok_ver = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0, structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        res = service_build.run_build(
            self.repo, self.cards_dir, runner=_ScriptedRunner(post_rebase_break_coder, ok_ver),
            config=service_build.BuildConfig(
                cards_dir=self.cards_dir, base_branch="main", max_attempts=1,
                state_root=self.tmp / "state", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
            ),
        )
        self.assertEqual(res.status, "escalated")
        self.assertIn("return 0", (self.repo / "services" / "billing" / "app.py").read_text(encoding="utf-8"))
        self.assertFalse(list(Path(res.outcomes["BILL-RB"].worktree_path).rglob("test_secret_rb.py")))

        # CLI edge paths: status, record (incl. RetryCapError), --parallel 0, red fit exit 1, non-git error
        st_buf = io.StringIO()
        with redirect_stdout(st_buf):
            self.assertEqual(service_build.main(["status", "--root", str(self.repo), "--json"]), 0)
        self.assertTrue(json.loads(st_buf.getvalue()))
        coordinator.abort_run(self.repo, "BILL-RB", "reset for record test")
        coordinator.claim_card(self.repo, str(self.cards_dir / "BILL-RB.md"), "service-coder", coordinator.ClaimOptions(max_attempts=1))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(service_build.main(["record", "BILL-RB", "--root", str(self.repo), "--hypothesis", "h1", "--outcome", "fail"]), 1)
            self.assertEqual(service_build.main(["plan", "--root", str(self.repo), "--cards-dir", str(self.cards_dir), "--parallel", "0"]), 1)
        (self.repo / "services" / "billing" / "contracts" / "huge.yaml").write_text("k: " + ("a" * 150_000), encoding="utf-8")
        with mock.patch.object(context_fit, "_get_bpe_encoder", return_value=None), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(service_build.main(["plan", "--root", str(self.repo), "--cards-dir", str(self.cards_dir)]), 1)

    def test_claim_or_resume_honors_explicit_base_branch_over_current_head(self) -> None:
        (self.cards_dir / "BILL-BASE.md").write_text(
            _make_ready_card("BILL-BASE", "billing", ["services/billing/app.py"]), encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-BASE"], cwd=str(self.repo), check=True)
        main_sha = subprocess.run(
            ["git", "rev-parse", "main"], cwd=str(self.repo), capture_output=True, text=True, check=True,
        ).stdout.strip()

        subprocess.run(["git", "checkout", "-q", "-b", "feature"], cwd=str(self.repo), check=True)
        (self.repo / "feature_only.txt").write_text("feature commit\n", encoding="utf-8")
        subprocess.run(["git", "add", "feature_only.txt"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "feature divergence"], cwd=str(self.repo), check=True)
        feature_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(self.repo), capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertNotEqual(main_sha, feature_sha)

        spec = service_build.load_cards(self.repo, self.cards_dir)[0]
        cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", state_root=self.tmp / "state",
            worktree_base=self.tmp / "wts", quota_checker=self._healthy_quota,
        )
        _run, wt = service_build._claim_or_resume(self.repo, spec, "main", cfg)
        wt_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(wt), capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(wt_sha, main_sha)
        self.assertFalse((wt / "feature_only.txt").exists())

    def test_pilot_p1_worktree_node_modules_symlink_bundled_policy_and_failed_propagation(self) -> None:
        # 1. Bundled role-permissions fallback works when .ai/cards exists alongside catalog-info.yaml
        (self.repo / ".ai" / "policies" / "role-permissions.yaml").unlink(missing_ok=True)
        (self.repo / ".ai" / "cards").mkdir(parents=True, exist_ok=True)
        (self.repo / "node_modules" / "vitest").mkdir(parents=True)
        card_file = self.repo / ".ai" / "cards" / "BILL-P1.md"
        card_file.write_text(_make_ready_card("BILL-P1", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", ".ai/cards/BILL-P1.md"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-P1"], cwd=str(self.repo), check=True)

        spec = service_build.load_cards(self.repo, self.repo / ".ai" / "cards")[0]
        cfg = service_build.BuildConfig(
            cards_dir=self.repo / ".ai" / "cards", base_branch="main", state_root=self.tmp / "state",
            worktree_base=self.tmp / "wts-p1", quota_checker=self._healthy_quota,
        )
        _run, wt = service_build._claim_or_resume(self.repo, spec, "main", cfg)
        self.assertTrue((wt / "node_modules").is_dir())
        self.assertTrue((wt / "node_modules" / "vitest").is_dir())
        st = subprocess.run(["git", "status", "--porcelain"], cwd=str(wt), capture_output=True, text=True, check=True).stdout
        self.assertNotIn("node_modules", st)

        # 2. Scheduler-level exceptions propagate into BuildRunResult.failed (never status='completed')
        from agent_os import parallel_scheduler

        sched_res = parallel_scheduler.ScheduleRunResult(
            status="failed", completed=(), failed=("BILL-BOOM",), paused=(), blocked=(),
            results={}, critical_path=(), max_concurrency_observed=1, concurrency_history=(1,),
            total_queue_wait_ms=0, total_lock_wait_ms=0, total_quota_wait_ms=0,
        )
        built = service_build._make_build_run_result({}, sched_res, ())
        self.assertEqual(built.status, "failed")
        self.assertEqual(built.failed, ("BILL-BOOM",))

    def test_agy_runner_replaces_cumulative_context_with_per_turn_transcript_metrics(self) -> None:
        conv_dir = self.tmp / "convs"
        tpath = conv_dir / "conv-p1" / "transcript_full.jsonl"
        tpath.parent.mkdir(parents=True)
        tpath.write_text(
            "\n".join([
                json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-helium-low",
                            "input_tokens": 22000, "cache_read_tokens": 0, "output_tokens": 300}),
                json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "model": "gemini-helium-low",
                            "input_tokens": 12000, "cache_read_tokens": 28000, "output_tokens": 400}),
            ]) + "\n",
            encoding="utf-8",
        )
        fake_stdout = json.dumps({
            "conversation_id": "conv-p1",
            "model": "gemini-helium-low",
            "usage": {"input_tokens": 34000, "cache_read_tokens": 28000, "output_tokens": 700},
            "structured_output": {"status": "done", "diff_stat": "1 file", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "done"},
        })
        def _fake_sub(_cmd, _cwd, _env, _timeout):
            return subprocess.CompletedProcess(["agy"], 0, stdout=fake_stdout, stderr="")

        runner = service_build_runner.AgyHeadlessRunner(
            schema_dir=self.tmp / "schemas", conversations_dir=conv_dir,
            telemetry_dir=self.tmp / "tel-p1", subprocess_runner=_fake_sub,
        )
        req = service_build_runner.RunnerRequest(
            role="service-coder", agent_name="service-coder", model="gemini-helium-low", model_family="gemini",
            prompt="test", cwd=self.repo, log_path=self.tmp / "coder.log", card_id="GT-P1-01", service="adapters",
        )
        resp = runner.run_coder(req)
        self.assertTrue(resp.ok)
        self.assertEqual(resp.usage["initial_context_tokens"], 22000)
        self.assertEqual(resp.usage["peak_context_tokens"], 40000)

    def test_multi_wave_dag_resume_and_wave2_fresh_prefix_snapshot_sees_wave1_code(self) -> None:
        # 1. Pre-completed Wave 1 card A in ledger + Wave 2 card B depending on A resumes without SchedulerError
        (self.cards_dir / "BILL-A.md").write_text(_make_ready_card("BILL-A", "billing", ["services/billing/app.py"]), encoding="utf-8")
        (self.cards_dir / "BILL-B.md").write_text(
            _make_ready_card("BILL-B", "billing", ["services/billing/app.py"], depends_on=["BILL-A"]), encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add wave cards"], cwd=str(self.repo), check=True)

        # Mark BILL-A completed in ledger
        coordinator.claim_card(self.repo, str(self.cards_dir / "BILL-A.md"), "service-coder")
        rec = self.tmp / "a_receipt.md"
        rec.write_text("# PASS\n", encoding="utf-8")
        coordinator.complete_run(self.repo, "BILL-A", rec)

        ran_cards: list[str] = []

        def coder_b(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            ran_cards.append(str(req.card_id))
            (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "1", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "B done"},
            )

        ok_ver = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0, structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        cfg = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
        )
        res_resume = service_build.run_build(self.repo, self.cards_dir, runner=_ScriptedRunner(coder_b, ok_ver), config=cfg)
        self.assertEqual(res_resume.status, "completed")
        self.assertEqual(ran_cards, ["BILL-B"])
        self.assertEqual(res_resume.completed, ("BILL-B",))

        # 2. Full 2-wave run: Wave 2 snapshots fresh HEAD containing Wave 1's merged code & stays stable across retries
        (self.cards_dir / "BILL-W1.md").write_text(_make_ready_card("BILL-W1", "billing", ["services/billing/app.py"]), encoding="utf-8")
        (self.cards_dir / "BILL-W2.md").write_text(
            _make_ready_card("BILL-W2", "billing", ["services/billing/app.py"], depends_on=["BILL-W1"]), encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add W1 W2"], cwd=str(self.repo), check=True)

        w2_prompts: list[str] = []

        def wave_coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            if req.card_id == "BILL-W1":
                (req.cwd / "services" / "billing" / "app.py").write_text(
                    "def wave1_sentinel():\n    return 42\ndef late_fee(amount):\n    return amount // 10\n",
                    encoding="utf-8",
                )
            else:
                w2_prompts.append(req.prompt)
                if req.attempt == 1:
                    (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return 0\n", encoding="utf-8")
                else:
                    (req.cwd / "services" / "billing" / "app.py").write_text(
                        "def wave1_sentinel():\n    return 42\ndef late_fee(amount):\n    return amount // 10\n",
                        encoding="utf-8",
                    )
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "1", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "ok"},
            )

        res_waves = service_build.run_build(self.repo, self.cards_dir, runner=_ScriptedRunner(wave_coder, ok_ver), config=cfg)
        self.assertEqual(res_waves.status, "completed")
        self.assertEqual(len(w2_prompts), 2)
        p1_head = w2_prompts[0].split(cost_policy.CACHE_BREAKPOINT, 1)[0]
        p2_head = w2_prompts[1].split(cost_policy.CACHE_BREAKPOINT, 1)[0]
        self.assertIn("wave1_sentinel", p1_head)
        self.assertEqual(p1_head, p2_head)

    def test_cross_process_pid_guard_red_fit_block_gaps_injection_quota_refresh_budget_and_claude_cli(self) -> None:
        import socket

        # 1. Cross-process live-PID guard refuses hijack unless force_reclaim=True or dead PID
        (self.cards_dir / "BILL-OWN.md").write_text(_make_ready_card("BILL-OWN", "billing", ["services/billing/app.py"]), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add BILL-OWN"], cwd=str(self.repo), check=True)
        spec = service_build.load_cards(self.repo, self.cards_dir)[0]
        claimed = coordinator.claim_card(self.repo, str(self.cards_dir / "BILL-OWN.md"), "service-coder")
        claimed["owner_pid"] = os.getppid()
        claimed["owner_host"] = socket.gethostname()
        run_ledger.save_run(self.repo, claimed)

        cfg_base = service_build.BuildConfig(cards_dir=self.cards_dir, base_branch="main", quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks())
        with self.assertRaisesRegex(coordinator.CoordinatorError, "live PID"):
            service_build._claim_or_resume(self.repo, spec, "main", cfg_base)

        cfg_force = service_build.BuildConfig(
            cards_dir=self.cards_dir, base_branch="main", force_reclaim=True,
            quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
        )
        reclaimed, _wt = service_build._claim_or_resume(self.repo, spec, "main", cfg_force)
        self.assertEqual(reclaimed["owner_pid"], os.getpid())
        coordinator.abort_run(self.repo, "BILL-OWN", "reset")

        # 2. Context Pack ## Gaps passed below CACHE_BREAKPOINT + quota refresh before Attempt 2 pauses on drop
        call_count = 0

        def dropping_quota(fam: str) -> quota_scheduler.QuotaDecision:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return self._healthy_quota(fam)
            low = quota_scheduler.parse_agy_usage(
                "Gemini  Five hour limit remaining  5%  2026-12-30 18:00 UTC\n"
                "Claude  Five hour limit remaining  80%  2026-12-30 18:00 UTC\n"
            )
            return quota_scheduler.check_quota(fam, snapshot=low)

        seen_prompts: list[str] = []

        def fail_once_coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            seen_prompts.append(req.prompt)
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "0", "tests": [], "receipt": "", "needs_human": False, "summary": "broken"},
                usage={"input_tokens": 500, "output_tokens": 100},
            )

        ok_ver = lambda req: service_build_runner.RunnerResponse(
            ok=True, returncode=0, structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "ok"},
        )
        with mock.patch(
            "agent_os.service_build_prep.prep_context_pack",
            return_value=(f"# Static\n{cost_policy.CACHE_BREAKPOINT}\n## Gaps\n- Missing refund schema\n", "# Static"),
        ):
            out_pause = service_build.run_card_lifecycle(
                self.repo, spec, _ScriptedRunner(fail_once_coder, ok_ver),
                config=service_build.BuildConfig(
                    cards_dir=self.cards_dir, base_branch="main", quota_checker=dropping_quota, gate_hooks=_passing_gate_hooks(),
                ),
            )
        self.assertEqual(out_pause.status, "quota_pause")
        self.assertEqual(len(seen_prompts), 1)
        dyn_part = seen_prompts[0].split(cost_policy.CACHE_BREAKPOINT, 1)[1]
        self.assertIn("Missing refund schema", dyn_part)
        coordinator.abort_run(self.repo, "BILL-OWN", "reset")

        # 3. Global run token circuit breaker halts cleanly with budget_exceeded
        out_budget = service_build.run_build(
            self.repo, self.cards_dir, runner=_ScriptedRunner(fail_once_coder, ok_ver),
            config=service_build.BuildConfig(
                cards_dir=self.cards_dir, base_branch="main", max_tokens=200,
                quota_checker=self._healthy_quota, gate_hooks=_passing_gate_hooks(),
            ),
        )
        self.assertEqual(out_budget.status, "escalated")
        self.assertTrue(out_budget.needs_human)
        self.assertEqual(out_budget.outcomes["BILL-OWN"].failure_category, "budget_exceeded")

        # 4. RED fit_report blocks run_build & run_next unless allow_unfit=True
        (self.repo / "services" / "billing" / "contracts" / "huge.yaml").write_text("k: " + ("a" * 150_000), encoding="utf-8")
        with mock.patch.object(context_fit, "_get_bpe_encoder", return_value=None):
            with self.assertRaisesRegex(ValueError, "allow-unfit"):
                service_build.run_build(self.repo, self.cards_dir, runner=_ScriptedRunner(fail_once_coder, ok_ver), config=cfg_base)
            with self.assertRaisesRegex(ValueError, "allow-unfit"):
                service_build.run_next(self.repo, self.cards_dir, runner=_ScriptedRunner(fail_once_coder, ok_ver), config=cfg_base)
        (self.repo / "services" / "billing" / "contracts" / "huge.yaml").unlink()

        # 5. CLI parses new flags (--runner claude, --unsafe-no-sandbox, --allow-unfit, --force-reclaim, --max-wall-seconds, --max-tokens)
        from agent_os import service_build_cli
        parsed = service_build_cli.build_parser().parse_args([
            "run", "--runner", "claude", "--unsafe-no-sandbox", "--allow-unfit",
            "--force-reclaim", "--max-wall-seconds", "120", "--max-tokens", "50000", "--max-budget-usd", "3.5",
        ])
        cli_cfg = service_build_cli._cfg_from_args(parsed)
        self.assertEqual(cli_cfg.runner, "claude")
        self.assertTrue(cli_cfg.unsafe_no_sandbox and cli_cfg.allow_unfit and cli_cfg.force_reclaim)
        self.assertEqual((cli_cfg.max_wall_seconds, cli_cfg.max_tokens, cli_cfg.max_budget_usd), (120, 50000, 3.5))

        # 6. BuildConfig(runner="claude") uses UsdBudgetQuotaProvider without ever calling `agy usage`
        coordinator.abort_run(self.repo, "BILL-OWN", "reset for claude budget test")
        def ok_claude_coder(req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
            (req.cwd / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 10\n", encoding="utf-8")
            return service_build_runner.RunnerResponse(
                ok=True, returncode=0,
                structured_output={"status": "done", "diff_stat": "1", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": "done"},
                usage={"input_tokens": 100, "output_tokens": 50, "cost_usd": 0.25},
            )
        with mock.patch("agent_os.quota_scheduler.fetch_agy_usage", side_effect=AssertionError("agy usage must not be called for claude")):
            res_cl_usd = service_build.run_build(
                self.repo, self.cards_dir, runner=_ScriptedRunner(ok_claude_coder, ok_ver),
                config=service_build.BuildConfig(
                    cards_dir=self.cards_dir, base_branch="main", runner="claude", max_budget_usd=5.0,
                    gate_hooks=_passing_gate_hooks(),
                ),
            )
        self.assertEqual(res_cl_usd.status, "completed")

    def test_commit_worktree_changes_handles_gitignored_agent_os_and_abort_prunes_card_branch(self) -> None:
        from agent_os import service_build_prep

        (self.repo / ".gitignore").write_text(".agent-os/\n", encoding="utf-8")
        subprocess.run(["git", "add", ".gitignore"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "ignore .agent-os"], cwd=str(self.repo), check=True)
        (self.repo / ".agent-os").mkdir(exist_ok=True)
        (self.repo / ".agent-os" / "run.json").write_text('{"card_id": "X"}\n', encoding="utf-8")
        (self.repo / "services" / "billing" / "app.py").write_text("def late_fee(amount):\n    return amount // 5\n", encoding="utf-8")
        service_build_prep.commit_worktree_changes(self.repo, "BILL-GI", "billing")
        files_in_head = subprocess.check_output(["git", "show", "--name-only", "--format=", "HEAD"], cwd=str(self.repo), text=True).splitlines()
        self.assertIn("services/billing/app.py", files_in_head)
        self.assertFalse(any(f.startswith(".agent-os") for f in files_in_head))

        card_p = self.cards_dir / "BILL-AB.md"
        card_p.write_text(_make_ready_card("BILL-AB", "billing", ["services/billing/app.py"]), encoding="utf-8")
        run = coordinator.claim_card(self.repo, card_p, "service-coder", coordinator.ClaimOptions(use_worktree=True, worktree_base=self.tmp / "wts"))
        branch = str(run["branch"])
        self.assertEqual(subprocess.run(["git", "rev-parse", "--verify", f"refs/heads/{branch}"], cwd=str(self.repo), capture_output=True).returncode, 0)
        coordinator.abort_run(self.repo, "BILL-AB", "cleanup test")
        self.assertNotEqual(subprocess.run(["git", "rev-parse", "--verify", f"refs/heads/{branch}"], cwd=str(self.repo), capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
