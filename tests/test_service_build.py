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
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
