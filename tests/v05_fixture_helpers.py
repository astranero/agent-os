"""Shared 2-service (`accounts` + `billing`) test fixture helpers for v0.5 acceptance tests."""

from __future__ import annotations

import subprocess
import threading
from pathlib import Path
from typing import Any

import yaml

from agent_os import (
    quota_scheduler,
    service_build_gates,
    service_build_runner,
    service_scaffold,
    telemetry,
)


def git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run a list-form git command safely and assert exit code 0."""
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)


def ready_card(cid: str, service: str, touches: list[str], verify_cmd: str = "", depends_on: list[str] | None = None) -> str:
    """Render a valid Ready implementation card for `service`."""
    cmd = verify_cmd or f"PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s services/{service}/tests"
    return (
        f"# {cid} — {cid} capability\n\n"
        "## User story\n\nAs an operator, I want verified service behavior, so that contracts hold.\n\n"
        f"## Scope\n\nImplement {cid} in `services/{service}/`.\n\n## Non-goals\n\nOther services.\n\n"
        "## Acceptance criteria\n\n```gherkin\nFeature: Capability\n\n"
        f"  Scenario: {cid} works\n    Given valid data\n    When executed\n    Then the contract response is returned\n\n"
        f"  @failure\n  Scenario: {cid} rejects bad input\n    Given invalid data\n    When executed\n    Then an error is returned\n```\n\n"
        f"## Contract\n\n`services/{service}/contracts/openapi.yaml`\n\n## Test plan\n\nUnit + contract tests.\n\n"
        "## Security impact\n\nValidated input.\n\n"
        f"## Dependencies\n\nNone.\n\ndepends_on: [{', '.join(depends_on or [])}]\ntouches: [{', '.join(touches)}]\n\n"
        "## Reuse and cost\n\nDecision: existing\nAlternatives checked: stdlib only.\n\n"
        f"## Verification commands\n\n```bash\n{cmd}\n```\n\n"
        "## Traceability\n\n| Acceptance criterion | Test | Result |\n|---|---|---|\n"
        f"| {cid} works | services/{service}/tests/test_svc.py:1 | Pending |\n"
        f"| {cid} rejects bad input | services/{service}/tests/test_svc.py:8 | Pending |\n"
    )


def _wire_billing_consumes_accounts(root: Path) -> None:
    cat_path = root / "services" / "billing" / "catalog-info.yaml"
    docs = list(yaml.safe_load_all(cat_path.read_text(encoding="utf-8")))
    docs[0]["metadata"]["annotations"] = {"agent-os.dev/base-url-env": "ACCOUNTS_BASE_URL"}
    docs[0]["spec"]["consumesApis"] = ["accounts-http"]
    cat_path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")
    billing_oa = root / "services" / "billing" / "contracts" / "openapi.yaml"
    oa = yaml.safe_load(billing_oa.read_text(encoding="utf-8"))
    oa["paths"]["/late-fees"] = {
        "post": {
            "operationId": "addLateFee",
            "summary": "Add late fee for an overdue account.",
            "responses": {"200": {"description": "Late fee calculated."}},
        }
    }
    billing_oa.write_text(yaml.safe_dump(oa, sort_keys=False), encoding="utf-8")


def create_two_service_repo(root: Path) -> Path:
    """Create a real 2-service git repo (`accounts` + `billing`, billing consumes `accounts-http`)."""
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "Acceptance Tester")
    for svc in ("accounts", "billing"):
        service_scaffold.scaffold_service(
            root, service_scaffold.ServiceSpec(name=svc, kind="http", lang="py", topology="modular-monolith", system="fin")
        )
    _wire_billing_consumes_accounts(root)
    (root / "services" / "accounts" / "store.py").write_text("def get_status():\n    return 'active'\n", encoding="utf-8")
    (root / "services" / "accounts" / "tests" / "test_svc.py").write_text(
        "import unittest\nfrom services.accounts.store import get_status\n"
        "class T(unittest.TestCase):\n    def test_status(self):\n        self.assertEqual(get_status(), 'active')\n",
        encoding="utf-8",
    )
    (root / "services" / "billing" / "fees.py").write_text("def late_fee(amount):\n    return 0\n", encoding="utf-8")
    (root / "services" / "billing" / "refunds.py").write_text("def refund_fee(amount):\n    return 0\n", encoding="utf-8")
    (root / "services" / "billing" / "tests" / "test_svc.py").write_text(
        "import unittest\nfrom services.billing.fees import late_fee\n"
        "class T(unittest.TestCase):\n    def test_fee(self):\n        self.assertEqual(late_fee(100), 10)\n",
        encoding="utf-8",
    )
    (root / "cards").mkdir(exist_ok=True)
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init two-service repo")
    return root


def ok_hooks(tests_fn: Any = None, tampering_fn: Any = None) -> service_build_gates.GateHooks:
    """Return deterministic passing gate hooks with optional per-gate overrides."""
    def _ok(name: str):
        def _fn(ctx: service_build_gates.GateContext) -> service_build_gates.GateOutcome:
            p = ctx.log_dir / f"a{ctx.attempt}_{name.replace('.', '_')}.log"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"{name}: ok\n", encoding="utf-8")
            with telemetry.span(name, card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt):
                return service_build_gates.GateOutcome(name, "passed", True, log_path=str(p))
        return _fn

    return service_build_gates.GateHooks(
        tests_fn=tests_fn,
        tampering_fn=tampering_fn or _ok("gate.test_tampering"),
        contract_drift_fn=_ok("gate.contract_drift"),
        repo_guard_diff_fn=_ok("gate.repo_guard_diff"),
        mutation_fn=_ok("gate.mutation"),
    )


def quota_fn(g_pct: float = 80.0, c_pct: float = 80.0, reset: str = "2026-12-30 18:00 UTC"):
    """Build a deterministic `quota_checker` backed by parsed `agy usage` text."""
    raw = f"Gemini  Five hour limit remaining  {g_pct}%  {reset}\nClaude  Five hour limit remaining  {c_pct}%  {reset}\n"
    snap = quota_scheduler.parse_agy_usage(raw)
    return lambda fam: quota_scheduler.check_quota(fam, snapshot=snap)


class ScriptedRunner:
    """Thread-safe scripted `BuildRunner` recording all coder and verifier requests."""

    def __init__(self, coder_fn: Any, verifier_fn: Any) -> None:
        self._coder = coder_fn
        self._verifier = verifier_fn
        self._lock = threading.Lock()
        self.coder_reqs: list[service_build_runner.RunnerRequest] = []
        self.verifier_reqs: list[service_build_runner.RunnerRequest] = []

    def run_coder(self, req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
        with self._lock:
            self.coder_reqs.append(req)
        return self._coder(req)

    def run_verifier(self, req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
        with self._lock:
            self.verifier_reqs.append(req)
        return self._verifier(req)


def done_resp(model: str, summary: str = "done", raw_stdout: str = "") -> service_build_runner.RunnerResponse:
    """Create a terse passing coder `RunnerResponse` with realistic cache token usage."""
    return service_build_runner.RunnerResponse(
        ok=True, returncode=0, raw_stdout=raw_stdout,
        structured_output={"status": "done", "diff_stat": "1 file", "tests": ["ok"], "receipt": "ok", "needs_human": False, "summary": summary},
        usage={"input_tokens": 3000, "cache_read_tokens": 9000, "output_tokens": 200, "request_model": model},
    )


def pass_verifier(_req: service_build_runner.RunnerRequest) -> service_build_runner.RunnerResponse:
    """Return a clean PASS verifier `RunnerResponse`."""
    return service_build_runner.RunnerResponse(
        ok=True, returncode=0,
        structured_output={"verdict": "PASS", "issues": [], "tampering_checked": True, "summary": "verified"},
    )
