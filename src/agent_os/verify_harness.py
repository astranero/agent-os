#!/usr/bin/env python3
"""Paved-road local and CI verification harness for Agent OS.

Runs a single deterministic verification suite and emits a Markdown + JSON
Verification Receipt with explicit Unverified Surface:

1. `unittest discover` with standards-compliant JUnit XML output (compatible
   with `tools/validate_traceability_report.py`);
2. Canonical governance, template/provider drift, repository rules, and
   agent-surface security checks;
3. Git diff quality, batch-size, hazard, and Python test-integrity audit;
4. Optional `repo-guard` check (auto-detected on PATH, with stdlib fallback).

Usage:
    python3 tools/verify_harness.py [--diff BASE] [--repo-guard-diff RANGE]
        [--junit PATH] [--json] [--json-out PATH] [--receipt PATH]
        [--no-repo-guard] [--strict-batch] [--jittest] [--root DIR]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextvars
import io
import json
import os
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import repo_guard_bridge, telemetry, verify_diff_audit
from agent_os.paths import resolve_project_root
from agent_os.verify_diff_audit import (
    GENERATED_DIFF_FILES,
    HARD_MAX_LOC,
    JS_HAZARD_RE,
    PACKAGE_PARENT,
    SOFT_MAX_FILES,
    SOFT_MAX_LOC,
    TODO_COMMENT_RE,
    audit_git_diff,
)

# Backwards-compatible aliases for callers/tests referencing internal helpers.
_run_subprocess = verify_diff_audit.run_subprocess
_scan_python_file_hazards = verify_diff_audit.scan_python_file_hazards

__all__ = [
    "CheckResult",
    "GENERATED_DIFF_FILES",
    "HARD_MAX_LOC",
    "JS_HAZARD_RE",
    "JUnitTestResult",
    "PACKAGE_PARENT",
    "SOFT_MAX_FILES",
    "SOFT_MAX_LOC",
    "TODO_COMMENT_RE",
    "audit_git_diff",
    "build_verification_report",
    "build_verify_parser",
    "main",
    "render_receipt_markdown",
    "run_governance_checks",
    "run_repo_guard",
    "run_unittest_junit_internal",
]


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one verification stage."""

    name: str
    command: str
    status: str
    returncode: int
    duration_ms: int
    summary: str


class JUnitTestResult(unittest.TestResult):
    """Unittest result collector producing JUnit XML compatible with traceability proof."""

    def __init__(self) -> None:
        super().__init__()
        self._started_at: dict[str, float] = {}
        self.cases: list[dict[str, Any]] = []

    def _record(self, test: unittest.TestCase, outcome: str, message: str = "") -> None:
        """Record one completed test case with class, method name, and duration."""
        test_id = test.id()
        elapsed = max(0.0, time.monotonic() - self._started_at.pop(test_id, time.monotonic()))
        classname = f"{test.__class__.__module__}.{test.__class__.__name__}"
        method = getattr(test, "_testMethodName", test_id.rsplit(".", 1)[-1])
        self.cases.append({"classname": classname, "name": method, "time": f"{elapsed:.6f}", "outcome": outcome, "message": message})

    def startTest(self, test: unittest.TestCase) -> None:
        """Record start timestamp for one test."""
        super().startTest(test)
        self._started_at[test.id()] = time.monotonic()

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._record(test, "passed")

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self._record(test, "failure", self._exc_info_to_string(err, test))

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self._record(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._record(test, "skipped", reason)

    def addExpectedFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addExpectedFailure(test, err)
        self._record(test, "passed")

    def addUnexpectedSuccess(self, test: unittest.TestCase) -> None:
        super().addUnexpectedSuccess(test)
        self._record(test, "failure", "unexpected success")

    def addSubTest(self, test: unittest.TestCase, subtest: unittest.TestCase, err: Any) -> None:
        super().addSubTest(test, subtest, err)
        if err is not None:
            kind = "failure" if issubclass(err[0], test.failureException) else "error"
            self._record(subtest, kind, self._exc_info_to_string(err, subtest))

    def to_junit_xml(self, suite_name: str = "agent-os-unittest") -> str:
        """Serialize collected test cases into clean JUnit XML."""
        failures = sum(1 for c in self.cases if c["outcome"] == "failure")
        errors = sum(1 for c in self.cases if c["outcome"] == "error")
        skipped = sum(1 for c in self.cases if c["outcome"] == "skipped")
        total_time = sum(float(c["time"]) for c in self.cases)
        suites = ET.Element("testsuites")
        suite = ET.SubElement(
            suites, "testsuite",
            {"name": suite_name, "tests": str(len(self.cases)), "failures": str(failures), "errors": str(errors), "skipped": str(skipped), "time": f"{total_time:.6f}"},
        )
        for case in self.cases:
            node = ET.SubElement(suite, "testcase", {"classname": case["classname"], "name": case["name"], "time": case["time"]})
            if case["outcome"] in ("failure", "error", "skipped"):
                ET.SubElement(node, case["outcome"], {"message": case["outcome"]}).text = case["message"]
        return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suites, encoding="unicode") + "\n"


def run_unittest_junit_internal(tests_dir: Path, junit_out: Path) -> int:
    """Execute unittest discovery in-process and write JUnit XML + JSON summary."""
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(tests_dir))
    result = JUnitTestResult()
    old_stdout, old_stderr = sys.stdout, sys.stderr
    buf = io.StringIO()
    sys.stdout, sys.stderr = buf, buf
    try:
        suite.run(result)
    finally:
        sys.stdout, sys.stderr = old_stdout, old_stderr

    junit_out.parent.mkdir(parents=True, exist_ok=True)
    junit_out.write_text(result.to_junit_xml(), encoding="utf-8")

    summary = {
        "total": len(result.cases),
        "passed": sum(1 for c in result.cases if c["outcome"] == "passed"),
        "failed": sum(1 for c in result.cases if c["outcome"] == "failure"),
        "errors": sum(1 for c in result.cases if c["outcome"] == "error"),
        "skipped": sum(1 for c in result.cases if c["outcome"] == "skipped"),
    }
    sys.stdout.write(json.dumps(summary) + "\n")
    return 0 if result.wasSuccessful() else 1


def _run_tests_stage(root: Path, junit_path: Path | None) -> tuple[CheckResult, dict[str, Any]]:
    """Run unittest discovery via isolated subprocess and produce JUnit XML."""
    tests_dir = root / "tests"
    if not tests_dir.is_dir() or not any(tests_dir.glob("test_*.py")):
        return (
            CheckResult("unittest", "unittest discover -s tests", "SKIP", 0, 0, "no tests found"),
            {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0, "junit_xml": None},
        )
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    target_junit = junit_path
    if target_junit is None:
        temp_dir = tempfile.TemporaryDirectory()
        target_junit = Path(temp_dir.name) / "junit.xml"
    try:
        cmd = [sys.executable, "-m", "agent_os.verify_harness", "--_run-junit", str(tests_dir), str(target_junit)]
        code, stdout, stderr, elapsed_ms = verify_diff_audit.run_subprocess(cmd, root)
        try:
            parsed = json.loads(stdout.splitlines()[-1]) if stdout else {}
        except json.JSONDecodeError:
            parsed = {}
        stats = {k: int(parsed.get(k, 0)) for k in ("total", "passed", "failed", "errors", "skipped")}
        stats["junit_xml"] = str(junit_path) if junit_path is not None else None
        summary = f"{stats['passed']}/{stats['total']} passed (failed={stats['failed']}, errors={stats['errors']}, skipped={stats['skipped']})"
        if code != 0 and stderr:
            summary = f"{summary}; {stderr.splitlines()[-1]}"
        return (
            CheckResult("unittest", "python3 -m unittest discover -s tests", "PASS" if code == 0 else "FAIL", code, elapsed_ms, summary),
            stats,
        )
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def _traced_tests_stage(root: Path, junit_path: Path | None) -> tuple[CheckResult, dict[str, Any]]:
    with telemetry.span("gate.tests") as sp:
        check, stats = _run_tests_stage(root, junit_path)
        if check.status == "FAIL":
            sp.fail("test_fail", error_type="TestFailure", message=check.summary)
        return check, stats


def _resolve_tool_cmd(root: Path, module_name: str) -> list[str]:
    """Prefer the target repo's `tools/<module>.py`, falling back to `python -m agent_os.<module>`."""
    local = root / "tools" / f"{module_name}.py"
    if local.is_file():
        return [sys.executable, str(local)]
    return [sys.executable, "-m", f"agent_os.{module_name}"]


def _governance_failure_category(name: str, output: str) -> str:
    if name != "service-catalog":
        return "infra"
    lowered = output.lower()
    if "catalog validation: fail" in lowered:
        return "contract_break"
    if any(tok in lowered for tok in ("context fit: red", "fit_red", "[red]")):
        return "fit_red"
    if "error:" in lowered:
        return "infra"
    return "contract_break"


def _governance_summary(name: str, code: int, combined: str) -> str:
    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    if not lines:
        return "OK" if code == 0 else "failed"
    if name == "service-catalog" and code != 0:
        for prefix in ("Catalog validation: FAIL", "! [RED]", "Context fit: RED", "ERROR:"):
            if (match := next((ln for ln in lines if ln.startswith(prefix)), None)) is not None:
                return match
    return lines[-1]


def _run_one_governance_check(root: Path, name: str, cmd: list[str]) -> CheckResult:
    with telemetry.span(f"gate.{name}") as sp:
        code, stdout, stderr, elapsed_ms = verify_diff_audit.run_subprocess(cmd, root)
        combined = "\n".join(part for part in (stdout, stderr) if part)
        summary = _governance_summary(name, code, combined)
        if code != 0:
            sp.fail(_governance_failure_category(name, combined), error_type="GovernanceCheckFailed", message=summary)
    return CheckResult(
        name, " ".join(Path(c).name if i == 1 else c for i, c in enumerate(cmd)),
        "PASS" if code == 0 else "FAIL", code, elapsed_ms, summary,
    )


def run_governance_checks(root: Path) -> list[CheckResult]:
    """Run all applicable Agent OS governance, drift, rules, and security checks concurrently."""
    cmd_for = lambda mod: _resolve_tool_cmd(root, mod)
    specs: list[tuple[str, bool, list[str]]] = [
        ("constitution", (root / ".ai").is_dir(), [*cmd_for("validate_constitution"), str(root / ".ai")]),
        ("github-templates", (root / ".ai/templates/implementation-card.md").is_file(), [*cmd_for("generate_github_templates"), "--check", "--root", str(root)]),
        ("provider-drift", (root / ".ai/policies/role-permissions.yaml").is_file(), [*cmd_for("compile_providers"), "--check", "--root", str(root)]),
        ("repository-rules", (root / ".ai/policies/main-branch-ruleset.json").is_file(), [*cmd_for("validate_repository_rules"), "--root", str(root)]),
        ("agent-surface-audit", True, [*cmd_for("audit_agent_surface"), "--root", str(root)]),
        ("service-catalog", (root / "catalog-info.yaml").is_file(), [sys.executable, "-m", "agent_os.catalog_query", "validate", "--fit", "--root", str(root)]),
    ]
    slots: list[CheckResult | None] = [None] * len(specs)
    active: list[tuple[int, str, list[str]]] = []
    for idx, (name, applicable, cmd) in enumerate(specs):
        if not applicable:
            slots[idx] = CheckResult(name, " ".join(cmd[1:]), "SKIP", 0, 0, "not applicable")
        else:
            active.append((idx, name, cmd))
    if len(active) > 1:
        workers = min(len(active), max(2, os.cpu_count() or 2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                idx: pool.submit(contextvars.copy_context().run, _run_one_governance_check, root, name, cmd)
                for idx, name, cmd in active
            }
            for idx, fut in futs.items():
                slots[idx] = fut.result()
    elif len(active) == 1:
        idx, name, cmd = active[0]
        slots[idx] = _run_one_governance_check(root, name, cmd)
    return [r for r in slots if r is not None]


def run_repo_guard(
    root: Path, disabled: bool, *, diff_range: str | None = None
) -> tuple[CheckResult | None, dict[str, Any]]:
    """Run optional `repo-guard check --no-sca --no-security --format json` when installed."""
    rg_info = repo_guard_bridge.run_repo_guard_check(root, disabled=disabled, diff_range=diff_range)
    if rg_info.get("status") == "skipped":
        return None, rg_info
    check = CheckResult(
        "repo-guard",
        str(rg_info.get("command") or "repo-guard check . --no-sca --no-security --format json"),
        str(rg_info.get("status") or "FAIL"),
        int(rg_info.get("returncode", 1)),
        int(rg_info.get("duration_ms", 0)),
        str(rg_info.get("summary") or "repo-guard check completed"),
    )
    return check, rg_info


def _build_unverified_surfaces(rg_info: dict[str, Any], diff_audit: dict[str, Any], test_stats: dict[str, Any]) -> list[str]:
    unverified = [
        "Live GitHub Actions workflow execution, CodeQL analysis, and branch-protection enforcement",
        "Browser rendering, visual layout, and manual interactive exploratory testing",
        "Network SCA / live dependency vulnerability advisory lookups (`--no-sca`)",
    ]
    if rg_info.get("status") == "skipped":
        unverified.append(f"repo-guard static analysis ({rg_info.get('reason')})")
    if not diff_audit["available"]:
        unverified.append("Git diff quality audit (directory is not a git work tree)")
    if test_stats["total"] == 0:
        unverified.append("Automated unit test suite (no tests discovered under tests/)")
    return unverified


def _run_jittest_check(repo_root: Path, diff_base: str | None) -> tuple[CheckResult, dict[str, Any]]:
    from agent_os import jittest_gate
    with telemetry.span("gate.mutation") as sp:
        jit = jittest_gate.run_jittest_gate(repo_root, diff_range=diff_base)
        summary = f"{jit['mutants_killed']}/{jit['mutants_tested']} killed, {len(jit['shortcut_findings'])} shortcut(s)"
        if not jit["passed"]:
            cat = "tampering" if jit["shortcut_findings"] else "mutation_survived"
            sp.fail(cat, error_type="JiTTestFailed", message=summary)
        chk = CheckResult(
            "jittest", "agent-os jittest", "PASS" if jit["passed"] else "FAIL",
            0 if jit["passed"] else 1, int(jit.get("duration_ms", 0)), summary,
        )
        return chk, jit


def _diff_hazard_category(hazards: list[str]) -> str:
    joined = " ".join(hazards).lower()
    if any(tok in joined for tok in ("skip", "tautological", "no assertions")):
        return "tampering"
    return "infra"


def _rg_info_category(rg_info: dict[str, Any]) -> str:
    summary = str(rg_info.get("summary") or rg_info.get("error") or "").lower()
    if "timeout" in summary or "timed out" in summary:
        return "timeout"
    cats = " ".join(str(f.get("category") or "").lower() for f in (rg_info.get("top_findings") or ()))
    for token, category in (("contract", "contract_break"), ("boundary", "boundary"), ("test_integrity", "tampering"), ("tamper", "tampering")):
        if token in cats:
            return category
    return "infra"


def _failed_check_category(checks: list[CheckResult], rg_info: dict[str, Any], jit_rep: dict[str, Any] | None) -> str:
    failed = {c.name: c for c in checks if c.status == "FAIL"}
    if "unittest" in failed:
        return "test_fail"
    if "jittest" in failed:
        return "tampering" if (jit_rep and jit_rep.get("shortcut_findings")) else "mutation_survived"
    if "service-catalog" in failed:
        return _governance_failure_category("service-catalog", failed["service-catalog"].summary)
    if "repo-guard" in failed:
        return _rg_info_category(rg_info)
    return "infra"


def _verify_failure_category(
    checks: list[CheckResult],
    diff_audit: dict[str, Any],
    rg_info: dict[str, Any],
    jit_rep: dict[str, Any] | None,
) -> str:
    if any(c.name == "unittest" and c.status == "FAIL" for c in checks):
        return "test_fail"
    if diff_audit.get("hazards"):
        return _diff_hazard_category(diff_audit["hazards"])
    return _failed_check_category(checks, rg_info, jit_rep)


def _traced_diff_audit(repo_root: Path, diff_base: str | None, strict_batch: bool) -> dict[str, Any]:
    with telemetry.span("gate.diff_audit") as diff_sp:
        diff_audit = audit_git_diff(repo_root, diff_base=diff_base)
        if diff_audit["hazards"]:
            diff_sp.fail(_diff_hazard_category(diff_audit["hazards"]), error_type="DiffHazard", message=diff_audit["hazards"][0])
        elif strict_batch and diff_audit["hard_limit_exceeded"]:
            diff_sp.fail("infra", error_type="BatchLimitExceeded", message=f"net_loc={diff_audit['net_loc']} exceeds hard limit")
        return diff_audit


def build_verification_report(root: Path, **options: Any) -> dict[str, Any]:
    """Execute the full verification harness and return a structured report dictionary."""
    repo_root = Path(root).resolve()
    diff_base = options.get("diff_base")
    strict_batch = bool(options.get("strict_batch"))
    with telemetry.span("verify") as run_sp:
        test_check, test_stats = _traced_tests_stage(repo_root, options.get("junit_path"))
        checks: list[CheckResult] = [test_check, *run_governance_checks(repo_root)]
        diff_audit = _traced_diff_audit(repo_root, diff_base, strict_batch)
        rg_check, rg_info = run_repo_guard(repo_root, disabled=bool(options.get("no_repo_guard", False)), diff_range=options.get("repo_guard_diff"))
        if rg_check is not None:
            checks.append(rg_check)
        jit_rep: dict[str, Any] | None = None
        if options.get("run_jittest"):
            jit_chk, jit_rep = _run_jittest_check(repo_root, diff_base)
            checks.append(jit_chk)
        failed = any(c.status == "FAIL" for c in checks) or bool(diff_audit["hazards"]) or (strict_batch and diff_audit["hard_limit_exceeded"])
        if failed:
            run_sp.fail(_verify_failure_category(checks, diff_audit, rg_info, jit_rep), error_type="VerificationFailed", message="verification gate failed")
        report: dict[str, Any] = {
            "root": repo_root.as_posix(), "overall_status": "FAIL" if failed else "PASS",
            "checks": [asdict(c) for c in checks], "tests": test_stats, "diff_audit": diff_audit,
            "repo_guard": rg_info, "unverified_surface": _build_unverified_surfaces(rg_info, diff_audit, test_stats),
        }
        if jit_rep is not None:
            report["jittest"] = jit_rep
        return report


def render_receipt_markdown(report: dict[str, Any]) -> str:
    """Render a deterministic Markdown Verification Receipt from a report dictionary."""
    lines = [
        f"### Verification Receipt — `{report['overall_status']}`", "",
        "| Check | Status | Duration (ms) | Summary |", "|---|---|---:|---|",
        *(f"| `{c['name']}` | **{c['status']}** | {c['duration_ms']} | {c['summary']} |" for c in report["checks"]),
    ]
    diff = report["diff_audit"]
    lines.extend((
        "", "### Diff quality audit", "",
        f"- **Range:** `{diff['range']}`",
        f"- **Changed files (code / total):** {diff['code_files_changed']} / {diff['files_changed']} (soft limit <= {SOFT_MAX_FILES})",
        f"- **Net code LOC (excluding lockfiles & generated):** {diff['net_loc']} (soft <= {SOFT_MAX_LOC}, hard <= {HARD_MAX_LOC})",
        f"- **Blocking hazards:** {len(diff['hazards'])}",
        *(f"  - `[HAZARD]` {h}" for h in diff["hazards"]),
        *(f"  - `[ADVISORY]` {a}" for a in diff["advisories"]),
    ))
    rg_info = report.get("repo_guard")
    if isinstance(rg_info, dict) and rg_info.get("status") != "skipped":
        rg_md = repo_guard_bridge.render_repo_guard_markdown(
            rg_info, heading="### Static analysis & value stream (repo-guard)", include_value_stream=True
        )
        lines.extend(("", rg_md))
    lines.extend(("", "### Unverified surface", "", *(f"- {item}" for item in report["unverified_surface"]), ""))
    return "\n".join(lines)


def build_verify_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for the verification harness."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--diff", dest="diff_base", default=None, help="git base ref to audit")
    parser.add_argument("--repo-guard-diff", dest="repo_guard_diff", default=None, help="git ref/range for repo-guard --diff")
    parser.add_argument("--junit", type=Path, default=None, help="write JUnit XML report to PATH")
    parser.add_argument("--receipt", type=Path, default=None, help="write Markdown receipt to PATH")
    parser.add_argument("--json", action="store_true", dest="as_json", help="print JSON receipt")
    parser.add_argument("--json-out", type=Path, default=None, help="write JSON report to PATH")
    parser.add_argument("--no-repo-guard", action="store_true", help="skip optional repo-guard check")
    parser.add_argument("--strict-batch", action="store_true", help="fail when diff exceeds 400 code LOC")
    parser.add_argument("--jittest", action="store_true", help="run ACH diff-scoped JiTTest mutation gate")
    parser.add_argument("--_run-junit", nargs=2, metavar=("TESTS_DIR", "JUNIT_OUT"), help=argparse.SUPPRESS)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint running the full Agent OS verification harness."""
    options = build_verify_parser().parse_args(list(arguments) if arguments is not None else None)
    if options._run_junit:
        return run_unittest_junit_internal(Path(options._run_junit[0]), Path(options._run_junit[1]))
    report = build_verification_report(
        resolve_project_root(options.root),
        diff_base=options.diff_base,
        repo_guard_diff=options.repo_guard_diff,
        junit_path=options.junit.expanduser().resolve() if options.junit is not None else None,
        no_repo_guard=options.no_repo_guard,
        strict_batch=options.strict_batch,
        run_jittest=options.jittest,
    )
    markdown = render_receipt_markdown(report)
    if options.receipt is not None:
        options.receipt.parent.mkdir(parents=True, exist_ok=True)
        options.receipt.write_text(markdown, encoding="utf-8")
    if options.json_out is not None:
        options.json_out.parent.mkdir(parents=True, exist_ok=True)
        options.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if options.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(markdown)
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
