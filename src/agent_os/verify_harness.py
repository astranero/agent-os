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
        [--no-repo-guard] [--strict-batch] [--root DIR]
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import check_pull_request, repo_guard_bridge
from agent_os.paths import resolve_project_root

PACKAGE_PARENT = Path(__file__).resolve().parents[1]
SOFT_MAX_FILES = 5
SOFT_MAX_LOC = 300
HARD_MAX_LOC = 400

GENERATED_DIFF_FILES = frozenset(
    {"AGENTS.md", "CLAUDE.md", ".agents/hooks.json", ".agents/hook-policy.json", ".github/copilot-instructions.md"}
)
JS_HAZARD_RE = re.compile(r"\b(?:it|test|describe)\.(?:skip|only)\s*\(|\bdebugger\s*;")
TODO_COMMENT_RE = re.compile(r"(?:#|//)\s*(?:TODO|FIXME)\s*:", re.IGNORECASE)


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


def _run_subprocess(cmd: list[str], cwd: Path) -> tuple[int, str, str, int]:
    """Run a list-form subprocess with bytecode disabled and measure duration in ms."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    pkg_parent = str(PACKAGE_PARENT)
    existing_pp = env.get("PYTHONPATH", "")
    if pkg_parent not in existing_pp.split(os.pathsep):
        env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent
    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=env, check=False)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), elapsed_ms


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
        code, stdout, stderr, elapsed_ms = _run_subprocess(cmd, root)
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


def _resolve_tool_cmd(root: Path, module_name: str) -> list[str]:
    """Prefer the target repo's `tools/<module>.py`, falling back to `python -m agent_os.<module>`."""
    local = root / "tools" / f"{module_name}.py"
    if local.is_file():
        return [sys.executable, str(local)]
    return [sys.executable, "-m", f"agent_os.{module_name}"]


def run_governance_checks(root: Path) -> list[CheckResult]:
    """Run all applicable Agent OS governance, drift, rules, and security checks."""
    cmd_for = lambda mod: _resolve_tool_cmd(root, mod)
    specs: list[tuple[str, bool, list[str]]] = [
        ("constitution", (root / ".ai").is_dir(), [*cmd_for("validate_constitution"), str(root / ".ai")]),
        ("github-templates", (root / ".ai/templates/implementation-card.md").is_file(), [*cmd_for("generate_github_templates"), "--check", "--root", str(root)]),
        ("provider-drift", (root / ".ai/policies/role-permissions.yaml").is_file(), [*cmd_for("compile_providers"), "--check", "--root", str(root)]),
        ("repository-rules", (root / ".ai/policies/main-branch-ruleset.json").is_file(), [*cmd_for("validate_repository_rules"), "--root", str(root)]),
        ("agent-surface-audit", True, [*cmd_for("audit_agent_surface"), "--root", str(root)]),
    ]
    results: list[CheckResult] = []
    for name, applicable, cmd in specs:
        if not applicable:
            results.append(CheckResult(name, " ".join(cmd[1:]), "SKIP", 0, 0, "not applicable"))
            continue
        code, stdout, stderr, elapsed_ms = _run_subprocess(cmd, root)
        combined = stdout or stderr
        last_line = combined.splitlines()[-1] if combined else ("OK" if code == 0 else "failed")
        results.append(
            CheckResult(name, " ".join(Path(c).name if i == 1 else c for i, c in enumerate(cmd)), "PASS" if code == 0 else "FAIL", code, elapsed_ms, last_line)
        )
    return results


def _is_excluded_diff_file(rel_path: str) -> bool:
    """Return True if a path should be excluded from code batch-size limits."""
    return check_pull_request.is_excluded_from_batch_size(rel_path) or rel_path in GENERATED_DIFF_FILES


def _is_tautological_stmt(node: ast.Assert) -> bool:
    """Return True if a bare `assert` statement is trivially always true."""
    test = node.test
    if isinstance(test, ast.Constant) and test.value is True:
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
        return ast.dump(test.left) == ast.dump(test.comparators[0])
    return False


def _is_tautological_call(node: ast.Call) -> bool:
    """Return True if a unittest `assertTrue(True)` or `assertEqual(x, x)` call is tautological."""
    if not isinstance(node.func, ast.Attribute):
        return False
    attr = node.func.attr
    if attr == "assertTrue" and node.args:
        return isinstance(node.args[0], ast.Constant) and node.args[0].value is True
    return attr == "assertEqual" and len(node.args) >= 2 and ast.dump(node.args[0]) == ast.dump(node.args[1])


def _has_real_assertion(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if a `test_*` function contains at least one assertion or helper assertion call."""
    for child in ast.walk(func_node):
        if isinstance(child, ast.Assert):
            return True
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr.startswith(("assert", "fail", "raises", "check_", "verify_")):
                return True
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            if child.func.id.startswith(("assert", "check_", "verify_")):
                return True
    return False


def _python_call_hazards(node: ast.Call, rel_path: str, is_test: bool) -> list[str]:
    """Check one AST call node for debuggers or tautological unittest assertions."""
    if isinstance(node.func, ast.Name) and node.func.id == "breakpoint":
        return [f"{rel_path}:{node.lineno}: debug call `breakpoint()`"]
    if isinstance(node.func, ast.Attribute) and node.func.attr == "set_trace":
        return [f"{rel_path}:{node.lineno}: debug call `pdb.set_trace()`"]
    if is_test and _is_tautological_call(node):
        return [f"{rel_path}:{node.lineno}: tautological test assertion"]
    return []


def _python_test_func_hazards(
    node: ast.FunctionDef | ast.AsyncFunctionDef, rel_path: str
) -> list[str]:
    """Check one test function node for skip decorators or missing assertions."""
    hazards: list[str] = []
    for dec in node.decorator_list:
        dec_text = ast.unparse(dec)
        if "unittest.skip" in dec_text or "pytest.mark.skip" in dec_text:
            hazards.append(f"{rel_path}:{dec.lineno}: test skip decorator `@{dec_text}`")
    if node.name.startswith("test_") and not _has_real_assertion(node):
        hazards.append(f"{rel_path}:{node.lineno}: test '{node.name}' has no assertions")
    return hazards


def _is_silent_broad_except(node: ast.ExceptHandler) -> bool:
    """Return True if an except handler silently swallows broad exceptions with `pass`."""
    is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
    return is_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass)


def _scan_python_file_hazards(file_path: Path, rel_path: str) -> list[str]:
    """Inspect a Python file's AST for debuggers, silent excepts, skipped tests, and weak tests."""
    try:
        tree = ast.parse(file_path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    is_test = rel_path.startswith("tests/") and file_path.name.startswith("test_")
    hazards: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            hazards.extend(_python_call_hazards(node, rel_path, is_test))
        elif isinstance(node, ast.Assert) and is_test and _is_tautological_stmt(node):
            hazards.append(f"{rel_path}:{node.lineno}: tautological `assert`")
        elif isinstance(node, ast.ExceptHandler) and _is_silent_broad_except(node):
            hazards.append(f"{rel_path}:{node.lineno}: silent broad `except: pass`")
        elif is_test and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            hazards.extend(_python_test_func_hazards(node, rel_path))
    return hazards


def _parse_numstat(numstat_out: str) -> tuple[list[str], int, int]:
    """Parse `git diff --numstat` into `(all_files, code_files_count, net_code_loc)`."""
    changed_files: list[str] = []
    code_files, net_loc = 0, 0
    for row in numstat_out.splitlines():
        parts = row.split("\t")
        if len(parts) < 3:
            continue
        added_s, deleted_s, path_str = parts[0], parts[1], parts[2]
        changed_files.append(path_str)
        if not _is_excluded_diff_file(path_str):
            code_files += 1
            if added_s.isdigit() and deleted_s.isdigit():
                net_loc += int(added_s) + int(deleted_s)
    return changed_files, code_files, net_loc


def _select_git_diff_args(root: Path, diff_base: str | None) -> tuple[list[str], str]:
    """Determine git diff range arguments and a human-readable range label."""
    if diff_base:
        return [diff_base], f"{diff_base}..WORKTREE"
    code, status_out, _, _ = _run_subprocess(["git", "status", "--porcelain"], root)
    if code == 0 and status_out:
        has_head, _, _, _ = _run_subprocess(["git", "rev-parse", "--verify", "HEAD"], root)
        if has_head == 0:
            return ["HEAD"], "HEAD..WORKTREE"
        return ["--cached"], "INDEX"
    has_parent, _, _, _ = _run_subprocess(["git", "rev-parse", "--verify", "HEAD~1"], root)
    if has_parent == 0:
        return ["HEAD~1..HEAD"], "HEAD~1..HEAD"
    return [], "CLEAN"


def _scan_added_diff_lines(patch_text: str) -> tuple[list[str], list[str]]:
    """Scan added lines in unified diff for JS test skips and TODO/FIXME comments."""
    hazards: list[str] = []
    advisories: list[str] = []
    current_file = ""
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        if current_file.endswith((".js", ".ts", ".jsx", ".tsx")) and JS_HAZARD_RE.search(added):
            hazards.append(f"{current_file}: added test skip or debugger statement")
        if current_file.endswith((".py", ".js", ".ts", ".tsx", ".go", ".rs", ".sh")) and TODO_COMMENT_RE.search(added):
            advisories.append(f"{current_file}: added unresolved TODO/FIXME comment")
    return hazards, advisories


def _empty_diff_audit(available: bool, range_label: str) -> dict[str, Any]:
    """Return an empty diff-audit result dictionary."""
    return {
        "available": available, "range": range_label, "files_changed": 0, "code_files_changed": 0,
        "net_loc": 0, "soft_limit_exceeded": False, "hard_limit_exceeded": False, "hazards": [], "advisories": [],
    }


def _inspect_untracked_file(root: Path, rel: str) -> tuple[int, int, list[str], list[str]] | None:
    """Measure one untracked non-symlink file for batch size and JS/TODO hazards."""
    full = root / rel
    if not full.is_file() or full.is_symlink():
        return None
    try:
        text = full.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return 0, 0, [], []
    is_code = not _is_excluded_diff_file(rel)
    hazards = [f"{rel}: added test skip or debugger statement"] if rel.endswith((".js", ".ts", ".jsx", ".tsx")) and JS_HAZARD_RE.search(text) else []
    advisories = [f"{rel}: added unresolved TODO/FIXME comment"] if rel.endswith((".py", ".js", ".ts", ".tsx", ".go", ".rs", ".sh")) and TODO_COMMENT_RE.search(text) else []
    return (1 if is_code else 0), (len(text.splitlines()) if is_code else 0), hazards, advisories


def _collect_untracked_worktree(root: Path, existing: set[str]) -> tuple[list[str], int, int, list[str], list[str]]:
    """Inspect untracked non-ignored files for batch size and JS/TODO hazards."""
    code, out, _, _ = _run_subprocess(["git", "ls-files", "--others", "--exclude-standard"], root)
    if code != 0 or not out:
        return [], 0, 0, [], []
    added_files, hazards, advisories = [], [], []
    code_files = net_loc = 0
    for rel in (line.strip() for line in out.splitlines() if line.strip()):
        if rel in existing or (info := _inspect_untracked_file(root, rel)) is None:
            continue
        added_files.append(rel)
        code_files, net_loc = code_files + info[0], net_loc + info[1]
        hazards.extend(info[2])
        advisories.extend(info[3])
    return added_files, code_files, net_loc, hazards, advisories


def audit_git_diff(root: Path, diff_base: str | None = None) -> dict[str, Any]:
    """Audit git diff size, whitespace/conflicts, added-line hazards, and test integrity."""
    in_git, _, _, _ = _run_subprocess(["git", "rev-parse", "--is-inside-work-tree"], root)
    if in_git != 0:
        return _empty_diff_audit(False, "NONE")
    diff_args, label = _select_git_diff_args(root, diff_base)
    if not diff_args:
        return _empty_diff_audit(True, label)

    hazards: list[str] = []
    chk_code, chk_out, _, _ = _run_subprocess(["git", "diff", "--check", *diff_args], root)
    if chk_code != 0:
        hazards.append(f"git diff --check failed: {chk_out.splitlines()[0] if chk_out else 'whitespace/conflict error'}")

    _, numstat_out, _, _ = _run_subprocess(["git", "diff", "--numstat", *diff_args], root)
    changed_files, code_files, net_loc = _parse_numstat(numstat_out)
    _, patch_out, _, _ = _run_subprocess(["git", "diff", "--unified=0", *diff_args], root)
    patch_hazards, advisories = _scan_added_diff_lines(patch_out)
    hazards.extend(patch_hazards)

    if label.endswith("WORKTREE") or label == "INDEX":
        un_files, un_code, un_loc, un_haz, un_adv = _collect_untracked_worktree(root, set(changed_files))
        changed_files.extend(un_files); code_files += un_code; net_loc += un_loc
        hazards.extend(un_haz); advisories.extend(un_adv)
    for rel in changed_files:
        if rel.endswith(".py") and (root / rel).is_file():
            hazards.extend(_scan_python_file_hazards(root / rel, rel))

    return {
        "available": True, "range": label, "files_changed": len(changed_files),
        "code_files_changed": code_files, "net_loc": net_loc,
        "soft_limit_exceeded": code_files > SOFT_MAX_FILES or net_loc > SOFT_MAX_LOC,
        "hard_limit_exceeded": net_loc > HARD_MAX_LOC,
        "hazards": sorted(set(hazards)), "advisories": sorted(set(advisories)),
    }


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
    jit = jittest_gate.run_jittest_gate(repo_root, diff_range=diff_base)
    chk = CheckResult(
        "jittest", "agent-os jittest", "PASS" if jit["passed"] else "FAIL",
        0 if jit["passed"] else 1, int(jit.get("duration_ms", 0)),
        f"{jit['mutants_killed']}/{jit['mutants_tested']} killed, {len(jit['shortcut_findings'])} shortcut(s)",
    )
    return chk, jit


def build_verification_report(root: Path, **options: Any) -> dict[str, Any]:
    """Execute the full verification harness and return a structured report dictionary."""
    repo_root = Path(root).resolve()
    diff_base = options.get("diff_base")
    test_check, test_stats = _run_tests_stage(repo_root, options.get("junit_path"))
    checks: list[CheckResult] = [test_check, *run_governance_checks(repo_root)]
    diff_audit = audit_git_diff(repo_root, diff_base=diff_base)
    rg_check, rg_info = run_repo_guard(repo_root, disabled=bool(options.get("no_repo_guard", False)), diff_range=options.get("repo_guard_diff"))
    if rg_check is not None:
        checks.append(rg_check)
    jit_rep: dict[str, Any] | None = None
    if options.get("run_jittest"):
        jit_chk, jit_rep = _run_jittest_check(repo_root, diff_base)
        checks.append(jit_chk)
    failed = any(c.status == "FAIL" for c in checks) or bool(diff_audit["hazards"]) or (bool(options.get("strict_batch")) and diff_audit["hard_limit_exceeded"])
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
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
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
