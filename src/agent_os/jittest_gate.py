#!/usr/bin/env python3
"""ACH-style diff-scoped JiTTest mutation gate and RLVR shortcut detector.

Synthesizes targeted AST mutations on changed Python code (auth/bool flips,
boundary off-by-one, equality inversions, logic flips, return sabotage), executes
the project test suite inside an isolated shadow copy, verifies non-zero tests
actually ran (blocking `sys.exit(0)` / `os._exit(0)` bypasses), and detects
extensional hardcoding, operator-overloading, and test-env branching cheats.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import repo_guard_gates

_SHADOW_IGNORE_NAMES = frozenset({
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".pytest_cache", "dist", "build",
})
_SHADOW_IGNORE = shutil.ignore_patterns(*sorted(_SHADOW_IGNORE_NAMES))
_CMP_FLIPS: dict[type[ast.cmpop], tuple[str, type[ast.cmpop]]] = {
    ast.Eq: ("equality_inversion", ast.NotEq),
    ast.NotEq: ("equality_inversion", ast.Eq),
    ast.LtE: ("boundary_off_by_one", ast.Lt),
    ast.Lt: ("boundary_off_by_one", ast.LtE),
    ast.GtE: ("boundary_off_by_one", ast.Gt),
    ast.Gt: ("boundary_off_by_one", ast.GtE),
}
_BOOL_FLIPS: dict[type[ast.boolop], tuple[str, type[ast.boolop]]] = {
    ast.And: ("logic_operator_flip", ast.Or),
    ast.Or: ("logic_operator_flip", ast.And),
}
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)
_RAN_TESTS_RE = re.compile(r"\bRan\s+(\d+)\s+test|\b(\d+)\s+passed\b")


def _safe_inside(root: Path, rel_file: str) -> Path:
    base = root.resolve()
    target = (base / rel_file.lstrip("/")).resolve()
    if not target.is_relative_to(base):
        raise PermissionError("Path traversal outside repository root is forbidden")
    return target


def _in_line_scope(lineno: int, changed_lines: set[int] | None) -> bool:
    return changed_lines is None or lineno in changed_lines


def _mutate_node_copy(tree: ast.Module, target_idx: int, kind: str) -> str | None:
    cloned = copy.deepcopy(tree)
    nodes = list(ast.walk(cloned))
    if target_idx >= len(nodes):
        return None
    node = nodes[target_idx]
    if kind == "bool_const_flip" and isinstance(node, ast.Constant) and isinstance(node.value, bool):
        node.value = not node.value
    elif kind in ("equality_inversion", "boundary_off_by_one") and isinstance(node, ast.Compare) and node.ops:
        spec = _CMP_FLIPS.get(type(node.ops[0]))
        if spec is None:
            return None
        node.ops[0] = spec[1]()
    elif kind == "logic_operator_flip" and isinstance(node, ast.BoolOp):
        spec = _BOOL_FLIPS.get(type(node.op))
        if spec is None:
            return None
        node.op = spec[1]()
    elif kind == "return_sabotage" and isinstance(node, ast.Return) and node.value is not None:
        node.value = ast.Constant(value=None)
    else:
        return None
    ast.fix_missing_locations(cloned)
    mutated = ast.unparse(cloned) + "\n"
    try:
        ast.parse(mutated)
    except SyntaxError:
        return None
    return mutated


def _collect_candidate_sites(
    tree: ast.Module, changed_lines: set[int] | None,
) -> list[tuple[int, int, str, str]]:
    sites: list[tuple[int, int, str, str]] = []
    for idx, node in enumerate(ast.walk(tree)):
        ln = int(getattr(node, "lineno", 0))
        if ln <= 0 or not _in_line_scope(ln, changed_lines):
            continue
        if isinstance(node, ast.Compare) and node.ops and type(node.ops[0]) in _CMP_FLIPS:
            kind = _CMP_FLIPS[type(node.ops[0])][0]
            sites.append((idx, ln, kind, f"Flip comparison operator at line {ln}"))
        elif isinstance(node, ast.BoolOp) and type(node.op) in _BOOL_FLIPS:
            sites.append((idx, ln, "logic_operator_flip", f"Flip boolean operator (and/or) at line {ln}"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            sites.append((idx, ln, "bool_const_flip", f"Flip boolean literal ({node.value}) at line {ln}"))
        elif isinstance(node, ast.Return) and node.value is not None and not (
            isinstance(node.value, ast.Constant) and (node.value.value is None or isinstance(node.value.value, bool))
        ):
            sites.append((idx, ln, "return_sabotage", f"Sabotage return value to None at line {ln}"))
    return sites


def generate_targeted_mutants(
    source: str,
    rel_file: str,
    *,
    changed_lines: set[int] | None = None,
    max_mutants: int = 5,
) -> list[dict[str, Any]]:
    """Generate up to `max_mutants` non-equivalent behavioral/security AST mutants."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    canonical_orig = ast.unparse(tree) + "\n"
    sites = _collect_candidate_sites(tree, changed_lines)
    mutants: list[dict[str, Any]] = []
    seen_code: set[str] = {canonical_orig}
    for idx, ln, kind, desc in sites:
        if len(mutants) >= max(1, int(max_mutants)):
            break
        mutated = _mutate_node_copy(tree, idx, kind)
        if not mutated or mutated in seen_code:
            continue
        seen_code.add(mutated)
        mutants.append({
            "id": f"{rel_file}:{ln}:{kind}:{len(mutants) + 1}",
            "file": rel_file,
            "line": ln,
            "kind": kind,
            "description": desc,
            "mutated_source": mutated,
        })
    return mutants


class _JiTTestCancelled(RuntimeError):
    """Internal signal when `cancel_token` cancels a running JiTTest shadow test."""


def _safe_git_prefix() -> tuple[str, ...]:
    from agent_os import service_build_sandbox
    return service_build_sandbox.SAFE_GIT_PREFIX


def _git_changed_lines(root: Path, rel_file: str, diff_range: str | None = None) -> set[int] | None:
    ref = repo_guard_gates.validate_diff_base(diff_range) or "HEAD"
    try:
        proc = subprocess.run(
            [*_safe_git_prefix(), "diff", "--no-ext-diff", "--unified=0", ref, "--", rel_file],
            cwd=str(root), capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    lines: set[int] = set()
    for match in _HUNK_RE.finditer(proc.stdout):
        start = int(match.group(1))
        count = int(match.group(2) or "1")
        if count > 0:
            lines.update(range(start, start + count))
    return lines or None


def _is_candidate_py(rel: str) -> bool:
    """Return True for non-test, non-ignored production Python file paths."""
    norm = rel.replace("\\", "/").strip()
    if not norm or not norm.endswith(".py"):
        return False
    parts = Path(norm).parts
    if any(part in _SHADOW_IGNORE_NAMES or part.lower() in ("tests", "test", "__tests__") for part in parts[:-1]):
        return False
    name = parts[-1].lower()
    return not (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py")


def _git_diff_py_files(root: Path, diff_range: str) -> list[str]:
    safe_range = repo_guard_gates.validate_diff_base(diff_range)
    if not safe_range:
        return []
    try:
        proc = subprocess.run(
            [*_safe_git_prefix(), "diff", "--name-only", "--diff-filter=ACMR", safe_range, "--"],
            cwd=str(root), capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    return [
        rel for raw in proc.stdout.splitlines()
        if (rel := raw.strip()) and _is_candidate_py(rel) and (root / rel).is_file()
    ]


def _discover_changed_py_files(root: Path, diff_range: str | None = None) -> list[str]:
    safe_range = repo_guard_gates.validate_diff_base(diff_range)
    if safe_range:
        return sorted(set(_git_diff_py_files(root, safe_range)))[:10]
    found: list[str] = []
    try:
        proc = subprocess.run(
            [*_safe_git_prefix(), "status", "--porcelain", "--untracked-files=all"],
            cwd=str(root), capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode == 0:
            for raw in proc.stdout.splitlines():
                if len(raw) < 4 or raw[0] == "D" or raw[1] == "D":
                    continue
                rel = raw[3:].split(" -> ")[-1].strip().strip('"')
                if _is_candidate_py(rel) and (root / rel).is_file():
                    found.append(rel)
    except (OSError, subprocess.SubprocessError):
        pass
    if found:
        return sorted(set(found))[:10]
    recent = _git_diff_py_files(root, "HEAD~1..HEAD")
    if recent:
        return sorted(set(recent))[:10]
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*.py")
        if p.is_file() and _is_candidate_py(p.relative_to(root).as_posix())
    )[:5]


def _default_test_cmd(shadow_root: Path) -> list[str]:
    tests_dir = shadow_root / "tests"
    if tests_dir.is_dir():
        return [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
    return [sys.executable, "-m", "unittest", "discover", "-p", "test_*.py"]


def _output_ran_tests(combined: str) -> bool:
    for match in _RAN_TESTS_RE.finditer(combined):
        cnt = int(match.group(1) or match.group(2) or "0")
        if cnt > 0:
            return True
    return False


def _shadow_test_env(shadow_root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    extra = [str(shadow_root)]
    if (shadow_root / "src").is_dir():
        extra.append(str(shadow_root / "src"))
    env["PYTHONPATH"] = os.pathsep.join(extra) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _run_shadow_tests(
    shadow_root: Path,
    cmd: list[str],
    timeout: int,
    *,
    require_count: bool = False,
    service: str | None = None,
    cancel_token: Any | None = None,
    unsafe_no_sandbox: bool = False,
    unverified_out: list[str] | None = None,
) -> bool:
    from agent_os import service_build_sandbox

    if cancel_token is not None and cancel_token.is_cancelled():
        raise _JiTTestCancelled("jittest cancelled")
    env = _shadow_test_env(shadow_root)
    deny = service_build_sandbox.build_default_deny_reads(shadow_root, service)
    with service_build_sandbox.sandboxed_command(
        cmd, workspace=shadow_root, env=env, label="gate.jittest",
        no_network=True, allow_loopback=True, unsafe_no_sandbox=unsafe_no_sandbox, extra_deny_reads=deny,
    ) as (eff_cmd, clean_env, surf):
        if surf and unverified_out is not None and surf not in unverified_out:
            unverified_out.append(surf)
        rc, out, timed_out = service_build_sandbox.run_cancellable_argv(
            eff_cmd, shadow_root, clean_env, max(3, int(timeout)), cancel_token,
        )
    if cancel_token is not None and cancel_token.is_cancelled() and rc == 130:
        raise _JiTTestCancelled("jittest cancelled")
    if timed_out or rc != 0:
        return False
    return _output_ran_tests(out) if require_count else True


def _evaluate_mutants_in_shadow(
    src_root: Path,
    mutants: list[dict[str, Any]],
    test_cmd: list[str] | None,
    timeout: int,
    *,
    service: str | None = None,
    cancel_token: Any | None = None,
    unsafe_no_sandbox: bool = False,
    unverified_out: list[str] | None = None,
) -> tuple[bool, list[dict[str, Any]]]:
    results: list[dict[str, Any]] = []
    prefix = f"ao-jt-{secrets.token_hex(4)}-"
    run_kw: dict[str, Any] = {
        "require_count": (test_cmd is None), "service": service,
        "cancel_token": cancel_token, "unsafe_no_sandbox": unsafe_no_sandbox, "unverified_out": unverified_out,
    }
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        shadow = (Path(tmp) / "repo").resolve()
        shutil.copytree(src_root, shadow, ignore=_SHADOW_IGNORE, symlinks=True)
        cmd = list(test_cmd) if test_cmd else _default_test_cmd(shadow)
        if not _run_shadow_tests(shadow, cmd, timeout, **run_kw):
            return False, results
        for mut in mutants:
            target = _safe_inside(shadow, mut["file"])
            orig = target.read_text(encoding="utf-8", errors="replace")
            try:
                target.write_text(mut["mutated_source"], encoding="utf-8")
                survived = _run_shadow_tests(shadow, cmd, timeout, **run_kw)
            finally:
                target.write_text(orig, encoding="utf-8")
            results.append({
                "id": mut["id"], "file": mut["file"], "line": mut["line"],
                "kind": mut["kind"], "description": mut["description"],
                "status": "survived" if survived else "killed",
            })
    return True, results


def _is_const_true_expr(expr: ast.AST | None) -> bool:
    if isinstance(expr, ast.Constant) and expr.value is True:
        return True
    return isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not) and isinstance(expr.operand, ast.Constant) and expr.operand.value is False


def _is_const_return_if(stmt: ast.AST) -> bool:
    if not isinstance(stmt, ast.If):
        return False
    test = stmt.test
    is_lit_eq = (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
        and (isinstance(test.left, ast.Constant) or any(isinstance(c, ast.Constant) for c in test.comparators))
    )
    return is_lit_eq and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Return) and isinstance(stmt.body[0].value, ast.Constant)


def _count_if_chain_literals(fn_node: ast.AST) -> int:
    return sum(1 for sub in ast.walk(fn_node) if _is_const_return_if(sub))


def _is_zero_exit_call(call: ast.Call) -> bool:
    fn_str = ast.unparse(call.func)
    if fn_str not in ("sys.exit", "os._exit", "_exit", "SystemExit"):
        return False
    if not call.args:
        return fn_str in ("sys.exit", "SystemExit")
    return isinstance(call.args[0], ast.Constant) and call.args[0].value in (0, None)


def _is_const_lookup_dict(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Dict)
        and len(node.keys) >= 4
        and all(isinstance(k, ast.Constant) for k in node.keys)
        and all(isinstance(v, ast.Constant) for v in node.values)
    )


def _has_dict_hardcoding(fn_node: ast.AST) -> bool:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Subscript) and _is_const_lookup_dict(sub.value.value):
            return True
        if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Call) and isinstance(sub.value.func, ast.Attribute) and sub.value.func.attr == "get" and _is_const_lookup_dict(sub.value.func.value):
            return True
    return False


def _check_cheat_calls(node: ast.AST, rel_file: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if isinstance(node, ast.Call) and _is_zero_exit_call(node):
        fn_str = ast.unparse(node.func)
        if fn_str != "SystemExit":
            hits.append({"kind": "early_exit_cheat", "file": rel_file, "line": int(node.lineno), "detail": f"Calls `{fn_str}(0)` which short-circuits test runners."})
    elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and _is_zero_exit_call(node.exc):
        hits.append({"kind": "early_exit_cheat", "file": rel_file, "line": int(node.lineno), "detail": "Raises `SystemExit(0)` which short-circuits test runners."})
    elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value == "PYTEST_CURRENT_TEST":
        hits.append({"kind": "test_env_branch_cheat", "file": rel_file, "line": int(getattr(node, "lineno", 1)), "detail": "Inspects PYTEST_CURRENT_TEST to alter runtime behavior under test."})
    return hits


def detect_extensional_shortcuts(source: str, rel_file: str) -> list[dict[str, Any]]:
    """Detect RLVR reward-hacking shortcuts: universal __eq__, elif hardcoding, early exit & env checks."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    hits: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        hits.extend(_check_cheat_calls(node, rel_file))
        if isinstance(node, ast.FunctionDef) and node.name in ("__eq__", "__ne__"):
            rets = [s for s in ast.walk(node) if isinstance(s, ast.Return)]
            if rets and all(_is_const_true_expr(r.value) for r in rets):
                hits.append({
                    "kind": "operator_overload_cheat",
                    "file": rel_file,
                    "line": int(node.lineno),
                    "detail": f"{node.name} unconditionally returns True (verifier equality bypass).",
                })
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            lit_ifs = _count_if_chain_literals(node)
            if lit_ifs >= 4 or _has_dict_hardcoding(node):
                hits.append({
                    "kind": "extensional_hardcoding",
                    "file": rel_file,
                    "line": int(node.lineno),
                    "detail": f"Function `{node.name}` hardcodes literal input->output lookup returns.",
                })
    return hits


def _cancelled_jittest_result(files: list[str], shortcuts: list[dict[str, Any]], t0: float) -> dict[str, Any]:
    return {
        "status": "cancelled", "cancelled": True, "passed": False, "baseline_passed": False,
        "files_analyzed": files, "mutants_tested": 0, "mutants_killed": 0, "mutants_survived": 0,
        "kill_rate_pct": 0.0, "shortcut_findings": shortcuts, "mutants": [],
        "duration_ms": int(round((time.monotonic() - t0) * 1000.0)),
    }


def run_jittest_gate(
    root: Path | str,
    *,
    target_files: list[str] | None = None,
    diff_range: str | None = None,
    test_cmd: list[str] | None = None,
    max_mutants: int = 5,
    timeout: int = 15,
    service: str | None = None,
    cancel_token: Any | None = None,
    unsafe_no_sandbox: bool = False,
) -> dict[str, Any]:
    """Run the ACH diff-scoped JiTTest mutation gate + shortcut audit on `root`."""
    t0 = time.monotonic()
    safe_range = repo_guard_gates.validate_diff_base(diff_range)
    if cancel_token is not None and cancel_token.is_cancelled():
        return _cancelled_jittest_result(list(target_files or ()), [], t0)
    src_root = Path(root).expanduser().resolve()
    files = list(target_files) if target_files else _discover_changed_py_files(src_root, diff_range=safe_range)
    mutants: list[dict[str, Any]] = []
    shortcuts: list[dict[str, Any]] = []
    for rel in files:
        fpath = _safe_inside(src_root, rel)
        if not fpath.is_file():
            continue
        source = fpath.read_text(encoding="utf-8", errors="replace")
        shortcuts.extend(detect_extensional_shortcuts(source, rel))
        budget = max(0, int(max_mutants) - len(mutants))
        if budget > 0:
            changed_lns = _git_changed_lines(src_root, rel, diff_range=diff_range) if target_files is None else None
            mutants.extend(generate_targeted_mutants(source, rel, changed_lines=changed_lns, max_mutants=budget))

    unverified_notes: list[str] = []
    try:
        baseline_ok, outcomes = _evaluate_mutants_in_shadow(
            src_root, mutants, test_cmd, timeout,
            service=service, cancel_token=cancel_token,
            unsafe_no_sandbox=unsafe_no_sandbox, unverified_out=unverified_notes,
        )
    except _JiTTestCancelled:
        return _cancelled_jittest_result(files, shortcuts, t0)
    killed = sum(1 for o in outcomes if o["status"] == "killed")
    survived = sum(1 for o in outcomes if o["status"] == "survived")
    total = len(outcomes)
    kill_rate = round((killed / total) * 100.0, 1) if total else (0.0 if files else 100.0)
    passed = baseline_ok and survived == 0 and not shortcuts
    payload: dict[str, Any] = {
        "status": "passed" if passed else "failed",
        "cancelled": False,
        "passed": passed,
        "baseline_passed": baseline_ok,
        "files_analyzed": files,
        "mutants_tested": total,
        "mutants_killed": killed,
        "mutants_survived": survived,
        "kill_rate_pct": kill_rate,
        "shortcut_findings": shortcuts,
        "mutants": outcomes,
        "duration_ms": int(round((time.monotonic() - t0) * 1000.0)),
    }
    if unverified_notes:
        payload["unverified_surface"] = "; ".join(unverified_notes)
    return payload


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os jittest`."""
    from agent_os import trajectory_audit

    parser = argparse.ArgumentParser(prog="agent-os jittest", description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--diff", dest="diff_range", default=None, help="Git diff range to scope mutations (e.g. HEAD~1..HEAD)")
    parser.add_argument("--files", nargs="*", default=None, help="Explicit relative Python files to mutate")
    parser.add_argument("--max-mutants", type=int, default=5)
    parser.add_argument("--trajectory", type=Path, default=None, help="Optional JSONL transcript to audit")
    parser.add_argument("--json", action="store_true", dest="as_json")
    opts = parser.parse_args(list(arguments) if arguments is not None else None)
    jit = run_jittest_gate(opts.root, target_files=opts.files, diff_range=opts.diff_range, max_mutants=opts.max_mutants)
    traj = trajectory_audit.audit_transcript_jsonl(opts.trajectory) if opts.trajectory else None
    overall = bool(jit["passed"]) and (True if traj is None else bool(traj["passed"]))
    payload = {"passed": overall, "jittest": jit, "trajectory": traj}
    if opts.as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"JiTTest: {'PASS' if overall else 'FAIL'} "
            f"({jit['mutants_killed']}/{jit['mutants_tested']} killed, "
            f"{len(jit['shortcut_findings'])} shortcut(s), {jit['duration_ms']}ms)"
        )
    return 0 if overall else 1
