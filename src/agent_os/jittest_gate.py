#!/usr/bin/env python3
"""ACH-style diff-scoped JiTTest mutation gate and RLVR shortcut detector.

Synthesizes targeted AST mutations on changed Python code (auth/bool flips,
boundary off-by-one, equality inversions, logic flips, return sabotage), executes
the project test suite inside an isolated shadow copy, and detects surviving
mutants (test theater) plus operator-overloading / extensional-hardcoding cheats.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_SHADOW_IGNORE = shutil.ignore_patterns(
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".pytest_cache", "dist", "build",
)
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


def _discover_changed_py_files(root: Path) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"],
            cwd=str(root), capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode == 0:
            files = [
                ln.strip() for ln in proc.stdout.splitlines()
                if ln.strip().endswith(".py") and not ln.strip().startswith("tests/")
            ]
            if files:
                return files
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*.py")
        if p.is_file() and "tests" not in p.parts and ".git" not in p.parts
    )[:5]


def _default_test_cmd(shadow_root: Path) -> list[str]:
    tests_dir = shadow_root / "tests"
    if tests_dir.is_dir():
        return [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
    return [sys.executable, "-m", "unittest", "discover", "-p", "test_*.py"]


def _run_shadow_tests(shadow_root: Path, cmd: list[str], timeout: int) -> bool:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    extra = [str(shadow_root)]
    if (shadow_root / "src").is_dir():
        extra.append(str(shadow_root / "src"))
    env["PYTHONPATH"] = os.pathsep.join(extra) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    try:
        proc = subprocess.run(
            cmd, cwd=str(shadow_root), env=env,
            capture_output=True, text=True, timeout=max(3, int(timeout)), check=False,
        )
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _evaluate_mutants_in_shadow(
    src_root: Path, mutants: list[dict[str, Any]], test_cmd: list[str] | None, timeout: int,
) -> tuple[bool, list[dict[str, Any]]]:
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ao-jittest-") as tmp:
        shadow = Path(tmp) / "repo"
        shutil.copytree(src_root, shadow, ignore=_SHADOW_IGNORE)
        cmd = list(test_cmd) if test_cmd else _default_test_cmd(shadow)
        baseline_ok = _run_shadow_tests(shadow, cmd, timeout)
        if not baseline_ok:
            return False, results
        for mut in mutants:
            target = _safe_inside(shadow, mut["file"])
            orig = target.read_text(encoding="utf-8", errors="replace")
            try:
                target.write_text(mut["mutated_source"], encoding="utf-8")
                survived = _run_shadow_tests(shadow, cmd, timeout)
            finally:
                target.write_text(orig, encoding="utf-8")
            results.append({
                "id": mut["id"],
                "file": mut["file"],
                "line": mut["line"],
                "kind": mut["kind"],
                "description": mut["description"],
                "status": "survived" if survived else "killed",
            })
    return True, results


def detect_extensional_shortcuts(source: str, rel_file: str) -> list[dict[str, Any]]:
    """Detect RLVR reward-hacking shortcuts: universal __eq__ hacks & literal lookup chains."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    hits: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in ("__eq__", "__ne__"):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Return) and isinstance(
                node.body[0].value, ast.Constant,
            ) and node.body[0].value.value is True:
                hits.append({
                    "kind": "operator_overload_cheat",
                    "file": rel_file,
                    "line": int(node.lineno),
                    "detail": f"{node.name} unconditionally returns True (verifier equality bypass).",
                })
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            lit_ifs = sum(
                1 for stmt in node.body
                if isinstance(stmt, ast.If)
                and isinstance(stmt.test, ast.Compare)
                and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.Eq)
                and any(isinstance(c, ast.Constant) for c in stmt.test.comparators)
                and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Return)
                and isinstance(stmt.body[0].value, ast.Constant)
            )
            if lit_ifs >= 4:
                hits.append({
                    "kind": "extensional_hardcoding",
                    "file": rel_file,
                    "line": int(node.lineno),
                    "detail": f"Function `{node.name}` has {lit_ifs} literal-equality hardcoded returns.",
                })
    return hits


def run_jittest_gate(
    root: Path | str,
    *,
    target_files: list[str] | None = None,
    test_cmd: list[str] | None = None,
    max_mutants: int = 5,
    timeout: int = 15,
) -> dict[str, Any]:
    """Run the ACH diff-scoped JiTTest mutation gate + shortcut audit on `root`."""
    t0 = time.monotonic()
    src_root = Path(root).expanduser().resolve()
    files = list(target_files) if target_files else _discover_changed_py_files(src_root)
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
            mutants.extend(generate_targeted_mutants(source, rel, max_mutants=budget))

    baseline_ok, outcomes = _evaluate_mutants_in_shadow(src_root, mutants, test_cmd, timeout)
    killed = sum(1 for o in outcomes if o["status"] == "killed")
    survived = sum(1 for o in outcomes if o["status"] == "survived")
    total = len(outcomes)
    kill_rate = round((killed / total) * 100.0, 1) if total else 100.0
    passed = baseline_ok and survived == 0 and not shortcuts
    return {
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


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os jittest`."""
    from agent_os import trajectory_audit

    parser = argparse.ArgumentParser(prog="agent-os jittest", description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--files", nargs="*", default=None, help="Explicit relative Python files to mutate")
    parser.add_argument("--max-mutants", type=int, default=5)
    parser.add_argument("--trajectory", type=Path, default=None, help="Optional JSONL transcript to audit")
    parser.add_argument("--json", action="store_true", dest="as_json")
    opts = parser.parse_args(list(arguments) if arguments is not None else None)
    jit = run_jittest_gate(opts.root, target_files=opts.files, max_mutants=opts.max_mutants)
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
