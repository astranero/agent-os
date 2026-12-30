#!/usr/bin/env python3
"""Git diff quality, small-batch size, and Python/JS test-integrity auditor for `verify_harness`."""

from __future__ import annotations

import ast
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from agent_os import check_pull_request, repo_guard_gates, telemetry

PACKAGE_PARENT = Path(__file__).resolve().parents[1]
SOFT_MAX_FILES = 5
SOFT_MAX_LOC = 300
HARD_MAX_LOC = 400

GENERATED_DIFF_FILES = frozenset(
    {"AGENTS.md", "CLAUDE.md", ".agents/hooks.json", ".agents/hook-policy.json", ".github/copilot-instructions.md"}
)
JS_HAZARD_RE = re.compile(r"\b(?:it|test|describe)\.(?:skip|only)\s*\(|\bdebugger\s*;")
TODO_COMMENT_RE = re.compile(r"(?:#|//)\s*(?:TODO|FIXME)\s*:", re.IGNORECASE)


def run_subprocess(cmd: list[str], cwd: Path) -> tuple[int, str, str, int]:
    """Run a list-form subprocess with bytecode disabled and measure duration in ms."""
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    pkg_parent = str(PACKAGE_PARENT)
    existing_pp = env.get("PYTHONPATH", "")
    if pkg_parent not in existing_pp.split(os.pathsep):
        env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent
    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=env, check=False)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), elapsed_ms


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


def scan_python_file_hazards(file_path: Path, rel_path: str) -> list[str]:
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
    safe_base = repo_guard_gates.validate_diff_base(diff_base)
    if safe_base:
        return [safe_base], f"{safe_base}..WORKTREE"
    code, status_out, _, _ = run_subprocess(["git", "status", "--porcelain"], root)
    if code == 0 and status_out:
        has_head, _, _, _ = run_subprocess(["git", "rev-parse", "--verify", "HEAD"], root)
        if has_head == 0:
            return ["HEAD"], "HEAD..WORKTREE"
        return ["--cached"], "INDEX"
    has_parent, _, _, _ = run_subprocess(["git", "rev-parse", "--verify", "HEAD~1"], root)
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
    code, out, _, _ = run_subprocess(["git", "ls-files", "--others", "--exclude-standard"], root)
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
    diff_base = repo_guard_gates.validate_diff_base(diff_base)
    in_git, _, _, _ = run_subprocess(["git", "rev-parse", "--is-inside-work-tree"], root)
    if in_git != 0:
        return _empty_diff_audit(False, "NONE")
    diff_args, label = _select_git_diff_args(root, diff_base)
    if not diff_args:
        return _empty_diff_audit(True, label)

    hazards: list[str] = []
    chk_code, chk_out, _, _ = run_subprocess(["git", "diff", "--check", *diff_args, "--"], root)
    if chk_code != 0:
        hazards.append(f"git diff --check failed: {chk_out.splitlines()[0] if chk_out else 'whitespace/conflict error'}")

    _, numstat_out, _, _ = run_subprocess(["git", "diff", "--numstat", *diff_args, "--"], root)
    changed_files, code_files, net_loc = _parse_numstat(numstat_out)
    _, patch_out, _, _ = run_subprocess(["git", "diff", "--unified=0", *diff_args, "--"], root)
    patch_hazards, advisories = _scan_added_diff_lines(patch_out)
    hazards.extend(patch_hazards)

    if label.endswith("WORKTREE") or label == "INDEX":
        un_files, un_code, un_loc, un_haz, un_adv = _collect_untracked_worktree(root, set(changed_files))
        changed_files.extend(un_files)
        code_files += un_code
        net_loc += un_loc
        hazards.extend(un_haz)
        advisories.extend(un_adv)
    for rel in changed_files:
        if rel.endswith(".py") and (root / rel).is_file():
            hazards.extend(scan_python_file_hazards(root / rel, rel))

    return {
        "available": True, "range": label, "files_changed": len(changed_files),
        "code_files_changed": code_files, "net_loc": net_loc,
        "soft_limit_exceeded": code_files > SOFT_MAX_FILES or net_loc > SOFT_MAX_LOC,
        "hard_limit_exceeded": net_loc > HARD_MAX_LOC,
        "hazards": sorted(set(hazards)), "advisories": sorted(set(advisories)),
    }
