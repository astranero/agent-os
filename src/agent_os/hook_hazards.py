#!/usr/bin/env python3
"""Single-file AST, comment-suppression, and test-weakening hazard scanner.

Used by `agent_os.hook_runtime` during `PostToolUse` to catch:
* Trojan Source / hidden bidirectional Unicode characters (unless deduplicated
  with a co-installed `repo-guard` engine hook)
* Live provider secrets (unless deduplicated with `repo-guard` engine hook)
* Silent broad `except: pass` error swallowing
* Test-weakening decorators (`@unittest.skip`, `@pytest.mark.skip`, `.skip`/`.only`)
* Tautological assertions (`assert True`, `assert x == x`, `assertTrue(True)`)
* Blanket lint/type suppressions (`# noqa`, `# type: ignore`, `@ts-ignore`, `eslint-disable`)
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path

from agent_os import shell_safety_rules

TROJAN_UNICODE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\u061c\U000e0000-\U000e007f]")
JS_TEST_SKIP_RE = re.compile(r"\b(?:it|test|describe)\.(?:skip|only|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(")
PY_BLANKET_IGNORE_RE = re.compile(
    r"^#\s*(?:(?:(?:ruff|flake8):\s*)?noqa(?:\s*$|\s+#)|type:\s*ignore(?!\s*\[)(?:\s*$|\s+.*$))",
    re.IGNORECASE,
)
JS_BLANKET_IGNORE_RE = re.compile(
    r"^(?://|/\*)\s*(?:@ts-(?:ignore|nocheck)\b|eslint-disable(?:-next-line|-line)?\s*(?:--.*)?(?:\*/|$))"
)
JS_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/'
)


def _is_silent_broad_except(node: ast.ExceptHandler) -> bool:
    """Return True if an except handler silently swallows broad exceptions with `pass`."""
    is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
    return is_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass)


def _find_skip_decorators(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> list[str]:
    """Return hazard messages for any unittest/pytest skip decorators on a test node."""
    hits: list[str] = []
    for dec in node.decorator_list:
        dec_text = ast.unparse(dec)
        if "unittest.skip" in dec_text or "pytest.mark.skip" in dec_text:
            hits.append(f"line {dec.lineno}: test weakening decorator `@{dec_text}`")
    return hits


def _same_const_or_name(left: ast.AST, right: ast.AST) -> bool:
    """Return True when two AST operands are identical constants or identical Names."""
    if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
        return left.value == right.value and type(left.value) is type(right.value)
    return isinstance(left, ast.Name) and isinstance(right, ast.Name) and left.id == right.id


def _is_tautological_assert(node: ast.Assert) -> bool:
    """Return True for trivially always-true asserts (`assert True`, `assert 1 == 1`, `assert x == x`)."""
    expr = node.test
    if isinstance(expr, ast.Constant) and expr.value is True:
        return True
    if not isinstance(expr, ast.Compare) or len(expr.ops) != 1 or len(expr.comparators) != 1:
        return False
    return isinstance(expr.ops[0], (ast.Eq, ast.Is)) and _same_const_or_name(expr.left, expr.comparators[0])


def _call_target_name(func: ast.AST) -> str:
    """Return simple attribute or identifier name for a call target."""
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _is_tautological_call(node: ast.Call) -> bool:
    """Return True for `assertTrue(True)` or `assertEqual(x, x)` unittest tautologies."""
    name = _call_target_name(node.func)
    if name == "assertTrue" and node.args:
        return isinstance(node.args[0], ast.Constant) and node.args[0].value is True
    if name in ("assertEqual", "assertIs") and len(node.args) >= 2:
        return _same_const_or_name(node.args[0], node.args[1])
    return False


def _node_ast_hazards(node: ast.AST, is_test_file: bool) -> list[str]:
    """Inspect one AST node for silent broad `except: pass`, tautologies, or skip decorators."""
    if isinstance(node, ast.ExceptHandler) and _is_silent_broad_except(node):
        return [f"line {node.lineno}: silent broad `except: pass` swallows errors"]
    if not is_test_file:
        return []
    if isinstance(node, ast.Assert) and _is_tautological_assert(node):
        return [f"line {node.lineno}: tautological assertion always passes"]
    if isinstance(node, ast.Call):
        if _is_tautological_call(node):
            return [f"line {node.lineno}: tautological assertion always passes"]
        target_name = _call_target_name(node.func)
        if target_name == "skipTest" or (isinstance(node.func, ast.Attribute) and ast.unparse(node.func) == "pytest.skip"):
            return [f"line {node.lineno}: imperative test skip weakens verification"]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return _find_skip_decorators(node)
    return []


def _scan_python_ast_hazards(text: str, is_test_file: bool) -> list[str]:
    """Scan Python AST for silent `except: pass`, tautological asserts, and test skip decorators."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    hazards: list[str] = []
    for node in ast.walk(tree):
        hazards.extend(_node_ast_hazards(node, is_test_file))
    return hazards


def _scan_python_comment_suppressions(text: str) -> list[str]:
    """Inspect real Python COMMENT tokens (never strings) for blanket suppressions."""
    hits: list[str] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT and PY_BLANKET_IGNORE_RE.search(tok.string.strip()):
                hits.append(f"line {tok.start[0]}: blanket lint/type suppression weakens guardrails")
    except (tokenize.TokenError, IndentationError):
        return hits
    return hits[:5]


def _scan_js_comment_suppressions(text: str) -> list[str]:
    """Inspect real JS/TS comments (skipping quoted strings) for blanket suppressions."""
    hits: list[str] = []
    for match in JS_TOKEN_RE.finditer(text):
        token = match.group(0)
        if not token.startswith(("//", "/*")):
            continue
        if JS_BLANKET_IGNORE_RE.search(token.strip()):
            lineno = text.count("\n", 0, match.start()) + 1
            hits.append(f"line {lineno}: blanket lint/type suppression weakens guardrails")
    return hits[:5]


def _is_test_filename(name: str) -> bool:
    """Return True if a filename follows standard Python/JS test naming conventions."""
    lower = name.lower()
    return lower.startswith("test_") or lower.endswith("_test.py") or ".test." in lower or ".spec." in lower


def scan_file_hazards(file_path: Path, *, skip_secret_and_unicode: bool = False) -> list[str]:
    """Run a fast single-file hazard scan for Unicode, secrets, and test/lint weakening."""
    if not file_path.is_file() or file_path.stat().st_size > 512_000:
        return []
    try:
        text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    hazards: list[str] = []
    if not skip_secret_and_unicode:
        if TROJAN_UNICODE_RE.search(text) or ("\ufeff" in text[1:]):
            hazards.append("hidden Trojan Source / zero-width Unicode character detected")
        matched_rule = shell_safety_rules.match_leak_rule(text)
        if matched_rule:
            hazards.append(f"live secret material detected ({matched_rule})")

    is_test = _is_test_filename(file_path.name)
    suffix = file_path.suffix.lower()
    if suffix == ".py":
        hazards.extend(_scan_python_ast_hazards(text, is_test))
        hazards.extend(_scan_python_comment_suppressions(text))
    elif suffix in (".js", ".ts", ".jsx", ".tsx"):
        hazards.extend(_scan_js_comment_suppressions(text))
        if is_test and JS_TEST_SKIP_RE.search(text):
            hazards.append("test weakening `.skip`/`.only` detected")
    return hazards
