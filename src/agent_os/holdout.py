#!/usr/bin/env python3
"""V1 hidden holdout acceptance tests stored outside coder worktrees."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __name__ != "__main__":
    from agent_os import airlock_sandbox, telemetry

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_COPY_IGNORE = shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build")
_FILE_REF_RE = re.compile(r'File\s+"[^"]+",\s+line\s+\d+[^\n]*')
_SYNTAX_LOC_RE = re.compile(r"\([^()\s]+\.py,\s+line\s+\d+\)")


class HoldoutError(ValueError):
    """Raised when holdout paths, slugs, or promotion targets fail safety validation."""


@dataclass(frozen=True)
class HoldoutResult:
    """Structured outcome of running hidden holdout acceptance tests."""

    passed: bool
    status: str
    tests_run: int
    failures: int
    errors: int
    duration_ms: int
    failure_digest: str
    failed_behaviors: tuple[str, ...] = ()
    returncode: int = 0
    unverified_surface: str | None = None


def default_state_root() -> Path:
    """Return local state root (`AGENT_OS_STATE_DIR`, else `$XDG_STATE_HOME|~/.local/state/agent-os`)."""
    raw = os.environ.get("AGENT_OS_STATE_DIR", "").strip()
    return Path(raw).expanduser().resolve() if raw else (Path(os.environ.get("XDG_STATE_HOME", "").strip() or (Path.home() / ".local" / "state")).expanduser() / "agent-os").resolve()


def _safe_rel_path(raw: str | Path, label: str) -> Path:
    text = str(raw or "").strip()
    parts = Path(text).parts if text and not any(c in text for c in ("\x00", "\\")) and not text.startswith("/") else ()
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise HoldoutError(f"invalid {label} {raw!r}: path traversal rejected")
    return Path(*parts)


def holdout_dir(state_root: Path | str | None, project_slug: str, card_id: str) -> Path:
    """Return validated holdout directory `<state_root>/holdout/<project_slug>/<card_id>`."""
    for raw, label in ((project_slug, "project_slug"), (card_id, "card_id")):
        val = str(raw or "")
        if val in ("", ".", "..") or any(c in val for c in ("\x00", "/", "\\")) or not _SAFE_SEGMENT_RE.match(val):
            raise HoldoutError(f"invalid {label} {raw!r}: path traversal or unsafe characters rejected")
    base = (default_state_root() if state_root is None else Path(state_root).expanduser().resolve()) / "holdout"
    target = (base / project_slug / card_id).resolve()
    if not target.is_relative_to(base.resolve()):
        raise HoldoutError("resolved holdout path escapes state root")
    return target


def _reject_symlink_chain(root: Path, rel: Path, label: str) -> None:
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise HoldoutError(f"{label} traverses symlink: {rel.as_posix()!r}")


def register_holdout_tests(project_slug: str, card_id: str, tests: Mapping[str, str] | Sequence[Path | str], *, state_root: Path | str | None = None, worktree_root: Path | str | None = None, overwrite: bool = True) -> Path:
    """Store hidden holdout acceptance tests outside the coder worktree and return their directory."""
    if isinstance(tests, (str, bytes, Path)) or not tests:
        raise HoldoutError("tests must be a non-empty mapping of {filename: source} or sequence of paths")
    target = holdout_dir(state_root, project_slug, card_id)
    if worktree_root is not None and (target.is_relative_to(wt := Path(worktree_root).expanduser().resolve()) or wt.is_relative_to(target)):
        raise HoldoutError("holdout directory must live strictly outside the coder worktree")
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    entries = list(tests.items()) if isinstance(tests, Mapping) else [(Path(p).name, Path(p).read_text(encoding="utf-8")) for p in tests]
    for rel_name, content in entries:
        rel = _safe_rel_path(rel_name, "test filename")
        _reject_symlink_chain(target, rel, "holdout target")
        dest = (target / rel).resolve()
        if not dest.is_relative_to(target) or (dest.exists() and not overwrite):
            raise HoldoutError(f"cannot write holdout test {rel_name!r}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content), encoding="utf-8")
    return target


def _copy_safe_tree(src_root: Path, dst_root: Path) -> list[Path]:
    src, dst, copied = src_root.resolve(), dst_root.resolve(), []
    for item in sorted(src.rglob("*")):
        if item.is_file() and not item.is_symlink():
            res = item.resolve()
            if not res.is_relative_to(src):
                raise HoldoutError("file escapes root during holdout copy")
            rel = res.relative_to(src)
            _reject_symlink_chain(dst, rel, "promotion target")
            out = (dst / rel).resolve()
            if not out.is_relative_to(dst):
                raise HoldoutError("file escapes root during holdout copy")
            out.parent.mkdir(parents=True, exist_ok=True)
            copied.append(Path(shutil.copy2(res, out)))
    return copied


def _forbidden_specs(holdout_root: Path, ho: Path) -> tuple[list[str], list[re.Pattern[str]]]:
    literals = {
        str(holdout_root), str(holdout_root.resolve()), str(holdout_root.resolve().parent),
        str(ho), str(ho.resolve()), str(ho.parent), ho.name,
    }
    patterns: list[re.Pattern[str]] = []
    if len(holdout_root.name) >= 4:
        patterns.append(re.compile(rf"(?<![A-Za-z0-9_]){re.escape(holdout_root.name)}(?![A-Za-z0-9_])"))
    for p in holdout_root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(holdout_root).as_posix()
        literals.update((rel, p.name))
        if len(p.stem) >= 3:
            patterns.append(re.compile(rf"(?<![A-Za-z0-9_]){re.escape(p.stem)}(?![A-Za-z0-9_])"))
    return sorted({t for t in literals if t}, key=len, reverse=True), patterns


def _scrub(text: str, literals: Sequence[str], patterns: Sequence[re.Pattern[str]]) -> str:
    cleaned = _SYNTAX_LOC_RE.sub("(<redacted>)", _FILE_REF_RE.sub("<redacted>", text))
    for token in literals:
        cleaned = cleaned.replace(token, "<redacted>")
    for pat in patterns:
        cleaned = pat.sub("<redacted>", cleaned)
    return cleaned.strip()


def _format_failed_item(item: dict[str, Any], literals: Sequence[str], patterns: Sequence[re.Pattern[str]]) -> tuple[str, str]:
    name = _scrub(str(item.get("test_name", "unnamed_test")), literals, patterns)
    beh = _scrub(str(item.get("behavior", "behavior")), literals, patterns)
    et = _scrub(str(item.get("error_type", "AssertionError")), literals, patterns)
    msg = _scrub(str(item.get("message", "failed")), literals, patterns)[:200]
    return f"{name}: {beh}", f"- {name} ({beh}): {et}: {msg}"


def _parse_runner_output(rc: int, payload_text: str, elapsed_ms: int, literals: Sequence[str], patterns: Sequence[re.Pattern[str]]) -> HoldoutResult:
    try:
        data = json.loads(payload_text) if payload_text.strip() else {}
    except json.JSONDecodeError:
        return HoldoutResult(False, "failed", 0, 0, 1, elapsed_ms, "Holdout runner failed to produce behavior summary.", (), rc or 1)
    ran, fails, errs = int(data.get("tests_run", 0)), int(data.get("failures", 0)), int(data.get("errors", 0))
    if ran == 0:
        return HoldoutResult(False, "failed", 0, 0, 1, elapsed_ms, "Holdout gate executed 0 tests; expected >= 1 holdout test.", (), 1)
    if (rc, fails, errs) == (0, 0, 0):
        return HoldoutResult(True, "passed", ran, 0, 0, elapsed_ms, "", (), 0)
    formatted = [_format_failed_item(i, literals, patterns) for i in list(data.get("failed_items", []))[:20]]
    return HoldoutResult(False, "failed", ran, fails, errs, elapsed_ms, "\n".join(["Holdout acceptance behavior failure(s):", *(ln for _, ln in formatted)]), tuple(b for b, _ in formatted), rc or 1)


def _execute_overlay(worktree: Path, holdout_root: Path, timeout_s: int, *, unsafe_no_sandbox: bool = False) -> HoldoutResult:
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="agent-os-holdout-") as tmp:
        tmp_dir = Path(tmp).resolve()
        ws, ho, report_file = tmp_dir / "workspace", tmp_dir / "__holdout_tests__", tmp_dir / "__holdout_report__.json"
        shutil.copytree(worktree, ws, symlinks=True, ignore=_COPY_IGNORE)
        ho.mkdir(parents=True, mode=0o700)
        _copy_safe_tree(holdout_root, ho)
        literals, patterns = _forbidden_specs(holdout_root, ho)
        raw_env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        pp = [str(p) for p in (ws / "src", ws) if p.is_dir()]
        raw_env["PYTHONPATH"] = os.pathsep.join([*pp, raw_env["PYTHONPATH"]] if raw_env.get("PYTHONPATH") else pp)
        clean_env = airlock_sandbox.sanitize_environment(raw_env)[0]
        state_base = default_state_root()
        deny_reads = (holdout_root, state_base / "holdout", state_base / "runs")
        cmd = [sys.executable, str(Path(__file__).resolve()), "--_run", str(ho), str(report_file)]
        unverified_surf: str | None = None
        try:
            if unsafe_no_sandbox:
                unverified_surf = "Holdout tests ran unsandboxed (--unsafe-no-sandbox)"
                proc = subprocess.run(cmd, cwd=str(ws), env=clean_env, capture_output=True, text=True, timeout=max(1, int(timeout_s)), check=False)
            else:
                if airlock_sandbox.resolve_backend("auto") is None:
                    unverified_surf = "Holdout tests ran unsandboxed (no OS sandbox backend available)"
                proc = airlock_sandbox.run_in_sandbox(
                    cmd, workspace=ws, tmp_dir=tmp_dir, env=clean_env, pre_sanitized=True,
                    no_network=True, extra_deny_reads=deny_reads,
                    extra_allow_reads=(Path(__file__).resolve(),), allow_unsafe_fallback=True,
                    timeout=max(1, int(timeout_s)),
                )
        except subprocess.TimeoutExpired:
            return HoldoutResult(False, "timeout", 0, 0, 1, int((time.monotonic() - start) * 1000), f"Holdout tests timed out after {timeout_s}s.", (), 124, unverified_surf)
        payload = report_file.read_text(encoding="utf-8") if report_file.is_file() else ""
        res = _parse_runner_output(proc.returncode, payload, int((time.monotonic() - start) * 1000), literals, patterns)
        if unverified_surf is not None:
            return HoldoutResult(res.passed, res.status, res.tests_run, res.failures, res.errors, res.duration_ms, res.failure_digest, res.failed_behaviors, res.returncode, unverified_surf)
        return res


def run_holdout_tests(worktree_root: Path | str, holdout_path: Path | str, timeout_s: int = 120, *, card_id: str | None = None, service: str | None = None, attempt: int | None = None, unsafe_no_sandbox: bool = False) -> HoldoutResult:
    """Run hidden holdout tests in an isolated sandboxed overlay against `worktree_root` and emit `gate.holdout`."""
    wt, ho = Path(worktree_root).expanduser().resolve(), Path(holdout_path).expanduser().resolve()
    if not wt.is_dir() or not ho.is_dir() or ho.is_relative_to(wt) or wt.is_relative_to(ho):
        raise HoldoutError("worktree_root and holdout_path must be disjoint existing directories")
    with telemetry.span("gate.holdout", card_id=card_id, service=service, attempt=attempt) as sp:
        res = _execute_overlay(wt, ho, timeout_s, unsafe_no_sandbox=unsafe_no_sandbox)
        sp.update({"agent_os.holdout.tests_run": res.tests_run, "agent_os.holdout.failures": res.failures + res.errors})
        if res.unverified_surface:
            sp.set("agent_os.unverified_surface", res.unverified_surface)
        if not res.passed:
            is_to = res.status == "timeout"
            sp.fail("timeout" if is_to else "holdout_fail", error_type="TimeoutExpired" if is_to else "HoldoutFailed", message=res.failure_digest.splitlines()[0])
        return res


def promote_holdout_tests(holdout_path: Path | str, repo_root: Path | str, dest_rel: str | Path) -> list[Path]:
    """Copy hidden holdout tests into `repo_root / dest_rel` as permanent regression tests."""
    ho, repo = Path(holdout_path).expanduser().resolve(), Path(repo_root).expanduser().resolve()
    if not ho.is_dir() or not repo.is_dir():
        raise HoldoutError("holdout_path and repo_root must both be existing directories")
    rel = _safe_rel_path(dest_rel, "dest_rel")
    _reject_symlink_chain(repo, rel, "promotion target")
    dest = (repo / rel).resolve()
    if not dest.is_relative_to(repo):
        raise HoldoutError(f"promotion target escapes repo_root: {dest_rel!r}")
    if not (promoted := _copy_safe_tree(ho, dest)):
        raise HoldoutError("no holdout test files found to promote")
    return promoted


class _BehaviorOnlyResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.failed_items: list[dict[str, str]] = []

    def _rec(self, test: unittest.TestCase, et: str, msg: str) -> None:
        if type(test).__name__ == "_FailedTest":
            self.failed_items.append({"test_name": "holdout_import_error", "behavior": "hidden holdout test failed to load", "error_type": et, "message": "holdout test module failed to load"})
            return
        m = getattr(test, "_testMethodName", test.id().rsplit(".", 1)[-1])
        self.failed_items.append({"test_name": m, "behavior": (test.shortDescription() or m.removeprefix("test_").replace("_", " ")).strip(), "error_type": et, "message": msg.splitlines()[0][:200]})

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self._rec(test, err[0].__name__ if err and err[0] else "AssertionError", str(err[1]) if err and len(err) > 1 else "failed")

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self._rec(test, err[0].__name__ if err and err[0] else "RuntimeError", str(err[1]) if err and len(err) > 1 else "error")

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._rec(test, "SkippedHoldoutTest", f"holdout test skipped: {reason}")


def _discover_holdout_suite(holdout_dir_str: str) -> unittest.TestSuite:
    ho, suite, covered = Path(holdout_dir_str).resolve(), unittest.TestSuite(), set()
    dirs = sorted([ho, *(p for p in ho.rglob("*") if p.is_dir())], key=lambda p: (len(p.parts), p.as_posix()))
    for d in dirs:
        if d != ho and d.parent in covered and (d / "__init__.py").is_file():
            covered.add(d)
            continue
        if any(d.glob("test_*.py")) or any((p / "__init__.py").is_file() for p in d.iterdir() if p.is_dir()):
            covered.add(d)
            suite.addTests(unittest.TestLoader().discover(start_dir=str(d), pattern="test_*.py", top_level_dir=str(d)))
    return suite


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--_run":
        raise SystemExit(2)
    own_dir = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if Path(p).resolve() != Path(own_dir)] if own_dir else sys.path
    res, buf, old = _BehaviorOnlyResult(), io.StringIO(), (sys.stdout, sys.stderr)
    sys.stdout = sys.stderr = buf
    try:
        _discover_holdout_suite(sys.argv[2]).run(res)
    finally:
        sys.stdout, sys.stderr = old
    Path(sys.argv[3]).write_text(json.dumps({"tests_run": res.testsRun, "failures": len(res.failures) + len(res.skipped), "errors": len(res.errors), "failed_items": res.failed_items}) + "\n", encoding="utf-8")
    raise SystemExit(0 if res.wasSuccessful() and res.testsRun > 0 and not res.skipped else 1)
