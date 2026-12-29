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

from agent_os import telemetry

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PACKAGE_PARENT = Path(__file__).resolve().parents[1]
_COPY_IGNORE = shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build")
_FILE_REF_RE = re.compile(r'File\s+"[^"]+",\s+line\s+\d+[^\n]*')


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


def register_holdout_tests(project_slug: str, card_id: str, tests: Mapping[str, str] | Sequence[Path | str], *, state_root: Path | str | None = None, worktree_root: Path | str | None = None, overwrite: bool = True) -> Path:
    """Store hidden holdout acceptance tests outside the coder worktree and return their directory."""
    if not tests:
        raise HoldoutError("at least one holdout test file is required")
    target = holdout_dir(state_root, project_slug, card_id)
    if worktree_root is not None and (target.is_relative_to(wt := Path(worktree_root).expanduser().resolve()) or wt.is_relative_to(target)):
        raise HoldoutError("holdout directory must live strictly outside the coder worktree")
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    entries = list(tests.items()) if isinstance(tests, Mapping) else [(Path(p).name, Path(p).read_text(encoding="utf-8")) for p in tests]
    for rel_name, content in entries:
        dest = (target / _safe_rel_path(rel_name, "test filename")).resolve()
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
            out = (dst / res.relative_to(src)).resolve() if res.is_relative_to(src) else None
            if out is None or not out.is_relative_to(dst):
                raise HoldoutError("file escapes root during holdout copy")
            out.parent.mkdir(parents=True, exist_ok=True)
            copied.append(Path(shutil.copy2(res, out)))
    return copied


def _scrub(text: str, forbidden: Sequence[str]) -> str:
    cleaned = _FILE_REF_RE.sub("<redacted>", text)
    for token in sorted({t for t in forbidden if t}, key=len, reverse=True):
        cleaned = cleaned.replace(token, "<redacted>")
    return cleaned.strip()


def _format_failed_item(item: dict[str, Any], forbidden: Sequence[str]) -> tuple[str, str]:
    name, beh = _scrub(str(item.get("test_name", "unnamed_test")), forbidden), _scrub(str(item.get("behavior", "behavior")), forbidden)
    et, msg = _scrub(str(item.get("error_type", "AssertionError")), forbidden), _scrub(str(item.get("message", "failed")), forbidden)[:200]
    return f"{name}: {beh}", f"- {name} ({beh}): {et}: {msg}"


def _parse_runner_output(rc: int, stdout: str, elapsed_ms: int, forbidden: Sequence[str]) -> HoldoutResult:
    lines = stdout.strip().splitlines()
    try:
        data = json.loads(lines[-1]) if lines else {}
    except json.JSONDecodeError:
        return HoldoutResult(False, "failed", 0, 0, 1, elapsed_ms, "Holdout runner failed to produce behavior summary.", (), rc or 1)
    ran, fails, errs = int(data.get("tests_run", 0)), int(data.get("failures", 0)), int(data.get("errors", 0))
    if ran == 0:
        return HoldoutResult(False, "failed", 0, 0, 1, elapsed_ms, "Holdout gate executed 0 tests; expected >= 1 holdout test.", (), 1)
    if (rc, fails, errs) == (0, 0, 0):
        return HoldoutResult(True, "passed", ran, 0, 0, elapsed_ms, "", (), 0)
    formatted = [_format_failed_item(i, forbidden) for i in list(data.get("failed_items", []))[:20]]
    return HoldoutResult(False, "failed", ran, fails, errs, elapsed_ms, "\n".join(["Holdout acceptance behavior failure(s):", *(ln for _, ln in formatted)]), tuple(b for b, _ in formatted), rc or 1)


def _execute_overlay(worktree: Path, holdout_root: Path, timeout_s: int) -> HoldoutResult:
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="agent-os-holdout-") as tmp:
        ws, ho = Path(tmp).resolve() / "workspace", Path(tmp).resolve() / "__holdout_tests__"
        shutil.copytree(worktree, ws, symlinks=True, ignore=_COPY_IGNORE)
        ho.mkdir(parents=True, mode=0o700)
        _copy_safe_tree(holdout_root, ho)
        forbidden = [str(holdout_root), str(holdout_root.resolve()), holdout_root.name, str(ho), str(ho.resolve()), ho.name, *(t for p in holdout_root.rglob("*") if p.is_file() for t in (p.name, p.stem))]
        env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        pp = [str(p) for p in (ws / "src", ws, _PACKAGE_PARENT) if p.is_dir()]
        env["PYTHONPATH"] = os.pathsep.join([*pp, env["PYTHONPATH"]] if env.get("PYTHONPATH") else pp)
        try:
            proc = subprocess.run([sys.executable, "-m", "agent_os.holdout", "--_run", str(ho)], cwd=str(ws), env=env, capture_output=True, text=True, timeout=max(1, int(timeout_s)), check=False)
        except subprocess.TimeoutExpired:
            return HoldoutResult(False, "timeout", 0, 0, 1, int((time.monotonic() - start) * 1000), f"Holdout tests timed out after {timeout_s}s.", (), 124)
        return _parse_runner_output(proc.returncode, proc.stdout, int((time.monotonic() - start) * 1000), forbidden)


def run_holdout_tests(worktree_root: Path | str, holdout_path: Path | str, timeout_s: int = 120, *, card_id: str | None = None, service: str | None = None, attempt: int | None = None) -> HoldoutResult:
    """Run hidden holdout tests in an isolated overlay against `worktree_root` and emit `gate.holdout`."""
    wt, ho = Path(worktree_root).expanduser().resolve(), Path(holdout_path).expanduser().resolve()
    if not wt.is_dir() or not ho.is_dir() or ho.is_relative_to(wt) or wt.is_relative_to(ho):
        raise HoldoutError("worktree_root and holdout_path must be disjoint existing directories")
    with telemetry.span("gate.holdout", card_id=card_id, service=service, attempt=attempt) as sp:
        res = _execute_overlay(wt, ho, timeout_s)
        sp.update({"agent_os.holdout.tests_run": res.tests_run, "agent_os.holdout.failures": res.failures + res.errors})
        if not res.passed:
            is_to = res.status == "timeout"
            sp.fail("timeout" if is_to else "holdout_fail", error_type="TimeoutExpired" if is_to else "HoldoutFailed", message=res.failure_digest.splitlines()[0])
        return res


def promote_holdout_tests(holdout_path: Path | str, repo_root: Path | str, dest_rel: str | Path) -> list[Path]:
    """Copy hidden holdout tests into `repo_root / dest_rel` as permanent regression tests."""
    ho, repo = Path(holdout_path).expanduser().resolve(), Path(repo_root).expanduser().resolve()
    if not ho.is_dir() or not repo.is_dir():
        raise HoldoutError("holdout_path and repo_root must both be existing directories")
    dest = (repo / _safe_rel_path(dest_rel, "dest_rel")).resolve()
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


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--_run":
        raise SystemExit(2)
    res, buf, old = _BehaviorOnlyResult(), io.StringIO(), (sys.stdout, sys.stderr)
    sys.stdout = sys.stderr = buf
    try:
        unittest.TestLoader().discover(start_dir=sys.argv[2], pattern="test_*.py").run(res)
    finally:
        sys.stdout, sys.stderr = old
    sys.stdout.write(json.dumps({"tests_run": res.testsRun, "failures": len(res.failures) + len(res.skipped), "errors": len(res.errors), "failed_items": res.failed_items}) + "\n")
    raise SystemExit(0 if res.wasSuccessful() and res.testsRun > 0 and not res.skipped else 1)
